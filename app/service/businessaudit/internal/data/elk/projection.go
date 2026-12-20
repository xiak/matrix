// Package elk connects the evidence worker to fixed, operator-configured
// endpoints. No customer request can select a URL, credential or index.
package elk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

var unavailable = errors.New("audit projection unavailable")
var indexName = regexp.MustCompile("^matrix-[a-f0-9]{24}-events$")
var docName = regexp.MustCompile("^[a-f0-9]{64}$")

type Access struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type Config struct {
	Shared *Shared `json:"shared,omitempty"`
	Input  string  `json:"input"`
	Search string  `json:"search"`
	Index  string  `json:"index"`
	Ingest Access  `json:"ingest"`
	Verify Access  `json:"verify"`
}
type Projection struct {
	cfg    Config
	client *http.Client
	window int
}

func validEndpoint(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.ContainsAny(value, "?#") || u.Port() == "" || value != u.Scheme+"://"+u.Host {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip != nil && ip.IsLoopback()
}
func New(c Config) (*Projection, error) {
	return newProjection(c, 4, 2)
}

// Keep a bounded warm connection pool during concurrent segment replay.
func NewSegmentProjection(c Config) (*Projection, error) {
	return newProjection(c, 16, 16)
}

func newProjection(c Config, connections, idle int) (*Projection, error) {
	if !validEndpoint(c.Input) || !validEndpoint(c.Search) || c.Input == c.Search || !indexName.MatchString(c.Index) || c.Ingest.Username != "matrix" ||
		!domain.ValidID(c.Verify.Username) || strings.Contains(c.Verify.Username, ":") || c.Verify.Username == "elastic" ||
		c.Verify.Username == c.Ingest.Username || len(c.Ingest.Password) < 32 || len(c.Verify.Password) < 32 || c.Ingest.Password == c.Verify.Password {
		return nil, domain.Invalid
	}
	if c.Shared != nil && !c.Shared.valid(c) {
		return nil, domain.Invalid
	}
	window := 12
	if connections > 4 {
		window = domain.ProjectionLimit
	}
	return &Projection{cfg: c, window: window, client: &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxConnsPerHost: connections, MaxIdleConnsPerHost: idle, IdleConnTimeout: 30 * time.Second,
			// Both plain HTTP endpoints have already been restricted
			// to loopback. Avoid compressing megabytes of local readback
			// on the critical path. Preserve negotiation for remote peers.
			DisableCompression: window == domain.ProjectionLimit && strings.HasPrefix(c.Input, "http://") && strings.HasPrefix(c.Search, "http://"),
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 8 * time.Second,
	}}, nil
}
func (p *Projection) Close() { p.client.CloseIdleConnections() }

type submission struct {
	ID     string        `json:"documentId"`
	Record domain.Record `json:"record"`
}

func (p *Projection) request(ctx context.Context, method, path string, key Access, body []byte) (int, []byte, error) {
	return p.exchange(ctx, method, path, key, body, 65536)
}
func (p *Projection) exchange(ctx context.Context, method, path string, key Access, body []byte, limit int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, unavailable
	}
	req.SetBasicAuth(key.Username, key.Password)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, unavailable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return 0, nil, unavailable
	}
	return resp.StatusCode, raw, nil
}

func (p *Projection) Send(ctx context.Context, r domain.Record) error {
	var message any = submission{r.DocumentID(), r}
	if q := p.cfg.Shared; q != nil {
		wrapped, err := q.seal(p.cfg.Index, r)
		if err != nil {
			return err
		}
		message = wrapped
	}
	b, err := json.Marshal(message)
	if err != nil {
		return domain.Invalid
	}
	code, _, err := p.request(ctx, "POST", p.cfg.Input+"/", p.cfg.Ingest, b)
	if err != nil || code != 200 {
		return unavailable
	}
	return nil
}

func (p *Projection) Read(ctx context.Context, id string) (domain.Record, bool, error) {
	if !docName.MatchString(id) {
		return domain.Record{}, false, domain.Invalid
	}
	r, found, err := p.readIndex(ctx, id)
	if q := p.cfg.Shared; q != nil && err == nil {
		return p.confirmShared(ctx, id, r, found)
	}
	return r, found, err
}

func (p *Projection) readIndex(ctx context.Context, id string) (domain.Record, bool, error) {
	code, data, err := p.request(ctx, "GET", p.cfg.Search+"/"+p.cfg.Index+"/_doc/"+id, p.cfg.Verify, nil)
	if err != nil {
		return domain.Record{}, false, unavailable
	}
	var doc struct {
		ID     string `json:"_id"`
		Index  string `json:"_index"`
		Found  bool   `json:"found"`
		Source struct {
			Submission json.RawMessage `json:"submission"`
		} `json:"_source"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.ID != id || doc.Index != p.cfg.Index {
		return domain.Record{}, false, unavailable
	}
	if code == 404 && !doc.Found {
		return domain.Record{}, false, nil
	}
	if code != 200 || !doc.Found {
		return domain.Record{}, false, unavailable
	}
	var s submission
	if contractjson.DecodeObjectBytes(doc.Source.Submission, 32768, &s) != nil || s.ID != id || s.Record.DocumentID() != id || !s.Record.Receipt.Matches(s.Record.Event) {
		return domain.Record{}, false, domain.Corrupt
	}
	return s.Record, true, nil
}

// Erase is restricted to one previously bound dedicated index. The separate
// disposition credential has delete_index and view_index_metadata only.
func (p *Projection) Erase(ctx context.Context, index string, key Access) error {
	if index != p.cfg.Index {
		return domain.Denied
	}
	if _, err := p.Reader(key); err != nil {
		return domain.Denied
	}
	target := p.cfg.Search + "/" + p.cfg.Index
	status, _, err := p.request(ctx, "DELETE", target, key, nil)
	if err != nil || (status != 200 && status != 404) {
		return unavailable
	}
	status, _, err = p.request(ctx, "HEAD", target, key, nil)
	if err != nil || status != 404 {
		return unavailable
	}
	return nil
}
