// Package notificationv1 is the consumer contract for optional notification
// subscriptions. Only pseudonymous references and approved templates cross it.
package notificationv1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

type Binding struct {
	Tenant       string    `json:"tenant"`
	Subscription string    `json:"subscription"`
	Endpoint     string    `json:"endpoint"`
	Alternate    string    `json:"alternate,omitempty"`
	Credential   string    `json:"credential"`
	Channel      string    `json:"channel"`
	Since        time.Time `json:"since"`
}
type Message struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Channel string `json:"channel"`
}

func (b Binding) Valid() bool {
	if b.Alternate != "" {
		next := b
		next.Endpoint, next.Alternate = b.Alternate, ""
		if !DistinctOrigins(b.Endpoint, next.Endpoint) || !next.Valid() {
			return false
		}
	}
	u, e := url.Parse(b.Endpoint)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.Path == "" && u.Fragment == "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && b.Tenant != "" && b.Subscription != "" && !b.Since.IsZero() && len(b.Credential) >= 32 && (b.Channel == "inbox" || b.Channel == "email" || b.Channel == "webhook")
}
func (b Binding) Message(kind, reference string) Message {
	h := sha256.Sum256([]byte(b.Subscription + "\x00" + b.Tenant + "\x00" + kind + "\x00" + reference))
	return Message{hex.EncodeToString(h[:]), kind, b.Channel}
}

type Fact struct {
	Message   Message
	Reference string
}
type Source interface {
	Pending(context.Context, Binding) ([]Fact, error)
	Accepted(context.Context, Binding, Fact) error
}

// Run reads committed facts independently of the source transaction. A lost
// acknowledgement sends the same business key and never another charge.
func (b Binding) Run(ctx context.Context, s Source) {
	if !b.Valid() {
		return
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	var route Failover
	delay := time.Duration(0)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		batch, err := s.Pending(ctx, b)
		if err == nil {
			for _, m := range batch {
				err = b.publish(ctx, client, &route, m.Message)
				if err != nil {
					break
				}
				if err = s.Accepted(ctx, b, m); err != nil {
					break
				}
			}
		}
		if err != nil {
			delay = min(30*time.Second, max(time.Second, delay*2))
		} else if len(batch) > 0 {
			delay = 0
		} else {
			delay = time.Second
		}
	}
}
func (b Binding) publish(ctx context.Context, client *http.Client, route *Failover, m Message) error {
	raw, _ := json.Marshal(m)
	h := http.Header{}
	h.Set("Authorization", "Bearer "+b.Credential)
	h.Set("X-Matrix-Subscription", b.Subscription)
	h.Set("X-Matrix-Tenant", b.Tenant)
	code, body, err := route.Post(ctx, client, b.Endpoint, b.Alternate, "messages", h, raw, true)
	if err != nil {
		return err
	}
	var receipt struct {
		Message
		State string `json:"state"`
	}
	if code != 200 || json.Unmarshal(body, &receipt) != nil || receipt.Message != m || receipt.State == "" {
		return errors.New("notification not confirmed")
	}
	return nil
}

// A confirmed subscription upgrade is distinct from a refusal. Only the
// fixed alternate in the binding can receive the identical message.
const ReleaseCheckHeader = "X-Matrix-Release-Check"
const movedResponse = `{"error":"subscription_upgraded"}`

func ReplyUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(ReleaseCheckHeader) != "1" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMisdirectedRequest)
	_, _ = io.WriteString(w, movedResponse)
}

func UpgradeResponse(code int, body []byte) bool {
	return code == http.StatusMisdirectedRequest && string(body) == movedResponse
}

// Failover remembers reachability only. Each deployment pair owns one instance.
// An explicit denial, invalid response or redirect is never retried elsewhere.
type Failover struct{ avoidPrimaryUntil atomic.Int64 }

func DistinctOrigins(a, b string) bool {
	host := func(s string) string {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || s != "https://"+u.Host {
			return ""
		}
		return strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	}
	left, right := host(a), host(b)
	return left != "" && right != "" && left != right
}

// Post is restricted to an immutable submission or runtime access query.
// A draining acknowledgement may be routed to the healthy endpoint but
// must never be reissued by this transport after an ambiguous outcome.
func (f *Failover) Post(ctx context.Context, client *http.Client, primary, alternate, path string, headers http.Header, body []byte, repeat bool) (int, []byte, error) {
	if path != "messages" && path != "product-access" && path != "notification-dispatch" || alternate != "" && !DistinctOrigins(primary, alternate) {
		return 0, nil, errors.New("invalid notification endpoints")
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	first, second := primary, alternate
	if alternate != "" && time.Now().UnixNano() < f.avoidPrimaryUntil.Load() {
		first, second = second, first
	}
	send := func(url string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, "POST", url+"/v1/"+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header = headers.Clone()
		if req.Header == nil {
			req.Header = make(http.Header)
		}
		req.Header.Set("Content-Type", "application/json")
		if path == "product-access" || path == "messages" && repeat && second != "" {
			req.Header.Set(ReleaseCheckHeader, "1")
		}
		res, err := c.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		if len(data) > 65536 {
			return res.StatusCode, nil, errors.New("oversized notification response")
		}
		return res.StatusCode, data, err
	}
	if !repeat || second == "" {
		return send(first)
	}
	timeout := c.Timeout
	if timeout > 0 && (first == primary || path != "messages") {
		c.Timeout = min(timeout, 1500*time.Millisecond)
	}
	status, data, err := send(first)
	moved := path == "messages" && err == nil && UpgradeResponse(status, data)
	if ctx.Err() != nil || !(moved || status == 0 && err != nil || status == 502 || status == 503 || status == 504) {
		return status, data, err
	}
	if !moved && first == primary {
		f.avoidPrimaryUntil.Store(time.Now().Add(2 * time.Second).UnixNano())
	}
	c.Timeout = timeout
	code, result, e := send(second)
	if second == primary && e == nil && code == 200 {
		f.avoidPrimaryUntil.Store(0)
	}
	return code, result, e
}
