package elk

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

// Shared keeps the managed Logstash writer on its single fixed index.
// Only sealed messages transit that index. The product worker transfers
// one authenticated message to its preallocated, create-only destination.
type Shared struct {
	Space    string `json:"space"`
	Transit  string `json:"transit"`
	Key      string `json:"key"`
	Transfer Access `json:"transfer"`
	Append   Access `json:"append"`
}

func (q Shared) valid(c Config) bool {
	if !domain.ValidID(q.Space) || !indexName.MatchString(q.Transit) || q.Transit == c.Index || !docName.MatchString(q.Key) {
		return false
	}
	users := map[string]bool{"elastic": true, c.Ingest.Username: true, c.Verify.Username: true}
	secrets := map[string]bool{c.Ingest.Password: true, c.Verify.Password: true}
	if secrets[q.Key] {
		return false
	}
	secrets[q.Key] = true
	for _, a := range []Access{q.Transfer, q.Append} {
		if !domain.ValidID(a.Username) || strings.Contains(a.Username, ":") || users[a.Username] || len(a.Password) < 32 || secrets[a.Password] {
			return false
		}
		users[a.Username], secrets[a.Password] = true, true
	}
	return true
}

type envelope struct {
	ID     string `json:"documentId"`
	Record struct {
		Sealed []byte `json:"sealed"`
	} `json:"record"`
}

func (q Shared) binding(target, id string) (string, []byte, cipher.AEAD, error) {
	raw, err := hex.DecodeString(q.Key)
	if err != nil || len(raw) != 32 {
		return "", nil, nil, domain.Invalid
	}
	defer clear(raw)
	aad, _ := json.Marshal([]string{"matrix.audit.relay.v1", q.Transit, target, q.Space, id})
	// Separate the deterministic lookup key from the randomized AEAD key.
	mac := hmac.New(sha256.New, raw)
	mac.Write(aad)
	enc := hmac.New(sha256.New, raw)
	enc.Write([]byte("matrix.audit.payload.v1"))
	block, err := aes.NewCipher(enc.Sum(nil))
	if err != nil {
		return "", nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return hex.EncodeToString(mac.Sum(nil)), aad, aead, err
}

func (q Shared) seal(target string, r domain.Record) (envelope, error) {
	if r.Receipt.Space != q.Space || !r.Receipt.Matches(r.Event) {
		return envelope{}, domain.Denied
	}
	id, aad, aead, err := q.binding(target, r.DocumentID())
	if err != nil {
		return envelope{}, err
	}
	raw, _ := json.Marshal(r)
	e := envelope{ID: id}
	e.Record.Sealed = aead.Seal(nil, nil, raw, aad)
	return e, nil
}

func (q Shared) open(target, doc string, e envelope) (domain.Record, error) {
	id, aad, aead, err := q.binding(target, doc)
	if err != nil || e.ID != id || len(e.Record.Sealed) < aead.Overhead() {
		return domain.Record{}, domain.Corrupt
	}
	raw, err := aead.Open(nil, nil, e.Record.Sealed, aad)
	var r domain.Record
	if err != nil || contractjson.DecodeObjectBytes(raw, 32768, &r) != nil || r.Receipt.Space != q.Space || r.DocumentID() != doc || !r.Receipt.Matches(r.Event) {
		return domain.Record{}, domain.Corrupt
	}
	return r, nil
}

// A lost response can leave either copy. Read the final document back
// before deleting the opaque transport copy. 409 never authorizes overwrite.
func (p *Projection) confirmShared(ctx context.Context, id string, r domain.Record, found bool) (domain.Record, bool, error) {
	q := p.cfg.Shared
	key, _, _, err := q.binding(p.cfg.Index, id)
	if err != nil {
		return domain.Record{}, false, err
	}
	path := p.cfg.Search + "/" + q.Transit + "/_doc/" + key
	if !found {
		status, raw, err := p.request(ctx, "GET", path, q.Transfer, nil)
		if err != nil {
			return domain.Record{}, false, err
		}
		var doc struct {
			Index  string `json:"_index"`
			ID     string `json:"_id"`
			Found  bool   `json:"found"`
			Source struct {
				Submission envelope `json:"submission"`
			} `json:"_source"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Index != q.Transit || doc.ID != key {
			return domain.Record{}, false, unavailable
		}
		if status == 404 && !doc.Found {
			return domain.Record{}, false, nil
		}
		if status != 200 || !doc.Found {
			return domain.Record{}, false, unavailable
		}
		expected, err := q.open(p.cfg.Index, id, doc.Source.Submission)
		if err != nil {
			return domain.Record{}, false, err
		}
		data, _ := json.Marshal(map[string]submission{"submission": {id, expected}})
		status, _, err = p.request(ctx, "PUT", p.cfg.Search+"/"+p.cfg.Index+"/_create/"+id, q.Append, data)
		if err != nil || (status != 201 && status != 409) {
			return domain.Record{}, false, unavailable
		}
		r, found, err = p.readIndex(ctx, id)
		if err != nil || !found {
			return domain.Record{}, false, unavailable
		}
		if r != expected {
			return domain.Record{}, false, domain.Corrupt
		}
	}
	if r.Receipt.Space != q.Space {
		return domain.Record{}, false, domain.Corrupt
	}
	status, body, err := p.request(ctx, "DELETE", path, q.Transfer, nil)
	var removed struct {
		Index  string `json:"_index"`
		ID     string `json:"_id"`
		Result string `json:"result"`
	}
	if err != nil || json.Unmarshal(body, &removed) != nil || removed.Index != q.Transit || removed.ID != key ||
		!(status == 200 && removed.Result == "deleted" || status == 404 && removed.Result == "not_found") {
		return domain.Record{}, false, unavailable
	}
	return r, true, nil
}

// Check the effective roles of each configured identity before accepting
// traffic. A second index grant, a wildcard or run-as permission fails closed.
func (p *Projection) CheckAccess(ctx context.Context, query *Access) error {
	check := func(k Access, index string, perm ...string) error {
		code, raw, err := p.request(ctx, "GET", p.cfg.Search+"/_security/user/_privileges", k, nil)
		var grants struct {
			Cluster, Global, Applications []json.RawMessage
			As                            []json.RawMessage `json:"run_as"`
			Remote                        []json.RawMessage `json:"remote_indices"`
			RemoteCluster                 []json.RawMessage `json:"remote_cluster"`
			Indices                       []struct {
				Names, Privileges []string
				Restricted        bool `json:"allow_restricted_indices"`
			}
		}
		if err != nil || code != 200 || json.Unmarshal(raw, &grants) != nil || len(grants.Cluster)+len(grants.Global)+len(grants.Applications)+len(grants.As)+len(grants.Remote)+len(grants.RemoteCluster) != 0 || len(grants.Indices) != 1 {
			return domain.Denied
		}
		rule := grants.Indices[0]
		slices.Sort(perm)
		slices.Sort(rule.Privileges)
		if rule.Restricted || len(rule.Names) != 1 || rule.Names[0] != index || !slices.Equal(perm, rule.Privileges) {
			return domain.Denied
		}
		return nil
	}
	if err := check(p.cfg.Verify, p.cfg.Index, "read"); err != nil {
		return err
	}
	if query != nil {
		if err := check(*query, p.cfg.Index, "read"); err != nil {
			return err
		}
	}
	if q := p.cfg.Shared; q != nil {
		if err := check(q.Append, p.cfg.Index, "create_doc"); err != nil {
			return err
		}
		return check(q.Transfer, q.Transit, "read", "delete")
	}
	return nil
}
