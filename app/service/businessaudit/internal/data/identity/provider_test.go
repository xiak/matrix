package identity

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

func TestCheckEverySessionAtBoundIssuer(t *testing.T) {
	secret := strings.Repeat("x", 48)
	token := strings.Repeat("t", 48)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "client" || p != secret || r.Method != "POST" {
			http.Error(w, "", 403)
			return
		}
		v := r.FormValue("token")
		data := fmt.Sprintf(`{"active":true,"iss":"https://issuer.test","aud":"contract","enterprise":"beta","sub":"alice","exp":%d,"client_id":"extra"}`, time.Now().Unix()+60)
		switch v {
		case token:
		case token + "revoked":
			data = `{"active":false}`
		case token + "aud":
			data = strings.Replace(data, "contract", "other", 1)
		case token + "org":
			data = strings.Replace(data, "beta", "gamma", 1)
		case token + "sub":
			data = strings.Replace(data, "alice", "bob", 1)
		case token + "exp":
			data = strings.Replace(data, `"exp":`, `"exp":-`, 1)
		case token + "future":
			data = `{"nbf":4294967296,` + data[1:]
		case token + "iss":
			data = strings.Replace(data, "issuer", "other", 1)
		case token + "dup":
			data = `{"active":false,` + data[1:]
		default:
			http.Redirect(w, r, "https://untrusted.invalid", 307)
			return
		}
		_, _ = w.Write([]byte(data))
	}))
	defer server.Close()
	b := Binding{Kind: "oauth", Revision: "1", Client: "client", Credential: secret, Endpoint: server.URL + "/token", Issuer: "https://issuer.test", Audience: "contract", Enterprise: "beta", TrustPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), Grants: []domain.Grant{{Subject: "alice", Permissions: []domain.Permission{domain.InspectEvidence}}}}
	p, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if a, err := p.Authorize(t.Context(), token, domain.InspectEvidence); err != nil || a.Subject != "alice" {
		t.Fatal(err)
	}
	if _, err := p.Authorize(t.Context(), token, domain.ApproveExport); err != domain.Denied {
		t.Fatal("reader approved export")
	}
	for _, suffix := range []string{"revoked", "aud", "org", "sub", "exp", "future", "iss", "dup", "redirect"} {
		if _, err := p.Authorize(t.Context(), token+suffix, domain.InspectEvidence); err != domain.Denied {
			t.Fatal(suffix)
		}
	}
	server.Close()
	if _, err := p.Authorize(t.Context(), token, domain.InspectEvidence); err != domain.Denied {
		t.Fatal("cached a stale approval")
	}
}
