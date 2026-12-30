package gitlab

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/checkreporting"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

func TestGitLabCommitStatusBindsReceiptAndOnlyReadsOnRecovery(t *testing.T) {
	const sha = "2222222222222222222222222222222222222222"
	const result = `{"id":71,"sha":"` + sha + `","ref":"feat/proof","name":"matrix/p/run","description":"Matrix verification passed (directory: pkg/test)","status":"success","author":{"id":7},"allow_failure":false,"target_url":null}`
	req := statusRequest{"matrix/p/run", "success", "feat/proof", "Matrix verification passed (directory: pkg/test)"}
	for _, test := range []struct {
		name                 string
		code                 int
		created, observed    string
		more                 bool
		createErr, lookupErr error
	}{
		{"success", 201, result, "[" + result + "]", false, nil, nil},
		{"lost receipt", 502, "", "[" + result + "]", false, checkreporting.ErrOutcomeUnknown, nil},
		{"wrong receipt", 201, strings.Replace(result, "feat/proof", "main", 1), "[]", false, checkreporting.ErrOutcomeUnknown, nil},
		{"duplicate", 201, result, "[" + result + "," + result + "]", false, nil, checkreporting.ErrReportConflict},
		{"incomplete", 201, result, "[" + result + "]", true, nil, checkreporting.ErrOutcomeUnknown},
		{"different principal", 201, result, "[" + strings.Replace(result, `"id":7}`, `"id":8}`, 1) + "]", false, nil, checkreporting.ErrReportConflict},
		{"stale sha", 201, result, "[" + strings.Replace(result, sha, strings.Repeat("3", 40), 1) + "]", false, nil, checkreporting.ErrReportConflict},
		{"allowed to fail", 201, result, "[" + strings.Replace(result, "false", "true", 1) + "]", false, nil, checkreporting.ErrReportConflict},
		{"wrong directory", 201, result, "[" + strings.Replace(result, "pkg/test", "pkg/other", 1) + "]", false, nil, checkreporting.ErrReportConflict},
		{"denied", 403, "", "[]", false, checkreporting.ErrReportUnavailable, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var creates, reads atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("PRIVATE-TOKEN") != sampleToken || r.Header.Get("Authorization") != "" || strings.Contains(r.RequestURI, sampleToken) {
					t.Error("unexpected status credential")
					w.WriteHeader(403)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == "POST" && r.URL.Path == single+"/statuses/"+sha:
					creates.Add(1)
					var got statusRequest
					dec := json.NewDecoder(r.Body)
					dec.DisallowUnknownFields()
					if dec.Decode(&got) != nil || got != req || r.URL.RawQuery != "" {
						t.Error("unexpected publication")
					}
					w.WriteHeader(test.code)
					fmt.Fprint(w, test.created)
				case r.Method == "GET" && r.URL.Path == single+"/repository/commits/"+sha+"/statuses":
					reads.Add(1)
					query := r.URL.Query()
					if query.Get("all") != "true" || query.Get("name") != req.Name || query.Get("ref") != req.Ref || query.Get("page") != "1" {
						t.Error("unscoped recovery")
					}
					if test.more {
						w.Header().Set("X-Next-Page", "2")
					}
					fmt.Fprint(w, test.observed)
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			material, err := sourcecredential.NewMaterial(sourcecredential.PurposeGitLabReport, []byte(sampleToken), nil)
			if err != nil {
				t.Fatal(err)
			}
			p := publication{&session{client: srv.Client(), origin: srv.URL, credential: material}, strings.TrimPrefix(single, "/api/v4/"), sha, 7, req}
			defer p.close()
			id, err := p.publish(t.Context())
			if !errors.Is(err, test.createErr) || (err == nil && id != 71) {
				t.Fatal(id, err)
			}
			observed, found, err := p.lookup(t.Context())
			if !errors.Is(err, test.lookupErr) || found != (test.lookupErr == nil && test.observed != "[]") || found && observed != 71 || creates.Load() != 1 || reads.Load() != 1 {
				t.Fatal(observed, found, err)
			}
		})
	}
}
