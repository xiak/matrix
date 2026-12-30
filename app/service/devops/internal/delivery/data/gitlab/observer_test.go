package gitlab

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcecredential"
)

type identity struct {
	connection devops.SourceConnection
	roots      *x509.CertPool
}
type trust struct{ *identity }

func (t trust) Resolve(_ context.Context, scope devops.ResourceScope, origin string) (*x509.CertPool, bool, error) {
	if t.connection.Metadata.Scope != scope || t.connection.Spec.EndpointOrigin != origin {
		return nil, false, errors.New("trust mismatch")
	}
	return t.roots, true, nil
}

const sampleToken = "test-only-project-credential"

func (i *identity) Resolve(_ context.Context, scope devops.ResourceScope, ref devops.ResourceID) (sourcecredential.Material, error) {
	route, err := sourcecredential.GitLabAPIReference(i.connection.Metadata.ID, i.connection.Spec.EndpointOrigin, i.connection.Spec.FetchCredentialRef)
	if err != nil || i.connection.Metadata.Scope != scope || ref != route {
		return sourcecredential.Material{}, errors.New("route mismatch")
	}
	return sourcecredential.NewMaterial(sourcecredential.PurposeGitLabAPI, []byte(sampleToken), nil)
}

func fixture(t *testing.T, handler http.HandlerFunc) (*Observer, devops.SourceConnection) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("PRIVATE-TOKEN") != sampleToken || r.Header.Get("Authorization") != "" || strings.Contains(r.RequestURI, sampleToken) {
			t.Error("invalid project read")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "gitlab-source", Name: "gitlab-source", Spec: devops.SourceConnectionSpec{AdapterID: devops.GitLabAdapterID, EndpointOrigin: srv.URL, FetchCredentialRef: "project-api"}}, devops.ResourceScope{TenantID: "tenant-one"}, time.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	i := &identity{c, x509.NewCertPool()}
	i.roots.AddCert(srv.Certificate())
	o, err := NewObserver(i, trust{i})
	if err != nil {
		t.Fatal(err)
	}
	return o, c
}

func bind(t *testing.T, c devops.SourceConnection, spec devops.RepositoryBindingSpec) devops.RepositoryBinding {
	t.Helper()
	project := devops.DevOpsProject{APIVersion: devops.APIVersion, Kind: "DevOpsProject", Metadata: c.Metadata}
	project.Metadata.ID = "project-test"
	b, err := domain.NewRepositoryBinding(devops.CreateRepositoryBindingRequest{ID: "binding", Name: "binding", ProjectID: project.Metadata.ID, Spec: spec}, project, c, c.Metadata.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	row    = `{"id":9007199254740993,"path_with_namespace":"acme/back/services","archived":false,"empty_repo":false,"repository_access_level":"private","default_branch":"release/stable","permissions":{"group_access":{"access_level":20}}}`
	single = "/api/v4/projects/9007199254740993"
	head   = single + "/repository/branches/release%2Fstable"
	proof  = `{"default":true,"name":"release/stable","commit":{"id":"1111111111111111111111111111111111111111"}}`
)

func candidate(c devops.SourceConnection) devops.RepositoryBindingSpec {
	return devops.RepositoryBindingSpec{SourceConnectionID: c.Metadata.ID, ExternalRepositoryID: "9007199254740993", RepositoryPath: "acme/back/services", TrustedDefaultBranch: "release/stable"}
}

func TestProjectDiscoveryConfirmationAndBinding(t *testing.T) {
	o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/api/v4/user":
			fmt.Fprint(w, `{"id":17,"state":"active"}`)
		case "/api/v4/projects":
			for key, v := range map[string]string{"membership": "true", "page": "2", "per_page": strconv.Itoa(devops.RepositoryDiscoveryPageSize), "archived": "false", "order_by": "id", "sort": "asc", "min_access_level": "20"} {
				if r.URL.Query().Get(key) != v {
					t.Errorf("bad %s", key)
				}
			}
			w.Header().Set("X-Page", "2")
			w.Header().Set("X-Next-Page", "3")
			w.Header().Set("Link", `<https://another.invalid/ignored>; rel="next"`)
			fmt.Fprint(w, `[{"id":1,"path_with_namespace":"org/blank","empty_repo":true,"archived":false},`+row+"]")
		case single:
			fmt.Fprint(w, row)
		case head:
			fmt.Fprint(w, proof)
		default:
			t.Errorf("unexpected path %s", r.URL.EscapedPath())
			w.WriteHeader(404)
		}
	})
	ctx := t.Context()
	health, err := o.ObserveSourceConnection(ctx, c)
	if err != nil || health.Health != devops.SourceConnectionReady {
		t.Fatalf("health %v %v", health, err)
	}
	page := o.ReadRepositories(ctx, c, domain.RepositoryLookup{Page: 2})
	if page.Status != domain.SourceReadable || !page.HasMore || len(page.Items) != 1 || page.Items[0] != candidate(c) {
		t.Fatalf("page %#v", page)
	}
	item := page.Items[0]
	if result := o.ReadRepositories(ctx, c, domain.RepositoryLookup{Confirm: &item}); result.Status != domain.SourceReadable || len(result.Items) != 1 || result.Items[0] != item {
		t.Fatal("confirmation")
	}
	b := bind(t, c, item)
	h, err := o.ObserveRepositoryBinding(ctx, c, b)
	if err != nil || h.Health != devops.RepositoryBindingReady {
		t.Fatal("binding health", h, err)
	}
	b.Metadata.Scope.TenantID = "tenant-other"
	if _, err = o.ObserveRepositoryBinding(ctx, c, b); err == nil {
		t.Fatal("cross-tenant binding")
	}
	for _, key := range []string{"tenant", "adapter", "connection", "credential", "origin"} {
		x := c
		switch key {
		case "tenant":
			x.Metadata.Scope.TenantID = "tenant-other"
		case "adapter":
			x.Spec.AdapterID = "other"
		case "connection":
			x.Metadata.ID = "other"
		case "credential":
			x.Spec.FetchCredentialRef = "changed"
		case "origin":
			x.Spec.EndpointOrigin = "https://unapproved.invalid"
		}
		if r := o.ReadRepositories(ctx, x, domain.RepositoryLookup{Page: 2}); r.Status == domain.SourceReadable || len(r.Items) > 0 {
			t.Fatal(key)
		}
	}
}

func TestGitLabRecheckRejectsStaleIdentityAndUnavailableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, body, branch, status string
		code                       int
	}{
		{"renamed", strings.Replace(row, "acme/", "moved/", 1), proof, domain.SourceChanged, 200},
		{"recreated", strings.Replace(row, "0993", "0994", 1), proof, domain.SourceChanged, 200},
		{"branch changed", strings.Replace(row, "release/stable", "main", 1), proof, domain.SourceChanged, 200},
		{"branch moved", row, strings.Replace(proof, "true", "false", 1), domain.SourceChanged, 200},
		{"no commit", row, "{}", domain.SourceUnavailable, 200},
		{"permissions revoked", strings.Replace(row, "level\":20", "level\":10", 1), proof, domain.SourceDenied, 200},
		{"disabled", strings.Replace(row, "private", "disabled", 1), proof, domain.SourceDenied, 200},
		{"empty", strings.Replace(row, `"empty_repo":false`, `"empty_repo":true`, 1), proof, domain.SourceDenied, 200},
		{"unknown archive", strings.Replace(row, "archived", "other", 1), proof, domain.SourceUnavailable, 200},
		{"duplicate", strings.Replace(row, "{", `{"ID":1,`, 1), proof, domain.SourceUnavailable, 200},
		{"redirect", "", "", domain.SourceUnavailable, 302},
		{"denied", "", "", domain.SourceDenied, 401},
		{"forbidden", "", "", domain.SourceDenied, 403},
		{"removed", "", "", domain.SourceChanged, 404},
		{"rate limit", "", "", domain.SourceThrottled, 429},
		{"outage", "", "", domain.SourceUnavailable, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.EscapedPath() {
				case single:
					if tc.code == 302 {
						w.Header().Set("Location", "/elsewhere")
					}
					w.WriteHeader(tc.code)
					fmt.Fprint(w, tc.body)
				case head:
					fmt.Fprint(w, tc.branch)
				default:
					t.Error("unexpected request")
					w.WriteHeader(500)
				}
			})
			x := candidate(c)
			r := o.ReadRepositories(t.Context(), c, domain.RepositoryLookup{Confirm: &x})
			if r.Status != tc.status || len(r.Items) != 0 || r.HasMore {
				t.Fatalf("recheck %#v", r)
			}
			if h, err := o.ObserveRepositoryBinding(t.Context(), c, bind(t, c, x)); err != nil || h.Health != devops.RepositoryBindingUnavailable {
				t.Fatal(h, err)
			}
		})
	}
}

func TestGitLabRejectsInvalidPages(t *testing.T) {
	for _, tc := range []struct{ next, body string }{
		{"4", "[" + row + "]"}, {"2", "[]"}, {"", "null"}, {"", "[" + row + "," + row + "]"}, {"", strings.Repeat(" ", 512*1024) + "[]"},
	} {
		o, c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.EscapedPath() == head {
				fmt.Fprint(w, proof)
				return
			}
			w.Header().Set("X-Next-Page", tc.next)
			fmt.Fprint(w, tc.body)
		})
		r := o.ReadRepositories(t.Context(), c, domain.RepositoryLookup{Page: 1})
		if r.Status != domain.SourceUnavailable || r.HasMore || len(r.Items) != 0 {
			t.Fatal("invalid page accepted")
		}
	}
}
