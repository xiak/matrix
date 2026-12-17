package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

// For the combined process, call the same authorized handlers in-process.
// The standalone managed worker/API installation has one fixed PaaS peer.
var peer = &http.Client{Transport: &http.Transport{MaxConnsPerHost: 8}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type response struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *response) Header() http.Header  { return r.header }
func (r *response) WriteHeader(code int) { r.code = code }
func (r *response) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	if r.body.Len()+len(b) > 4<<20 {
		r.code = 502
		return 0, io.ErrShortWrite
	}
	return r.body.Write(b)
}

func (c *Current) get(ctx context.Context, path string, out any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://paas-api:8080/v1/"+path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", c.credential)
	req.RemoteAddr = c.remote
	if c.Hosting != nil {
		w := &response{header: http.Header{}}
		c.Hosting.ServeHTTP(w, req)
		return w.code == 200 && json.Unmarshal(w.body.Bytes(), out) == nil
	}
	res, err := peer.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	return res.StatusCode == 200 && err == nil && len(b) <= 4<<20 && json.Unmarshal(b, out) == nil
}

func (c *Current) CanBindDeployment(ctx context.Context, id string) bool {
	var who struct{ Account, Subject, Type string }
	return domain.ID(id) && c.get(ctx, "deployments/"+id+"/binding-access", &who) &&
		who.Account == c.identity.TenantID && who.Subject == c.identity.Subject.ID && who.Type == string(c.identity.Subject.Type)
}

func (c *Current) deployment(ctx context.Context, n domain.Node) (domain.Deployment, error) {
	h := n.Hosting
	var app paas.Application
	var rev paas.ApplicationRevision
	var d paas.Deployment
	var rt paas.DeploymentRuntimeSnapshot
	account := paas.TenantID(c.identity.TenantID)
	fail := domain.Deployment{}
	if !c.get(ctx, "applications/"+h.Application, &app) || app.Metadata.Scope.TenantID != account || string(app.Metadata.ID) != h.Application ||
		!c.get(ctx, "application-revisions/"+h.Revision, &rev) || rev.Metadata.Scope.TenantID != account || string(rev.Metadata.ID) != h.Revision || rev.Spec.ApplicationID != app.Metadata.ID ||
		!c.get(ctx, "deployments/"+h.Deployment, &d) || d.Metadata.Scope.TenantID != account || string(d.Metadata.ID) != h.Deployment {
		return fail, domain.Unavailable
	}
	match := false
	for _, component := range rev.Spec.Components {
		if component.Artifact.Digest == n.Artifact {
			match = true
		}
	}
	if !match {
		return fail, domain.Unavailable
	}
	actual := domain.Deployment{Generation: d.Generation, Revision: string(d.Spec.ApplicationRevisionID), Phase: string(d.Status.Phase), Health: "UNKNOWN"}
	if d.Spec.ApplicationRevisionID != rev.Metadata.ID {
		var current paas.ApplicationRevision
		if !c.get(ctx, "application-revisions/"+actual.Revision, &current) || current.Metadata.Scope.TenantID != account || current.Spec.ApplicationID != app.Metadata.ID || current.Metadata.ID != d.Spec.ApplicationRevisionID {
			return fail, domain.Unavailable
		}
	}
	if !c.get(ctx, "deployments/"+h.Deployment+"/runtime", &rt) || rt.Scope.TenantID != account {
		return fail, domain.Unavailable
	}
	rt = rt.Snapshot(time.Now())
	if d.Status.Phase == paas.DeploymentReady && d.Status.ObservedGeneration == d.Generation && rt.State == paas.MeasurementAvailable && rt.Value != nil {
		v := rt.Value.Observation
		if v.DeploymentID != d.Metadata.ID || v.Generation != d.Generation || v.ApplicationRevisionID != d.Spec.ApplicationRevisionID || len(v.Instances) == 0 {
			return actual, nil
		}
		actual.ObservedAt = &v.ObservedAt
		actual.Health = "HEALTHY"
		for _, i := range v.Instances {
			if i.Health != paas.DeploymentInstanceHealthHealthy {
				actual.Health = "UNHEALTHY"
			}
		}
	}
	return actual, nil
}
