package locallogstash

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	compose "github.com/xiak/matrix/app/adapter/apphosting/compose"
	localcontainer "github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
)

// The input's HTTP response does not imply that the output can write.
// Only a newly generated probe at the exact destination establishes readiness.
func (p *provider) probe(ctx context.Context, r adapterv1.ProvisionRequest, project string) error {
	dir := filepath.Join(p.config.Root, project)
	observed, err := p.config.Runtime.Observe(ctx, compose.RuntimeProject{Name: project, Directory: dir, EffectDocument: filepath.Join(dir, "compose.json"), ObservationDocument: filepath.Join(dir, "observe.json"), TimeoutSeconds: 120})
	if err != nil || len(observed) != 3 {
		return errBinding
	}
	var id string
	for _, c := range observed {
		if c.Service == "logstash" && c.Project == project && !c.OneOff && c.Health == "healthy" && c.State == "running" && c.PublishedPorts == 0 {
			for key, v := range ownershipLabels(r) {
				if c.Labels[key] != v {
					return errBinding
				}
			}
			id = c.ID
		}
	}
	if id == "" {
		return errBinding
	}
	target, err := p.target(ctx, r.TenantID, r.Elasticsearch)
	if err != nil {
		return errBinding
	}
	defer target.Close()
	password, err := localcontainer.ReadProtectedSecret(filepath.Join(dir, "logstash-secret"))
	if err != nil {
		return errBinding
	}
	defer clear(password)
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errBinding
	}
	doc := hex.EncodeToString(nonce[:])
	auth := append([]byte("matrix:"), password...)
	defer clear(auth)
	http := p.config.Runtime.(compose.ContainerHTTP)
	code, body, err := http.RequestContainerHTTP(ctx, compose.ContainerHTTPRequest{ContainerID: id, Port: 8080, Method: "POST", Path: "/",
		Authorization: "Basic " + base64.StdEncoding.EncodeToString(auth), JSON: []byte(fmt.Sprintf(`{"documentId":%q,"record":{"probe":%q}}`, doc, doc))})
	clear(body)
	if err != nil || code < 200 || code >= 300 {
		return errBinding
	}
	path := "/" + Index(r.TenantID, r.InstallationID) + "/_doc/" + doc
	wait, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for {
		code, body, err = target.Request(wait, "GET", path, "", nil)
		if err != nil {
			return errBinding
		}
		if code == 200 {
			var evidence struct {
				Source struct {
					Submission struct {
						DocumentID string
						Record     struct{ Probe string }
					}
				} `json:"_source"`
			}
			if json.Unmarshal(body, &evidence) != nil || evidence.Source.Submission.DocumentID != doc || evidence.Source.Submission.Record.Probe != doc {
				return errBinding
			}
			code, _, err = target.Request(ctx, "DELETE", path+"?refresh=true", "", nil)
			if err != nil || code != 200 {
				return errBinding
			}
			return nil
		}
		if code != 404 {
			return errBinding
		}
		select {
		case <-wait.Done():
			return errBinding
		case <-time.After(time.Second):
		}
	}
}
