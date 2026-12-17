package locallogstash

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	compose "github.com/xiak/matrix/app/adapter/apphosting/compose"
	localcontainer "github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	localelasticsearch "github.com/xiak/matrix/app/adapter/managedservice/localelasticsearch"
)

const (
	relay          = "logstash-elasticsearch-endpoint"
	searchRevision = "http-json-elasticsearch-v1"
	writerSecret   = "logstash-writer"
)

var errBinding = errors.New("managed Logstash output binding unavailable")

type provider struct {
	config           Config
	files, connected *localcontainer.Provisioner
}

func (p *provider) Ready(ctx context.Context) error { return p.files.Ready(ctx) }

func (p *provider) Ensure(ctx context.Context, r adapterv1.ProvisionRequest) (adapterv1.ProvisionResult, error) {
	if adapterv1.ValidateProvisionRequest(r) != nil || validateRequest(r) != nil {
		return adapterv1.ProvisionResult{}, errBinding
	}
	if r.Elasticsearch != nil && p.connected == nil {
		return adapterv1.ProvisionResult{}, errBinding
	}
	project := localcontainer.ProjectName(r.TenantID, r.InstallationID)
	lock, err := compose.AcquireProjectLock(ctx, filepath.Dir(p.config.Root), project)
	if err != nil {
		return adapterv1.ProvisionResult{}, errBinding
	}
	defer lock.Close()
	dir := filepath.Join(p.config.Root, project)
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		if err != nil || localcontainer.ProtectedDirectory(dir) != nil {
			return adapterv1.ProvisionResult{}, errBinding
		}
		state, err := localcontainer.ReadPrivate(filepath.Join(dir, "product-configuration.json"), 0o600, 65536)
		var binding struct{ Revision string }
		if !errors.Is(err, os.ErrNotExist) && (err != nil || json.Unmarshal(state, &binding) != nil ||
			(r.Elasticsearch != nil && binding.Revision != searchRevision) || (r.Elasticsearch == nil && binding.Revision != ConfigurationRevision)) {
			return adapterv1.ProvisionResult{}, errBinding
		}
	}
	if r.Elasticsearch == nil {
		return p.files.Ensure(ctx, r)
	}
	result, err := p.connected.Ensure(ctx, r)
	if err != nil {
		return adapterv1.ProvisionResult{}, err
	}
	if err := p.probe(ctx, r, project); err != nil {
		return adapterv1.ProvisionResult{}, err
	}
	return result, nil
}

func (p *provider) Delete(ctx context.Context, r adapterv1.DeprovisionRequest) error {
	if adapterv1.ValidateDeprovisionRequest(r) != nil || validateDeletion(r) != nil {
		return errBinding
	}
	project := localcontainer.ProjectName(r.TenantID, r.InstallationID)
	dir := filepath.Join(p.config.Root, project)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lock, err := compose.AcquireProjectLock(ctx, filepath.Dir(p.config.Root), project)
	if err != nil {
		return errBinding
	}
	defer lock.Close()
	if localcontainer.ProtectedDirectory(dir) != nil {
		return errBinding
	}
	content, err := localcontainer.ReadPrivate(filepath.Join(dir, "product-configuration.json"), 0o600, 65536)
	var record struct {
		Revision, ImageID string
		Request           adapterv1.ProvisionRequest
	}
	if err != nil || json.Unmarshal(content, &record) != nil || record.Request.TenantID != r.TenantID || record.Request.InstallationID != r.InstallationID ||
		record.Request.RegionID != r.RegionID || record.Request.OfferingID != r.OfferingID || record.Request.EngineVersion != r.EngineVersion {
		return errBinding
	}
	if r.Elasticsearch == nil && record.Request.Elasticsearch == nil && record.Revision == ConfigurationRevision {
		return p.files.Delete(ctx, r)
	}
	if p.connected == nil || r.Elasticsearch == nil || record.Request.Elasticsearch == nil || record.Revision != searchRevision || *record.Request.Elasticsearch != *r.Elasticsearch {
		return errBinding
	}
	return p.connected.Delete(ctx, r)
}

// Index is fixed by the provider and cannot be overridden by a producer.
func Index(tenant, installation string) string {
	return localcontainer.ProjectName(tenant, installation) + "-events"
}
func writerName(secret []byte) string {
	digest := sha256.Sum256(secret)
	return "matrix-output-" + hex.EncodeToString(digest[:16])
}

func searchPipeline(project string, input, writer []byte) []byte {
	return []byte(fmt.Sprintf(`input {
 http {
  host => "0.0.0.0" port => 8080 user => "matrix" password => %q
  additional_codecs => {} codec => json { target => "[submission]" }
 }
}
filter {
 if [submission][documentId] !~ /^[0-9a-f]{64}$/ or ![submission][record] { drop {} }
 mutate { remove_field => ["headers","host"] }
}
output {
 elasticsearch {
  hosts => ["http://%s:13306"] user => %q password => %q
  index => "%s-events" document_id => "%%{[submission][documentId]}" action => "create"
  data_stream => false ilm_enabled => false manage_template => false
 }
}
`, input, relay, writerName(writer), writer, project))
}

func (p *provider) target(ctx context.Context, tenant string, dep *adapterv1.ElasticsearchDependency) (localelasticsearch.Target, error) {
	return localelasticsearch.Resolve(ctx, p.config.Runtime, p.config.ElasticsearchRoot, p.config.ElasticsearchImageID, tenant, dep)
}

func (p *provider) connect(ctx context.Context, input localcontainer.DocumentInput) error {
	req := input.Request
	target, err := p.target(ctx, req.TenantID, req.Elasticsearch)
	if err != nil {
		return err
	}
	defer target.Close()
	secret, err := localcontainer.ReadProtectedSecret(input.CredentialPaths[writerSecret])
	if err != nil {
		return err
	}
	defer clear(secret)
	name := writerName(secret)
	index := Index(req.TenantID, req.InstallationID)
	// The index is retained on disconnect. An existing foreign index or alias
	// must not become the target of an automatically granted write role.
	status, body, err := target.Request(ctx, "GET", "/"+index+"/_mapping", "", nil)
	defer clear(body)
	if err != nil {
		return errBinding
	}
	switch status {
	case 404:
		mapping := []byte(fmt.Sprintf(`{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"dynamic":false,"_meta":{"owner":%q},"properties":{"submission":{"properties":{"documentId":{"type":"keyword"},"record":{"type":"flattened"}}}}}}`, name))
		code, result, err := target.Request(ctx, "PUT", "/"+index, "", mapping)
		defer clear(result)
		if err != nil || code != 200 {
			return errBinding
		}
	case 200:
		var existing map[string]struct {
			Mappings struct {
				Meta struct{ Owner string } `json:"_meta"`
			}
		}
		if json.Unmarshal(body, &existing) != nil || len(existing) != 1 || existing[index].Mappings.Meta.Owner != name {
			return errBinding
		}
	default:
		return errBinding
	}
	// Persist the grant intent before the first security mutation. If target
	// discovery or validation failed earlier, there is nothing to revoke.
	if err := localcontainer.WriteImmutable(filepath.Join(filepath.Dir(input.DataDirectory), "output-grant"), []byte(name), 0o600); err != nil {
		return errBinding
	}
	// The random, persisted writer identity is independent of the HTTP ingress.
	// It can append to one pre-created index, never read or replace a document.
	for _, op := range []struct{ path, document string }{
		{"role", fmt.Sprintf(`{"cluster":["monitor"],"indices":[{"names":[%q],"privileges":["create_doc"]}]}`, index)},
		{"user", fmt.Sprintf(`{"password":%q,"roles":[%q]}`, secret, name)},
	} {
		status, body, err := target.Request(ctx, "PUT", "/_security/"+op.path+"/"+name, "", []byte(op.document))
		clear(body)
		if err != nil || status != 200 {
			return errBinding
		}
	}
	return nil
}

func (p *provider) disconnect(ctx context.Context, r adapterv1.DeprovisionRequest, dir string) error {
	intent, err := localcontainer.ReadPrivate(filepath.Join(dir, "output-grant"), 0o600, 128)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errBinding
	}
	secret, err := localcontainer.ReadProtectedSecret(filepath.Join(dir, writerSecret))
	if err != nil {
		return errBinding
	}
	defer clear(secret)
	if string(intent) != writerName(secret) {
		return errBinding
	}
	target, err := p.target(ctx, r.TenantID, r.Elasticsearch)
	if err != nil {
		return errBinding
	}
	defer target.Close()
	for _, kind := range []string{"user", "role"} {
		code, body, err := target.Request(ctx, "DELETE", "/_security/"+kind+"/"+writerName(secret), "", nil)
		clear(body)
		if err != nil || (code != 200 && code != 404) {
			return errBinding
		}
	}
	return nil
}
