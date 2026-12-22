package compose

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	paas "github.com/xiak/matrix/api/paas/v1"
)

var errAvailability = errors.New("verified application artifact unavailable")
var hostedLocator = regexp.MustCompile(`^matrix-oci/([a-f0-9]{64})/(team/[a-z0-9]+(?:[._-][a-z0-9]+)*)/(artifact-[a-f0-9]{64})/([a-f0-9]{40})$`)

const (
	ociManifest = "application/vnd.oci.image.manifest.v1+json"
	ociConfig   = "application/vnd.oci.image.config.v1+json"
	ociLayer    = "application/vnd.oci.image.layer.v1.tar"
)

// This grant is provisioned only by the installation operator on the selected
// execution target, outside all workload secret/configuration bindings.
type registryGrant struct {
	Tenant      paas.TenantID   `json:"tenant"`
	Deployment  paas.ResourceID `json:"deployment"`
	Application paas.ResourceID `json:"application"`
	Component   string          `json:"component"`
	Repository  string          `json:"repository"`
	Certificate string          `json:"certificate"`
	Reader      string          `json:"reader"`
}

func (g registryGrant) permits(req paas.DeploymentExecutionRequest, component, repository, pin string) bool {
	return g.Tenant == req.Command.Scope.TenantID && g.Deployment == req.Generation.DeploymentID &&
		g.Application == req.ApplicationRevision.Spec.ApplicationID && g.Component == component && g.Repository == repository &&
		len(g.Reader) >= 32 && len(g.Reader) <= 128 && !strings.ContainsAny(g.Reader, "\r\n") &&
		imageDigest([]byte(g.Certificate)) == "sha256:"+pin
}

type admittedImages struct {
	ArtifactResolver
	loaded map[paas.ArtifactRef]string
}

func (a admittedImages) ResolveVerifiedImage(ctx context.Context, ref paas.ArtifactRef) (VerifiedImage, error) {
	if id, ok := a.loaded[ref]; ok {
		return VerifiedImage{ArtifactDigest: ref.Digest, LocalReference: id}, nil
	}
	return a.ArtifactResolver.ResolveVerifiedImage(ctx, ref)
}

// Availability is a precondition of compilation. The compiler and Compose
// still receive only immutable local image identities with pull disabled.
func (e *Executor) compile(ctx context.Context, req paas.DeploymentExecutionRequest) (ExecutionPlan, error) {
	if !e.hostedRegistry {
		return e.compiler.Compile(ctx, req)
	}
	if paas.ValidateDeploymentExecutionRequest(req) != nil {
		return ExecutionPlan{}, errAvailability
	}
	artifacts := admittedImages{e.compiler.artifacts, make(map[paas.ArtifactRef]string)}
	for _, c := range req.ApplicationRevision.Spec.Components {
		ref := c.Artifact
		if !strings.HasPrefix(ref.Locator, "matrix-oci/") {
			continue
		}
		fields := hostedLocator.FindStringSubmatch(ref.Locator)
		if fields == nil || ref.Kind != paas.ArtifactOCIImage || paas.ValidateDigest("manifest", ref.Digest) != nil {
			return ExecutionPlan{}, errAvailability
		}
		scope := string(req.Command.Scope.TenantID) + "\n" + string(req.ApplicationRevision.Spec.ApplicationID) + "\n" + string(req.Generation.DeploymentID) + "\n" + c.Name + "\n" + fields[2]
		target, err := safeJoin(e.root, "registry-grants", fields[1]+"-"+imageDigest([]byte(scope))[7:]+".json")
		if err != nil {
			return ExecutionPlan{}, errAvailability
		}
		data, err := readManagedFile(e.root, target, 16384)
		// Existing installations have a single pin-scoped grant. An invalid
		// scoped file must never cause a fallback to another credential.
		if errors.Is(err, os.ErrNotExist) {
			target, err = safeJoin(e.root, "registry-grants", fields[1]+".json")
			if err != nil {
				return ExecutionPlan{}, errAvailability
			}
			data, err = readManagedFile(e.root, target, 16384)
		}
		if err != nil {
			return ExecutionPlan{}, errAvailability
		}
		var g registryGrant
		err = decodeStrictJSON(data, &g)
		wipe(data)
		if err != nil || !g.permits(req, c.Name, fields[2], fields[1]) {
			return ExecutionPlan{}, errAvailability
		}
		id, err := g.ensure(ctx, ref, fields[1], fields[3], fields[4])
		if err != nil {
			return ExecutionPlan{}, errAvailability
		}
		artifacts.loaded[ref] = id
	}
	return (&Compiler{artifacts: artifacts}).Compile(ctx, req)
}

func imageDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int    `json:"size"`
}
type imageManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

func (g registryGrant) ensure(ctx context.Context, ref paas.ArtifactRef, pin, id, commit string) (string, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(g.Certificate)) {
		return "", errAvailability
	}
	// The operator grants a fixed private DNS alias. The locator is never dialed.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"}, ResponseHeaderTimeout: 10 * time.Second, DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(kind, digest string, limit int) ([]byte, error) {
		if paas.ValidateDigest("digest", digest) != nil || limit <= 0 || limit > 34<<20 {
			return nil, errAvailability
		}
		url := "https://mx-oci-" + pin[:32] + ":13306/v2/" + g.Repository + "/" + kind + "/" + digest
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, errAvailability
		}
		req.SetBasicAuth("matrix_reader", g.Reader)
		if kind == "manifests" {
			req.Header.Set("Accept", ociManifest)
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, errAvailability
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, errAvailability
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
		if err != nil || len(raw) > limit || imageDigest(raw) != digest {
			return nil, errAvailability
		}
		return raw, nil
	}
	body, err := read("manifests", ref.Digest, 16384)
	var manifest imageManifest
	if err != nil || decodeStrictJSON(body, &manifest) != nil || manifest.SchemaVersion != 2 || manifest.MediaType != ociManifest ||
		manifest.Config.MediaType != ociConfig || manifest.Config.Size > 16384 || len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != ociLayer {
		return "", errAvailability
	}
	cfg, err := read("blobs", manifest.Config.Digest, manifest.Config.Size)
	if err != nil || len(cfg) != manifest.Config.Size || !matchesProfile(cfg, manifest.Layers[0].Digest, id, commit) {
		return "", errAvailability
	}
	l := manifest.Layers[0]
	layer, err := read("blobs", l.Digest, l.Size)
	if err != nil || len(layer) != l.Size || !validExecutableLayer(layer) {
		return "", errAvailability
	}
	return loadVerifiedImage(ctx, cfg, layer, l.Digest, id)
}

func matchesProfile(cfg []byte, layer, id, commit string) bool {
	// Exact canonical config excludes commands, volumes, environment, extra
	// entry points and implicit health checks from the untrusted image.
	expected, err := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{
		"User": "65532:65532", "Entrypoint": []string{"/app"}, "Labels": map[string]string{"org.opencontainers.image.revision": commit, "com.xiak.matrix.artifact": id}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{layer}}})
	return err == nil && bytes.Equal(cfg, expected)
}

func validExecutableLayer(layer []byte) bool {
	data := bytes.NewReader(layer)
	reader := tar.NewReader(data)
	f, err := reader.Next()
	if err != nil || f.Name != "app" || f.Format != tar.FormatUSTAR || f.Typeflag != tar.TypeReg || f.Size < 1 || f.Size > 32<<20 ||
		f.Mode != 0555 || f.Linkname != "" || f.Uid != 0 || f.Gid != 0 {
		return false
	}
	if n, err := io.Copy(io.Discard, reader); err != nil || n != f.Size {
		return false
	}
	_, err = reader.Next()
	return errors.Is(err, io.EOF) && data.Len() == 0
}

func loadVerifiedImage(ctx context.Context, cfg, layer []byte, diffID, artifact string) (string, error) {
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"manifest.json", []byte(`[{"Config":"config.json","RepoTags":[],"Layers":["layer.tar"]}]`)}, {"config.json", cfg}, {"layer.tar", layer},
	} {
		if w.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.data)), Typeflag: tar.TypeReg, Mode: 0600}) != nil {
			return "", errAvailability
		}
		if _, err := w.Write(f.data); err != nil {
			return "", errAvailability
		}
	}
	if w.Close() != nil {
		return "", errAvailability
	}
	var out boundedBuffer
	out.maximum = 2048
	if _, err := runDockerInput(ctx, &archive, &out, "image", "load"); err != nil || out.exceeded {
		return "", errAvailability
	}
	loaded := strings.TrimPrefix(strings.TrimSpace(out.String()), "Loaded image ID: ")
	if paas.ValidateDigest("image", loaded) != nil {
		return "", errAvailability
	}
	var inspected boundedBuffer
	inspected.maximum = 2048
	_, err := runDocker(ctx, &inspected, "image", "inspect", "--format", `{{.Id}}|{{.Os}}|{{.Architecture}}|{{json .RootFS.Layers}}|{{.Config.User}}|{{json .Config.Entrypoint}}|{{index .Config.Labels "com.xiak.matrix.artifact"}}`, loaded)
	expected := loaded + `|linux|amd64|["` + diffID + `"]|65532:65532|["/app"]|` + artifact
	if err != nil || inspected.exceeded || strings.TrimSpace(inspected.String()) != expected {
		return "", errAvailability
	}
	return loaded, nil
}
