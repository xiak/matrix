package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	installationrelease "github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

type fakeEffects struct {
	platformOnly    bool
	verifiedImports []installationrelease.ProductID
	baseMismatch    bool
	baseMissing     bool
	baseForeign     bool
	binaries        map[string]struct{}
	images          map[string]ImageMetadata
	dockerfiles     map[string]string
	saved           map[string]ImageMetadata
	removed         map[string]struct{}
	paasImageID     string
}

type authenticRunnerEffects struct {
	*fakeEffects
	local *LocalEffects
}

func (effects *authenticRunnerEffects) InspectImage(ctx context.Context, reference string) (ImageMetadata, error) {
	if reference == RunnerToolchainReference {
		return effects.local.InspectImage(ctx, reference)
	}
	return effects.fakeEffects.InspectImage(ctx, reference)
}

func (effects *authenticRunnerEffects) SaveImage(
	ctx context.Context,
	imageID string,
	output string,
) (ImageMetadata, error) {
	if imageID == RunnerToolchainSourceID || imageID == RunnerToolchainArchiveConfigID {
		return effects.local.SaveImage(ctx, imageID, output)
	}
	return effects.fakeEffects.SaveImage(ctx, imageID, output)
}

func (effects *authenticRunnerEffects) StageRunnerSandbox(
	ctx context.Context,
	source string,
	output string,
) (RunnerSandboxMetadata, error) {
	return effects.local.StageRunnerSandbox(ctx, source, output)
}

func newFakeEffects() *fakeEffects {
	return &fakeEffects{
		binaries: make(map[string]struct{}), images: make(map[string]ImageMetadata),
		dockerfiles: make(map[string]string), saved: make(map[string]ImageMetadata),
		removed: make(map[string]struct{}),
	}
}

func (fake *fakeEffects) BuildBinaries(_ context.Context, _ string, specs []binarySpecification, output string) error {
	for _, spec := range specs {
		fake.binaries[spec.target] = struct{}{}
		if err := os.WriteFile(filepath.Join(output, spec.name), []byte("linux-amd64:"+spec.target), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (fake *fakeEffects) InspectImage(_ context.Context, reference string) (ImageMetadata, error) {
	if fake.platformOnly && reference != APISIXBasePinnedReference && reference != AlpineBasePinnedReference &&
		reference != PostgresPinnedReference && !strings.HasPrefix(reference, "matrix-release-build/") {
		return ImageMetadata{}, os.ErrNotExist
	}
	switch reference {
	case APISIXBasePinnedReference:
		return fake.baseImage("apache/apisix", APISIXBaseManifestDigest), nil
	case AlpineBasePinnedReference:
		return fake.baseImage("alpine", AlpineBaseManifestDigest), nil
	case DockerBasePinnedReference:
		return fake.baseImage("docker", DockerBaseManifestDigest), nil
	case PostgresPinnedReference:
		return fake.baseImage("postgres", PostgresManifestDigest), nil
	case MySQLPinnedReference:
		return fake.baseImage("mysql", MySQLManifestDigest), nil
	case ElasticsearchPinnedReference:
		return fake.baseImage("docker.elastic.co/elasticsearch/elasticsearch", ElasticsearchManifestDigest), nil
	case LogstashPinnedReference:
		return fake.baseImage("docker.elastic.co/logstash/logstash", LogstashManifestDigest), nil
	case KibanaPinnedReference:
		return fake.baseImage("docker.elastic.co/kibana/kibana", KibanaManifestDigest), nil
	case RedisPinnedReference:
		return fake.baseImage("redis", RedisManifestDigest), nil
	case RabbitMQPinnedReference:
		return fake.baseImage("rabbitmq", RabbitMQManifestDigest), nil
	case KeycloakPinnedReference:
		return fake.baseImage("quay.io/keycloak/keycloak", KeycloakManifestDigest), nil
	case GiteaPinnedReference:
		return fake.baseImage("docker.gitea.com/gitea", GiteaManifestDigest), nil
	case ZotPinnedReference:
		return fake.baseImage("ghcr.io/project-zot/zot", ZotManifestDigest), nil
	case RunnerToolchainReference:
		image := fake.baseImage("golang", RunnerToolchainSourceID)
		image.ID = RunnerToolchainSourceID
		return image, nil
	default:
		return fake.images[reference], nil
	}
}

func (fake *fakeEffects) baseImage(repository, manifestDigest string) ImageMetadata {
	digests := []string{repository + "@" + manifestDigest}
	if fake.baseMismatch {
		digests = []string{repository + "@" + testDigest("wrong-"+repository)}
	}
	if fake.baseMissing {
		digests = nil
	}
	if fake.baseForeign {
		digests = []string{"foreign.example/" + repository + "@" + manifestDigest}
	}
	return ImageMetadata{
		ID: testDigest("config:" + repository), RepositoryDigests: digests,
		OS: "linux", Architecture: "amd64",
	}
}

func (fake *fakeEffects) BuildImage(_ context.Context, contextRoot, tag string) error {
	component := strings.Split(strings.TrimPrefix(tag, "matrix-release-build/"), ":")[0]
	content, err := os.ReadFile(filepath.Join(contextRoot, "Dockerfile"))
	if err != nil {
		return err
	}
	fake.dockerfiles[component] = string(content)
	metadata := ImageMetadata{ID: testDigest("image:" + component), OS: "linux", Architecture: "amd64"}
	fake.images[tag] = metadata
	if component == "paas" {
		fake.paasImageID = metadata.ID
	}
	return nil
}

func (fake *fakeEffects) SaveImage(_ context.Context, imageID, output string) (ImageMetadata, error) {
	identity := ImageMetadata{
		ID: testDigest("load:" + imageID), ArchiveSourceDigest: testDigest("archive:" + imageID), OS: "linux", Architecture: "amd64",
	}
	if imageID == RunnerToolchainSourceID || imageID == RunnerToolchainArchiveConfigID {
		identity.ID = RunnerToolchainArchiveConfigID
	}
	fake.saved[imageID] = identity
	return identity, os.WriteFile(output, []byte("docker-archive:"+imageID), 0o600)
}

func (fake *fakeEffects) StageRunnerSandbox(
	_ context.Context,
	_ string,
	output string,
) (RunnerSandboxMetadata, error) {
	content := []byte("fixed-gvisor-test-archive")
	return RunnerSandboxMetadata{SHA256: RunnerGVisorSHA256, Size: uint64(len(content))},
		os.WriteFile(output, content, 0o600)
}

func (fake *fakeEffects) VerifyServiceArchives(root string, manifest installationrelease.Manifest) error {
	for _, image := range manifest.Images {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(image.ArchivePath))); err != nil {
			return err
		}
	}
	fake.verifiedImports = append(fake.verifiedImports, manifest.Products[0].ID)
	return nil
}

func (fake *fakeEffects) VerifyPaaSCLI(_ context.Context, imageID string) error {
	if imageID == "" || imageID != fake.paasImageID {
		return os.ErrInvalid
	}
	return nil
}

func (fake *fakeEffects) RemoveBuildTag(_ context.Context, tag string) error {
	fake.removed[tag] = struct{}{}
	return nil
}

func TestRunnerToolchainAssemblyUsesAuthenticatedDockerStoreIdentity(t *testing.T) {
	for _, identity := range []string{RunnerToolchainSourceID, RunnerToolchainArchiveConfigID, testDigest("foreign-store-image")} {
		t.Run(strings.TrimPrefix(identity, "sha256:")[:12], func(t *testing.T) {
			base := t.TempDir()
			for _, relative := range []string{"runner/linux-amd64/bin", "runner/linux-amd64/images", "runner/linux-amd64/runtime"} {
				if err := os.MkdirAll(filepath.Join(base, relative), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			runner := filepath.Join(base, "private-runner-source")
			if err := os.WriteFile(runner, []byte("runner"), 0o700); err != nil {
				t.Fatal(err)
			}
			var progress bytes.Buffer
			effects := newFakeEffects()
			err := stageRunnerPayloads(context.Background(), Config{GVisorArchive: filepath.Join(base, "private-sandbox"), Progress: &progress},
				effects, base, map[string]string{"matrix-devops-runner": runner},
				ImageMetadata{ID: identity, OS: "linux", Architecture: "amd64"})
			if identity == testDigest("foreign-store-image") {
				if err == nil || len(effects.saved) != 0 {
					t.Fatal("foreign store identity reached release effects")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if image, found := effects.saved[identity]; !found || image.ID != RunnerToolchainArchiveConfigID || len(effects.saved) != 1 {
				t.Fatal("release assembly did not save the authenticated local identity")
			}
			if !strings.Contains(progress.String(), "save-runner-toolchain") || strings.Contains(progress.String(), base) ||
				strings.Contains(progress.String(), "private-runner-source") || strings.Contains(progress.String(), "private-sandbox") {
				t.Fatal("release diagnostics omitted the stage or disclosed private inputs")
			}
		})
	}
}

func TestIndependentServiceSigningAndComposition(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Kind: installationrelease.ServiceManifestKind, RepositoryRoot: root, Version: "v1.2.3", BuildID: "supplier-test",
		SourceCommit: strings.Repeat("b", 40), CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
		Signer: SigningMaterial{KeyID: "xiak-supplier-2026", PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x21}, ed25519.SeedSize))}}
	inputs := map[installationrelease.ProductID]ServiceInput{}
	expected := map[installationrelease.ProductID]string{}
	ids := []installationrelease.ProductID{installationrelease.ProductApplicationPaaS, installationrelease.ProductDevOps, "elasticsearch", "kibana", "logstash", "mysql", "postgresql", "rabbitmq", "redis"}
	for i, id := range ids {
		config := cfg
		config.ServiceID = id
		config.Output = filepath.Join(root, string(id))
		config.Signer.PrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		if id == installationrelease.ProductDevOps {
			config.GVisorArchive = filepath.Join(root, "sandbox")
		}
		fake := newFakeEffects()
		result, err := Assemble(context.Background(), config, fake)
		if err != nil {
			t.Fatalf("standalone %s: %v", id, err)
		}
		if _, found := fake.binaries["//app/service/installation/cmd/mx"]; found || len(result.Manifest.Products) != 1 {
			t.Fatalf("leaked installation code for %s", id)
		}
		if i >= 2 && (len(fake.binaries) != 0 || len(result.Manifest.Files) != 1) {
			t.Fatalf("managed bundle is not isolated: %s", id)
		}
		if i < 2 && !allowedBinaryProfile(resolveInputs(result.Manifest.Products, true).binaries) {
			t.Fatalf("invalid standalone labels: %s", id)
		}
		trust, err := installationrelease.EncodeTrustRoot(result.TrustRoot)
		if err != nil {
			t.Fatal(err)
		}
		trustFile := config.Output + ".pub"
		if err := os.WriteFile(trustFile, trust, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := installationrelease.VerifyDirectory(config.Output, trust); err == nil {
			t.Fatal("service package used as installation")
		}
		if _, err := installationrelease.VerifyInstalledDirectory(config.Output, trust); err == nil {
			t.Fatal("service package used as predecessor")
		}
		if _, err := installationrelease.VerifyServiceDirectory(config.Output, trust, ids[(i+1)%len(ids)]); err == nil {
			t.Fatal("wrong service scope accepted")
		}
		bundle, err := installationrelease.VerifyServiceDirectory(config.Output, trust, id)
		if err != nil {
			t.Fatal(err)
		}
		inputs[id] = ServiceInput{Directory: config.Output, TrustFile: trustFile}
		expected[id] = bundle.ManifestSHA256
	}
	writeTestIAMProductAuthorization(t, root)
	assembly := cfg
	assembly.Kind = installationrelease.ManifestKind
	assembly.Output = filepath.Join(root, "composition")
	assembly.ServiceInputs = inputs
	assembly.Version = "v2.0.0"
	assembly.BuildID = "installation-test"
	assembly.SourceCommit = strings.Repeat("c", 40)
	fake := newFakeEffects()
	fake.platformOnly = true
	result, err := Assemble(context.Background(), assembly, fake)
	if err != nil {
		t.Fatal(err)
	}
	m := result.Manifest
	if !slices.Equal(fake.verifiedImports, ids) || !allowedBinaryProfile(inputsFor(m.Products).binaries) || len(m.Products) != len(ids) || len(fake.saved) != 6 {
		t.Fatalf("unexpected rebuild or lost supplier: %d images %d products", len(fake.saved), len(m.Products))
	}
	for _, p := range m.Products {
		if p.Version != cfg.Version || p.Origin == nil || p.Origin.ManifestSHA256 != expected[p.ID] || p.Origin.SourceCommit != cfg.SourceCommit {
			t.Fatalf("wrong provenance for %s", p.ID)
		}
	}
	for _, component := range []string{"verification", "paas", "devops"} {
		if m.BuildIdentity(component).BuildID != cfg.BuildID {
			t.Fatalf("lost %s build identity", component)
		}
	}
	if m.BuildIdentity("postgresql").BuildID != cfg.BuildID || !slices.ContainsFunc(m.Images, func(image installationrelease.Image) bool { return image.Component == "postgresql" }) {
		t.Fatal("tenant database did not retain its isolated identity")
	}
	if m.BuildIdentity("postgres").BuildID != assembly.BuildID {
		t.Fatal("tenant PostgreSQL replaced platform database provenance")
	}
	options := topology.Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
	if _, err := topology.CompileInstalled(m, options); err != nil {
		t.Fatal(err)
	}
	assembly.Output = filepath.Join(root, "rejected")
	reject := func(name string) {
		t.Helper()
		effects := newFakeEffects()
		if _, err := Assemble(context.Background(), assembly, effects); err == nil || len(effects.saved)+len(effects.binaries) != 0 {
			t.Fatalf("%s was not rejected before effects", name)
		}
	}
	redis := inputs["redis"]
	inputs["redis"] = ServiceInput{Directory: redis.Directory, TrustFile: inputs["mysql"].TrustFile}
	reject("foreign service key")
	inputs["redis"] = inputs["mysql"]
	reject("trusted service for wrong role")
	inputs["redis"] = redis
	if err := os.WriteFile(filepath.Join(redis.Directory, "extra"), []byte("unlisted"), 0600); err != nil {
		t.Fatal(err)
	}
	reject("unlisted payload")
	if err := os.Remove(filepath.Join(redis.Directory, "extra")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(redis.Directory, "images", "redis.tar"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	reject("altered archive")
}

func TestOfflineAcceptancePullsOnlyTheSelectedImageSet(t *testing.T) {
	want := []string{APISIXBasePinnedReference, AlpineBasePinnedReference, PostgresPinnedReference}
	if !slices.Equal(AcceptanceImages("control-plane"), want) {
		t.Fatal("standalone acceptance must not pull runner or product dependencies")
	}
	selected := AcceptanceImages("redis")
	if len(selected) != len(want)+2 {
		t.Fatal("Redis acceptance included another provider or runner")
	}
	for _, pin := range append(want, DockerBasePinnedReference, RedisPinnedReference) {
		if !slices.Contains(selected, pin) {
			t.Fatalf("Redis acceptance omitted %s", pin)
		}
	}
	combined := AcceptanceImages("combined")
	for _, spec := range baseImageSpecifications {
		if spec.reference == KeycloakPinnedReference || spec.reference == GiteaPinnedReference || spec.reference == ZotPinnedReference {
			if slices.Contains(combined, spec.reference) {
				t.Fatal("default release enabled an opt-in product")
			}
			continue
		}
		if !slices.Contains(combined, spec.reference) {
			t.Fatalf("combined acceptance omitted %s", spec.reference)
		}
	}
	for id, expected := range map[string][]string{
		"redis": {RedisPinnedReference}, "postgresql": {PostgresPinnedReference},
		"gitea":            {GiteaPinnedReference},
		"keycloak":         {KeycloakPinnedReference},
		"zot":              {ZotPinnedReference},
		"APPLICATION_PAAS": {DockerBasePinnedReference}, "DEVOPS": {AlpineBasePinnedReference, RunnerToolchainReference},
	} {
		images := AcceptanceImages("service/" + id)
		slices.Sort(images)
		slices.Sort(expected)
		if !slices.Equal(images, expected) {
			t.Fatalf("wrong isolated inputs for %s: %v", id, images)
		}
	}
	for _, id := range []string{"mysql", "postgresql", "rabbitmq", "redis", "elasticsearch", "logstash", "kibana", "gitea", "keycloak", "zot"} {
		pins := append(slices.Clone(want), DockerBasePinnedReference)
		pins = append(pins, AcceptanceImages("service/"+id)...)
		if id == "kibana" {
			pins = append(pins, AcceptanceImages("service/elasticsearch")...)
		}
		slices.Sort(pins)
		if got := AcceptanceImages("dynamic/" + id); !slices.Equal(got, slices.Compact(pins)) {
			t.Fatalf("incorrect independent lifecycle inputs for %s", id)
		}
	}
	for _, id := range []string{"APPLICATION_PAAS", "DEVOPS"} {
		pins := append(AcceptanceImages("control-plane"), AcceptanceImages("service/"+id)...)
		slices.Sort(pins)
		if !slices.Equal(AcceptanceImages("dynamic/"+id), slices.Compact(pins)) {
			t.Fatalf("unrelated application images for %s", id)
		}
	}
	if AcceptanceImages("unknown") != nil || AcceptanceImages("dynamic/postgres") != nil || AcceptanceImages("service/postgres") != nil {
		t.Fatal("unrecognized input selected acceptance images")
	}
}

func TestAssembleControlPlaneWithoutTenantBuildInputs(t *testing.T) {
	root := t.TempDir()
	repository := filepath.Join(root, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := Config{
		Kind:           installationrelease.ControlPlaneManifestKind,
		RepositoryRoot: repository, Output: filepath.Join(root, "control"),
		Version: "v0.1.0", BuildID: "release-test", SourceCommit: strings.Repeat("a", 40),
		CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
		Signer:    SigningMaterial{KeyID: "xiak-release-2026", PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))},
	}
	effects := newFakeEffects()
	effects.platformOnly = true
	config.GVisorArchive = filepath.Join(root, "unexpected.tar.zstd")
	if _, err := Assemble(context.Background(), config, effects); err == nil || len(effects.binaries) > 0 {
		t.Fatal("runner input admitted for a release without DevOps")
	}
	config.GVisorArchive = ""
	result, err := Assemble(context.Background(), config, effects)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := installationrelease.EncodeTrustRoot(result.TrustRoot)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := installationrelease.VerifyDirectory(result.Output, trust)
	if err != nil {
		t.Fatal(err)
	}
	m := verified.Manifest
	if m.Kind != config.Kind || len(m.Products) != 0 || m.Database != installationrelease.ControlPlaneDatabaseProfile() ||
		len(m.Images) != 6 || len(m.Files) != 8 || len(effects.saved) != 6 || len(effects.dockerfiles) != 5 ||
		len(effects.removed) != len(effects.dockerfiles) {
		t.Fatal("unexpected signed control-plane payload or build effects")
	}
	if _, ok := effects.binaries["//app/ui/platform/cmd/matrix-control-ui"]; !ok {
		t.Fatal("control-plane release omitted the standalone UI")
	}
	for target := range effects.binaries {
		if target == "//app/ui/platform/cmd/matrix-ui" || strings.Contains(target, "/service/paas/") || strings.Contains(target, "/service/devops/") ||
			strings.HasSuffix(target, "/matrix-verification") {
			t.Fatalf("unexpected product build %q", target)
		}
	}
	if _, err := os.Stat(filepath.Join(result.Output, "runner")); !os.IsNotExist(err) {
		t.Fatal("unexpected runner payload")
	}
	file, _, err := verified.OpenVerifiedPayload(installationrelease.IAMProductAuthorizationPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	catalog, err := iamv1.DecodeProductAuthorizationReleaseCatalog(file)
	if err != nil || len(catalog.Profiles)+len(catalog.ProfileHistory)+len(catalog.ServiceRolePolicies)+len(catalog.ServiceRoleTemplates) != 0 {
		t.Fatal("control plane acquired tenant service grants", err)
	}
}

func TestAssembleProducesAuthenticatedCompleteRelease(t *testing.T) {
	base := t.TempDir()
	repository := filepath.Join(base, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestIAMProductAuthorization(t, repository)
	testProduct, testServiceRolePolicy, testServiceRoleTemplate := writeTestIAMAuthorizationProfile(t, repository)
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))
	config := Config{
		Kind:           installationrelease.ManifestKind,
		RepositoryRoot: repository, Output: filepath.Join(base, "bundle"),
		GVisorArchive: filepath.Join(base, "gvisor-x86_64.tar.zstd"),
		Version:       "v0.1.0", BuildID: "release-test", SourceCommit: strings.Repeat("a", 40),
		CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
		Signer:    SigningMaterial{KeyID: "xiak-release-2026", PrivateKey: privateKey},
		Entropy:   bytes.NewReader(make([]byte, 12)),
	}
	effects := newFakeEffects()
	result, err := Assemble(context.Background(), config, effects)
	if err != nil {
		t.Fatal(err)
	}
	trustBytes, err := installationrelease.EncodeTrustRoot(result.TrustRoot)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := installationrelease.VerifyDirectory(result.Output, trustBytes)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Manifest.Release != result.Manifest.Release ||
		verified.Manifest.TopologyDigest != result.Manifest.TopologyDigest ||
		verified.Manifest.APIVersion != installationrelease.ManifestAPIVersion ||
		verified.Manifest.Database != installationrelease.CurrentDatabaseProfile() {
		t.Fatal("published release differs from the signed result")
	}
	catalogFile, declaration, err := verified.OpenVerifiedPayload(installationrelease.IAMProductAuthorizationPath)
	if err != nil || declaration.MediaType != installationrelease.IAMProductAuthorizationMediaType {
		t.Fatal("signed release lacks the fixed IAM product authorization catalog", err)
	}
	catalog, decodeErr := iamv1.DecodeProductAuthorizationReleaseCatalog(catalogFile)
	closeErr := catalogFile.Close()
	if decodeErr != nil || closeErr != nil || len(catalog.Profiles) != 1 || catalog.Profiles[0].Product != testProduct.Product ||
		len(catalog.ServiceRolePolicies) != 1 || catalog.ServiceRolePolicies[0].Version.PolicyID != testServiceRolePolicy.Version.PolicyID ||
		len(catalog.ServiceRoleTemplates) != 1 || catalog.ServiceRoleTemplates[0].Reference() != testServiceRoleTemplate.Reference() {
		t.Fatalf("signed IAM product authorization catalog = %#v / %v / %v", catalog, decodeErr, closeErr)
	}
	if len(effects.binaries) != len(binarySpecifications) ||
		len(effects.dockerfiles) != len(inputsFor(result.Manifest.Products).recipes) ||
		len(effects.saved) != len(installationrelease.RequiredImages(result.Manifest.Products))+1 ||
		len(effects.removed) != len(inputsFor(result.Manifest.Products).recipes) {
		t.Fatalf("fixed build closure is incomplete: binaries=%d images=%d archives=%d cleanup=%d",
			len(effects.binaries), len(effects.dockerfiles), len(effects.saved), len(effects.removed))
	}
	for component, dockerfile := range effects.dockerfiles {
		if strings.Contains(dockerfile, "RUN ") || strings.Contains(dockerfile, "http://") ||
			strings.Contains(dockerfile, "https://") || !strings.Contains(dockerfile, "COPY --chmod=0555") {
			t.Fatalf("image %s escaped the fixed offline recipe", component)
		}
		rootCopy := "COPY --from=matrix-system-roots /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt\n"
		if component == "devops" || component == "iam" {
			if !strings.HasPrefix(dockerfile, "FROM "+AlpineBasePinnedReference+" AS matrix-system-roots\nFROM scratch\n") ||
				strings.Count(dockerfile, rootCopy) != 1 {
				t.Fatalf("%s image does not carry the fixed system root bundle", component)
			}
		} else if strings.Contains(dockerfile, "matrix-system-roots") || strings.Contains(dockerfile, rootCopy) {
			t.Fatalf("image %s received an unowned system root bundle", component)
		}
	}
	iamDockerfile := effects.dockerfiles["iam"]
	for _, required := range []string{
		"FROM " + AlpineBasePinnedReference + " AS matrix-system-roots",
		"FROM scratch",
		"COPY --from=matrix-system-roots /etc/ssl/cert.pem /etc/ssl/cert.pem",
		"COPY --from=matrix-system-roots /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
		"COPY --chmod=0555 matrix-iam-authentication-recovery /matrix/bin/matrix-iam-authentication-recovery",
		"COPY --chmod=0555 matrix-iam-backup-custody /matrix/bin/matrix-iam-backup-custody",
		"COPY --chmod=0555 matrix-iam-notification-dispatcher /matrix/bin/matrix-iam-notification-dispatcher",
	} {
		if !strings.Contains(iamDockerfile, required) {
			t.Fatalf("IAM image recipe lacks %q", required)
		}
	}
	if !strings.Contains(effects.dockerfiles["apisix"], "FROM "+APISIXBasePinnedReference+"\n") ||
		!strings.Contains(effects.dockerfiles["paas"], "FROM "+DockerBasePinnedReference+"\n") {
		t.Fatal("release image recipes do not pin their base manifest digests")
	}
	for _, image := range verified.Manifest.Images {
		var loadIdentity ImageMetadata
		for _, saved := range effects.saved {
			if saved.ArchiveSourceDigest == image.SourceDigest {
				loadIdentity = saved
			}
		}
		if image.ImageID != loadIdentity.ID || image.ImageID == image.SourceDigest {
			t.Fatalf("image %s did not bind both store identities from the saved archive", image.Component)
		}
		if image.Component == "postgres" && image.SourceDigest == PostgresManifestDigest {
			t.Fatal("PostgreSQL archive used the registry manifest digest as a local image identity")
		}
	}
}

func TestAssembleRejectsUntrustedBaseBeforeWritingOrBuilding(t *testing.T) {
	for _, test := range []struct {
		name    string
		prepare func(*fakeEffects)
	}{
		{"changed-digest", func(effects *fakeEffects) { effects.baseMismatch = true }},
		{"missing-digest", func(effects *fakeEffects) { effects.baseMissing = true }},
		{"foreign-repository", func(effects *fakeEffects) { effects.baseForeign = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			repository := filepath.Join(base, "repository")
			if err := os.Mkdir(repository, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repository, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			writeTestIAMProductAuthorization(t, repository)
			effects := newFakeEffects()
			test.prepare(effects)
			output := filepath.Join(base, "bundle")
			_, err := Assemble(context.Background(), Config{
				Kind:           installationrelease.ManifestKind,
				RepositoryRoot: repository, Output: output,
				Version: "v0.1.0", BuildID: "release-test", SourceCommit: strings.Repeat("a", 40),
				CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
				Signer: SigningMaterial{
					KeyID:      "xiak-release-2026",
					PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize)),
				},
			}, effects)
			if err == nil {
				t.Fatal("untrusted fixed base image was accepted")
			}
			if _, statErr := os.Lstat(output); !os.IsNotExist(statErr) {
				t.Fatal("failed base verification published a bundle")
			}
			if len(effects.binaries) != 0 || len(effects.dockerfiles) != 0 {
				t.Fatal("base mismatch started release build effects")
			}
		})
	}
}

func TestAssembleRejectsInvalidIAMProductAuthorizationCatalogBeforeBuild(t *testing.T) {
	base := t.TempDir()
	repository := filepath.Join(base, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestIAMProductAuthorization(t, repository)
	catalogPath := filepath.Join(repository, "deploy", "releasebuild", "iam-product-authorization.json")
	if err := os.WriteFile(catalogPath, []byte(`{"apiVersion":"iam.matrix.xiak.com/v1","kind":"ProductAuthorizationReleaseCatalog","profiles":null,"profileHistory":[],"serviceRolePolicies":[],"serviceRoleTemplates":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(base, "bundle")
	effects := newFakeEffects()
	_, err := Assemble(context.Background(), Config{
		Kind:           installationrelease.ManifestKind,
		RepositoryRoot: repository, Output: output,
		GVisorArchive: filepath.Join(base, "gvisor-x86_64.tar.zstd"),
		Version:       "v0.1.0", BuildID: "release-test", SourceCommit: strings.Repeat("a", 40),
		CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
		Signer: SigningMaterial{
			KeyID:      "xiak-release-2026",
			PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize)),
		},
	}, effects)
	if err == nil {
		t.Fatal("invalid IAM product authorization catalog was signed")
	}
	if _, statErr := os.Lstat(output); !os.IsNotExist(statErr) || len(effects.binaries) != 0 || len(effects.dockerfiles) != 0 {
		t.Fatal("invalid IAM product authorization catalog started release build effects")
	}
}

func writeTestIAMProductAuthorization(t *testing.T, repository string) {
	t.Helper()
	target := filepath.Join(repository, "deploy", "releasebuild", "iam-product-authorization.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte(`{"apiVersion":"iam.matrix.xiak.com/v1","kind":"ProductAuthorizationReleaseCatalog","profiles":[],"profileHistory":[],"serviceRolePolicies":[],"serviceRoleTemplates":[]}`)
	if err := os.WriteFile(target, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTestIAMAuthorizationProfile(t *testing.T, repository string) (iamv1.AuthorizationProfile, iamv1.ProductServiceRolePolicy, iamv1.ServiceRoleTemplate) {
	t.Helper()
	profile := iamv1.AuthorizationProfile{
		APIVersion: iamv1.APIVersion, Kind: "AuthorizationProfile", Product: "catalog", Revision: 1, CallingService: iamv1.ServicePaaS,
		Actions: []iamv1.AuthorizationProfileAction{
			{Action: "catalog.item.read", ResourceKind: "CATALOG_ITEM", Scope: iamv1.AuthorityScopeTenant,
				ResourceShapes: []iamv1.AuthorizationResourceShape{{Mode: iamv1.AuthorizationResourceInstance}},
				SubjectTypes:   []iamv1.SubjectType{iamv1.SubjectUser, iamv1.SubjectRole}, UserAuthenticationMethods: []iamv1.UserAuthenticationMethod{iamv1.UserAuthenticationLoginSession}},
			{Action: "catalog.item.role-bind", ResourceKind: "CATALOG_ITEM", Scope: iamv1.AuthorityScopeTenant,
				ResourceShapes: []iamv1.AuthorizationResourceShape{{Mode: iamv1.AuthorizationResourceInstance}},
				SubjectTypes:   []iamv1.SubjectType{iamv1.SubjectUser}, UserAuthenticationMethods: []iamv1.UserAuthenticationMethod{iamv1.UserAuthenticationLoginSession}},
			{Action: "catalog.item.role-unbind", ResourceKind: "CATALOG_ITEM", Scope: iamv1.AuthorityScopeTenant,
				ResourceShapes: []iamv1.AuthorizationResourceShape{{Mode: iamv1.AuthorizationResourceInstance}},
				SubjectTypes:   []iamv1.SubjectType{iamv1.SubjectUser}, UserAuthenticationMethods: []iamv1.UserAuthenticationMethod{iamv1.UserAuthenticationLoginSession}},
		},
	}
	document := iamv1.PolicyDocument{LanguageVersion: iamv1.PolicyLanguageVersion, Scope: iamv1.AuthorityScopeTenant,
		Statements: []iamv1.PolicyStatement{{SID: "catalog-read", Effect: iamv1.PolicyAllow,
			Actions:   []iamv1.Action{"catalog.item.read"},
			Resources: []iamv1.PolicyResourceSelector{{Kind: "CATALOG_ITEM", Match: iamv1.PolicyResourceAnyInAuthority}}}}}
	compilation, err := iamv1.CompilePolicyDocument(document, []iamv1.AuthorizationProfile{profile})
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := iamv1.CanonicalizePolicyCompilation(document, compilation, []iamv1.AuthorizationProfile{profile})
	if err != nil {
		t.Fatal(err)
	}
	policy := iamv1.ProductServiceRolePolicy{Product: profile.Product, DisplayName: "CatalogItemReader",
		Version: iamv1.PolicyVersion{PolicyID: "system.service-role.catalog.item-reader",
			ID: iamv1.PolicyVersionID("version-" + strings.TrimPrefix(digest, "sha256:")), Document: document,
			ContentDigest: digest, ContractVersion: iamv1.PolicyVersionCompiledContract, Compilation: &compilation}}
	spec := iamv1.ServiceRoleTemplateSpec{Product: profile.Product, ServicePurpose: iamv1.ServicePaaS,
		RoleName: "CatalogItemReader", RoleDescription: "Reads one explicitly bound catalog item.",
		PolicyVersion: iamv1.PolicyVersionReference{PolicyID: policy.Version.PolicyID, VersionID: policy.Version.ID,
			ContentDigest: policy.Version.ContentDigest},
		Workloads: []iamv1.ServiceRoleWorkloadSpec{{ResourceKind: "CATALOG_ITEM", BindAction: "catalog.item.role-bind",
			UnbindAction: "catalog.item.role-unbind"}}, MaxSessionDurationSeconds: 900}
	_, templateDigest, err := iamv1.CanonicalizeServiceRoleTemplateSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	template := iamv1.ServiceRoleTemplate{APIVersion: iamv1.APIVersion, Kind: "ServiceRoleTemplate",
		ID: "catalog.item-reader", Version: 1, Spec: spec, ContentDigest: templateDigest, Status: iamv1.ServiceRoleTemplateActive}
	encoded, err := iamv1.EncodeProductAuthorizationReleaseCatalog(iamv1.ProductAuthorizationReleaseCatalog{
		APIVersion: iamv1.APIVersion, Kind: iamv1.ProductAuthorizationReleaseCatalogKind,
		Profiles: []iamv1.AuthorizationProfile{profile}, ProfileHistory: []iamv1.AuthorizationProfile{},
		ServiceRolePolicies: []iamv1.ProductServiceRolePolicy{policy}, ServiceRoleTemplates: []iamv1.ServiceRoleTemplate{template},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(repository, "deploy", "releasebuild", "iam-product-authorization.json")
	if err := os.WriteFile(target, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return profile, policy, template
}

func TestAssembleCarriesAuthenticTransferableRunnerSubset(t *testing.T) {
	gvisor := os.Getenv("MATRIX_TEST_GVISOR_ARCHIVE")
	if gvisor == "" || os.Getenv("MATRIX_TEST_RUNNER_TOOLCHAIN") != "1" {
		t.Skip("real runner release artifacts are not enabled")
	}
	base := t.TempDir()
	repository := filepath.Join(base, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(repository, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	effects := &authenticRunnerEffects{fakeEffects: newFakeEffects(), local: NewLocalEffects()}
	result, err := Assemble(context.Background(), Config{
		Kind:           installationrelease.ManifestKind,
		RepositoryRoot: repository, Output: filepath.Join(base, "full-release"),
		GVisorArchive: gvisor, Version: "v0.1.0", BuildID: "real-runner-artifacts",
		SourceCommit: strings.Repeat("c", 40),
		CreatedAt:    time.Date(2026, 9, 9, 8, 0, 0, 0, time.UTC),
		Signer:       SigningMaterial{KeyID: "xiak-release-2026", PrivateKey: privateKey},
		Entropy:      bytes.NewReader(make([]byte, 12)),
	}, effects)
	if err != nil {
		t.Fatal(err)
	}
	trustBytes, err := installationrelease.EncodeTrustRoot(result.TrustRoot)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := installationrelease.VerifyDirectory(result.Output, trustBytes)
	if err != nil {
		t.Fatal(err)
	}
	subset := filepath.Join(base, "runner-release")
	if err := os.Mkdir(subset, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, relative := range append(
		[]string{installationrelease.ManifestFilename, installationrelease.SignatureFilename},
		installationrelease.RunnerReleasePayloadPaths()...,
	) {
		source := filepath.Join(result.Output, filepath.FromSlash(relative))
		target := filepath.Join(subset, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := copyTestReleaseFile(source, target); err != nil {
			t.Fatal(err)
		}
	}
	runner, err := installationrelease.VerifyRunnerDirectory(subset, trustBytes)
	if err != nil || runner.ManifestSHA256 != verified.ManifestSHA256 ||
		runner.Manifest.Release.ID != result.Manifest.Release.ID {
		t.Fatalf("runner subset=%#v err=%v", runner.Manifest.Release, err)
	}
}

func copyTestReleaseFile(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if info.Mode().Perm()&0o100 != 0 {
		mode = 0o700
	}
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return err
	}
	return output.Close()
}

func testDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

func TestTenantReleaseBindsOnlySelectedServices(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "go.mod"), []byte("module github.com/xiak/matrix\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeTestIAMProductAuthorization(t, base)
	cfg := Config{Kind: installationrelease.ManifestKind, RepositoryRoot: base, OmitDevOps: true, Version: "v0.2.0", BuildID: "release-test",
		SourceCommit: strings.Repeat("b", 40), CreatedAt: time.Date(2026, 8, 26, 15, 30, 0, 0, time.UTC),
		Signer: SigningMaterial{KeyID: "xiak-release-2026", PrivateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize))},
	}
	for _, test := range []struct {
		name              string
		selection, closed []string
		valid             bool
	}{
		{"hosting", []string{}, nil, true}, {"tenant-postgresql", []string{"postgresql"}, nil, true},
		{"mysql", []string{"mysql"}, nil, true}, {"rabbitmq", []string{"rabbitmq"}, nil, true},
		{"gitea", []string{"gitea"}, nil, true},
		{"keycloak", []string{"keycloak"}, nil, true},
		{"zot", []string{"zot"}, nil, true},
		{"two-endpoints", []string{"redis", "mysql"}, []string{"redis"}, true},
		{"dependent", []string{"kibana", "elasticsearch"}, nil, true},
		{"orphan", []string{"kibana"}, nil, false}, {"internal", []string{"postgres"}, nil, false},
		{"duplicate", []string{"mysql", "mysql"}, nil, false}, {"foreign", []string{"iam"}, nil, false},
		{"unknown-closure", []string{"mysql"}, []string{"postgresql"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := cfg
			config.Output = filepath.Join(base, test.name)
			config.Services, config.ClosedServices = test.selection, test.closed
			effects := newFakeEffects()
			result, err := Assemble(context.Background(), config, effects)
			if !test.valid {
				if err == nil || len(effects.binaries)+len(effects.saved) != 0 {
					t.Fatal("invalid selection reached build effects")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			trust, err := installationrelease.EncodeTrustRoot(result.TrustRoot)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := installationrelease.VerifyDirectory(result.Output, trust)
			if err != nil {
				t.Fatal(err)
			}
			m := bundle.Manifest
			if len(m.ShellProducts()) != 1 || len(m.Products) != 1+len(test.selection) || !m.HasServiceBindings() {
				t.Fatal("wrong signed inventory")
			}
			if !allowedBinaryProfile(inputsFor(m.Products).binaries) {
				t.Fatal("builder rejected its own selected binary profile")
			}
			options := topology.Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
			compiled, err := topology.CompileInstalled(m, options)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Services map[string]struct {
					Environment map[string]string
					DependsOn   map[string]any `json:"depends_on"`
				}
			}
			if err := json.Unmarshal(compiled.ComposeJSON, &doc); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"platform-api", "apisix"} {
				for _, workload := range []string{"paas-api", "devops-api"} {
					if _, exists := doc.Services[name].DependsOn[workload]; exists {
						t.Fatalf("control plane %s startup blocked by %s", name, workload)
					}
				}
			}
			if doc.Services["platform-api"].Environment["MATRIX_BROWSER_ORIGIN"] != options.NorthboundOrigin {
				t.Fatal("signed product discovery missing browser origin")
			}
			api := doc.Services["paas-api"].Environment
			worker := doc.Services["paas-worker"].Environment
			raw := worker[managedserviceadapterv1.BindingsEnvironment]
			bindings, err := managedserviceadapterv1.DecodeBindings(raw)
			if err != nil || api[managedserviceadapterv1.BindingsEnvironment] != raw || len(bindings) != len(test.selection) {
				t.Fatalf("API/worker mismatch %q %v", raw, err)
			}
			for _, binding := range bindings {
				if !slices.Contains(test.selection, binding.ID) || binding.SalesClosed != slices.Contains(test.closed, binding.ID) {
					t.Fatalf("unexpected binding %+v", binding)
				}
			}
			wantEndpoints := map[string]bool{}
			for _, profile := range managedserviceadapterv1.ProviderProfiles() {
				selected := slices.Contains(test.selection, profile.ID)
				if selected && profile.Endpoint != "" {
					wantEndpoints[profile.Endpoint] = true
				}
				if (worker[profile.ImageEnvironment()] != "") != selected {
					t.Fatalf("wrong provider role %s", profile.ID)
				}
				if slices.ContainsFunc(m.Images, func(image installationrelease.Image) bool { return image.Component == profile.Component }) != (selected || profile.Component == "postgres") {
					t.Fatalf("wrong image inventory %s", profile.ID)
				}
			}
			for _, endpoint := range []string{"mysql", "product"} {
				_, built := effects.binaries["//app/service/paas/cmd/matrix-"+endpoint+"-endpoint"]
				if built != wantEndpoints[endpoint] {
					t.Fatalf("wrong endpoint build %s", endpoint)
				}
			}
			if _, exists := doc.Services["devops-api"]; exists || strings.Contains(string(compiled.ComposeJSON), "devops-runner") {
				t.Fatal("DevOps leaked into hosting")
			}
			for _, file := range m.Files {
				if strings.HasPrefix(file.Path, "runner/") {
					t.Fatal("runner payload leaked")
				}
			}
			changed := m
			changed.Products = slices.Clone(m.Products)
			if len(bindings) > 0 {
				changed.Products[1].SalesClosed = !changed.Products[1].SalesClosed
				if _, err := topology.CompileInstalled(changed, options); err == nil {
					t.Fatal("a different service selection reused signed topology")
				}
			}
		})
	}
}
