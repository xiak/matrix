package compose

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func TestHostedGrantBindsRegistryAndWorkload(t *testing.T) {
	req, _ := compileFixture(t)
	g := registryGrant{Tenant: req.Command.Scope.TenantID, Deployment: req.Generation.DeploymentID,
		Application: req.ApplicationRevision.Spec.ApplicationID, Component: "web", Repository: "team/sales",
		Certificate: "test-registry", Reader: strings.Repeat("a", 32)}
	pin := imageDigest([]byte(g.Certificate))[7:]
	if !g.permits(req, "web", "team/sales", pin) {
		t.Fatal("matching workload denied")
	}
	for _, change := range []func(*registryGrant){
		func(x *registryGrant) { x.Tenant = "foreign" }, func(x *registryGrant) { x.Deployment = "other" },
		func(x *registryGrant) { x.Application = "other" }, func(x *registryGrant) { x.Component = "sidecar" },
		func(x *registryGrant) { x.Certificate += "x" }, func(x *registryGrant) { x.Repository = "team/journal" },
		func(x *registryGrant) { x.Reader = "" }, func(x *registryGrant) { x.Reader += "\n" },
	} {
		other := g
		change(&other)
		if other.permits(req, "web", "team/sales", pin) {
			t.Fatal("cross-scope registry read allowed")
		}
	}
}

func TestHostedImageRejectsDifferentRevisionIdentityAndExtraConfig(t *testing.T) {
	config := `{"architecture":"amd64","config":{"Entrypoint":["/app"],"Labels":{"com.xiak.matrix.artifact":"artifact-a","org.opencontainers.image.revision":"main-a"},"User":"65532:65532"},"os":"linux","rootfs":{"diff_ids":["layer-a"],"type":"layers"}}`
	valid := func(value string) bool { return matchesProfile([]byte(value), "layer-a", "artifact-a", "main-a") }
	if !valid(config) {
		t.Fatal("valid image rejected")
	}
	for _, before := range []string{"layer-a", "artifact-a", "main-a", "65532:65532", "/app", "amd64"} {
		if valid(strings.Replace(config, before, "other", 1)) {
			t.Errorf("accepted different %s", before)
		}
	}
	if valid(strings.Replace(config, `"Entrypoint"`, `"Env":["APP=changed"],"Entrypoint"`, 1)) {
		t.Fatal("untrusted environment accepted")
	}
}

func TestHostedProfileRefusesExtraFilesAndForeignPaths(t *testing.T) {
	for _, name := range []string{"app", "../app", "etc/profile", "link"} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0555, Size: 2, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("ab"))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if validExecutableLayer(b.Bytes()) != (name == "app") {
			t.Errorf("unexpected admission: %s", name)
		}
		if validExecutableLayer(append(b.Bytes(), b.Bytes()...)) {
			t.Error("trailing content accepted")
		}
	}
}
