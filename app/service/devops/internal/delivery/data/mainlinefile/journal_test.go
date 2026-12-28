package mainlinefile

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

func TestPrivateBuildReceiptRequiresOriginalBytesAfterRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("owner-only executable staging requires the installed Linux agent")
	}
	j := Journal{Root: t.TempDir()}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	digest := domain.ContentDigest([]byte("approved"))
	e := domain.Enrollment{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Destination: domain.Destination{Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "shop", PipelineID: "pipeline-one", RevisionDigest: digest, RegistryPin: digest, Repository: "team/freight"}}
	raw := []byte("isolated checkout executable")
	c := domain.Transition{Phase: domain.Built, Task: digest, Expected: 1, RunID: "freight", Commit: strings.Repeat("c", 40), Build: &domain.BuildEvidence{SourceDigest: digest, BinaryDigest: domain.ContentDigest(raw), ManifestDigest: digest, Toolchain: devops.Go126OfflineToolchainImageDigest}}
	s := domain.SignedTransition{Change: c, Signature: hex.EncodeToString(ed25519.Sign(key, c.SigningBytes(e)))}
	if got, err := j.Staged(digest, e); err != nil || got != nil {
		t.Fatal("absent result misrepresented")
	}
	for range 2 {
		if err := j.Stage(s, raw); err != nil {
			t.Fatal(err)
		}
	}
	got, err := (Journal{Root: j.Root}).Staged(digest, e)
	if err != nil || got == nil || got.Signature != s.Signature {
		t.Fatal("lost original result", err)
	}
	binary, err := (Journal{Root: j.Root}).Binary(digest, c.Build.BinaryDigest)
	if err != nil || string(binary) != string(raw) {
		t.Fatal("publisher lost original bytes", err)
	}
	if _, err := j.Binary(digest, domain.ContentDigest([]byte("different"))); err == nil {
		t.Fatal("published a mismatched binary")
	}
	if _, err := j.Binary("../outside", c.Build.BinaryDigest); err == nil {
		t.Fatal("accepted a path as a task digest")
	}
	other := e
	other.Destination.Repository = "team/tax"
	if _, err := j.Staged(digest, other); err == nil {
		t.Fatal("accepted a different assignment")
	}
	if err := os.WriteFile(filepath.Join(j.Root, "build-"+digest[7:]+".bin"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := j.Binary(digest, c.Build.BinaryDigest); err == nil || len(data) != 0 {
		t.Fatal("released tampered bytes")
	}
	if _, err := j.Staged(digest, e); err == nil || j.Stage(s, raw) == nil {
		t.Fatal("corruption was hidden by a retry")
	}
}

func TestPublicationFenceSurvivesConcurrentConfirmationAndRestart(t *testing.T) {
	root := t.TempDir()
	digest := domain.ContentDigest([]byte("approved"))
	input := domain.MainlineInput{
		Destination: domain.Destination{
			Scope: devops.ResourceScope{TenantID: "tenant-one"}, ProjectID: "project-one", PipelineID: "pipeline-one",
			RevisionDigest: digest, RegistryPin: digest, Repository: "team/sum",
		},
		RunID: devops.ResourceID("pipeline-run-" + strings.Repeat("b", 48)), InputDigest: digest, BindingDigest: digest,
		MergeCommit: strings.Repeat("c", 40), SourceDigest: digest, Toolchain: devops.Go126OfflineToolchainImageDigest,
	}
	id, err := input.CommandID()
	if err != nil {
		t.Fatal(err)
	}
	version := domain.ArtifactVersion{ID: id, MainlineInput: input, ManifestDigest: digest}
	journal := Journal{Root: root}
	changed := version
	changed.ManifestDigest = "latest"
	if _, err := journal.Record(changed, false); err == nil {
		t.Fatal("accepted mutable artifact")
	}
	if ok, err := journal.Record(version, false); err != nil || ok {
		t.Fatal("intent counted as confirmed", err)
	}
	changed.ManifestDigest = domain.ContentDigest([]byte("other build"))
	if _, err := journal.Record(changed, true); err == nil {
		t.Fatal("replaced the pending manifest")
	}
	results := make(chan bool, 8)
	for range cap(results) {
		go func() { ok, err := (Journal{Root: root}).Record(version, true); results <- ok && err == nil }()
	}
	for range cap(results) {
		if !<-results {
			t.Error("concurrent confirmation failed")
		}
	}
	if ok, err := (Journal{Root: root}).Record(version, false); err != nil || !ok {
		t.Fatal("lost confirmation on restart", err)
	}
	if _, err := journal.Record(changed, true); err == nil {
		t.Fatal("replaced an accepted manifest")
	}
	if err := os.WriteFile(filepath.Join(root, id+".json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := journal.Record(version, true); err == nil || ok {
		t.Fatal("repaired corrupt receipt without proof")
	}
}
