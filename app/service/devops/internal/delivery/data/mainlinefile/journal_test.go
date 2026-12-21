package mainlinefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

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
