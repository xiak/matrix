package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyAnUnambiguousPrivateApprovalCanSelectResources(t *testing.T) {
	root := t.TempDir()
	o := operator{root: root}
	socket := filepath.Join(root, "runner.sock")
	control := "http://127.0.0.1:8080"
	registry := "https://127.0.0.1:22001"
	digest := "sha256:" + strings.Repeat("1", 64)
	document := fmt.Sprintf(`{
  "gateway":%q,"registry":%q,"runnerSocket":%q,
  "destination":{"scope":{"tenantId":"tenant-one"},"projectId":"project-one","pipelineId":"pipeline-one",
  "revisionDigest":%q,"registryPin":%q,"repository":"team/sum"}
 }`, control, registry, socket, digest, digest)
	read := func(raw string) (request, error) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "request.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return o.grant()
	}
	current, err := read(document)
	if err != nil || current.Registry != registry || current.Destination.Repository != "team/sum" || current.Socket != socket {
		t.Fatal("denied exact request", err)
	}
	for reason, invalid := range map[string]string{
		"duplicate":  strings.Replace(document, `"destination":`, `"gateway":"http://127.0.0.1:4444","destination":`, 1),
		"case alias": strings.Replace(document, "pipelineId", "PipelineId", 1),
		"manual":     strings.Replace(document, `"destination":`, `"mergeCommit":"fake","destination":`, 1),
		"extra":      document + "{}",
		"command":    strings.Replace(document, `"pipelineId"`, `"command":"make","pipelineId"`, 1),
		"escape":     strings.Replace(document, "team/sum", "team/../other", 1),
		"gateway":    strings.Replace(document, control, "http://example.invalid:8080", 1),
		"registry":   strings.Replace(document, registry, "http://127.0.0.1:22001", 1),
		"redirect":   strings.Replace(document, registry, registry+"@other.invalid", 1),
	} {
		if _, err := read(invalid); err == nil {
			t.Errorf("accepted %s", reason)
		}
	}
}
