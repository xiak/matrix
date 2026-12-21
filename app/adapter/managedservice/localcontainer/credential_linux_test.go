package localcontainer

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Umask is process-wide. Keep this test serial and restore it before
// returning control to any parallel tests.
func TestCredentialReplayWithRestrictiveUmask(t *testing.T) {
	root := t.TempDir()
	previous := syscall.Umask(0o077)
	defer syscall.Umask(previous)
	for name, mode := range map[string]os.FileMode{"owner": 0o600, "container": 0o640} {
		path := filepath.Join(root, name)
		value := strings.Repeat("a", 48)
		p := Provisioner{newSecret: func() ([]byte, error) { return []byte(value), nil }}
		if err := p.ensureCredential(path, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			t.Fatalf("%s did not retain its declared access", name)
		}
		p.newSecret = func() ([]byte, error) {
			t.Fatal("regenerated existing credential")
			return nil, nil
		}
		if err := p.ensureCredential(path, mode); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != value {
			t.Fatal("credential changed on replay")
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := p.ensureCredential(path, mode); err == nil {
			t.Fatal("accepted an existing credential with unexpected access")
		}
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatal("modified permissions of an existing credential")
		}
	}
}
