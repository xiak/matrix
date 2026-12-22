package kvm

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A stale retirement must never power off a new incarnation or a VM whose
// private socket was replaced. Simulate the monitor using its actual protocol.
func TestIncarnationBoundRetirement(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("KVM requires Linux")
	}
	root, err := os.MkdirTemp("/tmp", "mx-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	id := "pool-" + strings.Repeat("a", 24) + "-" + strings.Repeat("1", 64)
	const current = "d7619bdc-7200-4dd9-8ac8-312b03d40b65"
	const old = "4f44e8c7-f72a-45c0-84f8-e790e6528b35"
	dir := filepath.Join(root, "east")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("slot")
	}
	for _, name := range []string{"kernel", "image.raw", "initrd", "east/owner", "east/seed.raw"} {
		if err = os.WriteFile(filepath.Join(root, name), []byte(id), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cloud, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err = cloud.Observe(ctx, "east", strings.ReplaceAll(id, "a", "b")); err == nil {
		t.Fatal("foreign owner")
	}
	if _, err = cloud.Observe(ctx, "../east", id); err == nil {
		t.Fatal("invalid slot")
	}
	for _, tt := range []struct {
		owner, want string
		quit        bool
	}{{id, old, false}, {"foreign", current, false}, {id, current, true}} {
		listener, e := net.Listen("unix", filepath.Join(dir, "control"))
		if e != nil {
			t.Fatal(e)
		}
		done := make(chan bool, 1)
		go func() {
			issued := false
			defer func() { listener.Close(); done <- issued }()
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
			_ = enc.Encode(map[string]any{"QMP": map[string]any{}})
			for {
				var command map[string]string
				if dec.Decode(&command) != nil {
					return
				}
				reply := map[string]string{}
				switch command["execute"] {
				case "query-uuid":
					reply["UUID"] = current
				case "query-name":
					reply["name"] = tt.owner
				case "quit":
					issued = true
				case "qmp_capabilities":
				default:
					return
				}
				_ = enc.Encode(map[string]any{"return": reply})
				if issued {
					return
				}
			}
		}()
		err = cloud.Retire(ctx, "east", id, tt.want)
		listener.Close()
		if got := <-done; got != tt.quit || (err == nil) != tt.quit {
			t.Fatal("unexpected power command", got, err)
		}
	}
	// Replaying a retirement after the host disappeared is harmless.
	if err := cloud.Retire(ctx, "east", id, current); err != nil {
		t.Fatal(err)
	}
}
