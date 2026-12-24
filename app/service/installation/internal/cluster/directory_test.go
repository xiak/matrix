package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/service/internal/processmtls"
)

const membership = `{"Installation":"matrix","Revision":1,"Nodes":[{"Name":"west","Domain":"zone-a","State":"active","Address":"192.168.1.11","Services":{"postgres":5432,"patroni":8008}}]}`

func proposal(t *testing.T, d processmtls.Directory) string {
	t.Helper()
	b, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "approved")
	if e = os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	return path
}
func TestAdmissionPreservesLifecycleAndServiceBinding(t *testing.T) {
	dir := t.TempDir()
	d, e := processmtls.DecodeDirectory([]byte(membership))
	if e != nil {
		t.Fatal(e)
	}
	approve := func() {
		t.Helper()
		if _, e := Apply(dir, proposal(t, d)); e != nil {
			t.Fatal(e)
		}
	}
	deny := func() {
		t.Helper()
		if _, e := Apply(dir, proposal(t, d)); e == nil {
			t.Fatal("invalid change accepted")
		}
	}
	approve()
	deny()
	d.Revision = 3
	deny()
	d.Revision = 2
	d.Installation = "other"
	deny()
	d.Installation = "matrix"
	d.Nodes[0].Services["postgres"] = 444
	deny()
	d.Nodes[0].Services["postgres"] = 5432
	d.Nodes[0].State = "retired"
	deny()
	d.Nodes[0].State = "draining"
	d.Nodes = append(d.Nodes, processmtls.Node{Name: "east", Address: "10.0.0.3", Domain: "zone-b", State: "active", Services: map[string]uint16{"postgres": 5432}})
	deny()
	d.Nodes[1].State = "joining"
	approve()
	if _, err := d.Resolve("west", "postgres"); err == nil {
		t.Fatal("draining node discovered")
	}
	if _, err := d.Resolve("east", "postgres"); err == nil {
		t.Fatal("unadmitted service discovered")
	}
	d.Nodes[1].State = "active"
	d.Nodes[0].State = "retired"
	d.Revision++
	approve()
	snap, e := (processmtls.Directory{}).Refresh(dir)
	if e != nil {
		t.Fatal(e)
	}
	if addr, e := snap.Resolve("east", "postgres"); e != nil || addr != "10.0.0.3:5432" {
		t.Fatal(addr, e)
	}
	d.Nodes[0].State = "active"
	d.Revision++
	deny()
	d.Nodes = d.Nodes[1:]
	deny()
	if err := os.Rename(filepath.Join(dir, snap.Filename()), filepath.Join(dir, "removed")); err != nil {
		t.Fatal(err)
	}
	if _, err := snap.Refresh(dir); err == nil {
		t.Fatal("reverted journal accepted")
	}
}
func TestAdmissionRejectsAmbiguousAndPublicRoutes(t *testing.T) {
	for _, bad := range []string{
		"127.0.0.1", "169.254.169.254", "10.0.1.5:22", "::ffff:10.0.1.5", "192.168.01.2", "192.168.1.1/24", "node.local", "192.0.2.3",
	} {
		if _, e := processmtls.DecodeDirectory([]byte(strings.Replace(membership, "192.168.1.11", bad, 1))); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, replacement := range []string{`"postgres":0`, `"postgres":8008`, `"postgres":443,"postgres":5432`, `"POSTGRES":443,"postgres":5432`, `"postgres":67890`} {
		if _, e := processmtls.DecodeDirectory([]byte(strings.Replace(membership, `"postgres":5432`, replacement, 1))); e == nil {
			t.Fatal(replacement)
		}
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0777); err != nil {
			t.Fatal(err)
		}
		if _, e := (processmtls.Directory{}).Refresh(dir); e == nil {
			t.Fatal("accepted public writable directory")
		}
	}
}
func TestConcurrentAdmissionHasOneWinner(t *testing.T) {
	dir := t.TempDir()
	d, _ := processmtls.DecodeDirectory([]byte(membership))
	file := proposal(t, d)
	done := make(chan error, 2)
	for range 2 {
		go func() { _, e := Apply(dir, file); done <- e }()
	}
	if a, b := <-done, <-done; (a == nil) == (b == nil) {
		t.Fatalf("publication %v and %v", a, b)
	}
}
