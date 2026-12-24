package main

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorityWALPair(t *testing.T) {
	root := t.TempDir()
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	data, area := filepath.Join(root, "pg"), filepath.Join(root, "segments")
	check(os.Mkdir(area, 0700))
	var st unix.Stat_t
	check(unix.Stat(root, &st))
	assert := func(want bool) {
		t.Helper()
		if paired(data, area, st.Dev, st.Dev) != want {
			t.Fatalf("expected pair=%v", want)
		}
	}
	assert(true)
	wal := filepath.Join(area, "pg_wal")
	check(os.Mkdir(wal, 0700))
	assert(false)
	check(os.MkdirAll(filepath.Join(data, "global"), 0700))
	for _, f := range []string{"PG_VERSION", "global/pg_control"} {
		check(os.WriteFile(filepath.Join(data, f), []byte("18"), 0600))
	}
	link := filepath.Join(data, "pg_wal")
	check(os.Symlink(wal, link))
	assert(false)
	segment := filepath.Join(wal, "000000010000000000000001")
	check(os.WriteFile(segment, []byte("segment"), 0600))
	assert(true)
	check(os.Remove(link))
	check(os.Symlink(data, link))
	assert(false)
	check(os.Remove(link))
	check(os.Mkdir(link, 0700))
	assert(false)
}
