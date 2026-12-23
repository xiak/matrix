package sitefile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	s "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
)

func TestClosedFileFormat(t *testing.T) {
	line := fmt.Sprintf(`{"id":"%s","at":"2026-09-20T16:40:15+08:00","method":"POST","status":201}`, strings.Repeat("a", 32)) + "\n"
	c := s.FileCursor{Generation: strings.Repeat("c", 32), Offset: 187}
	o, err := parse([]byte(line), c)
	if err != nil || o.At.Hour() != 8 || o.Start != 187 || o.End != 187+int64(len(line)) || o.Status != 201 {
		t.Fatal(err)
	}
	for _, bad := range []string{line[:len(line)-1], line + line, strings.Replace(line, "201", "201,\"status\":201", 1), strings.Replace(line, "201", "201,\"token\":\"secret\"", 1), strings.Repeat("x", 4097), strings.Replace(line, "POST", "UNKNOWN", 1)} {
		if _, err := parse([]byte(bad), c); err == nil {
			t.Fatal("untrusted input")
		}
	}
}

func TestLinuxFileBoundary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux inode and flock semantics")
	}
	root, dir := t.TempDir(), t.TempDir()
	key := bytes.Repeat([]byte("s"), 32)
	id := strings.Repeat("c", 32)
	logs, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	verifier := Proof{Root: logs}
	j, p, err := Open(id, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Open(id, dir, key); err == nil {
		t.Fatal("two writers")
	}
	file := filepath.Join(root, "access.jsonl")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	line := `{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","at":"2026-09-20T16:40:15+08:00","method":"POST","status":201}` + "\n"
	offer := func(index, n int) error {
		var records []s.Record
		for i := index; i < index+n; i++ {
			records = append(records, s.Record{Offset: int64(i * len(line)), Body: []byte(strings.TrimSuffix(line, "\n"))})
		}
		return verifier.Verify(&p, records)
	}
	write(line + line[:31])
	if err := offer(0, 1); err != nil {
		t.Fatal(err)
	}
	if p.Coverage != "PARTIAL" || p.Cursor.Offset != int64(len(line)) || len(p.Pending) != 1 {
		t.Fatal("partial row advanced")
	}
	write(line + line)
	if err := offer(0, 2); err != nil {
		t.Fatal(err)
	}
	if p.Coverage != "OBSERVING" || len(p.Pending) != 2 {
		t.Fatal("missed completed record")
	}
	// Recreate the installed T05 snapshot with no agent binding or
	// staging fields. Neither the generation nor queued evidence may reset.
	legacy, err := json.Marshal(map[string]any{"Cursor": p.Cursor, "Sealed": p.Sealed, "Ack": p.Ack, "Pending": p.Pending, "Coverage": p.Coverage, "Suspended": p.Suspended})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "progress"), j.aead.Seal(nil, nil, legacy, j.aad), 0600); err != nil {
		t.Fatal(err)
	}
	prior := p
	j.Close()
	if _, _, err = Open(strings.Repeat("f", 32), dir, key); err == nil {
		t.Fatal("accepted foreign journal")
	}
	j, p, err = Open(id, dir, key)
	if err != nil || p.Cursor != prior.Cursor || len(p.Pending) != 2 || p.Pending[0].RawDigest != prior.Pending[0].RawDigest || p.Binding.Epoch != 0 {
		t.Fatal("restart", err)
	}
	defer j.Close()
	if err := offer(0, 2); err != nil || len(p.Pending) != 2 || p.Cursor != prior.Cursor {
		t.Fatal("duplicate after migration", err)
	}
	if err := j.Save(p); err != nil {
		t.Fatal(err)
	}
	write(strings.ReplaceAll(line+line, "POST", "HEAD"))
	if offer(0, 0) == nil || len(p.Pending) != 2 {
		t.Fatal("silent truncate-and-refill")
	}
	p = s.Progress{}
	write(strings.Repeat(line, 530))
	if offer(0, 513) != s.ErrBusy || len(p.Pending) != 0 {
		t.Fatal("partial commit under load")
	}
	if offer(1, 512) != s.ErrBusy || len(p.Staged) != 0 {
		t.Fatal("out of order input starved the missing prefix")
	}
	if err := offer(128, 384); err != nil || len(p.Pending) != 0 || len(p.Staged) != 384 {
		t.Fatal("unproven prefix", err)
	}
	if err := offer(0, 128); err != nil {
		t.Fatal(err)
	}
	if len(p.Pending) != 512 || p.Coverage != "CATCHING_UP" {
		t.Fatal("buffer limit")
	}
	p.Pending = nil
	if err := offer(512, 18); err != nil {
		t.Fatal(err)
	}
	if len(p.Pending) != 18 {
		t.Fatal("gap at buffer limit")
	}
	if err = os.Rename(file, file+".lost"); err != nil {
		t.Fatal(err)
	}
	write(line)
	if offer(0, 0) == nil {
		t.Fatal("lost generation")
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(file+".lost", file); err != nil {
		t.Fatal(err)
	}
	p = s.Progress{}
	if offer(0, 0) == nil || len(p.Pending) != 0 {
		t.Fatal("accepted symlink")
	}
}
