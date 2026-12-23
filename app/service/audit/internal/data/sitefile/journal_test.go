package sitefile

import (
	"bytes"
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
	j, p, err := Open(id, root, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Open(id, root, dir, key); err == nil {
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
	write(line + line[:31])
	j.Scan(&p)
	if p.Coverage != "PARTIAL" || p.Cursor.Offset != int64(len(line)) || len(p.Pending) != 1 {
		t.Fatal("partial row advanced")
	}
	write(line + line)
	j.Scan(&p)
	if p.Coverage != "OBSERVING" || len(p.Pending) != 2 {
		t.Fatal("missed completed record")
	}
	if err := j.Save(p); err != nil {
		t.Fatal(err)
	}
	j.Close()
	if _, _, err = Open(strings.Repeat("f", 32), root, dir, key); err == nil {
		t.Fatal("accepted foreign journal")
	}
	j, p, err = Open(id, root, dir, key)
	if err != nil || len(p.Pending) != 2 {
		t.Fatal("restart", err)
	}
	defer j.Close()
	write(strings.ReplaceAll(line+line, "POST", "HEAD"))
	j.Scan(&p)
	if p.Coverage != "GAP" || len(p.Pending) != 2 {
		t.Fatal("silent truncate-and-refill")
	}
	p = s.Progress{}
	write(strings.Repeat(line, 530))
	j.Scan(&p)
	if len(p.Pending) != 512 || p.Coverage != "CATCHING_UP" {
		t.Fatal("buffer limit")
	}
	p.Pending = nil
	j.Scan(&p)
	if len(p.Pending) != 18 {
		t.Fatal("gap at buffer limit")
	}
	if err = os.Rename(file, file+".lost"); err != nil {
		t.Fatal(err)
	}
	write(line)
	j.Scan(&p)
	if p.Coverage != "GAP" {
		t.Fatal("lost generation")
	}
	if err = os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(file+".lost", file); err != nil {
		t.Fatal(err)
	}
	p = s.Progress{}
	j.Scan(&p)
	if p.Coverage != "GAP" || len(p.Pending) != 0 {
		t.Fatal("accepted symlink")
	}
}
