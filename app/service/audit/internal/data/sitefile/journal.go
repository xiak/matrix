// Package sitefile is the restricted Linux file and encrypted checkpoint adapter.
// The only admitted paths are access.jsonl and its sealed predecessor .1.
package sitefile

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/site"
	s "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
)

type Journal struct {
	root *os.Root
	dir  *os.File
	aead cipher.AEAD
	aad  []byte
}

func Open(source, logs, state string, key []byte) (*Journal, s.Progress, error) {
	var p s.Progress
	if !d.ValidID(source) || len(key) != 32 {
		return nil, p, d.ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, p, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, p, err
	}
	root, err := os.OpenRoot(logs)
	if err != nil {
		return nil, p, err
	}
	dir, err := os.Open(state)
	if err != nil {
		root.Close()
		return nil, p, err
	}
	j := &Journal{root: root, dir: dir, aead: aead, aad: []byte("linux.access.v1/" + source)}
	if err = lock(dir); err != nil {
		j.Close()
		return nil, p, err
	}
	f, err := os.Open(filepath.Join(state, "progress"))
	if errors.Is(err, os.ErrNotExist) {
		return j, p, nil
	}
	if err != nil {
		j.Close()
		return nil, p, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil || len(body) < aead.Overhead() {
		j.Close()
		return nil, p, d.ErrGap
	}
	cleartext, err := aead.Open(nil, nil, body, j.aad)
	defer clear(cleartext)
	if err != nil || json.Unmarshal(cleartext, &p) != nil || len(p.Pending) > d.Capacity || p.Coverage == "" {
		j.Close()
		return nil, s.Progress{}, d.ErrGap
	}
	return j, p, nil
}

func (j *Journal) Close() { j.dir.Close(); j.root.Close() }

func (j *Journal) Save(p s.Progress) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	defer clear(data)
	sealed := j.aead.Seal(nil, nil, data, j.aad)
	if len(sealed) > 1<<20 {
		return d.ErrInvalid
	}
	// One writer holds the directory lock. A killed process can leave
	// at most one partial, uncommitted snapshot in the private volume.
	temporary := filepath.Join(j.dir.Name(), ".next")
	if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(sealed)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(j.dir.Name(), "progress")); err != nil {
		return err
	}
	return j.dir.Sync()
}

func (j *Journal) file(name string) (*os.File, string, error) {
	info, err := j.root.Lstat(name)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", d.ErrGap
	}
	f, err := j.root.Open(name)
	if err != nil {
		return nil, "", err
	}
	checked, err := f.Stat()
	if err != nil || !os.SameFile(info, checked) {
		f.Close()
		return nil, "", d.ErrGap
	}
	return f, identity(info), nil
}

func anchor(f *os.File, offset int64) (string, error) {
	n := min(int64(512), offset)
	b := make([]byte, n)
	if _, err := f.ReadAt(b, offset-n); err != nil {
		return "", d.ErrGap
	}
	return d.Hash(b), nil
}

func begin(key string) s.FileCursor {
	var b [16]byte
	rand.Read(b[:])
	return s.FileCursor{Identity: key, Generation: hex.EncodeToString(b[:]), Anchor: d.Hash(nil)}
}

func (j *Journal) Scan(p *s.Progress) error {
	if p.Coverage == "GAP" {
		return nil
	}
	if len(p.Pending) >= d.Capacity {
		p.Coverage = "CATCHING_UP"
		return nil
	}
	err := j.scan(p)
	switch {
	case errors.Is(err, d.ErrGap):
		p.Coverage = "GAP"
	case err != nil:
		p.Coverage = "UNAVAILABLE"
	}
	return nil
}

func (j *Journal) scan(p *s.Progress) error {
	f, current, err := j.file("access.jsonl")
	if err != nil {
		return err
	}
	defer f.Close()
	if p.Cursor.Identity == "" {
		p.Cursor = begin(current)
	}
	if current != p.Cursor.Identity {
		old, previous, err := j.file("access.jsonl.1")
		if err != nil || previous != p.Cursor.Identity {
			if old != nil {
				old.Close()
			}
			return d.ErrGap
		}
		defer old.Close()
		if err = consume(old, p); err != nil {
			return err
		}
		if p.Coverage == "CATCHING_UP" {
			return nil
		}
		if p.Coverage != "OBSERVING" {
			return d.ErrGap
		}
		p.Sealed, p.Cursor = p.Cursor, begin(current)
	} else if p.Sealed.Identity != "" {
		// A late writer after cutover means the sealed prefix is not trustworthy.
		old, previous, err := j.file("access.jsonl.1")
		if err == nil {
			defer old.Close()
			if previous == p.Sealed.Identity {
				info, e := old.Stat()
				if e != nil || info.Size() != p.Sealed.Offset {
					return d.ErrGap
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return consume(f, p)
}

func consume(f *os.File, p *s.Progress) error {
	c := &p.Cursor
	before, err := anchor(f, c.Offset)
	if err != nil || before != c.Anchor {
		return d.ErrGap
	}
	if _, err = f.Seek(c.Offset, io.SeekStart); err != nil {
		return err
	}
	rd := bufio.NewReaderSize(f, 4096)
	p.Coverage = "CATCHING_UP"
	for len(p.Pending) < d.Capacity {
		line, err := rd.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			p.Coverage = "OBSERVING"
			if len(line) > 0 {
				p.Coverage = "PARTIAL"
			}
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			return d.ErrGap
		}
		if err != nil {
			return err
		}
		o, err := parse(line, *c)
		if err != nil {
			return d.ErrGap
		}
		p.Pending = append(p.Pending, o)
		c.Offset = o.End
	}
	c.Anchor, err = anchor(f, c.Offset)
	return err
}

// APISIX writes a closed JSON line. Unknown keys, a second value, repeated
// keys and embedded newlines are not silently discarded.
func parse(line []byte, c s.FileCursor) (d.Observation, error) {
	var event struct {
		ID     string `json:"id"`
		At     string `json:"at"`
		Method string `json:"method"`
		Status int    `json:"status"`
	}
	if len(line) > 4096 || len(line) < 2 || line[len(line)-1] != '\n' || bytes.ContainsAny(line[:len(line)-1], "\r\n") {
		return d.Observation{}, d.ErrGap
	}
	if json.Unmarshal(line, &event) != nil {
		return d.Observation{}, d.ErrGap
	}
	expected, _ := json.Marshal(event)
	if !bytes.Equal(expected, line[:len(line)-1]) {
		return d.Observation{}, d.ErrGap
	}
	at, err := time.Parse(time.RFC3339, event.At)
	if err != nil {
		return d.Observation{}, d.ErrGap
	}
	o := d.Observation{File: c.Generation, Start: c.Offset, End: c.Offset + int64(len(line)), RawDigest: d.Hash(line), RequestID: event.ID, At: at.UTC(), Method: event.Method, Status: event.Status}
	_, err = (d.Checkpoint{File: c.Generation, Offset: c.Offset}).Append(c.Generation, o)
	return o, err
}
