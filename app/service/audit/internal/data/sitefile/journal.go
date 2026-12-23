// Package sitefile verifies Linux evidence and stores the encrypted site snapshot.
package sitefile

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/site"
	s "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
)

type Journal struct {
	dir  *os.File
	aead cipher.AEAD
	aad  []byte
}

func Open(source, state string, key []byte) (*Journal, s.Progress, error) {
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
	dir, err := os.Open(state)
	if err != nil {
		return nil, p, err
	}
	j := &Journal{dir: dir, aead: aead, aad: []byte("linux.access.v1/" + source)}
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
	if err != nil || json.Unmarshal(cleartext, &p) != nil || len(p.Pending)+len(p.Staged) > d.Capacity || p.Coverage == "" {
		j.Close()
		return nil, s.Progress{}, d.ErrGap
	}
	return j, p, nil
}

func (j *Journal) Close() { j.dir.Close() }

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
