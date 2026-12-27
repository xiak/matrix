// Package mainlinefile owns the private one-shot publication journal. A
// matching command can be reconciled, never silently replaced after a crash.
package mainlinefile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

type Journal struct{ Root string }

func (j Journal) Record(v domain.ArtifactVersion, confirm bool) (bool, error) {
	id, err := v.CommandID()
	if err != nil || id != v.ID || devops.ValidateDigest("manifestDigest", v.ManifestDigest) != nil {
		return false, domain.ErrPublicationDenied
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	dir, err := openPublicationDirectory(j.Root)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	pending := filepath.Join(j.Root, id+".intent")
	accepted := filepath.Join(j.Root, id+".json")
	if err := writeOnce(j.Root, pending, raw); err != nil {
		return false, err
	}
	// A concurrent writer may have linked the intent without completing
	// its flush. Publish only after we have a durable intent ourselves.
	if err := dir.Sync(); err != nil {
		return false, err
	}
	if confirm {
		if err := writeOnce(j.Root, accepted, raw); err != nil {
			return false, err
		}
	} else if _, err := os.Lstat(accepted); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	stored, err := processconfig.ReadFile(accepted, 16384, true)
	if err != nil || !bytes.Equal(stored, raw) {
		return false, domain.ErrPublicationDenied
	}
	if err := dir.Sync(); err != nil {
		return false, err
	}
	return true, nil
}

// Stage retains only a private executable and its signed build result.
// Neither file is a publication intent or an accepted registry version.
func (j Journal) Stage(s domain.SignedTransition, raw []byte) error {
	c := s.Change
	if c.Phase != domain.Built || c.Build == nil || !c.Build.Valid() || devops.ValidateDigest("task", c.Task) != nil ||
		len(raw) < 1 || len(raw) > 32<<20 || domain.ContentDigest(raw) != c.Build.BinaryDigest {
		return domain.ErrPublicationDenied
	}
	dir, err := openPublicationDirectory(j.Root)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := filepath.Join(j.Root, "build-"+c.Task[7:])
	if err := linkOnce(j.Root, name+".bin", raw); err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if !stagedBinary(name+".bin", c.Build.BinaryDigest) {
		return domain.ErrPublicationDenied
	}
	record, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeOnce(j.Root, name+".receipt", record); err != nil {
		return err
	}
	return dir.Sync()
}

func stagedBinary(name, digest string) bool {
	data, err := readBinary(name, digest)
	clear(data)
	return err == nil
}

// Return the very bytes whose identity was checked. Do not reopen an
// already verified file when packaging an approved build for publication.
func (j Journal) Binary(task, digest string) ([]byte, error) {
	if devops.ValidateDigest("task", task) != nil || devops.ValidateDigest("binary", digest) != nil {
		return nil, domain.ErrPublicationDenied
	}
	return readBinary(filepath.Join(j.Root, "build-"+task[7:]+".bin"), digest)
}
func readBinary(name, digest string) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 32<<20 {
		return nil, domain.ErrPublicationDenied
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, domain.ErrPublicationDenied
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		return nil, domain.ErrPublicationDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil || int64(len(data)) != info.Size() || domain.ContentDigest(data) != digest {
		clear(data)
		return nil, domain.ErrPublicationDenied
	}
	return data, nil
}

// A lost response or a restarted gateway can return the exact result only
// after validating both the signature and the bytes retained for publication.
func (j Journal) Staged(task string, e domain.Enrollment) (*domain.SignedTransition, error) {
	if devops.ValidateDigest("task", task) != nil {
		return nil, domain.ErrPublicationDenied
	}
	name := filepath.Join(j.Root, "build-"+task[7:])
	if _, err := os.Lstat(name + ".receipt"); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	b, err := processconfig.ReadFile(name+".receipt", 16384, true)
	var s domain.SignedTransition
	if err != nil || devops.Decode(bytes.NewReader(b), &s) != nil || s.Change.Task != task || s.Change.Phase != domain.Built || s.Change.Build == nil || !s.Change.Build.Valid() || s.Verify(e) != nil || !stagedBinary(name+".bin", s.Change.Build.BinaryDigest) {
		return nil, domain.ErrPublicationDenied
	}
	return &s, nil
}

func linkOnce(root, target string, data []byte) error {
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(root, ".intent-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
		if e := f.Close(); e != nil || err != nil {
			return domain.ErrPublicationDenied
		}
		if err := os.Link(f.Name(), target); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func writeOnce(root, target string, data []byte) error {
	if err := linkOnce(root, target, data); err != nil {
		return err
	}
	stored, err := processconfig.ReadFile(target, 16384, true)
	if err != nil || !bytes.Equal(data, stored) {
		return domain.ErrPublicationDenied
	}
	return nil
}
