// Package mainlinefile owns the private one-shot publication journal. A
// matching command can be reconciled, never silently replaced after a crash.
package mainlinefile

import (
	"bytes"
	"encoding/json"
	"errors"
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

func writeOnce(root, target string, data []byte) error {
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
	stored, err := processconfig.ReadFile(target, 16384, true)
	if err != nil || !bytes.Equal(data, stored) {
		return domain.ErrPublicationDenied
	}
	return nil
}
