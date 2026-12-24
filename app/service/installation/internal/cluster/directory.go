// Package cluster owns publication of the local, administrator-approved
// machine inventory. It has no access to tenant data or workload keys.
package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processmtls"
)

func Apply(dir, file string) (processmtls.Directory, error) {
	var empty processmtls.Directory
	prev, err := empty.Refresh(dir)
	if err != nil {
		return empty, err
	}
	data, err := processconfig.ReadFile(file, 256<<10, false)
	if err != nil {
		return empty, err
	}
	next, err := processmtls.DecodeDirectory(data)
	if err != nil || !next.Follows(prev) {
		return empty, processmtls.ErrDirectory
	}
	f, err := os.CreateTemp(dir, ".admission-")
	if err != nil {
		return empty, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(next)
	if err == nil {
		err = f.Chmod(0444)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return empty, err
	}
	// Publish with no replacement even when two operators race.
	if err = os.Link(f.Name(), filepath.Join(dir, next.Filename())); err != nil {
		return empty, err
	}
	if runtime.GOOS != "windows" {
		parent, err := os.Open(dir)
		if err != nil {
			return empty, err
		}
		defer parent.Close()
		if err = parent.Sync(); err != nil {
			return empty, err
		}
	}
	return next, nil
}
