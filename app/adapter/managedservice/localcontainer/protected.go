package localcontainer

import (
	"errors"
	"os"
	"runtime"
)

func ReadPrivate(path string, mode os.FileMode, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit ||
		(runtime.GOOS != "windows" && info.Mode().Perm() != mode) {
		return nil, errors.New("protected project state is unavailable")
	}
	content, err := os.ReadFile(path)
	if err != nil || int64(len(content)) > limit {
		clear(content)
		return nil, errors.New("protected project state is unavailable")
	}
	return content, nil
}

func ProtectedDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		return errors.New("protected project state is unavailable")
	}
	return nil
}
