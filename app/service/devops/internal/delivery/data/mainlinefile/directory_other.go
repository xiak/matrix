//go:build !windows

package mainlinefile

import "os"

func openPublicationDirectory(path string) (*os.File, error) {
	return os.Open(path)
}
