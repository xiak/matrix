//go:build !linux

package sitefile

import (
	"errors"
	"os"
)

func lock(*os.File) error { return errors.New("Linux file identity required") }

func identity(os.FileInfo) string { return "" }
