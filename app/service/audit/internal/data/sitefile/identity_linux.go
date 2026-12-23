package sitefile

import (
	"fmt"
	"os"
	"syscall"
)

func lock(dir *os.File) error { return syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

func identity(i os.FileInfo) string {
	v := i.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d/%d", v.Dev, v.Ino)
}
