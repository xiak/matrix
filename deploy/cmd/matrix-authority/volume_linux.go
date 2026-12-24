package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"golang.org/x/sys/unix"
)

func start(id volumeIdentity) {
	if os.Geteuid() != 999 || !separate("/wal", "/state", id) {
		return
	}
	const patroni = "/usr/local/bin/patroni"
	_ = unix.Exec(patroni, []string{patroni, profile}, os.Environ())
}

func separate(root, state string, id volumeIdentity) bool {
	var vol, marker, data, area unix.Stat_t
	var fs unix.Statfs_t
	pin, dir := filepath.Join(root, ".matrix-wal"), filepath.Join(root, "segments")
	if unix.Lstat(root, &vol) != nil || vol.Mode&unix.S_IFMT != unix.S_IFDIR || vol.Uid != 0 || vol.Mode&0022 != 0 ||
		unix.Lstat(state, &data) != nil || data.Mode&unix.S_IFMT != unix.S_IFDIR ||
		vol.Dev == data.Dev || unix.Major(vol.Dev) == 0 || unix.Statfs(root, &fs) != nil || fs.Flags&unix.ST_RDONLY != 0 ||
		unix.Lstat(pin, &marker) != nil || marker.Mode&unix.S_IFMT != unix.S_IFREG || marker.Uid != 0 || marker.Mode&0022 != 0 ||
		marker.Dev != vol.Dev || marker.Size > 1024 ||
		unix.Lstat(dir, &area) != nil || area.Mode&unix.S_IFMT != unix.S_IFDIR || area.Dev != vol.Dev ||
		int(area.Uid) != os.Geteuid() || area.Mode&07777 != 0700 {
		return false
	}
	b, err := os.ReadFile(pin)
	return err == nil && matches(b, id) && paired(filepath.Join(state, "pg"), dir, data.Dev, vol.Dev)
}

var segment = regexp.MustCompile("^[0-9A-F]{24}$")

// Only two states are legal: both empty, or a previous database still
// pointing directly to its populated WAL directory. Leave recovery to PG.
func paired(pg, area string, dataDev, walDev uint64) bool {
	var st unix.Stat_t
	err := unix.Lstat(pg, &st)
	fresh := errors.Is(err, unix.ENOENT)
	if !fresh {
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev != dataDev {
			return false
		}
		children, err := os.ReadDir(pg)
		if err != nil {
			return false
		}
		fresh = len(children) == 0
	}
	if fresh {
		entries, err := os.ReadDir(area)
		return err == nil && len(entries) == 0
	}
	for _, file := range []string{"PG_VERSION", "global/pg_control"} {
		if unix.Lstat(filepath.Join(pg, file), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != dataDev || st.Size == 0 {
			return false
		}
	}
	dir := filepath.Join(area, "pg_wal")
	dst, err := os.Readlink(filepath.Join(pg, "pg_wal"))
	if err != nil || dst != dir || unix.Lstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev != walDev || int(st.Uid) != os.Geteuid() {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if segment.MatchString(entry.Name()) && unix.Lstat(filepath.Join(dir, entry.Name()), &st) == nil &&
			st.Mode&unix.S_IFMT == unix.S_IFREG && st.Dev == walDev && st.Size > 0 {
			return true
		}
	}
	return false
}
