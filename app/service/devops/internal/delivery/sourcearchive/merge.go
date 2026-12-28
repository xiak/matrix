package sourcearchive

import (
	"errors"
	"strings"
)

// ErrPathConflict is a conflict under file-level integration. The platform
// never runs a repository merge driver or guesses how to combine two edits.
var ErrPathConflict = errors.New("conflicting trial paths")

// Merge returns a snapshot of whole, already authorized blobs. Write imposes
// canonical order and rechecks the combined size before opening any of them.
func Merge(ancestor, target, head []File) ([]File, error) {
	type entry [3]*File
	paths := make(map[string]entry)
	for i, files := range [][]File{ancestor, target, head} {
		if uint64(len(files)) > MaximumPathCount {
			return nil, ErrInvalid
		}
		for j := range files {
			f := &files[j]
			e := paths[f.Path]
			if e[i] != nil || ValidatePath(f.Path) != nil || !validGitObjectID(f.BlobID) || strings.Trim(f.BlobID, "0") == "" {
				return nil, ErrInvalid
			}
			e[i] = f
			paths[f.Path] = e
		}
	}
	equal := func(a, b *File) bool {
		if a == nil || b == nil {
			return a == b
		}
		return a.BlobID == b.BlobID && a.Executable == b.Executable && a.Size == b.Size
	}
	var added, deleted, changed [3]bool
	result := make([]File, 0, len(head))
	kept := make(map[string]bool)
	for name, e := range paths {
		for i := 1; i <= 2; i++ {
			changed[i] = changed[i] || !equal(e[i], e[0])
			added[i] = added[i] || e[0] == nil && e[i] != nil
			deleted[i] = deleted[i] || e[0] != nil && e[i] == nil
		}
		var keep *File
		switch {
		case equal(e[1], e[2]), equal(e[0], e[1]):
			keep = e[2]
		case equal(e[0], e[2]):
			keep = e[1]
		default:
			return nil, ErrPathConflict
		}
		if keep != nil {
			result = append(result, *keep)
			kept[name] = true
		}
	}
	for name := range kept {
		for i, r := range name {
			if r == '/' && kept[name[:i]] {
				return nil, ErrPathConflict
			}
		}
	}
	// Directory renames can move files added only on the other side.
	// Require a rebase when divergent histories could need rename inference.
	if changed[1] && changed[2] && (added[1] && deleted[1] || added[2] && deleted[2]) {
		return nil, ErrInvalid
	}
	return result, nil
}
