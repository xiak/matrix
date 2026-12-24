package processmtls

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/xiak/matrix/app/service/internal/processconfig"
)

var ErrDirectory = errors.New("untrusted service directory")
var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$|^[a-z]$")

// Directory describes installation membership. An address is never an
// authorization grant. Each service independently proves readiness and role.
type Directory struct {
	Installation string
	Revision     uint64
	Nodes        []Node
}
type Node struct {
	Name, Address, Domain, State string
	Services                     map[string]uint16
}

func DecodeDirectory(raw []byte) (Directory, error) {
	var d Directory
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > 256<<10 || dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF || !label.MatchString(d.Installation) || d.Revision == 0 || len(d.Nodes) == 0 || len(d.Nodes) > 256 || !uniqueFields(json.NewDecoder(bytes.NewReader(raw))) {
		return Directory{}, ErrDirectory
	}
	seen := map[string]bool{}
	for _, n := range d.Nodes {
		ip, e := netip.ParseAddr(n.Address)
		if !label.MatchString(n.Name) || !label.MatchString(n.Domain) || seen[n.Name] || seen[n.Address] ||
			e != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != n.Address ||
			!slices.Contains([]string{"joining", "active", "draining", "retired"}, n.State) || len(n.Services) == 0 || len(n.Services) > 64 {
			return Directory{}, ErrDirectory
		}
		seen[n.Name], seen[n.Address] = true, true
		ports := map[uint16]bool{}
		for k, p := range n.Services {
			if !label.MatchString(k) || p == 0 || ports[p] {
				return Directory{}, ErrDirectory
			}
			ports[p] = true
		}
	}
	return d, nil
}

// encoding/json accepts repeated fields and merges maps. Refuse ambiguous
// proposals before an operator records a different view of membership.
func uniqueFields(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	seen := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			key, e := dec.Token()
			name, ok := key.(string)
			if e != nil || !ok || seen[strings.ToLower(name)] {
				return false
			}
			seen[strings.ToLower(name)] = true
		}
		if !uniqueFields(dec) {
			return false
		}
	}
	_, err = dec.Token()
	return err == nil
}

func protected(path string, directory bool) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() != directory {
		return false
	}
	return runtime.GOOS == "windows" || info.Mode().Perm()&0022 == 0
}

func (d Directory) Member(name string) (Node, bool) {
	for _, n := range d.Nodes {
		if n.Name == name {
			return n, true
		}
	}
	return Node{}, false
}

// A new endpoint, ownership boundary or machine requires a fresh admission.
// Retired entries are tombstones. A withdrawn identity cannot be resurrected.
func (d Directory) Follows(old Directory) bool {
	if d.Revision != old.Revision+1 || old.Revision != 0 && d.Installation != old.Installation {
		return false
	}
	if old.Revision == 0 {
		return true
	}
	for _, n := range old.Nodes {
		next, ok := d.Member(n.Name)
		if !ok || next.Address != n.Address || next.Domain != n.Domain || !maps.Equal(n.Services, next.Services) {
			return false
		}
		if n.State == next.State {
			continue
		}
		switch n.State + "->" + next.State {
		case "joining->active", "joining->retired", "active->draining", "draining->active", "draining->retired":
		default:
			return false
		}
	}
	for _, n := range d.Nodes {
		if _, ok := old.Member(n.Name); !ok && n.State != "joining" {
			return false
		}
	}
	return true
}

func (d Directory) Resolve(node, service string) (string, error) {
	n, ok := d.Member(node)
	if !ok || n.State != "active" || n.Services[service] == 0 {
		return "", ErrDirectory
	}
	return net.JoinHostPort(n.Address, strconv.Itoa(int(n.Services[service]))), nil
}

func (d Directory) Filename() string { return fmt.Sprintf("members-%020d.json", d.Revision) }

// An immutable revision journal lets a restarted reader replay all lifecycle
// transitions. While running only new revisions are read.
func (d Directory) Refresh(dir string) (Directory, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !protected(dir, true) {
		return Directory{}, ErrDirectory
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return Directory{}, ErrDirectory
	}
	var names []string
	for _, f := range entries {
		if strings.HasPrefix(f.Name(), "members-") {
			names = append(names, f.Name())
		}
	}
	if uint64(len(names)) < d.Revision {
		return Directory{}, ErrDirectory
	}
	for i, name := range names {
		rev := uint64(i + 1)
		if name != (Directory{Revision: rev}).Filename() {
			return Directory{}, ErrDirectory
		}
		if rev < d.Revision {
			continue
		}
		path := filepath.Join(dir, name)
		if !protected(path, false) {
			return Directory{}, ErrDirectory
		}
		raw, e := processconfig.ReadFile(path, 256<<10, false)
		if e != nil {
			return Directory{}, ErrDirectory
		}
		next, e := DecodeDirectory(raw)
		if e != nil || next.Revision != rev {
			return Directory{}, ErrDirectory
		}
		if rev == d.Revision {
			a, _ := json.Marshal(d)
			b, _ := json.Marshal(next)
			if !bytes.Equal(a, b) {
				return Directory{}, ErrDirectory
			}
			continue
		}
		if !next.Follows(d) {
			return Directory{}, ErrDirectory
		}
		d = next
	}
	return d, nil
}
