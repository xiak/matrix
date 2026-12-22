// Package kvm is the installation-side private cloud adapter. No image, seed,
// command line, socket or network target comes from a tenant.
package kvm

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var (
	errHost    = errors.New("private execution host unavailable")
	slotName   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	instanceID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

type Cloud struct{ root string }

func private(p string, dir bool) bool {
	st, err := os.Lstat(p)
	if err != nil {
		return false
	}
	if dir {
		return st.IsDir() && st.Mode().Perm() == 0700
	}
	return st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0 && st.Size() > 0
}

func Open(root string) (*Cloud, error) {
	real, err := filepath.EvalSymlinks(root)
	if runtime.GOOS != "linux" || err != nil || real != root || !filepath.IsAbs(root) || strings.ContainsAny(root, ",\n\r") || !private(root, true) {
		return nil, errHost
	}
	for _, name := range []string{"kernel", "initrd", "image.raw"} {
		if !private(filepath.Join(root, name), false) {
			return nil, errHost
		}
	}
	return &Cloud{root: root}, nil
}

type host struct{ dir, identity string }

func (c *Cloud) slot(name, id string) (host, error) {
	if !slotName.MatchString(name) || !devops.IsPoolRunner(id) {
		return host{}, errHost
	}
	dir := filepath.Join(c.root, name)
	if len(dir) > 88 || !private(dir, true) || !private(filepath.Join(dir, "seed.raw"), false) || !private(filepath.Join(dir, "owner"), false) {
		return host{}, errHost
	}
	owner, err := os.ReadFile(filepath.Join(dir, "owner"))
	if err != nil || string(owner) != id {
		return host{}, errHost
	}
	return host{dir, id}, nil
}

// Require an authenticated private directory, an installation-owned slot and
// the expected QEMU name before inspecting or retiring an incarnation.
type monitor struct {
	net.Conn
	dec *json.Decoder
}

func (m monitor) command(method string) (map[string]string, error) {
	if err := json.NewEncoder(m).Encode(map[string]string{"execute": method}); err != nil {
		return nil, errHost
	}
	for range 12 {
		var reply struct {
			Result map[string]string `json:"return"`
			Event  string            `json:"event"`
		}
		if m.dec.Decode(&reply) != nil {
			return nil, errHost
		}
		if reply.Event != "" {
			continue
		}
		if reply.Result == nil {
			return nil, errHost
		}
		return reply.Result, nil
	}
	return nil, errHost
}

func (h host) inspect(ctx context.Context, retire string) (string, error) {
	socket := filepath.Join(h.dir, "control")
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
			return "", errHost
		}
		// A missing monitor with a surviving process is an unknown outcome.
		raw, e := os.ReadFile(filepath.Join(h.dir, "pid"))
		if errors.Is(e, os.ErrNotExist) {
			return "", nil
		}
		pid, parseErr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if e != nil || parseErr != nil || pid < 1 {
			return "", errHost
		}
		if _, e = os.Stat("/proc/" + strconv.Itoa(pid)); !errors.Is(e, os.ErrNotExist) {
			return "", errHost
		}
		return "", nil
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(time.Second)) != nil {
		return "", errHost
	}
	m := monitor{conn, json.NewDecoder(conn)}
	var greeting struct{ QMP json.RawMessage }
	if m.dec.Decode(&greeting) != nil || greeting.QMP == nil {
		return "", errHost
	}
	if _, err = m.command("qmp_capabilities"); err != nil {
		return "", err
	}
	name, err := m.command("query-name")
	if err != nil || name["name"] != h.identity {
		return "", errHost
	}
	result, err := m.command("query-uuid")
	id := strings.ToLower(result["UUID"])
	if err != nil || !instanceID.MatchString(id) {
		return "", errHost
	}
	if retire != "" {
		if retire != id {
			return "", errHost
		}
		if _, err = m.command("quit"); err != nil {
			return "", errHost
		}
	}
	return id, nil
}

func (c *Cloud) Observe(ctx context.Context, name, id string) (string, error) {
	h, err := c.slot(name, id)
	if err != nil {
		return "", err
	}
	return h.inspect(ctx, "")
}

func (h host) lock() (net.Listener, error) {
	// Linux abstract sockets vanish on process death. No stale lock removal.
	return net.Listen("unix", "@matrix-"+h.identity)
}

func (c *Cloud) Create(ctx context.Context, name, id string) (string, error) {
	h, err := c.slot(name, id)
	if err != nil {
		return "", err
	}
	guard, err := h.lock()
	if err != nil {
		return "", errHost
	}
	defer guard.Close()
	if current, err := h.inspect(ctx, ""); err != nil || current != "" {
		return current, err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errHost
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	instance := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	// The immutable OS and read-only identity seed are shared with no writer.
	// QEMU unlinks its private temporary overlay even on an abrupt power cut.
	process := exec.Command("/usr/bin/qemu-system-x86_64",
		"-no-user-config", "-enable-kvm", "-cpu", "host", "-m", "9G", "-smp", "4", "-nodefaults", "-no-reboot", "-display", "none",
		"-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
		"-name", id, "-uuid", instance, "-pidfile", h.dir+"/pid", "-serial", "file:"+h.dir+"/serial",
		"-qmp", "unix:"+h.dir+"/control,server=on,wait=off",
		"-kernel", c.root+"/kernel", "-initrd", c.root+"/initrd", "-append", "console=ttyS0 quiet net.ifnames=0 panic=1",
		"-drive", "file="+c.root+"/image.raw,format=raw,if=virtio,snapshot=on",
		"-drive", "file="+h.dir+"/seed.raw,format=raw,if=virtio,readonly=on",
		"-nic", "user,model=virtio-net-pci,ipv6=off")
	process.Dir = h.dir
	process.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + h.dir, "LANG=C"}
	// The QEMU sandbox forbids forking a daemon. Keep the actual child
	// handle until QMP confirms our UUID. A successful guest outlives the
	// discovery request and can be adopted when the publisher restarts.
	if err := process.Start(); err != nil {
		return "", errHost
	}
	exited := make(chan struct{})
	go func() {
		_ = process.Wait()
		close(exited)
	}()
	until, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		select {
		case <-exited:
			return "", errHost
		case <-until.Done():
			// Only signal the child we just started, never a PID read from disk.
			_ = process.Process.Kill()
			<-exited
			return "", errHost
		case <-time.After(50 * time.Millisecond):
			if current, err := h.inspect(until, ""); err == nil && current == instance {
				return instance, nil
			}
		}
	}
}

func (c *Cloud) Retire(ctx context.Context, name, id, instance string) error {
	h, err := c.slot(name, id)
	if err != nil || !instanceID.MatchString(instance) {
		return errHost
	}
	guard, err := h.lock()
	if err != nil {
		return errHost
	}
	defer guard.Close()
	current, err := h.inspect(ctx, instance)
	if err != nil || current == "" {
		return err
	}
	for range 40 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
		current, err = h.inspect(ctx, "")
		if err == nil && current == "" {
			return nil
		}
	}
	return errHost
}
