package processmtls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/xiak/matrix/app/service/internal/processconfig"
)

// Only the leaf and its private key are writable by the renewal sidecar.
// The installation independently pins the two trust bundles and identity.
type Workload struct {
	Directory, Node, Credentials string
}

type Lease struct {
	Directory   Directory
	TLS         *tls.Config
	fingerprint [32]byte
}

func (w Workload) identity(now time.Time, uri, principal string) (ClientCredentials, error) {
	empty := ClientCredentials{}
	if !filepath.IsAbs(w.Credentials) || filepath.Clean(w.Credentials) != w.Credentials || w.Credentials == w.Directory || principal == "" ||
		!protected(w.Credentials, true) || !protected(filepath.Join(w.Directory, "servers.crt"), false) ||
		!protected(filepath.Join(w.Directory, "clients.crt"), false) {
		return empty, ErrInvalidClientMaterial
	}
	// The issuer stages an entire pair in the inactive slot before
	// replacing the marker. A crash cannot expose a half-written key.
	slot := "client"
	marker := filepath.Join(w.Credentials, "active")
	if _, err := os.Lstat(marker); err == nil {
		name, err := processconfig.ReadText(marker, 6, true)
		if err != nil || name != "client" && name != "next" {
			return empty, ErrInvalidClientMaterial
		}
		slot = name
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, ErrInvalidClientMaterial
	}
	c, e := LoadClientCredentials(filepath.Join(w.Credentials, slot+".crt"), filepath.Join(w.Credentials, slot+".key"), filepath.Join(w.Directory, "servers.crt"), uri, now)
	if e != nil || c.Certificate.Leaf.Subject.CommonName != principal {
		return empty, ErrInvalidClientMaterial
	}
	pem, e := processconfig.ReadFile(filepath.Join(w.Directory, "clients.crt"), maximumCertificateBytes, false)
	if e != nil {
		return empty, ErrInvalidClientMaterial
	}
	roots, e := decodeServerRoots(pem, now)
	if e != nil {
		return empty, e
	}
	chain := x509.NewCertPool()
	for _, raw := range c.Certificate.Certificate[1:] {
		cert, e := x509.ParseCertificate(raw)
		if e != nil {
			return empty, ErrInvalidClientMaterial
		}
		chain.AddCert(cert)
	}
	if _, e = c.Certificate.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return empty, ErrInvalidClientMaterial
	}
	return c, nil
}

func (w Workload) acquire(d Directory, installation, subject, principal string, now time.Time) (Lease, error) {
	n, ok := d.Member(w.Node)
	if !ok || d.Installation != installation || n.State != "active" {
		return Lease{}, ErrDirectory
	}
	uri := "spiffe://" + installation + "/node/" + w.Node + "/" + subject
	c, e := w.identity(now, uri, principal)
	if e != nil {
		return Lease{}, e
	}
	return Lease{d, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.ServerRoots, Certificates: []tls.Certificate{c.Certificate}}, sha256.Sum256(c.Certificate.Leaf.Raw)}, nil
}

// Once verifies the current installation without restarting an operation
// that may have already published a local export.
func (w Workload) Once(ctx context.Context, installation, subject, principal string, run func(context.Context, Lease) error) error {
	d, e := (Directory{}).Refresh(w.Directory)
	if e != nil {
		return e
	}
	lease, e := w.acquire(d, installation, subject, principal, time.Now())
	if e != nil {
		return e
	}
	ctx, cancel := context.WithDeadline(ctx, lease.TLS.Certificates[0].Leaf.NotAfter)
	defer cancel()
	return run(ctx, lease)
}

// Run binds all the connections of a long-lived duty to one verified
// generation. Wait for the previous session to leave before reacquiring.
// A torn renewal may not replace a good pair or extend its expiry.
func (w Workload) Run(ctx context.Context, installation, subject, principal string, run func(context.Context, Lease) error) error {
	return w.watch(ctx, installation, subject, principal, time.Second, run)
}

func (w Workload) watch(ctx context.Context, installation, subject, principal string, interval time.Duration, run func(context.Context, Lease) error) error {
	var d Directory
	for {
		next, e := d.Refresh(w.Directory)
		if e != nil || next.Installation != installation {
			return ErrDirectory
		}
		d = next
		member, ok := d.Member(w.Node)
		if !ok || member.State == "retired" {
			return ErrDirectory
		}
		if member.State != "active" {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
				continue
			}
		}
		current, e := w.acquire(d, installation, subject, principal, time.Now())
		if e != nil {
			return e
		}
		until := current.TLS.Certificates[0].Leaf.NotAfter
		duty, stop := context.WithDeadline(ctx, until)
		result := make(chan error, 1)
		go func() { result <- run(duty, current) }()
		tick := time.NewTicker(interval)
		changed := false
		for !changed {
			select {
			case err := <-result:
				stop()
				tick.Stop()
				return err
			case <-duty.Done():
				stop()
				tick.Stop()
				<-result
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return ErrInvalidClientMaterial
			case now := <-tick.C:
				next, e = d.Refresh(w.Directory)
				if e != nil {
					stop()
					tick.Stop()
					<-result
					return e
				}
				if next.Revision != d.Revision {
					changed = true
					break
				}
				candidate, err := w.acquire(d, installation, subject, principal, now)
				if err == nil && candidate.fingerprint != current.fingerprint {
					leaf := candidate.TLS.Certificates[0].Leaf
					changed = leaf.NotAfter.After(until) && !leaf.NotBefore.Before(current.TLS.Certificates[0].Leaf.NotBefore)
				}
			}
		}
		tick.Stop()
		stop()
		if err := <-result; err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}
