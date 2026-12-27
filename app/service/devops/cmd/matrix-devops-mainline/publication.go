package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/mainlinefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// The publication endpoint has its own mTLS identity. The build workers
// never see the registry passwords or provide a registry address.
func (h *nodeProbeReceiver) exchangePublication(ctx context.Context, q domain.PublicationRequest) (domain.SignedTransition, error) {
	var none domain.SignedTransition
	c := q.Challenge
	r := domain.DeliveryRoute{Pool: h.pool, RevisionID: c.RevisionID, BindingID: c.BindingID, BindingDigest: c.BindingDigest, Assignment: c.Assignment}
	if !q.Valid(r, time.Now()) || !h.workers.AcceptsBuild(c.Renewal, q.PoolVersion) {
		return none, domain.ErrPublicationDenied
	}
	if _, busy := h.publishing.LoadOrStore(c.Workload, true); busy {
		return none, domain.ErrPublicationDenied
	}
	defer h.publishing.Delete(c.Workload)
	o, p, ok := h.approvedRoute(c, &h.builds.latest)
	if !ok || p.Source != q.Source.Connection.Spec || p.Binding != q.Source.Binding.Spec {
		return none, domain.ErrPublicationDenied
	}
	e := r.Assignment.Enrollment
	sign := func(t domain.Transition) domain.SignedTransition {
		return domain.SignedTransition{Change: t, Signature: hex.EncodeToString(ed25519.Sign(h.key, t.SigningBytes(e)))}
	}
	j := mainlinefile.Journal{Root: o.root}
	b, err := j.Staged(q.Built.Change.Task, e)
	if err != nil || b == nil || b.Signature != q.Built.Signature {
		return none, domain.ErrPublicationDenied
	}
	if q.Intent == nil {
		return sign(q.IntentStatement()), nil
	}

	// A lost response does not change the command or require another build.
	// Both OCI bytes and the inventory come from the original sealed binary.
	ctx, cancel := context.WithDeadline(ctx, q.Proof.ObservedAt.Add(5*time.Second))
	defer cancel()
	raw, err := j.Binary(b.Change.Task, b.Change.Build.BinaryDigest)
	if err != nil {
		return none, err
	}
	defer clear(raw)
	inventory, err := oci.Inventory(raw)
	if err != nil {
		return none, err
	}
	result, err := q.Published(inventory)
	if err != nil {
		return none, err
	}
	v := *result.Artifact
	image, err := oci.Build(v.MainlineInput, raw)
	if err != nil || image.Digest() != v.ManifestDigest {
		return none, domain.ErrPublicationDenied
	}
	confirmed, err := j.Record(v, false)
	if err != nil {
		return none, err
	}

	// A separate private directory per installed workload prevents fallback
	// to the legacy operator account, including on a shared multi-route pool.
	path := filepath.Join(o.root, "publication-"+c.Workload)
	actual, err := filepath.EvalSymlinks(path)
	if err != nil || actual != path {
		return none, domain.ErrPublicationDenied
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return none, domain.ErrPublicationDenied
	}
	vault := operator{root: path}
	reader, err := vault.read("registry-reader")
	if err != nil {
		return none, err
	}
	defer clear(reader)
	cert, err := o.read("registry.crt")
	if err != nil {
		return none, err
	}

	var writer func() ([]byte, error)
	if q.Write && !confirmed {
		writer = func() ([]byte, error) {
			archive, err := o.fetch(ctx, q.Source, q.Candidate.Commit)
			defer clear(archive)
			if err != nil || domain.ContentDigest(archive) != v.SourceDigest || ctx.Err() != nil {
				return nil, domain.ErrPublicationDenied
			}
			if _, _, ok := h.approvedRoute(c, &h.builds.latest); !ok || !h.workers.AcceptsBuild(c.Renewal, q.PoolVersion) || !q.Valid(r, time.Now()) {
				return nil, domain.ErrPublicationDenied
			}
			return vault.read("registry-writer")
		}
	}
	registry, err := oci.OpenPublication(v.Destination, h.env.Registry, cert, reader, writer)
	if err != nil {
		return none, err
	}
	defer registry.Close()
	if err := registry.Confirm(ctx, v.MainlineInput, image, writer != nil); err != nil {
		return none, err
	}
	if ok, err := j.Record(v, true); err != nil || !ok || ctx.Err() != nil {
		return none, domain.ErrPublicationDenied
	}
	return sign(result), nil
}
