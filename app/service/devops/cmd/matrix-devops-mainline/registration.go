package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnersandboxdocker"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// Infrastructure only. No executor, repository, application, deployment,
// component, pipeline or revision is known to the installation at this point.
type environment struct {
	Gateway    string                      `json:"gateway"`
	Registry   string                      `json:"registry"`
	Socket     string                      `json:"runnerSocket"`
	Scope      devops.ResourceScope        `json:"scope"`
	Connection devops.ResourceID           `json:"sourceConnectionId"`
	Source     devops.SourceConnectionSpec `json:"source"`
	GrantRoot  string                      `json:"registryGrantRoot,omitempty"`
	Starter    *domain.ApplicationStarter  `json:"starter,omitempty"`
}

// Never follow a link or overwrite a pre-existing permission on retry.
func storePrivate(dir, name string, data []byte) error {
	clean, err := filepath.EvalSymlinks(dir)
	info, statErr := os.Lstat(dir)
	if err != nil || statErr != nil || !filepath.IsAbs(dir) || clean != dir || !info.IsDir() || info.Mode().Perm() != 0700 || filepath.Base(name) != name {
		return domain.ErrPublicationDenied
	}
	f, err := os.CreateTemp(dir, ".delivery-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	retained, err := (operator{dir}).read(name)
	defer clear(retained)
	if err != nil || !bytes.Equal(data, retained) {
		return domain.ErrPublicationDenied
	}
	return nil
}

// Verify the same observed generation through the PaaS API before creating
// a read grant scoped to just this application, deployment and component.
func (o operator) admitTarget(ctx context.Context, n environment, p domain.ExecutorProfile, cert []byte) error {
	t := p.Target
	if t == (domain.DeliveryTarget{}) {
		return nil
	}
	var d paas.Deployment
	if n.GrantRoot == "" || o.send(ctx, n.Gateway, "deployments/"+string(t.Deployment), nil, &d, true, 0, "") != nil ||
		paas.ValidateDeployment(d) != nil || string(d.Metadata.Scope.TenantID) != string(p.Scope.TenantID) || string(d.Metadata.ID) != string(t.Deployment) ||
		d.Generation != t.Generation || d.Status.ObservedGeneration != t.Generation || d.Status.Phase != paas.DeploymentReady ||
		d.Metadata.ResourceVersion != t.Version || d.Status.ObservedApplicationRevisionID != d.Spec.ApplicationRevisionID {
		return mainline.ErrStale
	}
	var a paas.ApplicationRevision
	if o.send(ctx, n.Gateway, "application-revisions/"+string(d.Spec.ApplicationRevisionID), nil, &a, true, 0, "") != nil ||
		paas.ValidateApplicationRevision(a) != nil || a.Metadata.Scope != d.Metadata.Scope || a.Metadata.ID != d.Spec.ApplicationRevisionID ||
		string(a.Spec.ApplicationID) != string(t.Application) {
		return domain.ErrPublicationDenied
	}
	var active, configured bool
	for _, v := range a.Spec.Components {
		if v.Name == t.Component {
			configured = true
		}
	}
	for _, v := range d.Spec.Components {
		if v.Name == t.Component && v.Replicas > 0 {
			active = true
		}
	}
	if !active || !configured || domain.ContentDigest(cert) != p.RegistryPin {
		return domain.ErrPublicationDenied
	}
	token, err := o.read("registry-reader")
	if err != nil || len(token) < 32 || len(token) > 128 {
		return domain.ErrPublicationDenied
	}
	defer clear(token)
	raw, err := json.Marshal(map[string]string{"tenant": string(p.Scope.TenantID), "application": string(t.Application), "deployment": string(t.Deployment), "component": t.Component, "repository": p.Repository, "certificate": string(cert), "reader": string(token)})
	if err != nil {
		return err
	}
	defer clear(raw)
	return storePrivate(n.GrantRoot, p.RegistryPin[7:]+".json", raw)
}

func (o operator) offer(ctx context.Context, n environment, key ed25519.PrivateKey) (bool, error) {
	cert, err := o.read("git.crt")
	if err != nil {
		return false, err
	}
	roots, err := sourcetrust.EndpointPool(n.Source.EndpointOrigin, cert, time.Now().UTC())
	if err != nil {
		return false, err
	}
	token, err := o.read("hook-token")
	if err != nil {
		return false, err
	}
	defer clear(token)
	httpClient := client(roots)
	defer httpClient.CloseIdleConnections()
	repositories, err := gitea.ManagedRepositories(ctx, httpClient, n.Source, n.Connection, token)
	if err != nil {
		return false, mainline.ErrSource
	}
	registry, err := o.read("registry.crt")
	if err != nil {
		return false, err
	}
	c := domain.Capacity{Source: n.Source, Connection: n.Connection, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Scope: n.Scope, RegistryPin: domain.ContentDigest(registry), Repositories: repositories, Starter: n.Starter, Hosting: n.GrantRoot != ""}
	if c.Validate() != nil {
		return false, domain.ErrPublicationDenied
	}
	h := domain.CapacityObservation{Capacity: c, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
	var state mainline.Catalog
	if err := o.send(ctx, n.Gateway, "source-connections/"+string(n.Connection)+"/capacity", h, &state, false, 0, ""); err != nil {
		return false, err
	}
	if state.Digest != c.Digest() || state.Capacity.Digest() != c.Digest() {
		return false, domain.ErrPublicationDenied
	}
	if state.Registered == nil {
		return false, nil
	}
	p := *state.Registered
	// Re-derive the entire profile locally. An API response can only restrict
	// an existing product grant, never introduce a URL, key or provider.
	expected, err := c.Register(domain.Registration{CapacityDigest: c.Digest(), Executor: p.ID, RepositoryID: p.Binding.ExternalRepositoryID, Authorized: true, Repository: p.Repository, Target: p.Target})
	if err != nil || p != expected {
		return false, domain.ErrPublicationDenied
	}
	if err = o.admitTarget(ctx, n, p, registry); err != nil {
		return false, err
	}
	p.PublicKey = ""
	raw, err := json.Marshal(capacity{Gateway: n.Gateway, Registry: n.Registry, Socket: n.Socket, Profile: p})
	if err != nil {
		return false, err
	}
	return true, storePrivate(o.root, "pool.json", raw)
}

func (o operator) register(ctx context.Context, key ed25519.PrivateKey) error {
	if _, err := os.Lstat(filepath.Join(o.root, "pool.json")); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var n environment
	raw, err := o.read("environment.json")
	if err != nil || devops.Decode(bytes.NewReader(raw), &n) != nil || !gateway.MatchString(n.Gateway) || !oci.ValidOrigin(n.Registry) ||
		!filepath.IsAbs(n.Socket) || filepath.Clean(n.Socket) != n.Socket || devops.ValidateID("connection", string(n.Connection)) != nil ||
		devops.ValidateSourceConnectionSpec(n.Source) != nil || devops.ValidateResourceScope(n.Scope) != nil {
		return domain.ErrPublicationDenied
	}
	if n.Starter != nil {
		n.Starter.ConfigurationDigest = paas.ConfigurationValuesDigest(map[string]string{"MATRIX_GENERATION": "1", "MATRIX_SETTING": n.Starter.Setting})
	}
	engine, err := runnersandboxdocker.New(n.Socket, o.root)
	if err != nil {
		return err
	}
	var last time.Time
	for ctx.Err() == nil {
		poll, cancel := context.WithTimeout(ctx, 25*time.Second)
		if time.Since(last) >= time.Minute {
			if report, e := engine.Preflight(poll); e == nil && report.Eligible {
				last = time.Now()
			}
		}
		if time.Since(last) < time.Minute {
			registered, e := o.offer(poll, n, key)
			if e == nil && registered {
				cancel()
				return nil
			}
			if e != nil {
				reason := "registration pending"
				switch {
				case errors.Is(e, mainline.ErrSource):
					reason = "repository discovery unavailable"
				case errors.Is(e, mainline.ErrStale):
					reason = "target or capacity changed"
				case errors.Is(e, domain.ErrPublicationDenied):
					reason = "registration denied"
				}
				fmt.Fprintln(os.Stderr, reason)
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return ctx.Err()
}
