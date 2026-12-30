package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// Infrastructure and Zot grants only. No executor, source binding, application, deployment,
// component, pipeline or revision is known to the installation at this point.
type environment struct {
	Workers              *nodeListener               `json:"workers,omitempty"`
	Gateway              string                      `json:"gateway"`
	ArtifactRepositories []string                    `json:"artifactRepositories,omitempty"`
	Registry             string                      `json:"registry"`
	Socket               string                      `json:"runnerSocket"`
	Scope                devops.ResourceScope        `json:"scope"`
	Connection           devops.ResourceID           `json:"sourceConnectionId"`
	Source               devops.SourceConnectionSpec `json:"source"`
	GrantRoot            string                      `json:"registryGrantRoot,omitempty"`
	Starter              *domain.ApplicationStarter  `json:"starter,omitempty"`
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
	retained, err := (operator{root: dir}).read(name)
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
	scope := string(p.Scope.TenantID) + "\n" + string(t.Application) + "\n" + string(t.Deployment) + "\n" + t.Component + "\n" + p.Repository
	return storePrivate(n.GrantRoot, p.RegistryPin[7:]+"-"+domain.ContentDigest([]byte(scope))[7:]+".json", raw)
}

func (o operator) environment() (environment, error) {
	var n environment
	raw, err := o.read("environment.json")
	if err != nil || devops.Decode(bytes.NewReader(raw), &n) != nil || !gateway.MatchString(n.Gateway) || !oci.ValidOrigin(n.Registry) ||
		!filepath.IsAbs(n.Socket) || filepath.Clean(n.Socket) != n.Socket || devops.ValidateID("connection", string(n.Connection)) != nil ||
		devops.ValidateSourceConnectionSpec(n.Source) != nil || devops.ValidateResourceScope(n.Scope) != nil {
		return n, domain.ErrPublicationDenied
	}
	if n.Starter != nil {
		n.Starter.ConfigurationDigest = paas.ConfigurationValuesDigest(map[string]string{"MATRIX_GENERATION": "1", "MATRIX_SETTING": n.Starter.Setting})
	}
	return n, nil
}

func (o operator) inspectCapacity(ctx context.Context, n environment, key ed25519.PrivateKey) (domain.Capacity, error) {
	if o.sources == nil {
		return domain.Capacity{}, domain.ErrPublicationDenied
	}
	catalog, ok := o.sources.catalogs.For(n.Source)
	if !ok || devops.ValidateSourceConnectionSpec(n.Source) != nil ||
		devops.ValidateID("connection", string(n.Connection)) != nil || devops.ValidateResourceScope(n.Scope) != nil {
		return domain.Capacity{}, domain.ErrPublicationDenied
	}
	cert, err := o.read("git.crt")
	if err != nil {
		return domain.Capacity{}, err
	}
	roots, err := sourcetrust.EndpointPool(n.Source.EndpointOrigin, cert, time.Now().UTC())
	if err != nil {
		return domain.Capacity{}, err
	}
	token, err := o.read("hook-token")
	if err != nil {
		return domain.Capacity{}, err
	}
	defer clear(token)
	httpClient := client(roots)
	defer httpClient.CloseIdleConnections()
	repositories, err := catalog.ManagedRepositories(ctx, httpClient, n.Source, n.Connection, token)
	if err != nil {
		return domain.Capacity{}, mainline.ErrSource
	}
	registry, err := o.read("registry.crt")
	if err != nil {
		return domain.Capacity{}, err
	}
	c := domain.Capacity{Source: n.Source, Connection: n.Connection, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Scope: n.Scope, RegistryPin: domain.ContentDigest(registry), Repositories: repositories, ArtifactRepositories: n.ArtifactRepositories, Starter: n.Starter, Hosting: n.GrantRoot != ""}
	if o.workers != nil {
		c.Nodes = o.workers.Roster()
	}
	if c.Validate(sourcev1.ManagedRepository) != nil {
		return domain.Capacity{}, domain.ErrPublicationDenied
	}
	return c, nil
}

func (o operator) offer(ctx context.Context, n environment, key ed25519.PrivateKey) (mainline.Catalog, error) {
	c, err := o.inspectCapacity(ctx, n, key)
	if err != nil {
		return mainline.Catalog{}, err
	}
	h := domain.CapacityObservation{Capacity: c, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
	h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
	var state mainline.Catalog
	if err := o.send(ctx, n.Gateway, "source-connections/"+string(n.Connection)+"/capacity", h, &state, false, 0, ""); err != nil {
		return mainline.Catalog{}, err
	}
	if state.Digest != c.Digest() || state.Capacity.Digest() != c.Digest() {
		return mainline.Catalog{}, domain.ErrPublicationDenied
	}
	if len(state.Members) > domain.MaxPoolRoutes || (state.Policy.Version != 0 && state.Policy.Apply(state.Policy) != nil) {
		return mainline.Catalog{}, domain.ErrPublicationDenied
	}
	return state, nil
}

// The first grant keeps the original D20 directory on upgrade. Siblings have
// separate immutable assignments and journals. Never put a resource ID in a path.
func (o operator) route(p domain.ExecutorProfile, first bool) (operator, error) {
	if first {
		return o, nil
	}
	child := operator{access: o.access, sources: o.sources, account: o.root, root: filepath.Join(o.root, "route-"+p.Digest()[7:])}
	if err := os.Mkdir(child.root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return operator{}, err
	}
	actual, err := filepath.EvalSymlinks(child.root)
	fi, statErr := os.Lstat(child.root)
	if err != nil || actual != child.root || statErr != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return operator{}, domain.ErrPublicationDenied
	}
	return child, nil
}

func (o operator) prepare(ctx context.Context, n environment, state mainline.Catalog, p domain.ExecutorProfile, key ed25519.PrivateKey) (capacity, error) {
	c := state.Capacity
	expected, err := c.Register(domain.Registration{CapacityDigest: c.Digest(), Executor: p.ID, RepositoryID: p.Binding.ExternalRepositoryID, Authorized: true, Repository: p.Repository, Target: p.Target}, sourcev1.ManagedRepository)
	if err != nil || p != expected {
		return capacity{}, domain.ErrPublicationDenied
	}
	want := capacity{Gateway: n.Gateway, Registry: n.Registry, Socket: n.Socket, Profile: p}
	if _, err = os.Lstat(filepath.Join(o.root, "pool.json")); errors.Is(err, os.ErrNotExist) {
		cert, err := o.read("registry.crt")
		if err != nil {
			return capacity{}, err
		}
		if err = o.admitTarget(ctx, n, p, cert); err != nil {
			return capacity{}, err
		}
		grant := want
		grant.Profile.PublicKey = ""
		raw, err := json.Marshal(grant)
		if err != nil {
			return capacity{}, err
		}
		if err = storePrivate(o.root, "pool.json", raw); err != nil {
			return capacity{}, err
		}
	}
	// An admitted target may have advanced several generations. On restart
	// verify the frozen grant, never replace it with today's deployment.
	got, err := o.capacity(key)
	if err != nil || got != want {
		return capacity{}, domain.ErrPublicationDenied
	}
	return got, nil
}
