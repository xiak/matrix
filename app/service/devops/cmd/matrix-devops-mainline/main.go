// The installed agent accepts one private, revision-scoped policy. Only signed
// source events and a successful Matrix check can select a merge to build.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/mainlinefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnersandboxdocker"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnerworkspacefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

// All provider calls use the installation's pinned HTTP client. Discovering
// repositories, maintaining callbacks, reading review facts and fetching a
// merge are independent capabilities, each selected before opening secrets.
type repositoryCatalog interface {
	port.SourceAdapter
	ManagedRepositories(context.Context, *http.Client, devops.SourceConnectionSpec, devops.ResourceID, []byte) ([]devops.RepositoryBindingSpec, error)
}

type hookWriter interface {
	port.SourceAdapter
	EnsureNativeHook(context.Context, *http.Client, domain.ExecutorProfile, []byte, []byte) error
}

type mergeReader interface {
	port.SourceAdapter
	ObserveMerge(context.Context, *http.Client, []byte, devops.SourceConnectionSpec, domain.MergeProbe) (domain.MergeObservation, error)
}

type mergeFetcher interface {
	port.SourceAdapter
	FetchMerge(context.Context, *http.Client, []byte, devops.PipelineRun, devops.RepositoryBinding, devops.SourceConnection, string, io.Writer) error
}

type managedSources struct {
	catalogs port.SourceAdapters[repositoryCatalog]
	hooks    port.SourceAdapters[hookWriter]
	reviews  port.SourceAdapters[mergeReader]
	merges   port.SourceAdapters[mergeFetcher]
}

func installedSources() (*managedSources, error) {
	provider := gitea.NewAdapter()
	catalogs, cErr := port.RegisterSourceAdapters[repositoryCatalog](provider)
	hooks, hErr := port.RegisterSourceAdapters[hookWriter](provider)
	reviews, rErr := port.RegisterSourceAdapters[mergeReader](provider)
	merges, mErr := port.RegisterSourceAdapters[mergeFetcher](provider)
	if err := errors.Join(cErr, hErr, rErr, mErr); err != nil {
		return nil, err
	}
	return &managedSources{catalogs: catalogs, hooks: hooks, reviews: reviews, merges: merges}, nil
}

type operator struct {
	sources *managedSources
	access  *gatewayAccess
	workers *mainline.Fleet
	root    string // Per-route journal and immutable approval.
	account string // Installation-owned secrets, outside every build root.
}
type request struct {
	Target      domain.DeliveryTarget `json:"target,omitzero"`
	Destination domain.Destination    `json:"destination"`
	Gateway     string                `json:"gateway"`
	Registry    string                `json:"registry"`
	Socket      string                `json:"runnerSocket"`
}

var gateway = regexp.MustCompile(`^https?://127\.0\.0\.1:[1-9][0-9]{0,4}$`)

func (o operator) accountRoot() string {
	if o.account != "" {
		return o.account
	}
	return o.root
}

func (o operator) read(name string) ([]byte, error) {
	dir := o.root
	if o.account != "" && name != "pool.json" && name != "request.json" {
		dir = o.account
	}
	return processconfig.ReadFile(filepath.Join(dir, name), 16384, true)
}

func (o operator) grant() (request, error) {
	var req request
	raw, err := o.read("request.json")
	if err != nil {
		return req, domain.ErrPublicationDenied
	}
	if devops.Decode(bytes.NewReader(raw), &req) != nil || !gateway.MatchString(req.Gateway) ||
		!oci.ValidOrigin(req.Registry) || req.Destination.Validate() != nil ||
		!filepath.IsAbs(req.Socket) || filepath.Clean(req.Socket) != req.Socket {
		return request{}, domain.ErrPublicationDenied
	}
	return req, nil
}

func client(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (o operator) exchange(ctx context.Context, grant request, path string, cmd, dst any) error {
	return o.call(ctx, grant, path, cmd, dst, false, 0, "")
}

func (o operator) call(ctx context.Context, grant request, path string, cmd, dst any, hosting bool, version uint64, key string) error {
	req, err := o.grant()
	if err != nil || req != grant {
		return domain.ErrPublicationDenied
	}
	return o.send(ctx, req.Gateway, path, cmd, dst, hosting, version, key)
}
func (o operator) send(ctx context.Context, origin, path string, cmd, dst any, hosting bool, version uint64, key string) error {
	var err error
	product, file := "devops", "gateway-token"
	if hosting {
		product, file = "paas", "hosting-token"
	}
	method := http.MethodGet
	if cmd != nil {
		method = http.MethodPost
	}
	access, operation := o.access.product(hosting), method+" "+origin+"/"+path
	token, fingerprint, err := access.load(o, file, operation)
	if err != nil {
		return err
	}
	defer clear(token)
	var roots *x509.CertPool
	if raw, err := o.read("gateway.crt"); err == nil {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return domain.ErrPublicationDenied
		}
	} else if _, err := os.Lstat(filepath.Join(o.accountRoot(), "gateway.crt")); !errors.Is(err, os.ErrNotExist) {
		return domain.ErrPublicationDenied
	}
	c := client(roots)
	defer c.CloseIdleConnections()
	var raw []byte
	if cmd != nil {
		if raw, err = json.Marshal(cmd); err != nil {
			return domain.ErrPublicationDenied
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, origin+"/api/platform/"+product+"/v1/"+path, bytes.NewReader(raw))
	if err != nil {
		return domain.ErrPublicationDenied
	}
	r.Header.Set("Authorization", "Bearer "+string(token))
	if cmd != nil {
		r.Header.Set("Content-Type", "application/json")
		if hosting {
			if version == 0 || key == "" {
				return domain.ErrPublicationDenied
			}
			r.Header.Set("If-Match", strconv.Quote(strconv.FormatUint(version, 10)))
		} else {
			key = domain.ContentDigest(raw)
		}
		r.Header.Set("Idempotency-Key", key)
	}
	resp, err := c.Do(r)
	if err != nil {
		return mainline.ErrSource
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !(hosting && cmd != nil && resp.StatusCode == http.StatusAccepted) {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return access.reject(fingerprint, operation, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusConflict {
			return mainline.ErrStale
		}
		if resp.StatusCode >= 500 {
			return mainline.ErrSource
		}
		return domain.ErrPublicationDenied
	}
	if devops.Decode(resp.Body, dst) != nil {
		return mainline.ErrEvidence
	}
	return nil
}
func (o operator) source(ctx context.Context, grant request, a mainline.Approval) (mainline.Approval, domain.MainlineSource, error) {
	var s domain.MainlineSource
	get := func(collection string, id devops.ResourceID, dst any) bool {
		return devops.ValidateID(collection, string(id)) == nil && o.exchange(ctx, grant, collection+"/"+string(id), nil, dst) == nil
	}
	if a.Destination != grant.Destination || devops.ValidatePipelineRunID("runId", a.RunID) != nil ||
		!get("runs", a.RunID, &s.Run) || devops.ValidatePipelineRun(s.Run) != nil ||
		!get("pipelines", a.Destination.PipelineID, &s.Pipeline) || !get("repository-bindings", s.Run.Input.RepositoryBindingID, &s.Binding) ||
		!get("source-connections", s.Binding.Spec.SourceConnectionID, &s.Connection) {
		return a, s, domain.ErrPublicationDenied
	}
	return a, s, nil
}
func (o operator) withSource(origin string, work func(*http.Client, []byte) error) error {
	cert, err := o.read("git.crt")
	if err != nil {
		return err
	}
	roots, err := sourcetrust.EndpointPool(origin, cert, time.Now().UTC())
	if err != nil {
		return err
	}
	secret, err := o.read("fetch")
	if err != nil {
		return err
	}
	defer clear(secret)
	c := client(roots)
	defer c.CloseIdleConnections()
	return work(c, secret)
}

func (o operator) inspectMerge(ctx context.Context, env environment, q domain.MergeProbe) (domain.MergeObservation, error) {
	var answer domain.MergeObservation
	if o.sources == nil {
		return answer, domain.ErrPublicationDenied
	}
	reader, ok := o.sources.reviews.For(env.Source)
	if !ok || !q.Matches(env.Scope, env.Connection, env.Source) {
		return answer, domain.ErrPublicationDenied
	}
	err := o.withSource(env.Source.EndpointOrigin, func(c *http.Client, secret []byte) error {
		var e error
		answer, e = reader.ObserveMerge(ctx, c, secret, env.Source, q)
		return e
	})
	return answer, err
}

func (o operator) fetch(ctx context.Context, s domain.MainlineSource, commit string) ([]byte, error) {
	var archive bytes.Buffer
	if o.sources == nil {
		return nil, domain.ErrPublicationDenied
	}
	fetcher, ok := o.sources.merges.For(s.Connection.Spec)
	if !ok || devops.ValidateSourceConnection(s.Connection) != nil ||
		s.Binding.Metadata.Scope != s.Connection.Metadata.Scope ||
		s.Binding.Spec.SourceConnectionID != s.Connection.Metadata.ID {
		return nil, domain.ErrPublicationDenied
	}
	if err := o.withSource(s.Connection.Spec.EndpointOrigin, func(c *http.Client, secret []byte) error {
		return fetcher.FetchMerge(ctx, c, secret, s.Run, s.Binding, s.Connection, commit, &archive)
	}); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

func (o operator) run(ctx context.Context, grant request, approval mainline.Approval, beforePublish func() error) (domain.ArtifactVersion, *domain.GoInventory, error) {
	work := filepath.Join(o.root, "workspace")
	if err := os.Mkdir(work, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return domain.ArtifactVersion{}, nil, mainline.ErrBuild
	}
	if i, err := os.Lstat(work); err != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
		return domain.ArtifactVersion{}, nil, mainline.ErrBuild
	}
	journal := mainlinefile.Journal{Root: o.root}
	var inventory *domain.GoInventory
	service := mainline.Service{
		Current: func(ctx context.Context) (mainline.Approval, domain.MainlineSource, error) {
			return o.source(ctx, grant, approval)
		},
		Fetch: o.fetch,
		Build: func(ctx context.Context, archive []byte) ([]byte, error) {
			if o.workers != nil {
				return o.workers.Build(ctx, grant.Destination.Package, archive)
			}
			sandbox, err := runnersandboxdocker.New(grant.Socket, work)
			if err != nil {
				return nil, err
			}
			return runnerworkspacefile.BuildSnapshot(ctx, work, archive, func(ctx context.Context, effect, root string) ([]byte, error) {
				return sandbox.BuildMainline(ctx, effect, root, grant.Destination.Package)
			})
		},
		Package: func(input domain.MainlineInput, raw []byte) (string, func(context.Context, bool) error, error) {
			image, err := oci.Build(input, raw)
			if err != nil {
				return "", nil, err
			}
			inventory, err = oci.Inventory(raw)
			if err != nil {
				return "", nil, err
			}
			return image.Digest(), func(ctx context.Context, write bool) error {
				cert, err := o.read("registry.crt")
				if err != nil {
					return err
				}
				reader, err := o.read("registry-reader")
				if err != nil {
					return err
				}
				defer clear(reader)
				writer, err := o.read("registry-writer")
				if err != nil {
					return err
				}
				defer clear(writer)
				registry, err := oci.NewRegistry(input.Destination, grant.Registry, cert, writer, reader)
				if err != nil {
					return err
				}
				defer registry.Close()
				return registry.Confirm(ctx, input, image, write)
			}, nil
		},
		Record: func(v domain.ArtifactVersion, confirmed bool) (bool, error) {
			if !confirmed {
				if err := beforePublish(); err != nil {
					return false, err
				}
			}
			return journal.Record(v, confirmed)
		},
	}
	v, err := service.Deliver(ctx)
	if err != nil {
		return domain.ArtifactVersion{}, nil, err
	}
	return v, inventory, nil
}

func (o operator) reconcile(ctx context.Context, mode string) error {
	grant, err := o.grant()
	if err != nil {
		return err
	}
	secret, err := o.signingKey()
	if err != nil {
		return err
	}
	defer clear(secret)
	e := domain.Enrollment{Destination: grant.Destination, Target: grant.Target, PublicKey: hex.EncodeToString(secret.Public().(ed25519.PublicKey))}
	if e.Validate() != nil {
		return domain.ErrPublicationDenied
	}
	endpoint := "pipelines/" + string(e.Destination.PipelineID) + "/delivery"
	if mode == "enroll" {
		var active domain.Enrollment
		if err := o.exchange(ctx, grant, endpoint+"/activate", e, &active); err != nil {
			return err
		}
		if active != e {
			return domain.ErrPublicationDenied
		}
		return nil
	}
	var state mainline.Timeline
	if err := o.exchange(ctx, grant, endpoint, nil, &state); err != nil {
		return err
	}
	if state.Enrollment == nil || *state.Enrollment != e || state.PipelineID != e.Destination.PipelineID ||
		state.ProjectID != e.Destination.ProjectID || state.Revision != e.Destination.RevisionDigest {
		return domain.ErrPublicationDenied
	}
	if len(state.Deliveries) == 0 {
		if mode == "rollback" {
			return domain.ErrPublicationDenied
		}
		return nil
	}
	// The default branch tip is re-read from Gitea twice, including immediately
	// before publishing. Older candidates cannot displace the current head.
	current := state.Deliveries[0]
	for _, item := range state.Deliveries {
		if item.Phase == domain.Deploying || item.Phase == domain.RollingBack {
			current = item
			break
		}
	}
	c := current.Candidate
	var handoff domain.Handoff
	var inventory *domain.GoInventory
	transition := func(phase domain.DeliveryPhase, v *domain.ArtifactVersion) error {
		change := domain.Transition{RunID: c.RunID, Commit: c.Commit, Expected: current.Version, Phase: phase, Artifact: v, Handoff: handoff}
		if phase == domain.Published {
			if inventory == nil || inventory.Validate() != nil {
				return mainline.ErrEvidence
			}
			change.Inventory = inventory
		}
		s := domain.SignedTransition{Change: change, Signature: hex.EncodeToString(ed25519.Sign(secret, change.SigningBytes(e)))}
		var next domain.Delivery
		reportCtx := ctx
		if phase == domain.BuildFailed && ctx.Err() != nil {
			// A controlled stop can release an interrupted build after sandbox
			// cleanup. The expected version fences a late or duplicated report.
			// An ambiguous registry write keeps its lease and must be verified.
			var stop context.CancelFunc
			reportCtx, stop = context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
			defer stop()
		}
		if err := o.exchange(reportCtx, grant, endpoint+"/transitions", s, &next); err != nil {
			return err
		}
		if next.Phase != phase || next.Candidate != c || next.Version != current.Version+1 {
			return mainline.ErrStale
		}
		current = next
		return nil
	}
	// Existing operator-enrolled consoles record the same durable decision.
	if mode == "rollback" && state.Executor != nil && state.Rollback == nil && current.Artifact != nil && (current.Phase == domain.Deployed || current.Phase == domain.DeployFailed) {
		r := domain.RollbackRequest{RunID: c.RunID, Version: current.Version, ArtifactID: devops.ResourceID(current.Artifact.ID), Deployment: e.Target.Deployment, Generation: current.Handoff.Generation, Previous: current.Handoff.Previous}
		var receipt domain.RollbackRequest
		if o.exchange(ctx, grant, endpoint+"/rollback", r, &receipt) != nil || receipt != r {
			return mainline.ErrStale
		}
	}
	if state.Rollback != nil && state.Rollback.Matches(e, current) {
		mode = "rollback"
	}
	if mode == "recovery" && current.Phase != domain.RollingBack && current.Phase != domain.Deploying {
		return nil
	}
	if e.Target != (domain.DeliveryTarget{}) && current.Artifact != nil {
		return mainline.ReconcileHosting(ctx, hostingAPI{o, grant}, e, current, state, mode == "rollback", func(p domain.DeliveryPhase, h domain.Handoff) error { handoff = h; return transition(p, nil) })
	}
	if mode == "rollback" {
		return domain.ErrPublicationDenied
	}
	if !current.Claimable(time.Now().UTC()) {
		return nil
	}
	if err := transition(domain.Building, nil); err != nil {
		return err
	}
	approval := mainline.Approval{RunID: c.RunID, MergeCommit: c.Commit, Destination: grant.Destination}
	v, inventory, err := o.run(ctx, grant, approval, func() error { return transition(domain.Publishing, nil) })
	if err != nil {
		phase := domain.BuildFailed
		if current.Phase == domain.Publishing {
			phase = domain.PublishFailed
		}
		if reportErr := transition(phase, nil); reportErr != nil {
			return reportErr
		}
		return err
	}
	return transition(domain.Published, &v)
}

func main() {
	if len(os.Args) != 3 || (os.Args[1] != "serve" && os.Args[1] != "enroll" && os.Args[1] != "watch" && os.Args[1] != "reconcile" && os.Args[1] != "rollback") ||
		!filepath.IsAbs(os.Args[2]) || filepath.Clean(os.Args[2]) != os.Args[2] {
		os.Exit(2)
	}
	root := os.Args[2]
	info, err := os.Lstat(root)
	actual, resolveErr := filepath.EvalSymlinks(root)
	if err != nil || resolveErr != nil || actual != root || !info.IsDir() || info.Mode().Perm() != 0700 {
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sources, err := installedSources()
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid source adapter configuration")
		os.Exit(2)
	}
	op := operator{root: root, access: &gatewayAccess{}, sources: sources}
	if os.Args[1] == "serve" {
		if err := op.serve(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "executor configuration rejected")
			os.Exit(1)
		}
		return
	}
	for ctx.Err() == nil {
		err := op.reconcile(ctx, os.Args[1])
		delay := 4 * time.Second
		if err != nil {
			// Never include source, filesystem, transport or registry errors.
			for _, reason := range []error{domain.ErrPublicationDenied, mainline.ErrStale, mainline.ErrBuild, mainline.ErrEvidence, mainline.ErrPublish, mainline.ErrSource} {
				if errors.Is(err, reason) {
					fmt.Fprintln(os.Stderr, reason)
					break
				}
			}
			if os.Args[1] != "watch" {
				os.Exit(1)
			}
			delay = 12 * time.Second
		}
		if os.Args[1] != "watch" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (o operator) signingKey() (ed25519.PrivateKey, error) {
	seed, err := o.read("signer")
	if err != nil {
		return nil, domain.ErrPublicationDenied
	}
	defer clear(seed)
	key, err := hex.DecodeString(string(seed))
	defer clear(key)
	if err != nil || len(key) != ed25519.SeedSize {
		return nil, domain.ErrPublicationDenied
	}
	return ed25519.NewKeyFromSeed(key), nil
}
