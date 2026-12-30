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

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/kvm"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnersandboxdocker"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

// Installed alongside the isolated runner. No project, pipeline, revision,
// build argument or MR is known until a console assignment is accepted.
type capacity struct {
	Gateway  string                 `json:"gateway"`
	Registry string                 `json:"registry"`
	Socket   string                 `json:"runnerSocket"`
	Profile  domain.ExecutorProfile `json:"profile"`
}

func (o operator) capacity(key ed25519.PrivateKey) (capacity, error) {
	var c capacity
	raw, err := o.read("pool.json")
	if err != nil || devops.Decode(bytes.NewReader(raw), &c) != nil || !gateway.MatchString(c.Gateway) || !oci.ValidOrigin(c.Registry) ||
		!filepath.IsAbs(c.Socket) || filepath.Clean(c.Socket) != c.Socket || c.Profile.PublicKey != "" {
		return capacity{}, domain.ErrPublicationDenied
	}
	c.Profile.PublicKey = hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if _, ok := sourcetrust.PublicOrigin(c.Profile.Source.EndpointOrigin); !ok {
		return capacity{}, domain.ErrPublicationDenied
	}
	return c, c.Profile.Validate(sourcev1.ManagedRepository)
}

func (o operator) ensureHook(ctx context.Context, p domain.ExecutorProfile) error {
	if o.sources == nil {
		return domain.ErrPublicationDenied
	}
	writer, ok := o.sources.hooks.For(p.Source)
	if !ok || p.Validate(sourcev1.ManagedRepository) != nil {
		return domain.ErrPublicationDenied
	}
	cert, err := o.read("git.crt")
	if err != nil {
		return err
	}
	roots, err := sourcetrust.EndpointPool(p.Source.EndpointOrigin, cert, time.Now().UTC())
	if err != nil {
		return err
	}
	token, err := o.read("hook-token")
	if err != nil {
		return err
	}
	defer clear(token)
	secret, err := o.read("webhook")
	if err != nil {
		return err
	}
	defer clear(secret)
	httpClient := client(roots)
	defer httpClient.CloseIdleConnections()
	return writer.EnsureNativeHook(ctx, httpClient, p, token, secret)
}

func (c capacity) approved(a domain.Assignment) (request, error) {
	p, e := c.Profile, a.Enrollment
	d := e.Destination
	if e.Validate() != nil || d.Scope != p.Scope || d.RegistryPin != p.RegistryPin || d.Repository != p.Repository ||
		d.PipelineID != a.Pipeline || d.Package != a.Command.Package || d.RevisionDigest != a.Command.Revision ||
		a.Command.ProfileDigest != p.Digest() || a.Command.ExecutorID != p.ID || a.Version != a.Command.Expected+1 ||
		e.PublicKey != p.PublicKey || a.Command.Deploy != (e.Target != (domain.DeliveryTarget{})) ||
		(a.Command.Deploy && e.Target != p.Target) {
		return request{}, domain.ErrPublicationDenied
	}
	return request{Gateway: c.Gateway, Registry: c.Registry, Socket: c.Socket, Destination: d, Target: e.Target}, nil
}

// The private grant is derived, never uploaded. A crash may leave a temp
// file, but no partial policy or silent replacement of an approved route.
func (o operator) bind(grant request) error {
	if _, err := os.Lstat(filepath.Join(o.root, "request.json")); errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(o.root, ".assignment-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(grant)
		if err == nil {
			err = f.Sync()
		}
		err = errors.Join(err, f.Close())
		if err != nil {
			return err
		}
		if err = os.Link(f.Name(), filepath.Join(o.root, "request.json")); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	actual, err := o.grant()
	if err != nil || actual != grant {
		return domain.ErrPublicationDenied
	}
	return nil
}

func (o operator) synchronize(ctx context.Context, key ed25519.PrivateKey, c capacity, hook domain.ExecutorProfile, ready string) (string, string, error) {
	p := c.Profile
	h := domain.ExecutorHeartbeat{Profile: p, ObservedAt: time.Now().UTC().Truncate(time.Microsecond), ReadyFor: ready}
	h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
	var state mainline.Executor
	if err := o.send(ctx, c.Gateway, "source-connections/"+string(p.Binding.SourceConnectionID)+"/executors", h, &state, false, 0, ""); err != nil {
		return ready, "", err
	}
	if state.Profile != p || state.Digest != p.Digest() {
		return "", "", domain.ErrPublicationDenied
	}
	if state.Assignment == nil {
		return "", "", nil
	}
	a := *state.Assignment
	grant, err := c.approved(a)
	if err != nil {
		return "", "", err
	}
	if a.Command.Paused {
		return "", "recovery", nil
	}
	if ready == a.Digest() && state.Ready {
		return ready, "reconcile", nil
	}
	if err := o.bind(grant); err != nil {
		return "", "", err
	}
	// Independently verify the actual active source, not just the route
	// returned by the heartbeat endpoint, before installing a provider hook.
	var pipeline devops.Pipeline
	var revision devops.PipelineRevision
	var binding devops.RepositoryBinding
	var source devops.SourceConnection
	if o.exchange(ctx, grant, "pipelines/"+string(a.Pipeline), nil, &pipeline) != nil || devops.ValidatePipeline(pipeline) != nil ||
		pipeline.Metadata.ID != a.Pipeline || pipeline.ActiveRevision == nil ||
		o.exchange(ctx, grant, "pipelines/"+string(a.Pipeline)+"/revisions/"+string(pipeline.ActiveRevision.ID), nil, &revision) != nil ||
		o.exchange(ctx, grant, "repository-bindings/"+string(pipeline.Draft.Spec.RepositoryBindingID), nil, &binding) != nil ||
		o.exchange(ctx, grant, "source-connections/"+string(p.Binding.SourceConnectionID), nil, &source) != nil {
		return "", "", mainline.ErrSource
	}
	initial := a.Command
	initial.Expected = 0
	verified, err := initial.Assign(p, pipeline, revision, binding, source, nil, sourcev1.ManagedRepository)
	if err != nil || verified.Enrollment != a.Enrollment {
		return "", "", domain.ErrPublicationDenied
	}
	if hook.Binding != p.Binding || hook.Source != p.Source || hook.Scope != p.Scope || hook.PublicKey != p.PublicKey {
		return "", "", domain.ErrPublicationDenied
	}
	if err = o.ensureHook(ctx, hook); err != nil {
		return "", "", mainline.ErrSource
	}
	return a.Digest(), "", nil
}

// A route owns its heartbeat, workspace and approval. Its process can be
// restarted without copying secrets or changing another route's assignment.
type routeState struct {
	operator
	capacity capacity
	hook     domain.ExecutorProfile
	ready    string
	running  bool
}

type poolAgent struct {
	operator
	key       ed25519.PrivateKey
	env       environment
	routes    []*routeState
	machines  mainline.Machines
	policy    domain.PoolPolicy
	verifying int
	cursor    int
}

func (a *poolAgent) discover(ctx context.Context) error {
	if a.env.Connection == "" {
		return nil
	}
	// Never query Gitea while the gateway rejects this pool's proof.
	endpoint := "POST " + a.env.Gateway + "/source-connections/" + string(a.env.Connection) + "/"
	token, _, err := a.access.product(false).load(a.operator, "gateway-token", endpoint+"capacity", endpoint+"executors")
	clear(token)
	if err != nil {
		return err
	}
	cat, err := a.offer(ctx, a.env, a.key)
	if err != nil {
		return err
	}
	if cat.Policy.Nodes != "" && (a.workers == nil || !cat.Capacity.Supports(cat.Policy)) {
		return domain.ErrPublicationDenied
	}
	a.policy, a.verifying = cat.Policy, cat.Verifying
	next := make([]*routeState, 0, len(cat.Members))
	var pending error
	for i, member := range cat.Members {
		node, err := a.route(member, i == 0)
		if err != nil {
			pending = err
			continue
		}
		c, err := node.prepare(ctx, a.env, cat, member, a.key)
		if err != nil {
			pending = err
			continue
		}
		route := &routeState{operator: node, capacity: c, hook: member}
		for _, old := range a.routes {
			if old.capacity == c && old.operator == node {
				route = old
				break
			}
		}
		// One signed webhook per repository. The provider event is admitted
		// separately against every active matching pipeline revision.
		for _, first := range cat.Members[:i] {
			if first.Binding == member.Binding {
				route.hook = first
				break
			}
		}
		next = append(next, route)
	}
	a.routes = next
	if pending != nil {
		fmt.Fprintln(os.Stderr, "one or more pool routes unavailable")
	}
	return nil
}

// Apply a fresh policy only after checking this poll's authority. Pausing
// drains outstanding tickets and prevents a stale roster granting new ones.
func (a *poolAgent) observe(ctx context.Context) (map[*routeState]string, error) {
	err := a.discover(ctx)
	if err != nil {
		a.suspend()
		if errors.Is(err, domain.ErrPublicationDenied) {
			return nil, err
		}
	}
	modes := map[*routeState]string{}
	var observationErr error
	for _, r := range a.routes {
		if err != nil && r.ready == "" {
			continue
		}
		next, mode, e := r.synchronize(ctx, a.key, r.capacity, r.hook, r.ready)
		r.ready = next
		if gatewayRefused(e) {
			a.suspend()
			return nil, e
		}
		if e != nil {
			observationErr = e
			fmt.Fprintln(os.Stderr, "executor observation pending")
			continue
		}
		if err != nil && mode != "" {
			mode = "recovery"
		}
		modes[r] = mode
	}
	if observationErr != nil && len(modes) == 0 {
		a.suspend()
		return nil, observationErr
	}
	if err == nil && a.workers != nil {
		a.workers.Configure(a.policy, a.verifying)
		if a.machines != nil {
			if e := a.workers.Reconcile(ctx, a.machines); e != nil {
				fmt.Fprintln(os.Stderr, "machine reconciliation pending")
			}
		}
	}
	return modes, err
}

func (a *poolAgent) suspend() {
	if a.workers != nil {
		policy := a.policy
		policy.Paused = true
		a.workers.Configure(policy, 0)
	}
}

// Rotate the first opportunity on every poll. The database admission check
// also accounts for MR workers, concurrent agents, and unexpired leases.
func (a *poolAgent) schedule(ctx context.Context, modes map[*routeState]string, busy int, done chan<- *routeState) {
	n := len(a.routes)
	if n == 0 {
		return
	}
	limit := a.policy.Parallelism
	if a.policy.Version == 0 {
		limit = 1
	}
	for offset := 0; offset < n; offset++ {
		r := a.routes[(a.cursor+offset)%n]
		mode := modes[r]
		if r.running || mode == "" {
			continue
		}
		if a.policy.Paused {
			mode = "recovery"
		}
		if mode != "recovery" && busy >= limit {
			continue
		}
		r.running = true
		busy++
		op := r.operator
		op.workers = nil
		if a.policy.Nodes != "" {
			op.workers = a.workers
		}
		go func() {
			defer func() { done <- r }()
			if err := op.reconcile(ctx, mode); err != nil {
				reason := "delivery reconciliation pending"
				for _, known := range []error{mainline.ErrBuild, mainline.ErrSource, mainline.ErrPublish, mainline.ErrStale, mainline.ErrEvidence, domain.ErrPublicationDenied} {
					if errors.Is(err, known) {
						reason = known.Error()
						break
					}
				}
				fmt.Fprintln(os.Stderr, reason)
			}
		}()
	}
	a.cursor = (a.cursor + 1) % n
}

func (o operator) serve(ctx context.Context) error {
	key, err := o.signingKey()
	if err != nil {
		return err
	}
	defer clear(key)
	a := poolAgent{operator: o, key: key}
	if _, err = os.Lstat(filepath.Join(o.root, "environment.json")); errors.Is(err, os.ErrNotExist) {
		// Existing operator-enrolled installations have a private pool.json only.
		c, err := o.capacity(key)
		if err != nil {
			return err
		}
		a.routes = []*routeState{{operator: o, capacity: c, hook: c.Profile}}
		a.env.Socket = c.Socket
	} else {
		a.env, err = o.environment()
		if err != nil {
			return err
		}
	}
	if a.env.Workers != nil {
		if a.env.Workers.Hosting != nil && a.env.Workers.Publication == nil {
			return domain.ErrPublicationDenied
		}
		if a.env.Workers.Publication != nil && a.env.Workers.Build == nil {
			return domain.ErrPublicationDenied
		}
		var builds *buildStation
		if a.env.Workers.Build != nil {
			if a.env.Workers.Verification == nil {
				return domain.ErrPublicationDenied
			}
			builds = newBuildStation(ctx)
			defer builds.close()
		}
		if cfg := a.env.Workers; cfg.Verification != nil && (cfg.Heartbeat == nil || cfg.HostDirectory != "") {
			return domain.ErrPublicationDenied
		}
		if dir := a.env.Workers.HostDirectory; dir != "" {
			a.machines, err = kvm.Open(dir)
			if err != nil {
				return err
			}
		}
		pool, stop, err := o.listenWorkers(a.env)
		if err != nil {
			return err
		}
		defer stop()
		a.workers = pool
		if a.env.Workers.Integration != nil {
			stopIntegration, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.MergeObservationPath, nil)
			if err != nil {
				return err
			}
			defer stopIntegration()
		}
		if a.env.Workers.Probe != nil {
			stopProbes, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.NodeReportPath, builds)
			if err != nil {
				return err
			}
			defer stopProbes()
		}
		if a.env.Workers.Heartbeat != nil {
			stopHeartbeat, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.HeartbeatPath, builds)
			if err != nil {
				return err
			}
			defer stopHeartbeat()
			if a.env.Workers.Verification != nil {
				stopVerification, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.VerificationWindowPath, builds)
				if err != nil {
					return err
				}
				defer stopVerification()
			}
			if builds != nil {
				stopBuild, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.RouteBuildPath, builds)
				if err != nil {
					return err
				}
				defer stopBuild()
				if a.env.Workers.Publication != nil {
					stopPublisher, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.RoutePublicationPath, builds)
					if err != nil {
						return err
					}
					defer stopPublisher()
					if a.env.Workers.Hosting != nil {
						stopHosting, err := a.operator.listenPoolEndpoint(a.env, key, executorgatewayhttp.RouteHostingPath, builds)
						if err != nil {
							return err
						}
						defer stopHosting()
					}
				}
			}
			// Service execution never falls back to a user token, machine
			// provisioning or the legacy all-in-one delivery loop.
			<-ctx.Done()
			return nil
		}
	}
	engine, err := runnersandboxdocker.New(a.env.Socket, o.root)
	if err != nil {
		return err
	}
	done := make(chan *routeState, domain.MaxPoolRoutes)
	active := map[*routeState]bool{}
	defer func() {
		for len(active) > 0 {
			delete(active, <-done)
		}
	}()
	var lastProbe time.Time
	var lastDenial error
	for ctx.Err() == nil {
		poll, cancel := context.WithTimeout(ctx, 20*time.Second)
		if a.workers != nil {
			lastProbe = time.Now()
		} else if time.Since(lastProbe) >= time.Minute {
			if report, e := engine.Preflight(poll); e == nil && report.Eligible {
				lastProbe = time.Now()
			}
		}
		var modes map[*routeState]string
		if time.Since(lastProbe) < time.Minute {
			modes, err = a.observe(poll)
			if err != nil && !gatewayRefused(err) {
				fmt.Fprintln(os.Stderr, "pool discovery pending")
			}
			if gatewayRefused(err) && !errors.Is(lastDenial, err) {
				fmt.Fprintln(os.Stderr, err)
			}
			lastDenial = err
		}
		cancel()
		for len(done) > 0 {
			r := <-done
			r.running = false
			delete(active, r)
		}
		if ctx.Err() != nil {
			return nil
		}
		a.schedule(ctx, modes, len(active), done)
		for _, r := range a.routes {
			if r.running {
				active[r] = true
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(4 * time.Second):
		}
	}
	return nil
}
