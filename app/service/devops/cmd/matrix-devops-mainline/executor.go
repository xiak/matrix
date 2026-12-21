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
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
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
	return c, c.Profile.Validate()
}

func (o operator) ensureHook(ctx context.Context, p domain.ExecutorProfile) error {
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
	return gitea.EnsureNativeHook(ctx, httpClient, p, token, secret)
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

func (o operator) synchronize(ctx context.Context, key ed25519.PrivateKey, c capacity, ready string) (string, bool, error) {
	p := c.Profile
	if ready == "paused" {
		ready = ""
	}
	h := domain.ExecutorHeartbeat{Profile: p, ObservedAt: time.Now().UTC().Truncate(time.Microsecond), ReadyFor: ready}
	h.Signature = hex.EncodeToString(ed25519.Sign(key, h.SigningBytes()))
	var state mainline.Executor
	if err := o.send(ctx, c.Gateway, "source-connections/"+string(p.Binding.SourceConnectionID)+"/executors", h, &state, false, 0, ""); err != nil {
		return ready, false, err
	}
	if state.Profile != p || state.Digest != p.Digest() {
		return "", false, domain.ErrPublicationDenied
	}
	if state.Assignment == nil {
		return "", false, nil
	}
	a := *state.Assignment
	grant, err := c.approved(a)
	if err != nil {
		return "", false, err
	}
	if a.Command.Paused {
		return "paused", false, nil
	}
	if ready == a.Digest() && state.Ready {
		return ready, true, nil
	}
	if err := o.bind(grant); err != nil {
		return "", false, err
	}
	// Independently verify the actual active source, not just the route
	// returned by the heartbeat endpoint, before installing a provider hook.
	var pipeline devops.Pipeline
	var binding devops.RepositoryBinding
	var source devops.SourceConnection
	if o.exchange(ctx, grant, "pipelines/"+string(a.Pipeline), nil, &pipeline) != nil || devops.ValidatePipeline(pipeline) != nil ||
		o.exchange(ctx, grant, "repository-bindings/"+string(pipeline.Draft.Spec.RepositoryBindingID), nil, &binding) != nil ||
		o.exchange(ctx, grant, "source-connections/"+string(p.Binding.SourceConnectionID), nil, &source) != nil {
		return "", false, mainline.ErrSource
	}
	initial := a.Command
	initial.Expected = 0
	verified, err := initial.Assign(p, pipeline, binding, source, nil)
	if err != nil || verified.Enrollment != a.Enrollment {
		return "", false, domain.ErrPublicationDenied
	}
	if err = o.ensureHook(ctx, p); err != nil {
		return "", false, mainline.ErrSource
	}
	return a.Digest(), false, nil
}

// Observe even during a long isolated build. One executor admits at most one
// reconciliation at a time. The server fences new claims on a stale heartbeat.
func (o operator) serve(ctx context.Context) error {
	key, err := o.signingKey()
	if err != nil {
		return err
	}
	defer clear(key)
	if err := o.register(ctx, key); err != nil {
		return err
	}
	c, err := o.capacity(key)
	if err != nil {
		return err
	}
	engine, err := runnersandboxdocker.New(c.Socket, o.root)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	ready := ""
	running := false
	var lastProbe time.Time
	for ctx.Err() == nil {
		next, err := o.capacity(key)
		if err != nil || next != c {
			return domain.ErrPublicationDenied
		}
		poll, cancel := context.WithTimeout(ctx, 20*time.Second)
		var enabled bool
		if time.Since(lastProbe) >= time.Minute {
			if report, e := engine.Preflight(poll); e == nil && report.Eligible {
				lastProbe = time.Now()
			} else {
				err = mainline.ErrBuild
			}
		}
		if err == nil {
			ready, enabled, err = o.synchronize(poll, key, c, ready)
		}
		cancel()
		if err != nil {
			fmt.Fprintln(os.Stderr, "executor observation pending")
		}
		if err == nil && !running && (enabled || ready == "paused") {
			running = true
			mode := "reconcile"
			if !enabled {
				mode = "recovery"
			}
			go func() { done <- o.reconcile(ctx, mode) }()
		}
		select {
		case <-ctx.Done():
			if running {
				<-done
			}
			return nil
		case <-time.After(4 * time.Second):
		}
		if running {
			select {
			case err := <-done:
				running = false
				if err != nil {
					fmt.Fprintln(os.Stderr, "delivery reconciliation pending")
				}
			default:
			}
		}
	}
	return nil
}
