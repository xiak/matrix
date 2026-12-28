package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/mainlinefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// One bounded slot per installed route. The lease is durable at DevOps.
// Nothing starts on the signing round trip or on a verification poll.
type buildStation struct {
	latest  atomic.Pointer[inspectedPool]
	life    context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	tasks   map[string]*localBuild
	running sync.WaitGroup
}
type localBuild struct {
	task   string
	until  time.Time
	result *domain.SignedTransition
}

func newBuildStation(parent context.Context) *buildStation {
	ctx, cancel := context.WithCancel(parent)
	return &buildStation{life: ctx, cancel: cancel, tasks: map[string]*localBuild{}}
}
func (b *buildStation) close() {
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	b.running.Wait()
}

func (h *nodeProbeReceiver) signBuild(q domain.BuildRequest, c domain.Transition) *domain.SignedTransition {
	return &domain.SignedTransition{Change: c, Signature: hex.EncodeToString(ed25519.Sign(h.key, c.SigningBytes(q.Challenge.Assignment.Enrollment)))}
}

func (h *nodeProbeReceiver) exchangeBuild(q domain.BuildRequest) (domain.BuildReply, error) {
	var empty domain.BuildReply
	c := q.Challenge
	r := domain.DeliveryRoute{Pool: h.pool, RevisionID: c.RevisionID, BindingID: c.BindingID, BindingDigest: c.BindingDigest, Assignment: c.Assignment}
	b := h.builds
	if !q.Valid(r, time.Now()) || !h.workers.AcceptsBuild(c.Renewal, q.PoolVersion) {
		return empty, domain.ErrPublicationDenied
	}
	o, p, ok := h.approvedRoute(c, &b.latest)
	if !ok || p.Source != q.Source.Connection.Spec || p.Binding != q.Source.Binding.Spec {
		return empty, domain.ErrPublicationDenied
	}
	if q.Claim == nil {
		return domain.BuildReply{Transition: h.signBuild(q, q.ClaimStatement())}, nil
	}
	reply, err := h.scheduleBuild(b, o, r, q)
	if err != nil || reply.Transition == nil || reply.Transition.Change.Phase != domain.Built {
		return reply, err
	}
	// A restart and a live retry must give the same answer. Verify the durable
	// receipt and binary again, outside the station lock, before returning it.
	stored, err := (mainlinefile.Journal{Root: o.root}).Staged(q.Task(), r.Assignment.Enrollment)
	if err != nil || stored == nil || stored.Signature != reply.Transition.Signature {
		return empty, domain.ErrPublicationDenied
	}
	return domain.BuildReply{Transition: stored}, nil
}

func (h *nodeProbeReceiver) scheduleBuild(b *buildStation, o operator, r domain.DeliveryRoute, q domain.BuildRequest) (domain.BuildReply, error) {
	var empty domain.BuildReply
	c := q.Challenge
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.life.Err() != nil {
		return empty, domain.ErrPublicationDenied
	}
	for id, t := range b.tasks {
		if !time.Now().Before(t.until) && t.result != nil {
			delete(b.tasks, id)
		}
	}
	task := q.Task()
	if t := b.tasks[c.Workload]; t != nil {
		if t.task == task {
			if !t.until.Equal(q.Until) {
				return empty, domain.ErrPublicationDenied
			}
			return domain.BuildReply{Transition: t.result}, nil
		}
		if t.result == nil {
			return empty, nil
		}
	}
	if len(b.tasks) >= domain.MaxPoolRoutes && b.tasks[c.Workload] == nil {
		return empty, domain.ErrPublicationDenied
	}
	t := &localBuild{task: task, until: q.Until}
	b.tasks[c.Workload] = t
	b.running.Go(func() {
		ctx, cancel := context.WithDeadline(b.life, q.Until.Add(-5*time.Second))
		defer cancel()
		result := h.buildAssigned(ctx, o, r, q)
		b.mu.Lock()
		defer b.mu.Unlock()
		if result == nil {
			delete(b.tasks, c.Workload)
			return
		}
		t.result = result
	})
	return empty, nil
}

func (h *nodeProbeReceiver) buildAssigned(ctx context.Context, o operator, r domain.DeliveryRoute, q domain.BuildRequest) *domain.SignedTransition {
	journal := mainlinefile.Journal{Root: o.root}
	grant := r.Assignment.Enrollment
	if stored, err := journal.Staged(q.Task(), grant); err != nil || stored != nil {
		return stored
	}
	// Only the repository reader and isolated worker fleet are injected.
	// There is no gateway access, deployment client or registry callback.
	approval := mainline.Approval{Destination: grant.Destination, RunID: q.Candidate.RunID, MergeCommit: q.Candidate.Commit}
	s := mainline.Service{
		Current: func(context.Context) (mainline.Approval, domain.MainlineSource, error) {
			return approval, q.Source, nil
		},
		Fetch: o.fetch,
		Build: func(ctx context.Context, src []byte) ([]byte, error) { return h.workers.BuildClaim(ctx, r, q, src) },
	}
	var binary []byte
	defer func() { clear(binary) }()
	version, err := s.Prepare(ctx, func(input domain.MainlineInput, raw []byte) (string, error) {
		image, err := oci.Build(input, raw)
		if err != nil {
			return "", err
		}
		if _, err := oci.Inventory(raw); err != nil {
			return "", err
		}
		binary = append([]byte(nil), raw...)
		return image.Digest(), nil
	})
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return h.signBuild(q, q.Result(nil))
	}
	result := h.signBuild(q, q.Result(&domain.BuildEvidence{SourceDigest: version.SourceDigest, BinaryDigest: domain.ContentDigest(binary), ManifestDigest: version.ManifestDigest, Toolchain: devops.Go126OfflineToolchainImageDigest}))
	if journal.Stage(*result, binary) != nil {
		return nil
	}
	return result
}
