package mainline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

type previewLease struct {
	VerificationStore
	grant VerificationGrant
}

func (s *previewLease) LiveVerification(context.Context, domain.VerificationAccess) (VerificationGrant, error) {
	return s.grant, nil
}

func TestLiveSamplesIsolateTenantsTasksAndWorkerHandover(t *testing.T) {
	store := &previewLease{grant: VerificationGrant{Node: true, WorkerFence: 5}}
	l := &Ledger{Verifications: store, Previews: &VerificationPreviews{}}
	now := time.Now().UTC().Truncate(time.Microsecond)
	v := domain.VerificationAccess{Tenant: "one", Run: "run", Command: "check", Fence: 1,
		Preview: &devops.VerificationLogPreview{Node: devops.VerificationLogNode{Attempt: 1, Task: devops.VerificationStepGoTest},
			ObservedAt: now, ExpiresAt: now.Add(8 * time.Second), Content: "[stdout] running\n", ThroughBytes: 18}}
	read := func(tenant devops.TenantID, at time.Time) []devops.VerificationLogPreview {
		return l.LogPreviews(t.Context(), tenant, v.Run, at, nil)
	}
	if !l.Previews.record(v, store.grant) || l.Previews.record(v, store.grant) || len(read(v.Tenant, now)) != 1 ||
		len(read("two", now)) != 0 || len(read(v.Tenant, now.Add(-time.Microsecond))) != 0 || len(read(v.Tenant, v.Preview.ExpiresAt)) != 0 {
		t.Fatal("preview escaped scope or window")
	}
	sibling := v
	vet := *v.Preview
	vet.Node.Task = devops.VerificationStepGoVet
	vet.Content = "[stdout] vet\n"
	sibling.Preview = &vet
	if !l.Previews.record(sibling, store.grant) || len(read(v.Tenant, now)) != 2 {
		t.Fatal("parallel sample missing")
	}
	samples := []*devops.VerificationLogPreview{&vet, v.Preview}
	for _, key := range []string{"script-1", "script-2", "script-3", "script-4"} {
		event := *v.Preview
		event.Node = devops.VerificationLogNode{Task: devops.SourceFileSize, NodeID: key, Attempt: 1}
		event.Content = "[stdout] " + key + "\n"
		event.ThroughBytes = int64(len(event.Content))
		sibling.Preview = &event
		sibling.Command = "check-" + key
		if !l.Previews.record(sibling, store.grant) {
			t.Fatal("missing instance preview", key)
		}
		samples = append(samples, &event)
	}
	if len(read(v.Tenant, now)) != len(samples) {
		t.Fatal("lost a parallel task")
	}
	for _, sample := range samples {
		selected := sample.Node
		got := l.LogPreviews(t.Context(), v.Tenant, v.Run, now, &selected)
		if len(got) != 1 || got[0] != *sample {
			t.Fatal("parallel sample crossed node boundary")
		}
		selected.Attempt++
		if len(l.LogPreviews(t.Context(), v.Tenant, v.Run, now, &selected)) != 0 {
			t.Fatal("sample crossed attempt boundary")
		}
	}
	v.Preview.ThroughBytes++
	if !l.Previews.record(v, store.grant) || read(v.Tenant, now)[0].ThroughBytes != 19 {
		t.Fatal("replacement")
	}
	old := v
	v.Fence++
	v.Preview.ThroughBytes = 18
	if !l.Previews.record(v, store.grant) || l.Previews.record(old, store.grant) {
		t.Fatal("slot takeover")
	}
	store.grant.Cancelling = true
	if len(read(v.Tenant, now)) != 0 {
		t.Fatal("cancelled task")
	}
	store.grant.Cancelling = false
	store.grant.WorkerFence++
	if len(read(v.Tenant, now)) != 0 {
		t.Fatal("worker takeover")
	}
}

func TestDeliveryRechecksAuthorizationAndConfirmsOriginalDigest(t *testing.T) {
	a, s := approvedSource(t)
	var writes, confirmed, builds int
	revoked, lost, unavailable := false, true, false
	service := Service{
		Current: func(context.Context) (Approval, domain.MainlineSource, error) {
			if revoked && builds != 0 {
				return Approval{}, domain.MainlineSource{}, errors.New("revoked")
			}
			return a, s, nil
		},
		Fetch: func(context.Context, domain.MainlineSource, string) ([]byte, error) {
			return []byte("verified tree"), nil
		},
		Build: func(context.Context, []byte) ([]byte, error) { builds++; return []byte("static executable"), nil },
		Package: func(i domain.MainlineInput, b []byte) (string, func(context.Context, bool) error, error) {
			return domain.ContentDigest(b), func(_ context.Context, write bool) error {
				if write {
					writes++
				}
				if lost || unavailable {
					return errors.New("no receipt")
				}
				return nil
			}, nil
		},
		Record: func(v domain.ArtifactVersion, commit bool) (bool, error) {
			if v.Destination != a.Destination || v.ManifestDigest != domain.ContentDigest([]byte("static executable")) {
				t.Fatal("receipt mismatch")
			}
			if commit {
				confirmed++
			}
			return confirmed > 0, nil
		},
	}
	ctx := context.Background()
	s.Run.MergeTrial = &devops.MergeTrial{Status: "PREPARED", MergeBase: s.Run.Input.Change.TrustedBaseCommit, ArchiveDigest: domain.ContentDigest([]byte("other tree"))}
	if _, err := service.Deliver(ctx); !errors.Is(err, ErrSource) || builds != 0 || writes != 0 {
		t.Fatal("different tree reached build", err)
	}
	s.Run.MergeTrial.ArchiveDigest = domain.ContentDigest([]byte("verified tree"))
	revoked = true
	if _, err := service.Deliver(ctx); err == nil || writes != 0 || confirmed != 0 {
		t.Fatal("revoked grant reached registry", err)
	}
	revoked = false
	if _, err := service.Deliver(ctx); !errors.Is(err, ErrPublish) || confirmed != 0 {
		t.Fatal("ambiguous version accepted", err)
	}
	lost = false
	v, err := service.Deliver(ctx)
	if err != nil || v.ID == "" || confirmed != 1 {
		t.Fatal("confirmed version not recorded", err)
	}
	if again, err := service.Deliver(ctx); err != nil || again != v || writes != 2 {
		t.Fatal("equal delivery republished", err)
	}
	unavailable = true
	if _, err := service.Deliver(ctx); !errors.Is(err, ErrPublish) || writes != 2 {
		t.Fatal("stale success reused")
	}
}

func approvedSource(t *testing.T) (Approval, domain.MainlineSource) {
	t.Helper()
	return approvedRepository(t, "one", "42", "team/sample")
}

func approvedRepository(t *testing.T, name, external, repository string) (Approval, domain.MainlineSource) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	scope := devops.ResourceScope{TenantID: "tenant-one"}
	when := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	project, err := domain.NewDevOpsProject(devops.CreateDevOpsProjectRequest{ID: "project-one", Name: "project"}, scope, when)
	check(err)
	c, err := domain.NewSourceConnection(devops.CreateSourceConnectionRequest{ID: "source-one", Name: "source", Spec: devops.SourceConnectionSpec{AdapterID: "source-adapter-gitea", EndpointOrigin: "https://git.example.com", WebhookSecretRef: "webhook", FetchCredentialRef: "fetch", ReportCredentialRef: "report"}}, scope, when)
	check(err)
	c.Status.Health = devops.SourceConnectionReady
	c.Status.Reason = devops.SourceConnectionReasonObserved
	b, err := domain.NewRepositoryBinding(devops.CreateRepositoryBindingRequest{ID: devops.ResourceID("binding-" + name), Name: "binding", ProjectID: project.Metadata.ID, Spec: devops.RepositoryBindingSpec{SourceConnectionID: c.Metadata.ID, ExternalRepositoryID: devops.ResourceID(external), RepositoryPath: repository, TrustedDefaultBranch: "main"}}, project, c, when)
	check(err)
	b.Status.Health = devops.RepositoryBindingReady
	b.Status.Reason = devops.RepositoryBindingReasonObserved
	p, err := domain.NewPipeline(devops.CreatePipelineRequest{ID: devops.ResourceID("pipeline-" + name), Name: "sample", ProjectID: project.Metadata.ID, Draft: devops.PipelineDraftSpec{RepositoryBindingID: b.Metadata.ID, TriggerPolicy: devops.TriggerChange, VerificationProfile: devops.VerificationGo126OfflineV1, DependencyEgress: devops.DependencyEgressNone, ReporterPolicy: devops.ReporterChangeCheckV1}}, project, b, when)
	check(err)
	active, err := domain.ActivatePipeline(p, p.Metadata.ResourceVersion, devops.SubjectRef{Kind: devops.SubjectUser, ID: "user-owner"}, b, when.Add(time.Minute))
	check(err)
	event, err := domain.NewSourceEvent(domain.NormalizedChange{Scope: scope, SourceConnectionID: c.Metadata.ID, VerifiedSourceConnectionVersion: c.Metadata.ResourceVersion, ExternalRepositoryID: b.Spec.ExternalRepositoryID, TrustedBaseBranch: "main", DeliveryID: "123e4567-e89b-42d3-a456-426614174000", CanonicalPayloadDigest: domain.ContentDigest([]byte("change")), Change: devops.ChangeIdentity{Number: 1, Action: devops.ChangeOpened, HeadCommit: strings.Repeat("1", 40), TrustedBaseCommit: strings.Repeat("2", 40)}}, c, b, when.Add(2*time.Minute))
	check(err)
	r, err := domain.NewPipelineRun(event, active.Pipeline, active.Revision)
	check(err)
	for _, state := range []devops.PipelineRunState{devops.PipelineRunFetching, devops.PipelineRunVerifying, devops.PipelineRunReporting, devops.PipelineRunSucceeded} {
		var reason devops.PipelineRunReason
		if state == devops.PipelineRunSucceeded {
			reason = devops.PipelineRunReasonCompleted
		}
		r, err = domain.AdvancePipelineRun(r, state, reason, r.UpdatedAt.Add(time.Second))
		check(err)
	}
	return Approval{Destination: domain.Destination{Scope: scope, ProjectID: r.ProjectID, PipelineID: r.PipelineID, RevisionDigest: r.Input.PipelineRevisionDigest, RegistryPin: domain.ContentDigest([]byte("cert")), Repository: "team/service"}, RunID: r.ID, MergeCommit: strings.Repeat("a", 40)}, domain.MainlineSource{Run: r, Pipeline: active.Pipeline, Binding: b, Connection: c}
}

func TestElasticDispatchScalesDrainsAndRejectsLateCompletion(t *testing.T) {
	now := time.Now()
	var nodes []domain.PoolNode
	var ids []string
	for _, ch := range []string{"1", "2", "3", "4"} {
		id := devops.PoolRunnerPrefix("orders") + strings.Repeat(ch, 64)
		ids = append(ids, id)
		nodes = append(nodes, domain.PoolNode{ID: id, Name: "node-" + ch})
	}
	f := NewFleet(nodes)
	f.now = func() time.Time { return now }
	p := domain.PoolPolicy{ID: "delivery", Version: 1, Nodes: strings.Join(ids, ","), MinNodes: 1, Parallelism: 3}
	if (domain.PoolPolicy{}).Apply(p) != nil {
		t.Fatal("valid pool")
	}
	for _, bad := range []domain.PoolPolicy{
		{ID: p.ID, Version: 1, Nodes: p.Nodes, MinNodes: 2, Parallelism: 1},
		{ID: p.ID, Version: 1, Nodes: p.Nodes, MinNodes: 1, Parallelism: 5},
		{ID: p.ID, Version: 1, Nodes: ids[0] + "," + ids[0], MinNodes: 1, Parallelism: 1},
		{ID: p.ID, Version: 1, Parallelism: 3},
	} {
		if (domain.PoolPolicy{}).Apply(bad) == nil {
			t.Fatal("accepted invalid limits")
		}
	}
	f.Configure(p, 0)
	for _, id := range ids {
		if w, err := f.Poll(registeredPeer(id, "")); err != nil || w.Ticket != "" {
			t.Fatal(err)
		}
	}
	if _, err := f.Poll(registeredPeer(devops.PoolRunnerPrefix("another")+strings.Repeat("1", 64), "")); err == nil {
		t.Fatal("cross tenant")
	}
	if r := f.Roster(); r[0].State != "READY" || r[1].State != "STANDBY" {
		t.Fatal(r)
	}
	for _, pkg := range []string{"a", "b", "c"} {
		f.waiting = append(f.waiting, &compilation{pkg: pkg, snapshot: []byte(pkg), result: make(chan []byte, 1)})
	}
	first := f.waiting[0]
	var jobs []Work
	for _, id := range ids {
		w, err := f.Poll(registeredPeer(id, ""))
		if err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, w)
	}
	if jobs[2].Ticket == "" || jobs[3].Ticket != "" {
		t.Fatal("wrong active size")
	}
	now = now.Add(NodeLease - time.Second)
	for _, i := range []int{1, 2} {
		if err := f.Touch(registeredPeer(ids[i], ""), jobs[i].Ticket, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if w, err := f.Poll(registeredPeer(ids[3], "")); err != nil || w.Ticket != "" {
		t.Fatal("early failover")
	}
	now = now.Add(time.Second)
	takeover, err := f.Poll(registeredPeer(ids[3], ""))
	if err != nil || takeover.Ticket == "" || takeover.Ticket == jobs[0].Ticket || string(takeover.Snapshot) != "a" {
		t.Fatal("missing job", err)
	}
	if f.Touch(registeredPeer(ids[0], ""), jobs[0].Ticket, true, []byte("late")) == nil || f.Touch(registeredPeer(ids[1], ""), takeover.Ticket, true, nil) == nil {
		t.Fatal("stale worker")
	}
	p.Parallelism = 1
	f.Configure(p, 0)
	if r := f.Roster(); r[0].State != "OFFLINE" || r[2].State != "DRAINING" {
		t.Fatal(r)
	}
	if err = f.Touch(registeredPeer(ids[3], ""), takeover.Ticket, true, []byte("winner")); err != nil || string(<-first.result) != "winner" {
		t.Fatal(err)
	}
	for _, i := range []int{1, 2} {
		if err = f.Touch(registeredPeer(ids[i], ""), jobs[i].Ticket, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	p.Parallelism = 3
	f.Configure(p, 3)
	if r := f.Roster(); r[3].State != "READY" {
		t.Fatal(r)
	}
	f.Configure(p, 0)
	now = now.Add(idleDelay)
	if r := f.Roster(); r[1].State != "READY" || r[2].State != "STANDBY" || r[3].State != "STANDBY" {
		t.Fatal(r)
	}
}

func TestFleetCompletesParallelBurstsOncePerSnapshot(t *testing.T) {
	const count = 4 * devops.MaxPoolNodes
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var ids []string
	var nodes []domain.PoolNode
	for i := range devops.MaxPoolNodes {
		name := string(rune('0' + i))
		id := devops.PoolRunnerPrefix("tenant") + strings.Repeat(name, 64)
		ids = append(ids, id)
		nodes = append(nodes, domain.PoolNode{ID: id, Name: name})
	}
	f := NewFleet(nodes)
	p := domain.PoolPolicy{ID: "services", Version: 1, Nodes: strings.Join(ids, ","), MinNodes: 1, Parallelism: len(ids)}
	if (domain.PoolPolicy{}).Apply(p) != nil {
		t.Fatal("maximum pool rejected")
	}
	f.Configure(p, 0)
	// Every slot must hold a distinct assignment before the first completion.
	start := make(chan string, len(ids))
	release := make(chan struct{})
	finished := make(chan bool, count)
	workers := make(chan error, len(ids))
	for _, id := range ids {
		go func() {
			first := true
			for ctx.Err() == nil {
				w, err := f.Poll(registeredPeer(id, ""))
				if err != nil {
					workers <- err
					return
				}
				if w.Ticket == "" {
					select {
					case <-ctx.Done():
					case <-time.After(time.Millisecond):
					}
					continue
				}
				if first {
					start <- w.Ticket
					select {
					case <-ctx.Done():
						workers <- ctx.Err()
						return
					case <-release:
					}
					first = false
				}
				if err = f.Touch(registeredPeer(id, ""), w.Ticket, true, w.Snapshot); err != nil || f.Touch(registeredPeer(id, ""), w.Ticket, true, nil) == nil {
					workers <- errors.New("duplicate or missing completion")
					return
				}
			}
			workers <- nil
		}()
	}
	for i := range count {
		go func() {
			result, err := f.Build(ctx, ".", []byte{byte(i)})
			finished <- err == nil && len(result) == 1 && result[0] == byte(i)
		}()
	}
	tickets := map[string]bool{}
	for range ids {
		select {
		case <-ctx.Done():
			t.Fatal("slots did not run in parallel")
		case key := <-start:
			if tickets[key] {
				t.Fatal("reused ticket")
			}
			tickets[key] = true
		}
	}
	close(release)
	for range count {
		if !<-finished {
			t.Fatal("lost or mismatched snapshot")
		}
	}
	cancel()
	for range ids {
		if err := <-workers; err != nil {
			t.Fatal(err)
		}
	}
}

type fakeMachines struct {
	running          map[string]string
	creates, retires int
	unknown          bool
	blocked          string
}

func (m *fakeMachines) Observe(_ context.Context, name, id string) (string, error) {
	if m.unknown {
		return "", ErrStale
	}
	return m.running[name], nil
}
func (m *fakeMachines) Create(_ context.Context, name, id string) (string, error) {
	if m.running[name] != "" || name == m.blocked {
		return "", ErrStale
	}
	m.creates++
	m.running[name] = "00000000-1111-4444-9999-00000000000" + string(rune('0'+m.creates))
	return m.running[name], nil
}
func (m *fakeMachines) Retire(_ context.Context, name, id, instance string) error {
	if m.running[name] != instance || instance == "" {
		return ErrStale
	}
	delete(m.running, name)
	m.retires++
	return nil
}

func TestVirtualMachineOwnershipRecoveryAndScaleToZero(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	var ids []string
	var nodes []domain.PoolNode
	for _, ch := range []string{"a", "b", "c"} {
		id := devops.PoolRunnerPrefix("orders") + strings.Repeat(ch, 64)
		ids = append(ids, id)
		nodes = append(nodes, domain.PoolNode{ID: id, Name: ch, Power: "COLD", State: "OFFLINE"})
	}
	p := domain.PoolPolicy{ID: "commerce", Parallelism: 2, RecycleSeconds: 30, Version: 1, Nodes: strings.Join(ids, ",")}
	c := domain.Capacity{Scope: devops.ResourceScope{TenantID: "orders"}, Nodes: nodes}
	if (domain.PoolPolicy{}).Apply(p) != nil || !c.Supports(p) {
		t.Fatal("valid automatic pool denied")
	}
	invalid := p
	invalid.Parallelism = 0
	if (domain.PoolPolicy{}).Apply(invalid) == nil {
		t.Fatal("scale-to-zero must preserve a positive concurrency limit")
	}
	invalid = p
	invalid.RecycleSeconds = 1
	if (domain.PoolPolicy{}).Apply(invalid) == nil {
		t.Fatal("unbounded churn")
	}
	invalid.RecycleSeconds = 0
	if c.Supports(invalid) {
		t.Fatal("operator-managed policy on cloud nodes")
	}
	f := NewFleet(nodes)
	f.now = func() time.Time { return now }
	hosts := &fakeMachines{running: map[string]string{}}
	reconcile := func() {
		t.Helper()
		if err := f.Reconcile(ctx, hosts); err != nil {
			t.Fatal(err)
		}
	}
	f.Configure(p, 0)
	reconcile()
	if hosts.creates != 0 {
		t.Fatal("created idle host")
	}
	f.Configure(p, 3)
	reconcile()
	reconcile()
	if hosts.creates != 2 {
		t.Fatal("non-idempotent concurrent demand", hosts.creates)
	}
	uuid := hosts.running["a"]
	if _, err := f.Poll(registeredPeer(ids[0], hosts.running["b"])); err == nil {
		t.Fatal("stolen VM identity")
	}
	a, err := f.Poll(registeredPeer(ids[0], uuid))
	if err != nil || a.Ticket == "" {
		t.Fatal(err)
	}
	b, err := f.Poll(registeredPeer(ids[1], hosts.running["b"]))
	if err != nil || b.Ticket == "" {
		t.Fatal(err)
	}
	c.Nodes = f.Roster()
	original := c.Digest()
	delete(hosts.running, "a")
	hosts.unknown = true
	if f.Reconcile(ctx, hosts) == nil || hosts.creates != 2 || hosts.retires != 0 {
		t.Fatal("ambiguous power state acted upon")
	}
	hosts.unknown = false
	reconcile()
	if hosts.creates != 3 || hosts.running["c"] == "" || hosts.running["a"] != "" {
		t.Fatal("spare did not replace failed instance", hosts.running)
	}
	if f.Touch(registeredPeer(ids[0], uuid), a.Ticket, true, nil) == nil {
		t.Fatal("powered off instance completed work")
	}
	if _, err = f.Poll(registeredPeer(ids[0], uuid)); err == nil {
		t.Fatal("unprovisioned host accepted")
	}
	replacement, err := f.Poll(registeredPeer(ids[2], hosts.running["c"]))
	if err != nil || replacement.Ticket == "" {
		t.Fatal("spare not active", err)
	}
	p.Paused = true
	f.Configure(p, 0)
	reconcile()
	for range 3 {
		now = now.Add(11 * time.Second)
		if f.Touch(registeredPeer(ids[1], hosts.running["b"]), b.Ticket, false, nil) != nil || f.Touch(registeredPeer(ids[2], hosts.running["c"]), replacement.Ticket, false, nil) != nil {
			t.Fatal("drain cancelled active work")
		}
		reconcile()
	}
	if hosts.retires != 0 {
		t.Fatal("recycled busy host")
	}
	if f.Touch(registeredPeer(ids[1], hosts.running["b"]), b.Ticket, true, nil) != nil || f.Touch(registeredPeer(ids[2], hosts.running["c"]), replacement.Ticket, true, nil) != nil {
		t.Fatal("lost completion")
	}
	reconcile()
	now = now.Add(29 * time.Second)
	reconcile()
	if hosts.retires != 0 {
		t.Fatal("early reclamation")
	}
	now = now.Add(time.Second)
	reconcile()
	reconcile()
	if hosts.retires != 2 || len(hosts.running) != 0 {
		t.Fatal("idle hosts leaked")
	}
	c.Nodes = f.Roster()
	if original != c.Digest() {
		t.Fatal("incarnation invalidated user grants")
	}
	p.Paused = false
	p.MinNodes = 1
	f.Configure(p, 0)
	reconcile()
	if hosts.creates != 4 || len(hosts.running) != 1 {
		t.Fatal("warm minimum not restored")
	}
	f = NewFleet(nodes)
	f.now = func() time.Time { return now }
	f.Configure(p, 0)
	reconcile()
	if hosts.creates != 4 || hosts.retires != 2 {
		t.Fatal("publisher restart replaced existing host")
	}
}

func TestVirtualMachineColdStartFallsBackToAnotherHost(t *testing.T) {
	prefix := devops.PoolRunnerPrefix("commerce")
	east := prefix + strings.Repeat("a", 64)
	west := prefix + strings.Repeat("b", 64)
	f := NewFleet([]domain.PoolNode{
		{Name: "east", ID: east, Power: "COLD"},
		{Name: "west", ID: west, Power: "COLD"},
	})
	f.Configure(domain.PoolPolicy{ID: "checkout", Parallelism: 1, RecycleSeconds: 120, Version: 1, Nodes: east + "," + west}, 1)
	hosts := &fakeMachines{running: map[string]string{}, blocked: "east"}
	if f.Reconcile(t.Context(), hosts) == nil || hosts.creates != 0 {
		t.Fatal("unconfirmed start must stop power changes")
	}
	if f.Reconcile(t.Context(), hosts) != nil || hosts.creates != 1 || hosts.running["west"] == "" {
		t.Fatal("a failing cold slot prevented failover")
	}
	work, err := f.Poll(registeredPeer(west, hosts.running["west"]))
	if err != nil || work.Ticket == "" {
		t.Fatal("no work on the healthy host", err)
	}
	hosts.blocked = ""
	if f.Reconcile(t.Context(), hosts) != nil || hosts.creates != 1 || hosts.retires != 0 {
		t.Fatal("repaired host displaced a healthy instance")
	}
}

func registeredPeer(id, instance string) NodePeer {
	return NodePeer{ID: id, Instance: instance, ValidUntil: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func TestVerificationWindowRequiresLatestLocalRenewalAndOwnRoster(t *testing.T) {
	pool := domain.PoolWorkload{Tenant: "tenant-one", Connection: "git", Pool: "orders", Signer: strings.Repeat("a", 64), Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user"}}
	id, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	prefix := devops.PoolRunnerPrefix(pool.Tenant)
	east, west := prefix+strings.Repeat("3", 64), prefix+strings.Repeat("4", 64)
	roster := []domain.PoolNode{{ID: east, Name: "east"}, {ID: west, Name: "west"}}
	policy := domain.PoolPolicy{ID: pool.Pool, Nodes: east + "," + west, Parallelism: 1, MinNodes: 1, Version: 2}
	window := domain.VerificationWindow{Workload: id, Policy: policy, Pending: 1, Renewal: domain.ContentDigest([]byte("latest"))}
	now := time.Now()
	f := NewFleet(roster)
	f.now = func() time.Time { return now }
	noTicket := func(node string) {
		t.Helper()
		if job, err := f.Poll(registeredPeer(node, "")); err != nil || job.Ticket != "" {
			t.Fatal("unexpected scheduling", err)
		}
	}
	denied := func(v domain.VerificationWindow) {
		t.Helper()
		if f.OpenVerification(pool, v) == nil {
			t.Fatal("unexpected window", v)
		}
	}
	denied(window)
	f.WitnessRenewal(policy.Version, "older")
	denied(window)
	f.WitnessRenewal(policy.Version, "latest")
	for _, alter := range []func(*domain.VerificationWindow){
		func(v *domain.VerificationWindow) { v.Workload += "x" },
		func(v *domain.VerificationWindow) { v.Policy.Version++ },
		func(v *domain.VerificationWindow) { v.Policy.ID = "other" },
		func(v *domain.VerificationWindow) { v.Policy.Paused = true },
		func(v *domain.VerificationWindow) { v.Policy.Nodes = prefix + strings.Repeat("7", 64) },
		func(v *domain.VerificationWindow) {
			v.Policy.Nodes = devops.PoolRunnerPrefix("another") + strings.Repeat("3", 64)
		},
		func(v *domain.VerificationWindow) { v.Pending = 2 },
		func(v *domain.VerificationWindow) { v.Pending = -1 },
	} {
		invalid := window
		alter(&invalid)
		denied(invalid)
	}
	noTicket(east)
	now = now.Add(8 * time.Second)
	denied(window)
	f.WitnessRenewal(policy.Version, "current")
	window.Renewal = domain.ContentDigest([]byte("current"))
	if err := f.OpenVerification(pool, window); err != nil {
		t.Fatal(err)
	}
	denied(window)
	if NewFleet(roster).OpenVerification(pool, window) == nil {
		t.Fatal("window replayed across restart")
	}
	peer := registeredPeer(east, "")
	job, err := f.Poll(peer)
	if err != nil || job.Ticket == "" || len(job.Snapshot) != 0 || job.Package != "" {
		t.Fatal("expected empty verification poll", err)
	}
	noTicket(west)
	now = now.Add(12 * time.Second)
	if err := f.Touch(peer, job.Ticket, false, nil); err != nil {
		t.Fatal(err)
	}
	now = now.Add(12 * time.Second)
	if err := f.Touch(peer, job.Ticket, true, nil); err != nil {
		t.Fatal("expiry interrupted running task", err)
	}
	noTicket(east)
	if _, err := f.Build(t.Context(), ".", []byte("snapshot")); !errors.Is(err, domain.ErrPublicationDenied) {
		t.Fatal("MR-only worker accepted mainline build", err)
	}
	f.WitnessRenewal(policy.Version, "one poll")
	window.Renewal = domain.ContentDigest([]byte("one poll"))
	if err := f.OpenVerification(pool, window); err != nil {
		t.Fatal(err)
	}
	job, err = f.Poll(peer)
	if err != nil || job.Ticket == "" || f.Touch(peer, job.Ticket, true, nil) != nil {
		t.Fatal("empty poll", err)
	}
	noTicket(east)
	noTicket(west)
	f.WitnessRenewal(policy.Version, "expired before polling")
	window.Renewal = domain.ContentDigest([]byte("expired before polling"))
	if err := f.OpenVerification(pool, window); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Second)
	noTicket(east)
	f.WitnessRenewal(1, "old policy")
	prior := window
	prior.Renewal = domain.ContentDigest([]byte("old policy"))
	prior.Policy.Version = 1
	denied(prior)
	f.WitnessRenewal(policy.Version, "no demand")
	window.Renewal = domain.ContentDigest([]byte("no demand"))
	window.Pending = 0
	if err := f.OpenVerification(pool, window); err != nil {
		t.Fatal(err)
	}
	noTicket(east)
}

func TestNextVerificationWindowReservesInFlightSlotsAcrossRosterChange(t *testing.T) {
	pool := domain.PoolWorkload{Tenant: "tenant-one", Connection: "git", Pool: "orders", Signer: strings.Repeat("a", 64), Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "owner"}}
	id, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	prefix := devops.PoolRunnerPrefix(pool.Tenant)
	east, west, north := prefix+strings.Repeat("3", 64), prefix+strings.Repeat("4", 64), prefix+strings.Repeat("5", 64)
	f := NewFleet([]domain.PoolNode{{ID: east, Name: "east"}, {ID: west, Name: "west"}, {ID: north, Name: "north"}})
	open := func(version uint64, nodes string, renewal string) {
		t.Helper()
		f.WitnessRenewal(version, renewal)
		policy := domain.PoolPolicy{ID: pool.Pool, Version: version, Nodes: nodes, Parallelism: 2, RecycleSeconds: 30}
		if err := f.OpenVerification(pool, domain.VerificationWindow{Workload: id, Policy: policy, Renewal: domain.ContentDigest([]byte(renewal)), Pending: 2}); err != nil {
			t.Fatal(err)
		}
	}
	poll := func(node string, want bool) string {
		t.Helper()
		job, err := f.Poll(registeredPeer(node, ""))
		if err != nil || (job.Ticket != "") != want {
			t.Fatalf("poll granted=%t want=%t err=%v", job.Ticket != "", want, err)
		}
		return job.Ticket
	}
	open(1, east+","+west, "pair")
	a, b := poll(east, true), poll(west, true)
	open(2, west+","+north, "replace east")
	if f.Touch(registeredPeer(east, ""), a, true, nil) != nil || f.Touch(registeredPeer(west, ""), b, true, nil) != nil {
		t.Fatal("cannot drain previous checks")
	}
	// Both checks were in progress when demand was measured. Their
	// completion cannot turn that stale count into two more polls.
	poll(north, false)
	poll(west, false)
	open(2, west+","+north, "new requests")
	poll(east, false)
	poll(north, true)
	poll(west, true)
}

func TestPresenceAndReadOnlyProbesNeverGrantOrExtendTickets(t *testing.T) {
	p := domain.PoolWorkload{Tenant: "tenant-one", Connection: "git", Pool: "orders", Signer: strings.Repeat("a", 64), Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: "user"}}
	id, err := p.ID()
	if err != nil {
		t.Fatal(err)
	}
	node := devops.PoolRunnerPrefix(p.Tenant) + strings.Repeat("3", 64)
	q := domain.NodeChallenge{Workload: id, Version: 1, Selected: node, Nonce: domain.ContentDigest([]byte("fresh challenge"))}
	now := time.Now().UTC()
	f := NewFleet([]domain.PoolNode{{ID: node, Name: "east"}})
	f.now = func() time.Time { return now }
	f.Configure(domain.PoolPolicy{ID: p.Pool, Version: 1, Nodes: node, Parallelism: 1, MinNodes: 1}, 1)
	check := func(connected int, state string) {
		t.Helper()
		r, err := f.Connections(p, q)
		if err != nil || r.Connected != connected || f.Roster()[0].State != state {
			t.Fatalf("connections=%d state=%v err=%v", r.Connected, f.Roster(), err)
		}
	}
	check(0, "OFFLINE")
	peer := NodePeer{ID: node, ValidUntil: now.Add(5 * time.Second)}
	if err = f.Presence(peer); err != nil {
		t.Fatal(err)
	}
	check(1, "OFFLINE")
	now = peer.ValidUntil
	check(0, "OFFLINE")
	if f.Presence(peer) == nil {
		t.Fatal("expired certificate refreshed connectivity")
	}
	if _, err = f.Poll(peer); err == nil {
		t.Fatal("expired peer received work")
	}
	peer.ValidUntil = now.Add(time.Minute)
	w, err := f.Poll(peer)
	if err != nil || w.Ticket == "" {
		t.Fatal("rotated peer not admitted", err)
	}
	check(1, "VERIFYING")
	now = now.Add(NodeLease - time.Second)
	if err = f.Presence(peer); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	check(1, "OFFLINE")
	if f.Touch(peer, w.Ticket, true, nil) == nil {
		t.Fatal("presence renewed a lease")
	}
	unknown := q
	unknown.Selected = devops.PoolRunnerPrefix(p.Tenant) + strings.Repeat("4", 64)
	if _, err = f.Connections(p, unknown); err == nil {
		t.Fatal("missing slot reported as zero")
	}
	wrong := p
	wrong.Tenant = "other"
	if _, err = f.Connections(wrong, q); err == nil {
		t.Fatal("cross-tenant observation")
	}
	now = now.Add(NodeLease)
	check(0, "OFFLINE")
}
