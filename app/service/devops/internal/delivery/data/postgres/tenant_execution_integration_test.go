//go:build linux

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	devopspostgres "github.com/xiak/matrix/app/service/devops/internal/delivery/data/postgres"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/buildexecution"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/pipelineconfiguration"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

const (
	peerTenant = devops.TenantID("tenant-proof-other")
	// Each runner signs its own repository catalog. Sharing an owner would
	// change that catalog after registration and must prevent renewal.
	peerSourceOwner = "matrixpeer"
)

const nativeWebhookDSN = "MATRIX_DEVOPS_NATIVE_WEBHOOK_PROCESS_TEST_DSN"

// Requires the two private Gitea owners and a disposable loopback shared by
// Gitea and DevOps. Only the negative probes construct their own requests.
func TestNativeGiteaWebhooksAcrossTenants(t *testing.T) {
	exerciseSourceProcess(t, nativeWebhookDSN)
}

func verifyNativeWebhooks(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service,
	fetcher *executionProcessChild, upstream *url.URL, provider, api string, first, second sourceProcessRepository, peerSecret string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	target := func(tenant devops.TenantID) string {
		return api + "/v1/source-ingress/" + string(tenant) + "/" + string(sourceProcessConnectionID)
	}
	installFreightHook(t, upstream, first, target(sourceProcessTenantID), sourceProcessWebhookSecret, "pull_request")
	installFreightHook(t, upstream, second, target(peerTenant), peerSecret, "pull_request")
	a := provisionSourceProcessChange(t, upstream, first, sourceProcessFreight, false)
	b := provisionSourceProcessChange(t, upstream, second, strings.Replace(sourceProcessFreight, "5000", "6000", 1), false)
	if a.Number != b.Number || a.HeadCommit == b.HeadCommit || first.ID == second.ID {
		t.Fatal("ambiguous tenant fixture")
	}
	check := func(tenant devops.TenantID, repo sourceProcessRepository, head sourceProcessChange, key, foreignKey string) {
		t.Helper()
		// An asynchronous branch update can be delivered before MR opening.
		// Each distinct delivery must be traceable through its own SourceEvent.
		for {
			var opened bool
			err := admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery.source_events
                WHERE tenant_id=$1 AND document#>>'{spec,change,action}'='OPENED')`, tenant).Scan(&opened)
			if err != nil {
				t.Fatalf("waiting for Gitea MR in %s: %v", tenant, err)
			}
			if opened {
				break
			}
			waitExecutionProcessPoll(t, ctx)
		}
		rows, err := admin.Query(ctx, `SELECT e.document, min(r.id), count(r.id)
            FROM delivery.source_events e LEFT JOIN delivery.pipeline_runs r
                ON (r.tenant_id,r.source_event_id)=(e.tenant_id,e.id)
            WHERE e.tenant_id=$1 GROUP BY e.tenant_id,e.id`, tenant)
		if err != nil {
			t.Fatal(err)
		}
		type delivery struct {
			Event devops.SourceEvent
			RunID devops.ResourceID
			Count int
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[delivery])
		if err != nil || len(items) == 0 {
			t.Fatalf("read %s deliveries: %v", tenant, err)
		}
		for _, item := range items {
			event := item.Event
			if err := devops.ValidateSourceEvent(event); err != nil {
				t.Fatalf("validate event for %s: %v", tenant, err)
			}
			if item.Count != 1 || event.Scope.TenantID != tenant || event.Spec.SourceConnectionID != sourceProcessConnectionID ||
				event.Spec.ExternalRepositoryID != devops.ResourceID(strconv.FormatInt(repo.ID, 10)) {
				t.Fatalf("wrong scope, connection, repository or fan-out in %s: %d runs", tenant, item.Count)
			}
			change := event.Spec.Change
			if (change.Action != devops.ChangeOpened && change.Action != devops.ChangeUpdated) ||
				change.Number != head.Number || string(change.HeadCommit) != head.HeadCommit || string(change.TrustedBaseCommit) != head.BaseCommit {
				t.Fatalf("wrong MR snapshot for %s: %s #%d %.10s onto %.10s", tenant, change.Action, change.Number, change.HeadCommit, change.TrustedBaseCommit)
			}
			body := sourceProcessWebhookBody(t, provider, repo, head, "opened")
			postSourceProcessWebhook(t, ctx, target(tenant), event.Spec.DeliveryID, body, sourceProcessSignature(body, foreignKey), http.StatusUnauthorized)
			postSourceProcessWebhook(t, ctx, target(tenant), event.Spec.DeliveryID, body, sourceProcessSignature(body, key), http.StatusConflict)
			checked := waitSourceProcessVerifying(t, ctx, runs, tenant, item.RunID, fetcher)
			if checked.Input.SourceEventID != event.ID || checked.Input.SourceEventDigest != event.ContentDigest ||
				checked.Input.Change != event.Spec.Change || checked.Input.RepositoryBindingID != sourceProcessBindingID {
				t.Fatalf("wrong frozen input for %s", tenant)
			}
			t.Logf("native hook %s %s #%d %.10s: one run at VERIFY; foreign signature and changed replay rejected", tenant, change.Action, head.Number, head.HeadCommit)
		}
	}
	check(sourceProcessTenantID, first, a, sourceProcessWebhookSecret, peerSecret)
	check(peerTenant, second, b, peerSecret, sourceProcessWebhookSecret)
}

const multiSourceDSN = "MATRIX_DEVOPS_MULTI_SOURCE_PROCESS_TEST_DSN"

// Requires two fresh Gitea instances. Their first repositories deliberately
// have the same owner, path and remote ID. Only the connection differs.
func TestNativeMultiSourceWebhooksWithGitea(t *testing.T) {
	exerciseSourceProcess(t, multiSourceDSN)
}

const multiSourceExecutionDSN = "MATRIX_DEVOPS_MULTI_SOURCE_EXECUTION_PROCESS_TEST_DSN"

// Exercise the same events in a disposable runsc guest. Only the original
// binding has an assigned pool. The namesake on B must never inherit it.
func TestNativeMultiSourceExecutionWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, multiSourceExecutionDSN)
}

const multiPoolDSN = "MATRIX_DEVOPS_MULTI_SOURCE_POOLS_PROCESS_TEST_DSN"

// Both managed origins need their own TLS pin and private loopback address.
// Two repositories share one pool, the namesake uses a different signer.
func TestNativeMultiSourcePoolsWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, multiPoolDSN)
}

type sourceHookTarget struct {
	tenant                                 devops.TenantID
	project, connection, binding, pipeline devops.ResourceID
	upstream                               *url.URL
	repo                                   sourceProcessRepository
}

func (r sourceHookTarget) ingress(api string) string {
	return api + "/v1/source-ingress/" + string(r.tenant) + "/" + string(r.connection)
}

func (r sourceHookTarget) recheck(t *testing.T, ctx context.Context, config *pipelineconfiguration.Usecase, want devops.RepositoryBindingHealth) {
	t.Helper()
	query := pipelineconfiguration.GetRepositoryBindingQuery{
		Authorization:       authForTenant(r.tenant, iam.ActionDevOpsRepositoryBindingRead, iam.ResourceRepositoryBinding, r.binding),
		RepositoryBindingID: r.binding,
	}
	previous, err := config.GetRepositoryBinding(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	_, err = config.RecheckRepositoryBinding(ctx, pipelineconfiguration.RecheckRepositoryBindingCommand{
		Authorization:       authForTenant(r.tenant, iam.ActionDevOpsRepositoryBindingRecheck, iam.ResourceRepositoryBinding, r.binding),
		RepositoryBindingID: r.binding, ExpectedResourceVersion: previous.Metadata.ResourceVersion,
		IdempotencyKey: "observe-" + strings.ToLower(string(want)),
	})
	if err != nil {
		t.Fatal(err)
	}
	for {
		current, err := config.GetRepositoryBinding(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		if current.Spec != previous.Spec || current.ProjectID != r.project {
			t.Fatal("recheck changed the binding")
		}
		if current.Status.ObservedAt.After(previous.Status.ObservedAt) {
			if current.Status.Health != want {
				t.Fatalf("%s health %s (%s), want %s", r.binding, current.Status.Health, current.Status.Reason, want)
			}
			t.Logf("rechecked %s: %s (%s)", r.binding, want, current.Status.Reason)
			return
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

// One API and one execution gateway serve both sources. In particular the
// second source does not get a separate database or an isolated queue.
func (u sourceProcessUsers) authorizeSourcePools(t *testing.T, ctx context.Context, group sourceProjects, iamAPI, api, foreign string, repo *devopspostgres.ControlPlaneRepository, a, b *poolInstallation) (map[sourceHookTarget]*nodeProbeProcesses, func()) {
	t.Helper()
	grant := func(name string, statements ...iam.PolicyStatement) iam.PolicyAttachment {
		return u.grantTo(string(u.user.ID), name, statements...)
	}
	connection := iam.PolicyStatement{SID: "connection", Effect: iam.PolicyAllow, Actions: []iam.Action{iam.ActionDevOpsSourceConnectionRead, iam.ActionDevOpsSourceConnectionUpdate}}
	pipeline := iam.PolicyStatement{SID: "pipeline", Effect: iam.PolicyAllow, Actions: []iam.Action{iam.ActionDevOpsPipelineRead, iam.ActionDevOpsPipelineActivate}}
	binding := iam.PolicyStatement{SID: "binding", Effect: iam.PolicyAllow, Actions: []iam.Action{iam.ActionDevOpsRepositoryBindingRead}}
	for _, r := range []sourceHookTarget{group.initial, group.twin} {
		connection.Resources = append(connection.Resources, iam.PolicyResourceSelector{Kind: iam.ResourceSourceConnection, Match: iam.PolicyResourceExact, ID: string(r.connection)})
	}
	for _, r := range []sourceHookTarget{group.initial, group.packing, group.twin} {
		pipeline.Resources = append(pipeline.Resources, iam.PolicyResourceSelector{Kind: iam.ResourcePipeline, Match: iam.PolicyResourceExact, ID: string(r.pipeline)})
		binding.Resources = append(binding.Resources, iam.PolicyResourceSelector{Kind: iam.ResourceRepositoryBinding, Match: iam.PolicyResourceExact, ID: string(r.binding)})
	}
	grant("three-routes", connection, pipeline, binding)
	u.grantPoolRole(grant)
	actor := u.login(u.readerName, u.readerPassword, "three-operator")
	type sourcePool struct {
		live    *nodeProbeProcesses
		work    domain.PoolWorkload
		key     ed25519.PrivateKey
		catalog domain.Capacity
		policy  domain.PoolPolicy
	}
	start := func(id devops.ResourceID, installation *poolInstallation, targets ...sourceHookTarget) sourcePool {
		t.Helper()
		var src devops.SourceConnection
		conn := targets[0].connection
		if json.Unmarshal(u.call(http.MethodGet, api+"/v1/source-connections/"+string(conn), actor, nil, 200), &src) != nil || src.Metadata.ID != conn || src.Metadata.Scope.TenantID != sourceProcessTenantID {
			t.Fatal("wrong connection")
		}
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := domain.Capacity{Scope: src.Metadata.Scope, Connection: conn, Source: src.Spec, PublicKey: hex.EncodeToString(public)}
		for _, target := range targets {
			c.Repositories = append(c.Repositories, target.repo.bindingSpec(conn))
		}
		slices.SortFunc(c.Repositories, func(x, y devops.RepositoryBindingSpec) int {
			return strings.Compare(x.RepositoryPath, y.RepositoryPath)
		})
		p := domain.PoolPolicy{ID: id, Parallelism: 1, Version: 1}
		w := domain.PoolWorkload{Tenant: sourceProcessTenantID, Connection: conn, Pool: id, Owner: devops.SubjectRef{Kind: devops.SubjectUser, ID: string(u.user.ID)}, Signer: c.PublicKey}
		live := startPoolNodes(t, ctx, w, key, &c, &p, installation)
		return sourcePool{live, w, key, c, p}
	}
	left := start("checkout-a", a, group.initial, group.packing)
	b.nodeRoots, b.issueNode = a.nodeRoots, a.issueNode
	right := start("checkout-b", b, group.twin, group.shipping)
	if left.work.Signer == right.work.Signer || left.live.primary == right.live.primary || left.catalog.Source.EndpointOrigin == right.catalog.Source.EndpointOrigin {
		t.Fatal("origins must have distinct signers, nodes and addresses")
	}
	api = a.start(&nodeProbeProcesses{
		routes:     joinPoolClients(t, left.live.routes, right.live.routes),
		heartbeats: joinPoolClients(t, left.live.heartbeats, right.live.heartbeats),
		schedule:   joinPoolClients(t, left.live.schedule, right.live.schedule),
	})
	slots := map[sourceHookTarget]*nodeProbeProcesses{}
	routes := map[sourceHookTarget]domain.DeliveryRoute{}
	var retire func(string)
	authorize := func(p sourcePool, targets ...sourceHookTarget) {
		t.Helper()
		path := api + "/v1/source-connections/" + string(p.work.Connection)
		advertise := func() {
			o := domain.CapacityObservation{Capacity: p.catalog, ObservedAt: time.Now().UTC().Truncate(time.Microsecond)}
			o.Signature = hex.EncodeToString(ed25519.Sign(p.key, o.SigningBytes()))
			u.call(http.MethodPost, path+"/capacity", actor, o, 200)
		}
		advertise()
		u.call(http.MethodPost, path+"/pool", actor, p.policy, 200)
		id, err := p.work.ID()
		if err != nil {
			t.Fatal(err)
		}
		scoped := func(label string) func(string, ...iam.PolicyStatement) iam.PolicyAttachment {
			return func(name string, statements ...iam.PolicyStatement) iam.PolicyAttachment {
				return grant(label+"-"+name, statements...)
			}
		}
		_, bind := u.poolPermissions(t, path, actor, foreign, id, p.work.Pool, scoped(string(p.work.Pool)))
		claim := bind("/pool-claim", "claim", iam.ActionDevOpsExecutorPoolClaim, iam.ActionDevOpsExecutorPoolClaimBind, iam.ActionDevOpsExecutorPoolClaimUnbind)
		receipt := bind("/pool-receipt", "receipt", iam.ActionDevOpsExecutorPoolReceipt, iam.ActionDevOpsExecutorPoolReceiptBind, iam.ActionDevOpsExecutorPoolReceiptUnbind)
		for _, target := range targets {
			advertise()
			url := api + "/v1/pipelines/" + string(target.pipeline)
			reg := domain.Registration{PoolID: p.policy.ID, PoolVersion: p.policy.Version, CapacityDigest: p.catalog.Digest(), Executor: devops.ResourceID("slot-" + string(target.pipeline)), RepositoryID: target.repo.bindingSpec(target.connection).ExternalRepositoryID, Authorized: true, Repository: "team/" + string(target.pipeline)}
			profile, cmd := u.assignSource(t, path, url, actor, reg, p.key)
			if profile.Binding != target.repo.bindingSpec(target.connection) || profile.Source != p.catalog.Source || profile.PublicKey != p.work.Signer {
				t.Fatal("registered against another origin", target.pipeline)
			}
			route, finish := exerciseRouteReadiness(t, ctx, iamAPI, url, actor, foreign, repo, u.call, scoped(string(target.pipeline)), target.pipeline, profile, cmd, p.live, p.key)
			if route.BindingID != target.binding || route.Pool != p.work {
				t.Fatal("assignment lost its repository or pool", target.pipeline)
			}
			if target == group.initial {
				retire = finish
			}
			slots[target], routes[target] = p.live, route
		}
		renew := bind("/pool-heartbeat", "renewal", iam.ActionDevOpsExecutorPoolHeartbeat, iam.ActionDevOpsExecutorPoolHeartbeatBind, iam.ActionDevOpsExecutorPoolHeartbeatUnbind)
		if claim.Binding == receipt.Binding || claim.Binding == renew.Binding || receipt.Binding == renew.Binding {
			t.Fatal("shared task grant")
		}
	}
	authorize(left, group.initial, group.packing)
	authorize(right, group.twin)
	u.call(http.MethodPost, iamAPI+"/v1/auth/logout", actor, map[string]string{"requestId": "three-owner-exit"}, 200)
	since := time.Now()
	for _, r := range routes {
		awaitRouteReport(t, ctx, repo, r, since)
	}
	u.call(http.MethodGet, api+"/v1/pipelines/"+string(group.initial.pipeline), actor, nil, 401)
	regular := startRegularRunner(t, a.signed)
	t.Cleanup(regular.stop)
	left.live.runner = left.live.startRunner(0)
	right.live.runner = right.live.startRunner(0)
	a.signed.launchWorker()
	return slots, func() {
		// Retiring the first delivery route must not revoke either the
		// other repository in this pool or the namesake on the other origin.
		retire(u.login(u.readerName, u.readerPassword, "three-revoke"))
		at := time.Now()
		awaitRouteReport(t, ctx, repo, routes[group.packing], at)
		awaitRouteReport(t, ctx, repo, routes[group.twin], at)
		t.Log("two independently authorized sibling routes remained current after revocation")
	}
}

type sourceProjects struct {
	initial, packing, twin, shipping, neighbor sourceHookTarget
}

func configureSourceProjects(t *testing.T, ctx context.Context, config *pipelineconfiguration.Usecase, observer *executionProcessChild,
	api string, a, b *url.URL, first, packingRepo, peer sourceProcessRepository, peerHook, secondHook string) sourceProjects {
	t.Helper()
	const second = devops.ResourceID("connection-second")
	const other = devops.ResourceID("project-shipping")
	name := strings.TrimPrefix(first.FullName, first.owner+"/")
	twin := provisionNamedSourceProcessRepository(t, b, first.owner, name)
	if twin.FullName != first.FullName || twin.ID != first.ID {
		t.Fatal("use fresh instances with identical repository identifiers")
	}
	configureProcessProject(t, ctx, config, sourceProcessTenantID, other, "shipping")
	initial := sourceHookTarget{sourceProcessTenantID, sourceProcessProjectID, sourceProcessConnectionID, sourceProcessBindingID, sourceProcessPipelineID, a, first}
	add := func(project, connection devops.ResourceID, upstream *url.URL, repo sourceProcessRepository, id string) sourceHookTarget {
		t.Helper()
		configureProcessPipeline(t, ctx, config, sourceProcessTenantID, project, connection, repo, id)
		return sourceHookTarget{sourceProcessTenantID, project, connection, devops.ResourceID("binding-" + id), devops.ResourceID("pipeline-" + id), upstream, repo}
	}
	sameName := add(sourceProcessProjectID, second, b, twin, "freight-b")
	packing := add(sourceProcessProjectID, sourceProcessConnectionID, a, packingRepo, "packing")
	shipping := add(other, second, b, provisionSourceProcessRepository(t, b, first.owner), "shipping")
	neighbor := sourceHookTarget{peerTenant, sourceProcessProjectID, sourceProcessConnectionID, sourceProcessBindingID, sourceProcessPipelineID, a, peer}
	others := []sourceHookTarget{packing, sameName, shipping, neighbor}
	for _, r := range append([]sourceHookTarget{initial}, others...) {
		waitSourceProcessConfigurationReady(t, ctx, config, r.tenant, r.connection, r.binding, observer)
		key := sourceProcessWebhookSecret
		if r.connection == second {
			key = secondHook
		} else if r.tenant == peerTenant {
			key = peerHook
		}
		installFreightHook(t, r.upstream, r.repo, r.ingress(api), key, "pull_request")
	}
	return sourceProjects{initial, packing, sameName, shipping, neighbor}
}

func (u sourceProcessUsers) verifyMultiSourceWebhooks(t *testing.T, ctx context.Context, admin *pgx.Conn, config *pipelineconfiguration.Usecase,
	runs *runcontrol.Service, worker *devopspostgres.BuildExecutionRepository, reporter *executionProcessChild,
	iamAPI, api, origin, archiveRoot, peerAdmin string, group sourceProjects, slots map[sourceHookTarget]*nodeProbeProcesses, revoke func()) {
	t.Helper()
	regular := ""
	if worker == nil {
		// The real guest executes every delivery, including separate opened
		// and updated events for a single commit. Its deadline covers the
		// full scenario, including cold Go toolchains and signed renewals.
		id, err := executorgatewayhttp.RunnerID(executionProcessRunnerIdentity)
		if err != nil || devops.IsPoolRunner(id) || slots[group.initial] == nil || !devops.IsPoolRunner(slots[group.initial].primary) {
			t.Fatal("expected distinct pool and regular runner identities", err)
		}
		regular = id
		if revoke != nil && (len(slots) != 3 || slots[group.initial] != slots[group.packing] || slots[group.twin] == nil ||
			slots[group.initial].primaryKey == slots[group.twin].primaryKey || !devops.IsPoolRunner(slots[group.twin].primary)) {
			t.Fatal("expected two distinct signed pools for three assignments")
		}
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
	}
	a, first := group.initial.upstream, group.initial.repo
	name := strings.TrimPrefix(first.FullName, first.owner+"/")
	initial, shipping, neighbor := group.initial, group.shipping, group.neighbor
	others := []sourceHookTarget{group.packing, group.twin, shipping, neighbor}

	// Gitea may deliver an update as well as an opening for the same head.
	// Track every delivery. Never choose the newest run of a pipeline.
	type sourceKey struct {
		tenant  devops.TenantID
		binding devops.ResourceID
		head    string
	}
	expected := map[sourceKey]*nativeCheck{}
	expect := func(r sourceHookTarget, head sourceProcessChange, contents string, action devops.ChangeAction, rejected bool) {
		t.Helper()
		k := sourceKey{r.tenant, r.binding, head.HeadCommit}
		if expected[k] != nil {
			t.Fatal("a new source revision was expected")
		}
		expected[k] = &nativeCheck{target: r, head: head, contents: contents, want: action, rejected: rejected}
	}
	observed := []string{}
	drain := func() {
		t.Helper()
		for {
			var cmd buildexecution.Command
			var run devops.PipelineRun
			var ok bool
			if worker != nil {
				var err error
				cmd, ok, err = worker.Claim(ctx, "source-routing-test", buildexecution.LeaseDuration)
				if err != nil {
					t.Fatal(err)
				}
				run = cmd.Lease.Run
			} else {
				// Observe admitted identities only. The guest owns all work leases.
				err := admin.QueryRow(ctx, `SELECT document FROM delivery.pipeline_runs
					WHERE NOT (tenant_id || '/' || id = ANY($1::text[]))
					ORDER BY tenant_id, id LIMIT 1`, observed).Scan(&run)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal(err)
				}
				ok = err == nil
			}
			if !ok {
				ready, verified := true, 0
				for _, item := range expected {
					ready = ready && item.seen
					verified += len(item.results)
				}
				if ready {
					// The fetcher may still be acquiring a second delivery on
					// this head. Finish it before the fixture renames the repo.
					var admitted int
					if err := admin.QueryRow(ctx, `SELECT count(*) FROM delivery.pipeline_runs`).Scan(&admitted); err != nil {
						t.Fatal(err)
					}
					if admitted == verified {
						return
					}
				}
				waitExecutionProcessPoll(t, ctx)
				continue
			}
			c := expected[sourceKey{run.Scope.TenantID, run.Input.RepositoryBindingID, string(run.Input.Change.HeadCommit)}]
			if c == nil {
				t.Fatalf("unexpected source for %s/%s at %.10s", run.Scope.TenantID, run.Input.RepositoryBindingID, run.Input.Change.HeadCommit)
			}
			var digest string
			if worker != nil {
				// The fast routing gate supplies VERIFY only. The execution gate
				// must wait for the runner even for the intentionally failing MR.
				receipt := buildReceipt(cmd, build.ConclusionPassed)
				if c.rejected {
					receipt.Conclusion = build.ConclusionFailed
					receipt.Steps[0].Conclusion = build.StepConclusionFailed
					receipt.Steps[1].Conclusion = build.StepConclusionNotRun
					receipt.ContentDigest = build.DigestReceipt(*receipt)
				}
				digest = receipt.ContentDigest
				if _, err := worker.Complete(ctx, buildexecution.Completion{Command: cmd, State: devops.PipelineRunReporting, Receipt: receipt}); err != nil {
					t.Fatal(err)
				}
			}
			terminal := waitSourceProcessReported(t, ctx, runs, run.Scope.TenantID, run.ID, reporter, c.rejected)
			if terminal.Input != run.Input || terminal.InputDigest != run.InputDigest {
				t.Fatal("reported different input")
			}
			event, src := c.verifySource(t, ctx, admin, archiveRoot, terminal)
			if worker == nil {
				winner, expectedKey := regular, ""
				if enrolled := slots[c.target]; enrolled != nil {
					winner, expectedKey = enrolled.primary, enrolled.primaryKey
				}
				result, _ := readSlotExecution(t, ctx, admin, terminal, winner, c.rejected, build.Assignment{})
				// A valid signature from a different node cannot satisfy this assignment.
				if result.RunnerProof.PublicKey != expectedKey {
					t.Fatal("execution was not signed by the assigned runner", run.ID)
				}
				if result.PipelineRevisionDigest != terminal.Input.PipelineRevisionDigest || result.SourceArchiveDigest != src.ArchiveDigest {
					t.Fatal("executor verified a different revision or archive", run.ID)
				}
				digest = result.ContentDigest
				t.Logf("executor %s on %s/%s, signed=%t", winner, c.target.tenant, c.target.binding, devops.IsPoolRunner(winner))
			} else if cmd.Archive != src || cmd.Revision.ID != run.Input.PipelineRevisionID || cmd.Revision.ContentDigest != run.Input.PipelineRevisionDigest {
				t.Fatal("worker claimed different input", run.ID)
			}
			observed = append(observed, string(run.Scope.TenantID)+"/"+string(run.ID))
			c.results = append(c.results, nativeResult{terminal, digest})
			c.seen = c.seen || event.Spec.Change.Action == c.want
			t.Logf("native %s %s/%s %s: %.10s -> %s", event.Spec.Change.Action, run.Scope.TenantID, run.ProjectID, run.PipelineID, c.head.HeadCommit, terminal.Status.State)
		}
	}
	invalid := strings.Replace(sourceProcessFreight, ">= 5000", "> 5000", 1)
	old := provisionSourceProcessChange(t, a, first, invalid, false)
	expect(initial, old, invalid, devops.ChangeOpened, true)
	drain()

	// Give an ordinary reader access to a single original run, even when a
	// second delivery exists for the same head. A new head must not inherit it.
	pinned := expected[sourceKey{initial.tenant, initial.binding, old.HeadCommit}].results[0].run
	path := api + "/v1/runs/" + string(pinned.ID)
	u.call(http.MethodGet, path, u.credential, nil, http.StatusForbidden)
	grant := u.grantTo(string(u.user.ID), "read-original-check", iam.PolicyStatement{
		SID: "read", Effect: iam.PolicyAllow, Actions: []iam.Action{iam.ActionDevOpsRunRead},
		Resources: []iam.PolicyResourceSelector{{Kind: iam.ResourcePipelineRun, Match: iam.PolicyResourceExact, ID: string(pinned.ID)}},
	})
	// The signed catalog cannot be renewed after an unconfirmed rename.
	// Isolate the revocation of one assignment from a catalog change.
	repair := func() {
		expect(initial, correctFreightThreshold(t, a, first, old, false), sourceProcessFreight, devops.ChangeUpdated, false)
		drain()
	}
	var restore func()
	if revoke != nil {
		repair()
		revoke()
	} else {
		rename := func(from, to string) {
			t.Helper()
			var moved sourceProcessRepository
			sourceProcessFixtureRequestAs(t, a, first.owner, http.MethodPatch, "/api/v1/repos/"+first.owner+"/"+from,
				map[string]string{"name": to}, http.StatusOK, &moved)
			if moved.ID != first.ID || moved.FullName != first.owner+"/"+to {
				t.Fatal("unexpected repository after rename")
			}
		}
		rename(name, name+"-moved")
		moved := true
		t.Cleanup(func() {
			if moved {
				rename(name+"-moved", name)
			}
		})
		initial.recheck(t, ctx, config, devops.RepositoryBindingUnavailable)
		readHistoricalRun(t, u, api, u.credential, pinned)
		body := sourceProcessWebhookBody(t, origin, first, old, "synchronized")
		postSourceProcessWebhook(t, ctx, initial.ingress(api), sourceProcessDeliveryID, body, sourceProcessSignature(body, sourceProcessWebhookSecret), http.StatusPreconditionFailed)
		postSourceProcessWebhook(t, ctx, group.twin.ingress(api), sourceProcessDeliveryID, body, sourceProcessSignature(body, sourceProcessWebhookSecret), http.StatusUnauthorized)
		restore = func() {
			rename(name+"-moved", name)
			moved = false
			initial.recheck(t, ctx, config, devops.RepositoryBindingReady)
		}
	}
	for i, r := range others {
		code := sourceProcessFreight + "\n// " + strconv.Itoa(i) + "\n"
		expect(r, provisionSourceProcessChange(t, r.upstream, r.repo, code, false), code, devops.ChangeOpened, false)
	}
	drain()
	if restore != nil {
		restore()
		repair()
	}

	// Re-read both the remote check and the persisted receipt after recovery,
	// including the result on the original head before the outage.
	total := 0
	for _, c := range expected {
		c.verifyResults(t, ctx, admin, u, api, peerAdmin, pinned.ID, worker == nil)
		total += len(c.results)
	}
	for _, project := range []sourceHookTarget{initial, shipping, neighbor} {
		owner := u.root
		if project.tenant == peerTenant {
			owner = peerAdmin
		}
		var checks []nativeResult
		for _, c := range expected {
			if c.target.tenant == project.tenant && c.target.project == project.project {
				checks = append(checks, c.results...)
			}
		}
		u.verifyNativeMetrics(t, api, owner, checks)
	}
	u.call(http.MethodPost, iamAPI+"/v1/policy-attachments/"+string(grant.ID)+":revoke", u.root,
		iam.RevokePolicyAttachmentRequest{ResourceVersion: grant.ResourceVersion, RequestID: "revoke-original-check"}, http.StatusOK)
	u.call(http.MethodGet, path, u.credential, nil, http.StatusForbidden)
	t.Log("verified exact historical run access across the change, denial on other runs and revocation")
	var events, routed, admitted, reports int
	err := admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM delivery.source_events),
		count(DISTINCT (tenant_id,source_event_id)),count(*),
		(SELECT count(*) FROM delivery.check_receipts) FROM delivery.pipeline_runs`).Scan(&events, &routed, &admitted, &reports)
	if err != nil || events != total || routed != total || admitted != total || reports != total {
		t.Fatalf("events=%d routed=%d runs=%d receipts=%d verified=%d: %v", events, routed, admitted, reports, total, err)
	}
	t.Logf("verified %d native events, runs, reports and remote checks across two sources, two projects and two tenants", total)
}

// An unfiltered project window includes the namesake on the other source,
// but excludes the same project ID in the peer tenant.
func (u sourceProcessUsers) verifyNativeMetrics(t *testing.T, api, owner string, checks []nativeResult) {
	t.Helper()
	if len(checks) == 0 {
		t.Fatal("expected project runs")
	}
	want := make(map[devops.ResourceID]devops.PipelineRun, len(checks))
	window := checks[0].run
	failed := 0
	for _, check := range checks {
		run := check.run
		if run.CreatedAt.Before(window.CreatedAt) {
			window = run
		}
		want[run.ID] = run
		if run.Status.State == devops.PipelineRunFailed {
			failed++
		}
	}
	window.PipelineID = ""
	endpoint := projectMetricsURL(api, window)
	report := readProjectMetrics(t, endpoint, owner, window, len(checks), u.call)
	s := report.Summary
	if s.Succeeded != len(checks)-failed || s.Failed != failed || s.Replays != 0 || s.Elapsed.Samples != len(checks) || s.Open != 0 {
		t.Fatal("project metrics include unrelated or unfinished runs", window.Scope.TenantID, window.ProjectID)
	}
	for _, item := range report.Items {
		r, ok := want[item.RunID]
		if !ok || item.PipelineID != r.PipelineID || item.State != r.Status.State ||
			item.InputDigest != r.InputDigest || item.Revision != r.Input.PipelineRevisionDigest || item.BindingID != r.Input.RepositoryBindingID {
			t.Fatal("project metrics did not preserve the source and run", item.RunID)
		}
		delete(want, item.RunID)
	}
	t.Logf("metrics %s/%s: passed=%d failed=%d", window.Scope.TenantID, window.ProjectID, s.Succeeded, s.Failed)
}

// The expected input comes from the disposable repository, independent of
// the run, source archive and status that the product reports.
type nativeCheck struct {
	target         sourceHookTarget
	head           sourceProcessChange
	contents       string
	want           devops.ChangeAction
	rejected, seen bool
	results        []nativeResult
}

type nativeResult struct {
	run         devops.PipelineRun
	buildDigest string
}

func (c *nativeCheck) verifySource(t *testing.T, ctx context.Context, admin *pgx.Conn, root string, run devops.PipelineRun) (devops.SourceEvent, sourcearchive.Receipt) {
	t.Helper()
	r := c.target
	var event devops.SourceEvent
	var src sourcearchive.Receipt
	err := admin.QueryRow(ctx, `SELECT e.document, a.tenant_id,a.run_id,a.command_id,a.input_digest,a.head_commit,
        a.trusted_base_commit,a.media_type,a.archive_digest,a.archive_bytes,a.expanded_bytes,a.path_count
        FROM delivery.pipeline_runs r JOIN delivery.source_events e ON e.tenant_id=r.tenant_id AND e.id=r.source_event_id
        JOIN delivery.source_archives a ON a.tenant_id=r.tenant_id AND a.run_id=r.id
        JOIN delivery.pipeline_revisions p ON p.tenant_id=r.tenant_id AND p.id=r.pipeline_revision_id
          AND p.content_digest=r.pipeline_revision_digest AND p.pipeline_id=r.pipeline_id AND p.repository_binding_id=r.repository_binding_id
        WHERE r.tenant_id=$1 AND r.id=$2`, run.Scope.TenantID, run.ID).Scan(&event, &src.TenantID, &src.RunID, &src.CommandID,
		&src.InputDigest, &src.HeadCommit, &src.TrustedBaseCommit, &src.MediaType, &src.ArchiveDigest, &src.ArchiveBytes, &src.ExpandedBytes, &src.PathCount)
	if err != nil || sourcearchive.ValidateReceipt(src) != nil {
		t.Fatal("missing or invalid source evidence", run.ID, err)
	}
	e := event.Spec
	if devops.ValidateSourceEvent(event) != nil || event.Scope != run.Scope || event.ID != run.Input.SourceEventID ||
		event.ContentDigest != run.Input.SourceEventDigest || e.SourceConnectionID != r.connection || e.ProjectID != r.project ||
		e.RepositoryBindingID != r.binding || e.RepositoryBindingDigest != run.Input.RepositoryBindingDigest ||
		e.ExternalRepositoryID != devops.ResourceID(strconv.FormatInt(r.repo.ID, 10)) || e.Change != run.Input.Change ||
		e.Change.Number != c.head.Number || string(e.Change.TrustedBaseCommit) != c.head.BaseCommit ||
		run.Scope.TenantID != r.tenant || run.ProjectID != r.project || run.PipelineID != r.pipeline || run.Input.RepositoryBindingID != r.binding ||
		src.RunID != run.ID || src.TenantID != run.Scope.TenantID {
		t.Fatalf("incorrect route or source snapshot for %s/%s", r.tenant, r.binding)
	}
	if src.InputDigest != run.InputDigest || src.HeadCommit != run.Input.Change.HeadCommit ||
		src.TrustedBaseCommit != run.Input.Change.TrustedBaseCommit || string(sourceProcessArchiveFiles(t, ctx, root, src)["freight.go"]) != c.contents {
		t.Fatalf("wrong source archive for %s/%s", r.tenant, r.binding)
	}
	return event, src
}

func readHistoricalRun(t *testing.T, u sourceProcessUsers, api, subject string, want devops.PipelineRun) {
	t.Helper()
	raw := u.call(http.MethodGet, api+"/v1/runs/"+string(want.ID), subject, nil, http.StatusOK)
	var current devops.PipelineRun
	if json.Unmarshal(raw, &current) != nil || devops.ValidatePipelineRun(current) != nil ||
		current.Scope != want.Scope || current.ProjectID != want.ProjectID || current.PipelineID != want.PipelineID ||
		current.ID != want.ID || current.Input != want.Input || current.InputDigest != want.InputDigest ||
		current.Status.ResourceVersion != want.Status.ResourceVersion || current.Status.State != want.Status.State {
		t.Fatal("lost or modified historical result", want.ID)
	}
}

func (c *nativeCheck) verifyResults(t *testing.T, ctx context.Context, admin *pgx.Conn, u sourceProcessUsers, api, peerAdmin string, pinned devops.ResourceID, realExecution bool) {
	t.Helper()
	r := c.target
	statuses := readSourceProcessStatuses(t, r.upstream, r.repo, c.head)
	if len(statuses) != len(c.results) {
		t.Fatalf("wrong number of statuses on %s: %d vs %d", r.binding, len(statuses), len(c.results))
	}
	for _, result := range c.results {
		run := result.run
		owner, foreign := u.root, peerAdmin
		if r.tenant == peerTenant {
			owner, foreign = foreign, owner
		}
		readHistoricalRun(t, u, api, owner, run)
		path := api + "/v1/runs/" + string(run.ID)
		u.call(http.MethodGet, path, foreign, nil, http.StatusNotFound)
		if realExecution {
			raw := u.call(http.MethodGet, path+"/logs", owner, nil, http.StatusOK)
			var page devops.PipelineRunLogPage
			if json.Unmarshal(raw, &page) != nil || devops.ValidatePipelineRunLogPage(page) != nil ||
				page.RunID != run.ID || len(page.Chunks) == 0 || page.HasMore {
				t.Fatal("expected the complete small verification log for this run", run.ID)
			}
			var output strings.Builder
			for _, chunk := range page.Chunks {
				output.WriteString(chunk.Content)
			}
			if strings.Contains(output.String(), freightFailure) != c.rejected {
				t.Fatal("log does not match the checkout threshold on this head", run.ID)
			}
			u.call(http.MethodGet, path+"/logs", foreign, nil, http.StatusNotFound)
			u.call(http.MethodGet, path+"/logs", u.credential, nil, http.StatusForbidden)
		}
		if r.tenant == sourceProcessTenantID && run.ID == pinned {
			readHistoricalRun(t, u, api, u.credential, run)
		} else {
			u.call(http.MethodGet, path, u.credential, nil, http.StatusForbidden)
		}
		index := slices.IndexFunc(statuses, func(s sourceProcessProviderStatus) bool {
			return s.Context == "matrix/"+string(r.pipeline)+"/"+string(run.ID)
		})
		if index < 0 {
			t.Fatal("missing remote check for run", run.ID)
		}
		status := verifySourceProcessStatus(t, statuses[index], run)
		var verification, report []byte
		err := admin.QueryRow(ctx, `SELECT b.document,c.document FROM delivery.build_receipts b
			JOIN delivery.check_receipts c USING (tenant_id,run_id)
			WHERE b.tenant_id=$1 AND b.run_id=$2`, r.tenant, run.ID).Scan(&verification, &report)
		if err != nil {
			t.Fatal(err)
		}
		var receipt build.Receipt
		if json.Unmarshal(verification, &receipt) != nil || build.ValidateReceiptShape(receipt) != nil ||
			receipt.TenantID != r.tenant || receipt.RunID != run.ID || receipt.InputDigest != run.InputDigest ||
			receipt.ContentDigest != result.buildDigest {
			t.Fatal("wrong verification receipt for run", run.ID)
		}
		if c.rejected && (receipt.Steps[0].Conclusion != build.StepConclusionFailed || receipt.Steps[1].Conclusion != build.StepConclusionNotRun) {
			t.Fatal("unexpected step results for the threshold regression")
		}
		assertReportedChange(t, run, r.connection, r.binding, receipt.ContentDigest, status, report)
	}
}

// The two tenants deliberately share resource names, delivery IDs and MR
// numbers. Only the source, tenant scope and credentials disambiguate them.
func TestGraphTenantRotationWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, rotationSlotDSN)
}

type tenantCheck struct {
	run  devops.PipelineRun
	repo sourceProcessRepository
	head sourceProcessChange
}

func queueTenantChecks(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, fetcher *executionProcessChild, provider, api string, upstream *url.URL, first, peer tenantCheck, secret string) []tenantCheck {
	t.Helper()
	send := func(check tenantCheck, tenant devops.TenantID, action, key, delivery string) {
		t.Helper()
		target := api + "/v1/source-ingress/" + string(tenant) + "/" + string(sourceProcessConnectionID)
		payload := sourceProcessWebhookBody(t, provider, check.repo, check.head, action)
		if tenant == peerTenant {
			postSourceProcessWebhook(t, ctx, target, delivery, payload, sourceProcessSignature(payload, sourceProcessWebhookSecret), http.StatusUnauthorized)
		}
		for range 2 {
			postSourceProcessWebhook(t, ctx, target, delivery, payload, sourceProcessSignature(payload, key), http.StatusNoContent)
		}
	}
	next := tenantCheck{repo: first.repo, head: correctFreightThreshold(t, upstream, first.repo, first.head, false)}
	send(next, sourceProcessTenantID, "synchronized", sourceProcessWebhookSecret, "123e4567-e89b-42d3-a456-000000000703")
	id := waitForCorrectedFreight(t, ctx, admin, first.run, next.head)
	next.run = waitSourceProcessVerifying(t, ctx, runs, sourceProcessTenantID, id, fetcher)
	send(peer, peerTenant, "opened", secret, sourceProcessDeliveryID)
	id = readSourceProcessRun(t, ctx, admin, peerTenant).ID
	peer.run = waitSourceProcessVerifying(t, ctx, runs, peerTenant, id, fetcher)
	if first.repo.owner == peer.repo.owner || first.repo.ID == peer.repo.ID || first.head.Number != peer.head.Number || first.run.Scope == peer.run.Scope || first.run.Scope != next.run.Scope ||
		first.run.Input.PipelineRevisionID != next.run.Input.PipelineRevisionID || first.run.Input.RepositoryBindingDigest == peer.run.Input.RepositoryBindingDigest {
		t.Fatal("distinct repositories and matching project-local IDs required")
	}
	for _, check := range []tenantCheck{first, next, peer} {
		if check.run.PipelineID != first.run.PipelineID || check.run.ProjectID != first.run.ProjectID || string(check.run.Input.Change.HeadCommit) != check.head.HeadCommit {
			t.Fatal("unexpected source or project in competing input")
		}
	}
	if peer.run.MergeTrial != nil {
		t.Fatal("other tenant received a trial snapshot")
	}
	for _, check := range []tenantCheck{first, next} {
		var digest string
		if err := admin.QueryRow(ctx, `SELECT archive_digest FROM delivery.source_archives WHERE tenant_id=$1 AND run_id=$2`, check.run.Scope.TenantID, check.run.ID).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		trial := check.run.MergeTrial
		if trial == nil || trial.Status != "PREPARED" || trial.MergeBase == check.head.BaseCommit || trial.MergeBase != check.head.TrialAncestor || trial.ArchiveDigest != digest {
			t.Fatal("missing original common base or prepared archive")
		}
		t.Logf("trial %.10s + %.10s based on %.10s verified archive %.19s", check.head.HeadCommit, check.head.BaseCommit, trial.MergeBase, digest)
	}
	// FETCH finished first for both graph inputs. Rotation must give the
	// newer sequential check a turn before the second ready graph.
	return []tenantCheck{first, peer, next}
}

func waitGraphCompetition(t *testing.T, ctx context.Context, admin *pgx.Conn, worker *executionProcessChild, checks []tenantCheck) {
	t.Helper()
	for {
		if exited, err := worker.poll(); exited {
			t.Fatal("first worker exited", err)
		}
		var eligible bool
		var id string
		err := admin.QueryRow(ctx, `SELECT k.run_id, delivery.executor_room(v.tenant_id,v.pipeline_id,v.pipeline_revision_digest,false)
      AND k.verification_nodes ? 'GO_VET' AND NOT (k.verification_nodes ? 'GO_TEST')
      AND (SELECT count(*)=3 AND count(DISTINCT archive_digest)=3 FROM delivery.source_archives)
      AND (SELECT count(*)=3 FROM delivery.pipeline_runs WHERE state='VERIFYING')
      AND (SELECT count(*)=1 FROM delivery.pipeline_run_tasks WHERE stage='VERIFY')
      AND (SELECT a.completed_at < b.completed_at FROM delivery.pipeline_run_tasks a, delivery.pipeline_run_tasks b
        WHERE a.run_id=$1 AND a.stage='FETCH' AND b.run_id=$2 AND b.stage='FETCH')
      FROM delivery.pipeline_run_tasks k JOIN delivery.pipeline_runs v ON v.tenant_id=k.tenant_id AND v.id=k.run_id
      WHERE k.stage='VERIFY' AND k.verification_nodes IS NOT NULL`, checks[2].run.ID, checks[1].run.ID).Scan(&id, &eligible)
		if err == nil {
			if id != string(checks[0].run.ID) || !eligible {
				t.Fatalf("first graph must leave room for another eligible graph: id=%s eligible=%t", id, eligible)
			}
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		waitExecutionProcessPoll(t, ctx)
	}
}

func startRegularRunner(t *testing.T, g *signedSlotGate) *executionProcessChild {
	t.Helper()
	temp := t.TempDir()
	chmodExact(t, temp, 0700)
	env, _ := configureProcessRunner(t, temp, g.socket, g.runnerAddress, reserveExecutionProcessAddress(t), g.pki)
	return startExecutionProcess(t, requiredExecutionProcessBinary(t, executionProcessRunnerEnvironment), env)
}

func verifyTenantExecution(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, g *signedSlotGate, live *nodeProbeProcesses, checks []tenantCheck) {
	t.Helper()
	worker := g.launchWorker()
	defer worker.stop()
	waitGraphCompetition(t, ctx, admin, worker, checks)
	second := g.launchCompetingWorker()
	defer second.stop()
	// Hold back both runners until the second worker has chosen a tenant.
	// No changes to availability, priority, the claim clock or the leases.
	for {
		var id string
		err := admin.QueryRow(ctx, `SELECT run_id FROM delivery.pipeline_run_tasks WHERE stage='VERIFY' AND run_id<>$1`, checks[0].run.ID).Scan(&id)
		if err == nil {
			if id != string(checks[1].run.ID) {
				t.Fatal("the older second graph took the other tenant's turn", id)
			}
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if exited, err := second.poll(); exited {
			t.Fatal("second worker exited", err)
		}
		waitExecutionProcessPoll(t, ctx)
	}
	peer := startRegularRunner(t, g)
	defer peer.stop()
	live.runner = live.startRunner(0)
	defer live.runner.stop()
	g.readLiveGraph(checks[0].run.ID)
	for _, check := range checks {
		r := waitExecutionProcessRunReporting(t, ctx, runs, check.run.Scope.TenantID, check.run.ID, worker, second, live.runner, peer, g.gateway, live.gateway, live.api)
		if r.Input != check.run.Input || r.InputDigest != check.run.InputDigest {
			t.Fatal("changed input while workers competed")
		}
	}
	rows, err := admin.Query(ctx, `SELECT k.run_id,k.fencing_token,k.last_claimed_at,k.completed_at
   FROM delivery.pipeline_run_tasks k WHERE k.stage='VERIFY' ORDER BY k.last_claimed_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var claimed []string
	for rows.Next() {
		var id string
		var fence int
		var start, done time.Time
		if err := rows.Scan(&id, &fence, &start, &done); err != nil || fence != 1 || !start.Before(done) {
			t.Fatal("unexpected verification lease", err)
		}
		claimed = append(claimed, id)
	}
	if rows.Err() != nil || !slices.Equal(claimed, []string{string(checks[0].run.ID), string(checks[1].run.ID), string(checks[2].run.ID)}) {
		t.Fatal("unexpected VERIFY claim order", claimed, rows.Err())
	}
	t.Log("VERIFY claims: first graph, peer sequential, second graph; capacity available throughout selection")
}

const freightFailure = "subtotal 5000: fee 650, want 0"

func (u sourceProcessUsers) checkTenantPreview(t *testing.T, ctx context.Context, api, foreign string, id devops.ResourceID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	target := api + "/v1/runs/" + string(id)
	stream := target + "/log-stream?afterSequence=0&lang=zh-CN"
	start := time.Now()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, stream, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+u.root)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if readFreightPreview(t, id, res) {
			break
		}
	}
	u.call(http.MethodGet, stream, foreign, nil, http.StatusNotFound)
	var page devops.PipelineRunLogPage
	raw := u.call(http.MethodGet, target+"/logs?node=GO_TEST&attempt=1", u.root, nil, http.StatusOK)
	if json.Unmarshal(raw, &page) != nil || page.RunID != id || page.NextSequence != 0 || len(page.Chunks) != 0 {
		t.Fatal("preview was published as archived evidence")
	}
	t.Logf("live freight failure after %s, no archived test output, other tenant refused", time.Since(start))
}

func readFreightPreview(t *testing.T, id devops.ResourceID, res *http.Response) bool {
	t.Helper()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatal("follow signed check", res.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(res.Body, 512<<10))
	for {
		var frame struct {
			Type, Reason string
			Page         devops.PipelineRunLogPage
			Previews     []devops.VerificationLogPreview
		}
		if err := dec.Decode(&frame); err != nil {
			t.Fatal(err)
		}
		if frame.Type == "END" && frame.Reason == "CONTINUE" {
			return false
		}
		var insight struct {
			Type, Markdown  string
			RunID           devops.ResourceID
			ThroughSequence uint64
			State           devops.PipelineRunState
		}
		if frame.Type != "PAGE" || devops.ValidatePipelineRunLogPage(frame.Page) != nil || frame.Page.RunID != id ||
			frame.Page.NextSequence != 0 || len(frame.Page.Chunks) != 0 || dec.Decode(&insight) != nil ||
			insight.Type != "INSIGHT" || insight.State != devops.PipelineRunVerifying || insight.RunID != id ||
			insight.ThroughSequence != 0 || strings.Contains(insight.Markdown, freightFailure) {
			t.Fatal("expected live output before terminal evidence", frame.Type, frame.Reason, insight.State)
		}
		for _, p := range frame.Previews {
			if devops.ValidateVerificationLogPreview(p) != nil || p.Node.Attempt != 1 ||
				p.ObservedAt.After(frame.Page.ReadAt) || !frame.Page.ReadAt.Before(p.ExpiresAt) {
				t.Fatal("invalid or expired runner observation")
			}
			if p.Node.Task == "GO_TEST" && strings.Contains(p.Content, freightFailure) {
				return true
			}
		}
	}
}

func verifyTenantReports(t *testing.T, ctx context.Context, admin *pgx.Conn, runs *runcontrol.Service, reporter *executionProcessChild, upstream *url.URL, winner string, checks []tenantCheck) {
	t.Helper()
	regular, err := executorgatewayhttp.RunnerID(executionProcessRunnerIdentity)
	if err != nil || regular == winner {
		t.Fatal("runner identity", err)
	}
	for i, check := range checks {
		r := check.run
		rejected := i == 0
		current := waitSourceProcessReported(t, ctx, runs, r.Scope.TenantID, r.ID, reporter, rejected)
		if current.Input != r.Input || current.InputDigest != r.InputDigest || !r.MergeTrial.Equal(current.MergeTrial) {
			t.Fatal("report identity mismatch")
		}
		status := assertSourceProcessProviderStatus(t, upstream, check.repo, check.head, current)
		other := peerTenant
		if r.Scope.TenantID == peerTenant {
			other = sourceProcessTenantID
			assertSlotReport(t, ctx, admin, current, regular, status, false, build.Assignment{})
		} else {
			assertGraphSlotReport(t, ctx, admin, current, winner, status, rejected, nil)
		}
		if _, err := runs.Get(ctx, runcontrol.GetQuery{Authorization: authForTenant(other, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, r.ID), RunID: r.ID}); !errors.Is(err, runcontrol.ErrNotFound) {
			t.Fatal("foreign run exposed", err)
		}
		read := func(tenant devops.TenantID) (string, error) {
			var log strings.Builder
			var after uint64
			for {
				page, err := runs.Logs(ctx, runcontrol.LogQuery{Authorization: authForTenant(tenant, iam.ActionDevOpsLogRead, iam.ResourcePipelineRun, r.ID), RunID: r.ID, AfterSequence: after})
				if err != nil {
					return "", err
				}
				for _, chunk := range page.Chunks {
					log.WriteString(chunk.Content)
				}
				if !page.HasMore {
					return log.String(), nil
				}
				if page.NextSequence <= after {
					t.Fatal("log cursor did not advance")
				}
				after = page.NextSequence
			}
		}
		if _, err := read(other); !errors.Is(err, runcontrol.ErrNotFound) {
			t.Fatal("foreign logs exposed", err)
		}
		own, err := read(r.Scope.TenantID)
		failures := strings.Count(own, freightFailure)
		if err != nil || own == "" || failures > 1 || (failures == 1) != rejected ||
			strings.Contains(own, "matrixprocessgate/warehouse") != (r.Scope.TenantID == sourceProcessTenantID) {
			t.Fatal("logs not specific to this input", err)
		}
		t.Logf("tenant %s MR #%d head %.10s %s, status %d; foreign detail and logs inaccessible", r.Scope.TenantID, check.head.Number, check.head.HeadCommit, current.Status.State, status)
	}
}

// Re-read the same admission window as workers progress and grants change.
// The reporting endpoint and individual run details authorize separately.
func projectMetricsURL(api string, run devops.PipelineRun) string {
	from := run.CreatedAt.UTC().Truncate(time.Second)
	q := url.Values{"from": {from.Format(time.RFC3339)}, "until": {from.Add(time.Hour).Format(time.RFC3339)}}
	if run.PipelineID != "" {
		q.Set("pipelineId", string(run.PipelineID))
	}
	return api + "/v1/projects/" + string(run.ProjectID) + "/check-metrics?" + q.Encode()
}

func readProjectMetrics(t *testing.T, endpoint, credential string, run devops.PipelineRun, count int, call func(string, string, string, any, int) []byte) domain.CheckMetrics {
	t.Helper()
	var report domain.CheckMetrics
	raw := call(http.MethodGet, endpoint, credential, nil, http.StatusOK)
	if err := json.Unmarshal(raw, &report); err != nil || report.Scope != run.Scope || report.ProjectID != run.ProjectID ||
		report.Window.PipelineID != run.PipelineID || !report.Window.Valid() || report.Status != "READY" ||
		report.Summary == nil || report.ObservedAt.IsZero() || len(report.Items) != count || report.Items == nil || report.Digest == "" {
		t.Fatal("incorrect project check metrics", run.Scope.TenantID, count, len(report.Items), err)
	}
	if count == 0 && *report.Summary != (domain.CheckSummary{}) {
		t.Fatal("invisible run influenced metrics")
	}
	return report
}

func verifyTenantViews(t *testing.T, ctx context.Context, api, changes, primary, peer string, checks []tenantCheck, call func(string, string, string, any, int) []byte) {
	t.Helper()
	if len(checks) != 3 {
		t.Fatal("missing competing checks")
	}
	for _, tenant := range []devops.TenantID{sourceProcessTenantID, peerTenant} {
		owner, other := primary, peer
		if tenant == peerTenant {
			owner, other = peer, primary
		}
		want := make(map[devops.ResourceID]devops.PipelineRun)
		for _, check := range checks {
			if check.run.Scope.TenantID == tenant {
				want[check.run.ID] = check.run
			}
		}
		var page mainline.ChangePage
		raw := call(http.MethodGet, changes, owner, nil, http.StatusOK)
		if json.Unmarshal(raw, &page) != nil || page.Scope.TenantID != tenant || page.NextAfter != "" || len(page.Items) != len(want) {
			t.Fatal("unexpected tenant change list", tenant, len(page.Items))
		}
		anchor := checks[0].run
		if tenant == peerTenant {
			anchor = checks[1].run
		}
		endpoint := projectMetricsURL(api, anchor)
		report := readProjectMetrics(t, endpoint, owner, anchor, len(want), call)
		s := report.Summary
		if s.Succeeded != 1 || s.Failed != len(want)-1 || s.Replays != 0 || s.Open != 0 || s.Elapsed.Samples != len(want) ||
			s.FirstClaim.Samples != len(want) || s.Tasks.Samples != s.Complete || s.Elapsed.P95 == nil ||
			report.Digest != readProjectMetrics(t, endpoint, owner, anchor, len(want), call).Digest {
			t.Fatal("incorrect or unstable outcome distribution", tenant, *s)
		}
		for i, row := range report.Items {
			if row.RunID != page.Items[i].RunID || row.InputDigest != page.Items[i].InputDigest || row.State != page.Items[i].CheckState || row.Replay ||
				row.BindingID != page.Items[i].BindingID || row.Revision != page.Items[i].Revision {
				t.Fatal("report crossed admission or tenant boundary")
			}
			var timing domain.CheckTiming
			raw := call(http.MethodGet, changes+"/"+string(row.RunID)+"/timing?pipelineId="+string(row.PipelineID), owner, nil, http.StatusOK)
			if err := json.Unmarshal(raw, &timing); err != nil || timing.Scope != report.Scope || timing.RunID != row.RunID || timing.InputDigest != row.InputDigest ||
				timing.Coverage != row.Coverage || len(timing.Tasks) != row.Attempts || timing.ElapsedUs == nil || row.ElapsedUs == nil || *timing.ElapsedUs != *row.ElapsedUs ||
				timing.FirstClaimUs == nil || row.FirstClaimUs == nil || *timing.FirstClaimUs != *row.FirstClaimUs || (row.TaskUs == nil) != (timing.TaskUs == nil) ||
				row.TaskUs != nil && *row.TaskUs != *timing.TaskUs {
				t.Fatal("report differs from exact timing", err)
			}
			if tenant == sourceProcessTenantID {
				if timing.Execution == nil || len(timing.Execution.Graph.Nodes) != 4 || len(timing.Tasks) != 3 {
					t.Fatal("missing admitted mixed graph")
				}
				task := timing.Tasks[1]
				if task.Stage != "VERIFY" || task.Attempt != 1 || len(task.NodeReceipts) != 4 || task.NodeReceipts["script-1"].ContentDigest == task.NodeReceipts["script-2"].ContentDigest {
					t.Fatal("missing independent script proofs")
				}
				for key, want := range map[string]string{"script-1": "[stdout] scope=GO maxFileKiB=256 oversized=0\n", "script-2": "[stdout] scope=ALL maxFileKiB=512 oversized=0\n"} {
					receipt := task.NodeReceipts[key]
					if receipt.NodeID != key || receipt.Task != devops.FileSizeTask() || task.NodeStates[key] != "PASSED" || task.NodeTimings[key].SettledAt == nil {
						t.Fatal("incorrect task receipt", key)
					}
					node := devops.VerificationLogNode{Task: devops.SourceFileSize, NodeID: key, Attempt: 1}
					archived, _, _ := followProcessNode(t, ctx, api, owner, row.RunID, node, 0, true)
					if len(archived.Chunks) != 1 || archived.Chunks[0].Content != want || archived.Chunks[0].Node() != node {
						t.Fatal("script instance logs crossed", key)
					}
					path := api + "/v1/runs/" + string(row.RunID)
					call(http.MethodGet, path+"/logs?node="+key+"&attempt=1", other, nil, http.StatusNotFound)
					call(http.MethodGet, path+"/log-stream?afterSequence=0&lang=en&node="+key+"&attempt=1", other, nil, http.StatusNotFound)
				}
				t.Log("two separately signed script outputs confirmed via timing and log streams; foreign reads denied")
			}

		}
		t.Logf("metrics %s: runs=%d passed=%d failed=%d attempts=%d reclaimed=%d complete=%d partial=%d elapsedP95Us=%d", tenant, len(want), s.Succeeded, s.Failed, s.Attempts, s.Reclaimed, s.Complete, s.Partial, *s.Elapsed.P95)
		for _, item := range page.Items {
			r, ok := want[item.RunID]
			if !ok || item.Head != r.Input.Change.HeadCommit || item.InputDigest != r.InputDigest {
				t.Fatal("tenant change list exposed unrelated input")
			}
			delete(want, item.RunID)
			target := api + "/v1/runs/" + string(r.ID)
			var run devops.PipelineRun
			raw = call(http.MethodGet, target, owner, nil, http.StatusOK)
			if json.Unmarshal(raw, &run) != nil || devops.ValidatePipelineRun(run) != nil || run.Scope != r.Scope || run.ID != r.ID || run.Input != r.Input || run.InputDigest != r.InputDigest {
				t.Fatal("owner read different run")
			}
			var log devops.PipelineRunLogPage
			raw = call(http.MethodGet, target+"/logs", owner, nil, http.StatusOK)
			if json.Unmarshal(raw, &log) != nil || devops.ValidatePipelineRunLogPage(log) != nil || log.RunID != r.ID || len(log.Chunks) == 0 {
				t.Fatal("owner missing run logs")
			}
			call(http.MethodGet, target, other, nil, http.StatusNotFound)
			call(http.MethodGet, target+"/logs", other, nil, http.StatusNotFound)
			call(http.MethodGet, changes+"/"+string(r.ID)+"?pipelineId="+string(r.PipelineID), other, nil, http.StatusForbidden)
		}
		t.Logf("IAM tenant %s: %d visible changes, owner read and reciprocal isolation confirmed", tenant, len(page.Items))
	}
}
