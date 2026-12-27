//go:build linux

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/executorgatewayhttp"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

const heartbeatProcessDSN = "MATRIX_DEVOPS_HEARTBEAT_PROCESS_TEST_DSN"

func TestDelegatedPoolHeartbeatWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, heartbeatProcessDSN)
}

type poolInstallation struct {
	plain              string
	start              func(*nodeProbeProcesses) string
	gitCert, readToken []byte
}

const nodeProbeDSN = "MATRIX_DEVOPS_POOL_PROCESS_TEST_DSN"

// Use an isolated network namespace for the enrolled runner protocol (18448).
// This gate deliberately withholds Docker and all user/service credentials
// from both runner and gateway. A live connection must not admit a job.
func TestPoolNodeConnectionsWithGiteaAndIAM(t *testing.T) {
	exerciseSourceProcess(t, nodeProbeDSN)
}

type nodeProbeProcesses struct {
	renewal         *executorgatewayhttp.PoolRoutes
	afterSignature  func()
	heartbeats      string
	api             *executionProcessChild
	afterReport     func(domain.NodeChallenge, domain.NodeReport)
	probes          *executorgatewayhttp.PoolRoutes
	routes          string
	gateway, runner *executionProcessChild
	startGateway    func() *executionProcessChild
	startRunner     func(int) *executionProcessChild
	ready           [2]string
}

func (r *nodeProbeProcesses) Configured(id string) bool { return r.renewal.Configured(id) }
func (r *nodeProbeProcesses) Attest(ctx context.Context, q domain.HeartbeatChallenge) (domain.CapacityRenewal, error) {
	report, err := r.renewal.Attest(ctx, q)
	if err == nil && r.afterSignature != nil {
		fn := r.afterSignature
		r.afterSignature = nil
		fn()
	}
	return report, err
}

// Interleave a real control plane update after the gateway has signed, but
// before the ledger can return its observation. No IAM response is stubbed.
func (r *nodeProbeProcesses) ProbeNodes(ctx context.Context, q domain.NodeChallenge) (domain.NodeReport, bool, error) {
	report, ok, err := r.probes.ProbeNodes(ctx, q)
	if ok && err == nil && r.afterReport != nil {
		apply := r.afterReport
		r.afterReport = nil
		apply(q, report)
	}
	return report, ok, err
}

func startPoolNodes(t *testing.T, ctx context.Context, pool domain.PoolWorkload, key ed25519.PrivateKey, capacity *domain.Capacity, policy *domain.PoolPolicy, installation *poolInstallation) *nodeProbeProcesses {
	t.Helper()
	root := t.TempDir()
	// Model an engine which stopped after creating its private Unix socket.
	// No Docker API, host socket or substitute for a passing preflight exists.
	socket := root + "/unavailable.sock"
	offline, e := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	if e != nil {
		t.Fatal(e)
	}
	offline.SetUnlinkOnClose(false)
	if e = offline.Close(); e != nil {
		t.Fatal(e)
	}
	chmodExact(t, socket, 0600)

	dir := func(parent, name string) string { return makeExecutionProcessDirectory(t, parent, name, 0700) }
	store := func(root, name string, b []byte) { writeExecutionProcessFile(t, root, name, b, 0400) }
	save := func(root, name string, value any) {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		store(root, name, b)
	}
	workload, err := pool.ID()
	if err != nil {
		t.Fatal(err)
	}
	rig := &nodeProbeProcesses{routes: dir(root, "routes"), probes: &executorgatewayhttp.PoolRoutes{}}
	const observer = "spiffe://matrix.test/devops/pool-observer"
	now := time.Now()
	serverCA, serverKey, serverRoots := executionProcessCA(t, "pool-gateway", 80, now)
	crt, k := executionProcessLeaf(t, serverCA, serverKey, 81, now, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"127.0.0.1"}, "")
	nodeCA, nodeKey, nodeRoots := executionProcessCA(t, "pool-nodes", 82, now)
	obsCA, obsKey, obsRoots := executionProcessCA(t, "observations", 84, now)
	issue := func(serial int64, identity string) ([]byte, []byte) {
		return executionProcessLeaf(t, obsCA, obsKey, serial, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, identity)
	}
	obsCrt, obsPriv := issue(85, observer)
	authority := x509.NewCertPool()
	pair, err := tls.X509KeyPair(obsCrt, obsPriv)
	if err != nil || !authority.AppendCertsFromPEM(serverRoots) {
		t.Fatal("invalid probe trust roots", err)
	}
	address := reserveExecutionProcessAddress(t)
	origin := "https://" + address
	if err = rig.probes.Register(workload, origin, pair, authority); err != nil {
		t.Fatal(err)
	}
	config := dir(rig.routes, workload)
	store(config, "ca.pem", serverRoots)
	store(config, "client.crt", obsCrt)
	store(config, "client.key", obsPriv)
	save(rig.routes, "routes.json", map[string]any{"routes": []any{map[string]string{"workloadId": workload, "origin": origin}}})

	gatewayRoot := dir(root, "gateway")
	store(gatewayRoot, "pool-observer-ca.pem", obsRoots)
	store(gatewayRoot, "pool-runner-ca.pem", nodeRoots)
	store(gatewayRoot, "pool-server.crt", crt)
	store(gatewayRoot, "pool-server.key", k)
	store(gatewayRoot, "signer", []byte(hex.EncodeToString(key.Seed())))
	var slots []map[string]string
	var ids []string
	var envs [2][]string
	for i, name := range []string{"east", "west"} {
		tenant := strings.TrimSuffix(strings.TrimPrefix(devops.PoolRunnerPrefix(pool.Tenant), "pool-"), "-")
		uri := executionProcessRunnerNamespace + "/nodes/mxp-" + tenant + "-" + name + "/slots/1"
		id, e := executorgatewayhttp.RunnerID(uri)
		if e != nil {
			t.Fatal(e)
		}
		slots = append(slots, map[string]string{"name": name, "identity": uri})
		capacity.Nodes = append(capacity.Nodes, domain.PoolNode{ID: id, Name: name, State: "OFFLINE"})
		ids = append(ids, id)
		creds := dir(root, name+"-credentials")
		cert, priv := executionProcessLeaf(t, nodeCA, nodeKey, int64(90+i), now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, uri)
		store(creds, "client.crt", cert)
		store(creds, "client.key", priv)
		store(creds, "server-ca.pem", serverRoots)
		store(creds, "pool-ca.pem", serverRoots)
		chmodExact(t, creds, 0500)
		t.Cleanup(func() { chmodExact(t, creds, 0700) })
		storage := dir(root, name+"-storage")
		rig.ready[i] = reserveExecutionProcessAddress(t)
		envs[i] = []string{
			"MATRIX_DEVOPS_RUNNER_JOURNAL_ROOT=" + dir(storage, "journal"),
			"MATRIX_DEVOPS_RUNNER_WORKSPACE_ROOT=" + dir(storage, "workspaces"),
			"MATRIX_DEVOPS_RUNNER_STORAGE_ROOT=" + storage,
			"MATRIX_DEVOPS_RUNNER_DOCKER_SOCKET=" + socket,
			"MATRIX_DEVOPS_RUNNER_LISTEN_ADDRESS=" + rig.ready[i],
			"MATRIX_DEVOPS_RUNNER_GATEWAY_ORIGIN=https://127.0.0.1:18447",
			"MATRIX_DEVOPS_RUNNER_GATEWAY_SERVER_NAME=127.0.0.1",
			"MATRIX_DEVOPS_RUNNER_POOL_ORIGIN=https://127.0.0.1:18448",
			"MATRIX_DEVOPS_RUNNER_CLIENT_IDENTITY=" + uri,
			"MATRIX_DEVOPS_RUNNER_NAMESPACE=" + executionProcessRunnerNamespace,
			"MATRIX_DEVOPS_RUNNER_REPORT_PRESENCE=1",
			"CREDENTIALS_DIRECTORY=" + creds,
		}
	}
	slices.Sort(ids)
	slices.SortFunc(capacity.Nodes, func(a, b domain.PoolNode) int { return strings.Compare(a.ID, b.ID) })
	policy.Nodes, policy.MinNodes = strings.Join(ids, ","), 1
	workers := map[string]any{"address": "127.0.0.1:18448", "namespace": executionProcessRunnerNamespace, "nodes": slots,
		"observation": map[string]any{"address": address, "clientIdentity": observer, "ownerId": pool.Owner.ID, "poolId": pool.Pool}}
	if len(installation.readToken) > 0 {
		const client = "spiffe://matrix.test/devops/pool-heartbeat"
		addr := reserveExecutionProcessAddress(t)
		ca, key, roots := executionProcessCA(t, "heartbeat", 86, now)
		cert, priv := executionProcessLeaf(t, ca, key, 87, now, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, client)
		credential, e := tls.X509KeyPair(cert, priv)
		rig.renewal = &executorgatewayhttp.PoolRoutes{}
		if e != nil || rig.renewal.Register(workload, "https://"+addr, credential, authority) != nil {
			t.Fatal("invalid renewal client")
		}
		rig.heartbeats = dir(root, "heartbeats")
		config := dir(rig.heartbeats, workload)
		store(config, "ca.pem", serverRoots)
		store(config, "client.crt", cert)
		store(config, "client.key", priv)
		save(rig.heartbeats, "routes.json", map[string]any{"routes": []any{map[string]any{"origin": "https://" + addr, "workloadId": workload,
			"pool": map[string]any{"tenantId": pool.Tenant, "connectionId": pool.Connection, "ownerId": pool.Owner.ID, "poolId": pool.Pool, "publicKey": pool.Signer}}}})
		workers["heartbeat"] = map[string]any{"address": addr, "clientIdentity": client, "ownerId": pool.Owner.ID, "poolId": pool.Pool}
		store(gatewayRoot, "pool-heartbeat-ca.pem", roots)
		store(gatewayRoot, "git.crt", installation.gitCert)
		store(gatewayRoot, "hook-token", installation.readToken)
		store(gatewayRoot, "registry.crt", serverRoots)
		capacity.RegistryPin = domain.ContentDigest(serverRoots)
	}
	save(gatewayRoot, "environment.json", map[string]any{
		"scope": capacity.Scope, "sourceConnectionId": pool.Connection, "source": capacity.Source,
		"registry": "https://127.0.0.1:28446", "runnerSocket": socket, "gateway": "https://127.0.0.1:18445", "workers": workers,
	})
	mainlineBin := requiredExecutionProcessBinary(t, "MATRIX_DEVOPS_POOL_PROCESS_MAINLINE_BINARY")
	runnerBin := requiredExecutionProcessBinary(t, executionProcessRunnerEnvironment)
	rig.startGateway = func() *executionProcessChild {
		child := startExecutionProcess(t, mainlineBin, nil, "serve", gatewayRoot)
		// Wait for the actual mTLS endpoint before starting runners or timing
		// a post-restart read. This handshake cannot create a node heartbeat.
		brief, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		q := domain.NodeChallenge{Workload: workload, Version: policy.Version, Selected: policy.Nodes, Nonce: domain.ContentDigest([]byte("readiness"))}
		for {
			if exited, err := child.poll(); exited {
				t.Fatal("gateway failed to start", err, child.output())
			}
			if report, ok, err := rig.probes.ProbeNodes(brief, q); ok && err == nil && report.Verify(pool, q, time.Now()) == nil {
				return child
			}
			select {
			case <-brief.Done():
				child.stop()
				t.Fatal("gateway mTLS not ready")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	rig.startRunner = func(i int) *executionProcessChild { return startExecutionProcess(t, runnerBin, envs[i]) }
	t.Cleanup(func() { rig.runner.stop(); rig.gateway.stop() })
	rig.gateway = rig.startGateway()
	// The same issuer also signs this leaf. A matching issuer alone must
	// never let a build worker read the installed observer's namespace.
	other, err := tls.X509KeyPair(issue(86, executionProcessAdminIdentity))
	wrong := new(executorgatewayhttp.PoolRoutes)
	if err != nil || wrong.Register(workload, origin, other, authority) != nil {
		t.Fatal("invalid alternate certificate", err)
	}
	q := domain.NodeChallenge{Workload: workload, Version: policy.Version, Selected: policy.Nodes, Nonce: domain.ContentDigest([]byte("wrong client"))}
	brief, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if report, ok, e := wrong.ProbeNodes(brief, q); !ok || e == nil || brief.Err() != nil || report != (domain.NodeReport{}) {
		t.Fatal("non-observer read a node report or timed out", e)
	}
	if report, ok, e := rig.probes.ProbeNodes(brief, q); !ok || e != nil || report.Verify(pool, q, time.Now()) != nil || report.Connected != 0 {
		t.Fatal("probing changed node count", e)
	}
	rig.runner = rig.startRunner(0)
	rig.waitIneligible(t, ctx, 0)
	return rig
}

func (r *nodeProbeProcesses) waitIneligible(t *testing.T, ctx context.Context, i int) {
	t.Helper()
	brief, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	waitExecutionProcessHTTPStatus(t, brief, r.runner, "http://"+r.ready[i]+"/ready", http.StatusServiceUnavailable)
	if exited, err := r.gateway.poll(); exited {
		t.Fatal("node gateway failed", err, r.gateway.output())
	}
}

func (r *nodeProbeProcesses) advance(t *testing.T, ctx context.Context, second int) {
	switch second {
	case 2:
		r.runner.crash(t)
	case 30:
		r.runner = r.startRunner(1)
		r.waitIneligible(t, ctx, 1)
	case 62:
		r.gateway.crash(t)
	case 72:
		r.gateway = r.startGateway()
	}
}
func (r *nodeProbeProcesses) verify(t *testing.T, second int, observation mainline.PoolObservation) {
	t.Helper()
	n := observation.Nodes
	if n == nil {
		t.Fatal("no independent node evidence", second)
	}
	if second == 62 {
		if n.Status != "UNAVAILABLE" || n.Connected != nil || !n.ObservedAt.IsZero() || n.Selected != 0 {
			t.Fatal("lost gateway returned an observation", second, n.Status)
		}
		t.Log("gateway unavailable, no stale counts")
		return
	}
	if n.Status != "VERIFIED" || n.Selected != 2 || n.Connected == nil || n.ObservedAt.IsZero() || *n.Connected > 1 {
		t.Fatal("bad node snapshot", second, n.Status, n.Selected)
	}
	if second == 20 && *n.Connected != 0 || (second == 1 || second >= 40 && second != 72) && *n.Connected != 1 {
		t.Fatal("wrong live count", second, *n.Connected)
	}
	t.Logf("capacity=%v connected=%d/%d at %ds", observation.Online, *n.Connected, n.Selected, second)
}
