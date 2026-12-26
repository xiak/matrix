package authorityprocess

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5"
	audit "github.com/xiak/matrix/api/audit/v1"
)

type archiveSite struct {
	binary, endpoint string
	buckets          []string
	clients          []*s3.Client
	configs          []map[string]any
	start            func()
	compose          func(...string)
	check            func(error)
	denied           func(error)
	doc              func(any) []byte
	digest           func([]byte) string
	invoke           func(bool, string, []byte, ...string) []byte
	boot             func() string
	block            *atomic.Bool
	writing          chan struct{}
	release          chan struct{}
	skew             *atomic.Int64
	listings         *atomic.Uint64
	firstPut         *atomic.Pointer[time.Time]
}

func openArchiveSite(t *testing.T, ctx context.Context, root, dir string, guest *guestAuthority) archiveSite {
	t.Helper()
	return launchArchiveSite(t, ctx, root, dir, guest)()
}

// Independent sites can bootstrap concurrently. Join each Compose command
// on the test goroutine before provisioning its buckets or tearing it down.
func launchArchiveSite(t *testing.T, ctx context.Context, root, dir string, guest *guestAuthority) func() archiveSite {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	doc := func(v any) []byte { t.Helper(); b, err := json.Marshal(v); check(err); return b }
	digest := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	binary := buildAuthorityBinary(t, ctx, root, dir, "matrix-archive", "./app/service/audit/cmd/matrix-archive")
	project := "mxa7-" + newManagedHexSuffix(t)
	address := freeAddress(t)
	_, port, err := net.SplitHostPort(address)
	check(err)
	upstream, err := url.Parse("http://127.0.0.1:" + port)
	check(err)
	skew := new(atomic.Int64)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	block := new(atomic.Bool)
	firstPut := new(atomic.Pointer[time.Time])
	writing, release := make(chan struct{}, 1), make(chan struct{}, 1)
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.StatusCode >= 500 && os.Getenv("MATRIX_ARCHIVE_PAIR") == "kvm" {
			t.Logf("storage gateway %s response %d", r.Request.Method, r.StatusCode)
		}
		if r.Request.Method == http.MethodPut && r.StatusCode == http.StatusOK && r.Request.Header.Get("If-None-Match") == "*" && firstPut.Load() == nil {
			now := time.Now()
			firstPut.CompareAndSwap(nil, &now)
		}
		if r.Request.Method == http.MethodPut && r.StatusCode == http.StatusOK && block.CompareAndSwap(true, false) {
			writing <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
		}
		if delta := skew.Load(); delta != 0 {
			r.Header.Set("Date", time.Now().UTC().Add(time.Duration(delta)*time.Second).Format(http.TimeFormat))
		}
		return nil
	}
	listings := new(atomic.Uint64)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Has("versions") {
			listings.Add(1)
		}
		began := time.Now()
		proxy.ServeHTTP(w, r)
		if elapsed := time.Since(began); elapsed > 300*time.Millisecond && os.Getenv("MATRIX_ARCHIVE_PAIR") == "kvm" {
			t.Logf("slow storage request %s %v", r.Method, elapsed)
		}
	}))
	t.Cleanup(gateway.Close)
	endpoint := gateway.URL
	// Provisioning port exists only for this isolated administrative test.
	_, adminPort, err := net.SplitHostPort(freeAddress(t))
	check(err)
	adminOnly := writeProtectedFile(t, dir, "admin.yaml", []byte("services:\n  seaweed:\n    networks: [vault, default]\n    ports: [\"127.0.0.1:"+adminPort+":8333\"]\n"))
	buckets := []string{"east-t07", "west-t07"}
	var ids []any
	var clients []*s3.Client
	var configs []map[string]any
	account := func(name, bucket string, actions []string) {
		access, secret := newManagedHexSuffix(t)+newManagedHexSuffix(t), newManagedHexSuffix(t)+newManagedHexSuffix(t)+newManagedHexSuffix(t)
		ids = append(ids, map[string]any{"name": name, "actions": actions, "credentials": []any{map[string]string{"accessKey": access, "secretKey": secret}}})
		api := endpoint
		if name == "setup" {
			api = "http://127.0.0.1:" + adminPort
		}
		clients = append(clients, s3.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret}, nil
		})}, func(o *s3.Options) { o.UsePathStyle = true; o.BaseEndpoint = &api; o.RetryMaxAttempts = 1 }))
		configs = append(configs, map[string]any{"Endpoint": endpoint, "Region": "us-east-1", "Bucket": bucket, "Access": access, "Secret": secret})
	}
	account("setup", "", []string{"Admin"})
	for _, bucket := range buckets {
		for _, who := range []string{"writer", "review"} {
			actions := []string{"Read", "List", "GetObjectRetention", "GetObjectLegalHold", "GetBucketObjectLockConfiguration", "GetBucketVersioning", "GetObjectVersion"}
			if who == "writer" {
				actions = append(actions, "Write", "PutObjectRetention", "PutObjectLegalHold")
			}
			for j := range actions {
				actions[j] += ":" + bucket
			}
			account(who+bucket, bucket, actions)
		}
	}
	identity := writeProtectedFile(t, dir, "identities.json", doc(map[string]any{"identities": ids}))
	// Docker UID 1000 reads the bind-mounted identity from a private directory.
	if os.Getuid() >= 0 && os.Getuid() != 1000 {
		check(os.Chmod(dir, 0700))
		check(os.Chmod(identity, 0444))
	}
	cli := []string{"compose", "-f", filepath.Join(root, "deploy/events/seaweed.yaml"), "-f", adminOnly, "-p", project}
	env := append(os.Environ(), "MATRIX_ARCHIVE_IDENTITIES="+filepath.ToSlash(identity), "MATRIX_ARCHIVE_PORT="+port)
	vm := os.Getenv("MATRIX_ARCHIVE_PAIR") == "kvm"
	if vm {
		gid, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--device", "/dev/kvm", "--entrypoint", "/bin/busybox", "nginx:1.30.6-alpine@sha256:0e52bd054126cdc040b1276c0af347aeb02a41b9cfe305d6094767ac30e97949", "stat", "-c", "%g", "/dev/kvm").Output()
		check(err)
		group, err := strconv.Atoi(strings.TrimSpace(string(gid)))
		check(err)
		env = append(env, "MATRIX_TEST_KVM_GROUP="+strconv.Itoa(group))
		cli = append(cli, "-f", filepath.Join(root, "deploy/events/testdata/archive-vm/compose.yaml"))
	}
	if guest != nil {
		cli = append(cli, "-f", guest.overlay)
	}
	boot := func() string {
		cmd := exec.CommandContext(ctx, "docker", append(slices.Clone(cli), "logs", "--no-log-prefix", "seaweed")...)
		cmd.Env = env
		output, err := cmd.Output()
		check(err)
		var id string
		for _, line := range strings.Split(string(output), "\n") {
			if strings.HasPrefix(line, "archive-boot ") {
				id = strings.TrimSpace(strings.TrimPrefix(line, "archive-boot "))
			}
		}
		if len(id) != 36 {
			t.Fatal("Linux guest boot not proven")
		}
		return id
	}
	command := func(args ...string) error {
		callctx := ctx
		if len(args) > 0 && args[0] == "down" {
			var cancel context.CancelFunc
			callctx, cancel = context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
		}
		cmd := exec.CommandContext(callctx, "docker", append(slices.Clone(cli), args...)...)
		cmd.Env = env
		if b, err := cmd.CombinedOutput(); err != nil {
			return errors.New("compose " + args[0] + ": " + err.Error() + " " + string(b))
		}
		return nil
	}
	compose := func(args ...string) {
		t.Helper()
		check(command(args...))
	}
	setup := clients[0]
	up := []string{"up", "-d", "--force-recreate"}
	if vm {
		up = append(up, "--build")
	}
	ready := func() {
		for deadline := time.Now().Add(65 * time.Second); time.Now().Before(deadline); {
			if _, err := setup.ListBuckets(ctx, &s3.ListBucketsInput{}); err == nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("object store not ready")
	}
	start := func() {
		compose(up...)
		ready()
	}
	launched := make(chan error, 1)
	go func() {
		launched <- command(up...)
		close(launched)
	}()
	t.Cleanup(func() {
		<-launched
		compose("down", "-v")
	})
	denied := func(err error) {
		t.Helper()
		var resp interface{ HTTPStatusCode() int }
		if !errors.As(err, &resp) || resp.HTTPStatusCode() != 403 {
			t.Fatalf("expected denied, got %v", err)
		}
	}
	invoke := func(want bool, config string, in []byte, flags ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, append([]string{"-config", config}, flags...)...)
		cmd.Stdin = bytes.NewReader(in)
		var diagnostics bytes.Buffer
		cmd.Stderr = &diagnostics
		out, err := cmd.Output()
		if want != (err == nil) {
			t.Fatalf("archive success expected %v: %v %s", want, err, diagnostics.String())
		}
		if !want {
			if len(out) != 0 {
				t.Fatal("failed invocation disclosed output")
			}
			return bytes.TrimSpace(diagnostics.Bytes())
		}
		return bytes.TrimSpace(out)
	}

	return func() archiveSite {
		t.Helper()
		check(<-launched)
		ready()
		for _, b := range buckets {
			_, err := setup.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &b, ObjectLockEnabledForBucket: aws.Bool(true)})
			check(err)
		}
		return archiveSite{binary, endpoint, buckets, clients, configs, start, compose, check, denied, doc, digest, invoke, boot, block, writing, release, skew, listings, firstPut}
	}
}

type archiveScope struct {
	alias, chain, writer, reader, publisher string
	pub                                     *pgx.Conn
	binding                                 map[string]any
	public, data                            []byte
	maker, reviewer, agent                  *pgx.Conn
}

func bindArchiveTenants(t *testing.T, ctx context.Context, admin *pgx.Conn, dir, east, west string, site, peer archiveSite, cluster *archiveCluster) (archiveScope, archiveScope) {
	t.Helper()
	check, doc, digest := site.check, site.doc, site.digest
	endpoint, buckets, configs := site.endpoint, site.buckets, site.configs
	sql := func(q string, args ...any) { t.Helper(); _, err := admin.Exec(ctx, q, args...); check(err) }
	dsn := func(user string) string { return runtimeDSNForArchive(t, admin, user) }
	paired := peer.endpoint != ""
	var tenants []archiveScope
	for i, name := range []string{east, west} {
		b := buckets[i]
		alias := "p" + newManagedHexSuffix(t)
		login := func(role, group string) *pgx.Conn {
			user := alias + role
			createProcessLogin(t, ctx, admin, user, group)
			c, err := pgx.Connect(ctx, dsn(user))
			check(err)
			t.Cleanup(func() { c.Close(context.Background()) })
			return c
		}
		s := archiveScope{alias: alias, chain: "tenant:" + name, maker: login("maker", "matrix_archive_operator"), reviewer: login("review", "matrix_archive_operator"), agent: login("writer", "matrix_archive_worker"), pub: login("storage", "matrix_archive_publisher")}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		key := make([]byte, 32)
		_, err = rand.Read(key)
		check(err)
		binding := map[string]any{"Alias": alias, "Epoch": 1, "RetainSeconds": 3600, "Policy": "authority-v1", "Keys": digest(append(bytes.Clone(pub), key...)), "Target": digest([]byte("s3-lock-v1\x00" + endpoint + "\x00us-east-1\x00" + b))}
		if i == 1 {
			binding["RetainSeconds"] = 60
		}
		if paired {
			secondary := digest([]byte("s3-lock-v1\x00" + peer.endpoint + "\x00us-east-1\x00" + b))
			binding["Target"] = digest([]byte("matrix.audit.pair.v1\x00" + binding["Target"].(string) + "\x00" + secondary))
			binding["RetainSeconds"] = 3600
		}
		s.binding, s.public, s.data = binding, pub, key
		sql("INSERT INTO archive.bindings(scope,chain,profile,worker,proposer,reviewer,enabled,publisher) VALUES($1,$2,$3,$4,$5,$6,true,$7)", alias, s.chain, string(doc(binding)), alias+"writer", alias+"maker", alias+"review", alias+"storage")
		publish := map[string]any{"Binding": binding, "Chain": s.chain, "Store": configs[1+i*2], "Database": dsn(alias + "storage"), "Public": pub}
		if paired {
			publish["Standby"] = peer.configs[1+i*2]
		}
		if cluster != nil {
			publish["Authority"] = cluster.profile()
		}
		s.publisher = writeProtectedFile(t, dir, alias+"-store", doc(publish))
		config := map[string]any{"Binding": binding, "Chain": s.chain, "Store": configs[2+i*2], "Database": dsn(alias + "writer"), "Public": pub, "Data": key, "Seed": priv.Seed()}
		if paired {
			config["Standby"] = peer.configs[2+i*2]
		}
		if cluster != nil {
			config["Authority"] = cluster.profile()
		}
		s.writer = writeProtectedFile(t, dir, alias+"-worker", doc(config))
		delete(config, "Authority")
		delete(config, "Seed")
		delete(config, "Database")
		config["Store"] = configs[2+i*2]
		s.reader = writeProtectedFile(t, dir, alias+"-review", doc(config))
		tenants = append(tenants, s)
	}
	return tenants[0], tenants[1]
}

// This fixture runs the released entry point and separately uses an
// installation administrator for negative tests. No external endpoint.
func exerciseArchive(t *testing.T, ctx context.Context, root string, admin *pgx.Conn, east, west string) {
	t.Helper()
	dir := t.TempDir()

	var cluster *archiveCluster
	if os.Getenv("MATRIX_ARCHIVE_AUTHORITY") == "patroni" {
		cluster = startArchiveCluster(t, ctx, root)
		admin = cluster.carryChains(t, ctx, admin, east, west)
	}
	var site archiveSite
	if cluster != nil {
		site = cluster.sites[0]
	} else {
		site = openArchiveSite(t, ctx, root, dir, nil)
	}
	binary, buckets, clients, configs := site.binary, site.buckets, site.clients, site.configs
	check, denied, doc, digest, invoke := site.check, site.denied, site.doc, site.digest, site.invoke
	start, compose, setup := site.start, site.compose, clients[0]
	sql := func(q string, args ...any) { t.Helper(); _, err := admin.Exec(ctx, q, args...); check(err) }
	schema, err := os.ReadFile(filepath.Join(root, "app/service/audit/internal/data/postgres/archive.sql"))
	check(err)
	sql(string(schema))
	// Short-lived sentinels contain no business data. Removing the legal
	// hold on a sentinel must not defeat compliance retention. The other
	// sentinel remains on hold beyond expiry and a storage restart.
	expiry := time.Now().UTC().Add(18 * time.Second)
	sentinel := func(key string) *s3.DeleteObjectInput {
		raw := []byte("retention probe")
		sum := sha256.Sum256(raw)
		out, err := setup.PutObject(ctx, &s3.PutObjectInput{Bucket: &buckets[1], Key: &key, Body: bytes.NewReader(raw),
			ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(sum[:])),
			ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &expiry,
			ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn})
		check(err)
		if aws.ToString(out.VersionId) == "" || aws.ToString(out.VersionId) == "null" {
			t.Fatal("sentinel missing version")
		}
		return &s3.DeleteObjectInput{Bucket: &buckets[1], Key: &key, VersionId: out.VersionId}
	}
	released, held := sentinel("release-probe"), sentinel("hold-probe")
	off := &s3.PutObjectLegalHoldInput{Bucket: released.Bucket, Key: released.Key, VersionId: released.VersionId,
		LegalHold: &types.ObjectLockLegalHold{Status: types.ObjectLockLegalHoldStatusOff}}
	_, err = clients[3].PutObjectLegalHold(ctx, off)
	denied(err)
	_, err = clients[4].PutObjectLegalHold(ctx, off)
	denied(err)
	_, err = setup.PutObjectLegalHold(ctx, off)
	check(err)
	_, err = setup.DeleteObject(ctx, released)
	denied(err)
	t.Log("isolated archive storage ready")
	dsn := func(user string) string { return runtimeDSNForArchive(t, admin, user) }
	var peer archiveSite
	paired := os.Getenv("MATRIX_ARCHIVE_PAIR") == "kvm"
	if paired {
		if cluster != nil {
			peer = cluster.sites[1]
		} else {
			peer = openArchiveSite(t, ctx, root, t.TempDir(), nil)
		}
		if site.boot() == peer.boot() {
			t.Fatal("sites share an OS boot")
		}
		t.Log("independent Linux storage hosts ready")
	}
	a, b := bindArchiveTenants(t, ctx, admin, dir, east, west, site, peer, cluster)
	if paired {
		exerciseContinuity(t, ctx, admin, site, peer, a, b, cluster)
		return
	}
	startPublisher := func(s archiveScope) func() {
		t.Helper()
		var diagnostics bytes.Buffer
		cmd := exec.CommandContext(ctx, binary, "-config", s.publisher, "-mode", "publish")
		cmd.Stderr = &diagnostics
		check(cmd.Start())
		finished := make(chan struct{})
		go func() { cmd.Wait(); close(finished) }()
		var stopped bool
		stop := func() {
			if !stopped {
				stopped = true
				_ = cmd.Process.Kill()
				<-finished
				if diagnostics.Len() > 0 {
					t.Errorf("storage publisher failed: %s", diagnostics.String())
				}
			}
		}
		t.Cleanup(stop)
		return stop
	}
	stopA, stopB := startPublisher(a), startPublisher(b)
	propose := func(s archiveScope, id, kind, reason string, n int, missing []int64, seq int) {
		t.Helper()
		if missing == nil {
			missing = []int64{}
		}
		_, err := s.maker.Exec(ctx, "SELECT archive.propose($1,$2,$3,$4,$5,$6)", id, kind, reason, n, missing, seq)
		check(err)
		if _, err = s.maker.Exec(ctx, "SELECT archive.approve($1)", id); err == nil {
			t.Fatal("self approval")
		}
		_, err = s.reviewer.Exec(ctx, "SELECT archive.approve($1)", id)
		check(err)
	}
	var proofs []json.RawMessage
	execute := func(id string) []byte {
		t.Helper()
		out := invoke(true, a.writer, nil, "-order", id)
		proofs = append(proofs, out)
		return out
	}
	restore := func(proofs []json.RawMessage, prefix, high int, output string) time.Duration {
		start := time.Now()
		result := invoke(true, a.reader, doc(proofs), "-anchor", digest(proofs[len(proofs)-1]), "-out", output)
		var p struct{ Prefix, High int }
		check(json.Unmarshal(result, &p))
		if p.Prefix != prefix || p.High != high {
			t.Fatal("coverage", p, prefix, high)
		}
		return time.Since(start)
	}
	invoke(false, a.writer, nil, "-mode", "maintain")
	invoke(false, a.publisher, nil, "-order", "first")
	if _, err = a.pub.Exec(ctx, "SELECT * FROM archive.progress"); err == nil {
		t.Fatal("publisher can read journal")
	}
	if _, err = a.pub.Exec(ctx, "SELECT * FROM audit.read_chain($1,1,1)", a.chain); err == nil {
		t.Fatal("publisher can read source")
	}
	if _, err = a.agent.Exec(ctx, "SELECT * FROM archive.publication($1,$2)", a.alias, string(doc(a.binding))); err == nil {
		t.Fatal("signer can assume publisher")
	}
	grant := func(role string) {
		sql("GRANT matrix_archive_" + role + " TO " + a.alias + "maker," + a.alias + "review")
	}
	grant("rotate")
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	newData := make([]byte, 32)
	_, err = rand.Read(newData)
	check(err)
	fingerprint := digest(append(bytes.Clone(newPublic), newData...))
	propose(a, "first", "normal", "incident1", 10, []int64{3, 7}, 0)
	invoke(false, b.writer, nil, "-order", "first")
	if _, err = a.agent.Exec(ctx, "SELECT * FROM audit.read_chain($1,1,10)", b.chain); err == nil {
		t.Fatal("direct access to source")
	}
	var visible int
	check(b.agent.QueryRow(ctx, "SELECT count(*) FROM archive.orders").Scan(&visible))
	if visible != 0 {
		t.Fatal("foreign order visible")
	}
	one := execute("first")
	sql("GRANT matrix_archive_worker TO " + a.alias + "maker")
	check(a.maker.QueryRow(ctx, "SELECT count(*) FROM archive.checkpoints").Scan(&visible))
	if visible != 0 {
		t.Fatal("operator inherited the assigned worker's checkpoint access")
	}
	if _, err = a.maker.Exec(ctx, "INSERT INTO archive.progress(scope) VALUES($1) ON CONFLICT DO NOTHING", a.alias); err == nil {
		t.Fatal("operator inherited journal write access")
	}
	sql("REVOKE matrix_archive_worker FROM " + a.alias + "maker")
	t.Log("first archive with two gaps committed")
	if !bytes.Equal(one, invoke(true, a.writer, nil, "-order", "first")) {
		t.Fatal("duplicate receipt")
	}
	restore(proofs, 2, 10, "")
	invoke(false, b.reader, doc(proofs), "-anchor", digest(one))
	for _, skew := range []int64{-120, 120} {
		site.skew.Store(skew)
		if got := invoke(false, a.reader, doc(proofs), "-anchor", digest(one)); !bytes.Contains(got, []byte("not proven")) && !bytes.Contains(got, []byte("unavailable")) {
			t.Fatalf("clock evidence %q", got)
		}
	}
	site.skew.Store(0)
	restore(proofs, 2, 10, "")
	t.Log("storage clock plus/minus 120s rejected, original clock verified")
	propose(b, "first", "normal", "routine", 100, nil, 0)
	wb := invoke(true, b.writer, nil, "-order", "first")
	invoke(true, b.reader, doc([]json.RawMessage{wb}), "-anchor", digest(wb))
	invoke(false, a.reader, doc([]json.RawMessage{wb}), "-anchor", digest(wb))

	var cp struct {
		Document struct {
			Batch struct {
				Data struct{ Key, ID, SHA256 string }
			}
		}
	}
	check(json.Unmarshal(one, &cp))
	v := cp.Document.Batch.Data
	bucket := buckets[0]
	// Listing buckets only demonstrates that the gateway is listening.
	// Require an authenticated read of the exact, pre-existing version
	// before injecting another fault into the recovery path.
	waitForData := func() {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			out, err := clients[2].GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &v.Key, VersionId: &v.ID})
			if err == nil {
				var body []byte
				body, err = io.ReadAll(io.LimitReader(out.Body, 1<<20))
				out.Body.Close()
				if err == nil {
					if aws.ToString(out.VersionId) != v.ID || digest(body) != v.SHA256 {
						t.Fatal("original protected object changed across restart")
					}
					return
				}
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatal("original protected version not available after restart", err)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	interrupted := func(expected int, code string) {
		t.Helper()
		if got := string(invoke(false, a.writer, nil, "-order", "repair3")); got != "archive: db "+code {
			t.Fatalf("missed injected failure %s with %d expected versions, got %q", code, expected, got)
		}
		objects, err := setup.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &buckets[0]})
		check(err)
		check(a.agent.QueryRow(ctx, "SELECT count(*) FROM archive.checkpoints").Scan(&visible))
		if len(objects.Versions) != expected || visible != 1 {
			t.Fatal("interruption at unexpected boundary", expected, len(objects.Versions), visible)
		}
	}
	// Lose the data PUT result before its version can be persisted. A new
	// worker must reconcile it, not upload again. Then lose the final commit.
	sql(`CREATE FUNCTION archive.interrupt() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'forced interruption' USING ERRCODE=TG_ARGV[0];END $$;
 CREATE TRIGGER drop_result BEFORE UPDATE ON archive.progress FOR EACH ROW
 WHEN (OLD.pending IS NOT NULL AND NEW.pending IS NOT NULL AND OLD.pending IS DISTINCT FROM NEW.pending) EXECUTE FUNCTION archive.interrupt('P0711')`)
	propose(a, "repair3", "recovery", "incident1", 1, nil, 3)
	interrupted(3, "P0711")
	sql("DROP TRIGGER drop_result ON archive.progress")
	stopA()
	stopB()
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('roll','rotate',$1,0,'{}',0)", fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err = a.reviewer.Exec(ctx, "SELECT archive.approve('roll')"); err == nil {
		t.Fatal("switched keys during a pending publication")
	}
	compose("stop", "-t", "2", "retention", "seaweed")
	invoke(false, a.writer, nil, "-order", "repair3")
	sql(`CREATE TRIGGER drop_checkpoint BEFORE INSERT ON archive.checkpoints FOR EACH ROW EXECUTE FUNCTION archive.interrupt('P0712')`)
	recovered := time.Now()
	start()
	waitForData()
	stopA = startPublisher(a)
	stopB = startPublisher(b)
	interrupted(5, "P0712")
	sql("DROP TRIGGER drop_checkpoint ON archive.checkpoints")
	three := execute("repair3")
	t.Log("object service replacement to confirmation", time.Since(recovered))
	if !bytes.Equal(three, invoke(true, a.writer, nil, "-order", "repair3")) {
		t.Fatal("duplicate recovery")
	}
	restore(proofs, 6, 10, "")
	propose(a, "repair7", "recovery", "incident1", 1, nil, 7)
	execute("repair7")
	restore(proofs, 10, 10, "")
	restore(proofs[:1], 2, 10, "")
	invoke(false, a.reader, doc(proofs[:2]), "-anchor", digest(proofs[2]))
	invoke(false, a.reader, doc([]json.RawMessage{one, proofs[2]}), "-anchor", digest(proofs[2]))
	t.Log("historical prefixes 2,6,10; truncated and skipped checkpoints rejected")
	// API-level adversarial checks against the exact protected version.
	for _, reader := range []*s3.Client{clients[3], clients[4]} {
		_, err = reader.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &v.Key, VersionId: &v.ID})
		denied(err)
		_, err = reader.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket, Prefix: &v.Key})
		denied(err)
	}
	_, err = clients[2].PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: &v.Key, Body: strings.NewReader("reject")})
	denied(err)
	_, err = setup.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: &bucket, Key: &v.Key, VersionId: &v.ID, Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeCompliance, RetainUntilDate: aws.Time(time.Now().Add(2 * time.Minute))}})
	denied(err)
	_, err = setup.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &v.Key, VersionId: &v.ID, BypassGovernanceRetention: aws.Bool(true)})
	denied(err)
	versions, err := setup.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket})
	check(err)
	if len(versions.Versions) != 8 {
		t.Fatalf("expected 2+3+3 protected versions, got %d", len(versions.Versions))
	}
	for _, item := range versions.Versions {
		if aws.ToString(item.VersionId) == "" {
			t.Fatal("unversioned")
		}
	}
	_, err = setup.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: &v.Key, Body: strings.NewReader("not evidence")})
	check(err)
	_, err = setup.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &v.Key})
	check(err)
	restore(proofs, 10, 10, "")
	t.Log("8 versions checked; cross-account, reader write, retention shortening and version deletion denied; newer version and marker did not displace original")
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('deny','freeze','case-a',0,'{}',0)"); err == nil {
		t.Fatal("ordinary maker froze data")
	}
	grant("freeze")
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('revoked','freeze','revoked-case',0,'{}',0)"); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"maker", "review"} {
		sql("REVOKE matrix_archive_freeze FROM " + a.alias + role)
		if _, err = a.reviewer.Exec(ctx, "SELECT archive.approve('revoked')"); err == nil {
			t.Fatal("freeze approved after permission revoked from", role)
		}
		grant("freeze")
	}
	propose(a, "order-a", "freeze", "case-a", 0, nil, 0)
	propose(a, "order-b", "freeze", "case-b", 0, nil, 0)
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('deny','release','case-a',0,'{}',0)"); err == nil {
		t.Fatal("freeze principal could unfreeze")
	}
	grant("release")
	propose(a, "end-a", "release", "case-a", 0, nil, 0)
	check(a.agent.QueryRow(ctx, "SELECT count(*) FROM archive.cases WHERE released IS NULL").Scan(&visible))
	if visible != 1 {
		t.Fatal("lost second hold")
	}
	// Reapply the optional schema over nonempty data; then measure actual
	// orders from both the order-validation and MySQL life cycles.
	sql(string(schema))
	stopA()
	oldWriter, oldReader := a.writer, a.reader
	oldID := a.binding["Keys"].(string)
	_, err = a.reviewer.Exec(ctx, "SELECT archive.approve('roll')")
	check(err)
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('skip','rotate',$1,0,'{}',0)", digest([]byte("unused-generation"))); err != nil {
		t.Fatal(err)
	}
	if _, err = a.reviewer.Exec(ctx, "SELECT archive.approve('skip')"); err == nil {
		t.Fatal("skipped an unused generation after the first checkpoint")
	}
	a.binding["Epoch"] = 2
	a.binding["Keys"] = fingerprint
	history := []map[string]any{{"Epoch": 1, "Public": a.public}}
	update := map[string]any{"Binding": a.binding, "Chain": a.chain, "History": history, "Public": newPublic, "Store": configs[1], "Database": dsn(a.alias + "storage")}
	a.publisher = writeProtectedFile(t, dir, a.alias+"-publish2", doc(update))
	update["Database"] = dsn(a.alias + "writer")
	update["Store"], update["Data"], update["Seed"] = configs[2], newData, newPrivate.Seed()
	a.writer = writeProtectedFile(t, dir, a.alias+"-writer2", doc(update))
	delete(update, "Database")
	delete(update, "Seed")
	publicOnly := writeProtectedFile(t, dir, a.alias+"-incomplete", doc(update))
	history[0]["Data"] = a.data
	a.reader = writeProtectedFile(t, dir, a.alias+"-reader2", doc(update))
	stopA = startPublisher(a)
	propose(a, "late", "late", "delay", 1, nil, 0)
	invoke(false, oldWriter, nil, "-order", "late")
	execute("late")
	if _, err = a.maker.Exec(ctx, "SELECT archive.propose('rollback','rotate',$1,0,'{}',0)", oldID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.reviewer.Exec(ctx, "SELECT archive.approve('rollback')"); err == nil {
		t.Fatal("reactivated retired generation")
	}
	invoke(false, oldReader, doc(proofs), "-anchor", digest(proofs[len(proofs)-1]))
	invoke(false, publicOnly, doc(proofs), "-anchor", digest(proofs[len(proofs)-1]))
	restore(proofs, 11, 11, "")
	t.Log("epoch switch rejected in-flight and reused keys, both epochs independently restored")
	var times []time.Duration
	for i := 0; i < 21; i++ {
		id := "page" + strconv.Itoa(i)
		propose(a, id, "normal", "periodic", 20, nil, 0)
		begin := time.Now()
		execute(id)
		if i > 0 {
			times = append(times, time.Since(begin))
		}
	}
	slices.Sort(times)
	t.Logf("20 orders x 20 facts, worker start through protected checkpoint p50=%v p95=%v max=%v", times[9], times[18], times[19])
	propose(a, "remainder", "normal", "periodic", 10000, nil, 0)
	execute("remainder")
	var high int
	check(admin.QueryRow(ctx, "SELECT count(*) FROM audit.records WHERE chain_id=$1", a.chain).Scan(&high))
	if wait := time.Until(expiry.Add(2 * time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	_, err = setup.DeleteObject(ctx, released)
	check(err)
	_, err = setup.DeleteObject(ctx, held)
	denied(err)
	active, err := clients[4].GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{Bucket: held.Bucket, Key: held.Key, VersionId: held.VersionId})
	check(err)
	if active.LegalHold == nil || active.LegalHold.Status != types.ObjectLockLegalHoldStatusOn {
		t.Fatal("expired protection silently lost its independent hold")
	}
	t.Log("expiry removed only the unheld sentinel, independent hold survived restart")
	var report struct{ Checkpoints, Verified, Extended uint64 }
	check(json.Unmarshal(invoke(true, a.publisher, nil, "-mode", "maintain"), &report))
	if report.Checkpoints != uint64(len(proofs)) || report.Verified != 2*report.Checkpoints+2 || report.Extended != 0 {
		t.Fatal("active lifecycle", report)
	}
	type ref struct{ Key, ID string }
	var bcp struct {
		Document struct {
			Batch struct {
				Data ref
				Plan struct{ RetainUntil time.Time }
			}
			Manifest ref
		}
	}
	check(json.Unmarshal(wb, &bcp))
	initial := bcp.Document.Batch.Plan.RetainUntil
	for _, object := range []ref{bcp.Document.Batch.Data, bcp.Document.Manifest} {
		for {
			renewed, err := clients[4].GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &buckets[1], Key: &object.Key, VersionId: &object.ID})
			check(err)
			if renewed.Retention != nil && renewed.Retention.RetainUntilDate != nil && renewed.Retention.RetainUntilDate.After(initial) {
				break
			}
			if time.Now().After(initial.Add(12 * time.Second)) {
				t.Fatal("lifecycle worker did not extend protected version")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	stopB()
	check(json.Unmarshal(invoke(true, b.publisher, nil, "-mode", "maintain"), &report))
	if report.Checkpoints != 1 || report.Extended != 0 || report.Verified != 2 {
		t.Fatal("scheduled renewal repeated", report)
	}
	t.Log("retention renewed in place for both versions, second pass no-op")
	stopA()
	sql("UPDATE archive.bindings SET enabled=false WHERE scope=$1", a.alias)
	invoke(false, a.writer, nil, "-order", "first")
	native := filepath.Join(dir, "read-only.jsonl")
	elapsed := restore(proofs, high, high, native)
	material, err := os.ReadFile(native)
	check(err)
	seen := map[uint64]string{}
	kinds := map[audit.Action]bool{}
	for _, line := range bytes.Split(bytes.TrimSpace(material), []byte{'\n'}) {
		var record audit.AuditRecord
		check(json.Unmarshal(line, &record))
		if string(record.Event.TenantID) != east || seen[record.Sequence] != "" {
			t.Fatal("mixed or duplicate records")
		}
		seen[record.Sequence] = record.RecordHash
		kinds[record.Event.Action] = true
	}
	if len(seen) != high || !kinds[audit.ActionDevOpsPipelineRunCompleted] || !kinds[audit.ActionManagedServiceInstallationCreated] || !kinds[audit.ActionManagedServiceInstallationReady] {
		t.Fatal("missing real product event", len(seen), high)
	}
	rows, err := admin.Query(ctx, "SELECT sequence,record_hash FROM audit.records WHERE chain_id=$1", a.chain)
	check(err)
	for rows.Next() {
		var seq uint64
		var hash string
		check(rows.Scan(&seq, &hash))
		if seen[seq] != hash {
			t.Fatal("altered record", seq)
		}
	}
	check(rows.Err())
	output := os.Getenv("MATRIX_ARCHIVE_DR_OUT")
	if output == "" {
		output = t.TempDir()
	}
	check(os.MkdirAll(output, 0700))
	anchor := digest(proofs[len(proofs)-1])
	var shipment struct{ Digest string }
	check(json.Unmarshal(invoke(true, a.reader, doc(proofs), "-mode", "backup", "-anchor", anchor, "-out", filepath.Join(output, "sealed.bin")), &shipment))
	// Only the isolated fixture's recovery keys may accompany its ciphertext.
	// No source or destination credential, endpoint, login or signing seed.
	transfer := map[string]any{"Binding": a.binding, "Chain": a.chain, "Public": newPublic, "Data": newData, "History": history}
	pins := doc(map[string]string{"anchor": anchor, "package": shipment.Digest, "restored": digest(material), "credentials": digest(doc(transfer))})
	writeProtectedFile(t, output, "fixture.json", doc(transfer))
	writeProtectedFile(t, output, "receipts.json", pins)
	t.Logf("portable archive prepared %d protected versions", 2*len(proofs)+2)
	t.Logf("independent restore %d records, %d bytes, %d checkpoints in %v", high, len(material), len(proofs), elapsed)
}

// Run on a fresh Docker host. Only the sealed transfer and a test reader
// cross the boundary. The receipt digest travels independently.
func TestArchiveStandby(t *testing.T) {
	src := os.Getenv("MATRIX_ARCHIVE_DR_IN")
	if src == "" {
		t.Skip("requires an isolated source archive")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Minute)
	defer cancel()
	dir := t.TempDir()
	started := time.Now()
	site := openArchiveSite(t, ctx, repositoryRoot(t), dir, nil)
	check, digest, doc, invoke := site.check, site.digest, site.doc, site.invoke
	read := func(path string) []byte {
		t.Helper()
		body, err := os.ReadFile(path)
		check(err)
		return body
	}
	receipt := read(filepath.Join(src, "receipts.json"))
	if digest(receipt) != os.Getenv("MATRIX_ARCHIVE_DR_PIN") {
		t.Fatal("untrusted receipt file")
	}
	var pins map[string]string
	check(json.Unmarshal(receipt, &pins))
	credentials := read(filepath.Join(src, "fixture.json"))
	if digest(credentials) != pins["credentials"] {
		t.Fatal("untrusted exercise reader")
	}
	var config map[string]any
	check(json.Unmarshal(credentials, &config))
	bucket := site.buckets[0]
	dest := digest([]byte("s3-lock-v1\x00" + site.endpoint + "\x00us-east-1\x00" + bucket))
	config["ReplicaTarget"] = dest
	config["Store"] = site.configs[2]
	reader := writeProtectedFile(t, dir, "standby-reader", doc(config))
	config["Store"] = site.configs[1]
	delete(config, "Data")
	for _, entry := range config["History"].([]any) {
		delete(entry.(map[string]any), "Data")
	}
	writer := writeProtectedFile(t, dir, "standby-importer", doc(config))
	index := filepath.Join(dir, "index")
	transfer := filepath.Join(src, "sealed.bin")
	anchor := pins["anchor"]
	restore := func(want bool, path, hash, output string) []byte {
		t.Helper()
		return invoke(want, writer, nil, "-mode", "import", "-source", path, "-expected", hash, "-anchor", anchor, "-out", output)
	}
	restore(false, transfer, strings.Repeat("0", 64), index)
	count := func() int {
		v, err := site.clients[2].ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket})
		check(err)
		return len(v.Versions)
	}
	if count() != 0 {
		t.Fatal("untrusted import changed target")
	}
	copying := time.Now()
	var result struct{ Digest string }
	check(json.Unmarshal(restore(true, transfer, pins["package"], index), &result))
	elapsed := time.Since(copying)
	raw := read(index)
	if digest(raw) != result.Digest {
		t.Fatal("detached version index")
	}
	var refs struct {
		Versions []struct {
			Local  string
			Source struct{ Key, ID string }
		}
	}
	check(json.Unmarshal(raw, &refs))
	n := count()
	if n == 0 || n != len(refs.Versions) {
		t.Fatal("replica version count", n)
	}
	again := filepath.Join(dir, "again")
	restore(true, transfer, pins["package"], again)
	if count() != n || !bytes.Equal(read(again), raw) {
		t.Fatal("restart created a duplicate or different version")
	}
	v := refs.Versions[0]
	_, err := site.clients[0].DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &v.Source.Key, VersionId: &v.Local})
	site.denied(err)
	_, err = site.clients[3].GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &v.Source.Key, VersionId: &v.Local})
	site.denied(err)
	out := filepath.Join(dir, "restored.jsonl")
	invoke(false, reader, raw, "-mode", "replica", "-anchor", anchor, "-expected", strings.Repeat("0", 64), "-out", out)
	invoke(false, reader, raw, "-mode", "replica", "-anchor", strings.Repeat("0", 64), "-expected", result.Digest, "-out", out)
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("failed check exposed a partial export")
	}
	restoring := time.Now()
	var h struct{ Prefix, High, Missing int }
	check(json.Unmarshal(invoke(true, reader, raw, "-mode", "replica", "-anchor", anchor, "-expected", result.Digest, "-out", out), &h))
	data := read(out)
	if digest(data) != pins["restored"] || h.Missing != 0 || h.High != h.Prefix || h.Prefix != bytes.Count(data, []byte{'\n'}) {
		t.Fatal("source and target differ")
	}
	t.Logf("empty second site %d versions, %d records, copy=%v restore=%v total=%v, duplicate import no-op", n, h.Prefix, elapsed, time.Since(restoring), time.Since(started))
}

// Kill a guest before the caller receives a successful PUT response, then independently lose
// the active publisher and signer. Neither tenant submits a replacement order.
func archiveCandidate(t *testing.T, ctx context.Context, first archiveSite, signing map[string]*bytes.Buffer) func(archiveScope, string) func() {
	check := first.check
	return func(s archiveScope, mode string) func() {
		config := s.publisher
		if mode == "follow" {
			config = s.writer
		}
		cmd := exec.CommandContext(ctx, first.binary, "-mode", mode, "-config", config)
		var diag bytes.Buffer
		cmd.Stderr = &diag
		if mode == "follow" && signing != nil {
			cmd.Args = append(cmd.Args, "-timings", "-quiet")
			signing[s.alias] = new(bytes.Buffer)
			cmd.Stderr = signing[s.alias]
		}
		check(cmd.Start())
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = cmd.Process.Kill()
			<-done
			if diag.Len() != 0 {
				t.Errorf("%s: %s", mode, diag.String())
			}
		}
		t.Cleanup(stop)
		return stop
	}
}

func exerciseContinuity(t *testing.T, ctx context.Context, admin *pgx.Conn, first, second archiveSite, a, b archiveScope, cluster *archiveCluster) {
	t.Helper()
	check, doc := first.check, first.doc
	leader := archiveCandidate(t, ctx, first, nil)
	approve := func(s archiveScope, id string, n int) {
		_, err := s.maker.Exec(ctx, "SELECT archive.propose($1,'normal','periodic',$2,'{}',0)", id, n)
		check(err)
		_, err = s.reviewer.Exec(ctx, "SELECT archive.approve($1)", id)
		check(err)
	}
	receipts := map[string][]json.RawMessage{}
	wait := func(s archiveScope, id string) {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for {
			var raw []byte
			var n int
			err := s.agent.QueryRow(ctx, "SELECT sequence,receipt FROM archive.checkpoints WHERE id=$1", id).Scan(&n, &raw)
			if err == nil {
				if n != len(receipts[s.alias])+1 {
					t.Fatal("out of order or repeated checkpoint", n)
				}
				receipts[s.alias] = append(receipts[s.alias], raw)
				return
			}
			if err != pgx.ErrNoRows || time.Now().After(deadline) {
				t.Fatal("checkpoint unavailable", id, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	atSite := func(site archiveSite, s archiveScope, index int) int {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		out, err := site.clients[0].ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &site.buckets[index], Prefix: &s.alias})
		if err != nil {
			return -1
		}
		if aws.ToBool(out.IsTruncated) || len(out.DeleteMarkers) != 0 {
			t.Fatal("unexpected object history")
		}
		return len(out.Versions)
	}
	count := func(site archiveSite) int { return atSite(site, a, 0) }
	pub, sign := leader(a, "publish"), leader(a, "follow")
	leader(b, "publish")
	leader(b, "follow")
	for _, s := range []archiveScope{a, b} {
		approve(s, "warm", 10)
		wait(s, "warm")
	}
	leader(a, "publish")
	leader(a, "follow")
	var samples []time.Duration
	for i := 0; i < 20; i++ {
		id := "steady" + strconv.Itoa(i)
		now := time.Now()
		approve(a, id, 20)
		wait(a, id)
		elapsed := time.Since(now)
		if elapsed > 500*time.Millisecond {
			t.Logf("paired batch %d duration %v", i+1, elapsed)
		}
		samples = append(samples, elapsed)
	}
	slices.Sort(samples)
	t.Logf("paired 20 x 20 including approval and observation p50=%v p95=%v max=%v", samples[9], samples[18], samples[19])
	if count(first) != 42 || count(second) != 42 {
		t.Fatal("both sites must have all steady checkpoints")
	}
	var waiting int
	check(admin.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND l.locktype='advisory' AND a.usename IN ($1,$2)`, a.alias+"writer", a.alias+"storage").Scan(&waiting))
	if waiting != 2 {
		t.Fatal("standby election not proven", waiting)
	}
	// Pin the complete source before losing a primary. Comparing only
	// against the post-failover database could conceal a truncated tail.
	snapshot := func(s archiveScope) []string {
		var hashes []string
		check(admin.QueryRow(ctx, "SELECT array_agg(record_hash ORDER BY sequence) FROM audit.records WHERE chain_id=$1", s.chain).Scan(&hashes))
		return hashes
	}
	original := map[string][]string{a.alias: snapshot(a), b.alias: snapshot(b)}
	resync := func(lost int) {
		if cluster == nil {
			return
		}
		i, db := cluster.primary(t, ctx, 2, cluster.database)
		if i == lost {
			t.Fatal("lost guest still reported as writer")
		}
		admin = db
		t.Cleanup(func() { db.Close(context.Background()) })
		for _, s := range []*archiveScope{&a, &b} {
			if !slices.Equal(snapshot(*s), original[s.alias]) {
				t.Fatal("source changed after election")
			}
			// Only observation and operator clients are reconnected by the
			// test. The installed followers and publishers must recover alone.
			for conn, user := range map[**pgx.Conn]string{&s.maker: "maker", &s.reviewer: "review", &s.agent: "writer"} {
				c, err := pgx.Connect(ctx, runtimeDSNForArchive(t, admin, s.alias+user))
				check(err)
				t.Cleanup(func() { c.Close(context.Background()) })
				*conn = c
			}
			for j, pinned := range receipts[s.alias] {
				var row []byte
				check(s.agent.QueryRow(ctx, "SELECT receipt FROM archive.checkpoints WHERE sequence=$1", j+1).Scan(&row))
				if !bytes.Equal(pinned, row) {
					t.Fatal("checkpoint lost or rewritten during promotion")
				}
			}
		}
		t.Log("synchronous authority and pre-fault receipts verified on member", i)
	}
	initial := first.boot()
	first.block.Store(true)
	approve(a, "crash", 10)
	select {
	case <-first.writing:
	case <-time.After(25 * time.Second):
		t.Fatal("missed in-flight PUT")
	}
	start := time.Now()
	first.compose("kill", "seaweed")
	pub()
	sign()
	first.release <- struct{}{}
	resync(0)
	wait(a, "crash")
	if count(second) != 44 {
		t.Fatal("survivor did not reconcile the interrupted write")
	}
	t.Log("in-flight guest and both elected processes lost to unique confirmation", time.Since(start))
	approve(b, "crash", 10)
	wait(b, "crash")
	approve(a, "offline", 20)
	wait(a, "offline")
	if count(second) != 46 {
		t.Fatal("degraded duplicate or gap")
	}
	restore := func(s archiveScope) []byte {
		t.Helper()
		r := receipts[s.alias]
		anchor := first.digest(r[len(r)-1])
		path := filepath.Join(t.TempDir(), "verified")
		first.invoke(true, s.reader, doc(r), "-anchor", anchor, "-out", path)
		raw, err := os.ReadFile(path)
		check(err)
		return raw
	}
	during := restore(a)
	r := receipts[a.alias]
	first.invoke(false, b.reader, doc(r), "-anchor", first.digest(r[len(r)-1]))
	start = time.Now()
	first.compose("start", "seaweed")
	observed := -2
	for n := count(first); n != 46 || atSite(first, b, 1) != 4; n = count(first) {
		if n != observed {
			t.Log("rejoining host visible versions", n)
			observed = n
		}

		if time.Since(start) > 90*time.Second {
			t.Fatal("rejoined site did not automatically catch up", count(first))
		}
		time.Sleep(250 * time.Millisecond)
	}
	if initial == first.boot() {
		t.Fatal("original OS did not reboot")
	}
	t.Log("restart through catch-up on original disk", time.Since(start))
	t.Log("checking both hosts after replication")
	if !bytes.Equal(during, restore(a)) {
		t.Fatal("rejoin altered sealed bytes")
	}
	if cluster != nil {
		_, db := cluster.primary(t, ctx, 3, cluster.database)
		db.Close(context.Background())
		old, e := pgx.Connect(ctx, cluster.dsn(0, cluster.database))
		check(e)
		var standby bool
		check(old.QueryRow(ctx, `SELECT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'`).Scan(&standby))
		if !standby {
			t.Fatal("returning writer was not fenced")
		}
		if _, e = old.Exec(ctx, "CREATE TABLE stale_writer_violation(id int)"); e == nil {
			t.Fatal("old writer admitted mutations")
		}
		old.Close(context.Background())
		t.Log("old primary rejoined read-only, three PostgreSQL guests converged", time.Since(start))
	}
	second.compose("kill", "seaweed")
	resync(1)
	t.Log("checking repaired host with peer powered off")
	if !bytes.Equal(during, restore(a)) {
		t.Fatal("repaired host cannot recover alone")
	}
	for _, s := range []archiveScope{a, b} {
		approve(s, "tail", 10000)
		wait(s, "tail")
		t.Log("checking complete tenant archive", len(receipts[s.alias]))
		data := restore(s)
		n := verifyArchiveRecords(t, ctx, admin, s, data)
		t.Logf("surviving host %d records, %d checkpoints, all source hashes verified", n, len(receipts[s.alias]))
	}
	if count(first) != 48 || atSite(first, b, 1) != 6 {
		t.Fatal("extra physical version after failback")
	}
}

func verifyArchiveRecords(t *testing.T, ctx context.Context, admin *pgx.Conn, s archiveScope, data []byte) int {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte{'\n'})
	rows, err := admin.Query(ctx, "SELECT sequence,record_hash FROM audit.records WHERE chain_id=$1 ORDER BY sequence", s.chain)
	check(err)
	n := 0
	for rows.Next() {
		if n >= len(lines) {
			t.Fatal("truncated replica")
		}
		var seq uint64
		var hash string
		check(rows.Scan(&seq, &hash))
		var row audit.AuditRecord
		check(json.Unmarshal(lines[n], &row))
		if row.Sequence != seq || row.RecordHash != hash || "tenant:"+string(row.Event.TenantID) != s.chain {
			t.Fatal("altered or foreign record")
		}
		n++
	}
	check(rows.Err())
	if n == 0 || n != len(lines) {
		t.Fatal("wrong restored size", n, len(lines))
	}
	return n
}
