// Package publication_test drives real isolated services. It never connects
// to an existing installation or to an external recipient.
package publication_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
)

type doc = map[string]any
type trial struct {
	writers               *postgres.Writers
	t                     *testing.T
	network, bin, gateway string
	recoveryPort          int
	entry                 [2]string
	entryTrust            []byte
	trust, private        []byte
	client                *http.Client
	roles                 map[string]string
	containers            map[string]string
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func digest(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func secret() string         { return digest(rand.Text() + rand.Text()) }
func raw(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (x *trial) docker(args ...string) string {
	x.t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		x.t.Fatalf("docker %s: %s", args[0], stderr.String())
	}
	return strings.TrimSpace(string(out))
}
func (x *trial) start(name string, port int, options []string, args ...string) string {
	x.t.Helper()
	a := []string{"run", "--pull=never", "-d", "--network", x.network, "--network-alias", name, "--name", x.network + "-" + name}
	if port > 0 {
		a = append(a, "-p", fmt.Sprintf("127.0.0.1::%d", port))
	}
	id := x.docker(append(append(a, options...), args...)...)
	if len(id) != 64 {
		x.t.Fatal("invalid container")
	}
	x.containers[name] = id
	x.t.Cleanup(func() { x.docker("rm", "-fv", id) })
	if port == 0 {
		return ""
	}
	return x.docker("port", id, fmt.Sprint(port))
}
func (x *trial) stop(name string) { x.docker("stop", "-t", "3", x.containers[name]) }
func (x *trial) restart(name string) string {
	id := x.containers[name]
	x.docker("start", id)
	return "https://" + x.docker("port", id, "8443")
}
func (x *trial) image(binary, version string) string {
	dir := x.t.TempDir()
	data, err := os.ReadFile(filepath.Join(x.bin, binary))
	check(x.t, err)
	check(x.t, os.WriteFile(filepath.Join(dir, "service"), data, 0555))
	// Only the workload is baked into the image. Deployment credentials are
	// projected at runtime and copied to an ephemeral private directory.
	file := `FROM postgres:16-alpine
 COPY --chmod=0555 service /service
 USER 65532:65532
 LABEL org.opencontainers.image.version="` + version + `"
 ENTRYPOINT ["sh","-ec","umask 077 && mkdir /tmp/private && cat /inputs/* >/dev/null && for f in /inputs/*; do cat \"$f\" > /tmp/private/$(basename \"$f\"); done && exec /service \"$@\"","--"]
 `
	check(x.t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(file), 0600))
	name := x.network + "-" + binary + ":" + version
	x.docker("build", "--network", "none", "--pull=false", "-t", name, dir)
	x.t.Cleanup(func() { x.docker("image", "rm", name) })
	return x.docker("image", "inspect", "--format", "{{.Id}}", name)
}
func (x *trial) inputs(files map[string][]byte, values map[string]string) string {
	dir := x.t.TempDir()
	// Only the unprivileged container sees this subdirectory. The test
	// harness keeps its enclosing directory owner-only on the host.
	if runtime.GOOS == "linux" {
		dir = filepath.Join(dir, "mount")
		check(x.t, os.Mkdir(dir, 0755))
	}
	files["TLS_CERT_FILE"] = x.trust
	files["TLS_KEY_FILE"] = x.private
	values["LISTEN_ADDRESS"] = "0.0.0.0:8443"
	for k, data := range files {
		check(x.t, os.WriteFile(filepath.Join(dir, k), data, 0600))
		if runtime.GOOS == "linux" {
			check(x.t, os.Chmod(filepath.Join(dir, k), 0644))
		}
		values[k] = "/tmp/private/" + k
	}
	return dir
}
func (x *trial) options(prefix string, files map[string][]byte, values map[string]string) []string {
	dir := x.inputs(files, values)
	a := []string{"--mount", "type=bind,source=" + dir + ",target=/inputs,readonly", "--tmpfs", "/tmp:rw,noexec,nosuid,size=4m,mode=1777", "-e", "SSL_CERT_FILE=/tmp/private/TLS_CERT_FILE"}
	for k, v := range values {
		a = append(a, "-e", "MATRIX_"+prefix+"_"+k+"="+v)
	}
	return a
}

// Use MATRIX's application hosting adapter with a private, per-run project.
// Only the test harness has a loopback mapping for its HTTPS probes.
func (x *trial) host(name, image string, config doc) string {
	values := map[string]string{}
	dir := x.inputs(map[string][]byte{"CONFIG_FILE": raw(config)}, values)
	env := map[string]string{"SSL_CERT_FILE": "/tmp/private/TLS_CERT_FILE"}
	for k, v := range values {
		env["MATRIX_NOTIFICATION_"+k] = v
	}
	service := doc{"image": image, "environment": env,
		"volumes":  []doc{{"type": "bind", "source": filepath.ToSlash(dir), "target": "/inputs", "read_only": true}},
		"tmpfs":    []string{"/tmp:rw,noexec,nosuid,size=4m,mode=1777"},
		"networks": []string{"isolated"}, "ports": []string{"127.0.0.1::8443"}}
	model := doc{"services": doc{name: service}, "networks": doc{"isolated": doc{"external": true, "name": x.network}}}
	root := x.t.TempDir()
	path := filepath.Join(root, "compose.json")
	check(x.t, os.WriteFile(path, raw(model), 0600))
	p := compose.RuntimeProject{Name: "matrix-" + digest(x.network + "/" + name)[:24], Directory: root, EffectDocument: path, ObservationDocument: path, TimeoutSeconds: 60}
	rt := compose.NewLocalRuntime()
	x.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if e := rt.Stop(ctx, p); e != nil {
			x.t.Error("stop hosted application", e)
		}
	})
	check(x.t, rt.Apply(x.t.Context(), p))
	snapshot, e := rt.Observe(x.t.Context(), p)
	check(x.t, e)
	if len(snapshot) != 1 || snapshot[0].State != "running" || snapshot[0].Project != p.Name || snapshot[0].Service != name {
		x.t.Fatal("unexpected hosted deployment")
	}
	id := snapshot[0].ID
	if x.docker("inspect", "--format", "{{.Image}}", id) != image {
		x.t.Fatal("deployed artifact mismatch")
	}
	x.containers[name] = id
	return "https://" + x.docker("port", id, "8443")
}
func (x *trial) ready(name, address string) {
	x.t.Helper()
	for range 300 {
		r, e := x.client.Get(address + "/ready")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 || r.StatusCode == 200 {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	x.t.Fatalf("%s not ready %s", name, x.docker("logs", "--tail", "2", x.containers[name]))
}
func (x *trial) issueTrialCert() {
	t := x.t
	now := time.Now()
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "T13 test only"}, SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, DNSNames: []string{"host.docker.internal", "router", "next", "audit", "tenancy", "station", "front", "frontnext", "authrouter", "authnext"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if x.gateway != "" {
		ca.IPAddresses = append(ca.IPAddresses, net.ParseIP(x.gateway))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	check(t, err)
	pemKey, err := x509.MarshalPKCS8PrivateKey(key)
	check(t, err)
	x.trust = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	x.private = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pemKey})

}

func newTrial(t *testing.T, dir string) (*trial, *pgxpool.Pool, *pgxpool.Pool) {
	x := &trial{t: t, network: "t13-" + strings.ToLower(rand.Text()[:10]), bin: dir, containers: map[string]string{}, roles: map[string]string{}}
	x.docker("network", "create", x.network)
	t.Cleanup(func() { x.docker("network", "rm", x.network) })
	if runtime.GOOS == "linux" {
		x.gateway = x.docker("network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", x.network)
		if ip := net.ParseIP(x.gateway); ip == nil || !ip.IsPrivate() {
			t.Fatal("isolated bridge missing")
		}
	}
	if os.Getenv("MATRIX_POOL_COSTS") == "recovery" && os.Getenv("MATRIX_NOTICE_MESH") != "" {
		placement := recoveryMesh(t)
		x.gateway = placement.Hosts[2].IP
		x.recoveryPort = 18304
	}
	x.issueTrialCert()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(x.trust)
	x.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, MaxIdleConnsPerHost: 24}}
	t.Cleanup(x.client.CloseIdleConnections)
	dbpw := secret()
	addr := x.start("database", 5432, []string{"-e", "POSTGRES_PASSWORD=" + dbpw}, "postgres:16-alpine")
	x.roles["postgres"] = dbpw
	open := func(role string) *pgxpool.Pool {
		db, e := pgxpool.New(t.Context(), fmt.Sprintf("postgres://%s:%s@%s/postgres?sslmode=disable", role, x.roles[role], addr))
		check(t, e)
		t.Cleanup(db.Close)
		for range 360 {
			if db.Ping(t.Context()) == nil {
				return db
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("database not ready")
		return nil
	}
	admin := open("postgres")
	var err error
	for _, role := range []string{"tenancy_runtime", "audit_beta", "commerce_runtime"} {
		x.roles[role] = secret()
		_, err = admin.Exec(t.Context(), "CREATE ROLE "+role+" LOGIN PASSWORD '"+x.roles[role]+"'")
		check(t, err)
	}
	for _, name := range []string{"audit", "tenancy"} {
		_, err = admin.Exec(t.Context(), "CREATE DATABASE "+name)
		check(t, err)
	}
	return x, admin, open("commerce_runtime")
}
func (x *trial) dsn(role, name string) string {
	return fmt.Sprintf("postgres://%s:%s@database:5432/%s?sslmode=disable", role, x.roles[role], name)
}
func (x *trial) serve(h http.Handler) string {
	pair, e := tls.X509KeyPair(x.trust, x.private)
	check(x.t, e)
	address := "127.0.0.1:0"
	if x.gateway != "" {
		address = x.gateway + ":0"
	}
	if x.recoveryPort > 0 {
		address = fmt.Sprintf("%s:%d", x.gateway, x.recoveryPort)
		x.recoveryPort++
	}
	l, e := net.Listen("tcp4", address)
	check(x.t, e)
	srv := &http.Server{Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, ReadHeaderTimeout: 3 * time.Second}
	go srv.ServeTLS(l, "", "")
	x.t.Cleanup(func() { srv.Close() })
	return "https://" + l.Addr().String()
}
func internal(address string) string {
	return strings.Replace(address, "127.0.0.1", "host.docker.internal", 1)
}

func (x *trial) startResources() string {
	pw := secret()
	x.start("broker", 5672, []string{"-e", "RABBITMQ_DEFAULT_USER=notify", "-e", "RABBITMQ_DEFAULT_PASS=" + pw, "--hostname", "broker", "-e", "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=+S 2:2"}, "rabbitmq:3.13-alpine")
	x.start("redis", 0, []string{"-e", "REDISCLI_AUTH=" + pw}, "redis:7-alpine", "redis-server", "--appendonly", "yes", "--requirepass", pw)
	return pw
}

func (c *center) startRouter(i int, image, pw string, sinks *sandbox, routes map[string]doc) string {
	return c.meteredRouter(i, image, pw, sinks, routes, "")
}
func (c *center) meteredRouter(i int, image, pw string, sinks *sandbox, routes map[string]doc, poolMeter string) string {
	return c.deployRouter([]string{"router", "next"}[i], i, image, pw, sinks, routes, poolMeter)
}
func (c *center) deployRouter(name string, i int, image, pw string, sinks *sandbox, routes map[string]doc, poolMeter string) string {
	return c.launchRouter(name, image, c.routerConfig(i, pw, sinks, routes, poolMeter))
}
func (c *center) routerConfig(i int, pw string, sinks *sandbox, routes map[string]doc, poolMeter string) doc {
	cfg := doc{"redis": "redis://:" + pw + "@redis:6379/0", "rabbit": "amqp://notify:" + pw + "@broker:5672/", "routes": doc{"smtp": sinks.mailbox, "registry": internal(c.endpoint), "release": c.builds[i].Key(), "credential": c.keys[i], "subscriptions": routes}}
	if pool := c.policy.Publishing.Delivery[c.builds[i].Key()].Pool; pool != nil && pool.Dispatch != nil {
		cfg["routes"].(doc)["elastic"] = true
	}
	if poolMeter != "" {
		cfg["routes"].(doc)["poolDigest"] = digest(poolMeter)
	}
	return cfg
}

func (c *center) launchRouter(name, image string, cfg doc) string {
	address := c.host(name, image, cfg)
	c.ready(name, address)
	return address
}
