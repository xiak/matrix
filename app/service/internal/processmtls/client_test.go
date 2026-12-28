package processmtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

const clientIdentity = "spiffe://matrix.test/devops/build-worker"

func TestLoadClientCredentialsBindsProtectedIdentityAndServerRoots(t *testing.T) {
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	certificatePEM, keyPEM, serverRootsPEM := clientMaterialFixture(t, now, clientIdentity, nil)
	certificatePath, keyPath, rootsPath := writeClientMaterial(
		t, certificatePEM, keyPEM, serverRootsPEM,
	)
	credentials, err := LoadClientCredentials(
		certificatePath, keyPath, rootsPath, clientIdentity, now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Certificate.Leaf == nil ||
		len(credentials.Certificate.Leaf.URIs) != 1 ||
		credentials.Certificate.Leaf.URIs[0].String() != clientIdentity ||
		credentials.Certificate.PrivateKey == nil ||
		credentials.ServerRoots == nil || len(credentials.ServerRoots.Subjects()) != 1 {
		t.Fatalf("credentials = %#v", credentials)
	}
}

func TestLoadClientCredentialsRejectsAmbiguousOrChangedMaterial(t *testing.T) {
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	validCertificate, validKey, validRoots := clientMaterialFixture(
		t, now, clientIdentity, nil,
	)
	otherCertificate, otherKey, _ := clientMaterialFixture(
		t, now, "spiffe://matrix.test/devops/other-worker", nil,
	)
	ambiguousCertificate, ambiguousKey, _ := clientMaterialFixture(
		t, now, clientIdentity, []string{"unexpected.invalid"},
	)
	fixtures := map[string]struct {
		certificate []byte
		key         []byte
		roots       []byte
		identity    string
		at          time.Time
	}{
		"wrong identity": {
			certificate: validCertificate, key: validKey, roots: validRoots,
			identity: "spiffe://matrix.test/devops/not-this-worker", at: now,
		},
		"ambiguous SAN": {
			certificate: ambiguousCertificate, key: ambiguousKey,
			roots: validRoots, identity: clientIdentity, at: now,
		},
		"mismatched private key": {
			certificate: validCertificate, key: otherKey, roots: validRoots,
			identity: clientIdentity, at: now,
		},
		"duplicate server root": {
			certificate: validCertificate, key: validKey,
			roots:    append(append([]byte(nil), validRoots...), validRoots...),
			identity: clientIdentity, at: now,
		},
		"noncanonical certificate": {
			certificate: append(append([]byte(nil), validCertificate...), '\n'),
			key:         validKey, roots: validRoots, identity: clientIdentity, at: now,
		},
		"expired client": {
			certificate: validCertificate, key: validKey, roots: validRoots,
			identity: clientIdentity, at: now.Add(25 * time.Hour),
		},
		"invalid expected identity": {
			certificate: validCertificate, key: validKey, roots: validRoots,
			identity: "https://matrix.test/devops/build-worker", at: now,
		},
		"other valid client": {
			certificate: otherCertificate, key: otherKey, roots: validRoots,
			identity: clientIdentity, at: now,
		},
	}
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			certificatePath, keyPath, rootsPath := writeClientMaterial(
				t, fixture.certificate, fixture.key, fixture.roots,
			)
			if _, err := LoadClientCredentials(
				certificatePath, keyPath, rootsPath, fixture.identity, fixture.at,
			); !errors.Is(err, ErrInvalidClientMaterial) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLoadClientCredentialsRequiresProtectedPrivateKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs are enforced by installation ownership")
	}
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	certificatePEM, keyPEM, rootsPEM := clientMaterialFixture(t, now, clientIdentity, nil)
	certificatePath, keyPath, rootsPath := writeClientMaterial(
		t, certificatePEM, keyPEM, rootsPEM,
	)
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientCredentials(
		certificatePath, keyPath, rootsPath, clientIdentity, now,
	); !errors.Is(err, ErrInvalidClientMaterial) {
		t.Fatalf("public private-key permissions error = %v", err)
	}
}

func TestLoadSystemdClientCredentialsAcceptsReadOnlyCredentialMount(t *testing.T) {
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	certificatePEM, keyPEM, rootsPEM := clientMaterialFixture(t, now, clientIdentity, nil)
	directory := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(directory, 0o700) })
	for name, content := range map[string][]byte{
		"client.crt":    certificatePEM,
		"client.key":    keyPEM,
		"server-ca.pem": rootsPEM,
	} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, content, 0o600); err != nil || os.Chmod(path, 0o440) != nil {
			t.Fatalf("prepare systemd credential %s failed", name)
		}
	}
	if err := os.Chmod(directory, 0o550); err != nil {
		t.Fatal(err)
	}
	credentials, err := LoadSystemdClientCredentials(
		directory, "client.crt", "client.key", "server-ca.pem", clientIdentity, now,
	)
	if err != nil || credentials.Certificate.Leaf == nil ||
		credentials.Certificate.Leaf.URIs[0].String() != clientIdentity ||
		credentials.ServerRoots == nil {
		t.Fatalf("systemd credentials=%#v err=%v", credentials, err)
	}
}

func writeClientMaterial(
	t *testing.T,
	certificate []byte,
	key []byte,
	roots []byte,
) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	certificatePath := filepath.Join(root, "client.crt")
	keyPath := filepath.Join(root, "client.key")
	rootsPath := filepath.Join(root, "server-ca.crt")
	if err := os.WriteFile(certificatePath, certificate, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootsPath, roots, 0o644); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath, rootsPath
}

func clientMaterialFixture(
	t *testing.T,
	now time.Time,
	identity string,
	dnsNames []string,
) ([]byte, []byte, []byte) {
	t.Helper()
	clientCA, clientCAKey, clientCAPEM := certificateAuthority(t, now, "client-ca")
	_, _, serverCAPEM := certificateAuthority(t, now, "server-ca")
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityURL, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "process-client"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{identityURL}, DNSNames: dnsNames,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, clientCA, &clientKey.PublicKey, clientCAKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		clientCAPEM...,
	)
	return certificatePEM,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		serverCAPEM
}

func certificateAuthority(
	t *testing.T,
	now time.Time,
	name string,
) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &key.PublicKey, key,
	)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestWorkloadRejectsWrongPrincipalAndRotatesWithoutOverlap(t *testing.T) {
	const subject = "archive/red/follow"
	const uri = "spiffe://lab/node/a/" + subject
	now := time.Now().UTC().Truncate(time.Second)
	first, key1, servers := clientMaterialFixture(t, now, uri, nil)
	second, key2, _ := clientMaterialFixture(t, now.Add(5*time.Second), uri, nil)
	root := func(raw []byte) []byte { _, rest := pem.Decode(raw); return rest }
	w := Workload{Directory: t.TempDir(), Node: "a", Credentials: t.TempDir()}
	save := func(dir, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save(w.Directory, "servers.crt", servers)
	save(w.Directory, "clients.crt", append(root(first), root(second)...))
	save(w.Credentials, "client.crt", first)
	save(w.Credentials, "client.key", key1)
	revision := func(rev uint64, state string) {
		raw := []byte(`{"Installation":"lab","Revision":1,"Nodes":[{"Name":"a","Domain":"west","Address":"10.4.1.1","Services":{"postgres":5432},"State":"active"}]}`)
		raw = bytes.Replace(raw, []byte("active"), []byte(state), 1)
		raw = bytes.Replace(raw, []byte(":1,"), []byte{':', byte('0' + rev), ','}, 1)
		save(w.Directory, (Directory{Revision: rev}).Filename(), raw)
	}
	revision(1, "active")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reject := func(install, service, cn string) {
		t.Helper()
		if e := w.Once(ctx, install, service, cn, func(context.Context, Lease) error { t.Fatal("entered foreign duty"); return nil }); e == nil {
			t.Error("invalid workload accepted")
		}
	}
	reject("other", subject, "process-client")
	reject("lab", "archive/blue/follow", "process-client")
	reject("lab", "archive/red/publish", "process-client")
	reject("lab", subject, "wrong")
	save(w.Directory, "clients.crt", servers)
	reject("lab", subject, "process-client")
	save(w.Directory, "clients.crt", append(root(first), root(second)...))
	var live atomic.Int32
	started := make(chan Lease, 4)
	exited := make(chan bool, 4)
	done := make(chan error, 1)
	go func() {
		done <- w.watch(ctx, "lab", subject, "process-client", 5*time.Millisecond, func(call context.Context, l Lease) error {
			if live.Add(1) != 1 {
				t.Error("two owners")
			}
			started <- l
			<-call.Done()
			live.Add(-1)
			exited <- true
			return call.Err()
		})
	}()
	await := func() Lease {
		t.Helper()
		select {
		case l := <-started:
			return l
		case e := <-done:
			t.Fatal(e)
		case <-ctx.Done():
			t.Fatal("missing ownership")
		}
		return Lease{}
	}
	old := await()
	save(w.Credentials, "next.crt", second)
	select {
	case <-exited:
		t.Fatal("torn pair displaced valid credential")
	case <-time.After(45 * time.Millisecond):
	}
	save(w.Credentials, "next.key", key2)
	save(w.Credentials, "active", []byte("next"))
	current := await()
	if old.fingerprint == current.fingerprint || current.Directory.Revision != 1 {
		t.Fatal("no rotation")
	}
	<-exited
	revision(2, "draining")
	select {
	case <-exited:
	case <-ctx.Done():
		t.Fatal("did not drain")
	}
	revision(3, "active")
	if l := await(); l.Directory.Revision != 3 || l.fingerprint != current.fingerprint {
		t.Fatal("wrong resumed generation")
	}
	revision(4, "draining")
	revision(5, "retired")
	select {
	case e := <-done:
		if !errors.Is(e, ErrDirectory) || live.Load() != 0 {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("owner survived retirement")
	}
}

func TestServicePeerRequiresOneFreshIdentityAndVerifiedPurpose(t *testing.T) {
	now := time.Now().UTC()
	certificate, key, _ := clientMaterialFixture(t, now, clientIdentity, nil)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(pair.Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{pair.Leaf}, VerifiedChains: [][]*x509.Certificate{{pair.Leaf, ca}}}
	const peer = "spiffe://matrix.test/paas/observer"
	config, err := serviceTLS(peer, clientIdentity, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	if err = config.VerifyConnection(state); err != nil {
		t.Fatal("client identity refused", err)
	}
	if ServicePeer(&state, peer, x509.ExtKeyUsageClientAuth, now) || ServicePeer(&state, clientIdentity, x509.ExtKeyUsageServerAuth, now) || ServicePeer(&state, clientIdentity, x509.ExtKeyUsageClientAuth, pair.Leaf.NotAfter) {
		t.Fatal("misattributed peer or certificate expiry ignored")
	}
	for name, mutate := range map[string]func(*tls.ConnectionState){
		"unknown issuer":        func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"legacy handshake":      func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"no peer":               func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"another verified leaf": func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{ca, ca}} },
		"second workload": func(s *tls.ConnectionState) {
			c := *pair.Leaf
			c.URIs = append(c.URIs, c.URIs[0])
			s.PeerCertificates = []*x509.Certificate{&c}
		},
		"also server": func(s *tls.ConnectionState) {
			c := *pair.Leaf
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			s.PeerCertificates = []*x509.Certificate{&c}
		},
		"extra address": func(s *tls.ConnectionState) {
			c := *pair.Leaf
			c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			s.PeerCertificates = []*x509.Certificate{&c}
		},
		"retired authority": func(s *tls.ConnectionState) {
			root := *ca
			root.NotAfter = now
			s.VerifiedChains = [][]*x509.Certificate{{pair.Leaf, &root}}
		},
	} {
		s := state
		mutate(&s)
		if config.VerifyConnection(s) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := serviceTLS(peer, peer, x509.ExtKeyUsageClientAuth); err == nil {
		t.Fatal("shared service identity")
	}
}

func TestServiceAddressRequiresExplicitPrivateEndpoint(t *testing.T) {
	root := t.TempDir()
	if _, err := serviceAddress(root); err == nil {
		t.Fatal("accepted unprovisioned service")
	}
	for _, addr := range []string{"127.0.0.1:8043", "[fd00::10]:8443", "10.10.1.1:443", "0.0.0.0:443", "example.test:443", "https://127.0.0.1:443", "[::ffff:127.0.0.1]:443", "127.0.0.1:0", "203.0.113.2:443"} {
		if err := os.WriteFile(filepath.Join(root, "address"), []byte(addr), 0600); err != nil {
			t.Fatal(err)
		}
		a, err := serviceAddress(root)
		valid := addr == "127.0.0.1:8043" || addr == "[fd00::10]:8443" || addr == "10.10.1.1:443"
		if (err == nil) != valid || valid && a.String() != addr {
			t.Error("endpoint", addr, err)
		}
	}
}
