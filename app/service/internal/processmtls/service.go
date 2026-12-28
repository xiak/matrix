package processmtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"net/netip"
	"path/filepath"
	"time"
)

// A service channel is provisioned by the installation. Both ends require
// a private IP and distinct, exact workload identities under dedicated roots.
func serviceAddress(dir string) (netip.AddrPort, error) {
	var none netip.AddrPort
	text, err := processconfig.ReadText(filepath.Join(dir, "address"), 128, false)
	a, e := netip.ParseAddrPort(text)
	if err != nil || e != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || !a.Addr().IsPrivate() && !a.Addr().IsLoopback() {
		return none, errors.New("invalid private service address")
	}
	return a, nil
}

func serviceLeaf(leaf *x509.Certificate, uri string, usage x509.ExtKeyUsage, now time.Time) bool {
	return leaf != nil && !leaf.IsCA && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter) &&
		leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0 && leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) == 0 &&
		len(leaf.ExtKeyUsage) == 1 && leaf.ExtKeyUsage[0] == usage && len(leaf.URIs) == 1 && leaf.URIs[0].String() == uri &&
		len(leaf.DNSNames) == 0 && len(leaf.EmailAddresses) == 0
}

// Check even on the application read path. A socket opened with a valid
// certificate cannot be used to extend the lifetime of that certificate.
func ServicePeer(state *tls.ConnectionState, uri string, usage x509.ExtKeyUsage, now time.Time) bool {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
		strictSPIFFEIdentity(uri) == nil || !serviceLeaf(state.PeerCertificates[0], uri, usage, now) {
		return false
	}
	leaf := state.PeerCertificates[0]
	if usage == x509.ExtKeyUsageClientAuth && len(leaf.IPAddresses) != 0 || usage == x509.ExtKeyUsageServerAuth && len(leaf.IPAddresses) != 1 {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) < 2 || !chain[0].Equal(leaf) {
			continue
		}
		valid := true
		for _, c := range chain[1:] {
			if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return false
}

func serviceTLS(self, peer string, usage x509.ExtKeyUsage) (*tls.Config, error) {
	if self == peer || strictSPIFFEIdentity(self) == nil || strictSPIFFEIdentity(peer) == nil {
		return nil, ErrInvalidClientMaterial
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if !ServicePeer(&s, peer, usage, time.Now()) {
				return errors.New("unexpected service peer")
			}
			return nil
		}}, nil
}

func ServiceClient(dir, self, peer string) (string, *tls.Config, error) {
	address, err := serviceAddress(dir)
	if err != nil {
		return "", nil, err
	}
	cfg, err := serviceTLS(self, peer, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return "", nil, err
	}
	c, err := LoadClientCredentials(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "ca.pem"), self, time.Now())
	if err != nil {
		return "", nil, err
	}
	cfg.ServerName = address.Addr().String()
	cfg.Certificates = []tls.Certificate{c.Certificate}
	cfg.RootCAs = c.ServerRoots
	return address.String(), cfg, nil
}

func ServiceServer(dir, self, peer string) (string, *tls.Config, error) {
	address, err := serviceAddress(dir)
	if err != nil {
		return "", nil, err
	}
	cfg, err := serviceTLS(self, peer, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return "", nil, err
	}
	roots, err := processconfig.ReadFile(filepath.Join(dir, "ca.pem"), maximumCertificateBytes, false)
	if err != nil {
		return "", nil, err
	}
	cfg.ClientCAs, err = decodeServerRoots(roots, time.Now())
	if err != nil {
		return "", nil, err
	}
	crt, err := processconfig.ReadFile(filepath.Join(dir, "cert.pem"), maximumCertificateBytes, false)
	if err != nil {
		return "", nil, err
	}
	key, err := processconfig.ReadFile(filepath.Join(dir, "key.pem"), maximumPrivateKeyBytes, true)
	if err != nil {
		return "", nil, err
	}
	defer clear(key)
	c, err := tls.X509KeyPair(crt, key)
	if err != nil || len(c.Certificate) > maximumCertificateChain || !serviceLeaf(c.Leaf, self, x509.ExtKeyUsageServerAuth, time.Now()) || len(c.Leaf.IPAddresses) != 1 || c.Leaf.VerifyHostname(address.Addr().String()) != nil {
		return "", nil, errors.New("invalid service listener identity")
	}
	cfg.Certificates = []tls.Certificate{c}
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return address.String(), cfg, nil
}
