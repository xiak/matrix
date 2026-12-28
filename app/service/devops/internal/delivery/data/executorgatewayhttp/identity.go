package executorgatewayhttp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"strings"
	"time"
)

func parseSPIFFEIdentity(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host == "" ||
		parsed.Host != strings.ToLower(parsed.Host) || parsed.Port() != "" ||
		parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		parsed.Path == "" || parsed.Path == "/" || path.Clean(parsed.Path) != parsed.Path ||
		parsed.String() != value {
		return nil, errors.New("executor peer identity is invalid")
	}
	return parsed, nil
}

func peerSPIFFEIdentity(state *tls.ConnectionState) (*url.URL, error) {
	if state == nil || state.Version != tls.VersionTLS13 ||
		len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return nil, errors.New("executor peer is not mutually authenticated")
	}
	return certificateSPIFFEIdentity(state.PeerCertificates[0])
}

// PeerDeadline bounds an observation by the actual chain on this connection.
// TLS checks it at handshake time. A reused HTTP connection can outlive it.
func PeerDeadline(state *tls.ConnectionState, now time.Time) (time.Time, error) {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return time.Time{}, errors.New("missing authenticated peer")
	}
	var deadline time.Time
	for _, cert := range state.VerifiedChains[0] {
		if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return time.Time{}, errors.New("peer certificate outside its validity window")
		}
		if deadline.IsZero() || cert.NotAfter.Before(deadline) {
			deadline = cert.NotAfter
		}
	}
	return deadline, nil
}

func certificateSPIFFEIdentity(leaf *x509.Certificate) (*url.URL, error) {
	if leaf == nil {
		return nil, errors.New("executor peer certificate is invalid")
	}
	if len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 ||
		len(leaf.IPAddresses) != 0 {
		return nil, errors.New("executor peer identity is ambiguous")
	}
	return parseSPIFFEIdentity(leaf.URIs[0].String())
}

func exactPeerIdentity(state *tls.ConnectionState, expected *url.URL) error {
	actual, err := peerSPIFFEIdentity(state)
	if err != nil || expected == nil || actual.String() != expected.String() {
		return errors.New("executor peer identity is unauthorized")
	}
	return nil
}

func runnerPeerIdentity(
	state *tls.ConnectionState,
	namespace *url.URL,
) (*url.URL, error) {
	actual, err := peerSPIFFEIdentity(state)
	if err != nil || runnerIdentityInNamespace(actual, namespace) != nil {
		return nil, errors.New("executor runner identity is unauthorized")
	}
	return actual, nil
}

func runnerIdentityInNamespace(identity, namespace *url.URL) error {
	if identity == nil || namespace == nil || identity.Host != namespace.Host ||
		!strings.HasPrefix(identity.Path, namespace.Path+"/") {
		return errors.New("executor runner identity is unauthorized")
	}
	return nil
}

// runnerID is deliberately opaque. Certificate rotation preserves ownership
// when the canonical SPIFFE identity is unchanged, while the URI itself never
// enters a spool document or runner-controlled receipt field.
func runnerID(identity *url.URL) (string, error) {
	if identity == nil {
		return "", errors.New("executor runner identity is invalid")
	}
	digest := sha256.Sum256([]byte("matrix-devops-runner-identity-v1\x00" + identity.String()))
	// The reserved mxp- enrollment prefix is issued by the installation,
	// never supplied in a claim. A dedicated slot cannot claim public work.
	parts := strings.Split(identity.Path, "/")
	if len(parts) >= 4 && parts[len(parts)-4] == "nodes" && strings.HasPrefix(parts[len(parts)-3], "mxp-") {
		node := strings.TrimPrefix(parts[len(parts)-3], "mxp-")
		scope, name, ok := strings.Cut(node, "-")
		if _, err := hex.DecodeString(scope); err == nil && ok && len(scope) == 24 && scope == strings.ToLower(scope) && name != "" {
			return "pool-" + scope + "-" + hex.EncodeToString(digest[:]), nil
		}
	}
	return "runner-" + hex.EncodeToString(digest[:]), nil
}

func runnerIDFromPeer(state *tls.ConnectionState, namespace *url.URL) (string, error) {
	identity, err := runnerPeerIdentity(state, namespace)
	if err != nil {
		return "", err
	}
	return runnerID(identity)
}

// RunnerID returns the opaque executor identity a runner must bind into its
// normalized receipt for one canonical certificate SPIFFE identity.
func RunnerID(identity string) (string, error) {
	parsed, err := parseSPIFFEIdentity(identity)
	if err != nil {
		return "", err
	}
	return runnerID(parsed)
}
