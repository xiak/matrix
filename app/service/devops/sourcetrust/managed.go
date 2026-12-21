package sourcetrust

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// The operator attaches only the HTTPS ingress to the source network under
// this alias. The reported clone URL stays the instance's public endpoint.
// A replaced instance, even on the same port, requires a new binding.
var managedOrigin = regexp.MustCompile(`^https://git-([23][0-9]{4})-([a-f0-9]{48})\.managed\.matrix\.invalid:13306$`)

func PublicOrigin(origin string) (string, bool) {
	m := managedOrigin.FindStringSubmatch(origin)
	if m == nil {
		return origin, false
	}
	return "https://127.0.0.1:" + m[1], true
}

func managedCertificate(content []byte, now time.Time) (*x509.Certificate, error) {
	invalid := errors.New("invalid managed source certificate")
	if len(content) == 0 || len(content) > MaximumBundleBytes {
		return nil, invalid
	}
	block, rest := pem.Decode(content)
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.Equal(content, pem.EncodeToMemory(block)) {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(cert.UnhandledCriticalExtensions) != 0 || len(cert.UnknownExtKeyUsage) != 0 ||
		len(cert.IPAddresses) != 1 || cert.VerifyHostname("127.0.0.1") != nil || len(cert.DNSNames)+len(cert.URIs)+len(cert.EmailAddresses) != 0 ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil ||
		(!now.IsZero() && (now.Location() != time.UTC || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter))) {
		return nil, invalid
	}
	return cert, nil
}

func ManagedOrigin(port int, content []byte, now time.Time) (string, error) {
	cert, err := managedCertificate(content, now)
	if err != nil || port < 20000 || port > 39999 {
		return "", errors.New("invalid managed source identity")
	}
	fingerprint := sha256.Sum256(cert.Raw)
	return fmt.Sprintf("https://git-%d-%s.managed.matrix.invalid:13306", port, hex.EncodeToString(fingerprint[:24])), nil
}

// EndpointBundle accepts a single pinned public leaf only for the exact
// installation alias. External connections continue to require CA roots.
func EndpointBundle(origin string, content []byte, now time.Time) ([]byte, error) {
	m := managedOrigin.FindStringSubmatch(origin)
	if m == nil {
		return Canonicalize(content, now)
	}
	cert, err := managedCertificate(content, now)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(cert.Raw)
	if m[2] != hex.EncodeToString(digest[:24]) {
		return nil, errors.New("managed source certificate changed")
	}
	return bytes.Clone(content), nil
}

func EndpointPool(origin string, content []byte, now time.Time) (*x509.CertPool, error) {
	if _, managed := PublicOrigin(origin); !managed {
		return CertPool(content, now)
	}
	pin, err := EndpointBundle(origin, content, now)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pin) {
		return nil, errors.New("invalid managed source trust")
	}
	return pool, nil
}

// ValidateStored checks opaque inventory entries during recovery. This does
// not authorize a connection. Resolution always rechecks the scoped origin.
func ValidateStored(content []byte) error {
	if _, err := CertPool(content, time.Time{}); err == nil {
		return nil
	}
	_, err := managedCertificate(content, time.Time{})
	return err
}
