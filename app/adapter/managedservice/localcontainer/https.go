package localcontainer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
)

// BindHTTPSInstallation guards the identity, profile and generated credentials
// before a worker can adopt a running private endpoint on replay.
func BindHTTPSInstallation(i DocumentInput, endpointImage, revision string) error {
	dir := filepath.Dir(i.DataDirectory)
	if err := prepareLoopbackTLS(dir); err != nil {
		return err
	}
	files := map[string][32]byte{}
	for name, path := range i.CredentialPaths {
		secret, err := ReadProtectedSecret(path)
		if err != nil {
			return err
		}
		files[name] = sha256.Sum256(secret)
		clear(secret)
	}
	trust, err := ReadPrivate(filepath.Join(dir, "server.crt"), 0o640, 16384)
	if err != nil {
		return err
	}
	files["server.crt"] = sha256.Sum256(trust)
	req := i.Request
	req.OperationID = ""
	req.QuotaShape.DisplayName = ""
	binding, err := json.Marshal(struct {
		Revision, Image, Endpoint string
		Port                      int
		Request                   adapter.ProvisionRequest
		Files                     map[string][32]byte
	}{revision, i.ImageID, endpointImage, i.PublishedPort, req, files})
	if err != nil {
		return err
	}
	return WriteImmutable(filepath.Join(dir, "product-configuration.json"), binding, 0o600)
}

// prepareLoopbackTLS binds a private HTTPS service to its own trust anchor.
// Only server.crt may be exported to an authorized client. A lost or corrupt
// key must never cause an existing endpoint to silently acquire a new identity.
func prepareLoopbackTLS(directory string) error {
	bundle := filepath.Join(directory, "server.pem")
	trust := filepath.Join(directory, "server.crt")
	unavailable := errors.New("managed HTTPS identity is unavailable")
	info, err := os.Lstat(bundle)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = os.Lstat(trust); !errors.Is(err, os.ErrNotExist) {
			return unavailable
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return unavailable
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return unavailable
		}
		now := time.Now()
		leaf := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(1, 0, 0),
			Subject:     pkix.Name{CommonName: "Matrix private HTTPS endpoint"},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
		if err != nil {
			return unavailable
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return unavailable
		}
		defer clear(der)
		encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(encoded)
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
		pair := append(cert, encoded...)
		defer clear(pair)
		if err := WriteImmutable(bundle, pair, 0o640); err != nil {
			return unavailable
		}
	} else if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 || (os.PathSeparator == '/' && info.Mode().Perm() != 0o640) {
		return unavailable
	}
	pair, err := tls.LoadX509KeyPair(bundle, bundle)
	if err != nil || len(pair.Certificate) != 1 {
		return unavailable
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.VerifyHostname("127.0.0.1") != nil || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return unavailable
	}
	return WriteImmutable(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o640)
}
