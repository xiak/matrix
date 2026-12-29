package executorgatewayhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

// Only this dedicated mutual TLS channel can request a slot decision.
// Neither the API ingress nor the runner listener mounts this handler.
const (
	verificationPath   = "/v1/private/mr-slot"
	gatewayIdentity    = "spiffe://matrix.internal/devops/executor-gateway"
	verificationHeader = "Matrix-Verified-Effect"
)

func verificationRoute(dir string) (string, tls.Certificate, *x509.CertPool, error) {
	fail := errors.New("invalid private MR verification route")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", tls.Certificate{}, nil, fail
	}
	endpoint, err := processconfig.ReadText(filepath.Join(dir, "address"), 128, true)
	address, e := netip.ParseAddrPort(endpoint)
	if err != nil || e != nil || address.String() != endpoint || address.Port() == 0 || address.Addr().Zone() != "" ||
		(!address.Addr().IsPrivate() && !address.Addr().IsLoopback()) {
		return "", tls.Certificate{}, nil, fail
	}
	read := func(name string) ([]byte, error) {
		return processconfig.ReadFile(filepath.Join(dir, name), 16384, true)
	}
	chain, e1 := read("tls.crt")
	key, e2 := read("tls.key")
	defer clear(key)
	ca, e3 := read("ca.crt")
	cert, e4 := tls.X509KeyPair(chain, key)
	roots := x509.NewCertPool()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !roots.AppendCertsFromPEM(ca) {
		return "", tls.Certificate{}, nil, fail
	}
	return endpoint, cert, roots, nil
}

func VerificationListener(dir string, verify func(context.Context, domain.VerificationAccess) error) (string, *tls.Config, http.Handler, error) {
	addr, cert, roots, err := verificationRoute(dir)
	if err != nil {
		return "", nil, nil, err
	}
	config, err := NewAdminTLSConfig(cert, roots, gatewayIdentity)
	if err != nil {
		return "", nil, nil, err
	}
	return addr, config, verificationHandler(verify), nil
}

func verificationHandler(verify func(context.Context, domain.VerificationAccess) error) http.Handler {
	identity, _ := parseSPIFFEIdentity(gatewayIdentity)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "close")
		until, err := PeerDeadline(r.TLS, time.Now())
		if verify == nil || err != nil || exactPeerIdentity(r.TLS, identity) != nil || r.Method != http.MethodPost || r.RequestURI != verificationPath ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, ok := readSizedRequest(w, r, "application/json", 8192+6*devops.FixedMaxLogPreviewBytes)
		var q domain.VerificationAccess
		if !ok || devops.Decode(bytes.NewReader(raw), &q) != nil || !q.Valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		life, stop := context.WithDeadline(r.Context(), until)
		defer stop()
		ctx, cancel := context.WithTimeout(life, 5*time.Second)
		defer cancel()
		err = verify(ctx, q)
		if errors.Is(err, domain.ErrPipelineRunCancellationSet) && q.Effect == "RENEW" && ctx.Err() == nil {
			w.Header().Set(verificationHeader, q.Digest())
			w.WriteHeader(http.StatusConflict)
			return
		}
		if errors.Is(err, port.ErrPermissionDenied) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set(verificationHeader, q.Digest())
		w.WriteHeader(http.StatusNoContent)
	})
}

func VerificationClient(dir string) (func(context.Context, domain.VerificationAccess) error, error) {
	addr, cert, roots, err := verificationRoute(dir)
	if err != nil {
		return nil, err
	}
	endpoint, _ := netip.ParseAddrPort(addr)
	client, err := NewAdminClient("https://"+addr, endpoint.Addr().String(), cert, roots)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, q domain.VerificationAccess) error {
		if !q.Valid() {
			return domain.ErrPublicationDenied
		}
		raw, err := json.Marshal(q)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.origin+verificationPath, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Close = true
		req.Header.Set("Content-Type", "application/json")
		res, err := client.httpClient.Do(req)
		if err != nil {
			return port.ErrAuthorizationUnavailable
		}
		defer res.Body.Close()
		if _, err := PeerDeadline(res.TLS, time.Now()); err != nil {
			return port.ErrAuthorizationUnavailable
		}
		if res.StatusCode == http.StatusForbidden {
			return domain.ErrPublicationDenied
		}
		if res.StatusCode == http.StatusConflict && q.Effect == "RENEW" && len(res.Header.Values(verificationHeader)) == 1 && res.Header.Get(verificationHeader) == q.Digest() {
			return domain.ErrPipelineRunCancellationSet
		}
		if res.StatusCode != http.StatusNoContent || len(res.Header.Values(verificationHeader)) != 1 || res.Header.Get(verificationHeader) != q.Digest() {
			return port.ErrAuthorizationUnavailable
		}
		return nil
	}, nil
}
