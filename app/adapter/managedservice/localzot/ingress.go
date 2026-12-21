package localzot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A single ingress is the only writer path to the isolated registry. Serial
// admission includes partial uploads after a restart. Reject links and missing
// measurements rather than treating an unreadable store as empty.
func remaining(root string, capacity int64) (int64, error) {
	err := filepath.WalkDir(root, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("unknown registry storage entry")
		}
		capacity -= info.Size()
		return nil
	})
	return max(capacity, 0), err
}

func registryIngress(root string, capacity int64, next http.Handler) http.Handler {
	writers := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v2/") || r.URL.RawPath != "" || r.Header.Get("Upgrade") != "" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case "GET", "HEAD":
		case "PUT", "POST", "PATCH":
			if r.URL.Query().Has("mount") || r.URL.Query().Has("from") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			select {
			case writers <- struct{}{}:
				defer func() { <-writers }()
			case <-r.Context().Done():
				return
			}
			free, err := remaining(root, capacity)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.ContentLength > free || free == 0 {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, free)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ServeRegistry accepts no upstream supplied by a tenant. TLS terminates on
// the dedicated per-instance ingress. The registry has only an isolated LAN
// shared with this ingress, with no host route or public port.
func ServeRegistry(ctx context.Context) error {
	upstream := &url.URL{Scheme: "http", Host: "zot:5000"}
	discard := log.New(io.Discard, "", 0)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Header.Del("X-Original-URL")
		},
		Transport: &http.Transport{MaxConnsPerHost: 32, ResponseHeaderTimeout: 60 * time.Second},
		ErrorLog:  discard,
		ModifyResponse: func(r *http.Response) error {
			if location := r.Header.Get("Location"); location != "" {
				u, err := url.Parse(location)
				if err != nil || !strings.HasPrefix(u.Path, "/v2/") {
					return errors.New("unexpected upload location")
				}
				r.Header.Set("Location", u.RequestURI())
			}
			return nil
		},
	}
	srv := &http.Server{Addr: ":13306", Handler: registryIngress("/store", capacityGiB<<30, proxy),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Minute, WriteTimeout: 10 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ErrorLog: discard}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err := srv.ListenAndServeTLS("/run/matrix/server.crt", "/run/matrix/server.pem")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func CheckRegistry(ctx context.Context) error {
	pem, err := os.ReadFile("/run/matrix/server.crt")
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid registry trust")
	}
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://127.0.0.1:13306/v2/", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusOK {
		return errors.New("registry is unavailable")
	}
	return nil
}
