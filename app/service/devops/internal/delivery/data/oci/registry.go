package oci

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

var (
	ErrUnconfirmed = errors.New("registry evidence is unavailable")
	ErrUntrusted   = errors.New("untrusted artifact destination")
	localRegistry  = regexp.MustCompile(`^https://127\.0\.0\.1:[23][0-9]{4}$`)
)

// Registry has one immutable target. Only the client for the matching
// destination can resolve its writer. No credentials enter the build.
type Registry struct {
	client         *http.Client
	destination    domain.Destination
	origin, prefix string
	writer, reader []byte
	manifestSent   func(string)
	obtainWriter   func() ([]byte, error)
}

func ValidOrigin(origin string) bool { return localRegistry.MatchString(origin) }

func NewRegistry(d domain.Destination, origin string, cert, writer, reader []byte) (*Registry, error) {
	if len(writer) < 32 || bytes.Equal(writer, reader) {
		return nil, ErrUntrusted
	}
	r, err := OpenPublication(d, origin, cert, reader, nil)
	if err == nil {
		r.writer = writer
	}
	return r, err
}

// A read grant supplies no writer at all. The publisher may resolve the
// write credential only on confirmed absence and within the live intent.
func OpenPublication(d domain.Destination, origin string, cert, reader []byte, obtainWriter func() ([]byte, error)) (*Registry, error) {
	roots := x509.NewCertPool()
	if d.Validate() != nil || !ValidOrigin(origin) || domain.ContentDigest(cert) != d.RegistryPin ||
		!roots.AppendCertsFromPEM(cert) || len(reader) < 32 {
		return nil, ErrUntrusted
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ResponseHeaderTimeout: 20 * time.Second, MaxConnsPerHost: 2,
	}
	client := &http.Client{
		Transport: transport, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Registry{client: client, destination: d, origin: origin, prefix: "/v2/" + d.Repository + "/", obtainWriter: obtainWriter, reader: reader,
		manifestSent: func(digest string) { fmt.Fprintln(os.Stderr, "manifest-put", digest) }}, nil
}

func (r *Registry) Close() {
	r.client.CloseIdleConnections()
	clear(r.writer)
	clear(r.reader)
}

func (r *Registry) request(ctx context.Context, method, path, media string, body []byte) (*http.Response, error) {
	if !strings.HasPrefix(path, r.prefix) || ctx.Err() != nil {
		return nil, ErrUntrusted
	}
	req, err := http.NewRequestWithContext(ctx, method, r.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, ErrUntrusted
	}
	if method == http.MethodGet {
		req.SetBasicAuth("matrix_reader", string(r.reader))
		req.Header.Set("Accept", media)
	} else {
		if len(r.writer) == 0 && r.obtainWriter != nil {
			secret, err := r.obtainWriter()
			if err != nil || len(secret) < 32 || bytes.Equal(secret, r.reader) {
				clear(secret)
				return nil, ErrUntrusted
			}
			r.writer = secret
		}
		if len(r.writer) < 32 {
			return nil, ErrUntrusted
		}
		req.SetBasicAuth("matrix_publisher", string(r.writer))
		if media != "" {
			req.Header.Set("Content-Type", media)
		}
	}
	// Trace only this PUT, including any transport retries. The independent
	// verification GET after an uncertain write must never inherit this trace.
	if req.Method == http.MethodPut && media == manifestType && r.manifestSent != nil {
		digest := domain.ContentDigest(body)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) {
			r.manifestSent(digest)
		}}))
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, ErrUnconfirmed
	}
	return resp, nil
}

// Only an authenticated 404 is absence. Every other error blocks writes.
// Read bytes as well as the advertised digest, including the config/layer.
func (r *Registry) observe(ctx context.Context, b blob) (bool, error) {
	path := "blobs/"
	if b.Type == manifestType {
		path = "manifests/"
	}
	resp, err := r.request(ctx, "GET", r.prefix+path+b.Digest, b.Type+", application/octet-stream", nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return false, nil
	}
	if resp.StatusCode != 200 || resp.Header.Get("Docker-Content-Digest") != b.Digest {
		return false, ErrUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(b.Size)+1))
	if err != nil || !bytes.Equal(raw, b.raw) || domain.ContentDigest(raw) != b.Digest {
		return false, ErrUnconfirmed
	}
	return true, nil
}

var ticket = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

func (r *Registry) upload(ctx context.Context, b blob) error {
	path, media := r.prefix+"manifests/"+b.Digest, manifestType
	if b.Type != manifestType {
		prefix := r.prefix + "blobs/uploads/"
		resp, err := r.request(ctx, "POST", prefix, "", nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		u, err := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 202 || err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.RawPath != "" || u.Fragment != "" ||
			!strings.HasPrefix(u.Path, prefix) || !ticket.MatchString(strings.TrimPrefix(u.Path, prefix)) || u.RawQuery != "" {
			return ErrUnconfirmed
		}
		path = u.Path + "?digest=" + url.QueryEscape(b.Digest)
		media = "application/octet-stream"
	}
	resp, err := r.request(ctx, "PUT", path, media, b.raw)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != 201 || resp.Header.Get("Docker-Content-Digest") != b.Digest {
			return ErrUnconfirmed
		}
	}
	// A lost success response may have committed the exact digest. Never
	// blindly push another version, and never accept a substituted response.
	ok, readErr := r.observe(ctx, b)
	if readErr != nil || !ok {
		return ErrUnconfirmed
	}
	return nil
}

func (r *Registry) Confirm(ctx context.Context, input domain.MainlineInput, image Image, allowWrite bool) error {
	id, err := input.CommandID()
	if err != nil || id != image.command || input.Destination != r.destination {
		return ErrUntrusted
	}
	exists, err := r.observe(ctx, image.manifest)
	if err != nil {
		return err
	}
	for _, b := range []blob{image.config, image.layer} {
		available, err := r.observe(ctx, b)
		if err != nil {
			return err
		}
		if !available {
			if exists || !allowWrite {
				return ErrUnconfirmed
			}
			if err := r.upload(ctx, b); err != nil {
				return err
			}
		}
	}
	if !exists {
		if !allowWrite {
			return ErrUnconfirmed
		}
		return r.upload(ctx, image.manifest)
	}
	return nil
}
