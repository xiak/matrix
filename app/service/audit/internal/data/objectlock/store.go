// Package objectlock is the S3 version adapter. Only the test loopback
// transport permits plain HTTP. Target identity excludes rotating credentials.
package objectlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

type Config struct {
	ClientTLS                *tls.Config `json:"-"`
	Withdrawn                bool        `json:"-"`
	Endpoint, Region, Bucket string
	Access, Secret           string
}

type Store struct {
	client         *s3.Client
	bucket, target string
}

func Open(c Config) (*Store, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || u.Hostname() != "127.0.0.1")) ||
		c.Access == "" || c.Secret == "" || c.Region == "" || c.Bucket == "" || strings.ContainsAny(c.Bucket, "/:\\\n") {
		return nil, d.ErrDenied
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if c.ClientTLS != nil {
		if u.Scheme != "https" || c.ClientTLS.MinVersion < tls.VersionTLS12 || c.ClientTLS.InsecureSkipVerify || len(c.ClientTLS.Certificates) != 1 || c.ClientTLS.RootCAs == nil || c.ClientTLS.ServerName != "" {
			return nil, d.ErrDenied
		}
		transport.Proxy = nil
		transport.TLSClientConfig = c.ClientTLS.Clone()
	}
	// Keep the original target fingerprint when a registered site drains.
	// Do not allow the SDK to dial that site, even for a metadata request.
	if c.Withdrawn {
		if c.ClientTLS == nil {
			return nil, d.ErrDenied
		}
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, d.ErrOffline }
	}
	transport.MaxIdleConnsPerHost = 16
	cfg := aws.Config{Region: c.Region, RetryMaxAttempts: 1,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		HTTPClient:                 &http.Client{Transport: observedClock{transport}, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: c.Access, SecretAccessKey: c.Secret, Source: "installation"}, nil
		})}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(c.Endpoint)
		o.UsePathStyle = true
		o.RetryMaxAttempts = 1
	})
	return &Store{client, c.Bucket, d.Digest([]byte("s3-lock-v1\x00" + c.Endpoint + "\x00" + c.Region + "\x00" + c.Bucket))}, nil
}
func (s *Store) Target() string { return s.target }

func (s *Store) Versions(ctx context.Context, key string) ([]string, error) {
	out, err := s.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &s.bucket, Prefix: &key, MaxKeys: aws.Int32(128)})
	if err != nil {
		return nil, err
	}
	if aws.ToBool(out.IsTruncated) {
		return nil, d.ErrUnproven
	}
	var ids []string
	for _, m := range out.DeleteMarkers {
		if aws.ToString(m.Key) == key {
			return nil, d.ErrUnproven
		}
	}
	for _, v := range out.Versions {
		if aws.ToString(v.Key) == key {
			ids = append(ids, aws.ToString(v.VersionId))
		}
	}
	return ids, nil
}

// FindOrCreate overlaps three independent reads on the same bucket. Never
// cache an admission across keys, requests or credential changes. The caller
// must still prove the exact version returned, including after a lost PUT.
func (s *Store) FindOrCreate(ctx context.Context, key string, data []byte, until time.Time) (string, error) {
	var id string
	var lookup error
	var group sync.WaitGroup
	group.Go(func() {
		var ids []string
		ids, lookup = s.Versions(ctx, key)
		if lookup == nil {
			id, lookup = d.SoleVersion(ids)
		}
	})
	admission := s.admit(ctx)
	group.Wait()
	if err := evidenceError(lookup, admission); err != nil {
		return "", err
	}
	if id != "" {
		return id, nil
	}
	sum := sha256.Sum256(data)
	out, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.bucket, Key: &key, Body: bytes.NewReader(data), IfNoneMatch: aws.String("*"),
		ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(sum[:])),
		ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &until,
		ObjectLockLegalHoldStatus: types.ObjectLockLegalHoldStatusOn,
	})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.VersionId), nil
}

func (s *Store) admit(ctx context.Context) error {
	// Refuse to write even ciphertext into an unadmitted bucket.
	var versions *s3.GetBucketVersioningOutput
	var versionErr error
	var group sync.WaitGroup
	group.Go(func() {
		versions, versionErr = s.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &s.bucket})
		if versionErr == nil && versions.Status != types.BucketVersioningStatusEnabled {
			versionErr = d.ErrUnproven
		}
	})
	policy, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: &s.bucket})
	if err == nil && (policy.ObjectLockConfiguration == nil || policy.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled) {
		err = d.ErrUnproven
	}
	group.Wait()
	return evidenceError(err, versionErr)
}

func (s *Store) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	var proof d.Proof
	if v.ID == "" || v.ID == "null" || v.Key == "" || v.Size < 1 || v.Size > d.MaxBytes+1<<20 {
		return nil, proof, d.ErrUnproven
	}
	// A versioned GET can carry both Object Lock attributes. Read bytes and
	// proof from the same response. Never cache evidence across versions,
	// sites, signers, or renewals.
	res, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	if err != nil {
		if errors.Is(err, d.ErrOffline) && ctx.Err() == nil {
			// A transport loss must not conceal an explicit custody denial.
			_, probeErr := s.Protection(ctx, v)
			err = evidenceError(err, probeErr)
		}
		return nil, d.Proof{}, err
	}
	defer res.Body.Close()
	if aws.ToString(res.VersionId) != v.ID || aws.ToInt64(res.ContentLength) != int64(v.Size) {
		return nil, d.Proof{}, d.ErrUnproven
	}
	proof, err = s.readProof(ctx, v, res)
	if err != nil {
		return nil, d.Proof{}, err
	}
	// Allocate once from the bounded, independently signed size. Leave space
	// for ReadFrom's EOF probe so an exact body never doubles the buffer.
	// Still read through EOF for SDK checksum errors and reject surplus data.
	body := bytes.NewBuffer(make([]byte, 0, v.Size+bytes.MinRead))
	n, err := body.ReadFrom(io.LimitReader(res.Body, int64(v.Size+1)))
	if err != nil {
		return nil, d.Proof{}, err
	}
	if n != int64(v.Size) {
		return nil, d.Proof{}, d.ErrUnproven
	}
	return body.Bytes(), proof, nil
}

func (s *Store) readProof(ctx context.Context, v d.Version, res *s3.GetObjectOutput) (d.Proof, error) {
	mode, hold, until := res.ObjectLockMode, res.ObjectLockLegalHoldStatus, res.ObjectLockRetainUntilDate
	if mode != "" && mode != types.ObjectLockModeCompliance ||
		hold != "" && hold != types.ObjectLockLegalHoldStatusOn || until != nil && until.IsZero() {
		return d.Proof{}, d.ErrUnproven
	}
	if mode != "" && hold != "" && until != nil {
		return d.Proof{Mode: string(mode), Hold: true, Until: *until}, nil
	}
	// Some gateways omit headers. Fall back to both explicit operations
	// on the very same version. A partial reply cannot contradict them.
	p, err := s.Protection(ctx, v)
	if err != nil {
		return d.Proof{}, err
	}
	if !p.Protects(p.Until) || until != nil && !p.Until.Equal(*until) {
		return d.Proof{}, d.ErrUnproven
	}
	return p, nil
}

func (s *Store) Protection(ctx context.Context, v d.Version) (d.Proof, error) {
	var proof d.Proof
	if v.Key == "" || v.ID == "" || v.ID == "null" {
		return proof, d.ErrUnproven
	}
	var r *s3.GetObjectRetentionOutput
	var retentionErr error
	var group sync.WaitGroup
	group.Go(func() {
		r, retentionErr = s.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	})
	h, err := s.client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	group.Wait()
	if err = evidenceError(err, retentionErr); err != nil {
		return proof, err
	}
	if r.Retention == nil || r.Retention.RetainUntilDate == nil || h.LegalHold == nil {
		return proof, d.ErrUnproven
	}
	proof.Mode = string(r.Retention.Mode)
	proof.Until = *r.Retention.RetainUntilDate
	proof.Hold = h.LegalHold.Status == types.ObjectLockLegalHoldStatusOn
	return proof, nil
}

// A simultaneous denial or invalid response must never be hidden by a
// transient transport failure on the other evidence request.
func evidenceError(a, b error) error {
	if a == nil {
		return b
	}
	if b != nil && (errors.Is(a, d.ErrOffline) || errors.Is(a, context.DeadlineExceeded)) {
		return b
	}
	return a
}

type observedClock struct{ base http.RoundTripper }

func (c observedClock) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := c.base.RoundTrip(req)
	if err != nil {
		var op *net.OpError
		if req.Context().Err() == nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.As(err, &op) && op.Timeout()) {
			return nil, d.ErrOffline
		}
		return nil, err
	}
	if res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable || res.StatusCode == http.StatusGatewayTimeout {
		res.Body.Close()
		return nil, d.ErrOffline
	}
	// Reject ambiguous evidence before the SDK collapses repeated fields.
	for _, key := range []string{"X-Amz-Version-Id", "X-Amz-Object-Lock-Mode", "X-Amz-Object-Lock-Retain-Until-Date", "X-Amz-Object-Lock-Legal-Hold"} {
		if len(res.Header.Values(key)) > 1 {
			res.Body.Close()
			return nil, d.ErrUnproven
		}
	}
	stamp, err := http.ParseTime(res.Header.Get("Date"))
	if err != nil || d.CheckClock(time.Now(), stamp) != nil {
		res.Body.Close()
		return nil, d.ErrUnproven
	}
	return res, nil
}

// Extend is deliberately separate from creation. The application has no
// interface for deleting versions, disabling a hold or setting governance.
func (s *Store) Extend(ctx context.Context, v d.Version, until time.Time) error {
	_, err := s.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID, Retention: &types.ObjectLockRetention{Mode: types.ObjectLockRetentionModeCompliance, RetainUntilDate: &until}})
	return err
}
