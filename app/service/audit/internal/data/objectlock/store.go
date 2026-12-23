// Package objectlock is the S3 version adapter. Only the test loopback
// transport permits plain HTTP. Target identity excludes rotating credentials.
package objectlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

type Config struct {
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
	cfg := aws.Config{Region: c.Region, RetryMaxAttempts: 1,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		HTTPClient:                 &http.Client{Transport: observedClock{http.DefaultTransport}, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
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

func (s *Store) Create(ctx context.Context, key string, data []byte, until time.Time) (string, error) {
	// Refuse to write even ciphertext into an unadmitted bucket.
	versions, err := s.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &s.bucket})
	if err != nil {
		return "", err
	}
	if versions.Status != types.BucketVersioningStatusEnabled {
		return "", d.ErrUnproven
	}
	policy, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: &s.bucket})
	if err != nil {
		return "", err
	}
	if policy.ObjectLockConfiguration == nil || policy.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
		return "", d.ErrUnproven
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

func (s *Store) Read(ctx context.Context, v d.Version) ([]byte, d.Proof, error) {
	var proof d.Proof
	if v.ID == "" || v.ID == "null" || v.Key == "" || v.Size < 1 || v.Size > d.MaxBytes+1<<20 {
		return nil, proof, d.ErrUnproven
	}
	res, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	if err != nil {
		return nil, proof, err
	}
	defer res.Body.Close()
	if aws.ToString(res.VersionId) != v.ID || aws.ToInt64(res.ContentLength) != int64(v.Size) {
		return nil, proof, d.ErrUnproven
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(v.Size+1)))
	if err != nil {
		return nil, proof, err
	}
	proof, err = s.Protection(ctx, v)
	return b, proof, err
}

func (s *Store) Protection(ctx context.Context, v d.Version) (d.Proof, error) {
	var proof d.Proof
	if v.Key == "" || v.ID == "" || v.ID == "null" {
		return proof, d.ErrUnproven
	}
	r, err := s.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	if err != nil {
		return proof, err
	}
	h, err := s.client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{Bucket: &s.bucket, Key: &v.Key, VersionId: &v.ID})
	if err != nil {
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

type observedClock struct{ base http.RoundTripper }

func (c observedClock) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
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
