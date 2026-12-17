package usecase

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type ExportRequest struct {
	ID          string           `json:"id"`
	Space       string           `json:"workspace"`
	Filter      domain.Filter    `json:"filter"`
	Through     int64            `json:"through"`
	Digest      string           `json:"digest"`
	Count       int              `json:"count"`
	RequestedBy domain.Principal `json:"requestedBy"`
	RequestedAt time.Time        `json:"requestedAt"`
	Expires     time.Time        `json:"expiresAt"`
}

type ExportOrder struct {
	Request    ExportRequest     `json:"request"`
	ApprovedBy *domain.Principal `json:"approvedBy,omitempty"`
}
type Manifest struct {
	Order     ExportOrder `json:"order"`
	Generated time.Time   `json:"generatedAt"`
	Content   string      `json:"contentSHA256"`
}
type Bundle struct {
	Manifest  Manifest        `json:"manifest"`
	Records   []domain.Record `json:"records"`
	Signature []byte          `json:"signature"`
}

type ExportLog interface {
	Request(context.Context, ExportRequest) error
	Inspect(context.Context, string) (ExportOrder, error)
	Approve(context.Context, ExportRequest, domain.Principal, time.Time) error
	Consume(context.Context, Manifest) error
}

type Exporter struct {
	Review     Reviewer
	Jobs       ExportLog
	SigningKey ed25519.PrivateKey
	MaxRecords int
	Now        func() time.Time
}

func (e Exporter) Request(ctx context.Context, token string, filter domain.Filter) (ExportRequest, error) {
	var empty ExportRequest
	who, err := e.Review.Identity.Authorize(ctx, token, domain.RequestExport)
	if err != nil {
		return empty, domain.Denied
	}
	page, err := e.Review.review(ctx, filter, position{})
	if err != nil {
		return empty, err
	}
	if page.Visible != page.Through || page.Verified != page.Through {
		return empty, Pending
	}
	if page.Matched == 0 || page.Matched > e.MaxRecords {
		return empty, domain.Invalid
	}
	id := make([]byte, 24)
	if _, err = rand.Read(id); err != nil {
		return empty, err
	}
	now := e.Now().UTC().Truncate(time.Microsecond)
	planned := ExportRequest{hex.EncodeToString(id), e.Review.Space, filter, page.Through, page.digest, page.Matched, who, now, now.Add(10 * time.Minute)}
	if current, err := e.Review.Identity.Authorize(ctx, token, domain.RequestExport); err != nil || current != who {
		return empty, domain.Denied
	}
	if err := e.Jobs.Request(ctx, planned); err != nil {
		return empty, err
	}
	return planned, nil
}

func (e Exporter) order(ctx context.Context, token, id string, act domain.Permission) (domain.Principal, ExportOrder, error) {
	var none ExportOrder
	who, err := e.Review.Identity.Authorize(ctx, token, act)
	if err != nil || !domain.ValidID(id) || len(id) != 48 {
		return who, none, domain.Denied
	}
	order, err := e.Jobs.Inspect(ctx, id)
	if err != nil {
		return who, none, err
	}
	request := order.Request
	owner := request.RequestedBy
	if request.Space != e.Review.Space || request.ID != id || !request.Expires.After(e.Now()) ||
		owner.Issuer != who.Issuer || owner.Binding != who.Binding || owner.Enterprise != who.Enterprise ||
		(act == domain.RequestExport && owner != who) || (act == domain.ApproveExport && owner.Subject == who.Subject) {
		return who, none, domain.Denied
	}
	return who, order, nil
}

func (e Exporter) Preview(ctx context.Context, token, id string) (ExportOrder, error) {
	_, order, err := e.order(ctx, token, id, domain.ApproveExport)
	return order, err
}

func (e Exporter) Approve(ctx context.Context, token, id string) error {
	who, order, err := e.order(ctx, token, id, domain.ApproveExport)
	if err != nil {
		return err
	}
	if order.ApprovedBy != nil {
		return domain.Conflict
	}
	return e.Jobs.Approve(ctx, order.Request, who, e.Now().UTC())
}

func (e Exporter) Download(ctx context.Context, token, id string) (Bundle, error) {
	var empty Bundle
	who, order, err := e.order(ctx, token, id, domain.RequestExport)
	if err != nil {
		return empty, err
	}
	req := order.Request
	if order.ApprovedBy == nil || order.ApprovedBy.Subject == who.Subject || req.Count > e.MaxRecords || len(e.SigningKey) != ed25519.PrivateKeySize {
		return empty, domain.Denied
	}
	page, err := e.Review.review(ctx, req.Filter, position{Through: req.Through, Digest: req.Digest})
	if err != nil {
		return empty, err
	}
	if page.Visible != req.Through || page.Verified != req.Through || page.Matched != req.Count {
		return empty, Pending
	}
	if current, err := e.Review.Identity.Authorize(ctx, token, domain.RequestExport); err != nil || current != who {
		return empty, domain.Denied
	}
	data, _ := json.Marshal(page.Rows)
	digest := sha256.Sum256(data)
	m := Manifest{order, e.Now().UTC().Truncate(time.Microsecond), hex.EncodeToString(digest[:])}
	if !m.Generated.Before(req.Expires) {
		return empty, domain.Denied
	}
	raw, _ := json.Marshal(m)
	sig := ed25519.Sign(e.SigningKey, append([]byte("matrix/audit/export/v1\x00"), raw...))
	// Consume atomically before serving bytes. A lost transfer needs a fresh
	// approval. Never keep a downloadable copy after a revocation.
	if err := e.Jobs.Consume(ctx, m); err != nil {
		return empty, err
	}
	return Bundle{m, page.Rows, sig}, nil
}
