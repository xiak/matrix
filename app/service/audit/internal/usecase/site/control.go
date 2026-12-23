// Package site owns registration and the one-way transfer of authorized
// file observations. No site observation enters the platform Audit chain.
package site

import (
	"context"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

type Identity interface {
	IdentifySite(context.Context, iamv1.Secret, string, auditv1.SiteRequest) (site.Principal, error)
}
type Registry interface {
	WithinSource(context.Context, site.Principal, auditv1.SiteRequest, func(site.Registration, site.Grant, int64) (site.Registration, error)) (auditv1.SiteStatus, error)
}
type Control struct {
	Identity Identity
	Registry Registry
}

func (c Control) Execute(ctx context.Context, credential iamv1.Secret, id string, r auditv1.SiteRequest) (auditv1.SiteStatus, error) {
	var empty auditv1.SiteStatus
	if err := site.Check(r); err != nil {
		return empty, err
	}
	p, err := c.Identity.IdentifySite(ctx, credential, id, r)
	if err != nil {
		return empty, err
	}
	return c.Registry.WithinSource(ctx, p, r, func(s site.Registration, g site.Grant, available int64) (site.Registration, error) {
		return s.Apply(p.User, g, r, available)
	})
}

type Intake interface {
	Commit(context.Context, string, site.Transfer) (site.Receipt, error)
}
type Receiver struct{ Intake Intake }

func (s Receiver) Accept(ctx context.Context, peer string, r site.Transfer) (site.Receipt, error) {
	if err := r.Validate(time.Now()); err != nil {
		return site.Receipt{}, err
	}
	return s.Intake.Commit(ctx, peer, r)
}
