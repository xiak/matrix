package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

var ErrNoPublication = errors.New("no delegated publication pending")

type RoutePublisher interface {
	Configured(string) bool
	ExchangePublication(context.Context, domain.PublicationRequest) (domain.SignedTransition, error)
}

type RoutePublicationStore interface {
	PendingPublication(context.Context, ReadinessProof) (PublicationOffer, error)
	CommitPublication(context.Context, PublicationOffer, domain.SignedTransition, iam.AuthorizationDecision) error
}

type PublicationOffer struct {
	Readiness      ReadinessProof
	Reader, Writer iam.WorkloadRoleBinding
	Request        domain.PublicationRequest
}

func (o PublicationOffer) Valid(now time.Time) bool {
	p, q := o.Readiness, o.Request
	if !p.Valid(now) || p.Challenge != q.Challenge || p.Report != q.Proof || q.PoolVersion != p.Claim.PoolVersion ||
		!q.Valid(p.Claim.Route, now) || !validTaskRole(p, iam.ActionDevOpsRoutePublicationRead, o.Reader) {
		return false
	}
	if o.Writer == (iam.WorkloadRoleBinding{}) {
		return q.Intent != nil && !q.Write
	}
	return o.Reader.ID != o.Writer.ID && validTaskRole(p, iam.ActionDevOpsRoutePublicationWrite, o.Writer)
}

func (o PublicationOffer) decision(a iam.Action, stage string) (iam.WorkloadRoleBinding, string) {
	b := o.Reader
	if a == iam.ActionDevOpsRoutePublicationWrite {
		b = o.Writer
	}
	q := o.Request
	raw, _ := json.Marshal([]any{"matrix.devops.publication.decision.v1", q.Built.Signature, q.Challenge.Nonce, b.ID, a, stage})
	return b, domain.ContentDigest(raw)
}

func (o PublicationOffer) Accepts(s domain.SignedTransition, d iam.AuthorizationDecision, now time.Time) bool {
	q := o.Request
	if !o.Valid(now) || s.Verify(q.Challenge.Assignment.Enrollment) != nil {
		return false
	}
	action := iam.ActionDevOpsRoutePublicationRead
	if q.Intent == nil {
		if s.Change != q.IntentStatement() {
			return false
		}
		action = iam.ActionDevOpsRoutePublicationWrite
	} else if !q.MatchesResult(s.Change) {
		return false
	}
	b, key := o.decision(action, "commit")
	return acceptsTaskDecision(b, action, key, d, now)
}

// Only a fresh read decision can confirm an artifact. Losing write consent
// after a committed intent permits reconciliation but no further uploads.
func (l Ledger) advancePublication(ctx context.Context, p ReadinessProof) error {
	const read = iam.ActionDevOpsRoutePublicationRead
	const write = iam.ActionDevOpsRoutePublicationWrite
	if l.SalesClosed || l.Delegations == nil || !l.taskConfigured(p.Claim.Route.Pool, read) {
		return domain.ErrPublicationDenied
	}
	o, err := l.Publications.PendingPublication(ctx, p)
	if err != nil {
		return err
	}
	if o.Readiness.Challenge != p.Challenge || !o.Valid(time.Now()) {
		return ErrStale
	}
	check := func(a iam.Action, stage string) (iam.AuthorizationDecision, error) {
		b, key := o.decision(a, stage)
		d, e := l.Delegations.AuthorizeTask(ctx, b, a, key)
		if e != nil {
			return d, e
		}
		if !acceptsTaskDecision(b, a, key, d, time.Now()) {
			return d, domain.ErrPublicationDenied
		}
		return d, nil
	}
	if _, err = check(read, "dispatch"); err != nil {
		return err
	}
	q := o.Request
	if o.Writer.ID != "" {
		_, err = check(write, "dispatch")
		if err != nil && q.Intent == nil {
			return err
		}
		q.Write = err == nil && q.Intent != nil
	}
	if ctx.Err() != nil || !o.Valid(time.Now()) {
		return ErrStale
	}
	result, err := l.Publisher.ExchangePublication(ctx, q)
	if err != nil {
		return err
	}
	action := read
	if q.Intent == nil {
		if _, err = check(read, "commit"); err != nil {
			return err
		}
		action = write
	}
	d, err := check(action, "commit")
	if err != nil {
		return err
	}
	if !o.Accepts(result, d, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return l.Publications.CommitPublication(ctx, o, result, d)
}
