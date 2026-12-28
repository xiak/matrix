package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	iam "github.com/xiak/matrix/api/iam/v1"
	paas "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Order and observation are appended with the signed transition. No active
// role, token or mutable worker state is needed to recover the original key.
type effectRecord struct {
	Order          mainline.HostingOrder     `json:"order"`
	Reader         iam.WorkloadRoleBindingID `json:"reader"`
	Probe          paas.DeliveryProbe        `json:"probe"`
	Observation    paas.DeliveryProof        `json:"observation"`
	ReadDecision   string                    `json:"readDecision"`
	Lookup         *paas.DeliveryProbe       `json:"lookup,omitempty"`
	LookupDecision string                    `json:"lookupDecision,omitempty"`
	Operation      *paas.DeliveryReceipt     `json:"operation,omitempty"`
}

func (t mainlineTx) effectHead(ctx context.Context, d domain.Delivery) (domain.Delivery, *domain.SignedTransition, mainline.HostingOrder, error) {
	var empty mainline.HostingOrder
	var current domain.Delivery
	var s domain.SignedTransition
	var frozen effectRecord
	var state, receipt, raw []byte
	err := t.tx.QueryRow(ctx, `SELECT h.document,h.receipt,h.hosting_evidence
 FROM delivery.mainline_history h
 WHERE h.tenant_id=$1 AND h.pipeline_id=$2 AND h.revision_digest=$3
 AND h.hosting_evidence IS NOT NULL AND h.phase IN ('DEPLOYING','ROLLING_BACK')
 AND NOT EXISTS (SELECT FROM delivery.mainline_history n WHERE n.tenant_id=h.tenant_id AND n.pipeline_id=h.pipeline_id AND n.run_id=h.run_id AND n.version>h.version)
 ORDER BY h.recorded_at,h.run_id LIMIT 1`, t.auth.TenantID, t.auth.Resource.ID, d.Candidate.Revision).Scan(&state, &receipt, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, nil, empty, nil
	}
	if err != nil {
		return d, nil, empty, err
	}
	if decodeDocument("pending handoff", state, &current) != nil || decodeDocument("handoff receipt", receipt, &s) != nil ||
		decodeDocument("hosting intent", raw, &frozen) != nil || s.Change.HostingIntent != frozen.Order.Digest() || s.Change.Handoff != current.Handoff ||
		s.Change.Expected+1 != current.Version || s.Change.Phase != current.Phase || current.Candidate.RunID != s.Change.RunID {
		return d, nil, empty, domain.ErrPublicationDenied
	}
	return current, &s, frozen.Order, nil
}

func (t mainlineTx) rollbackGate(ctx context.Context, d domain.Delivery, e domain.Enrollment) (string, error) {
	var raw []byte
	var decision, release string
	err := t.tx.QueryRow(ctx, `SELECT document,decision_id,coalesce(release_decision_id,'') FROM delivery.rollback_requests
 WHERE tenant_id=$1 AND pipeline_id=$2 AND run_id=$3 AND revision_digest=$4`, t.auth.TenantID, t.auth.Resource.ID, d.Candidate.RunID, d.Candidate.Revision).Scan(&raw, &decision, &release)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", mainline.ErrNoEffect
	}
	if err != nil {
		return "", err
	}
	var v domain.RollbackRequest
	if decodeDocument("confirmed rollback", raw, &v) != nil || !v.Matches(e, d) || decision == "" {
		return "", domain.ErrPublicationDenied
	}
	_, enforced, err := t.RollbackAuthority(ctx, e.Destination.PipelineID)
	if err != nil {
		return "", err
	}
	if enforced && release == "" {
		return "", mainline.ErrNoEffect
	}
	data, _ := json.Marshal([]any{"matrix.devops.rollback-gate.v1", v, decision, release})
	return domain.ContentDigest(data), nil
}

func liveEffect(ctx context.Context, tx pgx.Tx, p mainline.ReadinessProof, installation string) (mainline.EffectOffer, domain.Delivery, mainlineTx, error) {
	grants, head, t, err := liveRouteTask(ctx, tx, p)
	var o mainline.EffectOffer
	if err != nil {
		return o, head, t, err
	}
	d, start, frozen, err := t.effectHead(ctx, head)
	if err != nil {
		return o, head, t, err
	}
	if d.Artifact == nil {
		return o, d, t, mainline.ErrNoEffect
	}
	action := iam.ActionDevOpsRouteHostingRelease
	switch d.Phase {
	case domain.RollingBack, domain.Deployed, domain.DeployFailed:
		action = iam.ActionDevOpsRouteHostingRollback
	case domain.Deploying, domain.Published:
	default:
		return o, d, t, mainline.ErrNoEffect
	}
	if start == nil && (d.Phase == domain.Deploying || d.Phase == domain.RollingBack) {
		return o, d, t, mainline.ErrNoEffect
	}
	r := p.Claim.Route
	a := r.Assignment
	o.Readiness = p
	q := &o.Request
	q.Challenge, q.Proof, q.PoolVersion, q.Candidate, q.Started = p.Challenge, p.Report, p.Claim.PoolVersion, d.Candidate, start
	var reader, permit, pub, prior []byte
	var confirmed time.Time
	err = tx.QueryRow(ctx, `SELECT x.hosting_binding,x.hosting_target,x.`+effectColumn(action)+`,h.receipt,v.confirmed_at,prev.receipt
 FROM delivery.delivery_executors x
 JOIN delivery.artifact_versions v ON v.tenant_id=x.tenant_id
 JOIN delivery.mainline_history h ON (h.tenant_id,h.pipeline_id,h.run_id,h.version)=(v.tenant_id,v.pipeline_id,v.run_id,v.version)
 LEFT JOIN delivery.mainline_history prev ON (prev.tenant_id,prev.pipeline_id,prev.run_id,prev.version)=(v.tenant_id,v.pipeline_id,v.run_id,v.version+2)
 WHERE x.tenant_id=$1 AND x.id=$2 AND v.pipeline_id=$3 AND v.run_id=$4 AND v.id=$5 AND v.document=$6
 AND h.phase='PUBLISHED' AND x.hosting_target IS NOT NULL`, r.Pool.Tenant, a.Command.ExecutorID, a.Pipeline, d.Candidate.RunID, d.Artifact.ID, d.Artifact).Scan(&reader, &o.ReadTarget, &permit, &pub, &confirmed, &prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, d, t, mainline.ErrNoEffect
	}
	if err != nil {
		return o, d, t, err
	}
	if decodeDocument("observation grant", reader, &o.Reader) != nil || decodeDocument("publication", pub, &q.Publication) != nil ||
		q.Publication.Change.Artifact == nil || *q.Publication.Change.Artifact != *d.Artifact {
		return o, d, t, domain.ErrPublicationDenied
	}
	// Human-session publications can only be continued by the existing
	// human path, even if the same key later signs background work.
	if q.Publication.Change.Task == "" {
		return o, d, t, mainline.ErrNoEffect
	}
	base := d
	base.Handoff = domain.Handoff{}
	base.Phase = domain.Published
	base.Version = q.Publication.Change.Expected + 1
	priorSignature := ""
	if action == iam.ActionDevOpsRouteHostingRollback {
		q.Deployment = &domain.SignedTransition{}
		if decodeDocument("original deployment", prior, q.Deployment) != nil || q.Deployment.Change.HostingIntent == "" {
			return o, d, t, mainline.ErrNoEffect
		}
		priorSignature = q.Deployment.Signature
		base.Version += 2
		base.Phase, base.Handoff = q.Deployment.Change.Phase, q.Deployment.Change.Handoff
	}
	var active mainline.HostingPermit
	if len(permit) > 0 && decodeDocument("write grant", permit, &active) != nil {
		return o, d, t, domain.ErrPublicationDenied
	}
	eligible := head.Candidate == d.Candidate && active.Scope != nil && active.Valid(r, action, grants.now)
	if start == nil && (!eligible || base.Version != d.Version || base.Handoff != d.Handoff || base.Phase != d.Phase) {
		return o, d, t, mainline.ErrNoEffect
	}
	if eligible {
		var gate string
		if action == iam.ActionDevOpsRouteHostingRollback {
			gate, err = t.rollbackGate(ctx, base, a.Enrollment)
		} else {
			gate, err = mainline.DeploymentGate(ctx, t, r, base, active, confirmed, grants.now)
		}
		if err != nil && !errors.Is(err, mainline.ErrNoEffect) {
			return o, d, t, err
		}
		if err == nil {
			candidate := mainline.HostingOrder{Installation: installation, Route: p.Challenge.Workload, Assignment: a.Version, Action: action, Permit: active, Gate: gate, Publication: q.Publication.Signature, Prior: priorSignature}
			if start == nil {
				frozen = candidate
			}
			o.CanApply = candidate.Digest() == frozen.Digest()
		}
	}
	if start == nil && !o.CanApply {
		return o, d, t, mainline.ErrNoEffect
	}
	o.Order = frozen
	if frozen.Installation != installation || frozen.Action != action || !o.Valid(grants.now) {
		return o, d, t, mainline.ErrNoEffect
	}
	return o, d, t, nil
}
func (db *ControlPlaneRepository) PendingEffect(ctx context.Context, p mainline.ReadinessProof, installation string) (mainline.EffectOffer, error) {
	var o mainline.EffectOffer
	err := db.withinTenantTransaction(ctx, p.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		var err error
		o, _, _, err = liveEffect(ctx, tx, p, installation)
		return err
	})
	return o, err
}
func (db *ControlPlaneRepository) ConfirmEffect(ctx context.Context, o mainline.EffectOffer, d iam.AuthorizationDecision) error {
	if !o.AllowsDispatch(d, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, o.Readiness.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		current, _, _, err := liveEffect(ctx, tx, o.Readiness, o.Order.Installation)
		if err != nil {
			return err
		}
		if current.Order.Digest() != o.Order.Digest() || !current.AllowsDispatch(d, time.Now()) {
			return mainline.ErrStale
		}
		return nil
	})
}
func (db *ControlPlaneRepository) CommitEffect(ctx context.Context, o mainline.EffectOffer, e mainline.EffectEvidence) error {
	if !o.Accepts(e, time.Now()) {
		return domain.ErrPublicationDenied
	}
	return db.withinTenantTransaction(ctx, o.Readiness.Claim.Route.Pool.Tenant, func(tx pgx.Tx) error {
		current, d, t, err := liveEffect(ctx, tx, o.Readiness, o.Order.Installation)
		if err != nil {
			return err
		}
		var now time.Time
		if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if current.Order.Digest() != o.Order.Digest() || !current.Accepts(e, now) {
			return mainline.ErrStale
		}
		next, err := d.Advance(current.Request.Challenge.Assignment.Enrollment, e.Signed.Change, now)
		if err != nil {
			return err
		}
		t.auth.DecisionID, t.auth.RequestID = string(e.Commit.ID), e.Commit.RequestID
		record := effectRecord{Order: current.Order, Reader: current.Reader.ID, Probe: current.EvidenceProbe(), Observation: e.Probe, ReadDecision: string(e.Read.ID)}
		if current.Request.Started != nil {
			lookup := current.LookupProbe()
			record.Lookup = &lookup
			record.LookupDecision = string(e.Lookup.ID)
			record.Operation = &e.Operation
		}
		return t.appendHistory(ctx, next, e.Signed, &record)
	})
}
