package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/buildexecution"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// Only the facts of this exact, freshly re-authorized release may be read.
// An idempotent retry reads its own attempt, even if a later one exists.
func (t mainlineTx) JointCheck(ctx context.Context, r domain.ReleaseIntegration, plan *domain.JointPlan, key string, ids []string) (*domain.JointCheck, error) {
	basis := r.JointDigest()
	if r.Scope.TenantID != t.auth.TenantID || string(r.Project) != t.auth.Resource.ID || basis == "" ||
		(r.Status != "READY" && (plan != nil || key != "")) {
		return nil, domain.ErrPublicationDenied
	}
	if plan != nil {
		if !plan.Valid() || plan.Scope != r.Scope || plan.Project != r.Project || plan.Digest != r.Digest || plan.Release != r.Release || key == "" {
			return nil, domain.ErrPublicationDenied
		}
		_, err := t.tx.Exec(ctx, `INSERT INTO delivery.joint_checks
            (tenant_id,project_id,release_name,digest,attempt,actor_id,request_id,decision_ids,key_digest,input_digest,execution_id,plan)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 WHERE NOT EXISTS(
                SELECT FROM delivery.joint_checks WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND actor_id=$6 AND key_digest=$9
            )`, r.Scope.TenantID, r.Project, r.Release, r.Digest, plan.Attempt, t.auth.Subject.ID, t.auth.RequestID, ids, key, plan.InputDigest(), plan.ExecutionID(), plan)
		if err != nil {
			return nil, err
		}
	}
	var out domain.JointCheck
	var ended *time.Time
	var input string
	err := t.tx.QueryRow(ctx, `SELECT plan#>>'{sources,0,runId}',digest,attempt,
        CASE WHEN completed_at IS NULL AND deadline_at<=transaction_timestamp() THEN 'UNAVAILABLE' ELSE status END,
        requested_at,coalesce(completed_at,CASE WHEN deadline_at<=transaction_timestamp() THEN deadline_at END),
        coalesce(submission->>'sourceArchiveDigest',''),coalesce(receipt->>'contentDigest',''),
        coalesce(receipt#>>'{steps,0,conclusion}',''),coalesce(receipt#>>'{steps,1,conclusion}',''),input_digest
        FROM delivery.joint_checks WHERE tenant_id=$1 AND project_id=$2 AND release_name=$3 AND digest=$4
        AND ($5='' OR (actor_id=$6 AND key_digest=$5)) ORDER BY attempt DESC LIMIT 1`,
		r.Scope.TenantID, r.Project, r.Release, basis, key, t.auth.Subject.ID).Scan(&out.Host, &out.Digest, &out.Attempt, &out.Status, &out.RequestedAt, &ended, &out.Archive, &out.Receipt, &out.Test, &out.Vet, &input)
	if errors.Is(err, pgx.ErrNoRows) {
		if plan != nil {
			return nil, mainline.ErrStale
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if plan != nil && input != plan.InputDigest() {
		return nil, mainline.ErrStale
	}
	out.RequestedAt = out.RequestedAt.UTC()
	if ended != nil {
		out.CompletedAt = ended.UTC()
	}
	return &out, nil
}

func (r *BuildExecutionRepository) ClaimJoint(ctx context.Context, worker string) (buildexecution.JointClaim, bool, error) {
	var c buildexecution.JointClaim
	c.Worker = worker
	var plan, archives, submission []byte
	err := r.pool.QueryRow(ctx, `SELECT * FROM delivery.claim_joint_check($1)`, worker).Scan(
		&plan, &archives, &c.Nodes, &c.Fence, &c.Started, &submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	c.Started = c.Started.UTC()
	if decodeDocument("joint plan", plan, &c.Plan) != nil || decodeDocument("joint inputs", archives, &c.Archives) != nil {
		return c, false, buildexecution.ErrInvalidCommand
	}
	if len(submission) > 0 {
		c.Request = new(build.Request)
		if decodeDocument("joint dispatch", submission, c.Request) != nil {
			return c, false, buildexecution.ErrInvalidCommand
		}
	}
	return c, true, nil
}

func (r *BuildExecutionRepository) AdvanceJoint(ctx context.Context, c buildexecution.JointClaim, action string, receipt *build.Receipt) error {
	var body any
	var digest string
	if action == "DISPATCH" && c.Request != nil {
		d, err := build.DigestRequest(*c.Request)
		if err != nil {
			return err
		}
		body, digest = c.Request, d
	} else if receipt != nil {
		body = receipt
	}
	var ok bool
	err := r.pool.QueryRow(ctx, `SELECT delivery.advance_joint_check($1,$2,$3,$4,$5,$6,$7)`,
		c.Plan.Scope.TenantID, c.Plan.ExecutionID(), c.Worker, c.Fence, action, body, digest).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return buildexecution.ErrExecutionUncertain
	}
	return nil
}
