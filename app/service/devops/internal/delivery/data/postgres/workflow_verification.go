package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runcontrol"
)

func (t mainlineTx) WorkflowVerification(ctx context.Context, r domain.Requirement, item, entry uint64, key string) (mainline.VerificationRecord, error) {
	var record mainline.VerificationRecord
	var original, child, basis []byte
	if item < 1 || item > uint64(len(r.Changes)) || r.Scope.TenantID != t.auth.TenantID || string(r.Project) != t.auth.Resource.ID {
		return record, domain.ErrPublicationDenied
	}
	link := r.Changes[item-1]
	// An acknowledged key wins over the latest entry, including after a new
	// revision. A mismatched item or revision must never return a sibling.
	err := t.tx.QueryRow(ctx, `
  SELECT src.document,NOT EXISTS(
    SELECT FROM delivery.requirement_revisions rr WHERE rr.tenant_id=$1 AND rr.project_id=$2 AND rr.requirement_id=$3 AND rr.version>$4
   ),coalesce(prior.request_digest,''),coalesce(v.entry,0),coalesce(v.operation_id,''),coalesce(v.basis_digest,''),v.basis,c.document
    FROM delivery.pipeline_runs src
    LEFT JOIN delivery.workflow_verifications prior ON prior.tenant_id=$1 AND prior.project_id=$2
        AND prior.requirement_id=$3 AND prior.actor_id=$8 AND prior.key_digest=$9
    LEFT JOIN LATERAL (
       SELECT w.* FROM delivery.workflow_verifications w
        WHERE w.tenant_id=$1 AND w.project_id=$2 AND w.requirement_id=$3 AND w.requirement_version=$4 AND w.item_ordinal=$5
          AND (prior.operation_id IS NULL OR w.operation_id=prior.operation_id)
          AND ($6::bigint=0 OR w.entry=$6)
        ORDER BY w.entry DESC LIMIT 1
    ) v ON true
    LEFT JOIN delivery.pipeline_runs c ON c.tenant_id=v.tenant_id AND c.project_id=v.project_id
         AND c.id=v.run_id AND c.replay_command_id=v.operation_id AND c.replay_of_run_id=src.id
    WHERE src.tenant_id=$1 AND src.project_id=$2 AND src.id=$7`,
		t.auth.TenantID, r.Project, r.ID, r.Version, item, entry, link.Run, t.auth.Subject.ID, key).Scan(&original, &record.Current, &record.PriorRequest, &record.Receipt.Entry, &record.Receipt.Operation, &record.Receipt.Basis, &basis, &child)
	if errors.Is(err, pgx.ErrNoRows) {
		return record, domain.ErrRequirementMissing
	}
	if err != nil {
		return record, err
	}
	if record.Source, err = decodePipelineRun(original); err != nil {
		return record, err
	}
	if record.Receipt.Entry == 0 {
		return record, nil
	}
	record.Receipt.Scope, record.Receipt.Project, record.Receipt.Requirement = r.Scope, r.Project, r.ID
	record.Receipt.Version, record.Receipt.Item = r.Version, item
	var frozen domain.VerificationBasis
	expected, err := r.Verification(item, record.Source, false)
	if err != nil || decodeDocument("VerificationBasis", basis, &frozen) != nil || frozen != expected.VerificationBasis || record.Receipt.Basis != expected.Basis {
		return record, domain.ErrRequirementConflict
	}
	record.Child, err = decodePipelineRun(child)
	return record, err
}

func (t mainlineTx) StartWorkflowVerification(ctx context.Context, s mainline.VerificationStart) (domain.WorkflowReceipt, error) {
	var empty domain.WorkflowReceipt
	if s.Replay.TenantID != t.auth.TenantID || s.Replay.Subject != t.auth.Subject || string(s.Source.ProjectID) != t.auth.Resource.ID {
		return empty, domain.ErrPublicationDenied
	}
	control := runControlTransaction{configurationTransaction{tx: t.tx, tenantID: t.auth.TenantID}}
	source, at, found, err := control.LockPipelineRunForReplay(ctx, s.Source.ID, s.Source.Status.ResourceVersion)
	if err != nil {
		return empty, err
	}
	if !found || source.InputDigest != s.Source.InputDigest || source.Replay != nil {
		return empty, mainline.ErrStale
	}
	sub, err := runcontrol.PrepareReplay(s.Replay, source, at, s.Fingerprint, s.RequestDigest)
	if err != nil {
		return empty, err
	}
	receipt := s.Receipt
	receipt.Operation = sub.Operation.ID
	_, err = t.tx.Exec(ctx, `SELECT delivery.commit_workflow_verification($1,$2,$3,$4,$5,$6,$7)`, source.Status.ResourceVersion, sub.Result, sub.Operation, sub.AuditEvent, receipt, s.Basis, s.Decisions)
	if errors.Is(mapRunControlTransactionError(err), runcontrol.ErrQueueCapacityExceeded) {
		return empty, runcontrol.ErrQueueCapacityExceeded
	}
	if err != nil {
		return empty, err
	}
	return receipt, nil
}
