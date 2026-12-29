package mainline

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// The immutable source and the selected attempt are read in one snapshot.
// Idempotency is scoped to the requirement and actor, across revisions/items.
type VerificationRecord struct {
	Source       devops.PipelineRun
	Current      bool
	Receipt      domain.WorkflowReceipt
	Child        devops.PipelineRun
	PriorRequest string
}

type VerificationStart struct {
	Receipt                    domain.WorkflowReceipt
	Basis                      domain.VerificationBasis
	Source                     devops.PipelineRun
	Decisions                  []string
	Replay                     port.Authorization
	Fingerprint, RequestDigest string
}

type VerificationQuery struct {
	Requirement          string
	Version, Item, Entry uint64
}

func (q VerificationQuery) valid() bool {
	return domain.ValidRequirementID(q.Requirement) && q.Version > 0 && q.Version <= devops.MaximumContractInteger && q.Item > 0 && q.Item <= 8 && q.Entry <= devops.MaximumContractInteger
}

func (l Ledger) verification(ctx context.Context, project devops.ResourceID, q VerificationQuery, a port.Authorization, authorize ProjectAuthorization, fingerprint string) (domain.WorkflowVerification, VerificationRecord, integrationDecisions, error) {
	var out domain.WorkflowVerification
	var record VerificationRecord
	var ids integrationDecisions
	var inputs []domain.IntegrationInput
	if !q.valid() {
		return out, record, nil, domain.ErrInvalidRequirement
	}
	access, err := requirementAccess(a, project, authorize)
	if err != nil {
		return out, record, nil, err
	}
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		saved, e := tx.Requirement(ctx, q.Requirement, q.Version, "")
		if e != nil {
			return e
		}
		r := saved.Item
		if r.Scope.TenantID != a.TenantID || r.Project != project || r.ID != q.Requirement {
			return domain.ErrPublicationDenied
		}
		if r.Version != q.Version || q.Item > uint64(len(r.Changes)) {
			return domain.ErrRequirementMissing
		}
		link := r.Changes[q.Item-1]
		inputs, e = tx.IntegrationInputs(ctx, []domain.RequirementChange{link})
		if e != nil {
			return e
		}
		if len(inputs) != 1 || inputs[0].Change != link {
			return domain.ErrRequirementConflict
		}
		record, e = tx.WorkflowVerification(ctx, r, q.Item, q.Entry, fingerprint)
		if e != nil {
			return e
		}
		if record.Source.Input.RepositoryBindingID != inputs[0].Binding {
			return domain.ErrRequirementConflict
		}
		out, e = r.Verification(q.Item, record.Source, q.Entry == 0 && record.Current && inputs[0].Ready && inputs[0].Current)
		return e
	})
	if err != nil {
		return out, record, nil, err
	}
	if err = ids.check(a, access, project, authorize, inputs, nil, false); err != nil {
		return out, record, nil, err
	}
	return out, record, ids, nil
}

func (l Ledger) WorkflowVerification(ctx context.Context, project devops.ResourceID, q VerificationQuery, a port.Authorization, authorize ProjectAuthorization) (domain.WorkflowVerification, error) {
	var empty domain.WorkflowVerification
	out, record, ids, err := l.verification(ctx, project, q, a, authorize, "")
	if err != nil {
		return empty, err
	}
	if record.Receipt.Entry == 0 {
		if q.Entry != 0 {
			return empty, domain.ErrRequirementMissing
		}
		return out, nil
	}
	if q.Entry != 0 && record.Receipt.Entry != q.Entry {
		return empty, ErrStale
	}
	if err = out.ObserveChild(record.Receipt, record.Child); err != nil {
		return empty, err
	}
	child, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, out.Child.Run)
	if err != nil {
		return empty, err
	}
	if err = distinctDecisions(append(ids, child.DecisionID)); err != nil {
		return empty, err
	}
	return out, nil
}

func (l Ledger) StartWorkflowVerification(ctx context.Context, project devops.ResourceID, id string, a port.Authorization, authorize ProjectAuthorization, c domain.WorkflowVerificationCommand, key string) (domain.WorkflowReceipt, error) {
	var empty domain.WorkflowReceipt
	if !c.Valid() || key == "" {
		return empty, domain.ErrInvalidRequirement
	}
	if l.SalesClosed {
		return empty, domain.ErrPublicationDenied
	}
	identity, _ := json.Marshal([]any{"requirement-verification/v1", a.TenantID, a.Subject, project, id, key})
	body, _ := json.Marshal(c)
	fingerprint, request := domain.ContentDigest(identity), domain.ContentDigest(body)
	out, record, ids, err := l.verification(ctx, project, VerificationQuery{id, c.Version, c.Item, 0}, a, authorize, fingerprint)
	if err != nil {
		return empty, err
	}
	test, err := authorize.require(a, iam.ActionDevOpsIntegrationTest, iam.ResourceDevOpsProject, project)
	if err != nil {
		return empty, err
	}
	replay, err := authorize.require(a, iam.ActionDevOpsRunReplay, iam.ResourcePipelineRun, out.Run)
	if err != nil {
		return empty, err
	}
	ids = append(ids, test.DecisionID, replay.DecisionID)
	if err = distinctDecisions(ids); err != nil {
		return empty, err
	}
	if c.Basis != out.Basis {
		return empty, ErrStale
	}
	if record.PriorRequest != "" {
		if record.PriorRequest != request || record.Receipt.Entry != *c.Expected+1 || out.ObserveChild(record.Receipt, record.Child) != nil {
			return empty, ErrStale
		}
		return record.Receipt, nil
	}
	if record.Receipt.Entry > 0 {
		if err = out.ObserveChild(record.Receipt, record.Child); err != nil {
			return empty, err
		}
	}
	if !out.Eligible || out.Entry != *c.Expected {
		return empty, ErrStale
	}
	out.Entry++
	out.Operation = ""
	start := VerificationStart{Receipt: out.WorkflowReceipt, Basis: out.VerificationBasis, Source: record.Source, Decisions: ids, Replay: replay, Fingerprint: fingerprint, RequestDigest: request}
	var receipt domain.WorkflowReceipt
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		saved, e := tx.StartWorkflowVerification(ctx, start)
		if e != nil {
			return e
		}
		expected := start.Receipt
		expected.Operation = saved.Operation
		if saved.Operation == "" || saved != expected {
			return ErrStale
		}
		receipt = saved
		return nil
	})
	if err != nil {
		return empty, err
	}
	return receipt, nil
}
