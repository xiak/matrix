package runadmission

import (
	"context"
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

type MergeRequestReader interface {
	LookupRepositories(context.Context, devops.SourceConnection, domain.RepositoryLookup) (domain.RepositoryObservation, time.Time, error)
}

// SyncGitLabMR is an operator command. It accepts only a bound repository and
// an IID. Neither commits nor the remote host can be supplied by the caller.
func (u *Usecase) SyncGitLabMR(ctx context.Context, reader MergeRequestReader, tenant devops.TenantID, project, source, repo devops.ResourceID, iid uint64) (Result, error) {
	scope := devops.ResourceScope{TenantID: tenant}
	if u == nil || ctx == nil || reader == nil || devops.ValidateResourceScope(scope) != nil || devops.ValidateID("projectId", string(project)) != nil ||
		devops.ValidateID("sourceConnectionId", string(source)) != nil || !devops.RepositoryMatchesSource(devops.GitLabAdapterID, devops.RepositoryBindingSpec{ExternalRepositoryID: repo}) || iid == 0 || iid > devops.MaximumContractInteger {
		return Result{}, ErrInvalidArgument
	}
	if u.config.SalesClosed {
		return Result{}, ErrPreconditionFailed
	}
	var c devops.SourceConnection
	var b devops.RepositoryBinding
	err := u.repository.WithinAdmissionTransaction(ctx, tenant, func(ctx context.Context, tx Transaction) error {
		var err error
		c, b, err = loadGitLab(ctx, tx, scope, project, source, repo)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	// Wait outside the serializable admission transaction. On return the
	// connection version and exact binding are checked again inside it.
	spec := b.Spec
	q := domain.RepositoryLookup{Confirm: &spec, MergeRequest: iid}
	obs, _, err := reader.LookupRepositories(ctx, c, q)
	if err != nil {
		return Result{}, err
	}
	if spec != b.Spec || !obs.Valid(source, q) || obs.Status != domain.SourceReadable || obs.Change == nil {
		return Result{}, ErrPreconditionFailed
	}
	// Exclude observation clocks, credentials and lease versions. The same
	// two tips for the same binding must map back to one immutable event.
	canonical, err := json.Marshal(struct {
		Protocol         string
		Project, Binding devops.ResourceID
		BindingDigest    string
		Change           devops.ChangeIdentity
	}{"gitlab-mr-v1", project, b.Metadata.ID, b.ContentDigest, *obs.Change})
	if err != nil {
		return Result{}, err
	}
	id, digest := domain.DeliveryFingerprint(canonical)
	return u.admit(ctx, Command{
		RequestID: id, CorrelationID: id,
		Change: domain.NormalizedChange{Scope: scope, SourceConnectionID: source, VerifiedSourceConnectionVersion: c.Metadata.ResourceVersion,
			ExternalRepositoryID: repo, TrustedBaseBranch: spec.TrustedDefaultBranch, DeliveryID: id, CanonicalPayloadDigest: digest, Change: *obs.Change},
	}, &b)
}

func loadGitLab(ctx context.Context, tx Transaction, scope devops.ResourceScope, project, source, repo devops.ResourceID) (c devops.SourceConnection, b devops.RepositoryBinding, err error) {
	var found bool

	c, found, err = tx.LoadSourceConnection(ctx, source)
	if err != nil || !found {
		return c, b, missing(err)
	}
	if c.Metadata.Scope != scope || c.Metadata.ID != source || c.Spec.AdapterID != devops.GitLabAdapterID || c.Spec.GitLabAccess == devops.GitLabPaused ||
		devops.ValidateSourceConnection(c) != nil || c.Status.Health != devops.SourceConnectionReady {
		return c, b, ErrPreconditionFailed
	}
	b, found, err = tx.LoadRepositoryBindingForSource(ctx, source, repo)
	if err != nil || !found {
		return c, b, missing(err)
	}
	if devops.ValidateRepositoryBinding(b) != nil || b.Metadata.Scope != scope || b.ProjectID != project || b.Spec.SourceConnectionID != source || b.Spec.ExternalRepositoryID != repo || b.Status.Health != devops.RepositoryBindingReady {
		return c, b, ErrPreconditionFailed
	}
	return c, b, nil
}

// PollGitLabWorkflow samples one authorized branch and drains durable
// completions, even when the MR has closed. A new head does not complete an
// older run. Only newly committed transitions are returned.
func (u *Usecase) PollGitLabWorkflow(ctx context.Context, reader MergeRequestReader, w WorkflowSubscription) ([]domain.WorkflowInstance, error) {
	if u == nil || ctx == nil || reader == nil || !w.Valid() || !devops.RepositoryMatchesSource(devops.GitLabAdapterID, devops.RepositoryBindingSpec{ExternalRepositoryID: w.Repository}) {
		return nil, ErrInvalidArgument
	}
	obs, observeErr := u.observeBranch(ctx, reader, w)
	var updates []domain.WorkflowInstance
	for range MaximumQueuedRuns {
		i, changed, err := u.consumeResult(ctx, w, obs)
		if err != nil {
			return updates, err
		}
		if !changed {
			break
		}
		updates = append(updates, i)
	}
	if observeErr != nil || obs == nil || obs.fact.Change.Number == 0 {
		return updates, observeErr
	}
	i, changed, err := u.acceptChange(ctx, w, *obs)
	if err != nil {
		return updates, err
	}
	if changed {
		updates = append(updates, i)
	}
	return updates, nil
}

func (u *Usecase) observeBranch(ctx context.Context, reader MergeRequestReader, w WorkflowSubscription) (*changeObservation, error) {
	if u.config.SalesClosed {
		return nil, ErrPreconditionFailed
	}
	var c devops.SourceConnection
	var b devops.RepositoryBinding
	scope := devops.ResourceScope{TenantID: w.Tenant}
	err := u.workflowTx(ctx, w.Tenant, func(t WorkflowTransaction, _ time.Time) error {
		d, ok, err := t.ActiveWorkflow(ctx, w.Project, w.Workflow)
		if err != nil || !ok || d.Digest != w.Digest {
			return missing(err)
		}
		c, b, err = loadGitLab(ctx, t, scope, w.Project, w.Source, w.Repository)
		return err
	})
	if err != nil {
		return nil, err
	}
	spec := b.Spec
	q := domain.RepositoryLookup{Confirm: &spec, SourceBranch: w.Branch}
	if !q.Valid(w.Source) {
		return nil, ErrInvalidArgument
	}
	obs, _, err := reader.LookupRepositories(ctx, c, q)
	if err != nil {
		return nil, err
	}
	if spec != b.Spec || !obs.Valid(w.Source, q) || obs.Status != domain.SourceReadable {
		return nil, ErrPreconditionFailed
	}
	if obs.Change == nil {
		return &changeObservation{}, nil
	}
	return &changeObservation{version: c.Metadata.ResourceVersion, fact: domain.WorkflowChange{
		Scope: scope, Project: w.Project, Source: w.Source, Repository: w.Repository, Binding: b.Metadata.ID,
		BindingDigest: b.ContentDigest, Branch: w.Branch, Target: spec.TrustedDefaultBranch, Change: *obs.Change}}, nil
}
