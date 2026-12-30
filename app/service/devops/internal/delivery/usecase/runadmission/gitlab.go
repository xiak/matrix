package runadmission

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
		var found bool
		var err error
		c, found, err = tx.LoadSourceConnection(ctx, source)
		if err != nil || !found {
			return missing(err)
		}
		if c.Metadata.Scope != scope || c.Metadata.ID != source || c.Spec.AdapterID != devops.GitLabAdapterID || c.Spec.GitLabAccess == devops.GitLabPaused ||
			devops.ValidateSourceConnection(c) != nil || c.Status.Health != devops.SourceConnectionReady {
			return ErrPreconditionFailed
		}
		b, found, err = tx.LoadRepositoryBindingForSource(ctx, source, repo)
		if err != nil || !found {
			return missing(err)
		}
		if devops.ValidateRepositoryBinding(b) != nil || b.Metadata.Scope != scope || b.ProjectID != project || b.Spec.SourceConnectionID != source || b.Spec.ExternalRepositoryID != repo || b.Status.Health != devops.RepositoryBindingReady {
			return ErrPreconditionFailed
		}
		return nil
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
	h := sha256.Sum256(canonical)
	digest := fmt.Sprintf("sha256:%x", h)
	h[6] = h[6]&0x0f | 0x50
	h[8] = h[8]&0x3f | 0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	return u.admit(ctx, Command{
		RequestID: id, CorrelationID: id,
		Change: domain.NormalizedChange{Scope: scope, SourceConnectionID: source, VerifiedSourceConnectionVersion: c.Metadata.ResourceVersion,
			ExternalRepositoryID: repo, TrustedBaseBranch: spec.TrustedDefaultBranch, DeliveryID: id, CanonicalPayloadDigest: digest, Change: *obs.Change},
	}, &b)
}
