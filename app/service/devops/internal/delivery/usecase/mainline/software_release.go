package mainline

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type SoftwareReleaseRecord struct {
	Item                     domain.SoftwareRelease
	AuthorDecision           string
	Decisions                []string
	KeyDigest, RequestDigest string
}
type SoftwareReleaseView struct {
	domain.SoftwareRelease
	Actors []port.ProjectActor `json:"actors,omitempty"`
}
type SoftwareReleasePage struct {
	Scope    devops.ResourceScope            `json:"scope"`
	Project  devops.ResourceID               `json:"projectId"`
	Pipeline devops.ResourceID               `json:"pipelineId"`
	Items    []domain.SoftwareReleaseSummary `json:"items"`
	Next     string                          `json:"nextAfter,omitempty"`
}

func distributionAccess(project, pipeline devops.ResourceID, a port.Authorization, authorize ProjectAuthorization) (port.Authorization, []string, error) {
	if authorize == nil || a.Subject.Kind != devops.SubjectUser || port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) != nil {
		return port.Authorization{}, nil, domain.ErrPublicationDenied
	}
	d, err := authorize.require(a, iam.ActionDevOpsDistributionRead, iam.ResourceDevOpsProject, project)
	if err != nil {
		return port.Authorization{}, nil, err
	}
	p, err := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, pipeline)
	if err != nil {
		return port.Authorization{}, nil, err
	}
	ids := []string{a.DecisionID, d.DecisionID, p.DecisionID}
	return p, ids, distinctDecisions(ids)
}

func releaseCursor(a port.Authorization, pipeline devops.ResourceID, tag string) string {
	scope := strings.Join([]string{"software-release-v1", string(a.TenantID), a.Subject.ID, a.Resource.ID, string(pipeline), tag}, "\x00")
	return tag + "." + strings.TrimPrefix(domain.ContentDigest([]byte(scope)), "sha256:")
}

// The page contains no run details or author directory. Its ordering uses
// creation, so editing or publishing a draft cannot move it between pages.
func (l Ledger) SoftwareReleases(ctx context.Context, project, pipeline devops.ResourceID, a port.Authorization, after string, authorize ProjectAuthorization) (SoftwareReleasePage, error) {
	var empty SoftwareReleasePage
	if _, _, err := distributionAccess(project, pipeline, a, authorize); err != nil {
		return empty, err
	}
	var anchor string
	if after != "" {
		i := strings.LastIndexByte(after, '.')
		if i < 1 || !domain.ValidReleaseTag(after[:i]) || after != releaseCursor(a, pipeline, after[:i]) {
			return empty, domain.ErrInvalidSoftwareRelease
		}
		anchor = after[:i]
	}
	page := SoftwareReleasePage{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Pipeline: pipeline}
	const limit = 20
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		items, err := tx.SoftwareReleases(ctx, pipeline, anchor, limit+1)
		if err != nil {
			return err
		}
		if len(items) > limit {
			items = items[:limit]
			page.Next = releaseCursor(a, pipeline, items[limit-1].Tag)
		}
		page.Items = append([]domain.SoftwareReleaseSummary{}, items...)
		return nil
	})
	if err != nil {
		return empty, err
	}
	return page, nil
}

// No provider writes occur here. The attested publication and its inventory
// are immutable. Authorize and verify them outside the short write transaction,
// then compare the draft and idempotency receipt again in that transaction.
func (l Ledger) SoftwareRelease(ctx context.Context, credential string, project, pipeline devops.ResourceID, tag string, a port.Authorization, c *domain.SoftwareReleaseCommand, key string, authorize ProjectAuthorization) (SoftwareReleaseView, error) {
	var empty SoftwareReleaseView
	if !domain.ValidReleaseTag(tag) {
		return empty, domain.ErrInvalidSoftwareRelease
	}
	read, decisions, err := distributionAccess(project, pipeline, a, authorize)
	if err != nil {
		return empty, err
	}
	var hash, request string
	if c != nil {
		if key == "" || c.Validate() != nil {
			return empty, domain.ErrInvalidSoftwareRelease
		}
		if l.SalesClosed {
			return empty, domain.ErrPublicationDenied
		}
		action := iam.ActionDevOpsDistributionEdit
		if c.Action == "PUBLISH" {
			action = iam.ActionDevOpsDistributionPublish
		}
		op, err := authorize.require(a, action, iam.ResourceDevOpsProject, project)
		if err != nil {
			return empty, err
		}
		decisions = append(decisions, op.DecisionID)
		raw, err := json.Marshal(c)
		if err != nil {
			return empty, domain.ErrInvalidSoftwareRelease
		}
		hash, request = domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
	}
	var rec SoftwareReleaseRecord
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var e error
		rec, e = tx.SoftwareRelease(ctx, pipeline, tag, hash)
		return e
	})
	if err != nil {
		return empty, err
	}
	r := rec.Item
	if r.Project != project || r.Pipeline != pipeline || r.Scope.TenantID != a.TenantID || r.Tag != tag {
		return empty, domain.ErrPublicationDenied
	}
	if rec.KeyDigest != "" && (rec.KeyDigest != hash || rec.RequestDigest != request) {
		return empty, ErrStale
	}
	id := r.Run
	if r.Version == 0 {
		if c == nil {
			return empty, domain.ErrSoftwareReleaseMissing
		}
		if *c.Expected != 0 {
			return empty, ErrStale
		}
		id = c.Run
	}
	run, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, id)
	if err != nil {
		return empty, err
	}
	decisions = append(decisions, run.DecisionID)
	if err = distinctDecisions(decisions); err != nil {
		return empty, err
	}
	var report SupplyChain
	detail, err := l.change(ctx, project, pipeline, id, a, read, run, &report, nil)
	if err != nil {
		return empty, err
	}
	v := *detail.Delivery.Artifact
	if c == nil || rec.KeyDigest != "" {
		if err = r.VerifyArtifact(v, report.InventoryStatus); err != nil {
			return empty, err
		}
	} else {
		err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
			current, err := tx.SoftwareRelease(ctx, pipeline, tag, hash)
			if err != nil {
				return err
			}
			if current.Item != r || current.KeyDigest != "" {
				return ErrStale
			}
			next, err := r.Apply(a.Subject, *c, v, report.InventoryStatus, now)
			if err != nil {
				return err
			}
			rec = SoftwareReleaseRecord{Item: next, AuthorDecision: current.AuthorDecision, Decisions: decisions, KeyDigest: hash, RequestDigest: request}
			if next.Version == 1 {
				rec.AuthorDecision = a.DecisionID
			}
			return tx.SaveSoftwareRelease(ctx, rec)
		})
		if err != nil {
			return empty, err
		}
	}
	out := SoftwareReleaseView{SoftwareRelease: rec.Item}
	if l.Actors != nil && len(rec.Decisions) > 0 {
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		out.Actors = a.ProjectActorNames(ctx, l.Actors, credential, map[string]string{out.Author: rec.AuthorDecision, out.Actor: rec.Decisions[0]}, out.Author, out.Actor)
	}
	return out, nil
}
