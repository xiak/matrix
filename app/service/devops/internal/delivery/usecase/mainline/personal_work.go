package mainline

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

// WorkCandidate is an internal index hint. No permission or delivery state
// is inferred from it. Every displayed item is read again through its owner.
type WorkCandidate struct {
	Project                              devops.ResourceID
	Waiting, Participant, Replays, Tasks bool
}

type PersonalWorkPage struct {
	Scope      devops.ResourceScope `json:"scope"`
	SubjectID  string               `json:"subjectId"`
	ObservedAt time.Time            `json:"observedAt"`
	Items      []ProjectWork        `json:"items"`
	NextAfter  devops.ResourceID    `json:"nextAfter,omitempty"`
}

type ProjectWork struct {
	Tasks   []domain.PersonalTask `json:"tasks,omitempty"`
	Project devops.ResourceID     `json:"projectId"`
	Review  *PendingReview        `json:"review,omitempty"`
	Release *ReleaseProgress      `json:"release,omitempty"`
	Replays []PersonalReplay      `json:"replays"`
}

type PendingReview struct {
	Version uint64    `json:"version"`
	Digest  string    `json:"digest"`
	Expires time.Time `json:"expiresAt"`
	Title   string    `json:"title,omitempty"`
}

type ReleaseProgress struct {
	Version uint64 `json:"version"`
	State   string `json:"state"`
	Title   string `json:"title,omitempty"`
}

type PersonalReplay struct {
	StartedAt time.Time               `json:"startedAt"`
	LatestRun devops.ResourceID       `json:"latestRunId,omitempty"`
	Pipeline  devops.ResourceID       `json:"pipelineId"`
	Run       devops.ResourceID       `json:"runId"`
	Number    uint64                  `json:"changeNumber"`
	State     devops.PipelineRunState `json:"checkState"`
	UpdatedAt time.Time               `json:"updatedAt"`
}

type TaskInbox func(port.Authorization, ProjectAuthorization) ([]domain.PersonalTask, error)

func (l Ledger) PersonalWork(ctx context.Context, a port.Authorization, after devops.ResourceID, authorize ProjectAuthorization, pipelines func() (port.Authorization, error), tasks TaskInbox) (PersonalWorkPage, error) {
	var zero PersonalWorkPage
	if !a.List || a.Subject.Kind != devops.SubjectUser || a.Action != iam.ActionDevOpsProjectRead ||
		a.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: "collection"}) || port.ValidateAuthorization(a) != nil ||
		after != "" && devops.ValidateID("after", string(after)) != nil || authorize == nil || pipelines == nil {
		return zero, domain.ErrPublicationDenied
	}
	page := PersonalWorkPage{Scope: devops.ResourceScope{TenantID: a.TenantID}, SubjectID: a.Subject.ID, Items: []ProjectWork{}}
	// Cache only for the final verification, never as authorization for a new operation.
	type grant struct {
		action iam.Action
		kind   iam.ResourceKind
		id     devops.ResourceID
	}
	grants := make(map[grant]struct{})
	verify := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
		decision, err := authorize(action, kind, id)
		if err != nil {
			return port.Authorization{}, err
		}
		if !sameReader(a, decision) || port.ValidateAuthorizationForRequest(decision, action, kind, id) != nil {
			return port.Authorization{}, port.ErrAuthorizationUnavailable
		}
		return decision, nil
	}
	track := func(out *[]grant) ProjectAuthorization {
		return func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (port.Authorization, error) {
			d, err := verify(action, kind, id)
			if err == nil {
				*out = append(*out, grant{action, kind, id})
			}
			return d, err
		}
	}
	var directory port.Authorization
	var checked, usedDirectory bool
	const batch = 24
	const size = 8
scan:
	for {
		var rows []WorkCandidate
		if err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
			var e error
			rows, e = tx.WorkCandidates(ctx, after, batch)
			page.ObservedAt = now.UTC()
			return e
		}); err != nil {
			return zero, err
		}
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return zero, err
			}
			if row.Project <= after || devops.ValidateID("projectId", string(row.Project)) != nil {
				return zero, errEvidence
			}
			after = row.Project
			viewer, err := verify(iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, row.Project)
			if errors.Is(err, port.ErrPermissionDenied) {
				continue
			}
			if err != nil {
				return zero, err
			}
			item := ProjectWork{Project: row.Project, Replays: []PersonalReplay{}}
			// Track only evidence that survives visibility checks. A denied
			// sibling or an unreturned project must not invalidate this page.
			var releaseGrants []grant
			if row.Waiting || row.Participant {
				if err := l.personalRelease(ctx, viewer, row, &item, track(&releaseGrants)); err != nil && !errors.Is(err, port.ErrPermissionDenied) && !errors.Is(err, domain.ErrPublicationDenied) {
					return zero, err
				}
			}
			if row.Replays {
				if !checked {
					directory, err = pipelines()
					if err != nil && !errors.Is(err, port.ErrPermissionDenied) {
						return zero, err
					}
					if err != nil {
						directory = port.Authorization{}
					} else if !canListChanges(row.Project, viewer, directory) {
						return zero, port.ErrAuthorizationUnavailable
					}
					checked = true
				}
				if directory.List {
					if err := l.personalReplays(ctx, viewer, &item, verify); err != nil {
						return zero, err
					}
				}
			}
			var taskGrants []grant
			if row.Tasks && tasks != nil {
				item.Tasks, err = tasks(viewer, track(&taskGrants))
				if err != nil {
					return zero, err
				}
			}
			if len(item.Tasks) == 0 && len(item.Replays) == 0 && item.Release == nil && item.Review == nil {
				continue
			}
			if len(page.Items) == size {
				page.NextAfter = page.Items[size-1].Project
				break scan
			}
			grants[grant{iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, row.Project}] = struct{}{}
			if item.Review != nil || item.Release != nil {
				for _, g := range releaseGrants {
					grants[g] = struct{}{}
				}
			}
			if len(item.Tasks) > 0 {
				for _, g := range taskGrants {
					grants[g] = struct{}{}
				}
			}
			for _, run := range item.Replays {
				usedDirectory = true
				grants[grant{iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, run.Pipeline}] = struct{}{}
				grants[grant{iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, run.Run}] = struct{}{}
			}
			page.Items = append(page.Items, item)
		}
		if len(rows) < batch {
			break
		}
	}
	if usedDirectory {
		again, err := pipelines()
		if err != nil {
			return zero, err
		}
		if !sameReader(directory, again) || !again.List || again.Action != directory.Action || again.Resource != directory.Resource || port.ValidateAuthorization(again) != nil {
			return zero, port.ErrAuthorizationUnavailable
		}
	}
	for g := range grants {
		if _, err := verify(g.action, g.kind, g.id); err != nil {
			return zero, err
		}
	}
	return page, nil
}

func (l Ledger) personalRelease(ctx context.Context, a port.Authorization, index WorkCandidate, item *ProjectWork, authorize ProjectAuthorization) error {
	if index.Participant {
		flow, err := l.Release(ctx, "", item.Project, a, nil, "", authorize)
		if err != nil {
			return err
		}
		if flow.StartedBy == "" || (a.Subject.ID != flow.Author && a.Subject.ID != flow.ActivatedBy && a.Subject.ID != flow.StartedBy && a.Subject.ID != flow.ApprovedBy) {
			return nil
		}
		release := ReleaseProgress{Version: flow.Version, State: flow.State}
		if flow.Plan != nil {
			release.Title = flow.Plan.Release
		}
		item.Release = &release
	} else if !l.SalesClosed {
		task, err := l.ProjectReview(ctx, item.Project, a, authorize)
		if err != nil {
			return err
		}
		if task.Status == "READY" && task.Flow != nil {
			review := PendingReview{Version: task.Version, Digest: task.Flow.Digest, Expires: task.Flow.Expires}
			if task.Flow.Plan != nil {
				review.Title = task.Flow.Plan.Release
			}
			item.Review = &review
		}
	}
	return nil
}

func (l Ledger) personalReplays(ctx context.Context, a port.Authorization, item *ProjectWork, authorize ProjectAuthorization) error {
	const batch = 24
	// Each call is scoped to one project and one requesting user. A later
	// retry of another source or different inputs cannot resolve this one.
	type replayInput struct {
		source, pipeline, binding devops.ResourceID
		number                    uint64
		head, revision, digest    string
	}
	latest := make(map[replayInput]devops.ResourceID)
	var after ProjectChange
	for {
		var rows []ProjectChange
		if err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			var err error
			rows, err = tx.ChangeRows(ctx, ChangeFilter{OwnReplays: true}, "", after, batch)
			return err
		}); err != nil {
			return err
		}
		for _, row := range rows {
			if row.ReplayOf == "" || row.Number == 0 || row.UpdatedAt.Before(row.StartedAt) || row.CheckState != "FAILED" && row.CheckState != "SUCCEEDED" || row.StartedAt.IsZero() ||
				!after.StartedAt.IsZero() && (row.StartedAt.After(after.StartedAt) || row.StartedAt.Equal(after.StartedAt) && row.RunID >= after.RunID) {
				return errEvidence
			}
			after = row
			read, err := authorize(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, row.PipelineID)
			if errors.Is(err, port.ErrPermissionDenied) {
				continue
			}
			if err != nil {
				return err
			}
			run, err := authorize(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, row.RunID)
			if errors.Is(err, port.ErrPermissionDenied) {
				continue
			}
			if err != nil {
				return err
			}
			if !canReadChange(item.Project, row.PipelineID, row.RunID, a, read, run) {
				return port.ErrAuthorizationUnavailable
			}
			// Rows are newest first. Only visible runs may supersede an alert.
			key := replayInput{row.ReplayOf, row.PipelineID, row.BindingID, row.Number, row.Head, row.Revision, row.InputDigest}
			item.Replays = append(item.Replays, PersonalReplay{
				Pipeline: row.PipelineID, Run: row.RunID, Number: row.Number, State: row.CheckState,
				StartedAt: row.StartedAt, UpdatedAt: row.UpdatedAt, LatestRun: latest[key],
			})
			if latest[key] == "" {
				latest[key] = row.RunID
			}
			if len(item.Replays) == 20 {
				return nil
			}
		}
		if len(rows) < batch {
			return nil
		}
	}
}
