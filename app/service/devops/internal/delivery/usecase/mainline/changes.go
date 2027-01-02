package mainline

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

const changePageSize = 20

var cursorPattern = regexp.MustCompile("^(pipeline-run-[a-f0-9]{48})[.][a-f0-9]{64}$")

type ChangeFilter struct {
	OwnReplays    bool
	Binding       devops.ResourceID
	Pipeline      devops.ResourceID
	Query         string
	Number        uint64
	BindingDigest string
	Status        devops.PipelineRunState
	After         string
}

func (q ChangeFilter) Valid() bool {
	if q.Number > devops.MaximumContractInteger || q.Number != 0 && (q.Query != "" || q.OwnReplays) ||
		q.BindingDigest != "" && (q.Binding == "" || q.Number == 0 || devops.ValidateDigest("bindingDigest", q.BindingDigest) != nil) ||
		q.Binding != "" && devops.ValidateID("repositoryBindingId", string(q.Binding)) != nil ||
		q.Pipeline != "" && devops.ValidateID("pipelineId", string(q.Pipeline)) != nil ||
		q.Status != "" && !slices.Contains(devops.PipelineRunStates(), q.Status) ||
		q.After != "" && !cursorPattern.MatchString(q.After) ||
		len(q.Query) > 96 || strings.TrimSpace(q.Query) != q.Query {
		return false
	}
	for _, r := range q.Query {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}

// Only immutable source identifiers and the current check are listed.
// A successful check alone is never a deployment receipt.
type ProjectChange struct {
	BindingDigest string                  `json:"-"`
	PipelineID    devops.ResourceID       `json:"pipelineId"`
	BindingID     devops.ResourceID       `json:"repositoryBindingId"`
	InputDigest   string                  `json:"inputDigest"`
	RunID         devops.ResourceID       `json:"runId"`
	Number        uint64                  `json:"changeNumber"`
	Head          string                  `json:"headCommit"`
	Revision      string                  `json:"revisionDigest"`
	CheckState    devops.PipelineRunState `json:"checkState"`
	StartedAt     time.Time               `json:"startedAt"`
	UpdatedAt     time.Time               `json:"updatedAt"`
	ReplayOf      devops.ResourceID       `json:"replayOfRunId,omitempty"`
}

func (q ChangeFilter) matches(row ProjectChange) bool {
	return (q.Binding == "" || row.BindingID == q.Binding) &&
		(q.Number == 0 || row.Number == q.Number) &&
		(q.BindingDigest == "" || row.BindingDigest == q.BindingDigest)
}

type ChangePage struct {
	Number        uint64               `json:"changeNumber,omitempty"`
	BindingDigest string               `json:"bindingDigest,omitempty"`
	Scope         devops.ResourceScope `json:"scope"`
	ProjectID     devops.ResourceID    `json:"projectId"`
	Items         []ProjectChange      `json:"items"`
	NextAfter     string               `json:"nextAfter,omitempty"`
}

type ChangeDetail struct {
	Issue         *domain.CheckIssue     `json:"issue,omitempty"`
	BindingDigest string                 `json:"-"`
	GitLab        *devops.GitLabWeb      `json:"gitLab,omitempty"`
	Scope         devops.ResourceScope   `json:"scope"`
	ProjectID     devops.ResourceID      `json:"projectId"`
	PipelineID    devops.ResourceID      `json:"pipelineId"`
	BindingID     devops.ResourceID      `json:"repositoryBindingId"`
	InputDigest   string                 `json:"inputDigest"`
	Flow          ChangeFlow             `json:"flow"`
	Delivery      *domain.Delivery       `json:"delivery,omitempty"`
	Target        *domain.DeliveryTarget `json:"target,omitempty"`
}

// SupplyChain exposes only the attested input and inventory of one
// authorized publication. Other deployment history and secrets stay private.
type SupplyChain struct {
	Scope           devops.ResourceScope    `json:"scope"`
	ProjectID       devops.ResourceID       `json:"projectId"`
	PipelineID      devops.ResourceID       `json:"pipelineId"`
	RunID           devops.ResourceID       `json:"runId"`
	InputDigest     string                  `json:"inputDigest"`
	ArtifactID      string                  `json:"artifactId"`
	ManifestDigest  string                  `json:"manifestDigest"`
	MergeCommit     string                  `json:"mergeCommit"`
	SourceDigest    string                  `json:"sourceDigest"`
	Toolchain       string                  `json:"toolchain"`
	RevisionDigest  string                  `json:"revisionDigest"`
	SignerDigest    string                  `json:"signerDigest"`
	RecordedAt      time.Time               `json:"recordedAt"`
	CheckState      devops.PipelineRunState `json:"checkState"`
	InventoryStatus string                  `json:"inventoryStatus"`
	Inventory       *domain.GoInventory     `json:"inventory,omitempty"`
}

func sameReader(a, b port.Authorization) bool {
	return a.Subject == b.Subject && a.TenantID == b.TenantID && a.RequestID == b.RequestID &&
		a.CorrelationID == b.CorrelationID && a.TraceParent == b.TraceParent
}

// A cursor detects stale navigation, never grants access. Re-read the
// anchor and re-authorize its pipeline even for a well-formed cursor.
func (q ChangeFilter) cursor(a port.Authorization, row ProjectChange) string {
	binding := strings.Join([]string{"devops-changes-v1", string(a.TenantID), string(a.Subject.Kind), a.Subject.ID,
		a.Resource.ID, string(q.Binding), string(q.Pipeline), q.Query, string(q.Status), string(row.PipelineID), string(row.RunID),
		row.StartedAt.UTC().Format(time.RFC3339Nano), row.InputDigest}, "\x00")
	if q.Number != 0 {
		binding += "\x00" + strconv.FormatUint(q.Number, 10) + "\x00" + q.BindingDigest
	}
	return string(row.RunID) + "." + strings.TrimPrefix(domain.ContentDigest([]byte(binding)), "sha256:")
}

func canListChanges(project devops.ResourceID, a, collection port.Authorization) bool {
	return port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) == nil &&
		collection.List && collection.Resource == (iam.ResourceReference{Kind: iam.ResourcePipeline, ID: "collection"}) &&
		collection.Action == iam.ActionDevOpsPipelineRead && port.ValidateAuthorization(collection) == nil && sameReader(a, collection)
}

func (l Ledger) Changes(ctx context.Context, project devops.ResourceID, a, collection port.Authorization, q ChangeFilter,
	authorize func(devops.ResourceID) (port.Authorization, error)) (ChangePage, error) {
	if !canListChanges(project, a, collection) || !q.Valid() || authorize == nil {
		return ChangePage{}, domain.ErrPublicationDenied
	}
	page := ChangePage{Number: q.Number, BindingDigest: q.BindingDigest, Scope: devops.ResourceScope{TenantID: a.TenantID}, ProjectID: project, Items: []ProjectChange{}}
	permissions := make(map[devops.ResourceID]bool)
	visible := func(id devops.ResourceID) (bool, error) {
		if allow, ok := permissions[id]; ok {
			return allow, nil
		}
		read, err := authorize(id)
		if errors.Is(err, port.ErrPermissionDenied) {
			permissions[id] = false
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !sameReader(a, read) || port.ValidateAuthorizationForRequest(read, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, id) != nil {
			return false, port.ErrAuthorizationUnavailable
		}
		permissions[id] = true
		return true, nil
	}
	var after ProjectChange
	var anchor devops.ResourceID
	if q.After != "" {
		anchor = devops.ResourceID(strings.SplitN(q.After, ".", 2)[0])
	}
	// No network calls inside a DB snapshot. Scan past denied rows without
	// exporting their count, contents or identifiers in the next cursor.
	const batch = 2 * changePageSize
	for {
		var rows []ProjectChange
		err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
			var e error
			rows, e = tx.ChangeRows(ctx, q, anchor, after, batch)
			return e
		})
		if err != nil {
			return ChangePage{}, err
		}
		if anchor != "" {
			if len(rows) != 1 || rows[0].RunID != anchor || !q.matches(rows[0]) || q.cursor(a, rows[0]) != q.After {
				return ChangePage{}, ErrStale
			}
			ok, e := visible(rows[0].PipelineID)
			if e != nil {
				return ChangePage{}, e
			}
			if !ok {
				return ChangePage{}, ErrStale
			}
			after, anchor = rows[0], ""
			continue
		}
		for _, row := range rows {
			if !q.matches(row) ||
				after.RunID != "" && (row.StartedAt.After(after.StartedAt) || row.StartedAt.Equal(after.StartedAt) && row.RunID >= after.RunID) {
				return ChangePage{}, errEvidence
			}
			after = row
			ok, e := visible(row.PipelineID)
			if e != nil {
				return ChangePage{}, e
			}
			if !ok {
				continue
			}
			if len(page.Items) == changePageSize {
				page.NextAfter = q.cursor(a, page.Items[len(page.Items)-1])
				return page, nil
			}
			page.Items = append(page.Items, row)
		}
		if len(rows) < batch {
			return page, nil
		}
	}
}

func canReadChange(project, pipeline, id devops.ResourceID, a, read, run port.Authorization) bool {
	return port.ValidateAuthorizationForRequest(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, project) == nil &&
		port.ValidateAuthorizationForRequest(read, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, pipeline) == nil &&
		port.ValidateAuthorizationForRequest(run, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, id) == nil &&
		devops.ValidatePipelineRunID("runId", id) == nil && sameReader(a, read) && sameReader(a, run)
}

// ChangeTiming reads the check independently of publication and live hosting.
func (l Ledger) ChangeTiming(ctx context.Context, project, pipeline, id devops.ResourceID, a, read, run port.Authorization) (domain.CheckTiming, error) {
	if !canReadChange(project, pipeline, id, a, read, run) {
		return domain.CheckTiming{}, domain.ErrPublicationDenied
	}
	var r devops.PipelineRun
	var revision devops.PipelineRevision
	var tasks []domain.CheckTaskWindow
	err := l.Store.WithinMainline(ctx, read, func(tx Transaction, _ time.Time) error {
		var err error
		r, revision, tasks, err = tx.CheckWindows(ctx, project, id)
		return err
	})
	if err != nil {
		return domain.CheckTiming{}, err
	}
	if r.Scope.TenantID != a.TenantID || r.ProjectID != project || r.PipelineID != pipeline || r.ID != id {
		return domain.CheckTiming{}, domain.ErrPublicationDenied
	}
	return domain.ObserveCheck(r, revision, tasks)
}

// Change reads exactly one run. A revision switch or a newer deployment
// cannot substitute a different enrollment or the latest rollback target.
func (l Ledger) Change(ctx context.Context, project, pipeline, id devops.ResourceID, a, read, run port.Authorization) (ChangeDetail, error) {
	return l.change(ctx, project, pipeline, id, a, read, run, nil, nil)
}

// OriginalChange follows only a verified replay's direct source. Neither a
// change number nor a client-selected run establishes the relationship.
func (l Ledger) OriginalChange(ctx context.Context, project, pipeline, id devops.ResourceID, a, read, run port.Authorization, authorize ProjectAuthorization) (ChangeDetail, error) {
	if !canReadChange(project, pipeline, id, a, read, run) || authorize == nil {
		return ChangeDetail{}, domain.ErrPublicationDenied
	}
	var replay devops.PipelineRun
	err := l.Store.WithinMainline(ctx, read, func(tx Transaction, _ time.Time) error {
		rows, e := tx.FlowEvidence(ctx, []devops.ResourceID{id}, nil)
		if e != nil {
			return e
		}
		if len(rows) != 1 {
			return domain.ErrPublicationDenied
		}
		replay = rows[0].Run
		if replay.Scope.TenantID != a.TenantID || replay.ProjectID != project || replay.PipelineID != pipeline || replay.ID != id ||
			replay.Replay == nil || devops.ValidatePipelineRun(replay) != nil {
			return domain.ErrPublicationDenied
		}
		return nil
	})
	if err != nil {
		return ChangeDetail{}, err
	}
	source := replay.Replay.SourceRunID
	grant, err := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, source)
	if err != nil {
		return ChangeDetail{}, err
	}
	return l.change(ctx, project, pipeline, source, a, read, grant, nil, &replay)
}

func (l Ledger) SupplyChain(ctx context.Context, project, pipeline, id devops.ResourceID, a, read, run port.Authorization) (SupplyChain, error) {
	var result SupplyChain
	_, err := l.change(ctx, project, pipeline, id, a, read, run, &result, nil)
	if err != nil {
		return SupplyChain{}, err
	}
	return result, nil
}

func (l Ledger) change(ctx context.Context, project, pipeline, id devops.ResourceID, a, read, run port.Authorization, report *SupplyChain, replayedBy *devops.PipelineRun) (ChangeDetail, error) {
	if !canReadChange(project, pipeline, id, a, read, run) {
		return ChangeDetail{}, domain.ErrPublicationDenied
	}
	var state Timeline
	var evidence []RunEvidence
	err := l.Store.WithinMainline(ctx, read, func(tx Transaction, now time.Time) error {
		var err error
		evidence, err = tx.FlowEvidence(ctx, nil, []devops.ResourceID{id})
		if err != nil {
			return err
		}
		if len(evidence) != 1 {
			return domain.ErrPublicationDenied
		}
		e := evidence[0]
		r := e.Run
		if r.Scope.TenantID != a.TenantID || r.ProjectID != project || r.PipelineID != pipeline || r.ID != id {
			return domain.ErrPublicationDenied
		}
		if replayedBy != nil && (r.Replay != nil || !domain.DirectReplayOf(r, *replayedBy)) {
			return domain.ErrPublicationDenied
		}
		state = Timeline{ProjectID: project, PipelineID: pipeline, Revision: r.Input.PipelineRevisionDigest}
		if r.Status.State == devops.PipelineRunSucceeded && r.Replay == nil {
			state, err = tx.ChangeSnapshot(ctx, id)
			if err != nil {
				return err
			}
			if state.ProjectID != project || state.PipelineID != pipeline {
				return domain.ErrPublicationDenied
			}
		}
		// Keep current scheduling hints only for a current candidate. A
		// historical receipt carries its own binding, revision and target.
		pos := slices.IndexFunc(state.Deliveries, func(d domain.Delivery) bool { return d.Candidate.RunID == id })
		switch {
		case pos >= 0:
			if pos != len(state.Deliveries)-1 {
				return errEvidence
			}
			state.Deliveries = state.Deliveries[pos : pos+1]
			// Distribution needs the signed artifact, not a decision on
			// whether the current joint deployment may proceed.
			if pos == 0 && report == nil {
				state, err = applyDeploymentGate(ctx, tx, now, state)
				if err != nil {
					return err
				}
			} else {
				state.Executor, state.Rollback = nil, nil
			}
		case len(e.Records) > 0:
			last := e.Records[len(e.Records)-1].Delivery
			enrollment, err := tx.HistoricalEnrollment(ctx, r, last.Candidate)
			if err != nil {
				return err
			}
			state = Timeline{ProjectID: project, PipelineID: pipeline, Revision: r.Input.PipelineRevisionDigest,
				Enrollment: &enrollment, Deliveries: []domain.Delivery{last}}
		default:
			state.Deliveries = nil
		}
		state.Checks = []Check{{RunID: r.ID, Number: r.Input.Change.Number, Head: r.Input.Change.HeadCommit, Phase: r.Status.State, UpdatedAt: r.UpdatedAt}}
		return nil
	})
	if err != nil {
		return ChangeDetail{}, err
	}
	verified, err := state.project(ctx, a.TenantID, evidence)
	if err != nil {
		return ChangeDetail{}, err
	}
	r := evidence[0].Run
	issue, err := domain.InspectCheck(r)
	if err != nil {
		return ChangeDetail{}, errEvidence
	}
	detail := ChangeDetail{Issue: issue, BindingDigest: r.Input.RepositoryBindingDigest, Scope: r.Scope, ProjectID: project, PipelineID: pipeline, BindingID: r.Input.RepositoryBindingID, InputDigest: r.InputDigest, Flow: verified.Flows[0]}
	if len(state.Deliveries) == 1 {
		detail.Delivery = &state.Deliveries[0]
		if state.Enrollment.Target != (domain.DeliveryTarget{}) {
			detail.Target = &state.Enrollment.Target
		}
	}
	if report != nil {
		if detail.Delivery == nil || detail.Delivery.Artifact == nil {
			return ChangeDetail{}, ErrStale
		}
		// project verified all signed steps and compared the artifact ledger.
		// Later deployment or rollback timestamps are not publication times.
		key, err := hex.DecodeString(state.Enrollment.PublicKey)
		if err != nil {
			return ChangeDetail{}, errEvidence
		}
		index := slices.IndexFunc(evidence[0].Records, func(s RecordedTransition) bool { return s.Delivery.Phase == domain.Published })
		if index < 0 {
			return ChangeDetail{}, errEvidence
		}
		published := evidence[0].Records[index]
		v := detail.Delivery.Artifact
		*report = SupplyChain{Scope: r.Scope, ProjectID: project, PipelineID: pipeline, RunID: id, InputDigest: r.InputDigest,
			ArtifactID: v.ID, ManifestDigest: v.ManifestDigest, MergeCommit: v.MergeCommit, SourceDigest: v.SourceDigest,
			Toolchain: v.Toolchain, RevisionDigest: v.Destination.RevisionDigest, SignerDigest: domain.ContentDigest(key),
			RecordedAt: published.Delivery.ObservedAt.UTC(), CheckState: r.Status.State, InventoryStatus: "MISSING",
			Inventory: published.Receipt.Change.Inventory}
		if report.Inventory != nil {
			report.InventoryStatus = "VERIFIED"
		}
	}
	return detail, nil
}
