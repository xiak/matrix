package runadmission

import (
	"context"
	"slices"
	"sort"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

func (s *Development) testers(d domain.DevelopmentTask) []string {
	var ids []string
	for _, r := range s.routes {
		candidate := r.Execution()
		candidate.Owner = d.Owner
		if r.CanTest && (d.Repair.Reporter == "" || r.Owner == d.Repair.Reporter) && r.Owner != d.Owner && r.Owner != d.AssignedBy && candidate == d.DevelopmentRoute {
			ids = append(ids, r.Owner)
		}
	}
	return ids
}

func assignedTest(row DevelopmentRecord, actor string) bool {
	v := row.Tests
	return v != nil && len(v.Events) > 0 && v.Events[len(v.Events)-1].Reviewer == actor
}

func sortTests(items []DevelopmentView) {
	sort.SliceStable(items, func(i, j int) bool {
		if pending := items[i].TestStatus == "PENDING"; pending != (items[j].TestStatus == "PENDING") {
			return pending
		}
		return items[i].TestedAt.After(items[j].TestedAt)
	})
}

func (s *Development) testAccess(ctx context.Context, p devops.ResourceID, a port.Authorization, auth TaskAuthorization, testing bool) (developmentAccess, error) {
	x, err := s.access(ctx, p, a, auth, false)
	if err != nil {
		return developmentAccess{}, err
	}
	action := iam.ActionDevOpsRequirementEdit
	if testing {
		if !x.route.CanTest {
			return developmentAccess{}, port.ErrPermissionDenied
		}
		action = iam.ActionDevOpsRequirementReview
	}
	x.decision, err = grant(a, auth, action, iam.ResourceDevOpsProject, p)
	return x, err
}

func (s *Development) Tests(ctx context.Context, p devops.ResourceID, a port.Authorization, id string, auth TaskAuthorization) (DevelopmentPage, error) {
	if id != "" && !domain.ValidDevelopmentID(id) {
		return DevelopmentPage{}, domain.ErrDevelopment
	}
	x, err := s.testAccess(ctx, p, a, auth, true)
	if err != nil {
		return DevelopmentPage{}, err
	}
	return s.read(ctx, x, a, id, auth, taskRead{testing: true})
}

type TestReceipt struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Event   domain.TaskTestEvent `json:"event"`
}

func (s *Development) Test(ctx context.Context, p devops.ResourceID, a port.Authorization, c domain.TaskTestCommand, key string, auth TaskAuthorization) (TestReceipt, error) {
	var zero TestReceipt
	if !c.Valid() || key == "" {
		return zero, domain.ErrDevelopment
	}
	testing := c.Action != "REQUEST"
	// Confirm project, requirement, repository, workflow, and every run grant
	// before writing. A review never grants a developer's Git capabilities.
	x, err := s.testAccess(ctx, p, a, auth, testing)
	if err != nil {
		return zero, err
	}
	page, err := s.read(ctx, x, a, c.ID, auth, taskRead{testing: testing})
	if err != nil {
		return zero, err
	}
	task := page.Items[0]
	d := task.DevelopmentTask
	if !slices.Contains(s.testers(d), c.Reviewer) || testing && c.Reviewer != page.Owner || !testing && d.Owner != page.Owner {
		return zero, port.ErrPermissionDenied
	}
	if task.Merge == nil || task.Tests == nil {
		return zero, domain.ErrFlowConflict
	}
	digest := domain.ContentDigest([]byte(key))
	r := x.route
	receipt := TestReceipt{Scope: page.Scope, Project: p}
	err = s.admission.workflowTx(ctx, r.Tenant, func(tx WorkflowTransaction, at time.Time) error {
		t, ok := tx.(developmentTransaction)
		if !ok {
			return ErrPreconditionFailed
		}
		if _, err := s.mergeSource(ctx, t, d); err != nil {
			return err
		}
		prior, found, err := t.PreviousTaskTest(ctx, r, digest)
		if err != nil {
			return err
		}
		if found {
			if prior.TaskTestCommand != c || prior.Actor != page.Owner {
				return domain.ErrFlowConflict
			}
			receipt.Event = prior
			return nil
		}
		v, err := t.DevelopmentRequirement(ctx, r, d.Requirement)
		if err != nil {
			return err
		}
		if !v.IncludesTaskRevision(d.RequirementVersion) {
			return domain.ErrFlowConflict
		}
		rows, err := t.DevelopmentRecords(ctx, d.DevelopmentRoute, d.ID)
		if err != nil {
			return err
		}
		if len(rows) != 5 || rows[4].Task != d || rows[4].Merge == nil || *rows[4].Merge != *task.Merge || rows[4].Tests == nil {
			return domain.ErrFlowConflict
		}
		e := domain.TaskTestEvent{TaskTestCommand: c, Actor: page.Owner, At: at}
		if err := rows[4].Tests.Record(d, *task.Merge, e); err != nil {
			return err
		}
		receipt.Event = e
		return t.AppendTaskTest(ctx, d, e, digest, x.decision)
	})
	if err != nil {
		return zero, err
	}
	return receipt, nil
}

// DefectProgress is the read projection of a failed check and its most recent
// repair. A closed defect never changes the verdict on the earlier task.
type DefectProgress struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Round    uint64 `json:"round"`
	Status   string `json:"status"`
	Task     string `json:"taskId,omitempty"`
	Owner    string `json:"ownerId,omitempty"`
	MR       uint64 `json:"mergeRequest,omitempty"`
}

func defectProgress(row DevelopmentRecord, viewer domain.DevelopmentRoute, testing bool, assignees []string) *DefectProgress {
	latest := row
	if row.LatestRepair != nil {
		latest = *row.LatestRepair
	}
	d := latest.Task
	root, severity := d.Repair.ID, d.Repair.Severity
	if v := latest.Tests; v != nil && len(v.Events) > 0 {
		if last := v.Events[len(v.Events)-1]; last.Severity != "" {
			if root == "" {
				root = d.ID
			}
			severity = last.Severity
		}
	}
	if root == "" {
		return nil
	}
	status := latest.Tests.DefectStatus()
	if row.OutdatedRepair || row.Tests != nil && !row.Tests.Current {
		status = "STALE"
	}
	p := &DefectProgress{ID: root, Severity: severity, Round: d.Repair.Round, Status: status}
	// Never expose another member's task or MR through an issue link.
	if testing && assignedTest(latest, viewer.Owner) || !testing && (d.Owner == viewer.Owner || d.AssignedBy == viewer.Owner && slices.Contains(assignees, d.Owner)) {
		p.Task, p.Owner, p.MR = d.ID, d.Owner, d.MR
	}
	return p
}
