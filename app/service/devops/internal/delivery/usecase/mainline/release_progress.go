package mainline

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type ReleaseSchedules struct {
	Scope   devops.ResourceScope     `json:"scope"`
	Project devops.ResourceID        `json:"projectId"`
	Items   []domain.ReleaseSchedule `json:"items"`
	Next    string                   `json:"nextAfter,omitempty"`
}

func scheduleCursor(a port.Authorization, name string) string {
	raw := strings.Join([]string{"release-plans/v1", string(a.TenantID), a.Resource.ID, a.Subject.ID, name}, "\x00")
	return base64.RawURLEncoding.EncodeToString([]byte(name)) + "." + strings.TrimPrefix(domain.ContentDigest([]byte(raw)), "sha256:")
}

func (l Ledger) ReleaseSchedules(ctx context.Context, project devops.ResourceID, a port.Authorization, after string, authorize ProjectAuthorization) (ReleaseSchedules, error) {
	var empty ReleaseSchedules
	if _, err := requirementAccess(a, project, authorize); err != nil {
		return empty, err
	}
	var last string
	if after != "" {
		prefix, _, _ := strings.Cut(after, ".")
		name, err := base64.RawURLEncoding.DecodeString(prefix)
		if err != nil || !domain.ValidRequirementRelease(string(name)) || scheduleCursor(a, string(name)) != after {
			return empty, domain.ErrInvalidRequirement
		}
		last = string(name)
	}
	page := ReleaseSchedules{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Items: []domain.ReleaseSchedule{}}
	const size = 20
	err := l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		rows, err := tx.ReleaseSchedules(ctx, last, size+1)
		if err != nil {
			return err
		}
		if len(rows) > size {
			rows = rows[:size]
			page.Next = scheduleCursor(a, rows[size-1].Release)
		}
		prev := last
		for _, r := range rows {
			if !domain.ValidRequirementRelease(r.Release) || r.Release <= prev || r.Total < 1 || r.Reviewed < 0 || r.Accepted < 0 || r.Reviewed+r.Accepted > r.Total || r.First.IsZero() || r.Last.Before(r.First) {
				return domain.ErrPublicationDenied
			}
			prev = r.Release
		}
		page.Items = append([]domain.ReleaseSchedule{}, rows...)
		return nil
	})
	if err != nil {
		return empty, err
	}
	return page, nil
}

type BatchRecord struct {
	Flow     domain.ReleaseFlow
	At       time.Time
	Archived bool
}

type progressSnapshot struct {
	set     domain.IntegrationSet
	records []RequirementRecord
	batch   BatchRecord
	links   []domain.RequirementChange
	limit   bool
}

func scheduled(ctx context.Context, tx Transaction, a port.Authorization, project devops.ResourceID, release string) (progressSnapshot, error) {
	var s progressSnapshot
	rec, err := tx.PlanPolicy(ctx, project, nil, "")
	if err != nil {
		return s, err
	}
	s.set = domain.IntegrationSet{Scope: devops.ResourceScope{TenantID: a.TenantID}, Project: project, Release: release, Policy: rec.Revision.PlanPolicy}
	if rec.Revision.Scope != s.set.Scope || rec.Revision.Project != project || !rec.Revision.ValidFor(a.TenantID, project) {
		return s, domain.ErrPublicationDenied
	}
	s.records, err = tx.ScheduledMembers(ctx, release, s.set.Policy.Limits.MaxRequirements+1)
	if err != nil {
		return s, err
	}
	for _, row := range s.records {
		s.set.Members = append(s.set.Members, row.Item)
	}
	s.links, s.limit, err = s.set.Selection()
	if err != nil || s.limit || len(s.records) == 0 {
		return s, err
	}
	s.batch, err = tx.LastPlannedBatch(ctx, release)
	return s, err
}

func (s progressSnapshot) sameScope(other progressSnapshot) bool {
	if s.limit != other.limit || s.set.Policy.Digest != other.set.Policy.Digest || len(s.records) != len(other.records) ||
		s.batch.Flow.Version != other.batch.Flow.Version || s.batch.Flow.Digest != other.batch.Flow.Digest || s.batch.Archived != other.batch.Archived ||
		!slices.Equal(s.batch.Flow.Members, other.batch.Flow.Members) || !slices.Equal(s.links, other.links) {
		return false
	}
	for i, r := range s.set.Members {
		prev := other.set.Members[i]
		if r.ID != prev.ID || r.Version != prev.Version || !slices.Equal(r.Changes, prev.Changes) {
			return false
		}
	}
	return true
}

// Reauthorize both current and previously frozen inputs outside the database.
// Any movement of the selected revisions during IAM checks requires a refresh.
func (l Ledger) ReleaseProgress(ctx context.Context, project devops.ResourceID, release string, a port.Authorization, authorize ProjectAuthorization) (domain.ReleaseProgress, error) {
	var empty domain.ReleaseProgress
	if !domain.ValidRequirementRelease(release) {
		return empty, domain.ErrInvalidRequirement
	}
	read, err := requirementAccess(a, project, authorize)
	if err != nil {
		return empty, err
	}
	var first progressSnapshot
	if err = l.Store.WithinMainline(ctx, a, func(tx Transaction, _ time.Time) error {
		var e error
		first, e = scheduled(ctx, tx, a, project, release)
		return e
	}); err != nil {
		return empty, err
	}
	ids := []string{a.DecisionID, read.DecisionID}
	reads := map[devops.ResourceID]port.Authorization{}
	runs := map[devops.ResourceID]bool{}
	links := slices.Clone(first.links)
	for _, m := range first.batch.Flow.Members {
		links = append(links, domain.RequirementChange{Pipeline: m.Pipeline, Run: m.Run, InputDigest: m.Input})
	}
	for _, link := range links {
		if _, ok := reads[link.Pipeline]; !ok {
			d, e := authorize.require(a, iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, link.Pipeline)
			if e != nil {
				return empty, e
			}
			reads[link.Pipeline] = d
			ids = append(ids, d.DecisionID)
		}
		if !runs[link.Run] {
			d, e := authorize.require(a, iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, link.Run)
			if e != nil {
				return empty, e
			}
			runs[link.Run] = true
			ids = append(ids, d.DecisionID)
		}
	}
	if err := distinctDecisions(ids); err != nil {
		return empty, err
	}
	var out domain.ReleaseProgress
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
		s, e := scheduled(ctx, tx, a, project, release)
		if e != nil {
			return e
		}
		if !s.sameScope(first) {
			return ErrStale
		}
		out, e = s.observe(ctx, tx, now, reads)
		return e
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}

func (s progressSnapshot) observe(ctx context.Context, tx Transaction, now time.Time, reads map[devops.ResourceID]port.Authorization) (domain.ReleaseProgress, error) {
	var empty domain.ReleaseProgress
	if s.limit || len(s.records) == 0 {
		return s.set.Progress(nil, now)
	}
	for _, link := range s.links {
		if err := checkRequirementLink(ctx, tx, link); err != nil {
			return empty, err
		}
	}
	var live []domain.Requirement
	for _, r := range s.set.Members {
		if r.State == "REVIEWED" || r.State == "DRAFT" || r.State == "DEFECT" {
			live = append(live, r)
		}
	}
	if len(live) > 0 {
		if err := tx.AssessRequirementTasks(ctx, s.set.Project, live); err != nil {
			return empty, err
		}
	}
	cache := map[domain.RequirementChange]domain.CheckedChange{}
	checks := make([]*domain.RequirementDelivery, len(s.records))
	for i, row := range s.records {
		r := &s.set.Members[i]
		if len(live) > 0 && live[0].ID == r.ID {
			r.TaskGate = live[0].TaskGate
			live = live[1:]
		}
		var err error
		switch {
		case r.State == "ACCEPTED":
			checks[i], err = row.acceptedDelivery()
		case r.State == "REVIEWED" && len(r.Changes) > 0:
			checks[i], err = checkDeliverySnapshot(ctx, tx, *r, reads, cache)
		}
		if err != nil {
			return empty, err
		}
	}
	out, err := s.set.Progress(checks, now)
	if err == nil && s.batch.Flow.Version > 0 {
		err = out.CompareBatch(s.batch.Flow, s.batch.At, s.batch.Archived)
	}
	return out, err
}
