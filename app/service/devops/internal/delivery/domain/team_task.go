package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

const MaximumTeamTasks = 16

var (
	ErrInvalidTeamTask  = errors.New("invalid project task")
	ErrTeamTaskConflict = errors.New("project task changed")
	teamTaskID          = regexp.MustCompile("^team-[0-9a-f]{32}$")
)

func ValidTeamTaskID(id string) bool { return teamTaskID.MatchString(id) }

// A team publishes parameters for a trusted plan predicate. There is no
// executable text, external location, mutable alias or embedded authority.
type TeamTaskRef struct {
	ID               string `json:"id"`
	Version          uint64 `json:"version"`
	DefinitionDigest string `json:"definitionDigest"`
}

type TeamTaskVersion struct {
	TeamTaskRef
	MinimumPipelines int    `json:"minimumPipelines"`
	Author           string `json:"author"`
	State            string `json:"state"`
}

// Revision counts decisions as well as submissions. A new proposal may
// coexist with a previously approved version until explicitly decided.
type TeamTask struct {
	Scope      devops.ResourceScope `json:"scope"`
	Project    devops.ResourceID    `json:"projectId"`
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Revision   uint64               `json:"revision"`
	Latest     TeamTaskVersion      `json:"latest"`
	Active     *TeamTaskVersion     `json:"active,omitempty"`
	Action     string               `json:"action"`
	Actor      string               `json:"actor"`
	Reason     string               `json:"reason"`
	RecordedAt time.Time            `json:"recordedAt"`
}

type TeamTaskCommand struct {
	Action           string  `json:"action"`
	Expected         *uint64 `json:"expectedRevision"`
	ID               string  `json:"id,omitempty"`
	Name             string  `json:"name,omitempty"`
	MinimumPipelines int     `json:"minimumPipelines,omitempty"`
	Digest           string  `json:"definitionDigest,omitempty"`
	Reason           string  `json:"reason"`
}

func (c TeamTaskCommand) Valid() bool {
	if c.Expected == nil || *c.Expected >= devops.MaximumContractInteger || !validProjectText(c.Reason, 240, false) {
		return false
	}
	if c.Action == "SUBMIT" {
		return c.Digest == "" && c.MinimumPipelines >= 1 && c.MinimumPipelines <= 8 &&
			(*c.Expected == 0 && c.ID == "" && validProjectText(c.Name, 64, false) || *c.Expected > 0 && ValidTeamTaskID(c.ID) && c.Name == "")
	}
	return (c.Action == "APPROVE" || c.Action == "REJECT" || c.Action == "REVOKE") &&
		*c.Expected > 0 && ValidTeamTaskID(c.ID) && c.Name == "" && c.MinimumPipelines == 0 && devops.ValidateDigest("definitionDigest", c.Digest) == nil
}

func taskID(tenant devops.TenantID, project devops.ResourceID, name string) string {
	raw, _ := json.Marshal([]string{string(tenant), string(project), name})
	return "team-" + ContentDigest(raw)[7:39]
}

func (t TeamTask) definition(v TeamTaskVersion) string {
	raw, _ := json.Marshal(struct {
		Schema           string
		Scope            devops.ResourceScope
		Project          devops.ResourceID
		Version          devops.TaskVersion
		Predicate        devops.TaskVersion
		MinimumPipelines int
	}{"release-plan-pipelines/v1", t.Scope, t.Project, devops.TaskVersion{ID: v.ID, Version: v.Version}, devops.TaskVersion{ID: planChanges, Version: 1}, v.MinimumPipelines})
	return ContentDigest(raw)
}

func (t TeamTask) validVersion(v TeamTaskVersion) bool {
	return v.ID == t.ID && v.Version > 0 && v.Version <= t.Revision && v.MinimumPipelines >= 1 && v.MinimumPipelines <= 8 &&
		devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: v.Author}) == nil && v.DefinitionDigest == t.definition(v)
}

func (t TeamTask) ValidFor(tenant devops.TenantID, project devops.ResourceID) bool {
	if t.Scope.TenantID != tenant || t.Project != project || !validProjectText(t.Name, 64, false) || t.ID != taskID(tenant, project, t.Name) ||
		t.Revision == 0 || t.Revision > devops.MaximumContractInteger || t.RecordedAt.IsZero() || t.RecordedAt.Location() != time.UTC ||
		!validProjectText(t.Reason, 240, false) || devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: t.Actor}) != nil || !t.validVersion(t.Latest) {
		return false
	}
	v := t.Latest
	if t.Active != nil && (!t.validVersion(*t.Active) || t.Active.State != "ACTIVE" || t.Active.Version > v.Version || t.Active.Version == v.Version && *t.Active != v) {
		return false
	}
	switch t.Action {
	case "SUBMIT":
		return v.State == "PENDING" && v.Author == t.Actor
	case "APPROVE":
		return v.State == "ACTIVE" && t.Active != nil && *t.Active == v && v.Author != t.Actor
	case "REJECT":
		return v.State == "REJECTED" && v.Author != t.Actor
	case "REVOKE":
		return t.Active == nil && (v.State == "REVOKED" || v.State == "PENDING" || v.State == "REJECTED")
	}
	return false
}

// Apply returns a new snapshot. Never mutate an active version belonging
// to an earlier decision, even when a later proposal has been rejected.
func (t TeamTask) Apply(tenant devops.TenantID, project devops.ResourceID, actor devops.SubjectRef, c TeamTaskCommand, at time.Time) (TeamTask, error) {
	var zero TeamTask
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil || t.Revision != 0 && !t.ValidFor(tenant, project) {
		return zero, ErrPublicationDenied
	}
	if !c.Valid() || at.IsZero() || devops.ValidateID("tenantId", string(tenant)) != nil || devops.ValidateID("projectId", string(project)) != nil {
		return zero, ErrInvalidTeamTask
	}
	if *c.Expected != t.Revision || c.ID != t.ID {
		return zero, ErrTeamTaskConflict
	}
	if t.Revision == 0 {
		t = TeamTask{Scope: devops.ResourceScope{TenantID: tenant}, Project: project, Name: c.Name, ID: taskID(tenant, project, c.Name)}
	}
	switch c.Action {
	case "SUBMIT":
		if t.Latest.State == "PENDING" {
			return zero, ErrTeamTaskConflict
		}
		v := TeamTaskVersion{Author: actor.ID, State: "PENDING", MinimumPipelines: c.MinimumPipelines}
		v.ID, v.Version = t.ID, t.Latest.Version+1
		v.DefinitionDigest = t.definition(v)
		t.Latest = v
	case "APPROVE", "REJECT":
		if t.Latest.State != "PENDING" || c.Digest != t.Latest.DefinitionDigest {
			return zero, ErrTeamTaskConflict
		}
		if actor.ID == t.Latest.Author {
			return zero, ErrPublicationDenied
		}
		if c.Action == "APPROVE" {
			t.Latest.State = "ACTIVE"
			active := t.Latest
			t.Active = &active
		} else {
			t.Latest.State = "REJECTED"
		}
	case "REVOKE":
		if t.Active == nil || c.Digest != t.Active.DefinitionDigest {
			return zero, ErrTeamTaskConflict
		}
		if t.Latest.Version == t.Active.Version {
			t.Latest.State = "REVOKED"
		}
		t.Active = nil
	}
	t.Revision++
	t.Action, t.Actor, t.Reason, t.RecordedAt = c.Action, actor.ID, c.Reason, at.UTC()
	return t, nil
}
