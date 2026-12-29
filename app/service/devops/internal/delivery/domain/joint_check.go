package domain

import (
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// The operator chooses the consumer, never the list of dependencies.
type JointCommand struct {
	Release  string            `json:"release"`
	Digest   string            `json:"digest"`
	Host     devops.ResourceID `json:"hostRunId"`
	Expected *uint64           `json:"expectedAttempt"`
}

func (c JointCommand) Valid() bool {
	return ValidRequirementRelease(c.Release) && devops.ValidateDigest("digest", c.Digest) == nil &&
		devops.ValidatePipelineRunID("hostRunId", c.Host) == nil && c.Expected != nil && *c.Expected < devops.MaximumContractInteger
}

type JointSource struct {
	RequirementChange
	Binding devops.ResourceID `json:"repositoryBindingId"`
	Digest  string            `json:"archiveDigest"`
}
type JointPlan struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	Release string               `json:"release"`
	Digest  string               `json:"digest"`
	Attempt uint64               `json:"attempt"`
	Sources []JointSource        `json:"sources"`
}

// A check is separate from every original MR and never publishes a status
// to a provider. Only current, complete versions may consume its result.
type JointCheck struct {
	Host        devops.ResourceID `json:"hostRunId"`
	Digest      string            `json:"digest"`
	Attempt     uint64            `json:"attempt"`
	Status      string            `json:"status"`
	RequestedAt time.Time         `json:"requestedAt"`
	CompletedAt time.Time         `json:"completedAt,omitzero"`
	Archive     string            `json:"archiveDigest,omitempty"`
	Receipt     string            `json:"receiptDigest,omitempty"`
	Test        string            `json:"test,omitempty"`
	Vet         string            `json:"vet,omitempty"`
}

func (r ReleaseIntegration) PlanJoint(c JointCommand) (JointPlan, error) {
	var zero JointPlan
	if !c.Valid() {
		return zero, ErrInvalidRequirement
	}
	if r.Status != "READY" || r.Digest != c.Digest || r.Release != c.Release || len(r.Items) < 2 || len(r.Items) > MaximumReleaseInputs || len(r.Conflicts) != 0 {
		return zero, ErrRequirementConflict
	}
	plan := JointPlan{Scope: r.Scope, Project: r.Project, Release: r.Release, Digest: r.Digest, Attempt: *c.Expected + 1, Sources: make([]JointSource, 1, len(r.Items))}
	for _, i := range r.Items {
		if i.Status != "CHECKED" || i.Check != devops.PipelineRunSucceeded || i.Trial == nil || i.Trial.Status != "PREPARED" {
			return zero, ErrRequirementConflict
		}
		source := JointSource{i.RequirementChange, i.Binding, i.Trial.ArchiveDigest}
		if i.Run == c.Host {
			plan.Sources[0] = source
		} else {
			plan.Sources = append(plan.Sources, source)
		}
	}
	if len(plan.Sources) != len(r.Items) || !plan.Valid() {
		return zero, ErrRequirementConflict
	}
	return plan, nil
}

func (p JointPlan) Valid() bool {
	if devops.ValidateID("tenant", string(p.Scope.TenantID)) != nil || devops.ValidateID("project", string(p.Project)) != nil ||
		!ValidRequirementRelease(p.Release) || devops.ValidateDigest("digest", p.Digest) != nil || p.Attempt == 0 || p.Attempt > devops.MaximumContractInteger ||
		len(p.Sources) < 2 || len(p.Sources) > MaximumReleaseInputs {
		return false
	}
	for n, s := range p.Sources {
		if devops.ValidatePipelineRunID("run", s.Run) != nil || devops.ValidateDigest("digest", s.Digest) != nil || devops.ValidateDigest("input", s.InputDigest) != nil ||
			devops.ValidateID("pipeline", string(s.Pipeline)) != nil || devops.ValidateID("binding", string(s.Binding)) != nil {
			return false
		}
		for _, earlier := range p.Sources[:n] {
			if s.Run == earlier.Run || s.Pipeline == earlier.Pipeline || s.Binding == earlier.Binding {
				return false
			}
		}
	}
	return true
}

func (p JointPlan) InputDigest() string {
	raw, _ := json.Marshal([]any{"go-workspace-check/v1", p, devops.Go126OfflineToolchainImageDigest})
	return ContentDigest(raw)
}
func (p JointPlan) ExecutionID() devops.ResourceID {
	return devops.ResourceID("pipeline-run-" + p.InputDigest()[7:55])
}
