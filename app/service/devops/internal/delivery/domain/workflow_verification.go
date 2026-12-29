package domain

import (
	"encoding/json"
	"strconv"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// WorkflowVerificationCommand never accepts an alternate target, check verdict or child ID.
type WorkflowVerificationCommand struct {
	Version  uint64  `json:"requirementVersion"`
	Item     uint64  `json:"itemOrdinal"`
	Expected *uint64 `json:"expectedEntry"`
	Basis    string  `json:"basisDigest"`
}

func (c WorkflowVerificationCommand) Valid() bool {
	return c.Version > 0 && c.Version <= devops.MaximumContractInteger && c.Item >= 1 && c.Item <= 8 && c.Expected != nil && *c.Expected < devops.MaximumContractInteger && devops.ValidateDigest("basisDigest", c.Basis) == nil
}

// The receipt is immutable even when the child has moved on to another stage.
type WorkflowReceipt struct {
	Scope       devops.ResourceScope `json:"scope"`
	Project     devops.ResourceID    `json:"projectId"`
	Requirement string               `json:"requirementId"`
	Version     uint64               `json:"requirementVersion"`
	Item        uint64               `json:"itemOrdinal"`
	Entry       uint64               `json:"entry"`
	Basis       string               `json:"basisDigest"`
	Operation   string               `json:"operationId,omitempty"`
}

type VerificationBasis struct {
	RequirementChange
	Definition        string            `json:"definitionId"`
	DefinitionVersion uint64            `json:"definitionVersion"`
	Instance          string            `json:"instanceId"`
	Node              string            `json:"nodeId"`
	Revision          devops.ResourceID `json:"revisionId"`
	RevisionDigest    string            `json:"revisionDigest"`
	Binding           devops.ResourceID `json:"repositoryBindingId"`
	Number            uint64            `json:"changeNumber"`
	Head              string            `json:"headCommit"`
	Base              string            `json:"baseCommit"`
	ReportTo          string            `json:"reportTo"`
}

type WorkflowVerification struct {
	WorkflowReceipt
	VerificationBasis
	Eligible bool               `json:"eligible"`
	Child    *VerificationChild `json:"child,omitempty"`
}

type VerificationChild struct {
	Run            devops.ResourceID       `json:"runId"`
	InputDigest    string                  `json:"inputDigest"`
	RevisionDigest string                  `json:"revisionDigest"`
	Number         uint64                  `json:"changeNumber"`
	Head           string                  `json:"headCommit"`
	Check          devops.PipelineRunState `json:"checkState"`
	StartedAt      time.Time               `json:"startedAt"`
	CompletedAt    *time.Time              `json:"completedAt,omitempty"`
}

// Each reviewed revision owns a separate workflow. Repeated entry into a
// node changes neither the selected item nor the input to its pipeline.
func (r Requirement) Verification(item uint64, source devops.PipelineRun, current bool) (WorkflowVerification, error) {
	var v WorkflowVerification
	if item == 0 || item > uint64(len(r.Changes)) || item > 8 {
		return v, ErrRequirementMissing
	}
	link := r.Changes[item-1]
	if r.Scope != source.Scope || r.Project != source.ProjectID || link.Run != source.ID || link.Pipeline != source.PipelineID || link.InputDigest != source.InputDigest {
		return v, ErrRequirementConflict
	}
	const definition = "requirement-verification"
	instance, _ := json.Marshal([]any{definition, 1, r.Scope, r.Project, r.ID, r.Version, r.Changes})
	input := source.Input
	v.VerificationBasis = VerificationBasis{
		RequirementChange: link, Definition: definition, DefinitionVersion: 1, Instance: ContentDigest(instance),
		Node: "verify-" + strconv.FormatUint(item, 10), Revision: input.PipelineRevisionID, RevisionDigest: input.PipelineRevisionDigest,
		Binding: input.RepositoryBindingID, Number: input.Change.Number, Head: input.Change.HeadCommit, Base: input.Change.TrustedBaseCommit, ReportTo: "WORKFLOW",
	}
	basis, _ := json.Marshal(v.VerificationBasis)
	v.WorkflowReceipt = WorkflowReceipt{Scope: r.Scope, Project: r.Project, Requirement: r.ID, Version: r.Version, Item: item, Basis: ContentDigest(basis)}
	v.Eligible = current && r.State == "REVIEWED" && source.Replay == nil && source.Status.CompletedAt != nil && (source.Status.State == "SUCCEEDED" || source.Status.State == "FAILED")
	return v, nil
}

// Input digests can be shared by many replays. Only an exact operation
// and source match can fulfill this particular invocation.
func (v *WorkflowVerification) ObserveChild(receipt WorkflowReceipt, child devops.PipelineRun) error {
	expected := v.WorkflowReceipt
	expected.Entry, expected.Operation = receipt.Entry, receipt.Operation
	if receipt != expected || receipt.Entry == 0 || receipt.Operation == "" || child.Scope != v.Scope || child.ProjectID != v.Project || child.PipelineID != v.Pipeline ||
		child.ID == v.Run || child.Replay == nil || child.Replay.SourceRunID != v.Run || string(child.Replay.CommandID) != receipt.Operation ||
		child.InputDigest != v.InputDigest || child.Input.PipelineRevisionID != v.Revision || child.Input.PipelineRevisionDigest != v.RevisionDigest ||
		child.Input.RepositoryBindingID != v.Binding || child.Input.Change.Number != v.Number || child.Input.Change.HeadCommit != v.Head || child.Input.Change.TrustedBaseCommit != v.Base {
		return ErrRequirementConflict
	}
	v.WorkflowReceipt = receipt
	v.Child = &VerificationChild{Run: child.ID, InputDigest: child.InputDigest, RevisionDigest: child.Input.PipelineRevisionDigest, Number: child.Input.Change.Number, Head: child.Input.Change.HeadCommit, Check: child.Status.State, StartedAt: child.CreatedAt, CompletedAt: child.Status.CompletedAt}
	v.Eligible = v.Eligible && child.Status.CompletedAt != nil && receipt.Entry < devops.MaximumContractInteger
	return nil
}
