package domain

import (
	"encoding/json"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// The installed reader never takes a URL, a branch choice or a credential
// from a project. The connection must match the operator's own configuration.
type MergeProbe struct {
	VerifyCommit     string                       `json:"verifyCommit,omitempty"`
	Scope            devops.ResourceScope         `json:"scope"`
	ConnectionDigest string                       `json:"connectionDigest"`
	Binding          devops.RepositoryBindingSpec `json:"binding"`
	Number           uint64                       `json:"changeNumber"`
}

func (q MergeProbe) Matches(scope devops.ResourceScope, id devops.ResourceID, source devops.SourceConnectionSpec) bool {
	return (q.VerifyCommit == "" || gitCommit.MatchString(q.VerifyCommit) && q.VerifyCommit != strings.Repeat("0", 40)) &&
		q.Scope == scope && q.Binding.SourceConnectionID == id && devops.ValidateRepositoryBindingSpec(q.Binding) == nil &&
		devops.ValidateSourceConnectionSpec(source) == nil && q.ConnectionDigest == SourceSpecDigest(source) && q.Number > 0 && q.Number <= devops.MaximumContractInteger
}

func SourceSpecDigest(s devops.SourceConnectionSpec) string {
	b, _ := json.Marshal(s)
	return ContentDigest(b)
}

// A short-lived observation, never a lock, merge instruction or release vote.
type MergeObservation struct {
	Commit           string `json:"mergeCommit,omitempty"`
	Tip              string `json:"targetTip,omitempty"`
	Archive          string `json:"archiveDigest,omitempty"`
	Head             string `json:"head"`
	Base             string `json:"base"`
	State            string `json:"state"`
	Mergeable        *bool  `json:"mergeable,omitempty"`
	ReviewsSatisfied bool   `json:"reviewsSatisfied"`
}

// Facts captured together under a tenant transaction. A successful replay
// can be viewed but cannot supersede an original MR check.
type IntegrationInput struct {
	// First receipt of either event in the confirmed merge/push pair.
	FirstMergeEvent time.Time
	Diverged        bool
	// SourceOrigin identifies an installation across separately authorized connections.
	// It is never sent to the client.
	SourceOrigin                                 string
	Trial                                        devops.MergeTrial
	Change                                       RequirementChange
	Probe                                        MergeProbe
	Binding                                      devops.ResourceID
	Head, Base, Commit                           string
	Check                                        devops.PipelineRunState
	Replay, Current, Ready, MergeSeen, BaseMoved bool
}

func (v IntegrationInput) Item() IntegrationItem {
	i := IntegrationItem{RequirementChange: v.Change, Binding: v.Binding, Number: v.Probe.Number, Head: v.Head, Base: v.Base, Check: v.Check}
	if v.Trial != (devops.MergeTrial{}) {
		i.Trial = &v.Trial
	}
	switch {
	case v.Replay:
		i.Status = "REPLAY"
	case v.Commit != "" && v.Check == devops.PipelineRunSucceeded:
		i.Status, i.Commit = "MERGED", v.Commit
	case v.MergeSeen:
		i.Status = "MERGE_UNCONFIRMED"
	case !v.Current:
		i.Status = "CONFIG_CHANGED"
	case v.Check != devops.PipelineRunSucceeded:
		i.Status = "CHECK_INCOMPLETE"
	case !v.Ready:
		i.Status = "UNVERIFIED"
	}
	return i
}

type IntegrationItem struct {
	Trial *devops.MergeTrial `json:"mergeTrial,omitempty"`
	RequirementChange
	Binding     devops.ResourceID       `json:"repositoryBindingId"`
	Number      uint64                  `json:"changeNumber"`
	Head        string                  `json:"headCommit"`
	Base        string                  `json:"baseCommit"`
	Check       devops.PipelineRunState `json:"checkState"`
	Status      string                  `json:"status"`
	CurrentHead string                  `json:"currentHead,omitempty"`
	CurrentBase string                  `json:"currentBase,omitempty"`
	Mergeable   *bool                   `json:"mergeable,omitempty"`
	Commit      string                  `json:"mergeCommit,omitempty"`
}

type IntegrationReview struct {
	Provenance *ExecutionProvenance `json:"provenance,omitempty"`
	Workflow   AdmissionWorkflow    `json:"workflow"`
	Admission  *IntegrationStage    `json:"admission,omitempty"`
	Scope      devops.ResourceScope `json:"scope"`
	Project    devops.ResourceID    `json:"projectId"`
	ID         string               `json:"requirementId"`
	Version    uint64               `json:"version"`
	ObservedAt time.Time            `json:"observedAt"`
	Status     string               `json:"status"`
	Items      []IntegrationItem    `json:"items"`
}

// Only the two authenticated events joined to the exact original run
// establish merge history. A provider's merged flag alone is insufficient.
func (i IntegrationItem) observe(o MergeObservation) IntegrationItem {
	if i.Status != "" {
		return i
	}
	i.Status = "UNVERIFIED"
	const zero = "0000000000000000000000000000000000000000"
	if !gitCommit.MatchString(o.Head) || !gitCommit.MatchString(o.Base) || o.Head == zero || o.Base == zero {
		return i
	}
	switch o.State {
	case "MERGED":
		i.Status = "MERGE_UNCONFIRMED"
	case "CLOSED":
		i.Status = "CLOSED"
	case "OPEN":
		i.CurrentHead, i.CurrentBase, i.Mergeable = o.Head, o.Base, o.Mergeable
		switch {
		case o.Head != i.Head:
			i.Status = "HEAD_CHANGED"
		case o.Base != i.Base:
			i.Status = "BASE_CHANGED"
		case o.Mergeable == nil:
		case !*o.Mergeable:
			i.Status = "NOT_MERGEABLE"
		case !o.ReviewsSatisfied:
			i.Status = "REVIEW_REQUIRED"
		default:
			i.Status = "CHECKED"
		}
	}
	return i
}

// A signed push away from the admitted baseline invalidates that check
// even when the provider is offline or later reports a reset to the same ref.
func (v IntegrationInput) Assess(o MergeObservation) IntegrationItem {
	i := v.Item()
	if i.Status != "" {
		return i
	}
	i = i.observe(o)
	if v.BaseMoved && (i.Status == "UNVERIFIED" || i.Status == "CHECKED" || i.Status == "REVIEW_REQUIRED" || i.Status == "NOT_MERGEABLE") {
		i.Status = "BASE_CHANGED"
	}
	return i
}

// A reviewed requirement can be checked, but only repository events can
// advance the merge count. A partial merge never resets completed work.
func (r Requirement) Integration(items []IntegrationItem, at time.Time) (IntegrationReview, error) {
	if len(items) == 0 || len(items) > 8 || len(items) != len(r.Changes) || at.IsZero() {
		return IntegrationReview{}, ErrRequirementConflict
	}
	merged, checked := 0, 0
	for n, i := range items {
		if i.RequirementChange != r.Changes[n] || i.Status == "" {
			return IntegrationReview{}, ErrRequirementConflict
		}
		switch i.Status {
		case "MERGED":
			merged++
		case "CHECKED":
			checked++
		}
	}
	status := "BLOCKED"
	switch {
	case merged == len(items):
		status = "MERGED"
	case merged != 0:
		status = "PARTIAL"
	case checked == len(items) && r.State == "REVIEWED":
		status = "CHECKED"
	}
	return IntegrationReview{Scope: r.Scope, Project: r.Project, ID: r.ID, Version: r.Version, ObservedAt: at.UTC(), Status: status, Items: items}, nil
}

// A decision is a receipt for a particular entry into project review. Neither
// the receipt nor the current projection authorizes a write to a repository.
type IntegrationDecision struct {
	ProvenanceDigest   string               `json:"provenanceDigest,omitempty"`
	ProvenanceStatus   string               `json:"provenanceStatus,omitempty"`
	Scope              devops.ResourceScope `json:"scope"`
	Project            devops.ResourceID    `json:"projectId"`
	ID                 string               `json:"requirementId"`
	RequirementVersion uint64               `json:"requirementVersion"`
	Release            string               `json:"release"`
	Definition         int                  `json:"definitionVersion"`
	Version            uint64               `json:"version"`
	Entry              uint64               `json:"entry"`
	Basis              string               `json:"basisDigest"`
	Requester          string               `json:"requestedBy"`
	SubmittedAt        time.Time            `json:"submittedAt"`
	ExpiresAt          time.Time            `json:"expiresAt"`
	Actor              string               `json:"actor"`
	Action             string               `json:"action"`
	Reason             string               `json:"reason"`
	RecordedAt         time.Time            `json:"recordedAt"`
}

type IntegrationCommand struct {
	ProvenanceDigest   string  `json:"provenanceDigest,omitempty"`
	Action             string  `json:"action"`
	RequirementVersion uint64  `json:"requirementVersion"`
	Expected           *uint64 `json:"expectedVersion"`
	Basis              string  `json:"basisDigest"`
	Reason             string  `json:"reason"`
}

func (c IntegrationCommand) Valid() bool {
	if c.ProvenanceDigest != "" && (c.Action != "APPROVE" || devops.ValidateDigest("provenanceDigest", c.ProvenanceDigest) != nil) {
		return false
	}
	switch c.Action {
	case "SUBMIT", "APPROVE", "RETURN", "CANCEL":
		return c.RequirementVersion > 0 && c.RequirementVersion <= devops.MaximumContractInteger &&
			c.Expected != nil && *c.Expected < devops.MaximumContractInteger &&
			(c.Action == "SUBMIT" || *c.Expected > 0) && devops.ValidateDigest("basisDigest", c.Basis) == nil && validProjectText(c.Reason, 240, false)
	}
	return false
}

type IntegrationStage struct {
	Status    string               `json:"status"`
	Basis     string               `json:"basisDigest"`
	CanSubmit bool                 `json:"canSubmit"`
	Last      *IntegrationDecision `json:"last,omitempty"`
}

func (d IntegrationDecision) validOrigin() bool {
	// Previously issued v1 receipts keep their original terms until expiry.
	if d.Definition == 1 {
		return d.ProvenanceDigest == "" && d.ProvenanceStatus == ""
	}
	return d.Definition == 2 && devops.ValidateDigest("provenanceDigest", d.ProvenanceDigest) == nil &&
		(d.ProvenanceStatus == "PASSED" || d.Action != "APPROVE" && (d.ProvenanceStatus == "MISSING" || d.ProvenanceStatus == "MISMATCH"))
}

func (d IntegrationDecision) Matches(r Requirement) bool {
	if d.Scope != r.Scope || d.Project != r.Project || d.ID != r.ID || d.RequirementVersion != r.Version || d.Release != r.Release ||
		!d.validOrigin() || d.Entry == 0 || d.Entry > d.Version || d.Version > devops.MaximumContractInteger ||
		devops.ValidateDigest("basisDigest", d.Basis) != nil || !validProjectText(d.Reason, 240, false) ||
		d.SubmittedAt.IsZero() || !d.ExpiresAt.Equal(d.SubmittedAt.Add(24*time.Hour)) ||
		d.RecordedAt.Before(d.SubmittedAt) || !d.RecordedAt.Before(d.ExpiresAt) || devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: d.Requester}) != nil ||
		devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: d.Actor}) != nil {
		return false
	}
	switch d.Action {
	case "SUBMIT":
		return d.Actor == d.Requester && d.Entry == d.Version && d.RecordedAt.Equal(d.SubmittedAt)
	case "RETURN", "APPROVE":
		return d.Entry+1 == d.Version && d.Actor != d.Requester && d.Actor != r.Owner
	case "CANCEL":
		return d.Actor == d.Requester && (d.Entry+1 == d.Version || d.Entry+2 == d.Version)
	}
	return false
}

// The stable basis excludes the observation time, volatile health and votes.
// The exact run input pins its repository binding and pipeline revision.
// Availability and review evidence must be obtained again on every approval.
func (v *IntegrationReview) Resume(r Requirement, inputs []IntegrationInput, last *IntegrationDecision) error {
	if r.State != "REVIEWED" {
		if last != nil {
			return ErrRequirementConflict
		}
		return nil
	}
	if v.Scope != r.Scope || v.Project != r.Project || v.ID != r.ID || v.Version != r.Version || len(inputs) == 0 ||
		len(inputs) != len(v.Items) || len(inputs) != len(r.Changes) || last != nil && (!last.Matches(r) || v.ObservedAt.Before(last.RecordedAt)) {
		return ErrRequirementConflict
	}
	type branch struct {
		Trial *devops.MergeTrial `json:",omitempty"`
		RequirementChange
		Binding                  devops.ResourceID
		Connection               devops.ResourceID
		SourceDigest, Head, Base string
		Number                   uint64
	}
	branches := make([]branch, 0, len(inputs))
	changed := false
	for n, q := range inputs {
		row := v.Items[n]
		if q.Change != r.Changes[n] || row.RequirementChange != q.Change || row.Binding != q.Binding ||
			row.Number != q.Probe.Number || row.Head != q.Head || row.Base != q.Base || row.Check != q.Check || !row.Trial.Equal(q.Item().Trial) {
			return ErrRequirementConflict
		}
		branches = append(branches, branch{row.Trial, q.Change, q.Binding, q.Probe.Binding.SourceConnectionID, q.Probe.ConnectionDigest, q.Head, q.Base, q.Probe.Number})
		switch row.Status {
		case "HEAD_CHANGED", "BASE_CHANGED", "CONFIG_CHANGED", "CLOSED":
			changed = true
		}
	}
	submit, approve := v.materials(r.State)
	eligible := submit == "PASSED"
	data, err := json.Marshal([]any{"integration-v1", r.Scope, r.Project, r.ID, r.Version, r.Release, branches})
	if err != nil {
		return ErrRequirementConflict
	}
	stage := &IntegrationStage{Status: "BLOCKED", Basis: ContentDigest(data), Last: last}
	v.Admission = stage
	switch {
	case v.Status == "MERGED" || v.Status == "PARTIAL":
		stage.Status = v.Status
	case last == nil:
		stage.CanSubmit = eligible
		if eligible {
			stage.Status = "READY"
		}
	case last.Action == "CANCEL" || last.Action == "RETURN":
		stage.CanSubmit = eligible
		stage.Status = "CANCELLED"
		if last.Action == "RETURN" {
			stage.Status = "RETURNED"
		}
	case !v.ObservedAt.Before(last.ExpiresAt):
		stage.Status, stage.CanSubmit = "EXPIRED", eligible
	case changed || stage.Basis != last.Basis:
		stage.Status = "CHANGED"
	case !eligible:
		stage.Status = "BLOCKED"
	case last.Definition == 2 && last.ProvenanceStatus != "PASSED":
		stage.Status = "PROVENANCE_BLOCKED"
	case approve != "PASSED" || v.Status != "CHECKED":
		stage.Status = "WAITING_EXTERNAL"
	case last.Action == "SUBMIT":
		stage.Status = "WAITING_REVIEW"
	case last.Action == "APPROVE":
		stage.Status = "APPROVED"
	}
	return nil
}

func (v IntegrationReview) Decide(r Requirement, actor devops.SubjectRef, c IntegrationCommand) (IntegrationDecision, error) {
	var none IntegrationDecision
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return none, ErrPublicationDenied
	}
	if !c.Valid() {
		return none, ErrInvalidRequirement
	}
	if v.Admission == nil || r.State != "REVIEWED" || c.RequirementVersion != v.Version || v.ObservedAt.IsZero() {
		return none, ErrRequirementConflict
	}
	stage := v.Admission
	last := stage.Last
	var next IntegrationDecision
	if last != nil {
		next = *last
	}
	if next.Version != *c.Expected {
		return none, ErrRequirementConflict
	}
	if c.Action == "SUBMIT" {
		if !stage.CanSubmit || stage.Basis != c.Basis || v.Provenance == nil {
			return none, ErrRequirementConflict
		}
		next = IntegrationDecision{Scope: v.Scope, Project: v.Project, ID: v.ID, RequirementVersion: v.Version, Release: r.Release,
			Definition: 2, Version: next.Version, Entry: next.Version + 1, Basis: stage.Basis, Requester: actor.ID,
			ProvenanceDigest: v.Provenance.Digest, ProvenanceStatus: v.Provenance.Status,
			SubmittedAt: v.ObservedAt, ExpiresAt: v.ObservedAt.Add(24 * time.Hour)}
	} else {
		if last == nil || c.Basis != last.Basis || !v.ObservedAt.Before(last.ExpiresAt) ||
			v.Status == "MERGED" || v.Status == "PARTIAL" ||
			(last.Action != "SUBMIT" && !(c.Action == "CANCEL" && last.Action == "APPROVE")) {
			return none, ErrRequirementConflict
		}
		if c.Action == "CANCEL" {
			if actor.ID != last.Requester {
				return none, ErrPublicationDenied
			}
		} else {
			if actor.ID == last.Requester || actor.ID == r.Owner {
				return none, ErrPublicationDenied
			}
			if c.Action == "APPROVE" && (stage.Status != "WAITING_REVIEW" || v.Status != "CHECKED" || stage.Basis != c.Basis || c.ProvenanceDigest != last.ProvenanceDigest || !v.Provenance.Matches(*last, r.Changes)) {
				return none, ErrRequirementConflict
			}
		}
	}
	next.Version++
	next.Actor, next.Action, next.Reason, next.RecordedAt = actor.ID, c.Action, c.Reason, v.ObservedAt
	if !next.Matches(r) || c.Action == "SUBMIT" && !v.Provenance.Matches(next, r.Changes) {
		return none, ErrRequirementConflict
	}
	return next, nil
}
