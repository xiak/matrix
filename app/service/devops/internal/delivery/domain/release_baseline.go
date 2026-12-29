package domain

import (
	"encoding/json"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A sealed snapshot identifies the exact merged sources, not a live branch
// and not an authorization to distribute an artifact or deploy it.
type SourceBaseline struct {
	DutyKey
	Version     uint64              `json:"version"`
	Digest      string              `json:"digest,omitempty"`
	Previous    string              `json:"previousDigest,omitempty"`
	DutyVersion uint64              `json:"dutyVersion,omitempty"`
	Actor       string              `json:"actor,omitempty"`
	Reason      string              `json:"reason,omitempty"`
	Report      *ReleaseIntegration `json:"report,omitempty"`
	// In report order. History is re-authorized on these original resources
	// even after the project has selected a different connection.
	Connections []devops.ResourceID `json:"sourceConnectionIds,omitempty"`
}

type SealCommand struct {
	Release      string  `json:"release"`
	Channel      string  `json:"channel"`
	Expected     *uint64 `json:"expectedVersion"`
	DutyVersion  uint64  `json:"dutyVersion"`
	ReportDigest string  `json:"reportDigest"`
	Receipt      string  `json:"jointReceiptDigest"`
	Reason       string  `json:"reason"`
}

func (c SealCommand) Valid() bool {
	return ValidRequirementRelease(c.Release) && (c.Channel == "NORMAL" || c.Channel == "HOTFIX") &&
		c.Expected != nil && *c.Expected < devops.MaximumContractInteger && c.DutyVersion > 0 && c.DutyVersion <= devops.MaximumContractInteger &&
		devops.ValidateDigest("reportDigest", c.ReportDigest) == nil && (c.Receipt == "" || devops.ValidateDigest("jointReceiptDigest", c.Receipt) == nil) &&
		validProjectText(c.Reason, 240, false)
}

// A handover, expired term or changed membership invalidates the intent.
// Resolve this twice, on both sides of the provider observations.
func (s IntegrationSet) CheckSeal(c SealCommand, prior SourceBaseline, duty DutyDecision, actor devops.SubjectRef, at time.Time) error {
	if actor.Kind != devops.SubjectUser || devops.ValidateSubjectRef(actor) != nil {
		return ErrPublicationDenied
	}
	if !c.Valid() {
		return ErrInvalidRequirement
	}
	k := DutyKey{Scope: s.Scope, Project: s.Project, Release: s.Release, Channel: c.Channel}
	if !k.Valid() || c.Release != k.Release || prior.DutyKey != k || prior.Version != *c.Expected ||
		duty.DutyKey != k || duty.Version != c.DutyVersion || at.Before(duty.RecordedAt) || duty.Active == nil ||
		(prior.Report != nil && prior.Report.Digest == c.ReportDigest) {
		return ErrRequirementConflict
	}
	if duty.Active.User != actor.ID || duty.Active.AssignedBy == "" || duty.Active.AssignedBy == actor.ID {
		return ErrPublicationDenied
	}
	heads := make([]RequirementSummary, len(s.Members))
	for i, r := range s.Members {
		heads[i] = r.RequirementSummary
	}
	basis, err := k.Basis(heads, s.Policy.Limits.MaxRequirements)
	if err != nil {
		return err
	}
	if active, _ := duty.Status(at, basis); basis.Coverage != "CURRENT" || active != "ACTIVE" {
		return ErrRequirementConflict
	}
	return nil
}

func (b SourceBaseline) fingerprint() string {
	b.Digest = ""
	data, err := json.Marshal([]any{"source-baseline/v1", b})
	if err != nil {
		return ""
	}
	return ContentDigest(data)
}

// Reject a partial record before deriving historical access decisions.
func (b SourceBaseline) Valid() bool {
	r := b.Report
	if !b.DutyKey.Valid() || b.Version == 0 || b.Version > devops.MaximumContractInteger ||
		b.DutyVersion == 0 || b.DutyVersion > devops.MaximumContractInteger || !validProjectText(b.Reason, 240, false) ||
		devops.ValidateSubjectRef(devops.SubjectRef{Kind: devops.SubjectUser, ID: b.Actor}) != nil ||
		b.Version == 1 && b.Previous != "" || b.Version > 1 && devops.ValidateDigest("previousDigest", b.Previous) != nil ||
		r == nil || r.Scope != b.Scope || r.Project != b.Project || r.Release != b.Release || r.ObservedAt.IsZero() ||
		r.Status != "MERGED" || r.Reconciliation == nil || r.Reconciliation.Status != "MATCHED" ||
		r.Reconciliation.Reason != "" || len(r.Conflicts) != 0 || r.Joint != nil || len(r.Members) == 0 ||
		len(r.Items) == 0 || len(r.Items) > MaximumReleaseInputs || len(r.Items) != len(b.Connections) ||
		len(r.Items) != len(r.Reconciliation.Items) || (len(r.Items) > 1) != (r.Reconciliation.Prior != nil) ||
		devops.ValidateDigest("reportDigest", r.Digest) != nil || b.Digest == "" || b.Digest != b.fingerprint() {
		return false
	}
	for n, item := range r.Items {
		row := r.Reconciliation.Items[n]
		if devops.ValidateID("connection", string(b.Connections[n])) != nil || item.Status != "MERGED" ||
			item.Commit == "" || item.Trial == nil || item.Trial.Status != "PREPARED" || row.Run != item.Run ||
			row.Status != "MATCHED" || row.Archive != item.Trial.ArchiveDigest || devops.ValidateDigest("archive", row.Archive) != nil {
			return false
		}
	}
	return true
}

func (s IntegrationSet) Seal(c SealCommand, prior SourceBaseline, duty DutyDecision, actor devops.SubjectRef, r ReleaseIntegration) (SourceBaseline, error) {
	var zero SourceBaseline
	if err := s.CheckSeal(c, prior, duty, actor, r.ObservedAt); err != nil {
		return zero, err
	}
	if r.Digest != c.ReportDigest || len(r.Items) != len(s.Inputs) || r.Reconciliation == nil || len(s.Members) != len(r.Members) ||
		r.Policy != s.Policy || !slices.EqualFunc(s.Members, r.Members, func(a Requirement, b IntegrationMember) bool {
		return a.ID == b.ID && a.Version == b.Version && a.State == "REVIEWED" && b.DecisionVersion > 0
	}) {
		return zero, ErrRequirementConflict
	}
	v := r.Reconciliation
	if v.Prior == nil && c.Receipt != "" || v.Prior != nil && (v.Prior.Receipt != c.Receipt || v.Prior.Status != "PASSED" || v.Prior.Digest != v.basis || c.Receipt == "") {
		return zero, ErrRequirementConflict
	}
	b := SourceBaseline{DutyKey: duty.DutyKey, Version: prior.Version + 1, Previous: prior.Digest, DutyVersion: duty.Version, Actor: actor.ID, Reason: c.Reason, Report: &r}
	for i, q := range s.Inputs {
		item := r.Items[i]
		if q.Change != item.RequirementChange || q.Commit != item.Commit || q.Binding != item.Binding || !q.Current || !q.Ready || q.Diverged || q.Replay {
			return zero, ErrRequirementConflict
		}
		b.Connections = append(b.Connections, q.Probe.Binding.SourceConnectionID)
	}
	b.Digest = b.fingerprint()
	if !b.Valid() {
		return zero, ErrRequirementConflict
	}
	return b, nil
}
