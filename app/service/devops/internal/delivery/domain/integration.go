package domain

import (
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// The installed reader never takes a URL, a branch choice or a credential
// from a project. The connection must match the operator's own configuration.
type MergeProbe struct {
	Scope            devops.ResourceScope         `json:"scope"`
	ConnectionDigest string                       `json:"connectionDigest"`
	Binding          devops.RepositoryBindingSpec `json:"binding"`
	Number           uint64                       `json:"changeNumber"`
}

func (q MergeProbe) Matches(scope devops.ResourceScope, id devops.ResourceID, source devops.SourceConnectionSpec) bool {
	return q.Scope == scope && q.Binding.SourceConnectionID == id && devops.ValidateRepositoryBindingSpec(q.Binding) == nil &&
		devops.ValidateSourceConnectionSpec(source) == nil && q.ConnectionDigest == SourceSpecDigest(source) && q.Number > 0 && q.Number <= devops.MaximumContractInteger
}

func SourceSpecDigest(s devops.SourceConnectionSpec) string {
	b, _ := json.Marshal(s)
	return ContentDigest(b)
}

// A short-lived observation, never a lock, merge instruction or release vote.
type MergeObservation struct {
	Head             string `json:"head"`
	Base             string `json:"base"`
	State            string `json:"state"`
	Mergeable        *bool  `json:"mergeable,omitempty"`
	ReviewsSatisfied bool   `json:"reviewsSatisfied"`
}

// Facts captured together under a tenant transaction. A successful replay
// can be viewed but cannot supersede an original MR check.
type IntegrationInput struct {
	Change                                       RequirementChange
	Probe                                        MergeProbe
	Binding                                      devops.ResourceID
	Head, Base, Commit                           string
	Check                                        devops.PipelineRunState
	Replay, Current, Ready, MergeSeen, BaseMoved bool
}

func (v IntegrationInput) Item() IntegrationItem {
	i := IntegrationItem{RequirementChange: v.Change, Binding: v.Binding, Number: v.Probe.Number, Head: v.Head, Base: v.Base, Check: v.Check}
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
