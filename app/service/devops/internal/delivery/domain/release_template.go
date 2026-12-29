package domain

import (
	"encoding/json"
	"regexp"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A template owns a graph, never the authority, evidence or state of a batch.
type ReleaseTemplateSummary struct {
	ID      devops.ResourceID `json:"templateId"`
	Name    string            `json:"name"`
	Version uint64            `json:"version"`
	Digest  string            `json:"digest"`
	SavedAt time.Time         `json:"savedAt"`
}

type ReleaseTemplate struct {
	Scope   devops.ResourceScope `json:"scope"`
	Project devops.ResourceID    `json:"projectId"`
	ReleaseTemplateSummary
	Graph ReleaseGraph `json:"graph"`
}

// The caller selects a revision. Its name and graph come from that immutable
// project revision, never from a label or a search for a similar graph.
type ReleaseTemplateRef struct {
	ID      devops.ResourceID `json:"templateId"`
	Version uint64            `json:"version"`
	Digest  string            `json:"contentDigest"`
}

type ReleaseTemplateOrigin struct {
	ReleaseTemplateRef
	Name string `json:"name"`
}

func (r ReleaseTemplateRef) valid() bool {
	return ValidTemplateID(r.ID) && r.Version > 0 && r.Version <= devops.MaximumContractInteger &&
		devops.ValidateDigest("contentDigest", r.Digest) == nil
}

func (r ReleaseTemplateOrigin) ValidFor(tenant devops.TenantID, project devops.ResourceID) bool {
	return r.valid() && validProjectText(r.Name, 64, false) && r.ID == templateID(tenant, project, r.Name)
}

func (r ReleaseTemplate) Reference() ReleaseTemplateRef {
	return ReleaseTemplateRef{ID: r.ID, Version: r.Version, Digest: r.Digest}
}

func (r ReleaseTemplate) matches(ref ReleaseTemplateRef, graph ReleaseGraph) bool {
	return r.Reference() == ref && r.Graph.PlanRequired == graph.PlanRequired &&
		slices.Equal(r.Graph.Nodes, graph.Nodes) && slices.Equal(r.Graph.Edges, graph.Edges)
}

type SaveTemplate struct {
	ID       devops.ResourceID `json:"templateId,omitempty"`
	Name     string            `json:"name"`
	Expected *uint64           `json:"expectedVersion"`
	Graph    ReleaseGraph      `json:"graph"`
}

const MaximumReleaseTemplates = 16

var releaseTemplateID = regexp.MustCompile("^tpl-[0-9a-f]{32}$")

func ValidTemplateID(id devops.ResourceID) bool { return releaseTemplateID.MatchString(string(id)) }

func (c SaveTemplate) Valid() bool {
	return c.Expected != nil && *c.Expected < devops.MaximumContractInteger &&
		(*c.Expected == 0 && c.ID == "" || *c.Expected > 0 && ValidTemplateID(c.ID)) &&
		validProjectText(c.Name, 64, false) && c.Graph.Validate(true) == nil
}

// Names are immutable and unique in a project. The server derives the ID so
// a lost creation response cannot leave a retry addressing a second template.
func templateID(tenant devops.TenantID, project devops.ResourceID, name string) devops.ResourceID {
	body, _ := json.Marshal([]string{string(tenant), string(project), name})
	return devops.ResourceID("tpl-" + ContentDigest(body)[7:39])
}

func (r ReleaseTemplate) digest() string {
	r.Digest = ""
	body, _ := json.Marshal(r)
	return ContentDigest(body)
}

func (r ReleaseTemplate) ValidFor(tenant devops.TenantID, project devops.ResourceID) bool {
	return r.Scope.TenantID == tenant && r.Project == project && r.Version > 0 && r.Version <= devops.MaximumContractInteger &&
		validProjectText(r.Name, 64, false) && r.ID == templateID(tenant, project, r.Name) && r.Graph.Validate(true) == nil &&
		!r.SavedAt.IsZero() && r.SavedAt.Location() == time.UTC && r.Digest == r.digest()
}

func (c SaveTemplate) Revision(tenant devops.TenantID, project devops.ResourceID, now time.Time) (ReleaseTemplate, error) {
	if !c.Valid() || now.IsZero() {
		return ReleaseTemplate{}, ErrInvalidFlow
	}
	id := templateID(tenant, project, c.Name)
	if c.ID != "" && c.ID != id {
		return ReleaseTemplate{}, ErrFlowConflict
	}
	r := ReleaseTemplate{Scope: devops.ResourceScope{TenantID: tenant}, Project: project, Graph: c.Graph,
		ReleaseTemplateSummary: ReleaseTemplateSummary{ID: id, Name: c.Name, Version: *c.Expected + 1, SavedAt: now.UTC()}}
	r.Graph.Nodes = slices.Clone(c.Graph.Nodes)
	r.Graph.Edges = slices.Clone(c.Graph.Edges)
	r.Digest = r.digest()
	return r, nil
}
