package domain

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

var (
	ErrJiraDenied      = errors.New("Jira permission or link unavailable")
	ErrJiraChanged     = errors.New("Jira issue or connection changed")
	ErrJiraUnavailable = errors.New("Jira temporarily unavailable")
	ErrJiraUncertain   = errors.New("Jira transition unconfirmed, verify at source")
	jiraID             = regexp.MustCompile("^[1-9][0-9]{0,18}$")
	jiraProject        = regexp.MustCompile("^[A-Z][A-Z0-9_]{0,31}$")
	jiraKey            = regexp.MustCompile("^[A-Z][A-Z0-9_]{0,31}-[1-9][0-9]{0,18}$")
)

func ValidJiraID(s string) bool      { return jiraID.MatchString(s) }
func ValidJiraKey(s string) bool     { return jiraKey.MatchString(s) }
func ValidJiraProject(s string) bool { return jiraProject.MatchString(s) }

// TicketRevision is a versioned external fact, not an approval or a bearer
// capability. Reconnects invalidate queued effects even for the same user.
type TicketRevision struct {
	Connection string    `json:"connection"`
	Grant      string    `json:"grant"`
	ProjectID  string    `json:"projectId"`
	ID         string    `json:"id"`
	Key        string    `json:"key"`
	StatusID   string    `json:"statusId"`
	Status     string    `json:"status"`
	Updated    time.Time `json:"updatedAt"`
	Digest     string    `json:"digest"`
}

func (r TicketRevision) Valid() bool {
	return devops.ValidateDigest("connection", r.Connection) == nil && devops.ValidateDigest("grant", r.Grant) == nil &&
		ValidJiraID(r.ProjectID) && ValidJiraID(r.ID) && ValidJiraKey(r.Key) && ValidJiraID(r.StatusID) &&
		validProjectText(r.Status, 128, false) && !r.Updated.IsZero() && r.Updated.Location() == time.UTC && devops.ValidateDigest("digest", r.Digest) == nil
}

func (r TicketRevision) SameIssue(v TicketRevision) bool {
	return r.ID == v.ID && r.Key == v.Key && r.ProjectID == v.ProjectID && r.Connection == v.Connection && r.Grant == v.Grant
}

type JiraIssue struct {
	Revision    TicketRevision `json:"revision"`
	Summary     string         `json:"summary"`
	Description string         `json:"description"`
}

func (j JiraIssue) Digest() string {
	j.Revision.Digest = ""
	b, _ := json.Marshal(j)
	return ContentDigest(b)
}

func (j JiraIssue) Valid() bool {
	return j.Revision.Valid() && j.Digest() == j.Revision.Digest && validProjectText(j.Summary, 255, false) &&
		(j.Description == "" || validProjectText(j.Description, 32768, true))
}

// Jira's status ID and transition ID are distinct. A workflow configured
// with a target name must resolve to exactly one available unassisted move.
type JiraMove struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	TargetID      string `json:"targetId"`
	Target        string `json:"target"`
	RequiresInput bool   `json:"requiresInput"`
}

func (m JiraMove) Valid() bool {
	return ValidJiraID(m.ID) && ValidJiraID(m.TargetID) && validProjectText(m.Name, 128, false) && validProjectText(m.Target, 128, false)
}
func (j JiraIssue) Resolve(moves []JiraMove, target string) (JiraMove, error) {
	var out JiraMove
	if !j.Valid() || !validProjectText(target, 64, false) || len(moves) > 128 {
		return out, ErrJiraChanged
	}
	for _, m := range moves {
		if !m.Valid() {
			return JiraMove{}, ErrJiraChanged
		}
		if m.Target != target {
			continue
		}
		if out.ID != "" || m.RequiresInput || m.TargetID == j.Revision.StatusID || strings.EqualFold(m.Target, j.Revision.Status) {
			return JiraMove{}, ErrJiraChanged
		}
		out = m
	}
	if out.ID == "" {
		return out, ErrJiraDenied
	}
	return out, nil
}
