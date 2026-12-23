// Package exchange owns the closed evidence views and the pilot subscription
// lifecycle. It has no authority to create source events or execute a product.
package exchange

import (
	"errors"
	"regexp"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

const (
	Created   = "com.xiak.matrix.installation.created.v1"
	Ready     = "com.xiak.matrix.installation.ready.v1"
	Completed = "com.xiak.matrix.pipeline-run.completed.v1"
)

var (
	ErrInvalid   = errors.New("invalid exchange request")
	ErrConflict  = errors.New("exchange evidence conflict")
	ErrForbidden = errors.New("exchange access denied")
	segment      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
)

func Producer(kind string) auditv1.Source {
	switch kind {
	case Created, Ready:
		return auditv1.SourcePaaS
	case Completed:
		return auditv1.SourceDevOps
	}
	return ""
}

// Project is called only for records from the authenticated, verified outlet.
// The alias is allocated once per producer and scope by the exchange registry.
func Project(alias string, producer auditv1.Source, e auditv1.Event) (auditv1.ExchangeEvent, error) {
	if !segment.MatchString(alias) || e.TenantID == "" || !segment.MatchString(string(e.EventID)) ||
		!segment.MatchString(e.Target.ID) || auditv1.ValidateEventForSource(producer, e) != nil {
		return auditv1.ExchangeEvent{}, ErrConflict
	}
	out := auditv1.ExchangeEvent{SpecVersion: "1.0", Source: "urn:matrix:source:" + alias, ID: string(e.EventID),
		Time: e.OccurredAt.UTC(), DataContentType: "application/json", Data: auditv1.ExchangeData{Result: e.Result}}
	switch e.Action {
	case auditv1.ActionManagedServiceInstallationCreated:
		if !segment.MatchString(string(e.OperationID)) {
			return auditv1.ExchangeEvent{}, ErrConflict
		}
		out.Type = Created
		out.DataSchema = "urn:matrix:schema:installation-created:1.0.0"
		out.Subject = "service-installations/" + e.Target.ID
		out.Data.OperationRef = string(e.OperationID)
	case auditv1.ActionManagedServiceInstallationReady:
		out.Type = Ready
		out.DataSchema = "urn:matrix:schema:installation-ready:1.0.0"
		out.Subject = "service-installations/" + e.Target.ID
	case auditv1.ActionDevOpsPipelineRunCompleted:
		out.Type = Completed
		out.DataSchema = "urn:matrix:schema:pipeline-run-completed:1.0.0"
		out.Subject = "pipeline-runs/" + e.Target.ID
		out.Data.Outcome = e.Outcome
		out.Data.Reason = e.Reason
	default:
		return auditv1.ExchangeEvent{}, ErrForbidden
	}
	return out, nil
}
