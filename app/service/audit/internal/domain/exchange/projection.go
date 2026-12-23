// Package exchange owns the closed evidence views and the pilot subscription
// lifecycle. It has no authority to create source events or execute a product.
package exchange

import (
	"errors"
	"regexp"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

var (
	ErrInvalid   = errors.New("invalid exchange request")
	ErrConflict  = errors.New("exchange evidence conflict")
	ErrForbidden = errors.New("exchange access denied")
	segment      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
)

func Producer(kind string) auditv1.Source {
	for _, item := range auditv1.ExchangePublications() {
		if item.Event.Type == kind {
			contract, ok := auditv1.ContractForAction(item.Action)
			if ok {
				return contract.Source
			}
		}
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
	for _, item := range auditv1.ExchangePublications() {
		if item.Action != e.Action {
			continue
		}
		out.Type, out.DataSchema, out.Subject = item.Event.Type, item.Schema, item.Subject+"/"+e.Target.ID
		switch item.Fields {
		case auditv1.OperationReference:
			if !segment.MatchString(string(e.OperationID)) {
				return auditv1.ExchangeEvent{}, ErrConflict
			}
			out.Data.OperationRef = string(e.OperationID)
		case auditv1.ResultOnly:
		case auditv1.PipelineOutcome:
			out.Data.Outcome, out.Data.Reason = e.Outcome, e.Reason
		default:
			return auditv1.ExchangeEvent{}, ErrForbidden
		}
		return out, nil
	}
	return auditv1.ExchangeEvent{}, ErrForbidden
}
