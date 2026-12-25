package iamv1

import (
	"errors"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
)

// NotificationFact identifies an owner-confirmed transition, not a
// telemetry sample. Producers persist the returned CloudEvent with their
// committed transition and retry the original envelope on uncertain delivery.
type NotificationFact string

const (
	ResourceWarning     NotificationFact = "resource.warning"
	ResourceCritical    NotificationFact = "resource.critical"
	ResourceRecovered   NotificationFact = "resource.recovered"
	DeploymentSucceeded NotificationFact = "deployment.succeeded"
	DeploymentFailed    NotificationFact = "deployment.failed"
)

func (f NotificationFact) EventType() string { return "com.xiak.matrix." + string(f) + ".v1" }
func (f NotificationFact) Schema() string    { return "urn:matrix:schema:" + string(f) + ":1.0.0" }
func (f NotificationFact) Result() auditv1.Result {
	switch f {
	case ResourceWarning, ResourceCritical, DeploymentFailed:
		return auditv1.ResultFailed
	case ResourceRecovered, DeploymentSucceeded:
		return auditv1.ResultSucceeded
	default:
		return ""
	}
}

const NotificationSourcePrefix = "urn:matrix:notification:"
const NotificationResourcePrefix = "resources/"
const NotificationEventPath = "/internal/v1/notification-events"

func NewNotificationEvent(account AccountID, service, resource, id string, fact NotificationFact, occurred time.Time) (auditv1.ExchangeEvent, error) {
	if fact.Result() == "" || ValidateID("accountId", string(account)) != nil || ValidateID("serviceId", service) != nil ||
		ValidateID("resourceId", resource) != nil || ValidateID("eventId", id) != nil || occurred.IsZero() {
		return auditv1.ExchangeEvent{}, errors.New("invalid notification event")
	}
	return auditv1.ExchangeEvent{SpecVersion: "1.0", Source: NotificationSourcePrefix + string(account) + "/" + service,
		ID: id, Subject: NotificationResourcePrefix + resource, Type: fact.EventType(), Time: occurred.UTC().Truncate(time.Microsecond),
		DataSchema: fact.Schema(), DataContentType: "application/json", Data: auditv1.ExchangeData{Result: fact.Result()}}, nil
}

const (
	TopicResourceAlert              = "RESOURCE_ALERT"
	TopicDeploymentResult           = "DEPLOYMENT_RESULT"
	LevelInfo                       = "INFO"
	LevelWarning                    = "WARNING"
	LevelCritical                   = "CRITICAL"
	ChannelInbox                    = "INBOX"
	ChannelEmail                    = "EMAIL"
	ScopeAllResources               = "ALL"
	ScopeSelectedResources          = "SELECTED"
	MaxSubscribedResources          = 50
	NotificationResourceWarning     = "RESOURCE_WARNING"
	NotificationResourceCritical    = "RESOURCE_CRITICAL"
	NotificationResourceRecovered   = "RESOURCE_RECOVERED"
	NotificationDeploymentSucceeded = "DEPLOYMENT_SUCCEEDED"
	NotificationDeploymentFailed    = "DEPLOYMENT_FAILED"
)

type NotificationResource struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type NotificationSubscriptionCenter struct {
	APIVersion     string                     `json:"apiVersion"`
	Kind           string                     `json:"kind"`
	Resources      []NotificationResource     `json:"resources"`
	EmailAvailable bool                       `json:"emailAvailable"`
	Items          []NotificationSubscription `json:"items"`
}

type NotificationSubscription struct {
	Topic           string   `json:"topic"`
	Enabled         bool     `json:"enabled"`
	Scope           string   `json:"scope"`
	ResourceIDs     []string `json:"resourceIds"`
	MinimumLevel    string   `json:"minimumLevel"`
	Channels        []string `json:"channels"`
	ResourceVersion int64    `json:"resourceVersion"`
}

// A missing enabled flag must never be interpreted as an unsubscribe.
// Version zero explicitly creates a preference on first save.
type SetNotificationSubscriptionRequest struct {
	RequestID       string   `json:"requestId"`
	Enabled         *bool    `json:"enabled"`
	Scope           string   `json:"scope"`
	ResourceIDs     []string `json:"resourceIds"`
	MinimumLevel    string   `json:"minimumLevel"`
	Channels        []string `json:"channels"`
	ResourceVersion *int64   `json:"resourceVersion"`
}
