package auditv1

import "time"

type EventID string
type TenantID string
type ActorID string
type DecisionID string
type OperationID string
type Cursor string

type ActorReference struct {
	Type        ActorType             `json:"type"`
	ID          ActorID               `json:"id"`
	RoleSession *RoleSessionReference `json:"roleSession,omitempty"`
	AccessKeyID string                `json:"accessKeyId,omitempty"`
}

type RoleSessionReference struct {
	SessionID                string  `json:"sessionId"`
	SourceUserID             ActorID `json:"sourceUserId,omitempty"`
	SourceServicePrincipalID ActorID `json:"sourceServicePrincipalId,omitempty"`
}

// Lineage is part of the actor identity, not pointer identity or an attribute.
func (actor ActorReference) Equal(other ActorReference) bool {
	if actor.Type != other.Type || actor.ID != other.ID || actor.AccessKeyID != other.AccessKeyID || (actor.RoleSession == nil) != (other.RoleSession == nil) {
		return false
	}
	return actor.RoleSession == nil || *actor.RoleSession == *other.RoleSession
}

type TargetReference struct {
	Kind TargetKind `json:"kind"`
	ID   string     `json:"id"`
	// Only the published primary-recovery facts and current account-root
	// recovery use this resource namespace; it is never chain authority.
	TenantID TenantID `json:"tenantId,omitempty"`
}

// Event contains one sanitized fact. Source is deliberately absent: the
// ingestion boundary derives it exclusively from the service credential.
type Event struct {
	APIVersion     string          `json:"apiVersion"`
	Kind           string          `json:"kind"`
	EventID        EventID         `json:"eventId"`
	TenantID       TenantID        `json:"tenantId,omitempty"`
	InstallationID string          `json:"installationId,omitempty"`
	Actor          ActorReference  `json:"actor"`
	IAMDecisionID  DecisionID      `json:"iamDecisionId,omitempty"`
	Action         Action          `json:"action"`
	Target         TargetReference `json:"target"`
	Result         Result          `json:"result"`
	Outcome        Outcome         `json:"outcome,omitempty"`
	Reason         Reason          `json:"reason,omitempty"`
	RequestDigest  string          `json:"requestDigest"`
	// AuthorityEvidenceDigest binds action-specific producer evidence without
	// exposing that evidence or turning it into a reusable authorization permit.
	AuthorityEvidenceDigest string      `json:"authorityEvidenceDigest,omitempty"`
	RequestID               string      `json:"requestId"`
	CorrelationID           string      `json:"correlationId"`
	OperationID             OperationID `json:"operationId,omitempty"`
	TraceParent             string      `json:"traceparent,omitempty"`
	OccurredAt              time.Time   `json:"occurredAt"`
}

// Equal compares the complete fact, including independently decoded lineage.
func (event Event) Equal(other Event) bool {
	if !event.Actor.Equal(other.Actor) || !event.OccurredAt.Equal(other.OccurredAt) {
		return false
	}
	event.Actor, other.Actor = ActorReference{}, ActorReference{}
	event.OccurredAt, other.OccurredAt = time.Time{}, time.Time{}
	return event == other
}

type AuditRecord struct {
	APIVersion    string          `json:"apiVersion"`
	Kind          string          `json:"kind"`
	Source        Source          `json:"source"`
	Sequence      uint64          `json:"sequence"`
	Event         Event           `json:"event"`
	ContentDigest string          `json:"contentDigest"`
	PreviousHash  string          `json:"previousHash"`
	RecordHash    string          `json:"recordHash"`
	IngestedAt    time.Time       `json:"ingestedAt"`
	Retention     RetentionPolicy `json:"retention"`
}

type IngestionResult struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Outcome    IngestionOutcome `json:"outcome"`
	Record     AuditRecord      `json:"record"`
}

// IngestBatchRequest contains ready IAM events for one audit chain.
type IngestBatchRequest struct {
	Events []Event `json:"events"`
}

// IngestBatchResult returns a committed receipt in each input position.
type IngestBatchResult struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Results    []IngestionResult `json:"results"`
}

type QueryRecordsRequest struct {
	PageSize int             `json:"pageSize"`
	Cursor   Cursor          `json:"cursor,omitempty"`
	From     *time.Time      `json:"from,omitempty"`
	To       *time.Time      `json:"to,omitempty"`
	Action   Action          `json:"action,omitempty"`
	Actor    *ActorReference `json:"actor,omitempty"`
}

type RecordPage struct {
	APIVersion         string        `json:"apiVersion"`
	Kind               string        `json:"kind"`
	TenantID           TenantID      `json:"tenantId,omitempty"`
	InstallationID     string        `json:"installationId,omitempty"`
	Records            []AuditRecord `json:"records"`
	OmittedRecordCount int           `json:"omittedRecordCount,omitempty"`
	NextCursor         Cursor        `json:"nextCursor,omitempty"`
}

type VerifyChainRequest struct {
	FromSequence   uint64 `json:"fromSequence"`
	MaximumRecords int    `json:"maximumRecords"`
}

type ChainVerification struct {
	APIVersion        string            `json:"apiVersion"`
	Kind              string            `json:"kind"`
	TenantID          TenantID          `json:"tenantId,omitempty"`
	InstallationID    string            `json:"installationId,omitempty"`
	State             VerificationState `json:"state"`
	FromSequence      uint64            `json:"fromSequence"`
	ToSequence        uint64            `json:"toSequence"`
	RecordCount       int               `json:"recordCount"`
	FirstPreviousHash string            `json:"firstPreviousHash"`
	LastRecordHash    string            `json:"lastRecordHash"`
	Complete          bool              `json:"complete"`
	NextSequence      *uint64           `json:"nextSequence,omitempty"`
	VerifiedAt        time.Time         `json:"verifiedAt"`
}

// VerifyInstallationRequest identifies one exact PaaS Deployment acceptance
// fact. Tenant and verifier actor remain IAM authority.
type VerifyInstallationRequest struct {
	InstallationID string      `json:"installationId"`
	OperationID    OperationID `json:"operationId"`
	DeploymentID   string      `json:"deploymentId"`
}

type InstallationVerification struct {
	APIVersion     string                        `json:"apiVersion"`
	Kind           string                        `json:"kind"`
	InstallationID string                        `json:"installationId"`
	OperationID    OperationID                   `json:"operationId"`
	DeploymentID   string                        `json:"deploymentId"`
	State          InstallationVerificationState `json:"state"`
	EventID        EventID                       `json:"eventId,omitempty"`
	IAMDecisionID  DecisionID                    `json:"iamDecisionId,omitempty"`
	RecordSequence uint64                        `json:"recordSequence,omitempty"`
	FromSequence   uint64                        `json:"fromSequence,omitempty"`
	ToSequence     uint64                        `json:"toSequence,omitempty"`
	RecordHash     string                        `json:"recordHash,omitempty"`
	CheckedAt      time.Time                     `json:"checkedAt"`
}

type Readiness struct {
	APIVersion    string         `json:"apiVersion"`
	Kind          string         `json:"kind"`
	State         ReadinessState `json:"state"`
	SchemaVersion uint64         `json:"schemaVersion"`
	CheckedAt     time.Time      `json:"checkedAt"`
}

type Problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Code      string `json:"code"`
	Detail    string `json:"detail,omitempty"`
	RequestID string `json:"requestId"`
}

// TimelineRequest selects only the caller's current tenant. A cursor cannot
// switch principals or policies and never carries a readable chain position.
type TimelineRequest struct {
	PageSize int    `json:"pageSize"`
	Cursor   string `json:"cursor,omitempty"`
}

type TimelineEntry struct {
	Action      Action      `json:"action"`
	Result      Result      `json:"result"`
	OccurredAt  time.Time   `json:"occurredAt"`
	RequestID   string      `json:"requestId"`
	DecisionID  DecisionID  `json:"decisionId,omitempty"`
	ResourceID  string      `json:"resourceId,omitempty"`
	OperationID OperationID `json:"operationId,omitempty"`
	Outcome     Outcome     `json:"outcome,omitempty"`
	Reason      Reason      `json:"reason,omitempty"`
}

type TimelinePage struct {
	SitesEnabled bool            `json:"sitesEnabled,omitempty"`
	TenantID     TenantID        `json:"tenantId"`
	APIVersion   string          `json:"apiVersion"`
	Kind         string          `json:"kind"`
	Entries      []TimelineEntry `json:"entries"`
	NextCursor   string          `json:"nextCursor,omitempty"`
}

// ExchangeEvent is the closed CloudEvents 1.0 view of a committed fact.
// Original IAM decisions and producer request material never leave Audit.
type ExchangeEvent struct {
	SpecVersion     string       `json:"specversion"`
	Source          string       `json:"source"`
	ID              string       `json:"id"`
	Type            string       `json:"type"`
	Subject         string       `json:"subject"`
	Time            time.Time    `json:"time"`
	DataSchema      string       `json:"dataschema"`
	DataContentType string       `json:"datacontenttype"`
	Data            ExchangeData `json:"data"`
}
type ExchangeData struct {
	Result       Result  `json:"result"`
	OperationRef string  `json:"operationRef,omitempty"`
	Outcome      Outcome `json:"outcome,omitempty"`
	Reason       Reason  `json:"reason,omitempty"`
}

// ExchangePublications is the closed product export list. The underlying
// action contract owns producer and result. Projection and OpenAPI consume
// the same field sets. Adding an audit action alone never grants export.
type ExchangeFields string

const (
	ResultOnly         ExchangeFields = "result"
	OperationReference ExchangeFields = "operationRef"
	PipelineOutcome    ExchangeFields = "outcome"
)

type ExchangeEventType struct {
	Type  string `json:"type"`
	Label string `json:"label"`
}

type ExchangePublication struct {
	Action          Action
	Event           ExchangeEventType
	Schema, Subject string
	Fields          ExchangeFields
}

func ExchangePublications() []ExchangePublication {
	return []ExchangePublication{
		{ActionManagedServiceInstallationCreated, ExchangeEventType{"com.xiak.matrix.installation.created.v1", "created"}, "urn:matrix:schema:installation-created:1.0.0", "service-installations", OperationReference},
		{ActionManagedServiceInstallationReady, ExchangeEventType{"com.xiak.matrix.installation.ready.v1", "ready"}, "urn:matrix:schema:installation-ready:1.0.0", "service-installations", ResultOnly},
		{ActionDevOpsPipelineRunCompleted, ExchangeEventType{"com.xiak.matrix.pipeline-run.completed.v1", "run"}, "urn:matrix:schema:pipeline-run-completed:1.0.0", "pipeline-runs", PipelineOutcome},
	}
}

// ExchangeRoute is a public offer, not a driver name or credential. The
// digest pins its approved delivery profile. A different epoch needs preview.
type ExchangeRoute struct {
	ID      string `json:"id"`
	Epoch   uint64 `json:"epoch"`
	Digest  string `json:"digest"`
	Durable bool   `json:"durable"`
}

// ExchangeRequest never accepts an account, a publisher fact, a receipt or
// a network address. The only destination is the local read-only projection.
type ExchangeRequest struct {
	Subscription  string         `json:"subscription,omitempty"`
	Route         *ExchangeRoute `json:"route,omitempty"`
	RatePerSecond int            `json:"ratePerSecond,omitempty"`
	ReplayID      string         `json:"replayId,omitempty"`
	ReplayLimit   int            `json:"replayLimit,omitempty"`
	Command       string         `json:"command"`
	Producer      Source         `json:"producer"`
	RequestID     string         `json:"requestId,omitempty"`
	Revision      uint64         `json:"revision,omitempty"`
	EventType     string         `json:"eventType,omitempty"`
	SubjectPrefix string         `json:"subjectPrefix,omitempty"`
	Destination   string         `json:"destination,omitempty"`
	DeliveryID    string         `json:"deliveryId,omitempty"`
}

type ExchangeDelivery struct {
	CanRedrive        bool          `json:"canRedrive"`
	Attempts          int           `json:"attempts"`
	Failure           string        `json:"failure,omitempty"`
	RetryAt           *time.Time    `json:"retryAt,omitempty"`
	Redrive           string        `json:"redrive,omitempty"`
	CanApproveRedrive bool          `json:"canApproveRedrive"`
	ID                string        `json:"id"`
	State             string        `json:"state"`
	Event             ExchangeEvent `json:"event"`
	Receipt           string        `json:"receipt,omitempty"`
}

// ExchangeReplay is scoped to the caller's read-only rebuild. The digest
// covers the fixed, ordered set and is never accepted as a delivery receipt.
type ExchangeReplay struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	Revision  uint64    `json:"revision"`
	Selected  int       `json:"selected"`
	Completed int       `json:"completed"`
	ExpiresAt time.Time `json:"expiresAt"`
	Digest    string    `json:"digest,omitempty"`
}

type ExchangeStatus struct {
	EventTypes    []ExchangeEventType `json:"eventTypes"`
	Routes        []ExchangeRoute     `json:"routes"`
	Subscription  string              `json:"subscription"`
	Subscriptions []string            `json:"subscriptions"`
	Route         *ExchangeRoute      `json:"route,omitempty"`
	RatePerSecond int                 `json:"ratePerSecond"`
	CanReplay     bool                `json:"canReplay"`
	Replay        *ExchangeReplay     `json:"replay,omitempty"`
	TenantID      TenantID            `json:"tenantId"`
	Producer      Source              `json:"producer"`
	Source        string              `json:"source,omitempty"`
	Revision      uint64              `json:"revision"`
	State         string              `json:"state"`
	EventType     string              `json:"eventType,omitempty"`
	SubjectPrefix string              `json:"subjectPrefix,omitempty"`
	Destination   string              `json:"destination,omitempty"`
	CanApprove    bool                `json:"canApprove"`
	CanOperate    bool                `json:"canOperate"`
	More          bool                `json:"more"`
	Deliveries    []ExchangeDelivery  `json:"deliveries"`
}

// SiteRequest manages a pre-provisioned, tenant-local Linux file source.
// Neither an account, file path, destination nor credential can be supplied.
type SiteRequest struct {
	Command   string `json:"command"`
	Name      string `json:"name"`
	Revision  int64  `json:"revision,omitempty"`
	RequestID string `json:"requestId,omitempty"`
}
type SiteStatus struct {
	TenantID               TenantID          `json:"tenantId"`
	Name                   string            `json:"name"`
	Source                 string            `json:"source"`
	State                  string            `json:"state"`
	Revision               int64             `json:"revision"`
	Epoch                  int64             `json:"epoch"`
	CertificateFingerprint string            `json:"certificateFingerprint"`
	CanRequest             bool              `json:"canRequest"`
	CanApprove             bool              `json:"canApprove"`
	CanRevoke              bool              `json:"canRevoke"`
	Coverage               string            `json:"coverage"`
	LastContact            *time.Time        `json:"lastContact,omitempty"`
	Position               int64             `json:"position"`
	Receipt                string            `json:"receipt,omitempty"`
	Verified               bool              `json:"verified"`
	Recent                 []SiteObservation `json:"recent"`
}
type SiteObservation struct {
	Sequence   int64     `json:"sequence"`
	OccurredAt time.Time `json:"occurredAt"`
	ReceivedAt time.Time `json:"receivedAt"`
	Method     string    `json:"method"`
	Status     int       `json:"status"`
	RequestID  string    `json:"requestId"`
}
