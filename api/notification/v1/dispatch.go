package notificationv1

// A deployment authenticates with the runtime credential for this release.
// Only a sealed outbox can acknowledge a pending cancellation.
type DispatchRequest struct {
	Release  string `json:"release"`
	Drained  string `json:"drained,omitempty"`
	Revision int64  `json:"revision,omitempty"`
}
type Assignment struct {
	Pool     int    `json:"pool"`
	Tenant   string `json:"tenant"`
	Consumer string `json:"consumer"`
	Draining bool   `json:"draining,omitempty"`
}

// ReservedPools includes inactive reservations and upgrade rollback holds.
// A temporary split may only use a pool numbered above that boundary.
type Forecast struct {
	LeadMillis     int64 `json:"leadMillis"`
	BurstPerSecond int64 `json:"burstPerSecond"`
	ReservedPools  int   `json:"reservedPools"`
	MaxPools       int   `json:"maxPools"`
}
type DispatchPlan struct {
	Forecast    *Forecast             `json:"forecast,omitempty"`
	Release     string                `json:"release"`
	Revision    int64                 `json:"revision"`
	IdleSeconds int64                 `json:"idleSeconds"`
	Assignments map[string]Assignment `json:"assignments"`
}
