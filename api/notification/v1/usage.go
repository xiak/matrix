package notificationv1

import "time"

// Reading is a cumulative counter, scoped to a single subscription and process.
// Instance identifies the exclusive interval within that process. A restart,
// concurrent use by another scope or an unsettled attempt breaks the window.
type Transit struct {
	Site     string `json:"site"`
	Sent     int64  `json:"sentBytes"`
	Received int64  `json:"receivedBytes"`
	Returned int64  `json:"returned"`
}

type Reading struct {
	Transit *Transit `json:"transit,omitempty"`
	// Members is only returned to a deployment-wide pool collector.
	Members    map[string]Counters `json:"members,omitempty"`
	Release    string              `json:"release"`
	Binding    string              `json:"binding"`
	Channel    string              `json:"channel"`
	Instance   string              `json:"instance"`
	At         time.Time           `json:"at"`
	Attempts   int64               `json:"attempts"`
	Delivered  int64               `json:"delivered"`
	Accepted   int64               `json:"accepted"`
	SentBytes  int64               `json:"sentBytes"`
	Unresolved int64               `json:"unresolved"`
}

type Counters struct {
	Attempts  int64 `json:"attempts"`
	Delivered int64 `json:"delivered"`
	Accepted  int64 `json:"accepted"`
	SentBytes int64 `json:"sentBytes"`
}
