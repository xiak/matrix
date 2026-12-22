package notificationv1

import "time"

// Reading is a cumulative counter, scoped to a single subscription and process.
// Instance identifies the exclusive interval within that process. A restart,
// concurrent use by another scope or an unsettled attempt breaks the window.
type Reading struct {
	Release    string    `json:"release"`
	Binding    string    `json:"binding"`
	Channel    string    `json:"channel"`
	Instance   string    `json:"instance"`
	At         time.Time `json:"at"`
	Attempts   int64     `json:"attempts"`
	Delivered  int64     `json:"delivered"`
	Accepted   int64     `json:"accepted"`
	SentBytes  int64     `json:"sentBytes"`
	Unresolved int64     `json:"unresolved"`
}
