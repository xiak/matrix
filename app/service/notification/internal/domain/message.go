// Package domain defines the notification contract independently of the queue.
package domain

import (
	"errors"
	"regexp"
	"time"
)

var (
	Denied   = errors.New("denied")
	Upgraded = errors.New("subscription_upgraded")
	Invalid  = errors.New("invalid_notification")
	Conflict = errors.New("message_conflict")
	Limited  = errors.New("quota_exceeded")
	Missing  = errors.New("unknown_message")
	key      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$`)
)

func ValidKey(id string) bool { return key.MatchString(id) }

type Message struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Channel string `json:"channel"`
}

func (m Message) Title() string {
	switch m.Kind {
	case "audit.failure":
		return "业务操作失败，请前往审计工作区核查"
	case "audit.denied":
		return "业务操作被拒绝，请前往审计工作区核查"
	case "tenant.invitation":
		return "有新的企业成员邀请，请前往租户工作区处理"
	}
	return ""
}
func (m Message) Valid() bool {
	return ValidKey(m.ID) && m.Title() != "" && (m.Channel == "inbox" || m.Channel == "webhook" || m.Channel == "email")
}

type Receipt struct {
	Message
	// Reclaimed is local claim metadata. It is never part of a customer receipt.
	Reclaimed bool       `json:"-"`
	State     string     `json:"state"`
	Title     string     `json:"title"`
	Attempts  int        `json:"attempts"`
	Replays   int        `json:"replays"`
	Accepted  time.Time  `json:"accepted"`
	Delivered *time.Time `json:"delivered,omitempty"`
}

func (m Message) Accept(now time.Time) (Receipt, error) {
	if !m.Valid() {
		return Receipt{}, Invalid
	}
	return Receipt{Message: m, Title: m.Title(), State: "pending", Accepted: now.UTC()}, nil
}

const MaxAttempts = 4

func (r Receipt) Finish(now time.Time, success bool) (Receipt, time.Duration, error) {
	if r.State != "pending" && r.State != "retry" {
		return r, 0, Conflict
	}
	r.Attempts++
	if success {
		at := now.UTC()
		r.Delivered = &at
		r.State = "delivered"
		return r, 0, nil
	}
	if r.Attempts%MaxAttempts == 0 {
		r.State = "dead"
		return r, 0, nil
	}
	r.State = "retry"
	return r, time.Second << ((r.Attempts - 1) % MaxAttempts), nil
}
func (r Receipt) Replay() (Receipt, error) {
	if r.State != "dead" {
		return r, Conflict
	}
	r.Replays++
	r.State = "pending"
	return r, nil
}
