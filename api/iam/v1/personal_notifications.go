package iamv1

import (
	"encoding/json"
	"time"

	"github.com/xiak/matrix/api/contractjson"
)

// PersonalNotification contains only the display code and safe references.
// Delivery never grants access to a resource.
type PersonalNotification struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	GroupID    GroupID    `json:"groupId,omitempty"`
	ResourceID string     `json:"resourceId,omitempty"`
	Level      string     `json:"level,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	ReadAt     *time.Time `json:"readAt,omitempty"`
}

const (
	NotificationGroupJoined      = "GROUP_JOINED"
	NotificationGroupLeft        = "GROUP_LEFT"
	NotificationIDPattern        = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	PersonalNotificationPageSize = 20
	EmptyInbox                   = "empty"
)

type NotificationUnreadCounts struct {
	GroupJoined         int64 `json:"GROUP_JOINED"`
	GroupLeft           int64 `json:"GROUP_LEFT"`
	ResourceWarning     int64 `json:"RESOURCE_WARNING"`
	ResourceCritical    int64 `json:"RESOURCE_CRITICAL"`
	ResourceRecovered   int64 `json:"RESOURCE_RECOVERED"`
	DeploymentSucceeded int64 `json:"DEPLOYMENT_SUCCEEDED"`
	DeploymentFailed    int64 `json:"DEPLOYMENT_FAILED"`
}

type PersonalNotificationList struct {
	UnreadByType        NotificationUnreadCounts `json:"unreadByType"`
	FilteredUnreadCount int64                    `json:"filteredUnreadCount"`
	TotalCount          int64                    `json:"totalCount"`
	APIVersion          string                   `json:"apiVersion"`
	Kind                string                   `json:"kind"`
	UnreadCount         int64                    `json:"unreadCount"`
	Through             string                   `json:"through"`
	Items               []PersonalNotification   `json:"items"`
	NextAfter           string                   `json:"nextAfter,omitempty"`
}

type PersonalNotificationSummary struct {
	APIVersion  string `json:"apiVersion"`
	Kind        string `json:"kind"`
	UnreadCount int64  `json:"unreadCount"`
	Through     string `json:"through"`
}

// MarkAllNotificationsReadRequest only covers the visible snapshot, even
// when the same command is retried after another delivery.
type MarkAllNotificationsReadRequest struct {
	Category   string   `json:"category,omitempty"`
	Type       string   `json:"type,omitempty"`
	Status     string   `json:"status,omitempty"`
	Query      string   `json:"q,omitempty"`
	TitleTypes []string `json:"titleTypes,omitempty"`
	Through    string   `json:"through"`
}

// A malformed optional restriction must never silently become a global write.
func (r *MarkAllNotificationsReadRequest) UnmarshalJSON(data []byte) error {
	type wire MarkAllNotificationsReadRequest
	var v wire
	var fields map[string]json.RawMessage
	if contractjson.DecodeObjectBytes(data, MaxRequestBytes, &v) != nil || json.Unmarshal(data, &fields) != nil {
		return contractjson.ErrInvalidDocument
	}
	for k, value := range map[string]string{"category": v.Category, "type": v.Type, "q": v.Query, "status": v.Status} {
		if fields[k] != nil && value == "" {
			return contractjson.ErrInvalidDocument
		}
	}
	if fields["titleTypes"] != nil && len(v.TitleTypes) == 0 {
		return contractjson.ErrInvalidDocument
	}
	*r = MarkAllNotificationsReadRequest(v)
	return nil
}

type MarkNotificationReadRequest struct{}

// WatchPersonalNotificationsRequest is an observation, never an authority
// to acknowledge messages. Zero unread is distinct from a missing field.
type WatchPersonalNotificationsRequest struct {
	Through     string `json:"through"`
	UnreadCount *int64 `json:"unreadCount"`
}
