package authority

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

// SubscriptionMail contains no sender-controlled content. Only a verified
// address returned by the committed dispatch claim is eligible.
type SubscriptionMail struct {
	ID, Recipient, Resource, Template, Level string
	Occurred                                 time.Time
}

func (SubscriptionMail) String() string               { return "[REDACTED]" }
func (SubscriptionMail) GoString() string             { return "authority.SubscriptionMail{[REDACTED]}" }
func (SubscriptionMail) MarshalJSON() ([]byte, error) { return nil, ErrSecurityMail }
func (message SubscriptionMail) Valid() bool {
	return ValidNotificationID(message.ID) && iamv1.ValidateSecurityMailAddress(message.Recipient) == nil &&
		iamv1.ValidateID("resourceId", message.Resource) == nil && ValidSubscriptionTemplate(message.Template, message.Level) && !message.Occurred.IsZero()
}

// A subscription can narrow an existing service grant, never create one.
func ValidSubscription(topic string, c iamv1.SetNotificationSubscriptionRequest) bool {
	return c.Enabled != nil && c.ResourceVersion != nil && *c.ResourceVersion >= 0 && *c.ResourceVersion < 9007199254740991 &&
		iamv1.ValidateID("requestId", c.RequestID) == nil &&
		validSelection(topic, c.Scope, c.MinimumLevel, c.ResourceIDs, c.Channels, *c.Enabled) &&
		(!*c.Enabled || c.Scope != iamv1.ScopeSelectedResources || len(c.ResourceIDs) > 0)
}

func validSelection(topic, scope, level string, ids, channels []string, enabled bool) bool {
	if (topic != iamv1.TopicResourceAlert && topic != iamv1.TopicDeploymentResult) ||
		ids == nil || len(ids) > iamv1.MaxSubscribedResources ||
		channels == nil || len(channels) > 2 || (enabled && len(channels) == 0) ||
		!slices.Contains([]string{iamv1.LevelInfo, iamv1.LevelWarning, iamv1.LevelCritical}, level) {
		return false
	}
	if scope != iamv1.ScopeSelectedResources && (scope != iamv1.ScopeAllResources || len(ids) > 0) {
		return false
	}
	for i, id := range ids {
		if iamv1.ValidateID("resourceId", id) != nil || slices.Contains(ids[:i], id) {
			return false
		}
	}
	for i, ch := range channels {
		if (ch != iamv1.ChannelInbox && ch != iamv1.ChannelEmail) || slices.Contains(channels[:i], ch) {
			return false
		}
	}
	return true
}

func ValidSubscriptionCenter(center iamv1.NotificationSubscriptionCenter) bool {
	if center.Resources == nil || len(center.Items) != 2 {
		return false
	}
	allowed := make(map[string]bool, len(center.Resources))
	for _, r := range center.Resources {
		if allowed[r.ID] || iamv1.ValidateID("resourceId", r.ID) != nil || strings.TrimSpace(r.DisplayName) == "" || utf8.RuneCountInString(r.DisplayName) > 128 {
			return false
		}
		allowed[r.ID] = true
	}
	for i, s := range center.Items {
		// A previously selected resource may have been withdrawn since save.
		if !validSelection(s.Topic, s.Scope, s.MinimumLevel, s.ResourceIDs, s.Channels, s.Enabled) ||
			s.ResourceVersion < 0 || s.ResourceVersion > 9007199254740991 || (s.Enabled && s.ResourceVersion == 0) ||
			(i > 0 && center.Items[0].Topic == s.Topic) {
			return false
		}
		for _, id := range s.ResourceIDs {
			if !allowed[id] {
				return false
			}
		}
	}
	return true
}

// SubscriptionFact is the minimal projection of an owner-confirmed event.
// Service identity is independently checked against the pinned TLS certificate,
// resource and topic at commit. No producer-supplied target, link or template.
type SubscriptionFact struct {
	Account, Service, Resource, ID, Fact string
	Occurred                             time.Time
}
