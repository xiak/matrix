package authority

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

// PersonalNotificationRule matches a versioned domain fact and a recipient
// relation resolved by its trusted adapter. There is no wildcard source,
// free-form payload or caller-supplied delivery address.
type PersonalNotificationRule struct {
	Fact       string   `json:"fact"`
	Version    int      `json:"version"`
	Recipient  string   `json:"recipient"`
	Template   string   `json:"template"`
	Topic      string   `json:"topic,omitempty"`
	Level      string   `json:"level,omitempty"`
	Schema     string   `json:"schema,omitempty"`
	Result     string   `json:"result,omitempty"`
	Thresholds []string `json:"thresholds,omitempty"`
}

func serviceRule(fact iamv1.NotificationFact, topic, level, template string) PersonalNotificationRule {
	levels := []string{iamv1.LevelInfo}
	if level != iamv1.LevelInfo {
		levels = append(levels, iamv1.LevelWarning)
	}
	if level == iamv1.LevelCritical {
		levels = append(levels, iamv1.LevelCritical)
	}
	return PersonalNotificationRule{Fact: fact.EventType(), Version: 1, Recipient: "RESOURCE_SUBSCRIBER", Template: template,
		Topic: topic, Level: level, Schema: fact.Schema(), Result: string(fact.Result()), Thresholds: levels}
}

func PersonalNotificationRules() []PersonalNotificationRule {
	return []PersonalNotificationRule{
		{Fact: "iam.group-membership.created", Version: 1, Recipient: "AFFECTED_MEMBER", Template: iamv1.NotificationGroupJoined},
		{Fact: "iam.group-membership.removed", Version: 1, Recipient: "AFFECTED_MEMBER", Template: iamv1.NotificationGroupLeft},
		serviceRule(iamv1.ResourceWarning, iamv1.TopicResourceAlert, iamv1.LevelWarning, iamv1.NotificationResourceWarning),
		serviceRule(iamv1.ResourceCritical, iamv1.TopicResourceAlert, iamv1.LevelCritical, iamv1.NotificationResourceCritical),
		serviceRule(iamv1.ResourceRecovered, iamv1.TopicResourceAlert, iamv1.LevelInfo, iamv1.NotificationResourceRecovered),
		serviceRule(iamv1.DeploymentSucceeded, iamv1.TopicDeploymentResult, iamv1.LevelInfo, iamv1.NotificationDeploymentSucceeded),
		serviceRule(iamv1.DeploymentFailed, iamv1.TopicDeploymentResult, iamv1.LevelCritical, iamv1.NotificationDeploymentFailed),
	}
}

// The same closed set restricts both a list and an acknowledgement.
// Localized title matches can only widen a keyword within this set.
type InboxFilter struct {
	Category, Type, Status, Query string
	TitleTypes                    []string
}

func (f InboxFilter) Templates() ([]string, bool) {
	if f.Status != "" && f.Status != "READ" && f.Status != "UNREAD" {
		return nil, false
	}
	q := strings.TrimSpace(f.Query)
	if !utf8.ValidString(f.Query) || utf8.RuneCountInString(f.Query) > 128 || strings.IndexFunc(f.Query, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 ||
		(q == "" && (f.Query != "" || len(f.TitleTypes) > 0)) {
		return nil, false
	}
	rules := PersonalNotificationRules()
	if len(f.TitleTypes) > len(rules) {
		return nil, false
	}
	known := map[string]bool{}
	var kinds []string
	for _, rule := range rules {
		category := rule.Topic
		if category == "" {
			category = "ACCOUNT_ACCESS"
		}
		known[rule.Template] = true
		if (f.Category == "" || f.Category == category) && (f.Type == "" || f.Type == rule.Template) {
			kinds = append(kinds, rule.Template)
		}
	}
	for _, t := range f.TitleTypes {
		if !known[t] {
			return nil, false
		}
		delete(known, t)
	}
	return kinds, len(kinds) > 0
}

var notificationID = regexp.MustCompile(iamv1.NotificationIDPattern)

func ValidNotificationID(id string) bool { return notificationID.MatchString(id) }

func ValidDeliveryBoundary(id string) bool { return id == iamv1.EmptyInbox || ValidNotificationID(id) }

// ValidPersonalInbox rejects inconsistent storage responses before returning
// a page or acknowledging a command. Delivery position, not wall time, orders
// messages. A concurrent writer may have started its transaction earlier.
func ValidPersonalInbox(page iamv1.PersonalNotificationList, unreadOnly bool) bool {
	if page.Items == nil || len(page.Items) > 51 || !ValidDeliveryBoundary(page.Through) ||
		page.UnreadCount < 0 || page.UnreadCount > 9007199254740991 ||
		(page.Through == iamv1.EmptyInbox && (page.UnreadCount != 0 || len(page.Items) != 0)) {
		return false
	}
	seen := make(map[string]bool, len(page.Items))
	var unread int64
	for _, item := range page.Items {
		if !ValidNotificationID(item.ID) || seen[item.ID] || item.CreatedAt.IsZero() {
			return false
		}
		seen[item.ID] = true
		switch item.Type {
		case iamv1.NotificationGroupJoined, iamv1.NotificationGroupLeft:
			if item.ResourceID != "" || item.Level != "" || iamv1.ValidateID("groupId", string(item.GroupID)) != nil {
				return false
			}
		default:
			if item.GroupID != "" || iamv1.ValidateID("resourceId", item.ResourceID) != nil || !ValidSubscriptionTemplate(item.Type, item.Level) {
				return false
			}
		}
		if item.ReadAt == nil {
			unread++
		} else if unreadOnly || item.ReadAt.Before(item.CreatedAt) {
			return false
		}
	}
	return unread <= page.UnreadCount
}

func ValidSubscriptionTemplate(template, level string) bool {
	for _, r := range PersonalNotificationRules() {
		if r.Topic != "" && r.Template == template && r.Level == level {
			return true
		}
	}
	return false
}
