package authority

import (
	"fmt"
	"testing"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

func TestNotificationGrantCanOnlyBeNarrowed(t *testing.T) {
	enabled, disabled, version := true, false, int64(0)
	valid := iamv1.SetNotificationSubscriptionRequest{RequestID: "intent-1", Enabled: &enabled, ResourceVersion: &version,
		Channels: []string{"EMAIL", "INBOX"}, ResourceIDs: []string{"orders"}, Scope: "SELECTED", MinimumLevel: "WARNING"}
	for _, topic := range []string{iamv1.TopicResourceAlert, iamv1.TopicDeploymentResult} {
		if !ValidSubscription(topic, valid) {
			t.Fatal("valid rule rejected")
		}
		off := valid
		off.Enabled = &disabled
		off.Channels, off.ResourceIDs = []string{}, []string{}
		if !ValidSubscription(topic, off) {
			t.Fatal("cannot withdraw after a grant was lost")
		}
		for _, change := range []func(*iamv1.SetNotificationSubscriptionRequest){
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.RequestID = "a/b" },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.ResourceVersion = nil },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.Enabled = nil },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.ResourceIDs = []string{} },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.ResourceIDs = []string{"orders", "orders"} },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.ResourceIDs = []string{"a/b"} },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.MinimumLevel = "ALL" },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.Scope = "ALL" },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.Channels = []string{"SMTP"} },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.Channels = []string{"INBOX", "INBOX"} },
			func(c *iamv1.SetNotificationSubscriptionRequest) { c.Channels = []string{} },
		} {
			modified := valid
			change(&modified)
			if ValidSubscription(topic, modified) {
				t.Fatal("accepted malformed subscription")
			}
		}
	}
	if ValidSubscription("GROUP_JOINED", valid) {
		t.Fatal("mandatory notices became configurable")
	}
	rule := valid
	for i := 1; i <= iamv1.MaxSubscribedResources; i++ {
		rule.ResourceIDs = append(rule.ResourceIDs, fmt.Sprint(i))
		if ValidSubscription("RESOURCE_ALERT", rule) != (i < iamv1.MaxSubscribedResources) {
			t.Fatal("scope limit")
		}
	}
}
