package identityaccess

import (
	"context"
	"slices"
	"strings"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

func (service *Authority) NotificationSubscriptions(ctx context.Context, credential iamv1.Secret, topic string, cmd *iamv1.SetNotificationSubscriptionRequest) (iamv1.NotificationSubscriptionCenter, error) {
	var out iamv1.NotificationSubscriptionCenter
	if cmd != nil {
		if !authority.ValidSubscription(topic, *cmd) {
			return out, ErrInvalidArgument
		}
		normalized := *cmd
		normalized.Channels = slices.Clone(cmd.Channels)
		normalized.ResourceIDs = slices.Clone(cmd.ResourceIDs)
		slices.Sort(normalized.Channels)
		slices.Sort(normalized.ResourceIDs)
		cmd = &normalized
	} else if topic != "" {
		return out, ErrInvalidArgument
	}
	err := service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		binding, err := service.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		s := binding.Subject
		if s.Principal.Status != iamv1.PrincipalActive || s.Organization.Status != iamv1.AccountActive {
			return ErrUnauthenticated
		}
		if s.Principal.MustChangePassword {
			return ErrForbidden
		}
		center, err := tx.NotificationSubscriptions(ctx, s.Organization.ID, s.Principal.ID, s.Session.ID, topic, cmd)
		if err != nil {
			return err
		}
		if !authority.ValidSubscriptionCenter(center) {
			return ErrUnavailable
		}
		center.APIVersion, center.Kind = iamv1.APIVersion, "NotificationSubscriptionCenter"
		out = center
		return nil
	})
	if err != nil {
		return iamv1.NotificationSubscriptionCenter{}, err
	}
	return out, nil
}

// AcceptNotificationEvent is only called on the mutually authenticated
// listener. The certificate pin is transport evidence, never a payload field.
func (service *Authority) AcceptNotificationEvent(ctx context.Context, pin [32]byte, event auditv1.ExchangeEvent) error {
	fact, ok := subscriptionEvent(event)
	if !ok || pin == [32]byte{} {
		return ErrInvalidArgument
	}
	return service.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		return tx.ReceiveNotificationEvent(ctx, pin, fact)
	})
}

func subscriptionEvent(event auditv1.ExchangeEvent) (authority.SubscriptionFact, bool) {
	var empty authority.SubscriptionFact
	source, registered := strings.CutPrefix(event.Source, iamv1.NotificationSourcePrefix)
	account, service, ok := strings.Cut(source, "/")
	resource, subject := strings.CutPrefix(event.Subject, iamv1.NotificationResourcePrefix)
	if !ok || !registered || !subject ||
		iamv1.ValidateID("accountId", account) != nil || iamv1.ValidateID("serviceId", service) != nil ||
		iamv1.ValidateID("resourceId", resource) != nil || iamv1.ValidateID("eventId", event.ID) != nil ||
		event.SpecVersion != "1.0" || event.DataContentType != "application/json" || event.Time.IsZero() ||
		event.Time.Nanosecond()%1000 != 0 || event.Data.OperationRef != "" || event.Data.Reason != "" || event.Data.Outcome != "" {
		return empty, false
	}
	for _, rule := range authority.PersonalNotificationRules() {
		if rule.Topic != "" && event.Type == rule.Fact && event.DataSchema == rule.Schema && string(event.Data.Result) == rule.Result {
			return authority.SubscriptionFact{Account: account, Service: service, Resource: resource, ID: event.ID, Fact: rule.Fact, Occurred: event.Time.UTC()}, true
		}
	}
	return empty, false
}
