package postgres

import (
	"context"
	"encoding/json"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

func (value *transaction) NotificationSubscriptions(ctx context.Context, account iamv1.AccountID, user iamv1.PrincipalID, login iamv1.SessionID, topic string, cmd *iamv1.SetNotificationSubscriptionRequest) (iamv1.NotificationSubscriptionCenter, error) {
	var raw []byte
	var result iamv1.NotificationSubscriptionCenter
	var intent []byte
	if cmd != nil {
		var err error
		if intent, err = json.Marshal(cmd); err != nil {
			return result, identityaccess.ErrInvalidArgument
		}
	}
	err := value.tx.QueryRow(ctx, "SELECT iam.notification_preferences($1,$2,$3,$4,$5::jsonb)", account, user, login, topic, intent).Scan(&raw)
	if err != nil {
		return result, mapAuthorizationDatabaseError("access notification subscriptions", err)
	}
	if json.Unmarshal(raw, &result) != nil {
		return iamv1.NotificationSubscriptionCenter{}, identityaccess.ErrUnavailable
	}
	return result, nil
}

func (value *transaction) ReceiveNotificationEvent(ctx context.Context, pin [32]byte, event authority.SubscriptionFact) error {
	_, err := value.tx.Exec(ctx, "SELECT iam.receive_notification_event($1,$2,$3,$4,$5,$6,$7)", event.Account, event.Service, pin[:], event.Resource, event.ID, event.Fact, event.Occurred)
	return mapAuthorizationDatabaseError("receive service notification", err)
}
