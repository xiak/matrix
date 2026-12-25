package identityaccess

import (
	"context"
	"errors"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

var ErrNotificationNotFound = errors.New("personal notification not found")
var ErrInboxBusy = errors.New("personal inbox observer limit reached")

// InboxObservation is populated only from a verified session and an actual
// server snapshot. The storage adapter can wake a request but cannot authorize it.
type InboxObservation struct {
	Account     iamv1.AccountID
	User        iamv1.PrincipalID
	Session     iamv1.SessionID
	Through     string
	UnreadCount int64
}

// A cursor, read target and snapshot boundary are opaque, mailbox-local
// notification references. Identity never comes from a URI or request body.
type InboxRequest struct {
	Action      InboxAction
	Reference   string
	UnreadOnly  bool
	Filter      authority.InboxFilter
	PageSize    int
	UnreadCount *int64
}

type InboxAction string

const (
	ListNotifications        InboxAction = "list"
	CountNotifications       InboxAction = "count"
	WatchNotifications       InboxAction = "watch"
	ReadNotification         InboxAction = "read"
	ReadNotificationsThrough InboxAction = "readAll"
)

func (q InboxRequest) valid() bool {
	if _, ok := q.Filter.Templates(); !ok {
		return false
	}
	if q.PageSize != 0 && (q.Action != ListNotifications || (q.PageSize != 10 && q.PageSize != 20 && q.PageSize != 50)) {
		return false
	}
	if q.UnreadOnly && q.Filter.Status != "" {
		return false
	}
	if q.Action != ListNotifications && q.Action != ReadNotificationsThrough && (q.Filter.Category != "" || q.Filter.Type != "" || q.Filter.Query != "" || q.Filter.Status != "") {
		return false
	}
	if (q.UnreadOnly && q.Action != ListNotifications) || (q.UnreadCount != nil && q.Action != WatchNotifications) {
		return false
	}
	switch q.Action {
	case ListNotifications:
		return q.Reference == "" || authority.ValidNotificationID(q.Reference)
	case CountNotifications:
		return q.Reference == ""
	case ReadNotification:
		return authority.ValidNotificationID(q.Reference)
	case WatchNotifications:
		return q.UnreadCount != nil && *q.UnreadCount >= 0 && *q.UnreadCount <= 9007199254740991 && authority.ValidDeliveryBoundary(q.Reference)
	case ReadNotificationsThrough:
		return authority.ValidDeliveryBoundary(q.Reference)
	}
	return false
}

// PersonalInbox runs in the same serializable transaction as session
// validation. Polling never touches the idle timeout or depends on SMTP.
func (service *Authority) PersonalInbox(ctx context.Context, credential iamv1.Secret, q InboxRequest) (iamv1.PersonalNotificationList, error) {
	var out iamv1.PersonalNotificationList
	if !q.valid() {
		return out, ErrInvalidArgument
	}
	if q.PageSize == 0 {
		q.PageSize = iamv1.PersonalNotificationPageSize
	}
	if q.UnreadOnly {
		q.Filter.Status = "UNREAD"
	}
	if q.Action == WatchNotifications {
		var observed InboxObservation
		out, err := service.readInbox(ctx, credential, InboxRequest{Action: CountNotifications}, &observed)
		if err != nil || out.Through != q.Reference || out.UnreadCount != *q.UnreadCount {
			return out, err
		}
		if err := service.repository.WaitForInbox(ctx, observed); err != nil {
			return iamv1.PersonalNotificationList{}, err
		}
		// A wake-up, timeout or concurrent revocation always requires fresh authentication.
		q = InboxRequest{Action: CountNotifications}
	}
	return service.readInbox(ctx, credential, q, nil)
}

func (service *Authority) readInbox(ctx context.Context, credential iamv1.Secret, q InboxRequest, observe *InboxObservation) (iamv1.PersonalNotificationList, error) {
	var out iamv1.PersonalNotificationList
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
		if s.Organization.Status != iamv1.AccountActive || s.Principal.Status != iamv1.PrincipalActive {
			return ErrUnauthenticated
		}
		if s.Principal.MustChangePassword {
			return ErrForbidden
		}
		result, err := tx.PersonalInbox(ctx, s.Organization.ID, s.Principal.ID, s.Session.ID, q)
		if err != nil {
			return err
		}
		if !authority.ValidPersonalInbox(result, q.Filter.Status == "UNREAD") || (q.Action != ListNotifications && len(result.Items) != 0) {
			return ErrUnavailable
		}
		result.APIVersion = iamv1.APIVersion
		result.Kind = "PersonalNotificationList"
		if len(result.Items) > q.PageSize {
			result.Items = result.Items[:q.PageSize]
			result.NextAfter = result.Items[len(result.Items)-1].ID
		}
		if observe != nil {
			*observe = InboxObservation{Account: s.Organization.ID, User: s.Principal.ID, Session: s.Session.ID, Through: result.Through, UnreadCount: result.UnreadCount}
		}
		out = result
		return nil
	})
	if err != nil {
		return iamv1.PersonalNotificationList{}, err
	}
	return out, nil
}
