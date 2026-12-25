package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

func (value *transaction) PersonalInbox(ctx context.Context, account iamv1.AccountID, user iamv1.PrincipalID, session iamv1.SessionID, query identityaccess.InboxRequest) (iamv1.PersonalNotificationList, error) {
	var raw []byte
	var result iamv1.PersonalNotificationList
	kinds, ok := query.Filter.Templates()
	if !ok {
		return result, identityaccess.ErrInvalidArgument
	}
	err := value.tx.QueryRow(ctx, "SELECT iam.filtered_personal_inbox($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", account, user, session, query.Action, query.Reference, query.Filter.Status, query.PageSize+1, kinds, strings.TrimSpace(query.Filter.Query), query.Filter.TitleTypes).Scan(&raw)
	if err != nil {
		var failure *pgconn.PgError
		if errors.As(err, &failure) && failure.Code == "P0002" {
			return result, identityaccess.ErrNotificationNotFound
		}
		return result, mapAuthorizationDatabaseError("access personal inbox", err)
	}
	if json.Unmarshal(raw, &result) != nil {
		return iamv1.PersonalNotificationList{}, identityaccess.ErrUnavailable
	}
	return result, nil
}
