package nethttp

import (
	"net/http"
	"net/url"
	"strings"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

const personalInboxPath = "/v1/auth/notifications"

func (value *handler) personalInbox(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	credential, ok := bearerCredential(w, r)
	if !ok {
		return
	}
	var q identityaccess.InboxRequest
	switch r.Pattern {
	case personalInboxPath:
		if !value.requireMethod(w, r, http.MethodGet) {
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		valid := err == nil && len(r.URL.RawQuery) <= 2048 && r.ContentLength == 0 && len(r.TransferEncoding) == 0
		for key, values := range query {
			switch key {
			case "after", "unread", "status", "category", "type", "q", "titleTypes", "pageSize":
			default:
				valid = false
			}
			if len(values) != 1 || values[0] == "" {
				valid = false
			}
		}
		unread := query.Get("unread")
		switch query.Get("pageSize") {
		case "":
		case "10":
			q.PageSize = 10
		case "20":
			q.PageSize = 20
		case "50":
			q.PageSize = 50
		default:
			valid = false
		}
		if !valid || (unread != "" && query.Has("status")) || (unread != "" && unread != "true" && unread != "false") {
			writeProblem(w, requestID(r), http.StatusBadRequest, "iam.query.unsupported", "Invalid personal inbox query")
			return
		}
		q.Action = identityaccess.ListNotifications
		q.Reference = query.Get("after")
		q.UnreadOnly = unread == "true"
		q.Filter = authority.InboxFilter{Category: query.Get("category"), Type: query.Get("type"), Status: query.Get("status"), Query: query.Get("q")}
		if query.Has("titleTypes") {
			q.Filter.TitleTypes = strings.Split(query.Get("titleTypes"), ",")
		}
	case personalInboxPath + "/unread-count":
		if !value.requireMethod(w, r, http.MethodGet) || !rejectQueryAndBody(w, r) {
			return
		}
		q.Action = identityaccess.CountNotifications
	case personalInboxPath + ":watch":
		if !value.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
			return
		}
		body, ok := decodeJSON[iamv1.WatchPersonalNotificationsRequest](value, w, r)
		if !ok {
			return
		}
		q = identityaccess.InboxRequest{Action: identityaccess.WatchNotifications, Reference: body.Through, UnreadCount: body.UnreadCount}
	case personalInboxPath + ":readAll":
		if !value.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
			return
		}
		body, ok := decodeJSON[iamv1.MarkAllNotificationsReadRequest](value, w, r)
		if !ok {
			return
		}
		q = identityaccess.InboxRequest{Action: identityaccess.ReadNotificationsThrough, Reference: body.Through, Filter: authority.InboxFilter{Category: body.Category, Type: body.Type, Status: body.Status, Query: body.Query, TitleTypes: body.TitleTypes}}
	default:
		id, ok := commandPathID(w, r, personalInboxPath+"/", ":read", "notificationId")
		if !ok || !value.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
			return
		}
		if _, ok := decodeJSON[iamv1.MarkNotificationReadRequest](value, w, r); !ok {
			return
		}
		q = identityaccess.InboxRequest{Action: identityaccess.ReadNotification, Reference: id}
	}
	if _, ok := q.Filter.Templates(); !ok {
		writeProblem(w, requestID(r), http.StatusBadRequest, "iam.query.unsupported", "Invalid personal inbox filter")
		return
	}
	result, err := value.workflow.PersonalInbox(r.Context(), credential, q)
	if err != nil {
		value.writeError(w, r, err)
		return
	}
	if q.Action == identityaccess.ListNotifications {
		writeJSON(w, http.StatusOK, result)
		return
	}
	writeJSON(w, http.StatusOK, iamv1.PersonalNotificationSummary{APIVersion: iamv1.APIVersion, Kind: "PersonalNotificationSummary", Through: result.Through, UnreadCount: result.UnreadCount})
}
