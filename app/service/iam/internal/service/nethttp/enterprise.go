package nethttp

import (
	"context"
	"net/http"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

type enterpriseWorkflow interface {
	QueryEnterprise(context.Context, iamv1.Secret, identityaccess.EnterpriseSelection, string, string) (identityaccess.EnterpriseView, error)
	ChangeEnterprise(context.Context, iamv1.Secret, identityaccess.EnterpriseCommand) (iamv1.EnterpriseDirectory, error)
}

func (value *handler) registerEnterprise(routes *http.ServeMux) {
	routes.HandleFunc("/v1/enterprises", value.enterprise)
	routes.HandleFunc("/v1/enterprises/{enterpriseId}", value.enterprise)
	routes.HandleFunc("/v1/enterprises/{enterpriseId}/accounts", value.enterprise)
	routes.HandleFunc("/v1/enterprises/{enterpriseId}/limit", value.enterprise)
	routes.HandleFunc("/v1/accounts/{accountId}/enterprise", value.enterprise)
	routes.HandleFunc("/v1/enterprise", value.enterprise)
	routes.HandleFunc("/v1/enterprise/departments", value.enterprise)
	routes.HandleFunc("/v1/enterprise/departments/{departmentId}", value.enterprise)
	routes.HandleFunc("/v1/enterprise/departments/{departmentId}/delete", value.enterprise)
	routes.HandleFunc("/v1/enterprise/members/{userId}", value.enterprise)
}

func enterpriseDetail(d iamv1.EnterpriseDirectory) iamv1.EnterpriseDetail {
	return iamv1.EnterpriseDetail{Enterprise: d.Enterprise, Accounts: d.Accounts}
}

func (value *handler) enterprise(w http.ResponseWriter, r *http.Request) {
	if !rejectQuery(w, r) {
		return
	}
	credential, ok := bearerCredential(w, r)
	if !ok {
		return
	}
	id := r.PathValue("enterpriseId")
	var selection identityaccess.EnterpriseSelection
	switch r.Pattern {
	case "/v1/enterprises":
		selection = identityaccess.EnterpriseList
	case "/v1/enterprises/{enterpriseId}/accounts":
		selection = identityaccess.EnterpriseDetail
	case "/v1/enterprises/{enterpriseId}":
		if !value.requireMethod(w, r, http.MethodGet) {
			return
		}
		selection = identityaccess.EnterpriseDetail
	case "/v1/accounts/{accountId}/enterprise":
		if !value.requireMethod(w, r, http.MethodGet) {
			return
		}
		selection, id = identityaccess.AccountEnterprise, r.PathValue("accountId")
	case "/v1/enterprise":
		if !value.requireMethod(w, r, http.MethodGet) {
			return
		}
		selection = identityaccess.LocalDirectory
	}
	if r.Method == http.MethodGet && selection != "" {
		if !rejectQueryAndBody(w, r) {
			return
		}
		view, err := value.workflow.QueryEnterprise(r.Context(), credential, selection, id, requestID(r))
		if err != nil {
			value.writeError(w, r, err)
			return
		}
		switch selection {
		case identityaccess.EnterpriseList:
			writeJSON(w, http.StatusOK, iamv1.EnterpriseList{Items: view.Items})
		case identityaccess.EnterpriseDetail:
			if r.Pattern == "/v1/enterprises/{enterpriseId}/accounts" {
				writeJSON(w, http.StatusOK, iamv1.EnterpriseAccounts{Items: view.Directory.Accounts})
				return
			}
			writeJSON(w, http.StatusOK, enterpriseDetail(view.Directory))
		case identityaccess.AccountEnterprise:
			var result iamv1.AccountEnterprise
			if view.Directory.Enterprise.ID != "" {
				result.Enterprise = &view.Directory.Enterprise
			}
			writeJSON(w, http.StatusOK, result)
		case identityaccess.LocalDirectory:
			writeJSON(w, http.StatusOK, view.Directory)
		}
		return
	}
	if !value.requireMethod(w, r, http.MethodPost) {
		return
	}
	var c identityaccess.EnterpriseCommand
	switch r.Pattern {
	case "/v1/enterprises":
		body, ok := decodeJSON[iamv1.CreateEnterpriseRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.OpenEnterprise, ID: body.ID, DisplayName: body.DisplayName, AccountLimit: body.AccountLimit, Account: body.Account, Administrator: body.Administrator, RequestID: body.RequestID}
	case "/v1/enterprises/{enterpriseId}/accounts":
		body, ok := decodeJSON[iamv1.AddEnterpriseAccountRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.AddEnterpriseAccount, ID: id, Account: body.Account, ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	case "/v1/enterprises/{enterpriseId}/limit":
		body, ok := decodeJSON[iamv1.SetEnterpriseLimitRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.SetEnterpriseLimit, ID: id, AccountLimit: body.AccountLimit, ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	case "/v1/enterprise/departments":
		body, ok := decodeJSON[iamv1.CreateDepartmentRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.CreateDepartment, ID: body.ID, DisplayName: body.DisplayName, ParentID: body.ParentID, ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	case "/v1/enterprise/departments/{departmentId}":
		body, ok := decodeJSON[iamv1.UpdateDepartmentRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.UpdateDepartment, ID: r.PathValue("departmentId"), DisplayName: body.DisplayName, ParentID: body.ParentID, ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	case "/v1/enterprise/departments/{departmentId}/delete":
		body, ok := decodeJSON[iamv1.DeleteDepartmentRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.DeleteDepartment, ID: r.PathValue("departmentId"), ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	case "/v1/enterprise/members/{userId}":
		body, ok := decodeJSON[iamv1.AssignDepartmentRequest](value, w, r)
		if !ok {
			return
		}
		c = identityaccess.EnterpriseCommand{Operation: identityaccess.AssignDepartment, ID: r.PathValue("userId"), ParentID: body.DepartmentID, ResourceVersion: body.ResourceVersion, RequestID: body.RequestID}
	default:
		http.NotFound(w, r)
		return
	}
	result, err := value.workflow.ChangeEnterprise(r.Context(), credential, c)
	if err != nil {
		value.writeError(w, r, err)
		return
	}
	switch c.Operation {
	case identityaccess.OpenEnterprise:
		writeJSON(w, http.StatusCreated, enterpriseDetail(result))
	case identityaccess.AddEnterpriseAccount, identityaccess.SetEnterpriseLimit:
		writeJSON(w, http.StatusOK, enterpriseDetail(result))
	default:
		writeJSON(w, http.StatusOK, result)
	}
}
