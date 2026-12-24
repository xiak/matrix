package iamv1

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/xiak/matrix/api/contractjson"
)

// Enterprise groups Accounts for provisioning. Neither ownership nor
// department membership is an IAM authorization subject.
type Enterprise struct {
	ID              string      `json:"id"`
	DisplayName     string      `json:"displayName"`
	AccountLimit    int         `json:"accountLimit"`
	AccountCount    int         `json:"accountCount"`
	HomeAccountID   AccountID   `json:"homeAccountId"`
	AdministratorID PrincipalID `json:"administratorId"`
	ResourceVersion uint64      `json:"resourceVersion"`
	CreatedAt       time.Time   `json:"createdAt"`
	UpdatedAt       time.Time   `json:"updatedAt"`
}
type EnterpriseList struct {
	Items []Enterprise `json:"items"`
}
type AccountEnterprise struct {
	Enterprise *Enterprise `json:"enterprise"`
}
type EnterpriseAccounts struct {
	Items []Account `json:"items"`
}
type EnterpriseDetail struct {
	Enterprise Enterprise `json:"enterprise"`
	Accounts   []Account  `json:"accounts"`
}
type Department struct {
	ID          string  `json:"id"`
	DisplayName string  `json:"displayName"`
	ParentID    *string `json:"parentId"`
}
type EnterpriseMember struct {
	UserID       PrincipalID     `json:"userId"`
	LoginName    string          `json:"loginName"`
	DisplayName  string          `json:"displayName"`
	Status       PrincipalStatus `json:"status"`
	DepartmentID *string         `json:"departmentId"`
}
type EnterpriseDirectory struct {
	Enterprise  Enterprise         `json:"enterprise"`
	Accounts    []Account          `json:"accounts"`
	AccountID   AccountID          `json:"accountId"`
	Departments []Department       `json:"departments"`
	Members     []EnterpriseMember `json:"members"`
}

type EnterpriseAccountOpening struct {
	ID              AccountID `json:"id"`
	DisplayName     string    `json:"displayName"`
	RootLoginName   string    `json:"rootLoginName"`
	RootDisplayName string    `json:"rootDisplayName"`
	InitialPassword Secret    `json:"initialPassword"`
}

func (a EnterpriseAccountOpening) AccountRequest(requestID string) CreateAccountRequest {
	return CreateAccountRequest{ID: a.ID, DisplayName: a.DisplayName, RootLoginName: a.RootLoginName, RootDisplayName: a.RootDisplayName, InitialPassword: a.InitialPassword, RequestID: requestID}
}

type EnterpriseAdministratorOpening struct {
	LoginName       string `json:"loginName"`
	DisplayName     string `json:"displayName"`
	InitialPassword Secret `json:"initialPassword"`
}
type CreateEnterpriseRequest struct {
	ID            string                         `json:"id"`
	DisplayName   string                         `json:"displayName"`
	AccountLimit  int                            `json:"accountLimit"`
	Account       EnterpriseAccountOpening       `json:"account"`
	Administrator EnterpriseAdministratorOpening `json:"administrator"`
	RequestID     string                         `json:"requestId"`
}
type AddEnterpriseAccountRequest struct {
	Account         EnterpriseAccountOpening `json:"account"`
	ResourceVersion uint64                   `json:"resourceVersion"`
	RequestID       string                   `json:"requestId"`
}
type SetEnterpriseLimitRequest struct {
	AccountLimit    int    `json:"accountLimit"`
	ResourceVersion uint64 `json:"resourceVersion"`
	RequestID       string `json:"requestId"`
}
type CreateDepartmentRequest struct {
	ID              string  `json:"id"`
	DisplayName     string  `json:"displayName"`
	ParentID        *string `json:"parentId"`
	ResourceVersion uint64  `json:"resourceVersion"`
	RequestID       string  `json:"requestId"`
}
type UpdateDepartmentRequest struct {
	DisplayName     string  `json:"displayName"`
	ParentID        *string `json:"parentId"`
	ResourceVersion uint64  `json:"resourceVersion"`
	RequestID       string  `json:"requestId"`
}
type DeleteDepartmentRequest struct {
	ResourceVersion uint64 `json:"resourceVersion"`
	RequestID       string `json:"requestId"`
}
type AssignDepartmentRequest struct {
	DepartmentID    *string `json:"departmentId"`
	ResourceVersion uint64  `json:"resourceVersion"`
	RequestID       string  `json:"requestId"`
}

// Omission must never move a department to the root or unassign a user.
func decodeDirectoryChange(source []byte, value any, required string) error {
	var fields map[string]json.RawMessage
	if contractjson.DecodeObjectBytes(source, MaxRequestBytes, value) != nil || json.Unmarshal(source, &fields) != nil || fields[required] == nil {
		return contractjson.ErrInvalidDocument
	}
	return nil
}
func (r *CreateDepartmentRequest) UnmarshalJSON(source []byte) error {
	type wire CreateDepartmentRequest
	return decodeDirectoryChange(source, (*wire)(r), "parentId")
}
func (r *UpdateDepartmentRequest) UnmarshalJSON(source []byte) error {
	type wire UpdateDepartmentRequest
	return decodeDirectoryChange(source, (*wire)(r), "parentId")
}
func (r *AssignDepartmentRequest) UnmarshalJSON(source []byte) error {
	type wire AssignDepartmentRequest
	return decodeDirectoryChange(source, (*wire)(r), "departmentId")
}
func ValidateEnterpriseName(name string) error { return validateText("displayName", name, 1, 128) }
func ValidateEnterpriseChange(version uint64, requestID string) error {
	return errors.Join(validatePositiveVersion(version), ValidateID("requestId", requestID))
}
