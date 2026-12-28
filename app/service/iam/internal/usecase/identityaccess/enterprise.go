package identityaccess

import (
	"bytes"
	"context"
	"errors"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

var ErrEnterpriseNotFound = errors.New("enterprise or account not found")

type EnterpriseSelection string

const (
	EnterpriseList    EnterpriseSelection = "list"
	EnterpriseDetail  EnterpriseSelection = "detail"
	AccountEnterprise EnterpriseSelection = "owner"
	LocalDirectory    EnterpriseSelection = "directory"
	enterpriseOpening EnterpriseSelection = "open"
	platformChange    EnterpriseSelection = "platform-change"
	directoryChange   EnterpriseSelection = "directory-change"
)

type EnterpriseQuery struct {
	Selection EnterpriseSelection
	ID        string
	RequestID string
	Digest    string
}

func (q EnterpriseQuery) Local() bool {
	return q.Selection == LocalDirectory || q.Selection == directoryChange
}

func (q EnterpriseQuery) Opening() bool {
	return q.Selection == enterpriseOpening
}

type EnterpriseView struct {
	Items     []iamv1.Enterprise        `json:"items"`
	Directory iamv1.EnterpriseDirectory `json:"directory"`
	Completed bool                      `json:"completed"`
}
type EnterpriseOperation string

const (
	OpenEnterprise       EnterpriseOperation = "open"
	AddEnterpriseAccount EnterpriseOperation = "add"
	SetEnterpriseLimit   EnterpriseOperation = "limit"
	CreateDepartment     EnterpriseOperation = "create-department"
	UpdateDepartment     EnterpriseOperation = "update-department"
	DeleteDepartment     EnterpriseOperation = "delete-department"
	AssignDepartment     EnterpriseOperation = "assign"
)

// Operation and target are selected by the handler. There is no tenant
// selector in the local directory commands, including their request bodies.
type EnterpriseCommand struct {
	Operation       EnterpriseOperation
	ID, DisplayName string
	AccountLimit    int
	Account         iamv1.EnterpriseAccountOpening
	Administrator   iamv1.EnterpriseAdministratorOpening
	ParentID        *string
	ResourceVersion uint64
	RequestID       string
}
type EnterpriseMutation struct {
	Actor           AccountRead
	Operation       EnterpriseOperation
	ID, DisplayName string
	AccountID       iamv1.AccountID
	AccountLimit    int
	Administrator   BootstrapAdministrator
	ParentID        *string
	ResourceVersion uint64
	AuditEvent      auditv1.Event
}

func (service *Authority) QueryEnterprise(ctx context.Context, credential iamv1.Secret, selection EnterpriseSelection, id, requestID string) (EnterpriseView, error) {
	if iamv1.ValidateID("requestId", requestID) != nil {
		return EnterpriseView{}, ErrInvalidArgument
	}
	action, mode, usage := iamv1.ActionIAMAccountRead, iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionList
	target := iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "collection"}
	switch selection {
	case LocalDirectory:
		if id != "" {
			return EnterpriseView{}, ErrInvalidArgument
		}
		action, mode, usage, target.ID = iamv1.ActionIAMEnterpriseDirectoryRead, iamv1.AuthorizationResourceInstance, "", ""
	case EnterpriseList:
		if id != "" {
			return EnterpriseView{}, ErrInvalidArgument
		}
	case EnterpriseDetail, AccountEnterprise:
		if iamv1.ValidateID("id", id) != nil {
			return EnterpriseView{}, ErrInvalidArgument
		}
	default:
		return EnterpriseView{}, ErrInvalidArgument
	}
	return withAccountAuthorization(service, ctx, credential, action, mode, usage, target, requestID,
		func(ctx context.Context, tx Transaction, subject SessionCredential, decision iamv1.AuthorizationDecision, _ time.Time) (EnterpriseView, error) {
			return tx.ReadEnterprise(ctx, accountRead(subject, decision), EnterpriseQuery{Selection: selection, ID: id})
		})
}

func (c EnterpriseCommand) validate() error {
	if iamv1.ValidateID("id", c.ID) != nil || iamv1.ValidateID("requestId", c.RequestID) != nil {
		return ErrInvalidArgument
	}
	if c.Operation != OpenEnterprise && iamv1.ValidateEnterpriseChange(c.ResourceVersion, c.RequestID) != nil {
		return ErrInvalidArgument
	}
	if c.ParentID != nil && iamv1.ValidateID("departmentId", *c.ParentID) != nil {
		return ErrInvalidArgument
	}
	switch c.Operation {
	case OpenEnterprise, AddEnterpriseAccount:
		if iamv1.ValidateCreateAccountRequest(c.Account.AccountRequest(c.RequestID)) != nil {
			return ErrInvalidArgument
		}
		if authority.ValidatePassword(c.Account.InitialPassword) != nil {
			return ErrPasswordRejected
		}
		if c.Operation == OpenEnterprise {
			a := c.Administrator
			if c.ResourceVersion != 0 || iamv1.ValidateEnterpriseName(c.DisplayName) != nil || !authority.CanSetAccountLimit(iamv1.Enterprise{}, c.AccountLimit) ||
				iamv1.ValidateCreateUserRequest(iamv1.CreateUserRequest{LoginName: a.LoginName, DisplayName: a.DisplayName, InitialPassword: a.InitialPassword, RequestID: c.RequestID}) != nil ||
				a.LoginName == c.Account.RootLoginName {
				return ErrInvalidArgument
			}
			if authority.ValidatePassword(a.InitialPassword) != nil {
				return ErrPasswordRejected
			}
			first, second := a.InitialPassword.CopyBytes(), c.Account.InitialPassword.CopyBytes()
			defer clear(first)
			defer clear(second)
			if bytes.Equal(first, second) {
				return ErrPasswordRejected
			}
		}
	case SetEnterpriseLimit:
		if !authority.CanSetAccountLimit(iamv1.Enterprise{}, c.AccountLimit) {
			return ErrInvalidArgument
		}
	case CreateDepartment, UpdateDepartment:
		if iamv1.ValidateEnterpriseName(c.DisplayName) != nil {
			return ErrInvalidArgument
		}
	case AssignDepartment, DeleteDepartment:
	default:
		return ErrInvalidArgument
	}
	return nil
}

func (c EnterpriseCommand) check(dir iamv1.EnterpriseDirectory) error {
	e := dir.Enterprise
	if c.Operation == OpenEnterprise {
		if e.ID != "" {
			return ErrConflict
		}
		return nil
	}
	if c.ResourceVersion != e.ResourceVersion {
		return ErrConflict
	}
	switch c.Operation {
	case SetEnterpriseLimit:
		if !authority.CanSetAccountLimit(e, c.AccountLimit) {
			return ErrConflict
		}
	case AddEnterpriseAccount:
		if !authority.CanOpenAccount(e) {
			return ErrConflict
		}
	case CreateDepartment, UpdateDepartment:
		if authority.ValidateDepartment(dir.Departments, iamv1.Department{ID: c.ID, DisplayName: c.DisplayName, ParentID: c.ParentID}, c.Operation == CreateDepartment) != nil {
			return ErrConflict
		}
	case DeleteDepartment:
		if !authority.CanDeleteDepartment(dir, c.ID) {
			return ErrConflict
		}
	case AssignDepartment:
		if err := authority.ValidateAssignment(dir, iamv1.PrincipalID(c.ID), c.ParentID); err != nil {
			if errors.Is(err, authority.ErrEnterpriseScope) {
				return ErrForbidden
			}
			return ErrConflict
		}
	}
	return nil
}

// The intent is explicitly allowlisted. Credentials never enter JSON,
// completion digests, audit documents or a replay response.
func (c EnterpriseCommand) digest() (string, error) {
	return digestSanitized("enterprise-"+string(c.Operation), struct {
		ID, Name                                                string
		Limit                                                   int
		Account                                                 iamv1.AccountID
		AccountName, RootLogin, RootName, AdminLogin, AdminName string
		Parent                                                  *string
		Version                                                 uint64
		RequestID                                               string
	}{c.ID, c.DisplayName, c.AccountLimit, c.Account.ID, c.Account.DisplayName, c.Account.RootLoginName, c.Account.RootDisplayName,
		c.Administrator.LoginName, c.Administrator.DisplayName, c.ParentID, c.ResourceVersion, c.RequestID})
}

func (service *Authority) ChangeEnterprise(ctx context.Context, credential iamv1.Secret, c EnterpriseCommand) (iamv1.EnterpriseDirectory, error) {
	if err := c.validate(); err != nil {
		return iamv1.EnterpriseDirectory{}, err
	}
	digest, err := c.digest()
	if err != nil {
		return iamv1.EnterpriseDirectory{}, err
	}
	q := EnterpriseQuery{Selection: platformChange, ID: c.ID, RequestID: c.RequestID, Digest: digest}
	action, mode, usage := iamv1.ActionIAMAccountCreate, iamv1.AuthorizationResourceCollection, iamv1.AuthorizationCollectionCreate
	target := iamv1.ResourceReference{Kind: iamv1.ResourceAccount, ID: "collection"}
	var fact auditv1.Action
	switch c.Operation {
	case OpenEnterprise:
		q.Selection = enterpriseOpening
		fact = auditv1.ActionIAMEnterpriseCreated
	case AddEnterpriseAccount:
		fact = auditv1.ActionIAMEnterpriseAccountAdded
	case SetEnterpriseLimit:
		fact = auditv1.ActionIAMEnterpriseLimitSet
	default:
		action, mode, usage, target.ID = iamv1.ActionIAMEnterpriseDirectoryManage, iamv1.AuthorizationResourceInstance, "", ""
		q.Selection, q.ID = directoryChange, ""
		fact = map[EnterpriseOperation]auditv1.Action{CreateDepartment: auditv1.ActionIAMDepartmentCreated, UpdateDepartment: auditv1.ActionIAMDepartmentUpdated,
			DeleteDepartment: auditv1.ActionIAMDepartmentDeleted, AssignDepartment: auditv1.ActionIAMDepartmentMemberAssigned}[c.Operation]
	}
	result, err := withAccountAuthorization(service, ctx, credential, action, mode, usage, target, c.RequestID,
		func(ctx context.Context, tx Transaction, subject SessionCredential, decision iamv1.AuthorizationDecision, now time.Time) (iamv1.EnterpriseDirectory, error) {
			var empty iamv1.EnterpriseDirectory
			if q.Selection == directoryChange {
				read, err := projectCapability(subject, iamv1.ActionIAMEnterpriseDirectoryRead, decision.Resource, iamv1.AuthorizationResourceInstance, "", now)
				if err != nil {
					return empty, err
				}
				if !read.Available {
					return empty, ErrForbidden
				}
			}
			actor := accountRead(subject, decision)
			state, err := tx.ReadEnterprise(ctx, actor, q)
			if err != nil {
				return empty, err
			}
			if state.Completed {
				return state.Directory, nil
			}
			if err = c.check(state.Directory); err != nil {
				return empty, err
			}
			contract, known := auditv1.ContractForAction(fact)
			if !known {
				return empty, ErrUnavailable
			}
			event, err := service.newManagementEvent(subject, fact, contract.Target, c.ID, decision.ID, digest, c.RequestID, now)
			if err != nil {
				return empty, err
			}
			mutation := EnterpriseMutation{Actor: actor, Operation: c.Operation, ID: c.ID, DisplayName: c.DisplayName,
				AccountID: c.Account.ID, AccountLimit: c.AccountLimit, ParentID: c.ParentID, ResourceVersion: c.ResourceVersion, AuditEvent: event}
			if c.Operation == OpenEnterprise || c.Operation == AddEnterpriseAccount {
				if _, err := service.openAccount(ctx, tx, subject, decision, c.Account.AccountRequest(c.RequestID), now); err != nil {
					return empty, err
				}
			}
			if c.Operation == OpenEnterprise {
				id, err := service.config.NewID("principal")
				if err != nil {
					return empty, ErrUnavailable
				}
				hash, err := service.passwords.Hash(c.Administrator.InitialPassword)
				if err != nil {
					return empty, ErrUnavailable
				}
				mutation.Administrator = BootstrapAdministrator{ID: iamv1.PrincipalID(id), LoginName: c.Administrator.LoginName, DisplayName: c.Administrator.DisplayName, PasswordHash: hash}
			}
			if err = tx.ApplyEnterpriseChange(ctx, mutation); err != nil {
				return empty, err
			}
			updated, err := tx.ReadEnterprise(ctx, actor, q)
			if err != nil {
				return empty, err
			}
			if !updated.Completed || updated.Directory.Enterprise.ResourceVersion != c.ResourceVersion+1 {
				return empty, ErrUnavailable
			}
			return updated.Directory, nil
		})
	if !q.Opening() || !errors.Is(err, ErrConflict) {
		return result, err
	}
	// Two identical openings can both observe an absent aggregate. A unique
	// constraint can win before PostgreSQL reports a serialization failure.
	// Check the exact committed receipt under fresh authority, never retry
	// the credential writes on a uniqueness violation.
	return withAccountAuthorization(service, ctx, credential, action, mode, usage, target, c.RequestID,
		func(ctx context.Context, tx Transaction, subject SessionCredential, decision iamv1.AuthorizationDecision, _ time.Time) (iamv1.EnterpriseDirectory, error) {
			state, err := tx.ReadEnterprise(ctx, accountRead(subject, decision), q)
			if err != nil {
				return iamv1.EnterpriseDirectory{}, err
			}
			if !state.Completed {
				return iamv1.EnterpriseDirectory{}, ErrConflict
			}
			return state.Directory, nil
		})
}
