package authority

import (
	"errors"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

const MaxEnterpriseAccounts = 10000

var (
	ErrEnterpriseConflict = errors.New("enterprise state conflict")
	ErrEnterpriseScope    = errors.New("member outside the local directory")
)

func CanSetAccountLimit(e iamv1.Enterprise, limit int) bool {
	return limit >= 1 && limit <= MaxEnterpriseAccounts && limit >= e.AccountCount && limit != e.AccountLimit
}

func CanOpenAccount(e iamv1.Enterprise) bool {
	return e.AccountCount >= 1 && e.AccountCount < e.AccountLimit && e.AccountLimit <= MaxEnterpriseAccounts
}

// ValidateDepartment checks the resulting sibling set and parent path. It
// also fails closed for a broken or cyclic path in a retained directory.
func ValidateDepartment(tree []iamv1.Department, proposed iamv1.Department, create bool) error {
	index := make(map[string]iamv1.Department, len(tree))
	for _, d := range tree {
		if d.ID != proposed.ID && d.DisplayName == proposed.DisplayName && sameID(d.ParentID, proposed.ParentID) {
			return ErrEnterpriseConflict
		}
		index[d.ID] = d
	}
	previous, exists := index[proposed.ID]
	if create == exists || exists && previous.DisplayName == proposed.DisplayName && sameID(previous.ParentID, proposed.ParentID) {
		return ErrEnterpriseConflict
	}
	for parent := proposed.ParentID; parent != nil; {
		ancestor, ok := index[*parent]
		if !ok || *parent == proposed.ID {
			return ErrEnterpriseConflict
		}
		delete(index, *parent)
		parent = ancestor.ParentID
	}
	return nil
}
func sameID(a, b *string) bool { return a == b || a != nil && b != nil && *a == *b }
func CanDeleteDepartment(dir iamv1.EnterpriseDirectory, id string) bool {
	found := false
	for _, d := range dir.Departments {
		if sameID(d.ParentID, &id) {
			return false
		}
		found = found || d.ID == id
	}
	for _, m := range dir.Members {
		if sameID(m.DepartmentID, &id) {
			return false
		}
	}
	return found
}
func ValidateAssignment(dir iamv1.EnterpriseDirectory, id iamv1.PrincipalID, dept *string) error {
	for _, m := range dir.Members {
		if m.UserID != id {
			continue
		}
		if sameID(m.DepartmentID, dept) {
			return ErrEnterpriseConflict
		}
		if dept == nil {
			return nil
		}
		if m.Status != iamv1.PrincipalActive {
			return ErrEnterpriseConflict
		}
		for _, d := range dir.Departments {
			if d.ID == *dept {
				return nil
			}
		}
		return ErrEnterpriseConflict
	}
	return ErrEnterpriseScope
}
