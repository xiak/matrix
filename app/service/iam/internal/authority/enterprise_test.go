package authority

import (
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"testing"
)

func TestEnterpriseCapacityAndDepartmentInvariants(t *testing.T) {
	e := iamv1.Enterprise{AccountLimit: 2, AccountCount: 2}
	if CanOpenAccount(e) || CanSetAccountLimit(e, 1) || CanSetAccountLimit(e, 2) || CanSetAccountLimit(e, 10001) || !CanSetAccountLimit(e, 3) {
		t.Fatal("invalid quota decision")
	}
	e.AccountCount = 1
	if !CanOpenAccount(e) {
		t.Fatal("one slot remains")
	}
	a, b, c, other := "a", "b", "c", "other"
	dir := iamv1.EnterpriseDirectory{Departments: []iamv1.Department{{ID: a, DisplayName: "A"}, {ID: b, DisplayName: "B", ParentID: &a}, {ID: c, DisplayName: "C", ParentID: &b}},
		Members: []iamv1.EnterpriseMember{{UserID: "person", DepartmentID: &c, Status: iamv1.PrincipalActive}, {UserID: "former", DepartmentID: &a, Status: iamv1.PrincipalDisabled}}}
	for _, v := range []iamv1.Department{{ID: a, ParentID: &a}, {ID: a, ParentID: &c}, {ID: a, ParentID: &other}, {ID: a, DisplayName: "A"}, {ID: b, DisplayName: "A"}} {
		if ValidateDepartment(dir.Departments, v, false) == nil {
			t.Errorf("accepted invalid move %v", v)
		}
	}
	if ValidateDepartment(dir.Departments, iamv1.Department{ID: other, DisplayName: "C", ParentID: &b}, true) == nil ||
		ValidateDepartment(dir.Departments, iamv1.Department{ID: other, DisplayName: "C", ParentID: &a}, true) != nil ||
		ValidateDepartment(dir.Departments, iamv1.Department{ID: c, DisplayName: "C"}, false) != nil {
		t.Fatal("sibling uniqueness or moving to root")
	}
	if CanDeleteDepartment(dir, b) || CanDeleteDepartment(dir, c) || CanDeleteDepartment(dir, other) {
		t.Fatal("only existing empty departments can be deleted")
	}
	if ValidateAssignment(dir, "external", &c) != ErrEnterpriseScope || ValidateAssignment(dir, "person", &other) == nil || ValidateAssignment(dir, "former", &b) == nil || ValidateAssignment(dir, "former", nil) != nil || ValidateAssignment(dir, "person", &a) != nil {
		t.Fatal("assignment outside local scope")
	}
}
