package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	iamhttp "github.com/xiak/matrix/app/service/iam/internal/service/nethttp"
)

func TestIAMEnterpriseDirectoryPostgres(t *testing.T) {
	dsn := os.Getenv("MATRIX_IAM_ENTERPRISE_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set MATRIX_IAM_ENTERPRISE_POSTGRES_TEST_DSN to a disposable PostgreSQL 18 database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	config, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasPrefix(config.Database, "matrix_iam_enterprise_") {
		t.Fatal("enterprise test requires a disposable matrix_iam_enterprise_ database")
	}
	config.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("connect enterprise fixture")
	}
	defer db.Close(context.Background())
	assertIAMPostgres18(t, ctx, db)
	assertCleanIAMSchema(t, ctx, db)
	applyIAMSchema(t, ctx, db)
	createIAMHTTPRole(t, ctx, db)
	workflow := localRecoveryWorkflow(t, ctx, dsn, iamHTTPTestRole, nil)
	document := iamHTTPBootstrap(t)
	if result, err := bootstrapIAMWithTOTP(t, ctx, workflow, document); err != nil || result.State != iamv1.BootstrapReady {
		t.Fatal("bootstrap enterprise fixture")
	}
	h, err := iamhttp.NewHandler(workflow, iamhttp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	platform := localRecoveryLogin(t, h, "admin", adminPassword, true)
	platform = localRecoveryChangePassword(t, h, platform, adminPassword, changedAdminPassword)
	const rootSecret = "A-root-only.Secret+2026"
	const managerSecret = "An-independent.Secret+2026"
	type fields = map[string]any
	call := func(token, path string, body fields, want int, out any) {
		t.Helper()
		method := http.MethodGet
		var data []byte
		if body != nil {
			method = http.MethodPost
			var err error
			data, err = json.Marshal(body)
			if err != nil {
				t.Fatal("encode command")
			}
		}
		response := performIAMRequest(h, method, "/v1/"+path, token, data)
		if response.Code != want {
			t.Fatalf("%s %s: got %d want %d", method, path, response.Code, want)
		}
		if bytes.Contains(response.Body.Bytes(), []byte(rootSecret)) || bytes.Contains(response.Body.Bytes(), []byte(managerSecret)) {
			t.Fatal("credential in response")
		}
		if out != nil && json.Unmarshal(response.Body.Bytes(), out) != nil {
			t.Fatalf("invalid response from %s", path)
		}
	}
	account := func(id, login string) fields {
		return fields{"id": id, "displayName": id, "rootLoginName": login, "rootDisplayName": "Account owner", "initialPassword": rootSecret}
	}
	open := fields{"id": "acme", "displayName": "示例企业", "accountLimit": 2, "account": account("acme-main", "owner"),
		"administrator": fields{"loginName": "director", "displayName": "Director", "initialPassword": managerSecret}, "requestId": "open-acme"}
	var detail iamv1.EnterpriseDetail
	const accountName = "R&D <研发> \"A\" \\u0026"
	open["account"].(fields)["displayName"] = accountName
	open["account"].(fields)["rootDisplayName"] = "Root <A&B>\u2028owner\u2029name"
	call(platform, "enterprises", nil, 200, nil)
	call(platform, "accounts/"+string(document.Organization.ID)+"/enterprise", nil, 200, nil)
	legacy := account("legacy", "oldroot")
	legacy["requestId"] = "legacy-open"
	call(platform, "accounts", legacy, 201, nil)
	var owner iamv1.AccountEnterprise
	call(platform, "accounts/legacy/enterprise", nil, 200, &owner)
	if owner.Enterprise != nil {
		t.Fatal("legacy account was adopted")
	}
	call(platform, "accounts/unknown/enterprise", nil, 404, nil)
	call(platform, "enterprises/unknown", nil, 404, nil)
	call(platform, "enterprise", nil, 403, nil)
	call(platform, "enterprises", fields{"id": "bad id", "requestId": "invalid"}, 422, nil)
	open["administrator"].(fields)["initialPassword"] = rootSecret
	call(platform, "enterprises", open, 422, nil)
	open["administrator"].(fields)["initialPassword"] = managerSecret

	// Inject a failure after account, USER, boundary, membership and outbox
	// writes. Retrying the same intent must find no partial provisioning.
	if _, err := db.Exec(ctx, `CREATE FUNCTION public.reject_enterprise() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'injected receipt failure'; END $$;
 CREATE TRIGGER reject_enterprise BEFORE INSERT ON iam.enterprise_commands
 FOR EACH ROW EXECUTE FUNCTION public.reject_enterprise()`); err != nil {
		t.Fatal(err)
	}
	call(platform, "enterprises", open, 503, nil)
	var leaked bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam.accounts WHERE id='acme-main') OR
 EXISTS(SELECT 1 FROM iam.enterprises) OR EXISTS(SELECT 1 FROM iam.policies WHERE owner_tenant_id='acme-main')
 OR EXISTS(SELECT 1 FROM iam.audit_outbox WHERE event_document->>'requestId'='open-acme')`).Scan(&leaked); err != nil || leaked {
		t.Fatal("partial enterprise opening")
	}
	if _, err := db.Exec(ctx, "DROP TRIGGER reject_enterprise ON iam.enterprise_commands; DROP FUNCTION public.reject_enterprise()"); err != nil {
		t.Fatal(err)
	}
	// The response of one concurrent delivery may be lost. Both callers
	// must observe one and the same pair of committed identities.
	openBody, err := json.Marshal(open)
	if err != nil {
		t.Fatal("encode opening")
	}
	replies := make(chan iamv1.EnterpriseDetail, 2)
	for range 2 {
		go func() {
			resp := performIAMRequest(h, http.MethodPost, "/v1/enterprises", platform, openBody)
			var opened iamv1.EnterpriseDetail
			if resp.Code != 201 || json.Unmarshal(resp.Body.Bytes(), &opened) != nil {
				t.Errorf("concurrent opening HTTP %d", resp.Code)
			}
			replies <- opened
		}()
	}
	first, secondOpening := <-replies, <-replies
	call(platform, "enterprises", open, 201, &detail)
	if first.Enterprise != detail.Enterprise || secondOpening.Enterprise != detail.Enterprise ||
		len(first.Accounts) != 1 || len(secondOpening.Accounts) != 1 ||
		first.Accounts[0].RootIdentity != secondOpening.Accounts[0].RootIdentity {
		t.Fatal("opening replay changed identity")
	}
	open["accountLimit"] = 4
	call(platform, "enterprises", open, 409, nil)
	open["accountLimit"] = 2
	call(platform, "accounts/acme-main/enterprise", nil, 200, &owner)
	if owner.Enterprise == nil || owner.Enterprise.ID != "acme" {
		t.Fatal("home ownership missing")
	}
	call(platform, "accounts/"+string(document.Organization.ID)+"/enterprise", nil, 200, &owner)
	if owner.Enterprise != nil {
		t.Fatal("system account was adopted")
	}
	if len(detail.Accounts) != 1 || detail.Accounts[0].DisplayName != accountName || detail.Enterprise.AdministratorID == detail.Accounts[0].RootIdentity.PrincipalID || detail.Enterprise.ResourceVersion != 1 {
		t.Fatal("opening identity/ownership mismatch")
	}
	call("", "auth/login", fields{"loginName": "owner@acme-main", "password": rootSecret, "requestId": "wrong-root"}, 401, nil)
	call("", "auth/login", fields{"loginName": "director", "password": managerSecret, "requestId": "wrong-user"}, 401, nil)
	root := localRecoveryLogin(t, h, "owner", rootSecret, true)
	root = localRecoveryChangePassword(t, h, root, rootSecret, "Owner!new-credential-2026")
	call(root, "enterprise", nil, 403, nil)
	call(root, "enterprises", nil, 403, nil)
	director := localRecoveryLogin(t, h, "director@acme-main", managerSecret, true)
	call(director, "enterprise", nil, 403, nil)
	director = localRecoveryChangePassword(t, h, director, managerSecret, "New!independent.secret-2026")
	var identity iamv1.CurrentIdentity
	call(director, "auth/me", nil, 200, &identity)
	if !identity.EnterpriseAdministrator || identity.PermissionBoundary.Policy == nil {
		t.Fatal("missing administrator discovery or boundary")
	}
	var dir iamv1.EnterpriseDirectory
	call(director, "enterprise", nil, 200, &dir)
	if len(dir.Members) != 1 || dir.Members[0].UserID != identity.User.ID {
		t.Fatal("unexpected enterprise member list")
	}
	call(director, "enterprises", nil, 403, nil)
	call(director, "enterprises/acme/accounts", fields{"account": account("evil", "evillogin"), "requestId": "denied", "resourceVersion": 1}, 403, nil)
	call(director, "accounts/acme-main/enterprise", nil, 403, nil)
	call(director, "roles", nil, 403, nil)
	call(director, "users", nil, 200, nil)
	call(director, "groups", nil, 200, nil)
	var policies iamv1.PolicyList
	call(director, "policies", nil, 200, &policies)
	var boundary, reader uint64
	for _, policy := range policies.Items {
		switch policy.ID {
		case identity.PermissionBoundary.Policy.PolicyID:
			boundary = policy.ResourceVersion
		case iamv1.SystemPolicyGroupReader:
			reader = policy.ResourceVersion
		}
	}
	if boundary == 0 || reader == 0 {
		t.Fatal("directory policies unavailable")
	}
	const memberSecret = "Member.New#Password-2026"
	createUser := fields{"loginName": "alice", "displayName": "Alice", "initialPassword": memberSecret, "permissionBoundary": nil, "requestId": "create-alice"}
	call(director, "users", createUser, 403, nil)
	createUser["permissionBoundary"] = fields{"policyId": identity.PermissionBoundary.Policy.PolicyID, "policyResourceVersion": boundary}
	var user iamv1.User
	call(director, "users", createUser, 201, &user)
	const memberName = "Alice <QA & R&D>"
	call(director, "users/"+string(user.ID)+":update", fields{"displayName": memberName, "resourceVersion": user.ResourceVersion, "requestId": "alice-profile"}, 200, &user)
	if user.DisplayName != memberName {
		t.Fatal("profile name altered by receipt encoding")
	}
	alice := localRecoveryLogin(t, h, "alice@acme-main", memberSecret, true)
	alice = localRecoveryChangePassword(t, h, alice, memberSecret, "Member.Replaced#Password-2026")
	for _, token := range []string{platform, root, alice} {
		var me fields
		call(token, "auth/me", nil, 200, &me)
		if _, exposed := me["enterpriseAdministrator"]; exposed {
			t.Fatal("administrator discovery leaked")
		}
		call(token, "enterprise", nil, 403, nil)
	}
	call(alice, "groups", nil, 403, nil)
	call(alice, "enterprise/departments", fields{"id": "fake", "displayName": "Fake", "parentId": nil, "resourceVersion": 1, "requestId": "bad"}, 403, nil)
	const departments = "enterprise/departments"
	create := fields{"id": "eng", "displayName": "Engineering", "resourceVersion": 1, "requestId": "engineering"}
	call(director, departments, create, 400, nil)
	create["parentId"] = nil
	create["accountId"] = "legacy"
	call(director, departments, create, 400, nil)
	delete(create, "accountId")
	call(director, departments, create, 200, &dir)
	call(director, departments, create, 200, &dir)
	if len(dir.Departments) != 1 || dir.Enterprise.ResourceVersion != 2 {
		t.Fatal("creation was not idempotent")
	}
	call(director, departments, fields{"id": "ops", "displayName": "Operations", "parentId": "eng", "resourceVersion": 1, "requestId": "old"}, 409, nil)
	call(director, departments, fields{"id": "ops", "displayName": "Operations", "parentId": "eng", "resourceVersion": 2, "requestId": "ops"}, 200, &dir)
	call(director, departments+"/eng", fields{"displayName": "Cycle", "parentId": "ops", "resourceVersion": 3, "requestId": "cycle"}, 409, nil)
	call(director, departments+"/eng/delete", fields{"resourceVersion": 3, "requestId": "nonempty"}, 409, nil)
	assign := func(id iamv1.PrincipalID, dept any, version int, request string, status int) {
		t.Helper()
		var out any
		if status == 200 {
			out = &dir
		}
		call(director, "enterprise/members/"+string(id), fields{"departmentId": dept, "resourceVersion": version, "requestId": request}, status, out)
	}
	assign(detail.Accounts[0].RootIdentity.PrincipalID, "ops", 3, "root", 403)
	assign(document.Administrator.ID, "ops", 3, "foreign", 403)
	assign(user.ID, "ops", 3, "assign", 200)
	call(director, departments+"/ops/delete", fields{"resourceVersion": 4, "requestId": "has-members"}, 409, nil)
	call(alice, "groups", nil, 403, nil)
	var group iamv1.Group
	call(director, "groups", fields{"name": "reviewers", "requestId": "create-reviewers"}, 201, &group)
	var membership iamv1.GroupMembership
	members := "groups/" + string(group.ID) + "/memberships"
	call(director, members, fields{"userId": document.Administrator.ID, "requestId": "foreign-group"}, 403, nil)
	call(director, members, fields{"userId": user.ID, "requestId": "reviewer-alice"}, 200, &membership)
	var grant iamv1.PolicyAttachment
	call(director, "policy-attachments", fields{"target": fields{"kind": "GROUP", "id": group.ID}, "policyId": iamv1.SystemPolicyGroupReader, "policyResourceVersion": reader, "requestId": "allow-review"}, 200, &grant)
	call(alice, "groups", nil, 200, nil)
	call(alice, "enterprise", nil, 403, nil)
	assign(user.ID, "eng", 4, "move", 200)
	call(alice, "groups", nil, 200, nil)
	call(director, "policy-attachments/"+string(grant.ID)+":revoke", fields{"resourceVersion": grant.ResourceVersion, "requestId": "revoke-review"}, 200, nil)
	call(alice, "groups", nil, 403, nil)
	call(director, members+"/"+string(membership.ID)+":remove", fields{"resourceVersion": membership.ResourceVersion, "requestId": "remove-reviewer"}, 200, nil)
	// Even an explicit grant of the same policy cannot transfer the
	// enterprise's designated principal relation.
	var samePolicy iamv1.PolicyAttachment
	call(root, "policy-attachments", fields{"target": fields{"kind": "USER", "id": user.ID},
		"policyId": iamv1.SystemPolicyEnterpriseAdministrator, "policyResourceVersion": 1, "requestId": "same-policy"}, 200, &samePolicy)
	var colleague iamv1.CurrentIdentity
	call(alice, "auth/me", nil, 200, &colleague)
	if colleague.EnterpriseAdministrator {
		t.Fatal("policy alone transferred the directory")
	}
	call(alice, "groups", nil, 200, nil)
	call(alice, "enterprise", nil, 403, nil)
	call(alice, departments, create, 403, nil)
	call(root, "policy-attachments/"+string(samePolicy.ID)+":revoke", fields{"resourceVersion": samePolicy.ResourceVersion, "requestId": "remove-same-policy"}, 200, nil)
	call(director, departments+"/ops", fields{"displayName": "Platform", "parentId": nil, "resourceVersion": 5, "requestId": "rename-move"}, 200, &dir)
	assign(user.ID, nil, 6, "detach", 200)
	call(director, departments+"/eng/delete", fields{"resourceVersion": 7, "requestId": "empty"}, 200, &dir)
	if len(dir.Departments) != 1 || dir.Departments[0].DisplayName != "Platform" || dir.Departments[0].ParentID != nil || dir.Enterprise.ResourceVersion != 8 {
		t.Fatal("move or deletion failed")
	}
	// Both writers saw the same version and the last free slot.
	start := make(chan struct{})
	codes := make(chan int, 2)
	for _, id := range []string{"east", "west"} {
		body, _ := json.Marshal(fields{"account": account(id, "owner-"+id), "resourceVersion": 8, "requestId": "open-" + id})
		go func() {
			<-start
			codes <- performIAMRequest(h, http.MethodPost, "/v1/enterprises/acme/accounts", platform, body).Code
		}()
	}
	close(start)
	one, two := <-codes, <-codes
	if !(one == 200 && two == 409 || two == 200 && one == 409) {
		t.Fatalf("last slot race %d %d", one, two)
	}
	call(platform, "enterprises/acme", nil, 200, &detail)
	if detail.Enterprise.AccountCount != 2 || detail.Enterprise.ResourceVersion != 9 || len(detail.Accounts) != 2 {
		t.Fatal("quota oversubscribed")
	}
	var second iamv1.Account
	for _, a := range detail.Accounts {
		if a.ID != "acme-main" {
			second = a
		}
	}
	var accounts iamv1.EnterpriseAccounts
	call(platform, "enterprises/acme/accounts", nil, 200, &accounts)
	if len(accounts.Items) != 2 {
		t.Fatal("wrong account list")
	}
	call(platform, "accounts/"+string(second.ID)+"/enterprise", nil, 200, &owner)
	if owner.Enterprise == nil || owner.Enterprise.ID != "acme" {
		t.Fatal("wrong enterprise")
	}
	call(platform, "enterprises/acme/accounts", fields{"account": account("overflow", "excess"), "resourceVersion": 9, "requestId": "over"}, 409, nil)
	call(platform, "enterprises/acme/limit", fields{"accountLimit": 1, "resourceVersion": 9, "requestId": "too-small"}, 409, nil)
	call(platform, "enterprises/acme/limit", fields{"accountLimit": 3, "resourceVersion": 9, "requestId": "grow"}, 200, &detail)
	call(platform, "enterprises/acme/limit", fields{"accountLimit": 3, "resourceVersion": 9, "requestId": "grow"}, 200, &detail)
	if detail.Enterprise.ResourceVersion != 10 || detail.Enterprise.AccountLimit != 3 {
		t.Fatal("limit or version changed on replay")
	}
	call(platform, "enterprises/acme/accounts", fields{"account": account("legacy", "another"), "resourceVersion": 10, "requestId": "legacy"}, 409, nil)
	call(platform, "enterprises/acme/accounts", fields{"account": account(string(document.Organization.ID), "systemowner"), "resourceVersion": 10, "requestId": "system"}, 409, nil)
	call(platform, "enterprises/acme/accounts", fields{"account": account("another", "owner"), "resourceVersion": 10, "requestId": "dup-root"}, 409, nil)
	call(platform, "accounts/another/enterprise", nil, 404, nil)
	call(director, "enterprise", nil, 200, &dir)
	if len(dir.Accounts) != 2 || len(dir.Members) != 2 || dir.AccountID != "acme-main" {
		t.Fatal("enterprise directory crossed the home boundary")
	}
	assign(second.RootIdentity.PrincipalID, "ops", 10, "related-root", 403)
	// Browser regression: the first recursive term must carry the same
	// collation as the tenant's department IDs, including a non-null parent.
	call(director, departments, fields{"id": "tech", "displayName": "技术", "parentId": nil, "resourceVersion": 10, "requestId": "tech"}, 200, &dir)
	call(director, departments, fields{"id": "dev", "displayName": "研发", "parentId": "tech", "resourceVersion": 11, "requestId": "dev"}, 200, &dir)
	call(director, departments, fields{"id": "tmpchild", "displayName": "临时", "parentId": nil, "resourceVersion": 12, "requestId": "tmpchild"}, 200, &dir)
	call(director, departments+"/tmpchild", fields{"displayName": "平台研发", "parentId": "tech", "resourceVersion": 13, "requestId": "move-child"}, 200, &dir)
	var moved bool
	for _, department := range dir.Departments {
		if department.ID == "tmpchild" {
			moved = department.DisplayName == "平台研发" && department.ParentID != nil && *department.ParentID == "tech"
		}
	}
	if !moved || dir.Enterprise.ResourceVersion != 14 {
		t.Fatal("top-level department was not renamed and moved")
	}
	call(director, departments+"/tech", fields{"displayName": "技术", "parentId": "tmpchild", "resourceVersion": 14, "requestId": "cycle-child"}, 409, nil)
	call(director, departments+"/tech/delete", fields{"resourceVersion": 14, "requestId": "delete-parent"}, 409, nil)
	for offset, id := range []string{"tmpchild", "dev", "tech"} {
		call(director, departments+"/"+id+"/delete", fields{"resourceVersion": 14 + offset, "requestId": "delete-" + id}, 200, &dir)
	}
	otherRoot := localRecoveryLogin(t, h, second.RootIdentity.LoginName, rootSecret, true)
	otherRoot = localRecoveryChangePassword(t, h, otherRoot, rootSecret, "Separate#AccountCredential-2026")
	call(otherRoot, "enterprise", nil, 403, nil)
	call("", "auth/login", fields{"loginName": "director@" + string(second.ID), "password": "New!independent.secret-2026", "requestId": "cross-login"}, 401, nil)
	call(platform, "enterprises", fields{"id": "other", "displayName": "Other", "accountLimit": 1, "account": account("other-main", "independent"),
		"administrator": fields{"loginName": "director", "displayName": "Other director", "initialPassword": managerSecret}, "requestId": "open-other"}, 201, nil)
	other := localRecoveryLogin(t, h, "director@other-main", managerSecret, true)
	other = localRecoveryChangePassword(t, h, other, managerSecret, "Different#EnterpriseSecret-2026")
	var otherDir iamv1.EnterpriseDirectory
	call(other, "enterprise", nil, 200, &otherDir)
	if len(otherDir.Departments) != 0 || len(otherDir.Members) != 1 || otherDir.Enterprise.ID != "other" {
		t.Fatal("foreign enterprise disclosed")
	}
	call(other, departments, create, 200, &otherDir)
	call(other, "enterprise/members/"+string(user.ID), fields{"departmentId": "eng", "resourceVersion": 2, "requestId": "foreign-member"}, 403, nil)
	call(other, "groups/"+string(group.ID), nil, 403, nil)
	var enterprises iamv1.EnterpriseList
	call(platform, "enterprises", nil, 200, &enterprises)
	if len(enterprises.Items) != 2 {
		t.Fatal("enterprise index mismatch")
	}
	// Installation verification and repeated migration must preserve live data.
	applyIAMSchema(t, ctx, db)
	call(director, "enterprise", nil, 200, &dir)
	if dir.Enterprise.ResourceVersion != 17 || len(dir.Departments) != 1 || dir.Departments[0].ID != "ops" || len(dir.Members) != 2 {
		t.Fatal("directory changed on upgrade")
	}
	call(platform, "accounts/legacy/enterprise", nil, 200, &owner)
	if owner.Enterprise != nil {
		t.Fatal("upgrade adopted existing account")
	}
	localRecoveryLogin(t, h, "oldroot", rootSecret, true)
	var invalid bool
	if err := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM iam.accounts WHERE id IN ('east','west','overflow','another'))<>1 OR
 (SELECT count(*) FROM iam.enterprise_commands)<>19 OR
 (SELECT count(*) FROM iam.audit_outbox WHERE event_document->>'action' LIKE 'iam.enterprise.%'
     OR event_document->>'action' LIKE 'iam.department.%')<>19 OR
 EXISTS(SELECT 1 FROM iam.audit_outbox WHERE event_document::text LIKE '%'||$1::text||'%'
     OR event_document::text LIKE '%'||$2::text||'%' OR event_document::text LIKE '%argon2id%')`, rootSecret, managerSecret).Scan(&invalid); err != nil || invalid {
		t.Fatal("invalid retention, audit cardinality or disclosure")
	}
	if len(identity.PolicySources) != 1 {
		t.Fatal("unexpected initial rights")
	}
	attachment := identity.PolicySources[0].Attachment
	call(root, "policy-attachments/"+string(attachment.ID)+":revoke", fields{"resourceVersion": attachment.ResourceVersion, "requestId": "revoke-admin"}, 200, nil)
	call(director, "enterprise", nil, 403, nil)
	call(director, departments, create, 403, nil)
	var revoked iamv1.CurrentIdentity
	call(director, "auth/me", nil, 200, &revoked)
	if revoked.EnterpriseAdministrator {
		t.Fatal("stale discovery after revocation")
	}
}
