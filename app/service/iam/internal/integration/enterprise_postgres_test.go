package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	iamhttp "github.com/xiak/matrix/app/service/iam/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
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
	source := identityaccess.FederationSource{Federation: iamv1.Federation{ProviderID: "oidc", Protocol: "OIDC"}, AccountID: "acme-main", Trust: strings.Repeat("a", 64), DisplayName: "Identity", Issuer: "https://idp.example/realms/acme"}
	workflow := configuredIAMWorkflow(t, ctx, dsn, iamHTTPTestRole, nil, identityaccess.Config{CursorKey: bytes.Repeat([]byte{0x39}, 32), FederationSources: []identityaccess.FederationSource{source}})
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
	const rulesPath = "password-requirements/"
	var product iamv1.PasswordInputRequirements
	call(platform, rulesPath+"account-creation", nil, 200, &product)
	if product != (iamv1.PasswordInputRequirements{APIVersion: iamv1.APIVersion, Kind: "PasswordInputRequirements",
		MinimumLength: 15, MaximumLength: 128, MaximumUTF8Bytes: 512}) {
		t.Fatal("account provisioning did not display the protected product rules")
	}
	call(platform, rulesPath+"root-recovery/"+string(document.Organization.ID), nil, 403, nil)
	call(platform, rulesPath+"root-recovery/absent", nil, 403, nil)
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
	var rejected iamv1.Problem
	call(platform, "enterprises", open, 422, &rejected)
	if rejected.Code != "iam.password.rejected" {
		t.Fatal("shared initial password must produce the opaque password rejection")
	}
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
	var protected iamv1.PasswordInputRequirements
	call(platform, rulesPath+"root-recovery/acme-main", nil, 200, &protected)
	if protected != product {
		t.Fatal("root recovery projected tenant rules")
	}
	call(root, rulesPath+"user-creation", nil, 403, nil)
	root = localRecoveryChangePassword(t, h, root, rootSecret, "Owner!new-credential-2026")
	call(root, rulesPath+"root-recovery/acme-main", nil, 403, nil)
	call(root, rulesPath+"account-creation", nil, 403, nil)
	call(root, rulesPath+"user-reset/"+string(detail.Accounts[0].RootIdentity.PrincipalID), nil, 403, nil)
	call(root, "enterprise", nil, 403, nil)
	call(root, "enterprises", nil, 403, nil)
	director := localRecoveryLogin(t, h, "director@acme-main", managerSecret, true)
	call(director, "auth/password-requirements", nil, 200, nil)
	call(director, rulesPath+"user-creation", nil, 403, nil)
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
	var createdRules, resetRules iamv1.PasswordInputRequirements
	call(director, rulesPath+"user-creation", nil, 200, &createdRules)
	call(director, rulesPath+"user-reset/"+string(user.ID), nil, 403, nil)
	call(root, rulesPath+"user-reset/"+string(user.ID), nil, 200, &resetRules)
	if createdRules != product || createdRules != resetRules {
		t.Fatal("initial account settings were not reflected in creation and reset")
	}
	call(root, rulesPath+"user-reset/absent", nil, 403, nil)
	var reused iamv1.Problem
	call(root, "users/"+string(user.ID)+":reset-password", fields{"requestId": "alice-reused", "resourceVersion": user.ResourceVersion,
		"initialPassword": memberSecret}, 422, &reused)
	if reused.Code != rejected.Code || reused.Title != rejected.Title || reused.Type != rejected.Type {
		t.Fatal("reused password response did not preserve the opaque password rejection")
	}
	const memberName = "Alice <QA & R&D>"
	call(director, "users/"+string(user.ID)+":update", fields{"displayName": memberName, "resourceVersion": user.ResourceVersion, "requestId": "alice-profile"}, 200, &user)
	if user.DisplayName != memberName {
		t.Fatal("profile name altered by receipt encoding")
	}
	alice := localRecoveryLogin(t, h, "alice@acme-main", memberSecret, true)
	const inbox = "auth/notifications"
	call(alice, inbox, nil, 403, nil)
	rootCredential := iamHTTPSecret(t, root)
	cmd := iamv1.SetFederationRequest{RequestID: "enable", Enabled: true, Bindings: []iamv1.FederationBinding{{Subject: "opaque-id", UserID: user.ID}}}
	if _, err := workflow.FederationSettings(ctx, rootCredential, "oidc", &cmd); err == nil {
		t.Fatal("binding bypassed mandatory password change")
	}
	alice = localRecoveryChangePassword(t, h, alice, memberSecret, "Member.Replaced#Password-2026")
	if _, err := workflow.FederationSettings(ctx, iamHTTPSecret(t, director), "", nil); err == nil {
		t.Fatal("directory membership granted identity source access")
	}
	for _, foreign := range []iamv1.PrincipalID{document.Administrator.ID, identity.Account.RootIdentity.PrincipalID} {
		denied := cmd
		denied.Bindings = []iamv1.FederationBinding{{Subject: "opaque-id", UserID: foreign}}
		if _, err := workflow.FederationSettings(ctx, rootCredential, "oidc", &denied); err == nil {
			t.Fatal("foreign principal or Root accepted")
		}
	}
	for range 2 {
		settings, err := workflow.FederationSettings(ctx, rootCredential, "oidc", &cmd)
		if err != nil || len(settings.Providers) != 1 || settings.Providers[0].Version != 1 {
			t.Fatalf("provider enable or replay: %v", err)
		}
	}
	proof := identityaccess.FederationProof{FederationLogin: identityaccess.FederationLogin{Federation: source.Federation, AccountID: source.AccountID, Trust: source.Trust, Subject: "opaque-id"}, Version: 1}
	for _, mutate := range []func(*identityaccess.FederationProof){
		func(v *identityaccess.FederationProof) { v.Subject = "OPAQUE-ID" },
		func(v *identityaccess.FederationProof) { v.Trust = strings.Repeat("b", 64) },
		func(v *identityaccess.FederationProof) { v.AccountID = "legacy" },
		func(v *identityaccess.FederationProof) { v.Version++ },
	} {
		incorrect := proof
		mutate(&incorrect)
		if _, _, err := workflow.CompleteFederation(ctx, incorrect); err == nil {
			t.Fatal("unmatched identity received a session")
		}
	}
	_, issued, err := workflow.CompleteFederation(ctx, proof)
	if err != nil {
		t.Fatalf("federated session: %v", err)
	}
	federated := string(issued.CopyBytes())
	var who iamv1.CurrentIdentity
	call(federated, "auth/me", nil, 200, &who)
	if who.Federation == nil || *who.Federation != source.Federation || who.User.ID != user.ID {
		t.Fatal("wrong session projection")
	}
	call(federated, "groups", nil, 403, nil)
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
	call("", inbox, nil, 401, nil)
	call(alice, inbox+"?userId=director", nil, 400, nil)
	call(alice, inbox+"?unread=true&unread=false", nil, 400, nil)
	call(alice, inbox+":readAll", fields{}, 422, nil)
	call(alice, inbox+":readAll", fields{"through": "empty", "accountId": "acme-main"}, 400, nil)
	call(alice, inbox+":watch", fields{"through": "empty"}, 422, nil)
	var empty iamv1.PersonalNotificationList
	call(alice, inbox, nil, 200, &empty)
	if empty.Items == nil || len(empty.Items) != 0 || empty.Through != "empty" || empty.UnreadCount != 0 {
		t.Fatal("new mailbox must start empty")
	}
	device := localRecoveryLogin(t, h, "alice@acme-main", "Member.Replaced#Password-2026", false)
	// Even if the request arrives after the commit, an old observation must
	// return immediately. The second session is a real, independent login.
	ch := make(chan int, 1)
	go func() {
		response := performIAMRequest(h, http.MethodPost, "/v1/"+inbox+":watch", device, []byte(`{"through":"empty","unreadCount":0}`))
		var summary iamv1.PersonalNotificationSummary
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &summary) != nil || summary.UnreadCount != 1 {
			ch <- 0
			return
		}
		ch <- 1
	}()
	call(director, members, fields{"userId": user.ID, "requestId": "reviewer-alice"}, 200, &membership)
	select {
	case ok := <-ch:
		if ok != 1 {
			t.Fatal("watch did not observe delivery")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("watch did not wake on delivery")
	}
	var joined iamv1.PersonalNotificationList
	call(alice, inbox+"?unread=true", nil, 200, &joined)
	if len(joined.Items) != 1 || joined.UnreadCount != 1 || joined.Through != joined.Items[0].ID || joined.Items[0].ReadAt != nil || joined.Items[0].Type != "GROUP_JOINED" || joined.Items[0].GroupID != group.ID {
		t.Fatal("wrong membership notification")
	}
	// The private rule port rejects invented service events, version drift,
	// forged audiences and attempts to deliver the same fact with new content.
	var rulesClosed bool
	if err := db.QueryRow(ctx, `SELECT iam.personal_notification_template('iam.group-membership.created',1,'AFFECTED_MEMBER')='GROUP_JOINED'
		AND iam.personal_notification_template('iam.group-membership.created',1,'ADMIN') IS NULL
		AND iam.personal_notification_template('iam.group-membership.created',2,'AFFECTED_MEMBER') IS NULL
		AND iam.personal_notification_template('service.unregistered',1,'AFFECTED_MEMBER') IS NULL`).Scan(&rulesClosed); err != nil || !rulesClosed {
		t.Fatal("personal notification rule boundary", err)
	}
	if _, err := db.Exec(ctx, `DO $repeat$
	DECLARE n iam.personal_notifications%ROWTYPE;
	BEGIN
		SELECT * INTO STRICT n FROM iam.personal_notifications WHERE source_event='iam.group-membership.created';
		PERFORM set_config('matrix.iam_tenant_id',n.tenant_id,true);
		PERFORM iam.deliver_personal_event(n.tenant_id,n.user_id,n.source_event,n.source_version,n.recipient_kind,n.event_key,n.resource_id,n.created_at);
		BEGIN
			PERFORM iam.deliver_personal_event(n.tenant_id,n.user_id,n.source_event,n.source_version,n.recipient_kind,n.event_key,'other-group',n.created_at);
			RAISE EXCEPTION 'conflicting notification was accepted';
		EXCEPTION WHEN unique_violation THEN NULL; END;
	END $repeat$`); err != nil {
		t.Fatal("duplicate or conflicting delivery", err)
	}
	readPath := inbox + "/" + joined.Through + ":read"
	for _, unauthorized := range []string{platform, director, root} {
		call(unauthorized, readPath, fields{}, 404, nil)
		call(unauthorized, inbox+"?after="+joined.Through, nil, 404, nil)
		call(unauthorized, inbox+":readAll", fields{"through": joined.Through}, 404, nil)
	}
	call(alice, readPath, fields{"userId": user.ID}, 400, nil)
	var summary iamv1.PersonalNotificationSummary
	call(alice, inbox+":readAll", fields{"through": empty.Through}, 200, &summary)
	if summary.UnreadCount != 1 {
		t.Fatal("stale empty snapshot swallowed a new message")
	}
	call(device, readPath, fields{}, 200, &summary)
	if summary.UnreadCount != 0 {
		t.Fatal("read did not acknowledge")
	}
	call(alice, readPath, fields{}, 200, nil)
	call(alice, inbox+"/unread-count", nil, 200, &summary)
	if summary.UnreadCount != 0 || summary.Kind != "PersonalNotificationSummary" {
		t.Fatal("duplicate read or device mismatch")
	}
	var grant iamv1.PolicyAttachment
	call(director, "policy-attachments", fields{"target": fields{"kind": "GROUP", "id": group.ID}, "policyId": iamv1.SystemPolicyGroupReader, "policyResourceVersion": reader, "requestId": "allow-review"}, 200, &grant)
	call(alice, "groups", nil, 200, nil)
	call(alice, "enterprise", nil, 403, nil)
	call(federated, "groups", nil, 200, nil)
	assign(user.ID, "eng", 4, "move", 200)
	call(alice, "groups", nil, 200, nil)
	call(director, "policy-attachments/"+string(grant.ID)+":revoke", fields{"resourceVersion": grant.ResourceVersion, "requestId": "revoke-review"}, 200, nil)
	call(alice, "groups", nil, 403, nil)
	call(federated, "groups", nil, 403, nil)
	cmd.RequestID = "disable"
	cmd.Enabled = false
	if _, err := workflow.FederationSettings(ctx, rootCredential, "oidc", &cmd); err == nil {
		t.Fatal("stale provider change succeeded")
	}
	cmd.ExpectedVersion = 1
	if _, err := workflow.FederationSettings(ctx, rootCredential, "oidc", &cmd); err != nil {
		t.Fatal(err)
	}
	call(federated, "auth/me", nil, 401, nil)
	call(alice, "auth/me", nil, 200, nil)
	if _, _, err := workflow.CompleteFederation(ctx, proof); err == nil {
		t.Fatal("disabled identity source still active")
	}
	call(director, members+"/"+string(membership.ID)+":remove", fields{"resourceVersion": membership.ResourceVersion, "requestId": "remove-reviewer"}, 200, nil)
	call(device, inbox+":readAll", fields{"through": joined.Through}, 200, &summary)
	if summary.UnreadCount != 1 {
		t.Fatal("snapshot swallowed a new removal")
	}
	var left iamv1.PersonalNotificationList
	call(device, inbox, nil, 200, &left)
	if len(left.Items) != 2 || left.Items[0].Type != "GROUP_LEFT" || left.Items[0].ReadAt != nil || left.Items[1].ReadAt == nil || left.Items[1].ID != joined.Through {
		t.Fatal("membership order/read state")
	}
	call(device, inbox+":readAll", fields{"through": left.Through}, 200, &summary)
	if summary.UnreadCount != 0 {
		t.Fatal("read all missed a notification")
	}
	call(alice, inbox+":readAll", fields{"through": left.Through}, 200, &summary)
	if summary.UnreadCount != 0 {
		t.Fatal("read all replay changed the count")
	}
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
	call(otherRoot, rulesPath+"user-reset/"+string(user.ID), nil, 403, nil)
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
	call(other, readPath, fields{}, 404, nil)
	call(other, inbox+"?after="+left.Through, nil, 404, nil)
	call(other, inbox+":readAll", fields{"through": left.Through}, 404, nil)
	// Cross a page boundary with actual membership transitions. The unread
	// count covers the whole mailbox, not just the latest page.
	for j := 0; j < 11; j++ {
		var link iamv1.GroupMembership
		call(director, members, fields{"userId": user.ID, "requestId": fmt.Sprintf("attach-%d", j)}, 200, &link)
		call(director, members+"/"+string(link.ID)+":remove", fields{"resourceVersion": link.ResourceVersion, "requestId": fmt.Sprintf("detach-%d", j)}, 200, nil)
	}
	var firstPage, secondPage iamv1.PersonalNotificationList
	call(alice, inbox+"?unread=true", nil, 200, &firstPage)
	if len(firstPage.Items) != 20 || firstPage.NextAfter == "" || firstPage.UnreadCount != 22 {
		t.Fatal("first page or total incorrect")
	}
	call(device, inbox+"?unread=true&after="+firstPage.NextAfter, nil, 200, &secondPage)
	if len(secondPage.Items) != 2 || secondPage.Items[0].ID == firstPage.NextAfter || secondPage.NextAfter != "" || secondPage.UnreadCount != 22 {
		t.Fatal("invalid continuation")
	}
	call(device, inbox+":readAll", fields{"through": firstPage.Through}, 200, &summary)
	if summary.UnreadCount != 0 {
		t.Fatal("read all only covered the first page")
	}
	call(device, "auth/logout", fields{"requestId": "logout-second-device"}, 200, nil)
	call(device, inbox, nil, 401, nil)
	call(device, inbox+":watch", fields{"through": summary.Through, "unreadCount": 0}, 401, nil)
	// Installation verification and repeated migration must preserve live data.
	applyIAMSchema(t, ctx, db)
	call(director, "enterprise", nil, 200, &dir)
	call(alice, inbox+"/unread-count", nil, 200, &summary)
	if summary.Through != firstPage.Through || summary.UnreadCount != 0 {
		t.Fatal("mailbox changed on upgrade")
	}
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
	t.Run("resource subscriptions", func(t *testing.T) {
		const prefs = "auth/notification-subscriptions"
		const alert = prefs + "/RESOURCE_ALERT"
		const deploy = prefs + "/DEPLOYMENT_RESULT"
		var got iamv1.NotificationSubscriptionCenter
		call(device, prefs, nil, 401, nil)
		call(alice, prefs+"?userId=other", nil, 400, nil)
		call(alice, prefs, nil, 200, &got)
		if len(got.Items) != 2 || len(got.Resources) != 0 || got.EmailAvailable || got.Items[0].ResourceVersion != 0 {
			t.Fatal("unsafe defaults")
		}
		raw := []byte("test client certificate")
		pin := sha256.Sum256(raw)
		_, err := db.Exec(ctx, `
        INSERT INTO iam.notification_resources(tenant_id,resource_id,display_name,group_id)
        VALUES ('acme-main','orders','Orders',$1),('acme-main','inventory','Inventory',$1);
        INSERT INTO iam.notification_publishers VALUES ('acme-main','monitor',$2);
        INSERT INTO iam.notification_routes(tenant_id,service_id,resource_id,topic)
        VALUES ('acme-main','monitor','orders','RESOURCE_ALERT'),('acme-main','monitor','inventory','RESOURCE_ALERT');`, string(group.ID), pin[:])
		if err != nil {
			t.Fatal(err)
		}
		intent := fields{"requestId": "subscribe", "enabled": true, "scope": "SELECTED", "resourceIds": []string{"orders"},
			"minimumLevel": "WARNING", "channels": []string{"INBOX"}, "resourceVersion": 0}
		call(alice, alert, intent, 403, nil)
		call(other, alert, intent, 403, nil)
		var link iamv1.GroupMembership
		call(director, members, fields{"userId": user.ID, "requestId": "subscribe-group"}, 200, &link)
		call(alice, prefs, nil, 200, &got)
		if len(got.Resources) != 2 {
			t.Fatal("missing grant")
		}
		call(director, prefs, nil, 200, &got)
		if len(got.Resources) != 0 {
			t.Fatal("implicit administrator grant")
		}
		intent["channels"] = []string{"EMAIL"}
		call(alice, alert, intent, 403, nil)
		intent["channels"] = []string{"INBOX"}
		intent["email"] = "someone@example.invalid"
		call(alice, alert, intent, 400, nil)
		delete(intent, "email")
		delete(intent, "enabled")
		call(alice, alert, intent, 422, nil)
		intent["enabled"] = true
		receiver := iamhttp.NotificationEvents(workflow)
		send := func(f fields, cert []byte, want int) {
			t.Helper()
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "https://events/internal/v1/notification-events", bytes.NewReader(b))
			r.Header.Set("Content-Type", "application/cloudevents+json")
			if cert != nil {
				r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: cert, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}}}}
			}
			w := httptest.NewRecorder()
			receiver.ServeHTTP(w, r)
			if w.Code != want || w.Body.Len() != 0 {
				t.Fatalf("event response %d want %d", w.Code, want)
			}
		}
		fact := func(id, resource, kind, result string) fields {
			var now time.Time
			if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			return fields{"id": id, "time": now.UTC(), "subject": "resources/" + resource, "specversion": "1.0", "datacontenttype": "application/json",
				"source": "urn:matrix:notification:acme-main/monitor", "type": "com.xiak.matrix." + kind + ".v1",
				"dataschema": "urn:matrix:schema:" + kind + ":1.0.0", "data": fields{"result": result}}
		}
		historical := fact("history", "orders", "resource.warning", "FAILED")
		send(historical, nil, 403)
		send(historical, []byte("different certificate"), 403)
		send(historical, raw, 204)
		call(alice, alert, intent, 200, &got)
		call(alice, alert, intent, 200, &got)
		if !got.Items[0].Enabled || got.Items[0].ResourceVersion != 1 {
			t.Fatal("idempotent preference")
		}
		call(alice, deploy, intent, 409, nil)
		intent["requestId"] = "stale"
		call(alice, alert, intent, 409, nil)
		send(historical, raw, 204)
		send(fact("inventory", "inventory", "resource.critical", "FAILED"), raw, 204)
		send(fact("below", "orders", "resource.recovered", "SUCCEEDED"), raw, 204)
		send(fact("denied", "orders", "deployment.failed", "FAILED"), raw, 403)
		bad := fact("unsafe", "orders", "resource.warning", "FAILED")
		bad["data"] = fields{"result": "FAILED", "link": "https://example.invalid"}
		send(bad, raw, 400)
		one := fact("warning", "orders", "resource.warning", "FAILED")
		send(one, raw, 204)
		send(one, raw, 204)
		one["subject"] = "resources/inventory"
		send(one, raw, 409)
		var page iamv1.PersonalNotificationList
		call(alice, inbox+"?unread=true", nil, 200, &page)
		if page.UnreadCount != 2 || len(page.Items) != 2 || page.Items[0].ResourceID != "orders" ||
			page.Items[0].GroupID != "" || page.Items[0].Type != "RESOURCE_WARNING" || page.Items[0].Level != "WARNING" ||
			page.Items[1].Type != "GROUP_JOINED" {
			t.Fatal("recipient, scope, deduplication or threshold mismatch")
		}
		call(other, inbox+"/"+page.Through+":read", fields{}, 404, nil)
		call(director, members+"/"+string(link.ID)+":remove", fields{"resourceVersion": link.ResourceVersion, "requestId": "withdraw"}, 200, nil)
		call(alice, prefs, nil, 200, &got)
		if len(got.Resources) != 0 || len(got.Items[0].ResourceIDs) != 0 {
			t.Fatal("revoked grant disclosed")
		}
		send(fact("revoked", "orders", "resource.critical", "FAILED"), raw, 204)
		call(director, members, fields{"userId": user.ID, "requestId": "restore-group"}, 200, &link)
		disable := fields{"requestId": "unsubscribe", "enabled": false, "scope": "SELECTED", "resourceVersion": 1,
			"channels": []string{}, "resourceIds": []string{}, "minimumLevel": "WARNING"}
		call(alice, alert, disable, 200, &got)
		intent["requestId"] = "subscribe"
		call(alice, alert, intent, 200, &got)
		if got.Items[0].Enabled || got.Items[0].ResourceVersion != 2 {
			t.Fatal("stale retry undid unsubscribe")
		}
		send(fact("disabled", "orders", "resource.critical", "FAILED"), raw, 204)
		applyIAMSchema(t, ctx, db)
		call(alice, prefs, nil, 200, &got)
		call(alice, inbox+"?unread=true", nil, 200, &page)
		if page.UnreadCount != 4 || got.Items[0].Enabled || got.Items[0].ResourceVersion != 2 ||
			len(page.Items) != 4 || page.Items[2].Type != "RESOURCE_WARNING" {
			t.Fatal("upgrade, unsubscribe or membership leak")
		}
		snapshot := page.Through
		for _, query := range []string{"status=READ&unread=true", "pageSize=1", "q=%00", "type=x", "q=a&titleTypes=GROUP_LEFT,GROUP_LEFT", "category=ACCOUNT_ACCESS&type=RESOURCE_WARNING"} {
			call(alice, inbox+"?"+query, nil, 400, nil)
		}
		for _, value := range []any{"", nil, "unrecognized"} {
			call(alice, inbox+":readAll", fields{"through": snapshot, "category": value}, 400, nil)
		}
		call(alice, inbox+"?q=OrDeRs&category=RESOURCE_ALERT&status=UNREAD&pageSize=10", nil, 200, &page)
		if page.TotalCount != 1 || page.FilteredUnreadCount != 1 || page.Through != snapshot || page.UnreadByType.ResourceWarning != 1 || page.UnreadByType.GroupJoined != 2 || len(page.Items) != 1 {
			t.Fatal("global and scoped counts", page)
		}
		call(alice, inbox+":readAll", fields{"through": snapshot, "q": "%", "category": "RESOURCE_ALERT"}, 200, &summary)
		if summary.UnreadCount != 4 {
			t.Fatal("wildcard keyword escaped scope")
		}
		call(alice, inbox+":readAll", fields{"through": snapshot, "q": "告警", "titleTypes": []string{"RESOURCE_WARNING", "GROUP_JOINED"}, "category": "RESOURCE_ALERT"}, 200, &summary)
		if summary.UnreadCount != 3 {
			t.Fatal("wrong filtered acknowledgement")
		}
		call(alice, inbox+"?type=RESOURCE_WARNING&status=READ", nil, 200, &page)
		if page.TotalCount != 1 || page.FilteredUnreadCount != 0 || page.UnreadByType.ResourceWarning != 0 || len(page.Items) != 1 || page.Items[0].ReadAt == nil {
			t.Fatal("read status")
		}
		var isolated bool
		if err := db.QueryRow(ctx, `SELECT NOT has_table_privilege('matrix_iam_api','iam.notification_publishers','INSERT')
            AND NOT has_table_privilege('matrix_iam_api','iam.notification_subscriptions','SELECT')
            AND NOT has_function_privilege('matrix_iam_api','iam.claim_subscription_mail()','EXECUTE')
            AND NOT has_function_privilege('matrix_iam_notification_worker','iam.receive_notification_event(text,text,bytea,text,text,text,timestamptz)','EXECUTE')`).Scan(&isolated); err != nil || !isolated {
			t.Fatal("service grant separation failed")
		}
	})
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
