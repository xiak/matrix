package authorityprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
)

// The platform administrator creates ordinary provider accounts. All
// activation, quota, installation and termination calls use their own roots.
func TestSaaSResourceAccounts(t *testing.T) {
	const key = "MATRIX_SERVICE_TEAMS_TEST_DSN"
	if os.Getenv(key) == "" {
		t.Skip("requires disposable PG18 and pinned managed product images")
	}
	runAuthorityProcessMode(t, authorityProcessServiceTeams, key, "matrix_authority_process_teams_", newProcessNodeFixture)
}

func (s serviceTeam) center() string {
	if s.allocation != "" {
		return s.allocation
	}
	return s.name
}

type serviceTeam struct {
	newSession                           func(*testing.T) string
	allocation, reserveMeter             string
	name, credential, project, principal string
	resource                             managedProductFixture
	installation                         managedservicev1.ServiceInstallation
	password                             []byte
	stack                                []managedProductFixture
}

func exerciseServiceTeams(t *testing.T, ctx context.Context, root, dir string, runtime managedProductRuntime, iam, paas, operator string) []string {
	t.Helper()
	switch mode := os.Getenv("MATRIX_TOKEN_STUDY"); mode {
	case "ovhcloud", "offline":
		defer cleanupManagedProductWorker(t, runtime.workerContainer, runtime.volumeName)
		return exerciseModelCosts(t, ctx, root, dir, iam, operator, mode == "ovhcloud")
	case "":
	default:
		t.Fatal("unknown token study")
	}
	base := paas + "/managed-services/v1"
	teams := []serviceTeam{{name: "tenancy"}, {name: "business-audit"}}
	if placementTrial() && twoSharedBuyers() {
		teams = append(teams, serviceTeam{name: "tenancy", allocation: "tenancy-pro"})
	}
	if elasticTrial() {
		teams = append(teams, serviceTeam{name: "business-audit", allocation: standbyPool})
	}
	catalog := len(teams)
	if os.Getenv("MATRIX_AUDIT_SEGMENT_TRIAL") != "" {
		if !elasticTrial() {
			t.Fatal("requires two independent audit sites")
		}
		teams = append(teams, serviceTeam{name: "business-audit", allocation: "audit-witness"})
	}
	var sensitive []string
	for i := range teams {
		team := &teams[i]
		team.resource = managedPostgresFixture(t, team.center(), runtime.images.postgres)
		team.resource.tenantID = "team-" + team.center() + "-" + newManagedHexSuffix(t)
		defer cleanupManagedProduct(t, team.resource)
	}
	defer cleanupManagedProductWorker(t, runtime.workerContainer, runtime.volumeName)
	for i := range teams {
		team := &teams[i]
		pg := team.resource
		login := "team." + newManagedHexSuffix(t)
		initial, rotated := "Init7!"+newManagedHexSuffix(t), "Use9!"+newManagedHexSuffix(t)
		sensitive = append(sensitive, initial, rotated)
		response := performJSON(t, http.MethodPost, iam+"/v1/accounts", operator, map[string]any{
			"id": pg.tenantID, "displayName": team.name, "rootLoginName": login, "rootDisplayName": "Product owner", "initialPassword": initial, "requestId": "account-" + team.center()})
		var created iamv1.Account
		if response.Status != 201 || json.Unmarshal(response.Body, &created) != nil || iamv1.ValidateAccount(created) != nil || string(created.ID) != pg.tenantID {
			t.Fatalf("create ordinary %s account: %d", team.name, response.Status)
		}
		owner := loginIAM(t, iam, login, initial, "login-"+team.center())
		changePasswordIAM(t, iam, owner.Credential, initial, rotated, "first-"+team.center())
		team.credential = owner.Credential
		team.principal = string(owner.Session.PrincipalID)
		team.newSession = fleetLogin(iam, login, rotated, team.center(), team.principal)
		key := team.credential
		team.installation = orderTrialResource(t, ctx, paas, *team, pg, nil)
		team.project = assertManagedProductRuntime(t, ctx, team.installation, runtime, pg)
		var err error
		team.password, err = readManagedProductCredential(ctx, runtime, pg, team.project)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(team.password)
		sensitive = append(sensitive, key, string(team.password))
		t.Logf("%s ordinary account ...%s installation ...%s operation ...%s", team.name, lastSix(pg.tenantID), lastSix(pg.installationID), lastSix(team.installation.Operation.ID))
	}
	if teams[0].project == teams[1].project || *teams[0].installation.Endpoint == *teams[1].installation.Endpoint || *teams[0].installation.CredentialReference == *teams[1].installation.CredentialReference {
		t.Fatal("shared endpoint or authority")
	}
	if runtimeStudy() {
		for i, team := range teams {
			if team.name == "business-audit" && team.allocation != "audit-witness" {
				teams[i].stack = searchProducts(t, runtime, team.resource.tenantID)
			}
		}
	}
	commercial, keys := newCommercialTrial(t, ctx, root, dir, iam, operator, teams[:catalog])
	defer commercial.api.child.stop()
	sensitive = append(sensitive, keys...)
	for i, team := range teams {
		other := teams[(i+1)%len(teams)]
		path := base + "/service-installations/" + team.installation.ID
		if r := performJSON(t, http.MethodGet, path, other.credential, nil); r.Status != 404 {
			t.Fatal("cross-account discovery", r.Status)
		}
		if r := performJSONWithIdempotency(t, http.MethodPost, path+"/termination", other.credential, "foreign-"+team.center(), nil); r.Status != 404 {
			t.Fatal("cross-account retirement", r.Status)
		}
		address := url.URL{Scheme: "postgresql", Host: *team.installation.Endpoint, Path: "/service", RawQuery: "sslmode=disable", User: url.UserPassword("matrix_service", string(other.password))}
		if conn, err := pgx.Connect(ctx, address.String()); err == nil {
			conn.Close(ctx)
			t.Fatal("foreign credential accepted")
		} else {
			var rejected *pgconn.PgError
			if !errors.As(err, &rejected) || rejected.Code != "28P01" {
				t.Fatal("missing PostgreSQL authentication rejection")
			}
		}
		address.User = url.UserPassword("matrix_service", string(team.password))
		if auditExperiment() != "" && team.center() != "business-audit" {
			continue
		}
		if !t.Run(team.name, func(t *testing.T) {
			if r := performJSON(t, http.MethodGet, path, commercial.buyer.key, nil); r.Status != 404 {
				t.Fatal("buyer can see provider resources", r.Status)
			}
			if os.Getenv("MATRIX_AUDIT_WAN_DIR") != "" {
				sensitive = append(sensitive, exerciseWANSite(t, ctx, root, &team, address, paas, runtime)...)
				for k := range teams {
					teams[k].credential = teams[k].newSession(t)
					sensitive = append(sensitive, teams[k].credential)
				}
				team.credential = teams[i].credential
				commercial.buyer.key = commercial.buyer.newSession(t)
				sensitive = append(sensitive, commercial.buyer.key)
			} else if mode := os.Getenv("MATRIX_AUDIT_SEGMENT_TRIAL"); mode != "" {
				sensitive = append(sensitive, exerciseJournalSites(t, ctx, root, mode, []serviceTeam{team, teams[catalog-1], teams[catalog]}, address, paas, runtime)...)
			} else if path := os.Getenv("MATRIX_REGIONAL_STUDY"); path != "" {
				sensitive = append(sensitive, exerciseRegional(t, ctx, root, path, team, address, paas, runtime)...)
			} else if elasticTrial() {
				sensitive = append(sensitive, exerciseFleet(t, ctx, root, dir, teams, address, commercial, paas, runtime)...)
			} else if placementTrial() {
				sensitive = append(sensitive, exercisePlacement(t, ctx, root, dir, teams, address, commercial, paas, runtime)...)
			} else if auditExperiment() != "" {
				sensitive = append(sensitive, exerciseAuditTiers(t, ctx, root, dir, team, address, commercial, paas, runtime)...)
			} else if runtimeStudy() {
				sensitive = append(sensitive, hostedTrial(t, ctx, root, dir, team, other, address, commercial, paas, runtime, nil)...)
			} else {
				sensitive = append(sensitive, provisionTeamProduct(t, ctx, root, dir, team, other, address, commercial)...)
			}
		}) {
			t.FailNow()
		}
	}
	if r := performJSON(t, "POST", iam+"/v1/auth/logout", commercial.buyer.key, iamv1.LogoutRequest{RequestID: "buyer-logout"}); r.Status != 200 {
		t.Fatal("buyer logout", r.Status)
	}
	commercial.api.call(t, commercial.buyer.key, "quotes/trial-tenancy", nil, 403)
	for _, team := range teams {
		path := base + "/service-installations/" + team.installation.ID + "/termination"
		response := performJSONWithIdempotency(t, http.MethodPost, path, team.credential, "retire-"+team.center(), nil)
		if response.Status != 202 {
			t.Fatal("team termination", response.Status)
		}
		waitManagedProductTerminated(t, ctx, paas, team.credential, team.resource)
		assertManagedProductDeleted(t, ctx, runtime, team.resource, team.project, *team.installation.Endpoint)
	}
	return sensitive
}

func orderTrialResource(t *testing.T, ctx context.Context, paas string, team serviceTeam, product managedProductFixture, dependency *managedservicev1.ElasticsearchReference) managedservicev1.ServiceInstallation {
	t.Helper()
	key := team.credential
	base := paas + "/managed-services/v1"
	response := performJSON(t, http.MethodGet, base+"/services/"+product.serviceID, key, nil)

	var definition managedservicev1.ServiceDefinition
	if response.Status != 200 || json.Unmarshal(response.Body, &definition) != nil {
		t.Fatal("team service definition", response.Status)
	}
	activation := managedservicev1.ActivateServiceRequest{Service: managedservicev1.ServiceDefinitionReference{ID: definition.ID, Revision: definition.Revision, ContentDigest: definition.ContentDigest}}
	response = performJSONWithIdempotency(t, http.MethodPost, base+"/service-activations", key, "activate-"+product.installationID, activation)
	if response.Status != 201 {
		t.Fatal("team activation", response.Status)
	}
	response = performJSONWithIdempotency(t, http.MethodPost, base+"/quota-entitlements", key, "quota-"+product.installationID, managedservicev1.ActivateQuotaRequest{OfferingID: product.offeringID, QuotaShapeID: product.quotaShapeID, InstanceCount: 1})
	var quota managedservicev1.QuotaEntitlement
	if response.Status != 201 || json.Unmarshal(response.Body, &quota) != nil || managedservicev1.ValidateQuotaEntitlement(quota) != nil {
		t.Fatal("team quota", response.Status)
	}
	req := managedservicev1.CreateInstallationRequest{ID: product.installationID, Name: "Trial " + product.name, OfferingID: product.offeringID, QuotaEntitlementID: quota.ID, RegionID: "local-primary"}
	req.Elasticsearch = dependency
	response = performJSONWithIdempotency(t, http.MethodPost, base+"/service-installations", key, "service-"+product.installationID, req)
	if response.Status != 202 {
		t.Fatal("team installation", response.Status)
	}
	return waitManagedProductReady(t, ctx, paas, key, product)
}

func lastSix(id string) string { return id[max(0, len(id)-6):] }

func provisionTeamProduct(t *testing.T, ctx context.Context, root, dir string, team, other serviceTeam, address url.URL, commercial *commercialTrial) []string {
	name := team.name
	plan := commercial.quote(t, team)
	t.Helper()
	admin, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("own product database")
	}
	defer admin.Close(ctx)
	secret := func() string {
		var data [32]byte
		if _, err := rand.Read(data[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(data[:])
	}
	application, role := "tenancy", "tenancy_runtime"
	if name == "business-audit" {
		application, role = "businessaudit", "audit_beta"
	}
	password := secret()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal("application login")
	}
	executable := buildAuthorityBinary(t, ctx, root, dir, "matrix-"+name, "./app/service/"+application+"/cmd/matrix-"+name)
	cmd := exec.CommandContext(ctx, executable, "provision")
	ownerFile := writeProtectedFile(t, dir, name+"-provision", []byte(address.String()))
	address.User = url.UserPassword(role, password)
	sourceKey := secret()
	var env []string
	prefix := "MATRIX_TENANCY_"
	appKey := secret()
	if application == "tenancy" {
		env = []string{"MATRIX_TENANCY_INSTANCE=acceptance-teams", "MATRIX_TENANCY_AUDIENCE=contract", "MATRIX_TENANCY_PLAN_FILE=" + writeProtectedFile(t, dir, "tenancy-plan", plan)}
		cmd.Env = append([]string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_TENANCY_DATABASE_DSN_FILE=" + ownerFile}, env...)
		credentials, _ := json.Marshal(map[string]string{"operator": sourceKey, "application": appKey})
		env = append(env, "MATRIX_TENANCY_DATABASE_DSN_FILE="+writeProtectedFile(t, dir, "tenancy-runtime", []byte(address.String())), "MATRIX_TENANCY_CREDENTIALS_FILE="+writeProtectedFile(t, dir, "tenancy-keys", credentials))
	} else {
		config, err := json.Marshal(map[string]any{"workspaces": []any{map[string]any{"id": "beta", "dsn": address.String(),
			"plan":    plan,
			"sources": []any{map[string]any{"id": "contracts", "credential": sourceKey, "audience": "business-audit-ingest", "expiresAt": time.Now().Add(time.Hour), "actions": []string{"contract.approved"}}}}}})
		if err != nil {
			t.Fatal("product inputs")
		}
		prefix = "MATRIX_BUSINESS_AUDIT_"
		env = []string{"MATRIX_BUSINESS_AUDIT_POLICY_DIR=" + t.TempDir(), "MATRIX_BUSINESS_AUDIT_CONFIG_FILE=" + writeProtectedFile(t, dir, name+"-config", config)}
		cmd.Env = append([]string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_BUSINESS_AUDIT_PROVISION_DSN_FILE=" + ownerFile}, env...)
	}
	if err := cmd.Run(); err != nil {
		t.Fatal(name, "product provisioning failed", err)
	}
	runtime, err := pgx.Connect(ctx, address.String())
	if err != nil {
		t.Fatal("own application login")
	}
	defer runtime.Close(ctx)
	var tenant, audit bool
	if err := runtime.QueryRow(ctx, `SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_schema='tenancy' AND table_name='installation'), EXISTS (SELECT FROM information_schema.tables WHERE left(table_schema,6)='audit_' AND table_name='evidence')`).Scan(&tenant, &audit); err != nil || tenant == audit || tenant != (application == "tenancy") {
		t.Fatal("unexpected product data boundary")
	}
	api := runTrialAPI(t, ctx, executable, prefix, env)
	defer api.child.stop()
	api.call(t, commercial.buyer.key, "usage", nil, 403)
	exerciseSelectedProduct(t, api, team, other, sourceKey, plan)
	meterSecret := secret()
	if _, err := admin.Exec(ctx, "CREATE ROLE commerce_meter LOGIN PASSWORD '"+meterSecret+"'"); err != nil {
		t.Fatal("meter role")
	}
	meterInput := func(target url.URL) *exec.Cmd {
		input, err := json.Marshal(map[string]string{"dsn": target.String(), "meter": name, "account": team.resource.tenantID, "resource": team.installation.ID, "id": team.installation.ID + "-sample"})
		if err != nil {
			t.Fatal("meter config")
		}
		cmd := exec.CommandContext(ctx, commercial.binary, "sample-postgres")
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "MATRIX_COMMERCE_SAMPLE_FILE=" + writeProtectedFile(t, t.TempDir(), "input", input)}
		return cmd
	}
	if err := meterInput(address).Run(); err == nil {
		t.Fatal("business login must not be a meter")
	}
	address.User = url.UserPassword("commerce_meter", meterSecret)
	observed, err := meterInput(address).Output()
	if err != nil {
		t.Fatal("isolated size meter", err)
	}
	commercial.measure(t, team, other, observed)
	return []string{password, sourceKey, appKey, meterSecret}
}
