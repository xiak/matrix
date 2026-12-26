package phase1e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	amqp "github.com/rabbitmq/amqp091-go"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/internal/cli"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/release"
	onboarding "github.com/xiak/matrix/test/managedserviceonboarding"
)

const (
	applicationID                      paasv1.ResourceID = "phase1-application"
	configurationID                    paasv1.ResourceID = "phase1-configuration"
	configurationRevisionOne           paasv1.ResourceID = "phase1-configuration-r1"
	configurationRevisionTwo           paasv1.ResourceID = "phase1-configuration-r2"
	applicationRevisionID              paasv1.ResourceID = "phase1-application-r1"
	deploymentID                       paasv1.ResourceID = "phase1-deployment"
	placementPolicyID                  paasv1.ResourceID = "placement-policy-local"
	secretID                           paasv1.ResourceID = "phase1-credential"
	secretVersion                                        = "version-0001"
	settingOne                                           = "phase1-setting-one-e24f"
	settingTwo                                           = "phase1-setting-two-91ad"
	tenantApplicationID                paasv1.ResourceID = "phase1-tenant-application"
	tenantConfigurationID              paasv1.ResourceID = "phase1-tenant-configuration"
	tenantConfigurationRev             paasv1.ResourceID = "phase1-tenant-configuration-r1"
	postUpgradeApplicationID           paasv1.ResourceID = "phase1-after-upgrade"
	delegatedGroupAttachmentRequestID                    = "phase1-group-policy"
	serviceRoleAdministratorRequestID                    = "phase1-service-role-administrator"
	preBackupAttachmentCreateRequestID                   = "phase1-grant-alpha"
	preBackupAttachmentRevokeRequestID                   = "phase1-revoke-child-attachment"
)

type gate struct {
	config                 options
	releases               releasePair
	edge                   *edgeClient
	sensitive              [][]byte
	workloadProject        string
	workloadRunning        string
	retainedIAM            *iamRetention
	controllerConfigDigest string
	releaseAPreviousID     string
	nodes                  *nativeNodes
}

func newGate(config options, releases releasePair) *gate {
	return &gate{config: config, releases: releases, edge: newEdgeClient(config.edge)}
}

func (value *gate) firstUseBrowser(ctx context.Context, initial, replacement []byte) error {
	node, script := os.Getenv("MATRIX_BROWSER_NODE"), os.Getenv("MATRIX_BROWSER_SCRIPT")
	playwright, evidence := os.Getenv("MATRIX_BROWSER_PLAYWRIGHT"), os.Getenv("MATRIX_BROWSER_FIRST_USE_EVIDENCE")
	for _, filename := range []string{node, script, playwright, evidence} {
		if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
			return fail("first-use-browser-input")
		}
	}
	// Private, one-shot handoff. No password or bearer is passed in argv/env,
	// emitted by the browser, or copied to the public evidence directory.
	filename := value.config.root + "-first-use.json"
	encoded, err := json.Marshal(struct{ AdministratorPassword, NewPassword []byte }{initial, replacement})
	if err != nil {
		return fail("first-use-browser-input")
	}
	defer clear(encoded)
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail("first-use-browser-input")
	}
	defer os.Remove(filename)
	_, writeErr := file.Write(encoded)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fail("first-use-browser-input")
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	output, err := runProcess(bounded, node, script, filename, playwright, evidence, "first-use")
	defer clear(output.stdout)
	defer clear(output.stderr)
	if err != nil || output.exit != 0 {
		return fail("first-use-browser-journey")
	}
	emit("https-first-use-password-change-and-relogin")
	return nil
}

func (value *gate) beforeRestart(ctx context.Context) error {
	defer value.edge.close()
	if err := value.assertFreshHost(ctx); err != nil {
		return err
	}
	if _, err := os.Stat(value.config.root); err == nil || !errors.Is(err, os.ErrNotExist) {
		return fail("empty-installation-root")
	}
	install, err := runMX(ctx, value.releases.a, "install", []string{
		"--bundle", value.releases.a.Root,
		"--root", value.config.root,
		"--trust-key", value.config.trustKey,
		"--security-mail-configuration", value.config.securityMail,
		"--northbound-origin", value.config.edge,
	}, value.pathLeakage())
	if err != nil {
		return err
	}
	if install.ReleaseID != value.releases.a.Manifest.Release.ID || !install.Changed {
		return fail("release-a-install")
	}
	state, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, "")
	if err != nil {
		return err
	}
	dataRootBefore, err := os.Stat(filepath.Join(value.config.root, filepath.FromSlash(layout.PostgresData)))
	if err != nil || !dataRootBefore.IsDir() {
		return fail("postgres-data-identity")
	}
	emit("release-a-install")

	if err := value.repeatedStatusAndVerify(ctx, value.releases.b, value.releases.a.Manifest, value.releases.a.Manifest.Release.ID, ""); err != nil {
		return err
	}
	emit("release-a-status-verify")

	initialPassword, err := os.ReadFile(filepath.Join(
		value.config.root, filepath.FromSlash(layout.InitialAdministratorPassword),
	))
	if err != nil || len(initialPassword) == 0 {
		clear(initialPassword)
		return fail("iam-initial-password")
	}
	defer clear(initialPassword)
	newPassword, err := randomPassword(rand.Reader)
	if err != nil {
		return fail("iam-new-password")
	}
	defer clear(newPassword)
	if os.Getenv("MATRIX_PHASE1_FIRST_USE_BROWSER") == "1" {
		if err := value.firstUseBrowser(ctx, initialPassword, newPassword); err != nil {
			return err
		}
	} else {
		firstSession, err := value.edge.login(ctx, initialPassword, "phase1-login-initial")
		if err != nil {
			return fail("iam-login-initial")
		}
		defer clear(firstSession)
		value.sensitive = append(value.sensitive, firstSession)
		value.edge.addForbidden(initialPassword, newPassword, firstSession)
		if err := value.edge.changePassword(ctx, firstSession, initialPassword, newPassword, true, nil); err != nil {
			return fail("iam-change-password")
		}
		if err := value.edge.logout(ctx, firstSession); err != nil {
			return fail("iam-logout-initial")
		}
	}
	value.edge.addForbidden(initialPassword, newPassword)
	administratorLogin, err := value.edge.loginNamed(
		ctx, "admin", newPassword, "organization-default", "principal-admin", "phase1-login-current",
	)
	if err != nil {
		return fail("iam-login-current")
	}
	bearer := administratorLogin.Credential.CopyBytes()
	defer clear(bearer)
	preBackupBearer := bearer
	value.edge.addForbidden(bearer)
	administratorSessions := map[iamv1.SessionID][]byte{administratorLogin.Session.ID: bearer}
	touchAdministrators := func(checkpoint string) error {
		// These are explicit foreground acceptance actions around potentially
		// long maintenance operations, not a background keepalive. Ordinary
		// authenticated reads do not renew idle expiry. Keep both possessed
		// pre-recovery Sessions live so recovery rejection cannot pass merely
		// because either Session was already idle. Never log in on touch failure.
		for sessionID, credential := range administratorSessions {
			if _, err := value.edge.touchCurrentSession(
				ctx, credential, "organization-default", "principal-admin", sessionID,
			); err != nil {
				return fail("administrator-session-activity-" + checkpoint)
			}
		}
		return nil
	}
	if err := value.assertCommittedProductDiscovery(
		ctx, bearer, value.releases.a.Manifest,
	); err != nil {
		return err
	}
	emit("iam-user-authority-through-apisix")
	if err := value.prepareTenantRetention(ctx, bearer, newPassword, state.InstallationID); err != nil {
		return err
	}
	emit("tenant-primary-member-revocation-baseline")
	contact, err := value.verifySecurityMail(ctx, bearer, newPassword, state.InstallationID)
	if err != nil {
		return err
	}
	value.retainedIAM.AdministratorContact = contact
	mfa, err := value.verifySignedMFA(ctx, bearer, state.InstallationID)
	if err != nil {
		return err
	}
	value.retainedIAM.MFA = mfa
	analyzer, err := value.configureAccessAnalyzer(ctx, bearer)
	if err != nil {
		return err
	}
	value.retainedIAM.AccessAnalyzer = analyzer
	emit("security-mail-contact-verification")
	emit("signed-mfa-binding-login-and-security-notice")
	emit("access-analyzer-explicit-disposition-baseline")
	sourceMaterials, err := value.exerciseDevOpsAccess(
		ctx, bearer,
	)
	if err != nil {
		return err
	}
	if len(sourceMaterials) != devOpsSourceMaterialCount {
		clearDevOpsSourceMaterials(sourceMaterials)
		return fail("devops-source-material-contract")
	}
	defer clearDevOpsSourceMaterials(sourceMaterials)
	value.sensitive = append(value.sensitive, sourceMaterials...)
	sourceTrust := sourceMaterials[devOpsSourceTrustMaterialIndex]
	emit("devops-multi-role-through-apisix")

	secret, secretDigest, err := value.provisionSecret()
	if err != nil {
		return err
	}
	defer clear(secret)
	value.edge.addForbidden(secret)
	value.sensitive = append(value.sensitive, initialPassword, newPassword, bearer, secret)
	if err := touchAdministrators("before-managed-products"); err != nil {
		return err
	}
	if err := value.verifySignedManagedProducts(ctx); err != nil {
		return err
	}
	if err := touchAdministrators("after-managed-products"); err != nil {
		return err
	}
	if err := value.persistTenantRetention(); err != nil {
		return err
	}
	emit("signed-managed-products-real-provider-lifecycle")
	application, err := value.createApplication(ctx, bearer)
	if err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, application.deployment, 1, "1", settingOne, secretDigest); err != nil {
		return err
	}
	if active, err := value.activeCapacityClaims(ctx, state.InstallationID); err != nil || active != 1 {
		return fail("active-capacity-after-deploy")
	}
	emit("application-generation-one")

	updated, err := value.updateConfiguration(ctx, bearer, application.deployment)
	if err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, updated, 2, "2", settingTwo, secretDigest); err != nil {
		return err
	}
	emit("application-generation-two")
	if err := value.touchActiveRetainedPrimarySessions(ctx, "after-application-generation-two"); err != nil {
		return err
	}

	baselineReport, err := value.createSecurityReportSnapshot(ctx, bearer, "phase1-security-report-before-backup")
	if err != nil {
		return err
	}

	wantInitialAudit := map[auditv1.Action]string{
		auditv1.ActionIAMBootstrapApplied:                 "",
		auditv1.ActionIAMSessionIssued:                    "",
		auditv1.ActionIAMUserPasswordChanged:              "principal-admin",
		auditv1.ActionIAMAuthorizationDecided:             "",
		auditv1.ActionPaaSApplicationCreated:              string(applicationID),
		auditv1.ActionPaaSConfigurationCreated:            string(configurationID),
		auditv1.ActionPaaSConfigurationRevisionCreated:    string(configurationRevisionTwo),
		auditv1.ActionPaaSApplicationRevisionCreated:      string(applicationRevisionID),
		auditv1.ActionPaaSDeploymentCreated:               string(deploymentID),
		auditv1.ActionPaaSDeploymentUpdated:               string(deploymentID),
		auditv1.ActionIAMSecurityReportCreated:            string(baselineReport.metadata.ID),
		auditv1.ActionIAMSecurityReportDownloadStarted:    string(baselineReport.metadata.ID),
		auditv1.ActionIAMAccessAnalyzerCreated:            string(value.retainedIAM.AccessAnalyzer.ID),
		auditv1.ActionIAMAccessAnalyzerDispositionUpdated: string(value.retainedIAM.AccessAnalyzer.ID),
		auditv1.ActionIAMNotificationContactReplaced:      string(value.retainedIAM.MFA.User.ID),
	}
	recordsBeforeBackup, err := value.edge.waitAuditActions(ctx, bearer, "organization-default", wantInitialAudit)
	if err != nil || !scanAuditForConfigurationValues(recordsBeforeBackup, settingOne, settingTwo) {
		return fail("initial-audit-delivery")
	}
	if _, err := value.edge.verifyAuditChain(ctx, bearer, "organization-default", ""); err != nil {
		return fail("initial-audit-integrity")
	}
	recordsBeforeBackup, err = value.edge.waitAuditActions(ctx, bearer, "organization-default", map[auditv1.Action]string{
		auditv1.ActionAuditRecordsRead:       "",
		auditv1.ActionAuditIntegrityVerified: "",
	})
	if err != nil {
		return fail("audit-access-delivery")
	}
	backupBaseline := auditRecordHashes(recordsBeforeBackup)
	emit("audit-query-integrity-through-apisix")

	if err := touchAdministrators("before-backup"); err != nil {
		return err
	}
	backup, err := runMX(ctx, value.releases.b, "backup", []string{"--root", value.config.root}, value.forbidden(secret, newPassword, bearer))
	if err != nil || backup.BackupID == "" || !backup.Changed {
		return fail("protected-backup")
	}
	emit("protected-backup")
	if err := value.assertManagedServiceRecoveryInventoryFence(
		ctx, backup.BackupID, bearer, value.forbidden(secret, newPassword, bearer),
	); err != nil {
		return err
	}
	emit("managed-service-backup-inventory-fence")
	if err := value.touchActiveRetainedPrimarySessions(ctx, "before-failed-upgrade"); err != nil {
		return err
	}
	if err := touchAdministrators("before-failed-upgrade"); err != nil {
		return err
	}

	if err := value.failedUpgrade(ctx, secret, newPassword, bearer); err != nil {
		return err
	}
	if err := touchAdministrators("after-failed-upgrade"); err != nil {
		return err
	}
	if _, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, ""); err != nil {
		return err
	}
	if err := assertNoPlatformReleaseContainers(ctx, value.releases.b.Manifest.Release.ID); err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, updated, 2, "2", settingTwo, secretDigest); err != nil {
		return err
	}
	if err := value.repeatedStatusAndVerify(ctx, value.releases.b, value.releases.a.Manifest, value.releases.a.Manifest.Release.ID, ""); err != nil {
		return err
	}
	if err := value.assertCommittedProductDiscovery(ctx, bearer, value.releases.a.Manifest); err != nil {
		return err
	}
	if err := value.assertDevOpsConfiguration(ctx, bearer); err != nil {
		return fail("automatic-upgrade-rollback-devops-state")
	}
	if err := value.assertDevOpsSourceTrust(sourceTrust); err != nil {
		return fail("automatic-upgrade-rollback-source-trust")
	}
	emit("automatic-upgrade-rollback")
	if err := value.assertTenantRetention(ctx, true, false, "automatic-rollback"); err != nil {
		return err
	}
	if err := value.assertRetainedManagedProducts(ctx, false, false); err != nil {
		return err
	}
	emit("automatic-rollback-retained-elk-redis")

	if err := touchAdministrators("before-upgrade"); err != nil {
		return err
	}
	upgrade, err := runMX(ctx, value.releases.b, "upgrade", []string{
		"--bundle", value.releases.b.Root, "--root", value.config.root,
		"--security-mail-configuration", value.config.securityMail,
	}, value.forbidden(secret, newPassword, bearer))
	if err != nil || upgrade.ReleaseID != value.releases.b.Manifest.Release.ID ||
		upgrade.PreviousID != value.releases.a.Manifest.Release.ID || !upgrade.Changed {
		return fail("release-b-upgrade")
	}
	if err := touchAdministrators("after-upgrade"); err != nil {
		return err
	}
	if _, err := assertPlatform(
		ctx, value.config.root, value.releases.b.Manifest, value.releases.a.Manifest.Release.ID,
	); err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.b.Manifest, updated, 2, "2", settingTwo, secretDigest); err != nil {
		return err
	}
	if err := value.assertApplicationHistory(ctx, bearer, 2); err != nil {
		return err
	}
	recordsAfterUpgrade, err := value.edge.allAuditRecords(ctx, bearer, "organization-default", "")
	if err != nil || !containsAuditHistory(recordsAfterUpgrade, backupBaseline) {
		return fail("upgrade-audit-history")
	}
	if err := value.repeatedStatusAndVerify(
		ctx, value.releases.b, value.releases.b.Manifest, value.releases.b.Manifest.Release.ID, value.releases.a.Manifest.Release.ID,
	); err != nil {
		return err
	}
	if err := value.assertCommittedProductDiscovery(ctx, bearer, value.releases.b.Manifest); err != nil {
		return err
	}
	if err := value.assertDevOpsConfiguration(ctx, bearer); err != nil {
		return fail("release-b-devops-state")
	}
	if err := value.assertDevOpsSourceTrust(sourceTrust); err != nil {
		return fail("release-b-source-trust")
	}
	emit("release-b-upgrade-preservation")
	postUpgradeLogin, err := value.edge.loginNamed(
		ctx, "admin", newPassword, "organization-default", "principal-admin", "phase1-login-after-release-b",
	)
	if err != nil {
		return fail("iam-login-after-release-b")
	}
	postUpgradeBearer := postUpgradeLogin.Credential.CopyBytes()
	defer clear(postUpgradeBearer)
	value.edge.addForbidden(postUpgradeBearer)
	value.sensitive = append(value.sensitive, postUpgradeBearer)
	administratorSessions[postUpgradeLogin.Session.ID] = postUpgradeBearer
	bearer = postUpgradeBearer
	if err := value.assertSecurityReportSnapshot(ctx, bearer, baselineReport, true); err != nil {
		return err
	}
	postUpgradeReport, err := value.createSecurityReportSnapshot(ctx, bearer, "phase1-security-report-after-upgrade")
	if err != nil {
		return err
	}
	if err := value.assertTenantRetention(ctx, true, false, "upgrade"); err != nil {
		return err
	}
	if err := value.assertRetainedManagedProducts(ctx, false, false); err != nil {
		return err
	}
	emit("upgrade-retained-elk-redis")
	postUpgrade, err := value.writePostUpgradeTenantResource(ctx)
	if err != nil {
		return err
	}

	if err := touchAdministrators("before-rollback"); err != nil {
		return err
	}
	rollback, err := runMX(ctx, value.releases.b, "rollback", []string{"--root", value.config.root}, value.forbidden(secret, newPassword, bearer))
	if err := checkExplicitRollback(rollback, err, value.releases.a.Manifest.Release.ID); err != nil {
		return err
	}
	if err := touchAdministrators("after-rollback"); err != nil {
		return err
	}
	if _, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, ""); err != nil {
		return err
	}
	if err := assertNoPlatformReleaseContainers(ctx, value.releases.b.Manifest.Release.ID); err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, updated, 2, "2", settingTwo, secretDigest); err != nil {
		return err
	}
	if err := value.repeatedStatusAndVerify(ctx, value.releases.b, value.releases.a.Manifest, value.releases.a.Manifest.Release.ID, ""); err != nil {
		return err
	}
	if err := value.assertCommittedProductDiscovery(ctx, bearer, value.releases.a.Manifest); err != nil {
		return err
	}
	if err := value.assertDevOpsConfiguration(ctx, bearer); err != nil {
		return fail("platform-rollback-devops-state")
	}
	if err := value.assertDevOpsSourceTrust(sourceTrust); err != nil {
		return fail("platform-rollback-source-trust")
	}
	emit("explicit-platform-rollback")
	if err := value.assertSecurityReportSnapshot(ctx, bearer, baselineReport, true); err != nil {
		return err
	}
	if err := value.assertSecurityReportSnapshot(ctx, bearer, postUpgradeReport, true); err != nil {
		return err
	}
	if err := value.assertTenantRetention(ctx, true, false, "rollback"); err != nil {
		return err
	}
	if err := value.assertRetainedManagedProducts(ctx, false, false); err != nil {
		return err
	}
	emit("rollback-retained-elk-redis")
	if err := value.assertPostUpgradeTenantResource(ctx, postUpgrade, true); err != nil {
		return err
	}

	value.workloadRunning = ""
	if err := touchAdministrators("before-recovery"); err != nil {
		return err
	}
	recovery, err := runMX(ctx, value.releases.b, "recover", []string{
		"--root", value.config.root, "--backup", backup.BackupID,
	}, value.forbidden(secret, newPassword, bearer))
	if err != nil || recovery.ReleaseID != value.releases.a.Manifest.Release.ID ||
		recovery.PreviousID != "" || !recovery.Changed {
		return fail("backup-recovery")
	}
	if _, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, ""); err != nil {
		return err
	}
	for _, staleBearer := range [][]byte{preBackupBearer, bearer} {
		rejected, err := value.edge.json(
			ctx, http.MethodGet, "/api/iam/v1/auth/me", staleBearer, nil, nil, http.StatusUnauthorized,
		)
		clear(rejected.body)
		if err != nil {
			return fail("backup-recovery-old-session")
		}
	}
	recoveredBearer, err := value.edge.login(ctx, newPassword, "phase1-login-after-backup-recovery")
	if err != nil {
		return fail("backup-recovery-login")
	}
	defer clear(recoveredBearer)
	value.edge.addForbidden(recoveredBearer)
	bearer = recoveredBearer
	emit("backup-recovery-session-reissuance")
	recovered, err := value.readDeployment(ctx, bearer)
	if err != nil || recovered.Generation != 2 || recovered.Status.ObservedGeneration != 2 ||
		recovered.Status.Phase != paasv1.DeploymentReady {
		return fail("recovered-application-state")
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, recovered, 2, "2", settingTwo, secretDigest); err != nil {
		return err
	}
	recoveredAudit, err := value.edge.allAuditRecords(ctx, bearer, "organization-default", "")
	if err != nil || !containsAuditHistory(recoveredAudit, backupBaseline) {
		return fail("recovered-audit-history")
	}
	if err := value.repeatedStatusAndVerify(ctx, value.releases.b, value.releases.a.Manifest, value.releases.a.Manifest.Release.ID, ""); err != nil {
		return err
	}
	if err := value.assertCommittedProductDiscovery(ctx, bearer, value.releases.a.Manifest); err != nil {
		return err
	}
	if err := value.assertDevOpsConfiguration(ctx, bearer); err != nil {
		return fail("recovered-devops-state")
	}
	if err := value.assertDevOpsSourceTrust(nil); err != nil {
		return fail("recovered-source-trust-not-retired")
	}
	if err := value.applyDevOpsSourceTrust(
		ctx, sourceTrust, "APPLIED", sourceMaterials,
	); err != nil {
		return fail("recovered-source-trust-reapply")
	}
	if err := value.assertDevOpsSourceTrust(sourceTrust); err != nil {
		return fail("recovered-source-trust-state")
	}
	rechecked, err := scheduleDevOpsRecheck(
		ctx, value.edge,
		"/api/devops/v1/source-connections/"+string(devOpsSourceConnectionID),
		"phase1-recheck-devops-source-after-recovery-trust", bearer,
		devopsv1.ValidateSourceConnection,
		func(resource devopsv1.SourceConnection) uint64 {
			return resource.Metadata.ResourceVersion
		},
	)
	if err != nil {
		return fail("recovered-source-trust-recheck")
	}
	if _, err := value.waitDevOpsSourceUnavailable(
		ctx, bearer, rechecked.Metadata.ResourceVersion,
	); err != nil {
		return fail("recovered-source-trust-observation")
	}
	emit("backup-recovery")
	if err := value.assertAccessAnalyzer(
		ctx, bearer, value.retainedIAM.AccessAnalyzer, iamv1.AccessObservationRestoreGap,
	); err != nil {
		return err
	}
	if err := value.assertSecurityReportSnapshot(ctx, bearer, baselineReport, true); err != nil {
		return err
	}
	if err := value.edge.securityReportMissing(ctx, bearer, postUpgradeReport.metadata.ID); err != nil {
		return fail("security-report-recovery-boundary")
	}
	if err := value.assertTenantRetention(ctx, true, true, "recovery"); err != nil {
		return err
	}
	if err := value.assertRetainedManagedProducts(ctx, false, false); err != nil {
		return err
	}
	emit("recovery-retained-elk-redis")
	emit("backup-recovery-access-key-fenced")
	if err := value.assertPostUpgradeTenantResource(ctx, postUpgrade, false); err != nil {
		return err
	}

	rolledBack, err := value.rollbackApplication(ctx, bearer, recovered)
	if err != nil {
		return err
	}
	if err := value.assertWorkload(ctx, value.releases.a.Manifest, rolledBack, 3, "1", settingOne, secretDigest); err != nil {
		return err
	}
	rollbackAudit, err := value.edge.waitAuditActions(ctx, bearer, "organization-default", map[auditv1.Action]string{
		auditv1.ActionPaaSDeploymentRolledBack: string(deploymentID),
	})
	if err != nil || !containsAuditHistory(rollbackAudit, backupBaseline) {
		return fail("application-rollback-audit")
	}
	emit("application-rollback")

	stopped, err := value.stopApplication(ctx, bearer, rolledBack)
	if err != nil {
		return err
	}
	if stopped.Status.Phase != paasv1.DeploymentStopped || stopped.Status.ObservedGeneration != 4 {
		return fail("stopped-application-state")
	}
	if err := value.assertWorkloadRemoved(ctx, deploymentID); err != nil {
		return err
	}
	if active, err := value.activeCapacityClaims(ctx, state.InstallationID); err != nil || active != 0 {
		return fail("released-capacity-after-stop")
	}
	if _, err := value.edge.waitAuditActions(ctx, bearer, "organization-default", map[auditv1.Action]string{
		auditv1.ActionPaaSDeploymentStopped: string(deploymentID),
	}); err != nil {
		return fail("stop-audit-delivery")
	}
	if _, err := value.edge.verifyAuditChain(ctx, bearer, "organization-default", ""); err != nil {
		return fail("final-audit-integrity")
	}
	if err := value.edge.logout(ctx, bearer); err != nil {
		return fail("iam-logout-current")
	}
	emit("application-stop-capacity-release")

	if err := value.writeAndScanSupport(ctx, value.releases.b, value.releases.a.Manifest, "phase1-before-restart.json", backup.BackupID, secret, newPassword, bearer); err != nil {
		return err
	}
	dataRootAfter, err := os.Stat(filepath.Join(value.config.root, filepath.FromSlash(layout.PostgresData)))
	if err != nil || !os.SameFile(dataRootBefore, dataRootAfter) {
		return fail("postgres-data-identity-preservation")
	}
	if err := assertNoExternalRoute(); err != nil {
		return err
	}
	emit("bounded-support-zero-leakage")
	emit("restart-required")
	return nil
}

type signedManagedProduct struct {
	name             string
	component        string
	serviceID        string
	offeringID       string
	quotaShapeID     string
	engineVersion    string
	installationID   string
	runtimeDirectory string
	credentialFile   string
	credentialMode   os.FileMode
}

func signedManagedProducts() []signedManagedProduct {
	return []signedManagedProduct{
		{name: "PostgreSQL 18", component: "postgres", serviceID: managedservicev1.PostgreSQLServiceID,
			offeringID:   managedservicev1.PostgreSQLOfferingID,
			quotaShapeID: "pg-small", engineVersion: "18", installationID: "phase1-managed-postgres",
			runtimeDirectory: "managed-postgres", credentialFile: "postgres-password", credentialMode: 0o600},
		{name: "MySQL 8.4 LTS", component: "mysql", serviceID: managedservicev1.MySQLServiceID,
			offeringID:   managedservicev1.MySQLOfferingID,
			quotaShapeID: "mysql-small", engineVersion: "8.4", installationID: "phase1-managed-mysql",
			runtimeDirectory: "managed-mysql", credentialFile: "mysql-password", credentialMode: 0o600},
		{name: "Elasticsearch 8.19.23", component: "elasticsearch", serviceID: managedservicev1.ElasticsearchServiceID,
			offeringID:   managedservicev1.ElasticsearchOfferingID,
			quotaShapeID: "elasticsearch-small", engineVersion: "8.19.23", installationID: "phase1-managed-elasticsearch",
			runtimeDirectory: "managed-elasticsearch", credentialFile: "elasticsearch-password", credentialMode: 0o640},
		{name: "RabbitMQ 4.1.8", component: "rabbitmq", serviceID: managedservicev1.RabbitMQServiceID,
			offeringID:   managedservicev1.RabbitMQOfferingID,
			quotaShapeID: "rabbitmq-small", engineVersion: "4.1.8", installationID: "phase1-managed-rabbitmq",
			runtimeDirectory: "managed-rabbitmq", credentialFile: "rabbitmq-password", credentialMode: 0o600},
		{name: "Logstash 8.19.23", component: "logstash", serviceID: managedservicev1.LogstashServiceID,
			offeringID: managedservicev1.LogstashOfferingID, quotaShapeID: "logstash-small", engineVersion: "8.19.23",
			installationID: "phase1-managed-logstash", runtimeDirectory: "managed-logstash", credentialFile: "logstash-secret", credentialMode: 0o640},
		{name: "Kibana 8.19.23", component: "kibana", serviceID: managedservicev1.KibanaServiceID,
			offeringID: managedservicev1.KibanaOfferingID, quotaShapeID: "kibana-small", engineVersion: "8.19.23",
			installationID: "phase1-managed-kibana", runtimeDirectory: "managed-kibana", credentialFile: "kibana-session-key", credentialMode: 0o640},
		{name: "Redis 8.2.11", component: "redis", serviceID: managedservicev1.RedisServiceID,
			offeringID: managedservicev1.RedisOfferingID, quotaShapeID: "redis-small", engineVersion: "8.2.11",
			installationID: "phase1-managed-redis", runtimeDirectory: "managed-redis", credentialFile: "redis-password", credentialMode: 0o640},
	}
}

func (value *gate) verifySignedManagedProducts(ctx context.Context) error {
	if value.retainedIAM == nil || len(value.retainedIAM.Tenants) == 0 ||
		len(value.retainedIAM.Tenants[0].RetainedPrimaryCredential) == 0 {
		return fail("signed-managed-products-tenant")
	}
	tenant := &value.retainedIAM.Tenants[0]
	products := signedManagedProducts()
	for index := range products {
		if err := value.touchActiveRetainedPrimarySessions(ctx, "before-managed-product-"+products[index].component); err != nil {
			return err
		}
		if err := value.verifySignedManagedProduct(ctx, tenant, products[index]); err != nil {
			return err
		}
		if err := value.touchActiveRetainedPrimarySessions(ctx, "after-managed-product-"+products[index].component); err != nil {
			return err
		}
	}
	// Kibana creates shared encryption material in its Elasticsearch dependency.
	// Capture custody only after the complete dependency graph is provisioned.
	for index := range value.retainedIAM.ManagedProducts {
		retained := &value.retainedIAM.ManagedProducts[index]
		directory := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot), "managed-"+retained.Component, retained.Project)
		digests, err := managedProductCustodyDigests(directory)
		if err != nil {
			return fail("signed-managed-product-custody-baseline-" + retained.Component)
		}
		retained.CustodyDigests = digests
	}
	if _, err := value.edge.verifyAuditChain(ctx, tenant.RetainedPrimaryCredential, tenant.Account.ID, ""); err != nil {
		return fail("signed-managed-products-audit-chain")
	}
	return nil
}

// assertManagedServiceRecoveryInventoryFence proves the recovery boundary with
// a real provider project created after the selected backup. The rejected
// command must not advance the journal, stop or restart the platform, or
// disturb the new service. Terminating the project returns the inventory to
// the backup witness before the normal recovery path continues.
func (value *gate) assertManagedServiceRecoveryInventoryFence(
	ctx context.Context,
	backupID string,
	bearer []byte,
	forbidden [][]byte,
) error {
	if backupID == "" || len(bearer) == 0 {
		return fail("managed-service-recovery-inventory-input")
	}
	products := signedManagedProducts()
	if len(products) == 0 {
		return fail("managed-service-recovery-inventory-product")
	}
	product := products[0]
	product.name = "Recovery inventory PostgreSQL"
	product.component = "postgres-recovery-inventory"
	product.installationID = "phase1-managed-recovery-inventory"
	base := "/api/managed-services/v1"
	requestPrefix := "phase1-" + product.component

	var definition managedservicev1.ServiceDefinition
	if _, err := value.edge.get(ctx, base+"/services/"+product.serviceID, bearer, &definition); err != nil ||
		managedservicev1.ValidateServiceDefinition(definition) != nil ||
		definition.ID != product.serviceID || definition.State != managedservicev1.ServiceDefinitionAvailable {
		return fail("managed-service-recovery-inventory-definition")
	}
	service := managedservicev1.ServiceDefinitionReference{
		ID: definition.ID, Revision: definition.Revision, ContentDigest: definition.ContentDigest,
	}
	if err := value.ensureSignedManagedProductActivation(
		ctx, bearer, base, requestPrefix, product.component, service,
	); err != nil {
		return fail("managed-service-recovery-inventory-activation")
	}

	quotaResponse, err := value.edge.json(ctx, http.MethodPost, base+"/quota-entitlements", bearer,
		managedservicev1.ActivateQuotaRequest{
			OfferingID: product.offeringID, QuotaShapeID: product.quotaShapeID, InstanceCount: 1,
		}, map[string]string{"Idempotency-Key": requestPrefix + "-quota"}, http.StatusCreated)
	if err != nil {
		return fail("managed-service-recovery-inventory-quota")
	}
	var quota managedservicev1.QuotaEntitlement
	decodeErr := decodeOne(quotaResponse.body, &quota)
	clear(quotaResponse.body)
	if decodeErr != nil || managedservicev1.ValidateQuotaEntitlement(quota) != nil ||
		quota.OfferingID != product.offeringID || quota.QuotaShapeID != product.quotaShapeID ||
		quota.PurchasedCount != 1 || quota.ReservedCount != 0 || quota.ConsumedCount != 0 {
		return fail("managed-service-recovery-inventory-quota")
	}

	createResponse, err := value.edge.json(ctx, http.MethodPost, base+"/service-installations", bearer,
		managedservicev1.CreateInstallationRequest{
			ID: product.installationID, Name: product.name,
			OfferingID: product.offeringID, QuotaEntitlementID: quota.ID, RegionID: "local-primary",
		}, map[string]string{"Idempotency-Key": requestPrefix + "-create"}, http.StatusAccepted)
	if err != nil {
		return fail("managed-service-recovery-inventory-create")
	}
	var accepted managedservicev1.ServiceInstallation
	decodeErr = decodeOne(createResponse.body, &accepted)
	clear(createResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceInstallation(accepted) != nil ||
		accepted.ID != product.installationID || accepted.QuotaEntitlementID != quota.ID ||
		accepted.Phase != managedservicev1.InstallationPending {
		return fail("managed-service-recovery-inventory-create")
	}
	if _, err := value.waitSignedManagedProductPhase(
		ctx, bearer, product, managedservicev1.InstallationReady,
	); err != nil {
		return err
	}

	beforeJournal, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, "")
	if err != nil {
		return err
	}
	beforeRuntime, err := inspectPlatformRuntime(ctx, beforeJournal.InstallationID)
	if err != nil {
		return fail("managed-service-recovery-inventory-platform-before")
	}
	if err := runMXClosedFailure(
		ctx, value.releases.b, "recover",
		[]string{"--root", value.config.root, "--backup", backupID}, forbidden,
		cli.FaultPrecondition, "PREFLIGHT_FAILED", cli.ExitPrecondition,
	); err != nil {
		return fail("managed-service-recovery-inventory-rejection")
	}
	afterJournal, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, "")
	if err != nil || !equalJSON(beforeJournal, afterJournal) {
		return fail("managed-service-recovery-inventory-journal")
	}
	afterRuntime, err := inspectPlatformRuntime(ctx, afterJournal.InstallationID)
	if err != nil || !samePlatformRuntime(beforeRuntime, afterRuntime) {
		return fail("managed-service-recovery-inventory-platform-after")
	}
	if _, err := value.waitSignedManagedProductPhase(
		ctx, bearer, product, managedservicev1.InstallationReady,
	); err != nil {
		return fail("managed-service-recovery-inventory-service-after")
	}

	terminationResponse, err := value.edge.json(
		ctx, http.MethodPost,
		base+"/service-installations/"+product.installationID+"/termination",
		bearer, nil, map[string]string{"Idempotency-Key": requestPrefix + "-terminate"},
		http.StatusAccepted,
	)
	if err != nil {
		return fail("managed-service-recovery-inventory-termination")
	}
	var terminating managedservicev1.ServiceInstallation
	decodeErr = decodeOne(terminationResponse.body, &terminating)
	clear(terminationResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceInstallation(terminating) != nil ||
		terminating.ID != product.installationID ||
		terminating.Phase != managedservicev1.InstallationTerminationPending {
		return fail("managed-service-recovery-inventory-termination")
	}
	if _, err := value.waitSignedManagedProductPhase(
		ctx, bearer, product, managedservicev1.InstallationTerminated,
	); err != nil {
		return err
	}
	quotaResponse, err = value.edge.json(
		ctx, http.MethodGet, base+"/quota-entitlements/"+quota.ID,
		bearer, nil, nil, http.StatusOK,
	)
	if err != nil {
		return fail("managed-service-recovery-inventory-quota-release")
	}
	var released managedservicev1.QuotaEntitlement
	decodeErr = decodeOne(quotaResponse.body, &released)
	clear(quotaResponse.body)
	if decodeErr != nil || managedservicev1.ValidateQuotaEntitlement(released) != nil ||
		released.ID != quota.ID || released.ReservedCount != 0 || released.ConsumedCount != 0 {
		return fail("managed-service-recovery-inventory-quota-release")
	}
	return nil
}

func inspectPlatformRuntime(ctx context.Context, installationID string) ([]containerInspection, error) {
	if installationID == "" {
		return nil, errors.New("platform installation identity is empty")
	}
	ids, err := dockerLines(
		ctx, "container", "ls", "--all", "--quiet",
		"--filter", "label=com.xiak.matrix.managed=true",
		"--filter", "label=com.xiak.matrix.installation="+installationID,
	)
	if err != nil || len(ids) == 0 {
		return nil, errors.New("platform runtime inventory is unavailable")
	}
	return inspectContainers(ctx, ids)
}

func samePlatformRuntime(before, after []containerInspection) bool {
	if len(before) == 0 || len(before) != len(after) {
		return false
	}
	byRole := make(map[string]containerInspection, len(after))
	for _, current := range after {
		role := current.Config.Labels["com.xiak.matrix.role"]
		if role == "" {
			return false
		}
		if _, duplicate := byRole[role]; duplicate {
			return false
		}
		byRole[role] = current
	}
	for _, original := range before {
		current, found := byRole[original.Config.Labels["com.xiak.matrix.role"]]
		if !found || original.ID == "" || current.ID != original.ID ||
			current.Image != original.Image || current.Config.Image != original.Config.Image ||
			current.State.StartedAt == "" || current.State.StartedAt != original.State.StartedAt ||
			current.RestartCount != original.RestartCount ||
			!current.State.Running || current.State.Status != "running" {
			return false
		}
	}
	return true
}

func (value *gate) delegateSignedManagedProductServiceRoleAuthority(
	ctx context.Context,
	tenant *tenantRetention,
) error {
	if tenant == nil || len(tenant.RetainedPrimaryCredential) == 0 ||
		tenant.Account.ID == "" || tenant.Account.RootIdentity.PrincipalID == "" {
		return fail("signed-managed-product-service-role-authority-input")
	}
	bearer := tenant.RetainedPrimaryCredential
	denied, err := value.edge.json(
		ctx, http.MethodGet, "/api/iam/v1/service-role-templates", bearer,
		nil, nil, http.StatusForbidden,
	)
	if err != nil {
		return fail("signed-managed-product-service-role-authority-default-denial")
	}
	clear(denied.body)

	request := iamv1.CreatePolicyAttachmentRequest{
		Target: iamv1.PolicyAttachmentTarget{
			Kind: iamv1.PolicyTargetUser,
			ID:   string(tenant.Account.RootIdentity.PrincipalID),
		},
		PolicyID:              iamv1.SystemPolicyServiceRoleAdministrator,
		PolicyResourceVersion: 1,
		RequestID:             serviceRoleAdministratorRequestID,
	}
	var attachment iamv1.PolicyAttachment
	if err := value.edge.mutateIAM(
		ctx, "/policy-attachments", bearer, request, &attachment, http.StatusOK,
	); err != nil || iamv1.ValidatePolicyAttachment(attachment) != nil ||
		attachment.AccountID != tenant.Account.ID || attachment.Target != request.Target ||
		attachment.PolicyID != request.PolicyID || attachment.Scope != iamv1.AuthorityScopeTenant ||
		attachment.InstallationID != "" || attachment.ResourceVersion != 1 || attachment.RevokedAt != nil {
		return fail("signed-managed-product-service-role-authority-delegation")
	}
	change, err := value.edge.policyAttachmentChange(ctx, bearer, request.RequestID)
	if err != nil || !policyAttachmentCreateChangeMatches(
		change, tenant.Account.RootIdentity.PrincipalID, attachment, request,
	) {
		return fail("signed-managed-product-service-role-authority-receipt")
	}
	return nil
}

func (value *gate) verifySignedManagedProduct(
	ctx context.Context,
	tenant *tenantRetention,
	product signedManagedProduct,
) error {
	bearer := tenant.RetainedPrimaryCredential
	base := "/api/managed-services/v1"
	requestPrefix := "phase1-signed-" + product.component
	var definition managedservicev1.ServiceDefinition
	if _, err := value.edge.get(ctx, base+"/services/"+product.serviceID, bearer, &definition); err != nil ||
		managedservicev1.ValidateServiceDefinition(definition) != nil || definition.ID != product.serviceID ||
		definition.State != managedservicev1.ServiceDefinitionAvailable {
		return fail("signed-managed-product-service-definition-" + product.component)
	}
	serviceReference := managedservicev1.ServiceDefinitionReference{
		ID: definition.ID, Revision: definition.Revision, ContentDigest: definition.ContentDigest,
	}
	if err := value.ensureSignedManagedProductActivation(
		ctx, bearer, base, requestPrefix, product.component, serviceReference,
	); err != nil {
		return fail("signed-managed-product-service-activation-" + product.component)
	}
	quotaKey := requestPrefix + "-quota"
	quotaResponse, err := value.edge.json(ctx, http.MethodPost, base+"/quota-entitlements", bearer,
		managedservicev1.ActivateQuotaRequest{
			OfferingID: product.offeringID, QuotaShapeID: product.quotaShapeID, InstanceCount: 1,
		}, map[string]string{"Idempotency-Key": quotaKey}, http.StatusCreated)
	if err != nil {
		return fail("signed-managed-product-quota-" + product.component)
	}
	var quota managedservicev1.QuotaEntitlement
	decodeErr := decodeOne(quotaResponse.body, &quota)
	clear(quotaResponse.body)
	if decodeErr != nil || managedservicev1.ValidateQuotaEntitlement(quota) != nil ||
		quota.OfferingID != product.offeringID || quota.QuotaShapeID != product.quotaShapeID ||
		quota.PurchasedCount != 1 || quota.ReservedCount != 0 || quota.ConsumedCount != 0 {
		return fail("signed-managed-product-quota-" + product.component)
	}
	if err := value.assertSignedManagedProductCommandResult(
		ctx, bearer, managedservicev1.CommandQuotaActivate, quotaKey, quota.ID,
		managedservicev1.CommandSucceeded, "", "",
	); err != nil {
		return err
	}

	createKey := requestPrefix + "-create"
	command := managedservicev1.CreateInstallationRequest{
		ID: product.installationID, Name: "Signed " + product.name,
		OfferingID: product.offeringID, QuotaEntitlementID: quota.ID, RegionID: "local-primary",
	}
	if product.component == "kibana" {
		for _, dependency := range value.retainedIAM.ManagedProducts {
			if dependency.Component == "elasticsearch" {
				command.Elasticsearch = &managedservicev1.ElasticsearchReference{
					InstallationID: dependency.Installation.ID, ResourceVersion: dependency.Installation.ResourceVersion,
				}
			}
		}
		if command.Elasticsearch == nil {
			return fail("signed-managed-product-kibana-dependency")
		}
	}
	createResponse, err := value.edge.json(ctx, http.MethodPost, base+"/service-installations", bearer,
		command, map[string]string{"Idempotency-Key": createKey}, http.StatusAccepted)
	if err != nil {
		return fail("signed-managed-product-create-" + product.component)
	}
	var accepted managedservicev1.ServiceInstallation
	decodeErr = decodeOne(createResponse.body, &accepted)
	clear(createResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceInstallation(accepted) != nil ||
		accepted.ID != product.installationID || accepted.OfferingID != product.offeringID ||
		accepted.QuotaEntitlementID != quota.ID || accepted.Phase != managedservicev1.InstallationPending ||
		accepted.Endpoint != nil || accepted.CredentialReference != nil ||
		accepted.Operation.Kind != managedservicev1.InstallationOperationProvision {
		return fail("signed-managed-product-create-" + product.component)
	}
	installation, err := value.waitSignedManagedProductPhase(ctx, bearer, product, managedservicev1.InstallationReady)
	if err != nil {
		return err
	}
	password, project, err := value.assertSignedManagedProductRuntime(ctx, tenant.Account.ID, installation, product)
	if err != nil {
		return err
	}
	defer clear(password)
	value.edge.addForbidden(password)
	value.sensitive = append(value.sensitive, bytes.Clone(password))
	if err := value.assertSignedManagedProductProtocol(ctx, installation, product, password, false); err != nil {
		return fail("signed-managed-product-protocol-" + product.component)
	}
	operationResponse, err := value.edge.json(ctx, http.MethodGet,
		base+"/service-installations/"+product.installationID+"/operation", bearer, nil, nil, http.StatusOK)
	if err != nil {
		return fail("signed-managed-product-operation-" + product.component)
	}
	var operation managedservicev1.InstallationOperation
	decodeErr = decodeOne(operationResponse.body, &operation)
	clear(operationResponse.body)
	if decodeErr != nil || operation.ID != installation.Operation.ID ||
		operation.Kind != managedservicev1.InstallationOperationProvision ||
		operation.Phase != managedservicev1.InstallationReady || operation.SafeFailureCode != nil || operation.ObservedAt.IsZero() {
		return fail("signed-managed-product-operation-" + product.component)
	}
	if err := value.assertSignedManagedProductCommandResult(
		ctx, bearer, managedservicev1.CommandInstallationCreate, createKey, product.installationID,
		managedservicev1.CommandSucceeded, operation.ID, managedservicev1.InstallationOperationProvision,
	); err != nil {
		return err
	}

	var templates iamv1.ServiceRoleTemplateList
	if _, err := value.edge.get(ctx, "/api/iam/v1/service-role-templates", bearer, &templates); err != nil ||
		iamv1.ValidateServiceRoleTemplateList(templates) != nil {
		return fail("signed-managed-product-service-role-template-" + product.component)
	}
	templateIndex := slices.IndexFunc(templates.Items, func(candidate iamv1.ServiceRoleTemplate) bool {
		return candidate.ID == "managedservice.installation-reader" &&
			candidate.Status == iamv1.ServiceRoleTemplateActive
	})
	if templateIndex < 0 {
		return fail("signed-managed-product-service-role-template-missing-" + product.component)
	}
	bindingPath := base + "/service-installations/" + product.installationID + "/service-role-bindings"
	bindKey := requestPrefix + "-service-role-bind"
	bindResponse, err := value.edge.json(ctx, http.MethodPost, bindingPath, bearer,
		managedservicev1.BindServiceRoleRequest{Template: templates.Items[templateIndex].Reference()},
		map[string]string{"Idempotency-Key": bindKey}, http.StatusOK)
	if err != nil {
		return fail("signed-managed-product-service-role-bind-" + product.component)
	}
	var binding managedservicev1.ServiceRoleBindingReceipt
	decodeErr = decodeOne(bindResponse.body, &binding)
	clear(bindResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceRoleBindingReceipt(binding) != nil ||
		binding.ServiceInstallationID != product.installationID ||
		binding.Template != templates.Items[templateIndex].Reference() ||
		binding.Status != iamv1.WorkloadRoleBindingActive {
		return fail("signed-managed-product-service-role-bind-result-" + product.component)
	}
	if err := value.assertSignedManagedProductRoleCommandResult(
		ctx, bearer, managedservicev1.CommandServiceRoleBind, bindKey,
		product.installationID, binding.BindingID,
	); err != nil {
		return err
	}

	unbindKey := requestPrefix + "-service-role-unbind"
	unbindResponse, err := value.edge.json(ctx, http.MethodDelete,
		bindingPath+"/"+string(binding.BindingID), bearer,
		managedservicev1.UnbindServiceRoleRequest{ResourceVersion: binding.ResourceVersion},
		map[string]string{"Idempotency-Key": unbindKey}, http.StatusOK)
	if err != nil {
		return fail("signed-managed-product-service-role-unbind-" + product.component)
	}
	var unbound managedservicev1.ServiceRoleUnbindingReceipt
	decodeErr = decodeOne(unbindResponse.body, &unbound)
	clear(unbindResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceRoleUnbindingReceipt(unbound) != nil ||
		unbound.ServiceInstallationID != product.installationID ||
		unbound.BindingID != binding.BindingID || unbound.RoleID != binding.RoleID ||
		unbound.Template != binding.Template || unbound.Status != iamv1.WorkloadRoleBindingRevoked ||
		unbound.ResourceVersion <= binding.ResourceVersion {
		return fail("signed-managed-product-service-role-unbind-result-" + product.component)
	}
	if err := value.assertSignedManagedProductRoleCommandResult(
		ctx, bearer, managedservicev1.CommandServiceRoleUnbind, unbindKey,
		product.installationID, binding.BindingID,
	); err != nil {
		return err
	}
	if err := value.assertSignedManagedProductRoleCommandResult(
		ctx, bearer, managedservicev1.CommandServiceRoleBind, bindKey,
		product.installationID, binding.BindingID,
	); err != nil {
		return err
	}

	if slices.Contains([]string{"elasticsearch", "logstash", "kibana", "redis"}, product.component) {
		installation, err = value.waitSignedManagedProductPhase(ctx, bearer, product, managedservicev1.InstallationReady)
		if err != nil {
			return err
		}
		containers, err := value.signedProductContainers(ctx, product)
		if err != nil {
			return err
		}
		value.retainedIAM.ManagedProducts = append(value.retainedIAM.ManagedProducts, managedProductRetention{
			Component: product.component, Installation: installation, Project: project,
			Containers: containers,
		})
		return nil
	}
	return value.terminateSignedManagedProduct(ctx, tenant, bearer, product, installation, project)
}

func (value *gate) terminateSignedManagedProduct(ctx context.Context, tenant *tenantRetention, bearer []byte,
	product signedManagedProduct, installation managedservicev1.ServiceInstallation, project string,
) error {
	base := "/api/managed-services/v1"
	requestPrefix := "phase1-signed-" + product.component
	terminationPath := base + "/service-installations/" + product.installationID + "/termination"
	terminationKey := requestPrefix + "-terminate"
	terminationResponse, err := value.edge.json(ctx, http.MethodPost, terminationPath, bearer, nil,
		map[string]string{"Idempotency-Key": terminationKey}, http.StatusAccepted)
	if err != nil {
		return fail("signed-managed-product-termination-" + product.component)
	}
	var terminating managedservicev1.ServiceInstallation
	decodeErr := decodeOne(terminationResponse.body, &terminating)
	clear(terminationResponse.body)
	if decodeErr != nil || managedservicev1.ValidateServiceInstallation(terminating) != nil ||
		terminating.ID != product.installationID || terminating.Phase != managedservicev1.InstallationTerminationPending ||
		terminating.Operation.Kind != managedservicev1.InstallationOperationTerminate {
		return fail("signed-managed-product-termination-" + product.component)
	}
	terminated, err := value.waitSignedManagedProductPhase(ctx, bearer, product, managedservicev1.InstallationTerminated)
	if err != nil {
		return err
	}
	if err := value.assertSignedManagedProductDeleted(ctx, product, project, *installation.Endpoint); err != nil {
		return err
	}
	replayResponse, err := value.edge.json(ctx, http.MethodPost, terminationPath, bearer, nil,
		map[string]string{"Idempotency-Key": terminationKey}, http.StatusOK)
	if err != nil {
		return fail("signed-managed-product-termination-replay-" + product.component)
	}
	var replayed managedservicev1.ServiceInstallation
	decodeErr = decodeOne(replayResponse.body, &replayed)
	clear(replayResponse.body)
	if decodeErr != nil || !equalJSON(replayed, terminated) {
		return fail("signed-managed-product-termination-replay-" + product.component)
	}
	if err := value.assertSignedManagedProductCommandResult(
		ctx, bearer, managedservicev1.CommandInstallationTerminate, terminationKey, product.installationID,
		managedservicev1.CommandSucceeded, terminating.Operation.ID, managedservicev1.InstallationOperationTerminate,
	); err != nil {
		return err
	}
	if err := value.assertSignedManagedProductCommandResult(
		ctx, bearer, managedservicev1.CommandInstallationCreate, requestPrefix+"-create", product.installationID,
		managedservicev1.CommandSucceeded, installation.Operation.ID, managedservicev1.InstallationOperationProvision,
	); err != nil {
		return err
	}
	conflict, err := value.edge.json(ctx, http.MethodPost, terminationPath, bearer, nil,
		map[string]string{"Idempotency-Key": terminationKey + "-different"}, http.StatusConflict)
	if err != nil {
		return fail("signed-managed-product-termination-conflict-" + product.component)
	}
	clear(conflict.body)
	quotaRead, err := value.edge.json(ctx, http.MethodGet, base+"/quota-entitlements/"+installation.QuotaEntitlementID,
		bearer, nil, nil, http.StatusOK)
	if err != nil {
		return fail("signed-managed-product-quota-release-" + product.component)
	}
	var released managedservicev1.QuotaEntitlement
	decodeErr = decodeOne(quotaRead.body, &released)
	clear(quotaRead.body)
	if decodeErr != nil || managedservicev1.ValidateQuotaEntitlement(released) != nil ||
		released.ID != installation.QuotaEntitlementID || released.ReservedCount != 0 || released.ConsumedCount != 0 {
		return fail("signed-managed-product-quota-release-" + product.component)
	}
	wantedAudit := map[auditv1.Action]string{
		auditv1.ActionManagedServiceInstallationCreated:              product.installationID,
		auditv1.ActionManagedServiceInstallationReady:                product.installationID,
		auditv1.ActionManagedServiceInstallationTerminationRequested: product.installationID,
		auditv1.ActionManagedServiceInstallationTerminated:           product.installationID,
	}
	if records, err := value.edge.waitAuditActions(ctx, bearer, tenant.Account.ID, wantedAudit); err != nil {
		for _, action := range []auditv1.Action{
			auditv1.ActionManagedServiceInstallationCreated, auditv1.ActionManagedServiceInstallationReady,
			auditv1.ActionManagedServiceInstallationTerminationRequested, auditv1.ActionManagedServiceInstallationTerminated,
		} {
			present := slices.ContainsFunc(records, func(record auditv1.AuditRecord) bool {
				return record.Event.Action == action && record.Event.Target.ID == product.installationID
			})
			_, _ = fmt.Printf("AUDIT %s %s observed=%t\n", product.component, action, present)
		}
		return fail("signed-managed-product-audit-" + product.component + "-" + auditFailureCategory(err))
	}
	return nil
}

func (value *gate) ensureSignedManagedProductActivation(
	ctx context.Context,
	bearer []byte,
	base string,
	requestPrefix string,
	component string,
	service managedservicev1.ServiceDefinitionReference,
) error {
	response, err := value.edge.json(
		ctx, http.MethodGet, base+"/service-activations/"+service.ID,
		bearer, nil, nil, http.StatusOK, http.StatusNotFound,
	)
	if err != nil {
		return fail("signed-managed-product-service-activation-read-" + component)
	}
	if response.status == http.StatusOK {
		var activation managedservicev1.ServiceActivation
		decodeErr := decodeOne(response.body, &activation)
		clear(response.body)
		if decodeErr != nil || managedservicev1.ValidateServiceActivation(activation) != nil ||
			activation.Service != service {
			return fail("signed-managed-product-service-activation-existing-" + component)
		}
		return nil
	}
	clear(response.body)

	created, err := value.edge.json(
		ctx, http.MethodPost, base+"/service-activations", bearer,
		managedservicev1.ActivateServiceRequest{Service: service},
		map[string]string{"Idempotency-Key": requestPrefix + "-service-activation"}, http.StatusCreated,
	)
	if err != nil {
		return fail("signed-managed-product-service-activation-create-" + component)
	}
	var activation managedservicev1.ServiceActivation
	decodeErr := decodeOne(created.body, &activation)
	clear(created.body)
	if decodeErr != nil || managedservicev1.ValidateServiceActivation(activation) != nil ||
		activation.Service != service {
		return fail("signed-managed-product-service-activation-created-" + component)
	}
	return nil
}

func (value *gate) assertSignedManagedProductCommandResult(
	ctx context.Context,
	bearer []byte,
	commandType managedservicev1.CommandType,
	idempotencyKey string,
	targetID string,
	wantState managedservicev1.CommandState,
	wantOperationID string,
	wantOperationKind managedservicev1.InstallationOperationKind,
) error {
	response, err := value.edge.json(
		ctx, http.MethodGet,
		"/api/managed-services/v1/command-results/"+string(commandType),
		bearer, nil, nil, http.StatusOK,
	)
	if err != nil {
		return fail("signed-managed-product-command-result-request-" + string(commandType))
	}
	defer clear(response.body)
	var results managedservicev1.CommandResultList
	if response.header.Get("Cache-Control") != "no-store" ||
		decodeOne(response.body, &results) != nil ||
		managedservicev1.ValidateCommandResultList(results) != nil {
		return fail("signed-managed-product-command-result-contract-" + string(commandType))
	}
	matched := 0
	for _, item := range results.Items {
		if item.Target.ID != targetID {
			continue
		}
		matched++
		if item.CommandType != commandType || item.State != wantState ||
			item.IdempotencyKey != idempotencyKey || item.InputDigest == "" || item.CompletedAt == nil ||
			item.BindingID != nil {
			return fail("signed-managed-product-command-result-value-" + string(commandType))
		}
		if wantOperationID == "" {
			if item.Target.Kind != managedservicev1.CommandTargetQuotaEntitlement || item.Operation != nil {
				return fail("signed-managed-product-command-result-quota-" + string(commandType))
			}
			continue
		}
		if item.Target.Kind != managedservicev1.CommandTargetServiceInstallation ||
			item.Operation == nil || item.Operation.ID != wantOperationID ||
			item.Operation.Kind != wantOperationKind ||
			item.Operation.Phase != managedservicev1.InstallationReady ||
			item.Operation.SafeFailureCode != nil ||
			!item.CompletedAt.Equal(item.Operation.ObservedAt) {
			return fail("signed-managed-product-command-result-operation-" + string(commandType))
		}
	}
	if matched != 1 {
		return fail("signed-managed-product-command-result-cardinality-" + string(commandType))
	}
	return nil
}

func (value *gate) assertSignedManagedProductRoleCommandResult(
	ctx context.Context,
	bearer []byte,
	commandType managedservicev1.CommandType,
	idempotencyKey string,
	installationID string,
	bindingID iamv1.WorkloadRoleBindingID,
) error {
	response, err := value.edge.json(
		ctx, http.MethodGet,
		"/api/managed-services/v1/command-results/"+string(commandType),
		bearer, nil, nil, http.StatusOK,
	)
	if err != nil {
		return fail("signed-managed-product-command-result-request-" + string(commandType))
	}
	defer clear(response.body)
	var results managedservicev1.CommandResultList
	if response.header.Get("Cache-Control") != "no-store" ||
		decodeOne(response.body, &results) != nil ||
		managedservicev1.ValidateCommandResultList(results) != nil {
		return fail("signed-managed-product-command-result-contract-" + string(commandType))
	}
	matched := 0
	for _, item := range results.Items {
		if item.Target.ID != installationID {
			continue
		}
		matched++
		if item.CommandType != commandType || item.State != managedservicev1.CommandSucceeded ||
			item.IdempotencyKey != idempotencyKey || item.InputDigest == "" || item.CompletedAt == nil ||
			item.Target.Kind != managedservicev1.CommandTargetServiceInstallation ||
			item.Operation != nil || item.BindingID == nil || *item.BindingID != bindingID {
			return fail("signed-managed-product-command-result-value-" + string(commandType))
		}
	}
	if matched != 1 {
		return fail("signed-managed-product-command-result-cardinality-" + string(commandType))
	}
	return nil
}

func (value *gate) waitSignedManagedProductPhase(
	ctx context.Context,
	bearer []byte,
	product signedManagedProduct,
	want managedservicev1.InstallationPhase,
) (managedservicev1.ServiceInstallation, error) {
	deadline, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	path := "/api/managed-services/v1/service-installations/" + product.installationID
	for deadline.Err() == nil {
		response, err := value.edge.json(deadline, http.MethodGet, path, bearer, nil, nil,
			http.StatusOK, http.StatusServiceUnavailable)
		if err != nil {
			return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-observe-" + product.component)
		}
		if response.status == http.StatusServiceUnavailable {
			clear(response.body)
			if !waitPoll(deadline, 250*time.Millisecond) {
				break
			}
			continue
		}
		var installation managedservicev1.ServiceInstallation
		decodeErr := decodeOne(response.body, &installation)
		clear(response.body)
		if decodeErr != nil || managedservicev1.ValidateServiceInstallation(installation) != nil ||
			installation.ID != product.installationID || installation.OfferingID != product.offeringID ||
			installation.EngineVersion != product.engineVersion {
			return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-observe-" + product.component)
		}
		if installation.Phase == want {
			if want == managedservicev1.InstallationReady &&
				(installation.Endpoint == nil || installation.CredentialReference == nil ||
					installation.Operation.Kind != managedservicev1.InstallationOperationProvision ||
					installation.Operation.Phase != managedservicev1.InstallationReady) {
				return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-ready-" + product.component)
			}
			if want == managedservicev1.InstallationTerminated &&
				(installation.Endpoint != nil || installation.CredentialReference != nil ||
					installation.Operation.Kind != managedservicev1.InstallationOperationTerminate ||
					installation.Operation.Phase != managedservicev1.InstallationReady) {
				return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-terminated-" + product.component)
			}
			return installation, nil
		}
		switch installation.Phase {
		case managedservicev1.InstallationFailed, managedservicev1.InstallationRollbackFailed,
			managedservicev1.InstallationTerminationFailed:
			return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-failed-" + product.component)
		}
		if !waitPoll(deadline, 250*time.Millisecond) {
			break
		}
	}
	return managedservicev1.ServiceInstallation{}, fail("signed-managed-product-timeout-" + product.component)
}

func (value *gate) assertSignedManagedProductRuntime(
	ctx context.Context,
	tenantID iamv1.AccountID,
	installation managedservicev1.ServiceInstallation,
	product signedManagedProduct,
) ([]byte, string, error) {
	component := product.component
	if value.releases.a.Manifest.Kind == release.ServiceManifestKind && product.serviceID == managedservicev1.PostgreSQLServiceID {
		component = "postgresql"
	}
	imageID, ok := signedReleaseComponentImage(value.releases.a.Manifest, component)
	if !ok {
		return nil, "", fail("signed-managed-product-image-" + product.component)
	}
	arguments := []string{"container", "ls", "--all", "--quiet", "--filter",
		"label=com.xiak.matrix.managedservice.installation=" + product.installationID}
	arguments = append(arguments, "--filter", "label=com.docker.compose.service="+product.component)
	ids, err := dockerLines(ctx, arguments...)
	if err != nil || len(ids) != 1 {
		return nil, "", fail("signed-managed-product-runtime-" + product.component)
	}
	inspections, err := inspectContainers(ctx, ids)
	if err != nil || len(inspections) != 1 {
		return nil, "", fail("signed-managed-product-runtime-" + product.component)
	}
	inspection := inspections[0]
	project := inspection.Config.Labels["com.docker.compose.project"]
	digest := sha256.Sum256([]byte(string(tenantID) + "\x00" + product.installationID))
	wantProject := "matrix-" + hex.EncodeToString(digest[:12])
	wantPorts := 1
	if product.component != "postgres" && product.component != "rabbitmq" {
		wantPorts = 0
	}
	if !inspection.State.Running || inspection.State.Status != "running" || inspection.State.Health == nil ||
		inspection.State.Health.Status != "healthy" || inspection.Config.Image != imageID || project != wantProject ||
		inspection.Config.Labels["com.xiak.matrix.managedservice.offering"] != product.offeringID ||
		inspection.Config.Labels["com.xiak.matrix.managedservice.region"] != "local-primary" ||
		len(inspection.HostConfig.PortBindings) != wantPorts {
		return nil, "", fail("signed-managed-product-runtime-" + product.component)
	}
	credentialDigest := sha256.Sum256([]byte(string(tenantID) + "\x00" + product.installationID + "\x00credential"))
	if installation.CredentialReference == nil ||
		*installation.CredentialReference != "credential-"+hex.EncodeToString(credentialDigest[:12]) {
		return nil, "", fail("signed-managed-product-credential-reference-" + product.component)
	}
	credentialPath := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot),
		product.runtimeDirectory, project, product.credentialFile)
	projectInfo, projectErr := os.Lstat(filepath.Dir(credentialPath))
	info, err := os.Lstat(credentialPath)
	if projectErr != nil || !projectInfo.IsDir() || projectInfo.Mode()&os.ModeSymlink != 0 ||
		(os.PathSeparator == '/' && projectInfo.Mode().Perm() != 0o700) ||
		err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		(os.PathSeparator == '/' && info.Mode().Perm() != product.credentialMode) ||
		info.Size() < 32 || info.Size() > 256 {
		return nil, "", fail("signed-managed-product-credential-" + product.component)
	}
	password, err := os.ReadFile(credentialPath)
	if err != nil || len(password) < 32 || len(password) > 256 || strings.ContainsAny(string(password), "\x00\r\n") {
		clear(password)
		return nil, "", fail("signed-managed-product-credential-" + product.component)
	}
	return password, project, nil
}

func signedReleaseComponentImage(manifest release.Manifest, component string) (string, bool) {
	var imageID string
	for _, image := range manifest.Images {
		if image.Component != component {
			continue
		}
		if imageID != "" || image.Purpose != release.ImagePlatform {
			return "", false
		}
		imageID = image.ImageID
	}
	return imageID, imageID != ""
}

func (value *gate) assertSignedManagedProductDeleted(
	ctx context.Context,
	product signedManagedProduct,
	project string,
	endpoint string,
) error {
	ids, err := dockerLines(ctx, "container", "ls", "--all", "--quiet", "--filter",
		"label=com.xiak.matrix.managedservice.installation="+product.installationID)
	if err != nil || len(ids) != 0 {
		return fail("signed-managed-product-container-delete-" + product.component)
	}
	networks, err := dockerLines(ctx, "network", "ls", "--quiet", "--filter",
		"label=com.docker.compose.project="+project)
	if err != nil || len(networks) != 0 {
		return fail("signed-managed-product-network-delete-" + product.component)
	}
	directory := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot),
		product.runtimeDirectory, project)
	if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
		return fail("signed-managed-product-data-delete-" + product.component)
	}
	address := endpoint
	if parsed, parseErr := url.Parse(endpoint); parseErr == nil && parsed.Host != "" {
		address = parsed.Host
	}
	connection, dialErr := net.DialTimeout("tcp", address, time.Second)
	if connection != nil {
		_ = connection.Close()
	}
	if dialErr == nil {
		return fail("signed-managed-product-endpoint-delete-" + product.component)
	}
	return nil
}

func (value *gate) assertSignedManagedProductProtocol(
	ctx context.Context,
	installation managedservicev1.ServiceInstallation,
	product signedManagedProduct,
	password []byte,
	retained bool,
) error {
	if installation.Endpoint == nil {
		return errors.New("managed product endpoint is unavailable")
	}
	switch product.offeringID {
	case managedservicev1.PostgreSQLOfferingID:
		return probeSignedPostgreSQL(ctx, *installation.Endpoint, password, retained)
	case managedservicev1.MySQLOfferingID:
		return probeSignedMySQL(ctx, *installation.Endpoint, password, retained)
	case managedservicev1.ElasticsearchOfferingID:
		return probeSignedElasticsearch(ctx, *installation.Endpoint, password, retained)
	case managedservicev1.RabbitMQOfferingID:
		return probeSignedRabbitMQ(ctx, *installation.Endpoint, password, retained)
	case managedservicev1.RedisOfferingID:
		return probeSignedRedis(ctx, *installation.Endpoint, password, retained)
	case managedservicev1.LogstashOfferingID:
		return value.probeSignedLogstash(ctx, *installation.Endpoint, password, product, retained)
	case managedservicev1.KibanaOfferingID:
		return value.probeSignedKibana(ctx, *installation.Endpoint, retained)
	default:
		return errors.New("managed product offering is unsupported")
	}
}

// The independent gate obtains resource references through the same browser
// as a tenant. Only the isolated operator can resolve a credential reference.
// The file and credential never leave the disposable private directory.
func verifyIndependentProduct(ctx context.Context, root, id, phase string) error {
	work := filepath.Dir(root)
	raw, err := os.ReadFile(filepath.Join(work, "private", "instances.json"))
	var receipt struct {
		Tenant    iamv1.AccountID
		Instances []managedservicev1.ServiceInstallation
	}
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &receipt) != nil || receipt.Tenant == "" {
		return fail("independent-tenant-receipt")
	}
	services := []string{id}
	if id == managedservicev1.KibanaServiceID {
		services = []string{managedservicev1.ElasticsearchServiceID, id}
	}
	if len(receipt.Instances) != len(services) {
		return fail("independent-inventory")
	}
	value := &gate{config: options{root: filepath.Join(root, filepath.FromSlash(layout.ProductRoot))}, retainedIAM: &iamRetention{Tenants: []tenantRetention{{Account: iamv1.Account{ID: receipt.Tenant}}}}}
	for index, service := range services {
		products := signedManagedProducts()
		// Explicitly selected services do not belong to the
		// signed combined predecessor used by the other acceptance profiles.
		products = append(products, signedManagedProduct{name: "Gitea", component: "gitea", serviceID: managedservicev1.GiteaServiceID, offeringID: managedservicev1.GiteaOfferingID, quotaShapeID: "gitea-small", engineVersion: "1.27.3", runtimeDirectory: "managed-gitea", credentialFile: "gitea-password", credentialMode: 0o640})
		products = append(products, signedManagedProduct{name: "Keycloak", component: "keycloak", serviceID: managedservicev1.KeycloakServiceID, offeringID: managedservicev1.KeycloakOfferingID, quotaShapeID: "keycloak-small", engineVersion: "26.8.4", runtimeDirectory: "managed-keycloak", credentialFile: "bootstrap-password", credentialMode: 0o640})
		products = append(products, signedManagedProduct{name: "Zot", component: "zot", serviceID: managedservicev1.ZotServiceID, offeringID: managedservicev1.ZotOfferingID, quotaShapeID: "zot-small", engineVersion: "2.1.24", runtimeDirectory: "managed-zot", credentialFile: "zot-password", credentialMode: 0o640})
		i := slices.IndexFunc(products, func(p signedManagedProduct) bool { return p.serviceID == service })
		if i < 0 {
			return fail("independent-product")
		}
		product := products[i]
		product.installationID = "live-" + service
		instance := receipt.Instances[index]
		if managedservicev1.ValidateServiceInstallation(instance) != nil || instance.ID != product.installationID || instance.OfferingID != product.offeringID ||
			instance.Phase != managedservicev1.InstallationReady || instance.EngineVersion != product.engineVersion || instance.Endpoint == nil {
			return fail("independent-resource")
		}
		address := *instance.Endpoint
		if parsed, err := url.Parse(address); err == nil && parsed.Host != "" {
			if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				return fail("independent-endpoint")
			}
			address = parsed.Host
		}
		if addr, err := netip.ParseAddrPort(address); err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
			return fail("independent-address")
		}
		version := "v1.3.0"
		if phase == "upgrade" && service == id {
			version = "v1.3.1"
		}
		key, _, err := release.ReadTrustRootFile(filepath.Join(work, service+"-trust.json"))
		if err != nil {
			return fail("independent-signer")
		}
		bundle, err := release.VerifyServiceDirectory(filepath.Join(work, service+"-"+version), key, release.ProductID(service))
		if err != nil || bundle.Manifest.Release.Version != version {
			return fail("independent-package")
		}
		value.releases.a = bundle
		var project string
		for {
			password, name, err := value.assertSignedManagedProductRuntime(ctx, receipt.Tenant, instance, product)
			if err == nil {
				project = name
				cert := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot), product.runtimeDirectory, project, "server.crt")
				switch product.serviceID {
				case managedservicev1.KeycloakServiceID:
					err = probeSignedKeycloak(ctx, *instance.Endpoint, cert, password, phase != "initial")
				case managedservicev1.GiteaServiceID:
					err = probeSignedGitea(ctx, *instance.Endpoint, cert, password, phase != "initial")
				case managedservicev1.ZotServiceID:
					var client *http.Client
					client, err = privateRepositoryClient(cert)
					if err == nil {
						err = onboarding.VerifyRegistry(ctx, client, *instance.Endpoint, "matrix_publisher", password, phase != "initial")
						client.CloseIdleConnections()
					}
				default:
					err = value.assertSignedManagedProductProtocol(ctx, instance, product, password, phase != "initial")
				}
				clear(password)
			}
			if err == nil {
				break
			}
			if phase != "restart" || !waitPoll(ctx, 2*time.Second) {
				return fail("independent-protocol-" + product.component)
			}
		}
		value.retainedIAM.ManagedProducts = append(value.retainedIAM.ManagedProducts, managedProductRetention{Component: product.component, Project: project, Installation: instance})
	}
	return nil
}

func (value *gate) signedProductContainers(ctx context.Context, product signedManagedProduct) ([]containerInspection, error) {
	ids, err := dockerLines(ctx, "container", "ls", "--all", "--quiet", "--filter",
		"label=com.xiak.matrix.managedservice.installation="+product.installationID)
	if err != nil || len(ids) < 2 || len(ids) > 3 {
		return nil, fail("signed-managed-product-containers-" + product.component)
	}
	return inspectContainers(ctx, ids)
}

func sameManagedProductRuntime(before, after []containerInspection, restarted bool) bool {
	if len(before) == 0 || len(before) != len(after) {
		return false
	}
	seen := make(map[string]bool, len(after))
	for _, current := range after {
		index := slices.IndexFunc(before, func(original containerInspection) bool { return original.ID == current.ID })
		if index < 0 || current.ID == "" || seen[current.ID] || !current.State.Running || current.State.Health == nil || current.State.Health.Status != "healthy" {
			return false
		}
		seen[current.ID] = true
		original := before[index]
		if current.Image != original.Image || !equalJSON(current.Config, original.Config) ||
			!equalJSON(current.HostConfig, original.HostConfig) || !equalJSON(current.Mounts, original.Mounts) ||
			!equalJSON(current.NetworkSettings, original.NetworkSettings) || current.State.StartedAt == "" ||
			(!restarted && (current.State.StartedAt != original.State.StartedAt || current.RestartCount != original.RestartCount)) {
			return false
		}
	}
	return true
}

// The local providers keep protected credentials, dependency intents and
// immutable configuration in the project root. Mutable engine data lives in
// child directories and is checked separately through each business protocol.
func managedProductCustodyDigests(directory string) (map[string]string, error) {
	invalid := errors.New("managed product custody is unavailable")
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		(runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		return nil, invalid
	}
	root, err := os.Open(directory)
	if err != nil {
		return nil, invalid
	}
	entries, readErr := root.ReadDir(65)
	closeErr := root.Close()
	if (readErr != nil && !errors.Is(readErr, io.EOF)) || closeErr != nil || len(entries) > 64 {
		return nil, invalid
	}
	digests := make(map[string]string)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return nil, invalid
		}
		if info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > 65536 {
			return nil, invalid
		}
		content, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil || len(content) > 65536 {
			clear(content)
			return nil, invalid
		}
		digest := sha256.Sum256(content)
		clear(content)
		digests[entry.Name()] = fmt.Sprintf("%04o:%x", info.Mode().Perm(), digest)
	}
	if len(digests) == 0 {
		return nil, invalid
	}
	return digests, nil
}

func (value *gate) assertRetainedManagedProducts(ctx context.Context, restarted, terminate bool) error {
	if value.retainedIAM == nil || len(value.retainedIAM.ManagedProducts) != 4 || len(value.retainedIAM.Tenants) != 2 {
		return fail("signed-managed-product-retention-fixture")
	}
	tenant := &value.retainedIAM.Tenants[0]
	primary, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.PrimaryPassword,
		tenant.Account.ID, tenant.Account.RootIdentity.PrincipalID, "phase1-retained-product-primary")
	if err != nil || primary.MustChangePassword {
		return fail("signed-managed-product-retention-login")
	}
	bearer := primary.Credential.CopyBytes()
	defer clear(bearer)
	defer func() { _ = value.edge.logout(ctx, bearer) }()
	value.edge.addForbidden(bearer)
	products := signedManagedProducts()
	for _, retained := range value.retainedIAM.ManagedProducts {
		index := slices.IndexFunc(products, func(product signedManagedProduct) bool { return product.component == retained.Component })
		if index < 0 {
			return fail("signed-managed-product-retention-kind")
		}
		product := products[index]
		installation, err := value.waitSignedManagedProductPhase(ctx, bearer, product, managedservicev1.InstallationReady)
		if err != nil || installation.Endpoint == nil || retained.Installation.Endpoint == nil ||
			*installation.Endpoint != *retained.Installation.Endpoint || installation.QuotaEntitlementID != retained.Installation.QuotaEntitlementID ||
			!equalJSON(installation.CredentialReference, retained.Installation.CredentialReference) ||
			!equalJSON(installation.Elasticsearch, retained.Installation.Elasticsearch) {
			return fail("signed-managed-product-retention-metadata-" + product.component)
		}
		deadline, cancel := context.WithTimeout(ctx, 3*time.Minute)
		var containers []containerInspection
		for deadline.Err() == nil {
			containers, err = value.signedProductContainers(deadline, product)
			if err == nil && sameManagedProductRuntime(retained.Containers, containers, restarted) {
				break
			}
			if !waitPoll(deadline, time.Second) {
				break
			}
		}
		cancel()
		if err != nil || !sameManagedProductRuntime(retained.Containers, containers, restarted) {
			return fail("signed-managed-product-retention-runtime-" + product.component)
		}
		password, project, err := value.assertSignedManagedProductRuntime(ctx, tenant.Account.ID, installation, product)
		if err != nil {
			return err
		}
		value.edge.addForbidden(password)
		value.sensitive = append(value.sensitive, bytes.Clone(password))
		if project != retained.Project {
			clear(password)
			return fail("signed-managed-product-retention-credential-" + product.component)
		}
		directory := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot), product.runtimeDirectory, project)
		custody, custodyErr := managedProductCustodyDigests(directory)
		if custodyErr != nil || len(retained.CustodyDigests) == 0 || !equalJSON(custody, retained.CustodyDigests) {
			clear(password)
			return fail("signed-managed-product-retention-custody-" + product.component)
		}
		err = value.assertSignedManagedProductProtocol(ctx, installation, product, password, true)
		clear(password)
		if err != nil {
			return fail("signed-managed-product-retention-data-" + product.component)
		}
	}
	if terminate {
		// Kibana's explicit dependency must be released before Elasticsearch.
		for index := len(value.retainedIAM.ManagedProducts) - 1; index >= 0; index-- {
			retained := value.retainedIAM.ManagedProducts[index]
			productIndex := slices.IndexFunc(products, func(product signedManagedProduct) bool { return product.component == retained.Component })
			if err := value.terminateSignedManagedProduct(ctx, tenant, bearer, products[productIndex], retained.Installation, retained.Project); err != nil {
				return err
			}
		}
	}
	return nil
}

func probeSignedRedis(ctx context.Context, endpoint string, password []byte, retained bool) error {
	session, err := onboarding.DialRedis(ctx, endpoint)
	if err != nil {
		return err
	}
	defer session.Close()
	if _, err := session.Command("GET", "matrix-release-acceptance"); err == nil || !strings.HasPrefix(err.Error(), "NOAUTH") {
		return errors.New("Redis unauthenticated read was not rejected")
	}
	if response, err := session.Command("AUTH", "matrix", string(password)); err != nil || response != "OK" {
		return errors.New("Redis authenticated connection failed")
	}
	if _, err := session.Command("CONFIG", "GET", "*"); err == nil || !strings.HasPrefix(err.Error(), "NOPERM") {
		return errors.New("Redis administrative command was not rejected")
	}
	if !retained {
		if response, err := session.Command("SET", "matrix-release-acceptance", "signed"); err != nil || response != "OK" {
			return errors.New("Redis write failed")
		}
		if response, err := session.Command("WAITAOF", "1", "0", "5000"); err != nil || !equalJSON(response, []any{int64(1), int64(0)}) {
			return errors.New("Redis AOF confirmation failed")
		}
	}
	if response, err := session.Command("GET", "matrix-release-acceptance"); err != nil || response != "signed" {
		return errors.New("Redis retained read failed")
	}
	return nil
}

func signedProductHTTP(ctx context.Context, endpoint, method, path, user string, password, body []byte, want int) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	return requestProduct(ctx, client, endpoint, method, path, user, password, body, want)
}

func privateRepositoryClient(path string) (*http.Client, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return nil, errors.New("invalid repository trust")
	}
	pem, err := os.ReadFile(path)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("missing repository trust")
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func probeSignedKeycloak(ctx context.Context, endpoint, cert string, password []byte, retained bool) error {
	if !strings.HasPrefix(endpoint, "https://127.0.0.1:") {
		return errors.New("invalid identity origin")
	}
	client, err := privateRepositoryClient(cert)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	const realm = "/realms/matrix-acceptance"
	if !retained {
		form := url.Values{"client_id": {"admin-cli"}, "grant_type": {"password"}, "username": {"matrix_bootstrap"}, "password": {string(password)}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := client.Do(req)
		if err != nil {
			return errors.New("private identity connection failed")
		}
		defer res.Body.Close()
		var auth struct {
			Access string `json:"access_token"`
		}
		if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, maximumHTTPBody)).Decode(&auth) != nil || auth.Access == "" {
			return errors.New("identity bootstrap failed")
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/admin/realms", strings.NewReader(`{"realm":"matrix-acceptance","enabled":true}`))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+auth.Access)
		req.Header.Set("Content-Type", "application/json")
		created, err := client.Do(req)
		if err != nil {
			return errors.New("private realm unavailable")
		}
		defer created.Body.Close()
		if created.StatusCode != http.StatusCreated {
			return errors.New("could not create realm")
		}
	}
	doc, err := requestProduct(ctx, client, endpoint, "GET", realm+"/.well-known/openid-configuration", "", nil, nil, 200)
	var discovery struct {
		Issuer string
		Jwks   string `json:"jwks_uri"`
	}
	if err != nil || json.Unmarshal(doc, &discovery) != nil || discovery.Issuer != endpoint+realm || discovery.Jwks != endpoint+realm+"/protocol/openid-connect/certs" {
		return errors.New("OIDC realm not retained")
	}
	metadata, err := requestProduct(ctx, client, endpoint, "GET", realm+"/protocol/saml/descriptor", "", nil, nil, 200)
	if err != nil || !bytes.Contains(metadata, []byte(endpoint+realm+"/protocol/saml")) {
		return errors.New("SAML realm not retained")
	}
	return nil
}
func probeSignedGitea(ctx context.Context, endpoint, cert string, password []byte, retained bool) error {
	if !strings.HasPrefix(endpoint, "https://127.0.0.1:") {
		return errors.New("invalid repository origin")
	}
	client, err := privateRepositoryClient(cert)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	const repo = "/api/v1/repos/matrix_owner/orders"
	if !retained {
		_, err = requestProduct(ctx, client, endpoint, "POST", "/api/v1/user/repos", "matrix_owner", password, []byte(`{"name":"orders","private":true,"auto_init":true,"default_branch":"main","description":"signed-git-witness"}`), 201)
		if err != nil {
			return err
		}
	}
	data, err := requestProduct(ctx, client, endpoint, "GET", repo, "matrix_owner", password, nil, 200)
	var repository struct {
		Private     bool
		Description string
	}
	if err != nil || json.Unmarshal(data, &repository) != nil || !repository.Private || repository.Description != "signed-git-witness" {
		return errors.New("private repository not retained")
	}
	_, err = requestProduct(ctx, client, endpoint, "GET", repo+"/branches/main", "matrix_owner", password, nil, 200)
	return err
}

func requestProduct(ctx context.Context, client *http.Client, endpoint, method, path, user string, password, body []byte, want int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("product HTTP request failed")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("kbn-xsrf", "matrix-release")
	if user != "" {
		request.SetBasicAuth(user, string(password))
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("product HTTP connection failed")
	}
	defer response.Body.Close()
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumHTTPBody+1))
	if err != nil || len(content) > maximumHTTPBody || response.StatusCode != want {
		clear(content)
		return nil, errors.New("product HTTP response failed")
	}
	return content, nil
}

func (value *gate) probeSignedLogstash(ctx context.Context, endpoint string, password []byte, product signedManagedProduct, retained bool) error {
	denied, err := signedProductHTTP(ctx, endpoint, http.MethodPost, "/", "", nil, []byte(`{"matrix_release":"denied"}`), http.StatusUnauthorized)
	clear(denied)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(string(value.retainedIAM.Tenants[0].Account.ID) + "\x00" + product.installationID))
	eventsPath := filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot), product.runtimeDirectory,
		"matrix-"+hex.EncodeToString(digest[:12]), "data", "events.jsonl")
	if !retained {
		accepted, err := signedProductHTTP(ctx, endpoint, http.MethodPost, "/", "matrix", password, []byte(`{"matrix_release":"signed"}`), http.StatusOK)
		clear(accepted)
		if err != nil {
			return err
		}
	}
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for deadline.Err() == nil {
		content, err := os.ReadFile(eventsPath)
		valid := err == nil && bytes.Contains(content, []byte(`"matrix_release":"signed"`)) && !bytes.Contains(content, []byte(`"matrix_release":"denied"`))
		clear(content)
		if valid {
			return nil
		}
		if !waitPoll(deadline, 100*time.Millisecond) {
			break
		}
	}
	return errors.New("Logstash retained event is unavailable")
}

func (value *gate) probeSignedKibana(ctx context.Context, endpoint string, retained bool) error {
	dependencyIndex := slices.IndexFunc(value.retainedIAM.ManagedProducts, func(product managedProductRetention) bool { return product.Component == "elasticsearch" })
	if dependencyIndex < 0 {
		return errors.New("Kibana dependency is unavailable")
	}
	dependency := value.retainedIAM.ManagedProducts[dependencyIndex]
	password, err := os.ReadFile(filepath.Join(value.config.root, filepath.FromSlash(layout.ExecutorRoot), "managed-elasticsearch", dependency.Project, "elasticsearch-password"))
	if err != nil {
		return errors.New("Kibana business credential is unavailable")
	}
	defer clear(password)
	denied, err := signedProductHTTP(ctx, endpoint, http.MethodGet, "/api/spaces/space", "", nil, nil, http.StatusUnauthorized)
	clear(denied)
	if err != nil {
		return err
	}
	if !retained {
		created, err := signedProductHTTP(ctx, endpoint, http.MethodPost, "/api/spaces/space", "elastic", password,
			[]byte(`{"id":"matrix-release","name":"Signed release acceptance"}`), http.StatusOK)
		clear(created)
		if err != nil {
			return err
		}
	}
	content, err := signedProductHTTP(ctx, endpoint, http.MethodGet, "/api/spaces/space/matrix-release", "elastic", password, nil, http.StatusOK)
	if err != nil {
		return err
	}
	defer clear(content)
	var space struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal(content, &space) != nil || space.ID != "matrix-release" || space.Name != "Signed release acceptance" {
		return errors.New("Kibana retained space is unavailable")
	}
	return nil
}

func probeSignedPostgreSQL(ctx context.Context, endpoint string, password []byte, retained bool) error {
	dsn := &url.URL{Scheme: "postgresql", Host: endpoint, Path: "/service",
		User: url.UserPassword("matrix_service", string(password)), RawQuery: "sslmode=disable"}
	connection, err := pgx.Connect(ctx, dsn.String())
	if err != nil {
		return errors.New("managed PostgreSQL connection failed")
	}
	defer connection.Close(context.Background())
	if !retained {
		if _, err := connection.Exec(ctx, `CREATE TABLE matrix_release_acceptance(value text PRIMARY KEY)`); err != nil {
			return errors.New("managed PostgreSQL write failed")
		}
		if _, err := connection.Exec(ctx, `INSERT INTO matrix_release_acceptance(value) VALUES ('signed') ON CONFLICT(value) DO NOTHING`); err != nil {
			return errors.New("managed PostgreSQL write failed")
		}
	}
	var value string
	var version int
	if err := connection.QueryRow(ctx,
		`SELECT value,current_setting('server_version_num')::int FROM matrix_release_acceptance WHERE value='signed'`).Scan(&value, &version); err != nil ||
		value != "signed" || version < 180000 || version >= 190000 {
		return errors.New("managed PostgreSQL read failed")
	}
	return nil
}

func probeSignedMySQL(ctx context.Context, endpoint string, password []byte, retained bool) error {
	config := mysqldriver.NewConfig()
	config.User, config.Passwd, config.Net, config.Addr, config.DBName =
		"matrix_service", string(password), "tcp", endpoint, "service"
	config.Timeout, config.ReadTimeout, config.WriteTimeout = 5*time.Second, 5*time.Second, 5*time.Second
	database, err := sql.Open("mysql", config.FormatDSN())
	if err != nil {
		return errors.New("managed MySQL connection failed")
	}
	defer database.Close()
	if err := database.PingContext(ctx); err != nil {
		return errors.New("managed MySQL connection failed")
	}
	if !retained {
		if _, err := database.ExecContext(ctx, `CREATE TABLE matrix_release_acceptance(value varchar(64) PRIMARY KEY)`); err != nil {
			return errors.New("managed MySQL write failed")
		}
		if _, err := database.ExecContext(ctx, `INSERT IGNORE INTO matrix_release_acceptance(value) VALUES ('signed')`); err != nil {
			return errors.New("managed MySQL write failed")
		}
	}
	var value, version string
	if err := database.QueryRowContext(ctx,
		`SELECT value,VERSION() FROM matrix_release_acceptance WHERE value='signed'`).Scan(&value, &version); err != nil ||
		value != "signed" || !strings.HasPrefix(version, "8.4.") {
		return errors.New("managed MySQL read failed")
	}
	return nil
}

func probeSignedElasticsearch(ctx context.Context, endpoint string, password []byte, retained bool) error {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: 20 * time.Second,
	}}
	defer client.CloseIdleConnections()
	request := func(method, path string, body []byte) ([]byte, error) {
		httpRequest, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("managed Elasticsearch request failed")
		}
		httpRequest.Header.Set("Content-Type", "application/json")
		httpRequest.SetBasicAuth("elastic", string(password))
		response, err := client.Do(httpRequest)
		if err != nil {
			return nil, errors.New("managed Elasticsearch request failed")
		}
		content, readErr := io.ReadAll(io.LimitReader(response.Body, maximumHTTPBody+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(content) > maximumHTTPBody ||
			response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			clear(content)
			return nil, errors.New("managed Elasticsearch response failed")
		}
		return content, nil
	}
	rootBytes, err := request(http.MethodGet, "/", nil)
	if err != nil {
		return err
	}
	var root struct {
		Version struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	decodeErr := json.Unmarshal(rootBytes, &root)
	clear(rootBytes)
	if decodeErr != nil || root.Version.Number != "8.19.23" {
		return errors.New("managed Elasticsearch version failed")
	}
	if !retained {
		written, err := request(http.MethodPut, "/matrix-release-acceptance/_doc/signed?refresh=wait_for", []byte(`{"value":"signed"}`))
		clear(written)
		if err != nil {
			return err
		}
	}
	documentBytes, err := request(http.MethodGet, "/matrix-release-acceptance/_doc/signed", nil)
	if err != nil {
		return err
	}
	var document struct {
		Found  bool `json:"found"`
		Source struct {
			Value string `json:"value"`
		} `json:"_source"`
	}
	decodeErr = json.Unmarshal(documentBytes, &document)
	clear(documentBytes)
	if decodeErr != nil || !document.Found || document.Source.Value != "signed" {
		return errors.New("managed Elasticsearch read failed")
	}
	return nil
}

func probeSignedRabbitMQ(ctx context.Context, endpointText string, password []byte, retained bool) error {
	endpoint, err := url.Parse(endpointText)
	if err != nil || endpoint.Scheme != "amqp" || endpoint.Path != "/matrix" {
		return errors.New("managed RabbitMQ endpoint failed")
	}
	endpoint.User = url.UserPassword("matrix_service", string(password))
	connection, err := amqp.DialConfig(endpoint.String(), amqp.Config{
		Dial: func(network, address string) (net.Conn, error) {
			return net.DialTimeout(network, address, 5*time.Second)
		},
	})
	if err != nil {
		return errors.New("managed RabbitMQ connection failed")
	}
	defer connection.Close()
	version, _ := connection.Properties["version"].(string)
	if version != "4.1.8" {
		return errors.New("managed RabbitMQ version failed")
	}
	channel, err := connection.Channel()
	if err != nil {
		return errors.New("managed RabbitMQ channel failed")
	}
	defer channel.Close()
	const queueName = "matrix-release-acceptance"
	if !retained {
		queue, err := channel.QueueDeclare(queueName, true, false, false, false, nil)
		if err != nil || channel.Confirm(false) != nil {
			return errors.New("managed RabbitMQ queue failed")
		}
		confirmations := channel.NotifyPublish(make(chan amqp.Confirmation, 1))
		if err := channel.PublishWithContext(ctx, "", queue.Name, false, false, amqp.Publishing{
			ContentType: "text/plain", DeliveryMode: amqp.Persistent, Body: []byte("signed"),
		}); err != nil {
			return errors.New("managed RabbitMQ publish failed")
		}
		select {
		case confirmation := <-confirmations:
			if !confirmation.Ack {
				return errors.New("managed RabbitMQ confirmation failed")
			}
		case <-ctx.Done():
			return errors.New("managed RabbitMQ confirmation failed")
		}
	}
	// Inspect and requeue the original confirmed message. Recreating a queue
	// or publishing again on a retained read would conceal data loss.
	queue, err := channel.QueueInspect(queueName)
	if err != nil || queue.Messages != 1 {
		return errors.New("managed RabbitMQ retained queue failed")
	}
	delivery, found, err := channel.Get(queueName, false)
	if err != nil || !found || string(delivery.Body) != "signed" || delivery.DeliveryMode != amqp.Persistent || delivery.Nack(false, true) != nil {
		return errors.New("managed RabbitMQ retained read failed")
	}
	return nil
}

func (value *gate) createSecurityReportSnapshot(
	ctx context.Context,
	bearer []byte,
	requestID string,
) (securityReportSnapshot, error) {
	created, err := value.edge.createSecurityReport(ctx, bearer, requestID, http.StatusCreated, "APPLIED")
	if err != nil {
		return securityReportSnapshot{}, fail("security-report-create")
	}
	document, err := value.edge.readSecurityReport(ctx, bearer, created.Metadata.ID)
	if err != nil || document.Metadata != created.Metadata {
		return securityReportSnapshot{}, fail("security-report-read")
	}
	csv, err := value.edge.downloadSecurityReport(ctx, bearer, created.Metadata)
	if err != nil {
		return securityReportSnapshot{}, fail("security-report-download")
	}
	return securityReportSnapshot{
		requestID: requestID,
		metadata:  created.Metadata,
		document:  document,
		csv:       csv,
	}, nil
}

func (value *gate) assertSecurityReportSnapshot(
	ctx context.Context,
	bearer []byte,
	want securityReportSnapshot,
	wantReplay bool,
) error {
	if wantReplay {
		replay, err := value.edge.createSecurityReport(ctx, bearer, want.requestID, http.StatusOK, "EQUAL_REPLAY")
		if err != nil || replay.Metadata != want.metadata {
			return fail("security-report-receipt-retention")
		}
	}
	document, err := value.edge.readSecurityReport(ctx, bearer, want.metadata.ID)
	if err != nil || !equalJSON(document, want.document) {
		return fail("security-report-document-retention")
	}
	csv, err := value.edge.downloadSecurityReport(ctx, bearer, want.metadata)
	if err != nil || !bytes.Equal(csv, want.csv) {
		clear(csv)
		return fail("security-report-csv-retention")
	}
	clear(csv)
	return nil
}

func equalJSON(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	equal := leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
	clear(leftJSON)
	clear(rightJSON)
	return equal
}

func policyAttachmentCreateChangeMatches(
	change iamv1.PolicyAttachmentChange,
	actor iamv1.PrincipalID,
	attachment iamv1.PolicyAttachment,
	request iamv1.CreatePolicyAttachmentRequest,
) bool {
	return iamv1.ValidatePolicyAttachmentChange(change) == nil &&
		change.Operation == iamv1.PolicyAttachmentChangeCreate &&
		change.AccountID == attachment.AccountID && change.ActorPrincipalID == actor &&
		change.RequestID == request.RequestID && change.Target != nil && *change.Target == request.Target &&
		change.PolicyID == request.PolicyID && change.PolicyResourceVersion == request.PolicyResourceVersion &&
		change.Attachment != nil && equalJSON(*change.Attachment, attachment)
}

func policyAttachmentRevokeChangeMatches(
	change iamv1.PolicyAttachmentChange,
	actor iamv1.PrincipalID,
	attachment iamv1.PolicyAttachment,
	request iamv1.RevokePolicyAttachmentRequest,
	revocation iamv1.Revocation,
) bool {
	return iamv1.ValidatePolicyAttachmentChange(change) == nil &&
		change.Operation == iamv1.PolicyAttachmentChangeRevoke &&
		change.AccountID == attachment.AccountID && change.ActorPrincipalID == actor &&
		change.RequestID == request.RequestID && change.AttachmentID == attachment.ID &&
		change.ExpectedResourceVersion == request.ResourceVersion && change.Revocation != nil &&
		equalJSON(*change.Revocation, revocation)
}

func validPreBackupPolicyAttachmentChanges(value policyAttachmentChangeRetention) bool {
	created, revoked := value.PreBackupCreate, value.PreBackupRevoke
	return iamv1.ValidatePolicyAttachmentChange(created) == nil &&
		iamv1.ValidatePolicyAttachmentChange(revoked) == nil &&
		created.Operation == iamv1.PolicyAttachmentChangeCreate &&
		revoked.Operation == iamv1.PolicyAttachmentChangeRevoke &&
		created.RequestID == preBackupAttachmentCreateRequestID &&
		revoked.RequestID == preBackupAttachmentRevokeRequestID &&
		created.AccountID == revoked.AccountID && created.ActorPrincipalID == revoked.ActorPrincipalID &&
		created.Attachment != nil && revoked.AttachmentID == created.Attachment.ID &&
		revoked.ExpectedResourceVersion == created.Attachment.ResourceVersion
}

func (value *gate) configureAccessAnalyzer(ctx context.Context, bearer []byte) (iamv1.AccessAnalyzer, error) {
	created, err := value.edge.createAccessAnalyzer(ctx, bearer)
	if err != nil || created.AccountID != "organization-default" || created.ResourceVersion != 1 {
		return iamv1.AccessAnalyzer{}, fail("access-analyzer-create")
	}
	configured, err := value.edge.setAccessAnalyzerDisposition(ctx, bearer, created)
	if err != nil {
		return iamv1.AccessAnalyzer{}, fail("access-analyzer-set-disposition")
	}
	if err := value.assertAccessAnalyzer(ctx, bearer, configured, iamv1.AccessObservationWindowIncomplete); err != nil {
		return iamv1.AccessAnalyzer{}, err
	}
	return configured, nil
}

func (value *gate) assertAccessAnalyzer(
	ctx context.Context,
	bearer []byte,
	want iamv1.AccessAnalyzer,
	wantReason iamv1.AccessObservationCoverageReason,
) error {
	actual, err := value.edge.readAccessAnalyzer(ctx, bearer, want.ID)
	if err != nil || !equalJSON(actual, want) {
		return fail("access-analyzer-retention")
	}
	poll, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for poll.Err() == nil {
		findings, readErr := value.edge.listAccessFindings(poll, bearer, want.ID)
		if readErr == nil && findings.AccountID == want.AccountID && len(findings.Items) == 0 && findings.NextAfter == "" &&
			accessAnalyzerCoverageIsClosed(findings.Coverage, wantReason) {
			return nil
		}
		if !waitPoll(poll, 200*time.Millisecond) {
			break
		}
	}
	return fail("access-analyzer-coverage")
}

func accessAnalyzerCoverageIsClosed(
	coverage []iamv1.AccessObservationCoverage,
	wantReason iamv1.AccessObservationCoverageReason,
) bool {
	sources := iamv1.AccessObservationCoverageSources()
	if len(coverage) != len(sources) {
		return false
	}
	for index, entry := range coverage {
		if entry.Source != sources[index] {
			return false
		}
		if index < 4 {
			reasonMatches := entry.Reason == wantReason
			if wantReason == "" {
				reasonMatches = entry.Reason == iamv1.AccessObservationWindowIncomplete ||
					entry.Reason == iamv1.AccessObservationRestoreGap
			}
			if entry.State != iamv1.AccessObservationInsufficientCoverage || !reasonMatches ||
				entry.ObservedFrom == nil || entry.ObservedThrough == nil {
				return false
			}
			continue
		}
		if entry.State != iamv1.AccessObservationNotIncluded || entry.Reason != iamv1.AccessObservationSourceNotImplemented ||
			entry.ObservedFrom != nil || entry.ObservedThrough != nil {
			return false
		}
	}
	return true
}

func (value *gate) waitRestartReadiness(ctx context.Context) error {
	before, err := readJournal(ctx, value.config.root)
	if err != nil {
		return fail("restart-readiness-journal-before")
	}
	for {
		// Only A is retained by the after-restart gate. Docker's API becoming
		// available does not mean its restarted services are already healthy.
		output, processErr := runProcess(ctx, mxPath(value.releases.a),
			"--format", "json", "platform", "status", "--root", value.config.root)
		ready, err := checkRestartStatusOutput(output, processErr, ctx.Err(), value.pathLeakage(), value.releases.a.Manifest.Release.ID)
		if err != nil {
			return err
		}
		if ready {
			break
		}
		// Keep the existing enclosing restart budget; no command repairs or
		// recreates services while we observe automatic restart convergence.
		if !waitPoll(ctx, time.Second) {
			return fail("restart-readiness-deadline")
		}
	}
	after, err := readJournal(ctx, value.config.root)
	if err != nil || !journalsEqual(before, after) {
		return fail("restart-readiness-read-only")
	}
	emit("restart-platform-readiness")
	return nil
}

func (value *gate) afterRestart(ctx context.Context) error {
	defer value.edge.close()
	if err := assertNoExternalRoute(); err != nil {
		return err
	}
	if _, err := os.Stat(value.config.root); err != nil {
		return fail("restart-installation-root")
	}
	if err := value.waitRestartReadiness(ctx); err != nil {
		return err
	}
	if err := value.repeatedStatusAndVerify(ctx, value.releases.a, value.releases.a.Manifest, value.releases.a.Manifest.Release.ID, ""); err != nil {
		return err
	}
	state, err := assertPlatform(ctx, value.config.root, value.releases.a.Manifest, "")
	if err != nil {
		return err
	}
	if err := value.readTenantRetention(state.InstallationID); err != nil {
		return err
	}
	if err := value.assertTenantRetention(ctx, true, true, "restart"); err != nil {
		return err
	}
	if err := value.assertRetainedManagedProducts(ctx, true, true); err != nil {
		return err
	}
	emit("restart-retained-elk-redis-and-precise-cleanup")
	if err := value.retireRetainedAccessKey(ctx); err != nil {
		return err
	}
	emit("restart-retained-access-key-retired")
	if err := value.assertMFARetention(ctx, true); err != nil {
		return err
	}
	emit("restart-retained-mfa-fresh-login")
	if err := value.restorePausedTenant(ctx); err != nil {
		return err
	}
	emit("restart-retained-tenants-primary-recovery-and-revocation")
	if err := value.assertWorkloadRemoved(ctx, deploymentID); err != nil {
		return err
	}
	if active, err := value.activeCapacityClaims(ctx, state.InstallationID); err != nil || active != 0 {
		return fail("restart-capacity-release")
	}
	sourceTrust, err := value.readDevOpsSourceTrust()
	if err != nil {
		return fail("restart-source-trust-preservation")
	}
	defer clear(sourceTrust)
	if err := value.writeAndScanSupport(
		ctx, value.releases.a, value.releases.a.Manifest, "phase1-after-restart.json", sourceTrust,
	); err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := runMXSourceTrust(
			ctx, value.releases.a, "remove", value.config.root, string(devOpsTenant),
			devOpsSourceEndpoint, "", "REMOVED", value.forbidden(sourceTrust),
		); err != nil {
			return fail("restart-source-trust-removal")
		}
	}
	if err := value.assertDevOpsSourceTrust(nil); err != nil {
		return fail("restart-source-trust-removal-state")
	}
	if err := assertNoExternalRoute(); err != nil {
		return err
	}
	emit("post-restart-status-verify")
	emit("complete-offline-lifecycle")
	return nil
}

func (value *gate) prepareTenantRetention(ctx context.Context, operator, administratorPassword []byte, installationID string) error {
	value.retainedIAM = &iamRetention{InstallationID: installationID,
		AdministratorPassword: append([]byte(nil), administratorPassword...)}
	for index, label := range []string{"alpha", "beta"} {
		tenant := tenantRetention{}
		for _, password := range []*[]byte{&tenant.InitialPassword, &tenant.PrimaryPassword, &tenant.PreviousPrimaryPassword, &tenant.ChildPassword,
			&tenant.RecoveryPassword, &tenant.FinalPrimaryPassword} {
			generated, err := randomPassword(rand.Reader)
			if err != nil {
				return fail("tenant-fixture-password")
			}
			*password = generated
			value.edge.addForbidden(generated)
		}
		tenantID := iamv1.AccountID("phase1-tenant-" + label)
		if err := value.edge.mutateIAM(ctx, "/accounts", operator, map[string]any{
			"id": tenantID, "displayName": "Offline " + label,
			"rootLoginName": "offline." + label + ".primary", "rootDisplayName": "Offline primary",
			"initialPassword": string(tenant.InitialPassword), "requestId": "phase1-open-" + label,
		}, &tenant.Account, http.StatusCreated); err != nil || iamv1.ValidateAccount(tenant.Account) != nil || tenant.Account.ID != tenantID {
			return fail("tenant-onboarding-" + label)
		}
		primary, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.InitialPassword,
			tenantID, tenant.Account.RootIdentity.PrincipalID, "phase1-primary-login-"+label)
		if err != nil || !primary.MustChangePassword {
			return fail("tenant-primary-first-login-" + label)
		}
		tenant.OldPrimaryCredential = primary.Credential.CopyBytes()
		value.edge.addForbidden(tenant.OldPrimaryCredential)
		temporary, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.InitialPassword,
			tenantID, tenant.Account.RootIdentity.PrincipalID, "phase1-primary-temporary-"+label)
		if err != nil || !temporary.MustChangePassword {
			return fail("tenant-primary-temporary-login-" + label)
		}
		tenant.TemporaryPrimaryCredential = temporary.Credential.CopyBytes()
		value.edge.addForbidden(tenant.TemporaryPrimaryCredential)
		keepOtherSessions := false
		if err := value.edge.changePassword(ctx, tenant.OldPrimaryCredential, tenant.InitialPassword, tenant.PreviousPrimaryPassword, false, &keepOtherSessions); err != nil {
			return fail("tenant-primary-password-" + label)
		}
		retained, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.PreviousPrimaryPassword,
			tenantID, tenant.Account.RootIdentity.PrincipalID, "phase1-primary-retained-"+label)
		if err != nil || retained.MustChangePassword {
			return fail("tenant-primary-retained-login-" + label)
		}
		tenant.RetainedPrimaryCredential = retained.Credential.CopyBytes()
		tenant.RetainedPrimarySessionID = retained.Session.ID
		value.edge.addForbidden(tenant.RetainedPrimaryCredential)
		if err := value.edge.changePassword(ctx, tenant.OldPrimaryCredential, tenant.PreviousPrimaryPassword, tenant.PrimaryPassword, false, &keepOtherSessions); err != nil {
			return fail("tenant-primary-retain-valid-session-" + label)
		}
		if err := value.edge.mutateIAM(ctx, "/users", tenant.OldPrimaryCredential, createUserWire{
			LoginName: "developer", DisplayName: "Offline developer", InitialPassword: string(tenant.InitialPassword),
			RequestID: "phase1-child-" + label,
		}, &tenant.Child, http.StatusCreated); err != nil || iamv1.ValidateUser(tenant.Child) != nil ||
			tenant.Child.AccountID != tenantID {
			return fail("tenant-child-create-" + label)
		}
		createRequestID := "phase1-grant-" + label
		createRequest := iamv1.CreatePolicyAttachmentRequest{
			Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: string(tenant.Child.ID)},
			PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1, RequestID: createRequestID,
		}
		if err := value.edge.mutateIAM(ctx, "/policy-attachments", tenant.OldPrimaryCredential,
			createRequest,
			&tenant.ChildAttachment, http.StatusOK); err != nil || iamv1.ValidatePolicyAttachment(tenant.ChildAttachment) != nil {
			return fail("tenant-child-grant-" + label)
		}
		if index == 0 {
			change, err := value.edge.policyAttachmentChange(ctx, tenant.OldPrimaryCredential, createRequestID)
			if err != nil || !policyAttachmentCreateChangeMatches(
				change, tenant.Account.RootIdentity.PrincipalID, tenant.ChildAttachment, createRequest,
			) {
				return fail("tenant-child-grant-receipt")
			}
			value.retainedIAM.PolicyChanges.PreBackupCreate = change
		}
		child, err := value.edge.loginNamed(ctx, "developer@"+string(tenantID), tenant.InitialPassword,
			tenantID, tenant.Child.ID, "phase1-child-login-"+label)
		if err != nil || !child.MustChangePassword {
			return fail("tenant-child-first-login-" + label)
		}
		tenant.OldChildCredential = child.Credential.CopyBytes()
		value.edge.addForbidden(tenant.OldChildCredential)
		temporaryChild, err := value.edge.loginNamed(ctx, "developer@"+string(tenantID), tenant.InitialPassword,
			tenantID, tenant.Child.ID, "phase1-child-temporary-"+label)
		if err != nil || !temporaryChild.MustChangePassword {
			return fail("tenant-child-temporary-login-" + label)
		}
		tenant.TemporaryChildCredential = temporaryChild.Credential.CopyBytes()
		value.edge.addForbidden(tenant.TemporaryChildCredential)
		if err := value.edge.changePassword(ctx, tenant.OldChildCredential, tenant.InitialPassword, tenant.ChildPassword, false, &keepOtherSessions); err != nil {
			return fail("tenant-child-password-" + label)
		}
		values := map[string]string{"TENANT_SETTING": string(tenantID) + "-private-value"}
		for _, creation := range []struct {
			path, key string
			body      any
			action    paasv1.OperationAction
			target    paasv1.ResourceRef
		}{
			{"/applications", "tenant-application", paasv1.CreateApplicationRequest{ID: tenantApplicationID, Name: string(tenantID)}, paasv1.OperationCreateApplication, paasv1.ResourceRef{Kind: "Application", ID: tenantApplicationID}},
			{"/configurations", "tenant-configuration", paasv1.CreateConfigurationRequest{ID: tenantConfigurationID, Name: string(tenantID), ApplicationID: tenantApplicationID}, paasv1.OperationCreateConfiguration, paasv1.ResourceRef{Kind: "Configuration", ID: tenantConfigurationID}},
			{"/configuration-revisions", "tenant-configuration-r1", paasv1.CreateConfigurationRevisionRequest{ID: tenantConfigurationRev, Name: string(tenantID), Spec: paasv1.ConfigurationRevisionSpec{ConfigurationID: tenantConfigurationID, Values: values, ContentDigest: paasv1.ConfigurationValuesDigest(values)}}, paasv1.OperationCreateConfigurationRevision, paasv1.ResourceRef{Kind: "ConfigurationRevision", ID: tenantConfigurationRev}},
		} {
			operation, err := value.edge.createResource(ctx, "/api/paas/v1"+creation.path, creation.key, tenant.OldChildCredential, creation.body, creation.action, creation.target)
			if err != nil || string(operation.Scope.TenantID) != string(tenantID) || operation.RequestedBy.ID != string(tenant.Child.ID) {
				return fail("tenant-resource-creation-" + label)
			}
			tenant.Operations = append(tenant.Operations, operation)
		}
		serviceBase := "/api/managed-services/v1"
		var postgresService managedservicev1.ServiceDefinition
		if _, err := value.edge.get(ctx, serviceBase+"/services/"+managedservicev1.PostgreSQLServiceID,
			tenant.OldChildCredential, &postgresService); err != nil ||
			managedservicev1.ValidateServiceDefinition(postgresService) != nil ||
			postgresService.ID != managedservicev1.PostgreSQLServiceID ||
			postgresService.State != managedservicev1.ServiceDefinitionAvailable {
			return fail("tenant-service-definition-" + label)
		}
		serviceReference := managedservicev1.ServiceDefinitionReference{
			ID: postgresService.ID, Revision: postgresService.Revision, ContentDigest: postgresService.ContentDigest,
		}
		preActivationQuota, err := value.edge.json(ctx, http.MethodPost, serviceBase+"/quota-entitlements",
			tenant.OldChildCredential,
			managedservicev1.ActivateQuotaRequest{OfferingID: managedservicev1.PostgreSQLOfferingID,
				QuotaShapeID: "pg-small", InstanceCount: 1},
			map[string]string{"Idempotency-Key": "tenant-pre-activation-quota-key"}, http.StatusConflict)
		clear(preActivationQuota.body)
		if err != nil {
			return fail("tenant-quota-before-service-activation-" + label)
		}
		deniedActivation, err := value.edge.json(ctx, http.MethodPost, serviceBase+"/service-activations",
			tenant.OldChildCredential, managedservicev1.ActivateServiceRequest{Service: serviceReference},
			map[string]string{"Idempotency-Key": "tenant-same-service-activation-key"}, http.StatusForbidden)
		clear(deniedActivation.body)
		if err != nil {
			return fail("tenant-developer-service-activation-" + label)
		}
		activationResponse, err := value.edge.json(ctx, http.MethodPost, serviceBase+"/service-activations",
			tenant.OldPrimaryCredential, managedservicev1.ActivateServiceRequest{Service: serviceReference},
			map[string]string{"Idempotency-Key": "tenant-same-service-activation-key"}, http.StatusCreated)
		if err != nil {
			return fail("tenant-administrator-service-activation-" + label)
		}
		var serviceActivation managedservicev1.ServiceActivation
		activationDecodeErr := decodeOne(activationResponse.body, &serviceActivation)
		clear(activationResponse.body)
		if activationDecodeErr != nil || managedservicev1.ValidateServiceActivation(serviceActivation) != nil ||
			serviceActivation.Service != serviceReference {
			return fail("tenant-administrator-service-activation-" + label)
		}
		quota, err := value.edge.json(ctx, http.MethodPost, "/api/managed-services/v1/quota-entitlements", tenant.OldChildCredential,
			managedservicev1.ActivateQuotaRequest{OfferingID: "postgresql-18", QuotaShapeID: "pg-small", InstanceCount: 1},
			map[string]string{"Idempotency-Key": "tenant-same-quota-key"}, http.StatusCreated)
		if err != nil || decodeOne(quota.body, &tenant.Quota) != nil || managedservicev1.ValidateQuotaEntitlement(tenant.Quota) != nil {
			return fail("tenant-quota-creation-" + label)
		}
		clear(quota.body)
		if index == 0 {
			retainedAccessKey, err := value.verifySignedAccessKeyEdge(ctx, &tenant, installationID)
			if err != nil {
				return err
			}
			tenant.AccessKey = &retainedAccessKey
			emit("signed-access-key-through-trusted-apisix")
		}
		if index == 0 {
			revokeRequest := iamv1.RevokePolicyAttachmentRequest{
				ResourceVersion: tenant.ChildAttachment.ResourceVersion,
				RequestID:       preBackupAttachmentRevokeRequestID,
			}
			var revoked iamv1.Revocation
			if err := value.edge.mutateIAM(ctx, "/policy-attachments/"+string(tenant.ChildAttachment.ID)+":revoke", tenant.OldPrimaryCredential,
				revokeRequest, &revoked, http.StatusOK); err != nil || iamv1.ValidateRevocation(revoked) != nil {
				return fail("tenant-role-revoke")
			}
			change, err := value.edge.policyAttachmentChange(ctx, tenant.OldPrimaryCredential, revokeRequest.RequestID)
			if err != nil || !policyAttachmentRevokeChangeMatches(
				change, tenant.Account.RootIdentity.PrincipalID, tenant.ChildAttachment, revokeRequest, revoked,
			) {
				return fail("tenant-role-revoke-receipt")
			}
			value.retainedIAM.PolicyChanges.PreBackupRevoke = change
			if err := value.edge.logout(ctx, tenant.OldChildCredential); err != nil {
				return fail("tenant-session-revoke")
			}
			if err := value.delegateSignedManagedProductServiceRoleAuthority(ctx, &tenant); err != nil {
				return err
			}
			if err := value.prepareDelegatedAuthorityRetention(ctx, &tenant); err != nil {
				return err
			}
			if err := value.assertRetainedAccessKey(ctx, &tenant, installationID); err != nil {
				return err
			}
		} else {
			var identity iamv1.CurrentIdentity
			if _, err := value.edge.get(ctx, "/api/iam/v1/auth/me", tenant.OldChildCredential, &identity); err != nil || iamv1.ValidateCurrentIdentity(identity) != nil {
				return fail("tenant-child-current-version")
			}
			if err := value.edge.mutateIAM(ctx, "/users/"+string(tenant.Child.ID)+":set-status", tenant.OldPrimaryCredential,
				iamv1.SetUserStatusRequest{Status: iamv1.PrincipalDisabled, ResourceVersion: identity.User.ResourceVersion, RequestID: "phase1-disable-child"},
				&tenant.Child, http.StatusOK); err != nil {
				return fail("tenant-child-disable")
			}
		}
		if err := value.assertTenantResources(ctx, &tenant, tenant.OldPrimaryCredential, true); err != nil {
			return err
		}
		if index == 0 {
			if err := value.edge.logout(ctx, tenant.OldPrimaryCredential); err != nil {
				return fail("tenant-primary-session-revoke")
			}
		} else {
			if err := value.edge.mutateIAM(ctx, "/accounts/"+string(tenantID)+":set-status", operator,
				iamv1.SetAccountStatusRequest{Status: iamv1.AccountDisabled, ResourceVersion: tenant.Account.ResourceVersion, RequestID: "phase1-pause-tenant"},
				&tenant.Account, http.StatusOK); err != nil {
				return fail("tenant-pause")
			}
			if err := value.edge.mutateIAM(ctx, "/accounts/"+string(tenantID)+":recover-root-credentials", operator, map[string]any{
				"resourceVersion": tenant.Account.ResourceVersion,
				"initialPassword": string(tenant.RecoveryPassword), "requestId": "phase1-recover-original-primary",
			}, &tenant.Account, http.StatusOK); err != nil || tenant.Account.Status != iamv1.AccountDisabled {
				return fail("tenant-original-primary-recovery")
			}
		}
		value.retainedIAM.Tenants = append(value.retainedIAM.Tenants, tenant)
	}
	if err := value.assertTenantRetention(ctx, false, false, "baseline"); err != nil {
		return err
	}
	if err := value.captureDelegatedAuthorityAudit(ctx); err != nil {
		return err
	}
	return nil
}

func (value *gate) captureDelegatedAuthorityAudit(ctx context.Context) error {
	if value.retainedIAM == nil || len(value.retainedIAM.Tenants) != 2 {
		return fail("delegated-authority-audit-fixture")
	}
	tenant := &value.retainedIAM.Tenants[0]
	if tenant.DelegatedAuthority == nil || len(tenant.RetainedPrimaryCredential) == 0 {
		return fail("delegated-authority-audit-fixture")
	}
	delegated := tenant.DelegatedAuthority
	records, err := value.edge.waitAuditActions(ctx, tenant.RetainedPrimaryCredential, tenant.Account.ID,
		map[auditv1.Action]string{
			auditv1.ActionIAMGroupCreated:              string(delegated.Group.ID),
			auditv1.ActionIAMGroupMembershipCreated:    string(delegated.Membership.ID),
			auditv1.ActionIAMPolicyAttachmentCreated:   string(delegated.GroupAttachment.ID),
			auditv1.ActionIAMRoleCreated:               string(delegated.Role.ID),
			auditv1.ActionIAMRolePermissionBoundarySet: string(delegated.Role.ID),
			auditv1.ActionIAMRoleSessionIssued:         string(delegated.PreRecoverySession.ID),
		})
	if err != nil {
		return fail("delegated-authority-audit-delivery")
	}
	groupAttachmentFacts := 0
	for _, record := range records {
		event := record.Event
		if event.Action != auditv1.ActionIAMPolicyAttachmentCreated ||
			event.Target.ID != string(delegated.GroupAttachment.ID) {
			continue
		}
		if event.RequestID != delegatedGroupAttachmentRequestID || event.Actor.Type != auditv1.ActorUser ||
			event.Actor.ID != auditv1.ActorID(tenant.Account.RootIdentity.PrincipalID) ||
			event.Result != auditv1.ResultSucceeded || event.AuthorityEvidenceDigest == "" ||
			auditv1.ValidateDigest("authorityEvidenceDigest", event.AuthorityEvidenceDigest) != nil {
			return fail("delegated-group-policy-audit-evidence")
		}
		groupAttachmentFacts++
	}
	if groupAttachmentFacts != 1 {
		return fail("delegated-group-policy-audit-evidence")
	}
	if _, err := value.edge.verifyAuditChain(ctx, tenant.RetainedPrimaryCredential, tenant.Account.ID, ""); err != nil {
		return fail("delegated-authority-audit-integrity")
	}
	tenant.AuditHashes = auditRecordHashes(records)
	return nil
}

func (value *gate) prepareDelegatedAuthorityRetention(ctx context.Context, tenant *tenantRetention) error {
	if tenant == nil || tenant.DelegatedAuthority != nil || len(tenant.RetainedPrimaryCredential) == 0 {
		return fail("delegated-authority-fixture")
	}
	retained := &delegatedAuthorityRetention{}
	if err := value.edge.mutateIAM(ctx, "/groups", tenant.RetainedPrimaryCredential,
		iamv1.CreateGroupRequest{Name: "Offline application operators", Description: "Signed lifecycle fixture", RequestID: "phase1-group-create"},
		&retained.Group, http.StatusCreated); err != nil || iamv1.ValidateGroup(retained.Group) != nil || retained.Group.AccountID != tenant.Account.ID {
		return fail("delegated-group-create")
	}
	if err := value.edge.mutateIAM(ctx, "/groups/"+string(retained.Group.ID)+"/memberships", tenant.RetainedPrimaryCredential,
		iamv1.CreateGroupMembershipRequest{UserID: tenant.Child.ID, RequestID: "phase1-group-membership"},
		&retained.Membership, http.StatusOK); err != nil || iamv1.ValidateGroupMembership(retained.Membership) != nil {
		return fail("delegated-group-membership")
	}
	groupAttachmentRequest := iamv1.CreatePolicyAttachmentRequest{
		Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetGroup, ID: string(retained.Group.ID)},
		PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1, RequestID: delegatedGroupAttachmentRequestID,
	}
	if err := value.edge.mutateIAM(ctx, "/policy-attachments", tenant.RetainedPrimaryCredential,
		groupAttachmentRequest, &retained.GroupAttachment, http.StatusOK); err != nil || iamv1.ValidatePolicyAttachment(retained.GroupAttachment) != nil {
		return fail("delegated-group-policy")
	}
	groupAttachmentChange, err := value.edge.policyAttachmentChange(
		ctx, tenant.RetainedPrimaryCredential, groupAttachmentRequest.RequestID,
	)
	if err != nil || !policyAttachmentCreateChangeMatches(groupAttachmentChange,
		tenant.Account.RootIdentity.PrincipalID, retained.GroupAttachment, groupAttachmentRequest) {
		return fail("delegated-group-policy-receipt")
	}
	retained.GroupAttachmentChange = groupAttachmentChange
	trust := iamv1.TrustPolicyDocument{LanguageVersion: iamv1.TrustPolicyLanguageVersion, Statements: []iamv1.TrustPolicyStatement{{
		SID: "root-source", Effect: iamv1.PolicyAllow,
		Principals: []iamv1.TrustPrincipal{{Type: iamv1.PrincipalUser, ID: tenant.Account.RootIdentity.PrincipalID}},
	}}}
	if err := value.edge.mutateIAM(ctx, "/roles", tenant.RetainedPrimaryCredential,
		iamv1.CreateRoleRequest{Name: "Offline application reader", Description: "Signed lifecycle fixture", Tags: []iamv1.RoleTag{},
			TrustPolicy: trust, RequestID: "phase1-role-create"},
		&retained.Role, http.StatusCreated); err != nil || iamv1.ValidateRole(retained.Role) != nil || retained.Role.AccountID != tenant.Account.ID {
		return fail("delegated-role-create")
	}
	if err := value.edge.mutateIAM(ctx, "/policy-attachments", tenant.RetainedPrimaryCredential,
		iamv1.CreatePolicyAttachmentRequest{
			Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetRole, ID: string(retained.Role.ID)},
			PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1, RequestID: "phase1-role-policy",
		}, &retained.RoleAttachment, http.StatusOK); err != nil || iamv1.ValidatePolicyAttachment(retained.RoleAttachment) != nil {
		return fail("delegated-role-policy")
	}
	if err := value.edge.writeIAM(ctx, http.MethodPut, "/roles/"+string(retained.Role.ID)+"/permission-boundary", tenant.RetainedPrimaryCredential,
		iamv1.SetRolePermissionBoundaryRequest{PolicyID: iamv1.SystemPolicyPaaSViewer, PolicyResourceVersion: 1,
			ResourceVersion: retained.Role.ResourceVersion, RequestID: "phase1-role-boundary"},
		&retained.RoleBoundary, http.StatusOK); err != nil || iamv1.ValidateRolePermissionBoundary(retained.RoleBoundary) != nil || retained.RoleBoundary.Policy == nil {
		return fail("delegated-role-boundary")
	}
	var access iamv1.RoleAccess
	if _, err := value.edge.get(ctx, "/api/iam/v1/roles/"+string(retained.Role.ID), tenant.RetainedPrimaryCredential, &access); err != nil ||
		iamv1.ValidateRoleAccess(access) != nil || len(access.PolicyAttachments) != 1 || access.PolicyAttachments[0].ID != retained.RoleAttachment.ID {
		return fail("delegated-role-read")
	}
	retained.Role, retained.TrustVersion, retained.RoleAttachment = access.Role, access.TrustVersion, access.PolicyAttachments[0]
	var issued iamv1.AssumeRoleResponse
	if err := value.edge.mutateIAM(ctx, "/roles/"+string(retained.Role.ID)+":assume", tenant.RetainedPrimaryCredential,
		iamv1.AssumeRoleRequest{ResourceVersion: retained.RoleBoundary.ResourceVersion, RequestID: "phase1-role-before-recovery"},
		&issued, http.StatusOK); err != nil || iamv1.ValidateAssumeRoleResponse(issued) != nil || issued.Outcome != "APPLIED" {
		return fail("delegated-role-assume")
	}
	retained.PreRecoverySession = issued.Session
	retained.PreRecoveryCredential = issued.Credential.CopyBytes()
	value.edge.addForbidden(retained.PreRecoveryCredential)
	if !validDelegatedAuthorityRetention(*retained, tenant.Account.ID, tenant.Child.ID, tenant.Account.RootIdentity.PrincipalID) {
		return fail("delegated-authority-fixture")
	}
	tenant.DelegatedAuthority = retained
	return nil
}

func validDelegatedAuthorityRetention(
	value delegatedAuthorityRetention,
	accountID iamv1.AccountID,
	memberID, rootID iamv1.PrincipalID,
) bool {
	groupAttachmentRequest := iamv1.CreatePolicyAttachmentRequest{
		Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetGroup, ID: string(value.Group.ID)},
		PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1, RequestID: delegatedGroupAttachmentRequestID,
	}
	if iamv1.ValidateGroup(value.Group) != nil || value.Group.AccountID != accountID ||
		iamv1.ValidateGroupMembership(value.Membership) != nil || value.Membership.AccountID != accountID ||
		value.Membership.GroupID != value.Group.ID || value.Membership.UserID != memberID || value.Membership.RemovedAt != nil ||
		iamv1.ValidatePolicyAttachment(value.GroupAttachment) != nil || value.GroupAttachment.AccountID != accountID ||
		value.GroupAttachment.Target != (iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetGroup, ID: string(value.Group.ID)}) ||
		value.GroupAttachment.PolicyID != iamv1.SystemPolicyPaaSDeveloper || value.GroupAttachment.RevokedAt != nil ||
		!policyAttachmentCreateChangeMatches(value.GroupAttachmentChange, rootID, value.GroupAttachment, groupAttachmentRequest) ||
		iamv1.ValidateRole(value.Role) != nil || value.Role.AccountID != accountID || value.Role.Status != iamv1.RoleActive ||
		iamv1.ValidateRoleTrustVersion(value.TrustVersion) != nil || value.TrustVersion.AccountID != accountID ||
		value.TrustVersion.RoleID != value.Role.ID || value.TrustVersion.ID != value.Role.CurrentTrustVersionID ||
		iamv1.ValidatePolicyAttachment(value.RoleAttachment) != nil || value.RoleAttachment.AccountID != accountID ||
		value.RoleAttachment.Target != (iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetRole, ID: string(value.Role.ID)}) ||
		value.RoleAttachment.PolicyID != iamv1.SystemPolicyPaaSDeveloper || value.RoleAttachment.RevokedAt != nil ||
		iamv1.ValidateRolePermissionBoundary(value.RoleBoundary) != nil || value.RoleBoundary.AccountID != accountID ||
		value.RoleBoundary.RoleID != value.Role.ID || value.RoleBoundary.ResourceVersion != value.Role.ResourceVersion ||
		value.RoleBoundary.Policy == nil || value.RoleBoundary.Policy.PolicyID != iamv1.SystemPolicyPaaSViewer ||
		iamv1.ValidateRoleSession(value.PreRecoverySession) != nil || value.PreRecoverySession.AccountID != accountID ||
		value.PreRecoverySession.RoleID != value.Role.ID || value.PreRecoverySession.SourceUserID != rootID ||
		value.PreRecoverySession.Status != iamv1.SessionActive || len(value.PreRecoveryCredential) == 0 {
		return false
	}
	statements := value.TrustVersion.Document.Statements
	return len(statements) == 1 && statements[0].Effect == iamv1.PolicyAllow && len(statements[0].Principals) == 1 &&
		statements[0].Principals[0] == (iamv1.TrustPrincipal{Type: iamv1.PrincipalUser, ID: rootID})
}

func retainedRoleSessionReceipt(value iamv1.RoleSessionAccess, issued iamv1.RoleSession, authenticationRecovered bool) bool {
	if iamv1.ValidateRoleSessionAccess(value) != nil || iamv1.ValidateRoleSession(issued) != nil ||
		issued.Status != iamv1.SessionActive || issued.RevokedAt != nil {
		return false
	}
	observed := value.Item.Session
	if !authenticationRecovered {
		return value.Item.Lifecycle == iamv1.RoleSessionUnrevoked && value.Item.RevokeCapability.Available &&
			equalJSON(observed, issued)
	}
	return value.Item.Lifecycle == iamv1.RoleSessionRevoked && !value.Item.RevokeCapability.Available &&
		value.Item.RevokeCapability.RestrictionReason == iamv1.CapabilitySessionNotRevocable &&
		observed.Status == iamv1.SessionRevoked && observed.RevokedAt != nil &&
		observed.APIVersion == issued.APIVersion && observed.Kind == issued.Kind && observed.ID == issued.ID &&
		observed.AccountID == issued.AccountID && observed.RoleID == issued.RoleID &&
		observed.SourceUserID == issued.SourceUserID && observed.SourceServicePrincipalID == issued.SourceServicePrincipalID &&
		observed.IssuedAt.Equal(issued.IssuedAt) && observed.ExpiresAt.Equal(issued.ExpiresAt)
}

func (value *gate) verifySignedAccessKeyEdge(
	ctx context.Context,
	tenant *tenantRetention,
	installationID string,
) (accessKeyRetention, error) {
	if tenant == nil {
		return accessKeyRetention{}, fail("signed-access-key-fixture")
	}
	sourceCIDR, err := installedEdgeSourceCIDR(ctx, installationID)
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-edge-source")
	}
	rule := func(sid string, actions []iamv1.Action, kind iamv1.ResourceKind) iamv1.PolicyStatement {
		return iamv1.PolicyStatement{SID: sid, Effect: iamv1.PolicyAllow, Actions: actions,
			Resources: []iamv1.PolicyResourceSelector{{Kind: kind, Match: iamv1.PolicyResourceAnyInAuthority}}}
	}
	var policy iamv1.PolicyDetail
	if err := value.edge.mutateIAM(ctx, "/policies", tenant.OldPrimaryCredential, iamv1.CreatePolicyRequest{
		DisplayName: "Phase 1 access key custodian", RequestID: "phase1-access-key-custodian-policy",
		Document: iamv1.PolicyDocument{LanguageVersion: iamv1.PolicyLanguageVersion, Scope: iamv1.AuthorityScopeTenant,
			Statements: []iamv1.PolicyStatement{
				rule("user-keys", []iamv1.Action{iamv1.ActionIAMAccessKeyList, iamv1.ActionIAMAccessKeyCreate}, iamv1.ResourceUser),
				rule("key-state", []iamv1.Action{iamv1.ActionIAMAccessKeyRead, iamv1.ActionIAMAccessKeySetStatus,
					iamv1.ActionIAMAccessKeySetNetworkRestrictions, iamv1.ActionIAMAccessKeyDelete}, iamv1.ResourceAccessKey),
			}},
	}, &policy, http.StatusCreated); err != nil || iamv1.ValidatePolicyDetail(policy) != nil {
		return accessKeyRetention{}, fail("signed-access-key-custodian-policy")
	}
	var grant iamv1.PolicyAttachment
	if err := value.edge.mutateIAM(ctx, "/policy-attachments", tenant.OldPrimaryCredential,
		iamv1.CreatePolicyAttachmentRequest{
			Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetUser, ID: string(tenant.Account.RootIdentity.PrincipalID)},
			PolicyID: policy.Policy.ID, PolicyResourceVersion: policy.Policy.ResourceVersion,
			RequestID: "phase1-access-key-custodian-grant",
		}, &grant, http.StatusOK); err != nil || iamv1.ValidatePolicyAttachment(grant) != nil {
		return accessKeyRetention{}, fail("signed-access-key-custodian-grant")
	}

	path := "/users/" + string(tenant.Child.ID) + "/access-keys"
	var directory iamv1.AccessKeyList
	if _, err := value.edge.get(ctx, "/api/iam/v1"+path, tenant.OldPrimaryCredential, &directory); err != nil ||
		iamv1.ValidateAccessKeyList(directory) != nil || directory.AccountID != tenant.Account.ID ||
		directory.UserID != tenant.Child.ID || len(directory.Items) != 0 ||
		len(directory.Capabilities) != 1 || !directory.Capabilities[0].Available {
		return accessKeyRetention{}, fail("signed-access-key-directory")
	}
	if value.config.accessKeyBrowser {
		return value.verifyBrowserSignedAccessKeyEdge(ctx, tenant, installationID, sourceCIDR, grant, directory)
	}
	var created iamv1.CreateAccessKeyResponse
	if err := value.edge.mutateIAM(ctx, path, tenant.OldPrimaryCredential, iamv1.CreateAccessKeyRequest{
		UserResourceVersion: directory.UserResourceVersion,
		NetworkRestrictions: iamv1.AccessKeyNetworkRestrictions{AllowedSourceCIDRs: []string{sourceCIDR}},
		RequestID:           "phase1-access-key-create",
	}, &created, http.StatusCreated); err != nil || iamv1.ValidateCreateAccessKeyResponse(created) != nil ||
		created.Key.AccountID != tenant.Account.ID || created.Key.UserID != tenant.Child.ID {
		return accessKeyRetention{}, fail("signed-access-key-create")
	}
	secret := created.Secret.CopyBytes()
	defer clear(secret)
	value.edge.addForbidden(secret)

	wrong, err := signAccessKeyRequest(created, installationID, value.config.edge,
		"/api/paas/v1/applications/not-the-requested-directory")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-wrong-target-signature")
	}
	wrongBytes := wrong.CopyBytes()
	value.edge.addForbidden(wrongBytes)
	wrongResponse, wrongErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(wrongBytes)), http.StatusUnauthorized)
	clear(wrongBytes)
	clear(wrongResponse.body)
	if wrongErr != nil {
		return accessKeyRetention{}, fail("signed-access-key-target-binding")
	}

	authorization, err := signAccessKeyRequest(created, installationID, value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-signature")
	}
	authorizationBytes := authorization.CopyBytes()
	value.edge.addForbidden(authorizationBytes)
	response, requestErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusOK)
	clear(authorizationBytes)
	if requestErr != nil {
		clear(response.body)
		return accessKeyRetention{}, fail("signed-access-key-edge-request")
	}
	var applications paasv1.ApplicationList
	if decodeOne(response.body, &applications) != nil || paasv1.ValidateApplicationList(applications) != nil ||
		len(applications.Items) != 1 || applications.Items[0].Metadata.ID != tenantApplicationID ||
		applications.Items[0].Metadata.Scope.TenantID != paasv1.TenantID(tenant.Account.ID) || applications.NextAfter != "" {
		clear(response.body)
		return accessKeyRetention{}, fail("signed-access-key-tenant-directory")
	}
	clear(response.body)

	var disabled iamv1.SetAccessKeyStatusResponse
	if err := value.edge.mutateIAM(ctx, path+"/"+string(created.Key.ID)+":set-status", tenant.OldPrimaryCredential,
		iamv1.SetAccessKeyStatusRequest{AccessKeyResourceVersion: created.Key.ResourceVersion,
			Status: iamv1.AccessKeyDisabled, RequestID: "phase1-access-key-disable"},
		&disabled, http.StatusOK); err != nil || iamv1.ValidateSetAccessKeyStatusResponse(disabled) != nil ||
		disabled.Key.Status != iamv1.AccessKeyDisabled {
		return accessKeyRetention{}, fail("signed-access-key-disable")
	}
	disabledAuthorization, err := signAccessKeyRequest(created, installationID, value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-disabled-signature")
	}
	disabledBytes := disabledAuthorization.CopyBytes()
	value.edge.addForbidden(disabledBytes)
	disabledResponse, disabledErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(disabledBytes)), http.StatusForbidden)
	clear(disabledBytes)
	clear(disabledResponse.body)
	if disabledErr != nil {
		return accessKeyRetention{}, fail("signed-access-key-disabled-admitted")
	}

	var enabled iamv1.SetAccessKeyStatusResponse
	if err := value.edge.mutateIAM(ctx, path+"/"+string(created.Key.ID)+":set-status", tenant.OldPrimaryCredential,
		iamv1.SetAccessKeyStatusRequest{AccessKeyResourceVersion: disabled.Key.ResourceVersion,
			Status: iamv1.AccessKeyEnabled, RequestID: "phase1-access-key-enable"},
		&enabled, http.StatusOK); err != nil || iamv1.ValidateSetAccessKeyStatusResponse(enabled) != nil ||
		enabled.Key.Status != iamv1.AccessKeyEnabled || enabled.Key.ID != created.Key.ID {
		return accessKeyRetention{}, fail("signed-access-key-enable")
	}
	// The exact gateway restriction above proves that APISIX, rather than a
	// caller-supplied forwarding header, owns the observed source. A Docker
	// bridge gateway is deliberately not a stable client identity across a
	// Compose replacement. Move the retained fixture through the public API to
	// an explicit all-IPv4 rule before exercising release replacement; the
	// lifecycle assertions below then prove credential and restriction
	// persistence without treating a changed bridge subnet as credential loss.
	var retained iamv1.SetAccessKeyNetworkRestrictionsResponse
	retainedNetwork := iamv1.AccessKeyNetworkRestrictions{AllowedSourceCIDRs: []string{"0.0.0.0/0"}}
	if err := value.edge.writeIAM(ctx, http.MethodPut, path+"/"+string(created.Key.ID)+"/network-restrictions", tenant.OldPrimaryCredential,
		iamv1.SetAccessKeyNetworkRestrictionsRequest{AccessKeyResourceVersion: enabled.Key.ResourceVersion,
			NetworkRestrictions: retainedNetwork, RequestID: "phase1-access-key-retention-network"},
		&retained, http.StatusOK); err != nil || iamv1.ValidateSetAccessKeyNetworkRestrictionsResponse(retained) != nil ||
		retained.Key.Status != iamv1.AccessKeyEnabled || retained.Key.ID != created.Key.ID ||
		!slices.Equal(retained.Key.NetworkRestrictions.AllowedSourceCIDRs, retainedNetwork.AllowedSourceCIDRs) {
		return accessKeyRetention{}, fail("signed-access-key-retention-network")
	}
	return accessKeyRetention{
		Key: retained.Key, Secret: append([]byte(nil), secret...), CustodianGrant: grant,
	}, nil
}

func (value *gate) verifyBrowserSignedAccessKeyEdge(
	ctx context.Context,
	tenant *tenantRetention,
	installationID, sourceCIDR string,
	grant iamv1.PolicyAttachment,
	directory iamv1.AccessKeyList,
) (accessKeyRetention, error) {
	loginPath, createdMarker, disabledMarker, err := prepareAccessKeyBrowserHandoff(value.config.accessKeyBrowserDir)
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-handoff")
	}
	defer removeAccessKeyBrowserHandoff(loginPath, createdMarker, disabledMarker)
	if err := writeAccessKeyBrowserLogin(loginPath, tenant.Account.RootIdentity.LoginName, tenant.PrimaryPassword); err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-login")
	}

	observer := newAccessKeyBrowserObserver(tenant.Account.ID, tenant.Child.ID, sourceCIDR)
	defer observer.clear()
	proxy, err := startAccessKeyBrowserProxy(value.config.edge, observer)
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-relay")
	}
	defer proxy.close()
	fmt.Printf("BROWSER phase1-access-key-create url=%s/console/access/users/?id=%s&tab=keys login_file=%s created_marker=%s source_cidr=%s; use the protected two-line login file, create exactly one key for this User with the exact source CIDR, acknowledge and close the one-time Secret, then create the empty 0600 marker; never copy the Secret to a marker, log, screenshot or file\n",
		proxy.URL(), tenant.Child.ID, loginPath, createdMarker, sourceCIDR)
	if err := waitAccessKeyBrowserStage(ctx, observer.createReady, createdMarker); err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-create-wait")
	}
	createRequest, created, err := observer.takeCreate()
	if err != nil || iamv1.ValidateCreateAccessKeyResponse(created) != nil ||
		created.Key.AccountID != tenant.Account.ID || created.Key.UserID != tenant.Child.ID ||
		createRequest.UserResourceVersion != directory.UserResourceVersion {
		created.Secret = iamv1.Secret{}
		return accessKeyRetention{}, fail("signed-access-key-browser-create")
	}
	if err := os.Remove(loginPath); err != nil {
		created.Secret = iamv1.Secret{}
		return accessKeyRetention{}, fail("signed-access-key-browser-login-cleanup")
	}
	browserSecret := created.Secret.CopyBytes()
	created.Secret = iamv1.Secret{}
	defer clear(browserSecret)
	value.edge.addForbidden(browserSecret)
	browserSecretValue, err := iamv1.NewSecret(string(browserSecret))
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-secret")
	}

	wrong, err := signAccessKeyMaterial(created.Key, browserSecretValue, installationID, value.config.edge,
		"/api/paas/v1/applications/not-the-requested-directory")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-wrong-target-signature")
	}
	wrongBytes := wrong.CopyBytes()
	value.edge.addForbidden(wrongBytes)
	wrongResponse, wrongErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(wrongBytes)), http.StatusUnauthorized)
	clear(wrongBytes)
	clear(wrongResponse.body)
	if wrongErr != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-target-binding")
	}

	authorization, err := signAccessKeyMaterial(created.Key, browserSecretValue, installationID, value.config.edge,
		"/api/paas/v1/applications")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-signature")
	}
	authorizationBytes := authorization.CopyBytes()
	value.edge.addForbidden(authorizationBytes)
	response, requestErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusOK)
	if requestErr != nil {
		clear(authorizationBytes)
		clear(response.body)
		return accessKeyRetention{}, fail("signed-access-key-browser-edge-request")
	}
	var applications paasv1.ApplicationList
	if decodeOne(response.body, &applications) != nil || paasv1.ValidateApplicationList(applications) != nil ||
		len(applications.Items) != 1 || applications.Items[0].Metadata.ID != tenantApplicationID ||
		applications.Items[0].Metadata.Scope.TenantID != paasv1.TenantID(tenant.Account.ID) || applications.NextAfter != "" {
		clear(authorizationBytes)
		clear(response.body)
		return accessKeyRetention{}, fail("signed-access-key-browser-tenant-directory")
	}
	clear(response.body)
	replay, replayErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusConflict)
	clear(replay.body)
	if replayErr != nil {
		clear(authorizationBytes)
		return accessKeyRetention{}, fail("signed-access-key-browser-nonce-replay")
	}
	fmt.Printf("PASS phase1-access-key-browser-signed-allow key=%s; return to the same key detail, disable it once, confirm the page shows DISABLED, then create the empty 0600 marker %s\n",
		created.Key.ID, disabledMarker)
	if err := waitAccessKeyBrowserStage(ctx, observer.disableReady, disabledMarker); err != nil {
		clear(authorizationBytes)
		return accessKeyRetention{}, fail("signed-access-key-browser-disable-wait")
	}
	disableRequest, disabled, err := observer.takeDisable()
	if err != nil || iamv1.ValidateSetAccessKeyStatusResponse(disabled) != nil || disabled.Key.ID != created.Key.ID ||
		disabled.Key.Status != iamv1.AccessKeyDisabled || disableRequest.AccessKeyResourceVersion != created.Key.ResourceVersion {
		clear(authorizationBytes)
		return accessKeyRetention{}, fail("signed-access-key-browser-disable")
	}

	disabledAuthorization, err := signAccessKeyMaterial(created.Key, browserSecretValue, installationID,
		value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		clear(authorizationBytes)
		return accessKeyRetention{}, fail("signed-access-key-browser-disabled-signature")
	}
	disabledBytes := disabledAuthorization.CopyBytes()
	value.edge.addForbidden(disabledBytes)
	disabledResponse, disabledErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(disabledBytes)), http.StatusForbidden)
	clear(disabledBytes)
	clear(disabledResponse.body)
	if disabledErr != nil {
		clear(authorizationBytes)
		return accessKeyRetention{}, fail("signed-access-key-browser-disabled-admitted")
	}
	replayedAfterDisable, replayAfterDisableErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusConflict)
	clear(authorizationBytes)
	clear(replayedAfterDisable.body)
	if replayAfterDisableErr != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-disabled-replay")
	}
	if err := value.assertBrowserAccessKeyAudit(ctx, tenant, created.Key.ID,
		createRequest.RequestID, disableRequest.RequestID); err != nil {
		return accessKeyRetention{}, err
	}

	path := "/users/" + string(tenant.Child.ID) + "/access-keys/" + string(created.Key.ID)
	var deleted iamv1.DeleteAccessKeyResponse
	if err := value.edge.mutateIAM(ctx, path+":delete", tenant.OldPrimaryCredential,
		iamv1.DeleteAccessKeyRequest{AccessKeyResourceVersion: disabled.Key.ResourceVersion,
			RequestID: "phase1-browser-access-key-cleanup"}, &deleted, http.StatusOK); err != nil ||
		iamv1.ValidateDeleteAccessKeyResponse(deleted) != nil || deleted.Deletion.ID != created.Key.ID {
		return accessKeyRetention{}, fail("signed-access-key-browser-cleanup")
	}
	browserSecretValue = iamv1.Secret{}
	clear(browserSecret)

	collection := "/users/" + string(tenant.Child.ID) + "/access-keys"
	var after iamv1.AccessKeyList
	if _, err := value.edge.get(ctx, "/api/iam/v1"+collection, tenant.OldPrimaryCredential, &after); err != nil ||
		iamv1.ValidateAccessKeyList(after) != nil || len(after.Items) != 0 {
		return accessKeyRetention{}, fail("signed-access-key-browser-cleanup-directory")
	}
	retainedNetwork := iamv1.AccessKeyNetworkRestrictions{AllowedSourceCIDRs: []string{"0.0.0.0/0"}}
	var retained iamv1.CreateAccessKeyResponse
	if err := value.edge.mutateIAM(ctx, collection, tenant.OldPrimaryCredential, iamv1.CreateAccessKeyRequest{
		UserResourceVersion: after.UserResourceVersion, NetworkRestrictions: retainedNetwork,
		RequestID: "phase1-access-key-retained-create",
	}, &retained, http.StatusCreated); err != nil || iamv1.ValidateCreateAccessKeyResponse(retained) != nil ||
		retained.Key.AccountID != tenant.Account.ID || retained.Key.UserID != tenant.Child.ID ||
		len(retained.Key.NetworkRestrictions.AllowedSourceCIDRs) != 1 ||
		retained.Key.NetworkRestrictions.AllowedSourceCIDRs[0] != "0.0.0.0/0" {
		retained.Secret = iamv1.Secret{}
		return accessKeyRetention{}, fail("signed-access-key-browser-retained-create")
	}
	retainedSecret := retained.Secret.CopyBytes()
	retained.Secret = iamv1.Secret{}
	defer clear(retainedSecret)
	value.edge.addForbidden(retainedSecret)
	retainedSecretValue, err := iamv1.NewSecret(string(retainedSecret))
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-retained-secret")
	}
	retainedAuthorization, err := signAccessKeyMaterial(retained.Key, retainedSecretValue, installationID,
		value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		return accessKeyRetention{}, fail("signed-access-key-browser-retained-signature")
	}
	retainedBytes := retainedAuthorization.CopyBytes()
	value.edge.addForbidden(retainedBytes)
	retainedResponse, retainedErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(retainedBytes)), http.StatusOK)
	clear(retainedBytes)
	if retainedErr != nil || decodeOne(retainedResponse.body, &applications) != nil ||
		!validRetainedApplicationDirectory(applications, paasv1.TenantID(tenant.Account.ID)) {
		clear(retainedResponse.body)
		return accessKeyRetention{}, fail("signed-access-key-browser-retained-request")
	}
	clear(retainedResponse.body)
	retainedSecretValue = iamv1.Secret{}
	emit("signed-access-key-browser-create-allow-disable-deny")
	return accessKeyRetention{Key: retained.Key, Secret: append([]byte(nil), retainedSecret...), CustodianGrant: grant}, nil
}

func (value *gate) assertBrowserAccessKeyAudit(
	ctx context.Context,
	tenant *tenantRetention,
	keyID iamv1.AccessKeyID,
	createRequestID, disableRequestID string,
) error {
	records, err := value.edge.waitAuditActions(ctx, tenant.OldPrimaryCredential, tenant.Account.ID,
		map[auditv1.Action]string{
			auditv1.ActionIAMAccessKeyCreated:  string(keyID),
			auditv1.ActionIAMAccessKeyDisabled: string(keyID),
		})
	if err != nil {
		return fail("signed-access-key-browser-audit-delivery")
	}
	want := map[auditv1.Action]string{
		auditv1.ActionIAMAccessKeyCreated:  createRequestID,
		auditv1.ActionIAMAccessKeyDisabled: disableRequestID,
	}
	counts := make(map[auditv1.Action]int, len(want))
	for _, record := range records {
		requestID, found := want[record.Event.Action]
		if !found || record.Event.Target.ID != string(keyID) {
			continue
		}
		event := record.Event
		if record.Source != auditv1.SourceIAM || event.TenantID != auditv1.TenantID(tenant.Account.ID) ||
			event.RequestID != requestID || event.Actor.Type != auditv1.ActorUser ||
			event.Actor.ID != auditv1.ActorID(tenant.Account.RootIdentity.PrincipalID) ||
			event.Actor.RoleSession != nil || event.Actor.AccessKeyID != "" ||
			event.Target.Kind != auditv1.TargetAccessKey || event.Result != auditv1.ResultSucceeded ||
			event.IAMDecisionID == "" || event.AuthorityEvidenceDigest != "" {
			return fail("signed-access-key-browser-audit-evidence")
		}
		counts[event.Action]++
	}
	for action := range want {
		if counts[action] != 1 {
			return fail("signed-access-key-browser-audit-uniqueness")
		}
	}
	if _, err := value.edge.verifyAuditChain(ctx, tenant.OldPrimaryCredential, tenant.Account.ID, ""); err != nil {
		return fail("signed-access-key-browser-audit-integrity")
	}
	return nil
}

func prepareAccessKeyBrowserHandoff(directory string) (string, string, string, error) {
	information, err := os.Lstat(directory)
	if err != nil || !information.IsDir() || information.Mode()&os.ModeSymlink != 0 ||
		runtime.GOOS != "windows" && information.Mode().Perm() != 0o700 {
		return "", "", "", errors.New("browser AccessKey handoff directory is invalid")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		return "", "", "", errors.New("browser AccessKey handoff directory is not empty")
	}
	return filepath.Join(directory, "login.secret"), filepath.Join(directory, "created.marker"),
		filepath.Join(directory, "disabled.marker"), nil
}

func writeAccessKeyBrowserLogin(path string, loginName string, password []byte) error {
	if loginName == "" || len(password) == 0 || strings.ContainsAny(loginName, "\r\n") || bytes.ContainsAny(password, "\r\n") {
		return errors.New("browser AccessKey login handoff is invalid")
	}
	content := append([]byte(loginName+"\n"), password...)
	content = append(content, '\n')
	defer clear(content)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	written, writeErr := file.Write(content)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || written != len(content) || syncErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.New("browser AccessKey login handoff write failed")
	}
	return nil
}

func waitAccessKeyBrowserStage(ctx context.Context, ready <-chan struct{}, marker string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ready:
	}
	for ctx.Err() == nil {
		information, err := os.Lstat(marker)
		if err == nil {
			if !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 ||
				runtime.GOOS != "windows" && information.Mode().Perm() != 0o600 || information.Size() != 0 {
				return errors.New("browser AccessKey marker is invalid")
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !waitPoll(ctx, 250*time.Millisecond) {
			break
		}
	}
	return ctx.Err()
}

func removeAccessKeyBrowserHandoff(paths ...string) {
	for _, path := range paths {
		if path != "" {
			_ = os.Remove(path)
		}
	}
}

func (value *gate) assertRetainedAccessKey(ctx context.Context, tenant *tenantRetention, installationID string) error {
	if tenant == nil || tenant.AccessKey == nil || !validAccessKeyRetention(
		*tenant.AccessKey, tenant.Account.ID, tenant.Child.ID, tenant.Account.RootIdentity.PrincipalID,
	) {
		return fail("retained-access-key-fixture")
	}
	secret, err := iamv1.NewSecret(string(tenant.AccessKey.Secret))
	if err != nil {
		return fail("retained-access-key-secret")
	}
	authorization, err := signAccessKeyMaterial(tenant.AccessKey.Key, secret, installationID, value.config.edge,
		"/api/paas/v1/applications")
	if err != nil {
		return fail("retained-access-key-signature")
	}
	authorizationBytes := authorization.CopyBytes()
	value.edge.addForbidden(authorizationBytes)
	response, requestErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusOK)
	clear(authorizationBytes)
	if requestErr != nil {
		clear(response.body)
		return fail("retained-access-key-edge-request")
	}
	var applications paasv1.ApplicationList
	if decodeOne(response.body, &applications) != nil ||
		!validRetainedApplicationDirectory(applications, paasv1.TenantID(tenant.Account.ID)) {
		clear(response.body)
		return fail("retained-access-key-tenant-directory")
	}
	clear(response.body)
	return nil
}

func (value *gate) assertRecoveredAccessKeyFenced(
	ctx context.Context,
	tenant *tenantRetention,
	installationID string,
	bearer []byte,
) error {
	// Supported backup recovery retains the non-secret object so an
	// administrator can audit and retire it, but the authentication recovery
	// barrier permanently fences every pre-recovery AccessKey secret.
	if tenant == nil || tenant.AccessKey == nil || !validAccessKeyRetention(
		*tenant.AccessKey, tenant.Account.ID, tenant.Child.ID, tenant.Account.RootIdentity.PrincipalID,
	) {
		return fail("recovered-access-key-fixture")
	}
	path := "/api/iam/v1/users/" + string(tenant.Child.ID) + "/access-keys"
	var directory iamv1.AccessKeyList
	if _, err := value.edge.get(ctx, path, bearer, &directory); err != nil ||
		iamv1.ValidateAccessKeyList(directory) != nil || directory.AccountID != tenant.Account.ID ||
		directory.UserID != tenant.Child.ID || len(directory.Items) != 1 ||
		directory.Items[0].Key.CredentialState != iamv1.AccessKeyCredentialRecoveryFenced ||
		!sameAccessKeyMetadata(directory.Items[0].Key, tenant.AccessKey.Key) {
		return fail("recovered-access-key-metadata")
	}
	secret, err := iamv1.NewSecret(string(tenant.AccessKey.Secret))
	if err != nil {
		return fail("recovered-access-key-secret")
	}
	authorization, err := signAccessKeyMaterial(tenant.AccessKey.Key, secret, installationID,
		value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		return fail("recovered-access-key-signature")
	}
	authorizationBytes := authorization.CopyBytes()
	value.edge.addForbidden(authorizationBytes)
	response, requestErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusUnauthorized)
	clear(authorizationBytes)
	clear(response.body)
	if requestErr != nil {
		return fail("recovered-access-key-revived")
	}
	var after iamv1.AccessKeyList
	if _, err := value.edge.get(ctx, path, bearer, &after); err != nil ||
		iamv1.ValidateAccessKeyList(after) != nil || len(after.Items) != 1 ||
		after.Items[0].Key.CredentialState != iamv1.AccessKeyCredentialRecoveryFenced ||
		!sameAccessKeyMetadata(after.Items[0].Key, tenant.AccessKey.Key) {
		return fail("recovered-access-key-mutated")
	}
	return nil
}

func sameAccessKeyMetadata(left, right iamv1.AccessKey) bool {
	// CredentialState is deliberately excluded: supported recovery changes the
	// secret lineage projection while retaining the managed AccessKey object.
	// Callers that cross recovery must assert the expected state explicitly.
	return left.APIVersion == right.APIVersion && left.Kind == right.Kind && left.ID == right.ID &&
		left.AccountID == right.AccountID && left.UserID == right.UserID && left.Status == right.Status &&
		slices.Equal(left.NetworkRestrictions.AllowedSourceCIDRs, right.NetworkRestrictions.AllowedSourceCIDRs) &&
		left.ResourceVersion == right.ResourceVersion && left.CreatedAt.Equal(right.CreatedAt) &&
		left.UpdatedAt.Equal(right.UpdatedAt)
}

func validRetainedApplicationDirectory(applications paasv1.ApplicationList, tenantID paasv1.TenantID) bool {
	if paasv1.ValidateApplicationList(applications) != nil || applications.NextAfter != "" {
		return false
	}
	found := false
	for _, application := range applications.Items {
		if application.Metadata.Scope.TenantID != tenantID {
			return false
		}
		found = found || application.Metadata.ID == tenantApplicationID
	}
	return found
}

func (value *gate) retireRetainedAccessKey(ctx context.Context) error {
	if value.retainedIAM == nil || len(value.retainedIAM.Tenants) != 2 {
		return fail("retained-access-key-retirement-fixture")
	}
	tenant := &value.retainedIAM.Tenants[0]
	if tenant.AccessKey == nil || !validAccessKeyRetention(
		*tenant.AccessKey, tenant.Account.ID, tenant.Child.ID, tenant.Account.RootIdentity.PrincipalID,
	) {
		return fail("retained-access-key-retirement-fixture")
	}
	login, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.PrimaryPassword,
		tenant.Account.ID, tenant.Account.RootIdentity.PrincipalID, "phase1-retained-access-key-retirement")
	if err != nil || login.MustChangePassword {
		return fail("retained-access-key-retirement-login")
	}
	bearer := login.Credential.CopyBytes()
	defer clear(bearer)
	value.edge.addForbidden(bearer)
	defer func() { _ = value.edge.logout(ctx, bearer) }()

	path := "/users/" + string(tenant.Child.ID) + "/access-keys/" + string(tenant.AccessKey.Key.ID)
	var disabled iamv1.SetAccessKeyStatusResponse
	if err := value.edge.mutateIAM(ctx, path+":set-status", bearer,
		iamv1.SetAccessKeyStatusRequest{AccessKeyResourceVersion: tenant.AccessKey.Key.ResourceVersion,
			Status: iamv1.AccessKeyDisabled, RequestID: "phase1-retained-access-key-disable"},
		&disabled, http.StatusOK); err != nil || iamv1.ValidateSetAccessKeyStatusResponse(disabled) != nil ||
		disabled.Key.ID != tenant.AccessKey.Key.ID || disabled.Key.Status != iamv1.AccessKeyDisabled ||
		disabled.Key.CredentialState != iamv1.AccessKeyCredentialRecoveryFenced {
		return fail("retained-access-key-retirement-disable")
	}
	secret, err := iamv1.NewSecret(string(tenant.AccessKey.Secret))
	if err != nil {
		return fail("retained-access-key-retirement-secret")
	}
	authorization, err := signAccessKeyMaterial(tenant.AccessKey.Key, secret, value.retainedIAM.InstallationID,
		value.config.edge, "/api/paas/v1/applications")
	if err != nil {
		return fail("retained-access-key-retirement-signature")
	}
	authorizationBytes := authorization.CopyBytes()
	value.edge.addForbidden(authorizationBytes)
	response, requestErr := value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications", nil, nil,
		forgedEdgeHeaders(string(authorizationBytes)), http.StatusUnauthorized)
	clear(authorizationBytes)
	clear(response.body)
	if requestErr != nil {
		return fail("retained-access-key-retirement-admitted")
	}
	var deletion iamv1.DeleteAccessKeyResponse
	if err := value.edge.mutateIAM(ctx, path+":delete", bearer,
		iamv1.DeleteAccessKeyRequest{AccessKeyResourceVersion: disabled.Key.ResourceVersion,
			RequestID: "phase1-retained-access-key-delete"}, &deletion, http.StatusOK); err != nil ||
		iamv1.ValidateDeleteAccessKeyResponse(deletion) != nil || deletion.Deletion.ID != tenant.AccessKey.Key.ID ||
		deletion.Deletion.AccountID != tenant.Account.ID {
		return fail("retained-access-key-retirement-delete")
	}
	var directory iamv1.AccessKeyList
	if _, err := value.edge.get(ctx, "/api/iam/v1/users/"+string(tenant.Child.ID)+"/access-keys", bearer, &directory); err != nil ||
		iamv1.ValidateAccessKeyList(directory) != nil || len(directory.Items) != 0 {
		return fail("retained-access-key-retirement-directory")
	}
	grant := tenant.AccessKey.CustodianGrant
	if err := value.edge.mutateIAM(ctx, "/policy-attachments/"+string(grant.ID)+":revoke", bearer,
		iamv1.RevokePolicyAttachmentRequest{ResourceVersion: grant.ResourceVersion,
			RequestID: "phase1-access-key-custodian-revoke"}, nil, http.StatusOK); err != nil {
		return fail("retained-access-key-custodian-revoke")
	}
	return nil
}

func installedEdgeSourceCIDR(ctx context.Context, installationID string) (string, error) {
	ids, err := dockerLines(ctx, "container", "ls", "--quiet",
		"--filter", "label=com.xiak.matrix.managed=true",
		"--filter", "label=com.xiak.matrix.installation="+installationID,
		"--filter", "label=com.xiak.matrix.role=apisix")
	if err != nil || len(ids) != 1 {
		return "", errors.New("installed edge is unavailable")
	}
	inspections, err := inspectContainers(ctx, ids)
	if err != nil || len(inspections) != 1 {
		return "", errors.New("installed edge inspection failed")
	}
	var gateways []netip.Addr
	for _, network := range inspections[0].NetworkSettings.Networks {
		address, parseErr := netip.ParseAddr(network.Gateway)
		if parseErr == nil && address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() {
			gateways = append(gateways, address.Unmap())
		}
	}
	if len(gateways) != 1 {
		return "", errors.New("installed edge source is ambiguous")
	}
	return netip.PrefixFrom(gateways[0], gateways[0].BitLen()).String(), nil
}

func signAccessKeyRequest(
	created iamv1.CreateAccessKeyResponse,
	installationID, origin, target string,
) (iamv1.Secret, error) {
	if iamv1.ValidateCreateAccessKeyResponse(created) != nil {
		return iamv1.Secret{}, errors.New("access key creation result is invalid")
	}
	return signAccessKeyMaterial(created.Key, created.Secret, installationID, origin, target)
}

func signAccessKeyMaterial(
	key iamv1.AccessKey,
	secretValue iamv1.Secret,
	installationID, origin, target string,
) (iamv1.Secret, error) {
	if iamv1.ValidateAccessKey(key) != nil || key.Status != iamv1.AccessKeyEnabled || !secretValue.Present() {
		return iamv1.Secret{}, errors.New("access key material is invalid")
	}
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || origin != parsed.Scheme+"://"+parsed.Host {
		return iamv1.Secret{}, errors.New("signed request origin is invalid")
	}
	escapedPath, rawQuery, hasQuery := strings.Cut(target, "?")
	if escapedPath == "" || hasQuery && rawQuery == "" {
		return iamv1.Secret{}, errors.New("signed request target is invalid")
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		clear(nonceBytes)
		return iamv1.Secret{}, errors.New("signed request nonce failed")
	}
	nonce, err := iamv1.NewSecret(base64.RawURLEncoding.EncodeToString(nonceBytes))
	clear(nonceBytes)
	if err != nil {
		return iamv1.Secret{}, errors.New("signed request nonce is invalid")
	}
	empty := sha256.Sum256(nil)
	parameters := iamv1.AccessKeySignatureParameters{
		AccessKeyID: key.ID, InstallationID: installationID, Audience: iamv1.ProductPaaS,
		SignedAt: time.Now().UTC().Unix(), Nonce: nonce,
	}
	httpRequest := iamv1.AccessKeyHTTPRequest{
		Method: http.MethodGet, Scheme: parsed.Scheme, Authority: parsed.Host,
		EscapedPath: escapedPath, RawQuery: rawQuery,
		BodyDigest: "sha256:" + hex.EncodeToString(empty[:]),
	}
	canonical, err := iamv1.AccessKeySigningBytes(parameters, httpRequest)
	if err != nil {
		return iamv1.Secret{}, errors.New("signed request canonicalization failed")
	}
	defer clear(canonical)
	secret := secretValue.CopyBytes()
	defer clear(secret)
	const prefix = "mak1."
	if !bytes.HasPrefix(secret, []byte(prefix)) {
		return iamv1.Secret{}, errors.New("access key secret format is invalid")
	}
	material, err := base64.RawURLEncoding.DecodeString(string(secret[len(prefix):]))
	if err != nil || len(material) != 32 {
		clear(material)
		return iamv1.Secret{}, errors.New("access key secret material is invalid")
	}
	defer clear(material)
	mac := hmac.New(sha256.New, material)
	_, _ = mac.Write(canonical)
	signatureBytes := mac.Sum(nil)
	defer clear(signatureBytes)
	signature, err := iamv1.NewSecret(base64.RawURLEncoding.EncodeToString(signatureBytes))
	if err != nil {
		return iamv1.Secret{}, errors.New("access key signature is invalid")
	}
	return iamv1.EncodeAccessKeyAuthorization(parameters, signature)
}

func forgedEdgeHeaders(authorization string) map[string]string {
	return map[string]string{
		"Authorization":                    authorization,
		"Forwarded":                        "for=198.51.100.250;proto=https;host=attacker.invalid",
		"X-Forwarded-For":                  "198.51.100.250",
		"X-Real-IP":                        "198.51.100.250",
		"X-Matrix-External-Origin":         "https://attacker.invalid:443",
		"X-Matrix-External-Request-Target": "/api/audit/v1/records:query",
		"X-Matrix-External-Source-IP":      "198.51.100.250",
		"X-Matrix-Edge-Assertion":          strings.Repeat("f", 64),
		"X-Matrix-Subject-Credential":      "forged-user-carrier",
	}
}

func (value *gate) persistTenantRetention() error {
	if value.retainedIAM == nil ||
		iamv1.ValidateNotificationContact(value.retainedIAM.AdministratorContact) != nil ||
		value.retainedIAM.AdministratorContact.State != "VERIFIED" || !validMFARetention(value.retainedIAM.MFA) ||
		!validPreBackupPolicyAttachmentChanges(value.retainedIAM.PolicyChanges) ||
		iamv1.ValidateAccessAnalyzer(value.retainedIAM.AccessAnalyzer) != nil ||
		!validRetainedPrimarySessions(value.retainedIAM.Tenants) ||
		!validDelegatedAuthorityFixtures(value.retainedIAM.Tenants) {
		return fail("tenant-retention-contact")
	}
	encoded, err := json.Marshal(value.retainedIAM)
	if err != nil || len(encoded) > 64*1024 {
		return fail("tenant-retention-fixture-encoding")
	}
	defer clear(encoded)
	file, err := os.OpenFile(value.config.root+"-iam-retention.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fail("tenant-retention-fixture-create")
	}
	_, writeErr := file.Write(encoded)
	syncErr, closeErr := file.Sync(), file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return fail("tenant-retention-fixture-write")
	}
	return nil
}

func (value *gate) readTenantRetention(installationID string) error {
	path := value.config.root + "-iam-retention.json"
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 64*1024 {
		return fail("tenant-retention-fixture-permissions")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return fail("tenant-retention-fixture-read")
	}
	defer clear(content)
	var retained iamRetention
	if decodeOne(content, &retained) != nil || retained.InstallationID != installationID || len(retained.Tenants) != 2 || len(retained.AdministratorPassword) == 0 ||
		iamv1.ValidateNotificationContact(retained.AdministratorContact) != nil || retained.AdministratorContact.State != "VERIFIED" ||
		!validMFARetention(retained.MFA) || !validPreBackupPolicyAttachmentChanges(retained.PolicyChanges) ||
		iamv1.ValidateAccessAnalyzer(retained.AccessAnalyzer) != nil || !validRetainedPrimarySessions(retained.Tenants) ||
		!validDelegatedAuthorityFixtures(retained.Tenants) {
		return fail("tenant-retention-fixture-identity")
	}
	value.retainedIAM = &retained
	value.edge.addForbidden(retained.AdministratorPassword, retained.MFA.Password, retained.MFA.Seed, retained.MFA.Credential)
	for _, tenant := range retained.Tenants {
		value.edge.addForbidden(tenant.InitialPassword, tenant.PrimaryPassword, tenant.ChildPassword, tenant.RecoveryPassword,
			tenant.FinalPrimaryPassword, tenant.OldChildCredential, tenant.OldPrimaryCredential, tenant.PreviousPrimaryPassword,
			tenant.TemporaryPrimaryCredential, tenant.TemporaryChildCredential, tenant.RetainedPrimaryCredential)
		if tenant.DelegatedAuthority != nil {
			value.edge.addForbidden(tenant.DelegatedAuthority.PreRecoveryCredential)
		}
		if tenant.AccessKey != nil {
			value.edge.addForbidden(tenant.AccessKey.Secret)
		}
	}
	return nil
}

func validRetainedPrimarySessions(tenants []tenantRetention) bool {
	if len(tenants) != 2 {
		return false
	}
	for index := range tenants {
		if len(tenants[index].RetainedPrimaryCredential) == 0 || tenants[index].RetainedPrimarySessionID == "" {
			return false
		}
	}
	return true
}

func validDelegatedAuthorityFixtures(tenants []tenantRetention) bool {
	if len(tenants) != 2 || tenants[0].DelegatedAuthority == nil || tenants[1].DelegatedAuthority != nil {
		return false
	}
	first := tenants[0]
	return first.AccessKey != nil && tenants[1].AccessKey == nil &&
		validDelegatedAuthorityRetention(*first.DelegatedAuthority, first.Account.ID, first.Child.ID,
			first.Account.RootIdentity.PrincipalID) &&
		validAccessKeyRetention(*first.AccessKey, first.Account.ID, first.Child.ID,
			first.Account.RootIdentity.PrincipalID)
}

func validAccessKeyRetention(
	retained accessKeyRetention,
	account iamv1.AccountID,
	user, custodian iamv1.PrincipalID,
) bool {
	secret, err := iamv1.NewSecret(string(retained.Secret))
	grant := retained.CustodianGrant
	return err == nil && secret.Present() && iamv1.ValidateAccessKey(retained.Key) == nil &&
		retained.Key.AccountID == account && retained.Key.UserID == user &&
		retained.Key.Status == iamv1.AccessKeyEnabled &&
		retained.Key.CredentialState == iamv1.AccessKeyCredentialCurrent &&
		slices.Equal(retained.Key.NetworkRestrictions.AllowedSourceCIDRs, []string{"0.0.0.0/0"}) &&
		iamv1.ValidatePolicyAttachment(grant) == nil && grant.RevokedAt == nil &&
		grant.AccountID == account && grant.Target.Kind == iamv1.PolicyTargetUser &&
		grant.Target.ID == string(custodian) && grant.Scope == iamv1.AuthorityScopeTenant
}

func (value *gate) assertTenantRetention(
	ctx context.Context,
	requireContact bool,
	authenticationRecovered bool,
	checkpoint string,
) error {
	operator, err := value.edge.login(ctx, value.retainedIAM.AdministratorPassword, "phase1-retained-operator")
	if err != nil {
		return fail("tenant-retained-operator-login")
	}
	defer clear(operator)
	value.edge.addForbidden(operator)
	defer func() { _ = value.edge.logout(ctx, operator) }()
	if requireContact {
		if iamv1.ValidateNotificationContact(value.retainedIAM.AdministratorContact) != nil ||
			value.retainedIAM.AdministratorContact.State != "VERIFIED" {
			return fail("tenant-retained-notification-contact")
		}
		contact, err := value.edge.notificationContact(ctx, operator)
		if err != nil || !sameNotificationContact(contact, value.retainedIAM.AdministratorContact) {
			return fail("tenant-retained-notification-contact")
		}
		if err := value.assertMFARetention(ctx, authenticationRecovered); err != nil {
			return err
		}
		if err := value.assertAccessAnalyzer(ctx, operator, value.retainedIAM.AccessAnalyzer, ""); err != nil {
			return err
		}
	}
	if err := value.assertPlatformAuditRetention(ctx, operator); err != nil {
		return err
	}
	if !authenticationRecovered {
		if err := value.touchActiveRetainedPrimarySessions(ctx, "checkpoint-"+checkpoint); err != nil {
			return err
		}
	}
	for index := range value.retainedIAM.Tenants {
		tenant := &value.retainedIAM.Tenants[index]
		id := tenant.Account.ID
		var access iamv1.AccountAccess
		if _, err := value.edge.get(ctx, "/api/iam/v1/accounts/"+string(id), operator, &access); err != nil ||
			iamv1.ValidateAccountAccess(access) != nil || access.Account.RootIdentity.PrincipalID != tenant.Account.RootIdentity.PrincipalID ||
			access.Account.RootIdentity.LoginName != tenant.Account.RootIdentity.LoginName || access.Account.Status != tenant.Account.Status ||
			access.Account.ResourceVersion != tenant.Account.ResourceVersion {
			return fail("tenant-retained-original-account")
		}
		account := access.Account
		for _, credential := range [][]byte{tenant.OldChildCredential, tenant.OldPrimaryCredential, tenant.TemporaryPrimaryCredential, tenant.TemporaryChildCredential} {
			response, err := value.edge.json(ctx, http.MethodGet, "/api/iam/v1/auth/me", credential, nil, nil, http.StatusUnauthorized)
			clear(response.body)
			if err != nil {
				return fail("tenant-revoked-session-denial")
			}
		}
		for _, login := range []loginWire{
			{LoginName: account.RootIdentity.LoginName, Password: string(tenant.InitialPassword), RequestID: "phase1-retained-old-primary-password"},
			{LoginName: account.RootIdentity.LoginName, Password: string(tenant.PreviousPrimaryPassword), RequestID: "phase1-retained-previous-primary-password"},
			{LoginName: "developer@" + string(id), Password: string(tenant.InitialPassword), RequestID: "phase1-retained-old-child-password"},
			{LoginName: "developer@" + string(value.retainedIAM.Tenants[1-index].Account.ID), Password: string(tenant.ChildPassword), RequestID: "phase1-retained-wrong-realm"},
		} {
			response, err := value.edge.json(ctx, http.MethodPost, "/api/iam/v1/auth/login", nil, login, nil, http.StatusUnauthorized)
			clear(response.body)
			if err != nil {
				return fail("tenant-old-password-or-wrong-realm-admitted")
			}
		}
		if index == 1 {
			response, err := value.edge.json(ctx, http.MethodGet, "/api/iam/v1/auth/me", tenant.RetainedPrimaryCredential, nil, nil, http.StatusUnauthorized)
			clear(response.body)
			if err != nil {
				return fail("tenant-pause-revived-retained-password-session")
			}
			for _, password := range [][]byte{tenant.PrimaryPassword, tenant.RecoveryPassword} {
				response, err := value.edge.json(ctx, http.MethodPost, "/api/iam/v1/auth/login", nil,
					loginWire{LoginName: account.RootIdentity.LoginName, Password: string(password), RequestID: "phase1-retained-paused-primary"}, nil, http.StatusUnauthorized)
				clear(response.body)
				if err != nil {
					return fail("tenant-pause-resurrected-access")
				}
			}
			continue
		}
		if authenticationRecovered {
			response, err := value.edge.json(
				ctx, http.MethodGet, "/api/iam/v1/auth/me", tenant.RetainedPrimaryCredential,
				nil, nil, http.StatusUnauthorized,
			)
			clear(response.body)
			if err != nil {
				return fail("tenant-valid-password-session-survived-recovery")
			}
		} else {
			var retainedIdentity iamv1.CurrentIdentity
			if _, err := value.edge.get(ctx, "/api/iam/v1/auth/me", tenant.RetainedPrimaryCredential, &retainedIdentity); err != nil ||
				iamv1.ValidateCurrentIdentity(retainedIdentity) != nil || retainedIdentity.User.ID != account.RootIdentity.PrincipalID ||
				retainedIdentity.User.AccountID != id || retainedIdentity.User.MustChangePassword ||
				!slices.ContainsFunc(retainedIdentity.PolicySources, accountAdministratorPolicySource) || slices.ContainsFunc(retainedIdentity.PolicySources, installationPolicySource) {
				return fail("tenant-valid-password-session-not-retained")
			}
		}
		primary, err := value.edge.loginNamed(ctx, account.RootIdentity.LoginName, tenant.PrimaryPassword, id, account.RootIdentity.PrincipalID, "phase1-retained-primary")
		if err != nil || primary.MustChangePassword {
			return fail("tenant-retained-primary-password")
		}
		bearer := primary.Credential.CopyBytes()
		defer clear(bearer)
		value.edge.addForbidden(bearer)
		var identity iamv1.CurrentIdentity
		if _, err := value.edge.get(ctx, "/api/iam/v1/auth/me", bearer, &identity); err != nil || iamv1.ValidateCurrentIdentity(identity) != nil ||
			identity.User.ID != account.RootIdentity.PrincipalID || !slices.ContainsFunc(identity.PolicySources, accountAdministratorPolicySource) ||
			slices.ContainsFunc(identity.PolicySources, installationPolicySource) || hasAvailableIAMCapability(identity, iamv1.ActionIAMAccountCreate, iamv1.ResourceAccount, "accounts") {
			return fail("tenant-primary-became-platform-operator")
		}
		if index == 0 {
			if err := value.assertPolicyAttachmentChanges(ctx, bearer); err != nil {
				return err
			}
		}
		if err := value.assertTenantResources(ctx, tenant, bearer, false); err != nil {
			return err
		}
		if tenant.AccessKey != nil {
			var err error
			if authenticationRecovered {
				err = value.assertRecoveredAccessKeyFenced(ctx, tenant, value.retainedIAM.InstallationID, bearer)
			} else {
				err = value.assertRetainedAccessKey(ctx, tenant, value.retainedIAM.InstallationID)
			}
			if err != nil {
				return err
			}
		}
		var members iamv1.UserList
		if _, err := value.edge.get(ctx, "/api/iam/v1/users", bearer, &members); err != nil || iamv1.ValidateUserList(members) != nil {
			return fail("tenant-retained-member-list")
		}
		found := false
		for _, member := range members.Items {
			if member.User.ID != tenant.Child.ID {
				continue
			}
			found = member.User.Status == iamv1.PrincipalActive && !member.User.MustChangePassword
			if len(member.PolicyAttachments) != 0 {
				return fail("tenant-revoked-role-resurrected")
			}
		}
		if !found {
			return fail("tenant-retained-child-identity")
		}
		child, err := value.edge.loginNamed(ctx, "developer@"+string(id), tenant.ChildPassword, id, tenant.Child.ID, "phase1-retained-child")
		if err != nil || child.MustChangePassword {
			return fail("tenant-retained-child-password")
		}
		childBearer := child.Credential.CopyBytes()
		value.edge.addForbidden(childBearer)
		var requestErr error
		if tenant.DelegatedAuthority == nil {
			var response httpResult
			response, requestErr = value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications/"+string(tenantApplicationID), childBearer, nil, nil, http.StatusForbidden)
			clear(response.body)
		} else {
			requestErr = value.assertDelegatedAuthorityRetention(ctx, tenant, bearer, childBearer, authenticationRecovered, checkpoint)
		}
		logoutErr := value.edge.logout(ctx, childBearer)
		clear(childBearer)
		if requestErr != nil {
			return requestErr
		}
		if logoutErr != nil {
			return fail("tenant-delegated-member-logout")
		}
		other := value.retainedIAM.Tenants[1-index]
		for _, path := range []string{"/api/paas/v1/operations/" + string(other.Operations[0].ID), "/api/managed-services/v1/quota-entitlements/" + other.Quota.ID} {
			response, err := value.edge.json(ctx, http.MethodGet, path, bearer, nil, map[string]string{"X-Tenant-ID": string(other.Account.ID)}, http.StatusNotFound)
			clear(response.body)
			if err != nil {
				return fail("tenant-retained-foreign-resource")
			}
		}
		if err := value.edge.logout(ctx, bearer); err != nil {
			return fail("tenant-retained-primary-logout")
		}
	}
	return nil
}

func (value *gate) touchActiveRetainedPrimarySessions(ctx context.Context, label string) error {
	if value.retainedIAM == nil || len(value.retainedIAM.Tenants) != 2 || label == "" ||
		!validRetainedPrimarySessions(value.retainedIAM.Tenants) {
		return fail("tenant-session-activity-fixture")
	}
	touched := 0
	for index := range value.retainedIAM.Tenants {
		tenant := &value.retainedIAM.Tenants[index]
		if tenant.Account.Status != iamv1.AccountActive {
			continue
		}
		// Product reads deliberately do not renew IAM idle expiry. Around each
		// potentially long foreground product or release operation, this fixture
		// records an explicit interaction by the exact possessed Session. It is
		// not a timer-driven keepalive and cannot revive an already idle Session.
		if _, err := value.edge.touchCurrentSession(
			ctx, tenant.RetainedPrimaryCredential, tenant.Account.ID,
			tenant.Account.RootIdentity.PrincipalID, tenant.RetainedPrimarySessionID,
		); err != nil {
			return fail("tenant-session-activity-" + label)
		}
		touched++
	}
	if touched != 1 {
		return fail("tenant-session-activity-fixture")
	}
	return nil
}

func (value *gate) assertDelegatedAuthorityRetention(
	ctx context.Context,
	tenant *tenantRetention,
	primary, member []byte,
	authenticationRecovered bool,
	checkpoint string,
) error {
	if tenant == nil || tenant.DelegatedAuthority == nil || checkpoint == "" {
		return fail("delegated-authority-fixture")
	}
	want := tenant.DelegatedAuthority
	if !validDelegatedAuthorityRetention(*want, tenant.Account.ID, tenant.Child.ID, tenant.Account.RootIdentity.PrincipalID) {
		return fail("delegated-authority-fixture")
	}
	var group iamv1.GroupAccess
	if _, err := value.edge.get(ctx, "/api/iam/v1/groups/"+string(want.Group.ID), primary, &group); err != nil ||
		iamv1.ValidateGroupAccess(group) != nil || !equalJSON(group.Group, want.Group) || len(group.PolicyAttachments) != 1 ||
		!equalJSON(group.PolicyAttachments[0], want.GroupAttachment) {
		return fail("delegated-group-retention")
	}
	groupAttachmentRequest := iamv1.CreatePolicyAttachmentRequest{
		Target:   iamv1.PolicyAttachmentTarget{Kind: iamv1.PolicyTargetGroup, ID: string(want.Group.ID)},
		PolicyID: iamv1.SystemPolicyPaaSDeveloper, PolicyResourceVersion: 1, RequestID: delegatedGroupAttachmentRequestID,
	}
	groupAttachmentChange, err := value.edge.policyAttachmentChange(ctx, primary, groupAttachmentRequest.RequestID)
	if err != nil || !policyAttachmentCreateChangeMatches(groupAttachmentChange,
		tenant.Account.RootIdentity.PrincipalID, want.GroupAttachment, groupAttachmentRequest) ||
		!equalJSON(groupAttachmentChange, want.GroupAttachmentChange) {
		return fail("delegated-group-policy-receipt-retention")
	}
	var memberships iamv1.GroupMembershipList
	if _, err := value.edge.get(ctx, "/api/iam/v1/groups/"+string(want.Group.ID)+"/memberships", primary, &memberships); err != nil ||
		iamv1.ValidateGroupMembershipList(memberships) != nil || len(memberships.Items) != 1 ||
		!equalJSON(memberships.Items[0].Membership, want.Membership) {
		return fail("delegated-membership-retention")
	}
	var memberIdentity iamv1.CurrentIdentity
	if _, err := value.edge.get(ctx, "/api/iam/v1/auth/me", member, &memberIdentity); err != nil ||
		iamv1.ValidateCurrentIdentity(memberIdentity) != nil || len(memberIdentity.PolicySources) != 1 {
		return fail("delegated-group-source")
	}
	source := memberIdentity.PolicySources[0]
	if source.Kind != iamv1.PolicyGrantGroup || source.Membership == nil ||
		!equalJSON(source.Attachment, want.GroupAttachment) || !equalJSON(*source.Membership, want.Membership) {
		return fail("delegated-group-source")
	}
	var application paasv1.Application
	if _, err := value.edge.get(ctx, "/api/paas/v1/applications/"+string(tenantApplicationID), member, &application); err != nil ||
		paasv1.ValidateApplication(application) != nil || application.Metadata.Scope.TenantID != paasv1.TenantID(tenant.Account.ID) {
		return fail("delegated-group-business-access")
	}
	var role iamv1.RoleAccess
	if _, err := value.edge.get(ctx, "/api/iam/v1/roles/"+string(want.Role.ID), primary, &role); err != nil ||
		iamv1.ValidateRoleAccess(role) != nil || !equalJSON(role.Role, want.Role) || !equalJSON(role.TrustVersion, want.TrustVersion) ||
		len(role.PolicyAttachments) != 1 || !equalJSON(role.PolicyAttachments[0], want.RoleAttachment) {
		return fail("delegated-role-retention")
	}
	var boundary iamv1.RolePermissionBoundary
	if _, err := value.edge.get(ctx, "/api/iam/v1/roles/"+string(want.Role.ID)+"/permission-boundary", primary, &boundary); err != nil ||
		iamv1.ValidateRolePermissionBoundary(boundary) != nil || !equalJSON(boundary, want.RoleBoundary) {
		return fail("delegated-role-boundary-retention")
	}
	var receipt iamv1.RoleSessionAccess
	if _, err := value.edge.get(ctx, "/api/iam/v1/roles/"+string(want.Role.ID)+"/sessions/"+string(want.PreRecoverySession.ID), primary, &receipt); err != nil ||
		!retainedRoleSessionReceipt(receipt, want.PreRecoverySession, authenticationRecovered) {
		return fail("delegated-role-session-receipt")
	}
	if authenticationRecovered {
		response, err := value.edge.json(ctx, http.MethodGet, "/api/iam/v1/auth/role-session", want.PreRecoveryCredential, nil, nil, http.StatusUnauthorized)
		clear(response.body)
		if err != nil {
			return fail("delegated-role-session-revived")
		}
		response, err = value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications/"+string(tenantApplicationID), want.PreRecoveryCredential, nil, nil, http.StatusUnauthorized)
		clear(response.body)
		if err != nil {
			return fail("delegated-role-business-revived")
		}
		var issued iamv1.AssumeRoleResponse
		if err := value.edge.mutateIAM(ctx, "/roles/"+string(want.Role.ID)+":assume", primary,
			iamv1.AssumeRoleRequest{ResourceVersion: want.RoleBoundary.ResourceVersion, RequestID: "phase1-role-after-" + checkpoint},
			&issued, http.StatusOK); err != nil || iamv1.ValidateAssumeRoleResponse(issued) != nil || issued.Outcome != "APPLIED" ||
			issued.Session.SourceUserID != tenant.Account.RootIdentity.PrincipalID {
			return fail("delegated-role-reissue")
		}
		credential := issued.Credential.CopyBytes()
		defer clear(credential)
		value.edge.addForbidden(credential)
		return value.assertRoleCredential(ctx, tenant, primary, credential, issued.Session, checkpoint)
	}
	return value.assertRoleCredential(ctx, tenant, primary, want.PreRecoveryCredential, want.PreRecoverySession, checkpoint)
}

func (value *gate) assertRoleCredential(
	ctx context.Context,
	tenant *tenantRetention,
	primary, credential []byte,
	session iamv1.RoleSession,
	checkpoint string,
) error {
	want := tenant.DelegatedAuthority
	var current iamv1.CurrentRoleIdentity
	if _, err := value.edge.get(ctx, "/api/iam/v1/auth/role-session", credential, &current); err != nil ||
		iamv1.ValidateCurrentRoleIdentity(current) != nil || !equalJSON(current.Session, session) ||
		current.Role.ID != want.Role.ID || current.SourceUser.ID != tenant.Account.RootIdentity.PrincipalID {
		return fail("delegated-role-current-identity")
	}
	var application paasv1.Application
	if _, err := value.edge.get(ctx, "/api/paas/v1/applications/"+string(tenantApplicationID), credential, &application); err != nil ||
		paasv1.ValidateApplication(application) != nil || application.Metadata.Scope.TenantID != paasv1.TenantID(tenant.Account.ID) {
		return fail("delegated-role-read")
	}
	deniedID := paasv1.ResourceID("phase1-role-denied-" + checkpoint)
	response, err := value.edge.json(ctx, http.MethodPost, "/api/paas/v1/applications", credential,
		paasv1.CreateApplicationRequest{ID: deniedID, Name: "Role boundary denial"},
		map[string]string{"Idempotency-Key": string(deniedID)}, http.StatusForbidden)
	clear(response.body)
	if err != nil {
		return fail("delegated-role-boundary-denial")
	}
	response, err = value.edge.json(ctx, http.MethodGet, "/api/paas/v1/applications/"+string(deniedID), primary, nil, nil, http.StatusNotFound)
	clear(response.body)
	if err != nil {
		return fail("delegated-role-denied-resource-created")
	}
	return nil
}

func (value *gate) assertPolicyAttachmentChanges(
	ctx context.Context,
	bearer []byte,
) error {
	changes := value.retainedIAM.PolicyChanges
	if !validPreBackupPolicyAttachmentChanges(changes) {
		return fail("policy-attachment-receipt-fixture")
	}
	for _, want := range []iamv1.PolicyAttachmentChange{changes.PreBackupCreate, changes.PreBackupRevoke} {
		observed, err := value.edge.policyAttachmentChange(ctx, bearer, want.RequestID)
		if err != nil || !equalJSON(observed, want) {
			return fail("policy-attachment-receipt-retention")
		}
	}
	return nil
}

func sameNotificationContact(left, right iamv1.NotificationContact) bool {
	if iamv1.ValidateNotificationContact(left) != nil || iamv1.ValidateNotificationContact(right) != nil ||
		left.APIVersion != right.APIVersion || left.Kind != right.Kind || left.AccountID != right.AccountID ||
		left.UserID != right.UserID || left.State != right.State || left.ResourceVersion != right.ResourceVersion ||
		left.Email != right.Email || left.PendingVerificationID != right.PendingVerificationID ||
		(left.VerifiedAt == nil) != (right.VerifiedAt == nil) {
		return false
	}
	return left.VerifiedAt == nil || left.VerifiedAt.Equal(*right.VerifiedAt)
}

func (value *gate) assertTenantResources(ctx context.Context, tenant *tenantRetention, bearer []byte, capture bool) error {
	id := string(tenant.Account.ID)
	var application paasv1.Application
	if _, err := value.edge.get(ctx, "/api/paas/v1/applications/"+string(tenantApplicationID), bearer, &application); err != nil ||
		paasv1.ValidateApplication(application) != nil || application.Metadata.Name != id || string(application.Metadata.Scope.TenantID) != id {
		return fail("tenant-retained-application")
	}
	var revision paasv1.ConfigurationRevision
	wantValues := map[string]string{"TENANT_SETTING": id + "-private-value"}
	if _, err := value.edge.get(ctx, "/api/paas/v1/configuration-revisions/"+string(tenantConfigurationRev), bearer, &revision); err != nil ||
		paasv1.ValidateConfigurationRevision(revision) != nil || string(revision.Metadata.Scope.TenantID) != id ||
		revision.Spec.Values["TENANT_SETTING"] != wantValues["TENANT_SETTING"] || revision.Spec.ContentDigest != paasv1.ConfigurationValuesDigest(wantValues) {
		return fail("tenant-retained-configuration-value")
	}
	for _, before := range tenant.Operations {
		var after paasv1.Operation
		if _, err := value.edge.get(ctx, "/api/paas/v1/operations/"+string(before.ID), bearer, &after); err != nil ||
			paasv1.ValidateOperation(after) != nil || after.ID != before.ID || after.Action != before.Action || after.Target != before.Target ||
			after.Scope != before.Scope || after.RequestedBy != before.RequestedBy || after.State != paasv1.OperationSucceeded {
			return fail("tenant-retained-operation-ownership")
		}
	}
	var quota managedservicev1.QuotaEntitlement
	if _, err := value.edge.get(ctx, "/api/managed-services/v1/quota-entitlements/"+tenant.Quota.ID, bearer, &quota); err != nil || quota != tenant.Quota {
		return fail("tenant-retained-quota")
	}
	poll, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	lastFailure := fail("tenant-audit-outbox-delivery")
	for poll.Err() == nil {
		records, err := value.edge.allAuditRecords(poll, bearer, tenant.Account.ID, "")
		if err != nil {
			if poll.Err() != nil {
				break
			}
			lastFailure = fail("tenant-" + auditFailureCategory(err))
			if !retryableAuditFailure(err) {
				return lastFailure
			}
		} else {
			lastFailure = fail("tenant-audit-outbox-delivery")
			complete := true
			for _, operation := range tenant.Operations {
				matches := 0
				for _, record := range records {
					if record.Event.OperationID != auditv1.OperationID(operation.ID) {
						continue
					}
					if string(record.Event.TenantID) != id || record.Event.Actor.ID != auditv1.ActorID(tenant.Child.ID) ||
						record.Event.Target.ID != string(operation.Target.ID) || record.Event.IAMDecisionID == "" {
						return fail("tenant-audit-ownership")
					}
					matches++
				}
				if matches > 1 {
					return fail("tenant-audit-replayed-as-new-fact")
				}
				complete = complete && matches == 1
			}
			if complete {
				if !scanAuditForConfigurationValues(records, wantValues["TENANT_SETTING"]) {
					return fail("tenant-audit-configuration-leak")
				}
				if capture {
					tenant.AuditHashes = auditRecordHashes(records)
				} else if !containsAuditHistory(records, tenant.AuditHashes) {
					return fail("tenant-audit-history-lost")
				}
				if _, err := value.edge.verifyAuditChain(poll, bearer, tenant.Account.ID, ""); err != nil {
					return fail("tenant-audit-chain-retained")
				}
				return nil
			}
		}
		if !waitPoll(poll, 200*time.Millisecond) {
			break
		}
	}
	return lastFailure
}

func (value *gate) writePostUpgradeTenantResource(ctx context.Context) (paasv1.Operation, error) {
	tenant := value.retainedIAM.Tenants[0]
	login, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.PrimaryPassword,
		tenant.Account.ID, tenant.Account.RootIdentity.PrincipalID, "phase1-post-upgrade-primary")
	if err != nil {
		return paasv1.Operation{}, fail("post-upgrade-tenant-login")
	}
	bearer := login.Credential.CopyBytes()
	defer clear(bearer)
	defer func() { _ = value.edge.logout(ctx, bearer) }()
	operation, err := value.edge.createResource(ctx, "/api/paas/v1/applications", "phase1-after-upgrade", bearer,
		paasv1.CreateApplicationRequest{ID: postUpgradeApplicationID, Name: string(postUpgradeApplicationID)},
		paasv1.OperationCreateApplication, paasv1.ResourceRef{Kind: "Application", ID: postUpgradeApplicationID})
	if err != nil || string(operation.Scope.TenantID) != string(tenant.Account.ID) {
		return paasv1.Operation{}, fail("post-upgrade-tenant-resource")
	}
	return operation, nil
}

func (value *gate) assertPostUpgradeTenantResource(ctx context.Context, operation paasv1.Operation, retained bool) error {
	tenant := value.retainedIAM.Tenants[0]
	login, err := value.edge.loginNamed(ctx, tenant.Account.RootIdentity.LoginName, tenant.PrimaryPassword,
		tenant.Account.ID, tenant.Account.RootIdentity.PrincipalID, "phase1-post-upgrade-read")
	if err != nil {
		return fail("post-upgrade-tenant-read-login")
	}
	bearer := login.Credential.CopyBytes()
	defer clear(bearer)
	defer func() { _ = value.edge.logout(ctx, bearer) }()
	status := http.StatusNotFound
	if retained {
		status = http.StatusOK
	}
	for _, path := range []string{"/api/paas/v1/applications/" + string(postUpgradeApplicationID), "/api/paas/v1/operations/" + string(operation.ID)} {
		response, err := value.edge.json(ctx, http.MethodGet, path, bearer, nil, nil, status)
		clear(response.body)
		if err != nil {
			return fail("rollback-retained-new-data-or-recovery-snapshot")
		}
	}
	return nil
}

func (value *gate) restorePausedTenant(ctx context.Context) error {
	operator, err := value.edge.login(ctx, value.retainedIAM.AdministratorPassword, "phase1-restore-operator")
	if err != nil {
		return fail("restore-tenant-operator")
	}
	defer clear(operator)
	defer func() { _ = value.edge.logout(ctx, operator) }()
	tenant := &value.retainedIAM.Tenants[1]
	id := tenant.Account.ID
	var access iamv1.AccountAccess
	if _, err := value.edge.get(ctx, "/api/iam/v1/accounts/"+string(id), operator, &access); err != nil || iamv1.ValidateAccountAccess(access) != nil {
		return fail("restore-tenant-read")
	}
	account := access.Account
	if err := value.edge.mutateIAM(ctx, "/accounts/"+string(id)+":set-status", operator,
		iamv1.SetAccountStatusRequest{Status: iamv1.AccountActive, ResourceVersion: account.ResourceVersion, RequestID: "phase1-explicit-tenant-resume"},
		&account, http.StatusOK); err != nil || account.RootIdentity.PrincipalID != tenant.Account.RootIdentity.PrincipalID {
		return fail("restore-original-tenant")
	}
	for _, password := range [][]byte{tenant.InitialPassword, tenant.PrimaryPassword} {
		response, err := value.edge.json(ctx, http.MethodPost, "/api/iam/v1/auth/login", nil,
			loginWire{LoginName: account.RootIdentity.LoginName, Password: string(password), RequestID: "phase1-recovered-old-password"}, nil, http.StatusUnauthorized)
		clear(response.body)
		if err != nil {
			return fail("recovery-restored-old-primary-password")
		}
	}
	primary, err := value.edge.loginNamed(ctx, account.RootIdentity.LoginName, tenant.RecoveryPassword, id, account.RootIdentity.PrincipalID, "phase1-recovered-primary-login")
	if err != nil || !primary.MustChangePassword {
		return fail("recovered-primary-required-password-change")
	}
	bearer := primary.Credential.CopyBytes()
	defer clear(bearer)
	defer func() { _ = value.edge.logout(ctx, bearer) }()
	value.edge.addForbidden(bearer)
	if err := value.edge.changePassword(ctx, bearer, tenant.RecoveryPassword, tenant.FinalPrimaryPassword, false, nil); err != nil {
		return fail("recovered-primary-password")
	}
	var identity iamv1.CurrentIdentity
	if _, err := value.edge.get(ctx, "/api/iam/v1/auth/me", bearer, &identity); err != nil || iamv1.ValidateCurrentIdentity(identity) != nil ||
		identity.User.ID != account.RootIdentity.PrincipalID || identity.User.MustChangePassword ||
		!slices.ContainsFunc(identity.PolicySources, accountAdministratorPolicySource) || slices.ContainsFunc(identity.PolicySources, installationPolicySource) || hasAvailableIAMCapability(identity, iamv1.ActionIAMAccountCreate, iamv1.ResourceAccount, "accounts") {
		return fail("recovered-primary-scope")
	}
	var principals iamv1.UserList
	if _, err := value.edge.get(ctx, "/api/iam/v1/users", bearer, &principals); err != nil || iamv1.ValidateUserList(principals) != nil {
		return fail("recovered-member-list")
	}
	var disabled iamv1.User
	for _, member := range principals.Items {
		if member.User.ID == tenant.Child.ID {
			disabled = member.User
		}
	}
	if disabled.Status != iamv1.PrincipalDisabled || disabled.MustChangePassword {
		return fail("recovered-member-disabled-state")
	}
	var enabled iamv1.User
	if err := value.edge.mutateIAM(ctx, "/users/"+string(disabled.ID)+":set-status", bearer,
		iamv1.SetUserStatusRequest{Status: iamv1.PrincipalActive, ResourceVersion: disabled.ResourceVersion, RequestID: "phase1-explicit-child-resume"},
		&enabled, http.StatusOK); err != nil || enabled.ID != tenant.Child.ID || enabled.AccountID != id {
		return fail("recovered-member-resume")
	}
	response, err := value.edge.json(ctx, http.MethodGet, "/api/iam/v1/auth/me", tenant.OldChildCredential, nil, nil, http.StatusUnauthorized)
	clear(response.body)
	if err != nil {
		return fail("member-resume-revived-old-session")
	}
	child, err := value.edge.loginNamed(ctx, "developer@"+string(id), tenant.ChildPassword, id, tenant.Child.ID, "phase1-resumed-child-login")
	if err != nil || child.MustChangePassword {
		return fail("resumed-child-password")
	}
	childBearer := child.Credential.CopyBytes()
	defer clear(childBearer)
	defer func() { _ = value.edge.logout(ctx, childBearer) }()
	var application paasv1.Application
	if _, err := value.edge.get(ctx, "/api/paas/v1/applications/"+string(tenantApplicationID), childBearer, &application); err != nil ||
		string(application.Metadata.Scope.TenantID) != string(id) {
		return fail("resumed-child-authorized-resource")
	}
	if err := value.assertTenantResources(ctx, tenant, bearer, false); err != nil {
		return err
	}
	return value.assertPlatformAuditRetention(ctx, operator)
}

func (value *gate) assertPlatformAuditRetention(ctx context.Context, bearer []byte) error {
	alpha, beta := value.retainedIAM.Tenants[0], value.retainedIAM.Tenants[1]
	expected := map[string]struct {
		action auditv1.Action
		target auditv1.TargetReference
	}{
		"phase1-open-alpha":   {auditv1.ActionIAMAccountCreated, auditv1.TargetReference{Kind: auditv1.TargetAccount, ID: string(alpha.Account.ID)}},
		"phase1-open-beta":    {auditv1.ActionIAMAccountCreated, auditv1.TargetReference{Kind: auditv1.TargetAccount, ID: string(beta.Account.ID)}},
		"phase1-pause-tenant": {auditv1.ActionIAMAccountDisabled, auditv1.TargetReference{Kind: auditv1.TargetAccount, ID: string(beta.Account.ID)}},
		"phase1-recover-original-primary": {auditv1.ActionIAMAccountRootCredentialsRecovered, auditv1.TargetReference{
			Kind: auditv1.TargetUser, ID: string(beta.Account.RootIdentity.PrincipalID), TenantID: auditv1.TenantID(beta.Account.ID),
		}},
	}
	poll, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	lastFailure := fail("platform-lifecycle-outbox-delivery")
	for poll.Err() == nil {
		records, err := value.edge.allAuditRecords(poll, bearer, "", value.retainedIAM.InstallationID)
		if err != nil {
			if poll.Err() != nil {
				break
			}
			lastFailure = fail("platform-" + auditFailureCategory(err))
			if !retryableAuditFailure(err) {
				return lastFailure
			}
		} else {
			lastFailure = fail("platform-lifecycle-outbox-delivery")
			counts := make(map[string]int, len(expected))
			for _, record := range records {
				want, found := expected[record.Event.RequestID]
				if !found {
					continue
				}
				if record.Source != auditv1.SourceIAM || record.Event.Action != want.action || record.Event.Target != want.target ||
					record.Event.InstallationID != value.retainedIAM.InstallationID || record.Event.TenantID != "" ||
					record.Event.Actor.ID != "principal-admin" {
					return fail("platform-lifecycle-audit-identity")
				}
				counts[record.Event.RequestID]++
				if counts[record.Event.RequestID] != 1 {
					return fail("platform-lifecycle-audit-replay")
				}
			}
			if len(counts) == len(expected) {
				if value.retainedIAM.PlatformAuditHashes == nil {
					value.retainedIAM.PlatformAuditHashes = auditRecordHashes(records)
				} else if !containsAuditHistory(records, value.retainedIAM.PlatformAuditHashes) {
					return fail("platform-lifecycle-audit-history-lost")
				}
				if _, err := value.edge.verifyAuditChain(poll, bearer, "", value.retainedIAM.InstallationID); err != nil {
					return fail("platform-lifecycle-audit-chain")
				}
				return nil
			}
		}
		if !waitPoll(poll, 200*time.Millisecond) {
			break
		}
	}
	return lastFailure
}

func (value *gate) assertSignedProfile(ctx context.Context, manifest release.Manifest) error {
	profile := manifest.Database
	if profile != release.CurrentDatabaseProfile() {
		return fail("offline-release-profile")
	}
	for _, authority := range []struct {
		name    string
		version uint64
	}{
		{"iam", profile.Authorities.IAM}, {"audit", profile.Authorities.Audit}, {"paas", profile.Authorities.PaaS},
	} {
		response, err := value.edge.json(ctx, http.MethodGet, "/api/"+authority.name+"/ready", nil, nil, nil, http.StatusOK)
		if err != nil {
			return fail("offline-authority-readiness-" + authority.name)
		}
		var readiness struct {
			SchemaVersion uint64 `json:"schemaVersion"`
		}
		err = json.Unmarshal(response.body, &readiness)
		clear(response.body)
		if err != nil || readiness.SchemaVersion != authority.version {
			return fail("offline-authority-profile-" + authority.name)
		}
	}
	return nil
}

func (value *gate) assertFreshHost(ctx context.Context) error {
	if err := assertNoExternalRoute(); err != nil {
		return err
	}
	if _, err := os.Lstat(value.config.root); !errors.Is(err, os.ErrNotExist) {
		return fail("clean-installation-root")
	}
	if err := assertEmptyDocker(ctx); err != nil {
		return err
	}
	return nil
}

func (value *gate) pathLeakage() [][]byte {
	result := [][]byte{
		[]byte(value.config.root), []byte(value.config.releaseA), []byte(value.config.releaseB),
		[]byte(value.config.trustKey), []byte(value.config.securityMail), []byte(value.config.accessKeyBrowserDir),
	}
	if value.retainedIAM != nil {
		result = append(result, value.retainedIAM.AdministratorPassword, value.retainedIAM.MFA.Password,
			value.retainedIAM.MFA.Seed, value.retainedIAM.MFA.Credential,
			[]byte(value.retainedIAM.AdministratorContact.Email), []byte(value.retainedIAM.MFA.Contact.Email),
			[]byte(securityMailPreviousRecipient), []byte(securityMailCurrentRecipient))
		for _, tenant := range value.retainedIAM.Tenants {
			result = append(result, tenant.InitialPassword, tenant.PrimaryPassword, tenant.ChildPassword,
				tenant.RecoveryPassword, tenant.FinalPrimaryPassword, tenant.OldPrimaryCredential, tenant.OldChildCredential,
				tenant.PreviousPrimaryPassword, tenant.TemporaryPrimaryCredential, tenant.TemporaryChildCredential, tenant.RetainedPrimaryCredential,
				[]byte(string(tenant.Account.ID)+"-private-value"))
			if tenant.DelegatedAuthority != nil {
				result = append(result, tenant.DelegatedAuthority.PreRecoveryCredential)
			}
			if tenant.AccessKey != nil {
				result = append(result, tenant.AccessKey.Secret)
			}
		}
	}
	if value.edge != nil {
		result = append(result, value.edge.forbidden...)
	}
	return append(result, value.sensitive...)
}

func (value *gate) forbidden(values ...[]byte) [][]byte {
	result := value.pathLeakage()
	return append(result, values...)
}

func (value *gate) repeatedStatusAndVerify(
	ctx context.Context,
	inspector release.VerifiedBundle,
	manifest release.Manifest,
	releaseID, previousID string,
) error {
	before, err := readJournal(ctx, value.config.root)
	if err != nil {
		return fail("status-journal-before")
	}
	for index := 0; index < 2; index++ {
		result, err := runMX(ctx, inspector, "status", []string{"--root", value.config.root}, value.pathLeakage())
		if err != nil {
			return err
		}
		if result.ReleaseID != releaseID || result.PreviousID != previousID || result.Changed {
			return fail("repeated-status")
		}
	}
	after, err := readJournal(ctx, value.config.root)
	if err != nil || !journalsEqual(before, after) {
		return fail("status-read-only")
	}
	for index := 0; index < 2; index++ {
		result, err := runMX(ctx, inspector, "verify", []string{"--root", value.config.root}, value.pathLeakage())
		if err != nil {
			return err
		}
		if result.ReleaseID != releaseID || result.PreviousID != previousID {
			return fail("repeated-verify")
		}
	}
	if _, err := assertPlatform(ctx, value.config.root, manifest, previousID); err != nil {
		return err
	}
	return value.assertSignedProfile(ctx, manifest)
}

func (value *gate) assertInstalledProducts(
	ctx context.Context,
	bearer []byte,
	manifest release.Manifest,
) error {
	products, err := value.edge.installedProducts(ctx, bearer)
	if err != nil {
		return err
	}
	if products.ReleaseID != manifest.Release.ID ||
		products.ReleaseVersion != manifest.Release.Version ||
		len(products.Products) != len(manifest.ShellProducts()) {
		return fail("installed-product-release-inventory")
	}
	for index, declared := range manifest.ShellProducts() {
		observed := products.Products[index]
		if string(observed.ID) != string(declared.ID) || observed.Version != declared.Version ||
			observed.RouteKey != declared.RouteKey {
			return fail("installed-product-identity")
		}
		if observed.State != installationv1.ProductReady || observed.Reason != "" {
			return fail("installed-product-readiness")
		}
	}
	return nil
}

func (value *gate) assertCommittedProductDiscovery(
	ctx context.Context,
	bearer []byte,
	manifest release.Manifest,
) error {
	if len(manifest.Products) == 0 {
		return value.assertProductDiscoveryUnavailable(ctx, bearer)
	}
	return value.assertInstalledProducts(ctx, bearer, manifest)
}

func (value *gate) assertProductDiscoveryUnavailable(
	ctx context.Context,
	bearer []byte,
) error {
	if _, err := value.edge.installedProducts(ctx, bearer); err == nil {
		return fail("productless-discovery-boundary")
	}
	return nil
}

func journalsEqual(left, right lifecycle.Journal) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

type applicationState struct {
	deployment paasv1.Deployment
}

func (value *gate) createApplication(
	ctx context.Context,
	bearer []byte,
) (applicationState, error) {
	if _, err := value.edge.createResource(
		ctx, "/api/paas/v1/applications", "phase1-create-application", bearer,
		paasv1.CreateApplicationRequest{ID: applicationID, Name: "phase1-application"},
		paasv1.OperationCreateApplication, paasv1.ResourceRef{Kind: "Application", ID: applicationID},
	); err != nil {
		return applicationState{}, fail("create-application")
	}
	if _, err := value.edge.createResource(
		ctx, "/api/paas/v1/configurations", "phase1-create-configuration", bearer,
		paasv1.CreateConfigurationRequest{
			ID: configurationID, Name: "phase1-configuration", ApplicationID: applicationID,
		},
		paasv1.OperationCreateConfiguration, paasv1.ResourceRef{Kind: "Configuration", ID: configurationID},
	); err != nil {
		return applicationState{}, fail("create-configuration")
	}
	values := map[string]string{"MATRIX_SETTING": settingOne, "MATRIX_GENERATION": "1"}
	if _, err := value.edge.createResource(
		ctx, "/api/paas/v1/configuration-revisions", "phase1-create-configuration-r1", bearer,
		paasv1.CreateConfigurationRevisionRequest{
			ID: configurationRevisionOne, Name: "phase1-configuration-r1",
			Spec: paasv1.ConfigurationRevisionSpec{
				ConfigurationID: configurationID, Values: values,
				ContentDigest: paasv1.ConfigurationValuesDigest(values),
			},
		},
		paasv1.OperationCreateConfigurationRevision,
		paasv1.ResourceRef{Kind: "ConfigurationRevision", ID: configurationRevisionOne},
	); err != nil {
		return applicationState{}, fail("create-configuration-revision-one")
	}
	workload, ok := workloadImage(value.releases.a.Manifest)
	if !ok {
		return applicationState{}, fail("release-workload")
	}
	revision := paasv1.CreateApplicationRevisionRequest{
		ID: applicationRevisionID, Name: "phase1-application-r1",
		Spec: paasv1.ApplicationRevisionSpec{
			ApplicationID: applicationID, Revision: "revision-0001",
			ContentDigest: fixedDigest("phase1-application-revision-one"),
			Components: []paasv1.ApplicationRevisionComponent{{
				Name: "web",
				Artifact: paasv1.ArtifactRef{
					Kind: paasv1.ArtifactOCIImage, Locator: "offline.matrix.invalid/verification",
					Digest: workload.SourceDigest,
				},
				Resources: paasv1.ResourceRequirements{CPUMillis: 100, MemoryBytes: 32 * 1024 * 1024},
				Endpoints: []paasv1.ApplicationEndpoint{{
					Name: "ready", Port: 8080, Protocol: paasv1.EndpointHTTP,
					Visibility: paasv1.EndpointPrivate,
				}},
				Inputs: []paasv1.ComponentInput{
					{Name: "settings", Kind: paasv1.InputConfiguration, Injection: paasv1.InjectionEnvironment, Required: true},
					{Name: "credential", Kind: paasv1.InputSecret, Injection: paasv1.InjectionFile, Required: true},
				},
			}},
		},
	}
	if _, err := value.edge.createResource(
		ctx, "/api/paas/v1/application-revisions", "phase1-create-application-r1", bearer,
		revision, paasv1.OperationCreateApplicationRevision,
		paasv1.ResourceRef{Kind: "ApplicationRevision", ID: applicationRevisionID},
	); err != nil {
		return applicationState{}, fail("create-application-revision")
	}
	spec := deploymentSpec(configurationRevisionOne, paasv1.DeploymentDesiredRunning)
	operation, err := value.edge.mutateDeployment(
		ctx, http.MethodPost, "/api/paas/v1/deployments", "phase1-create-deployment", "", bearer,
		paasv1.CreateDeploymentRequest{ID: deploymentID, Name: "phase1-deployment", Spec: spec},
		paasv1.OperationDeploy, deploymentID,
	)
	if err != nil {
		return applicationState{}, fail("create-deployment")
	}
	if _, err := value.edge.waitOperation(ctx, bearer, operation.ID); err != nil {
		return applicationState{}, fail("deploy-operation")
	}
	deployment, err := value.edge.waitDeployment(ctx, bearer, deploymentID, 1, paasv1.DeploymentReady)
	if err != nil {
		return applicationState{}, fail("deploy-convergence")
	}
	return applicationState{deployment: deployment}, nil
}

func deploymentSpec(
	configurationRevisionID paasv1.ResourceID,
	desired paasv1.DeploymentDesiredState,
) paasv1.DeploymentSpec {
	return deploymentSpecForApplication(applicationRevisionID, configurationRevisionID, desired)
}

func deploymentSpecForApplication(
	applicationRevisionID paasv1.ResourceID,
	configurationRevisionID paasv1.ResourceID,
	desired paasv1.DeploymentDesiredState,
) paasv1.DeploymentSpec {
	return paasv1.DeploymentSpec{
		ApplicationRevisionID: applicationRevisionID,
		PlacementPolicyID:     placementPolicyID,
		DesiredState:          desired,
		Components: []paasv1.DeploymentComponent{{
			Name: "web", Replicas: 1,
			Bindings: []paasv1.ComponentBinding{
				{Name: "settings", ConfigurationRevisionID: configurationRevisionID},
				{Name: "credential", SecretVersion: &paasv1.SecretVersionReference{
					SecretID: secretID, Version: secretVersion,
				}},
			},
		}},
	}
}

func verificationApplicationComponent(digest string) paasv1.ApplicationRevisionComponent {
	return paasv1.ApplicationRevisionComponent{
		Name: "web",
		Artifact: paasv1.ArtifactRef{
			Kind: paasv1.ArtifactOCIImage, Locator: "offline.matrix.invalid/verification",
			Digest: digest,
		},
		Resources: paasv1.ResourceRequirements{CPUMillis: 100, MemoryBytes: 32 * 1024 * 1024},
		Endpoints: []paasv1.ApplicationEndpoint{{
			Name: "ready", Port: 8080, Protocol: paasv1.EndpointHTTP,
			Visibility: paasv1.EndpointPrivate,
		}},
		Inputs: []paasv1.ComponentInput{
			{Name: "settings", Kind: paasv1.InputConfiguration, Injection: paasv1.InjectionEnvironment, Required: true},
			{Name: "credential", Kind: paasv1.InputSecret, Injection: paasv1.InjectionFile, Required: true},
		},
	}
}

func (value *gate) updateConfiguration(
	ctx context.Context,
	bearer []byte,
	current paasv1.Deployment,
) (paasv1.Deployment, error) {
	values := map[string]string{"MATRIX_SETTING": settingTwo, "MATRIX_GENERATION": "2"}
	if _, err := value.edge.createResource(
		ctx, "/api/paas/v1/configuration-revisions", "phase1-create-configuration-r2", bearer,
		paasv1.CreateConfigurationRevisionRequest{
			ID: configurationRevisionTwo, Name: "phase1-configuration-r2",
			Spec: paasv1.ConfigurationRevisionSpec{
				ConfigurationID: configurationID, Values: values,
				ContentDigest: paasv1.ConfigurationValuesDigest(values),
			},
		},
		paasv1.OperationCreateConfigurationRevision,
		paasv1.ResourceRef{Kind: "ConfigurationRevision", ID: configurationRevisionTwo},
	); err != nil {
		return paasv1.Deployment{}, fail("create-configuration-revision-two")
	}
	spec := deploymentSpec(configurationRevisionTwo, paasv1.DeploymentDesiredRunning)
	operation, err := value.edge.mutateDeployment(
		ctx, http.MethodPut, "/api/paas/v1/deployments/"+string(deploymentID),
		"phase1-update-deployment", formatResourceVersion(current.Metadata.ResourceVersion), bearer,
		spec, paasv1.OperationUpdate, deploymentID,
	)
	if err != nil {
		return paasv1.Deployment{}, fail("update-deployment")
	}
	if _, err := value.edge.waitOperation(ctx, bearer, operation.ID); err != nil {
		return paasv1.Deployment{}, fail("update-operation")
	}
	deployment, err := value.edge.waitDeployment(ctx, bearer, deploymentID, 2, paasv1.DeploymentReady)
	if err != nil {
		return paasv1.Deployment{}, fail("update-convergence")
	}
	return deployment, nil
}

func (value *gate) rollbackApplication(
	ctx context.Context,
	bearer []byte,
	current paasv1.Deployment,
) (paasv1.Deployment, error) {
	operation, err := value.edge.mutateDeployment(
		ctx, http.MethodPost, "/api/paas/v1/deployments/"+string(deploymentID)+"/rollback",
		"phase1-rollback-deployment", formatResourceVersion(current.Metadata.ResourceVersion), bearer,
		paasv1.RollbackDeploymentRequest{SourceGeneration: 1},
		paasv1.OperationRollback, deploymentID,
	)
	if err != nil {
		return paasv1.Deployment{}, fail("rollback-deployment")
	}
	if _, err := value.edge.waitOperation(ctx, bearer, operation.ID); err != nil {
		return paasv1.Deployment{}, fail("rollback-operation")
	}
	deployment, err := value.edge.waitDeployment(ctx, bearer, deploymentID, 3, paasv1.DeploymentReady)
	if err != nil {
		return paasv1.Deployment{}, fail("rollback-convergence")
	}
	return deployment, nil
}

func (value *gate) stopApplication(
	ctx context.Context,
	bearer []byte,
	current paasv1.Deployment,
) (paasv1.Deployment, error) {
	id := current.Metadata.ID
	spec := current.Spec
	spec.DesiredState = paasv1.DeploymentDesiredStopped
	operation, err := value.edge.mutateDeployment(
		ctx, http.MethodPut, "/api/paas/v1/deployments/"+string(id),
		"stop-"+string(id), formatResourceVersion(current.Metadata.ResourceVersion), bearer,
		spec, paasv1.OperationStop, id,
	)
	if err != nil {
		return paasv1.Deployment{}, fail("stop-deployment")
	}
	if _, err := value.edge.waitOperation(ctx, bearer, operation.ID); err != nil {
		return paasv1.Deployment{}, fail("stop-operation")
	}
	deployment, err := value.edge.waitDeployment(ctx, bearer, id, current.Generation+1, paasv1.DeploymentStopped)
	if err != nil {
		return paasv1.Deployment{}, fail("stop-convergence")
	}
	return deployment, nil
}

func (value *gate) readDeployment(ctx context.Context, bearer []byte) (paasv1.Deployment, error) {
	var deployment paasv1.Deployment
	header, err := value.edge.get(ctx, "/api/paas/v1/deployments/"+string(deploymentID), bearer, &deployment)
	if err != nil || paasv1.ValidateDeployment(deployment) != nil ||
		!isQuotedResourceVersion(header, deployment.Metadata.ResourceVersion) {
		return paasv1.Deployment{}, errors.New("read Deployment failed")
	}
	return deployment, nil
}

func (value *gate) assertApplicationHistory(
	ctx context.Context,
	bearer []byte,
	wantGeneration uint64,
) error {
	reads := []struct {
		path     string
		validate func(any) bool
		value    any
	}{
		{"/api/paas/v1/applications/" + string(applicationID), func(item any) bool {
			resource := item.(*paasv1.Application)
			return paasv1.ValidateApplication(*resource) == nil && resource.Metadata.ID == applicationID
		}, &paasv1.Application{}},
		{"/api/paas/v1/configurations/" + string(configurationID), func(item any) bool {
			resource := item.(*paasv1.Configuration)
			return paasv1.ValidateConfiguration(*resource) == nil && resource.Metadata.ID == configurationID
		}, &paasv1.Configuration{}},
		{"/api/paas/v1/configuration-revisions/" + string(configurationRevisionOne), func(item any) bool {
			resource := item.(*paasv1.ConfigurationRevision)
			return paasv1.ValidateConfigurationRevision(*resource) == nil && resource.Metadata.ID == configurationRevisionOne
		}, &paasv1.ConfigurationRevision{}},
		{"/api/paas/v1/configuration-revisions/" + string(configurationRevisionTwo), func(item any) bool {
			resource := item.(*paasv1.ConfigurationRevision)
			return paasv1.ValidateConfigurationRevision(*resource) == nil && resource.Metadata.ID == configurationRevisionTwo
		}, &paasv1.ConfigurationRevision{}},
		{"/api/paas/v1/application-revisions/" + string(applicationRevisionID), func(item any) bool {
			resource := item.(*paasv1.ApplicationRevision)
			return paasv1.ValidateApplicationRevision(*resource) == nil && resource.Metadata.ID == applicationRevisionID
		}, &paasv1.ApplicationRevision{}},
	}
	for _, read := range reads {
		if _, err := value.edge.get(ctx, read.path, bearer, read.value); err != nil || !read.validate(read.value) {
			return fail("application-history")
		}
	}
	for generation := uint64(1); generation <= wantGeneration; generation++ {
		var snapshot paasv1.DeploymentGeneration
		if _, err := value.edge.get(
			ctx,
			"/api/paas/v1/deployments/"+string(deploymentID)+"/generations/"+strconv.FormatUint(generation, 10),
			bearer,
			&snapshot,
		); err != nil || paasv1.ValidateDeploymentGeneration(snapshot) != nil || snapshot.Generation != generation {
			return fail("deployment-generation-history")
		}
	}
	return nil
}

func (value *gate) provisionSecret() ([]byte, string, error) {
	secret := make([]byte, 48)
	if _, err := rand.Read(secret); err != nil {
		clear(secret)
		return nil, "", fail("workload-secret-entropy")
	}
	directory := filepath.Join(
		value.config.root, filepath.FromSlash(layout.WorkloadSecretRoot), string(secretID),
	)
	if err := os.Mkdir(directory, 0o700); err != nil || os.Chmod(directory, 0o700) != nil {
		clear(secret)
		return nil, "", fail("workload-secret-directory")
	}
	path := filepath.Join(directory, secretVersion)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		clear(secret)
		return nil, "", fail("workload-secret-file")
	}
	_, writeErr := file.Write(secret)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || os.Chmod(path, 0o600) != nil {
		clear(secret)
		return nil, "", fail("workload-secret-write")
	}
	digest := sha256.Sum256(secret)
	return secret, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func (value *gate) failedUpgrade(
	ctx context.Context,
	secret, password, bearer []byte,
) error {
	// Signed preparation and migrations use the existing whole-gate budget.
	// The rollback bound starts only after a real target fault is injected;
	// otherwise slower media can prevent the intended failure from occurring.
	if _, bounded := ctx.Deadline(); !bounded {
		return fail("failed-upgrade-unbounded-context")
	}
	upgradeContext, cancel := context.WithCancel(ctx)
	defer cancel()
	started := time.Now()
	command, stdout, stderr, err := startMX(
		upgradeContext, value.releases.a, "upgrade",
		[]string{
			"--bundle", value.releases.b.Root, "--root", value.config.root,
			"--security-mail-configuration", value.config.securityMail,
		},
	)
	if err != nil {
		return fail("failed-upgrade-start")
	}
	waited := make(chan error, 1)
	go func() {
		waited <- command.Wait()
	}()
	injected := false
	for !injected && upgradeContext.Err() == nil {
		select {
		case <-waited:
			return fail("failed-upgrade-ended-before-injection")
		default:
		}
		ids, listErr := dockerLines(
			upgradeContext, "container", "ls", "--all", "--quiet",
			"--filter", "label=com.xiak.matrix.release="+value.releases.b.Manifest.Release.ID,
			"--filter", "label=com.xiak.matrix.role=apisix",
		)
		if listErr == nil && len(ids) == 1 {
			if _, removeErr := docker(upgradeContext, "container", "remove", "--force", ids[0]); removeErr == nil {
				injected = true
				break
			}
		}
		if !waitPoll(upgradeContext, 50*time.Millisecond) {
			break
		}
	}
	if !injected {
		_ = command.Process.Kill()
		<-waited
		return fail("failed-upgrade-injection")
	}
	injectedAt := time.Now()
	waitErr := waitInjectedUpgrade(upgradeContext, cancel, waited)
	fmt.Printf("TIMING upgrade-before-fault %dms\nTIMING automatic-rollback %dms\n",
		injectedAt.Sub(started).Milliseconds(), time.Since(injectedAt).Milliseconds())
	if errors.Is(waitErr, context.DeadlineExceeded) || errors.Is(waitErr, context.Canceled) {
		return fail("failed-upgrade-rollback-deadline")
	}
	if err := validateExpectedMXFailure(
		waitErr, stdout, stderr, "upgrade", value.forbidden(secret, password, bearer),
	); err != nil {
		return err
	}
	return nil
}

func (value *gate) assertWorkload(
	ctx context.Context,
	manifest release.Manifest,
	deployment paasv1.Deployment,
	generation uint64,
	configurationGeneration string,
	setting, secretDigest string,
) error {
	if deployment.Metadata.ID != deploymentID || deployment.Generation != generation ||
		deployment.Status.ObservedGeneration != generation || deployment.Status.Phase != paasv1.DeploymentReady {
		return fail("workload-deployment-state")
	}
	ids, err := dockerLines(
		ctx, "container", "ls", "--all", "--quiet",
		"--filter", "label=com.xiak.matrix.deployment-id="+string(deploymentID),
	)
	if err != nil || len(ids) != 1 {
		return fail("workload-container-inventory")
	}
	inspections, err := inspectContainers(ctx, ids)
	if err != nil || len(inspections) != 1 {
		return fail("workload-container-inspection")
	}
	inspection := inspections[0]
	if !inspection.State.Running || inspection.State.Status != "running" ||
		inspection.Config.Labels["com.xiak.matrix.generation"] != generationText(generation) ||
		inspection.Config.Labels["com.xiak.matrix.application-revision-id"] != string(applicationRevisionID) ||
		len(inspection.HostConfig.PortBindings) != 0 {
		return fail("workload-container-state")
	}
	if !value.signedWorkloadImage(inspection.Config.Image, inspection.Image) {
		return fail("workload-image-identity")
	}
	if generation == 2 {
		if value.workloadRunning == "" {
			value.workloadRunning = inspection.ID
		} else if value.workloadRunning != inspection.ID {
			return fail("running-workload-preservation")
		}
	}
	for _, ports := range inspection.NetworkSettings.Ports {
		if len(ports) != 0 {
			return fail("workload-host-port")
		}
	}
	secretReadOnly := false
	for _, mount := range inspection.Mounts {
		if mount.Destination == "/run/secrets/credential" && !mount.RW {
			secretReadOnly = true
		}
	}
	if !secretReadOnly || len(inspection.NetworkSettings.Networks) != 1 {
		return fail("workload-secret-network-boundary")
	}
	var network string
	for name := range inspection.NetworkSettings.Networks {
		network = name
	}
	project := inspection.Config.Labels["com.docker.compose.project"]
	if project == "" || inspection.Config.Labels["com.docker.compose.service"] != "web" ||
		!strings.HasPrefix(network, project+"_") {
		return fail("workload-project-identity")
	}
	value.workloadProject = project
	workload, ok := workloadImage(manifest)
	if !ok {
		return fail("workload-probe-image")
	}
	if _, err := docker(
		ctx, "run", "--rm", "--pull", "never", "--network", network,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges=true", "--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=8m", workload.ImageID,
		"probe", "http://web:8080/ready", setting, secretDigest, configurationGeneration,
	); err != nil {
		return fail("workload-network-probe")
	}
	return nil
}

func (value *gate) signedWorkloadImage(reference, imageID string) bool {
	for _, manifest := range []release.Manifest{value.releases.a.Manifest, value.releases.b.Manifest} {
		workload, ok := workloadImage(manifest)
		if ok && workload.LocalReference == reference && workload.ImageID == imageID {
			return true
		}
	}
	return false
}

func (value *gate) assertWorkloadRemoved(ctx context.Context, id paasv1.ResourceID) error {
	ids, err := dockerLines(
		ctx, "container", "ls", "--all", "--quiet",
		"--filter", "label=com.xiak.matrix.deployment-id="+string(id),
	)
	if err != nil || len(ids) != 0 {
		return fail("workload-project-removal")
	}
	if value.workloadProject != "" {
		networks, err := dockerLines(
			ctx, "network", "ls", "--quiet",
			"--filter", "label=com.docker.compose.project="+value.workloadProject,
		)
		if err != nil || len(networks) != 0 {
			return fail("workload-network-removal")
		}
	}
	return nil
}

func (value *gate) activeCapacityClaims(
	ctx context.Context,
	installationID string,
	deploymentIDs ...paasv1.ResourceID,
) (int, error) {
	if len(deploymentIDs) == 0 {
		deploymentIDs = []paasv1.ResourceID{deploymentID}
	}
	if len(deploymentIDs) > 16 {
		return 0, errors.New("capacity observation is invalid")
	}
	quoted := make([]string, 0, len(deploymentIDs))
	seen := make(map[paasv1.ResourceID]struct{}, len(deploymentIDs))
	for _, id := range deploymentIDs {
		if paasv1.ValidateID("deploymentId", string(id)) != nil {
			return 0, errors.New("capacity observation is invalid")
		}
		if _, duplicate := seen[id]; duplicate {
			return 0, errors.New("capacity observation is invalid")
		}
		seen[id] = struct{}{}
		quoted = append(quoted, "'"+string(id)+"'")
	}
	query := "SELECT count(*) FROM paas.capacity_reservations AS reservation " +
		"JOIN paas.capacity_claims AS claim ON claim.id = reservation.capacity_claim_id " +
		"WHERE reservation.tenant_id = 'organization-default' " +
		"AND reservation.deployment_id IN (" + strings.Join(quoted, ",") + ") AND claim.state = 'ACTIVE'"
	content, err := value.postgresScalar(ctx, installationID, query)
	if err != nil {
		return 0, err
	}
	count, err := strconv.Atoi(content)
	if err != nil || count < 0 || count > len(deploymentIDs) {
		return 0, errors.New("capacity observation is invalid")
	}
	return count, nil
}

func (value *gate) postgresScalar(
	ctx context.Context,
	installationID, query string,
) (string, error) {
	ids, err := dockerLines(
		ctx, "container", "ls", "--all", "--quiet",
		"--filter", "label=com.xiak.matrix.installation="+installationID,
		"--filter", "label=com.xiak.matrix.role=postgres",
	)
	if err != nil || len(ids) != 1 {
		return "", errors.New("PostgreSQL container is unavailable")
	}
	content, err := docker(
		ctx, "container", "exec", "--user", "postgres", ids[0],
		"psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
		"--set", "ON_ERROR_STOP=1",
		"--username", "matrix", "--dbname", "matrix", "--command", query,
	)
	if err != nil {
		return "", err
	}
	lines := strings.FieldsFunc(string(content), func(character rune) bool {
		return character == '\r' || character == '\n'
	})
	if len(lines) == 0 {
		return "", errors.New("PostgreSQL scalar observation is invalid")
	}
	result := strings.TrimSpace(lines[len(lines)-1])
	if result == "" {
		return "", errors.New("PostgreSQL scalar observation is invalid")
	}
	return result, nil
}

func (value *gate) writeAndScanSupport(
	ctx context.Context,
	inspector release.VerifiedBundle,
	manifest release.Manifest,
	name string,
	extra ...any,
) error {
	output := filepath.Join(value.config.root, filepath.FromSlash(layout.SupportDirectory), name)
	var forbidden [][]byte
	forbidden = append(forbidden, value.pathLeakage()...)
	for _, item := range extra {
		switch typed := item.(type) {
		case string:
			forbidden = append(forbidden, []byte(typed))
		case []byte:
			forbidden = append(forbidden, typed)
		case nil:
		}
	}
	result, err := runMX(ctx, inspector, "support", []string{
		"--root", value.config.root, "--output", output,
	}, forbidden)
	if err != nil {
		return err
	}
	if !result.Changed {
		return fail("support-command")
	}
	content, err := os.ReadFile(output)
	if err != nil || len(content) == 0 || len(content) > maximumHTTPBody {
		return fail("support-output")
	}
	defer clear(content)
	secretValues, err := installedSecretValues(value.config.root)
	if err != nil {
		return fail("support-secret-inventory")
	}
	defer func() {
		for _, secret := range secretValues {
			clear(secret)
		}
	}()
	forbidden = append(forbidden, secretValues...)
	forbidden = append(forbidden, []byte(output), []byte("backup-"))
	if containsAny(content, forbidden) {
		return fail("support-leakage")
	}
	info, err := os.Lstat(output)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fail("support-permissions")
	}
	var document map[string]json.RawMessage
	if decodeOne(content, &document) != nil {
		return fail("support-contract")
	}
	var apiVersion, kind, state, releaseID string
	var database release.DatabaseProfile
	if json.Unmarshal(document["apiVersion"], &apiVersion) != nil ||
		json.Unmarshal(document["kind"], &kind) != nil ||
		json.Unmarshal(document["state"], &state) != nil ||
		json.Unmarshal(document["releaseId"], &releaseID) != nil ||
		decodeOne(document["database"], &database) != nil || database != manifest.Database ||
		apiVersion != "installation.matrix.xiak.com/v2" || kind != "PlatformSupportEvidence" ||
		state != "READY" || releaseID != manifest.Release.ID {
		return fail("support-contract")
	}
	return nil
}

func installedSecretValues(root string) ([][]byte, error) {
	secretRoot := filepath.Join(root, "secrets")
	var values [][]byte
	err := filepath.WalkDir(secretRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maximumHTTPBody {
			return errors.New("installed Secret inventory is unsafe")
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		values = append(values, content)
		if strings.HasSuffix(filepath.ToSlash(path), "/"+filepath.ToSlash(layout.IAMBootstrap)) {
			document, decodeErr := iamv1.DecodeBootstrapReplayDocument(bytes.NewReader(content))
			if decodeErr != nil {
				return decodeErr
			}
			values = append(values, document.Administrator.Password.CopyBytes())
			for _, service := range document.Services {
				values = append(values, service.Credential.CopyBytes())
			}
		}
		if parsed, parseErr := url.Parse(strings.TrimSpace(string(content))); parseErr == nil && parsed.User != nil {
			if password, found := parsed.User.Password(); found && password != "" {
				values = append(values, []byte(password))
			}
		}
		return nil
	})
	if err != nil {
		for _, value := range values {
			clear(value)
		}
		return nil, err
	}
	journalKey, err := os.ReadFile(filepath.Join(root, "state", "journal.key"))
	if err != nil || len(journalKey) == 0 {
		for _, value := range values {
			clear(value)
		}
		clear(journalKey)
		return nil, errors.New("installation journal key is unavailable")
	}
	values = append(values, journalKey)
	return values, nil
}

func accountAdministratorPolicy(attachment iamv1.PolicyAttachment) bool {
	return attachment.PolicyID == iamv1.SystemPolicyAccountAdministrator && attachment.RevokedAt == nil && attachment.Scope == iamv1.AuthorityScopeTenant
}

func accountAdministratorPolicySource(source iamv1.PolicyGrantSource) bool {
	return source.Kind == iamv1.PolicyGrantDirect && accountAdministratorPolicy(source.Attachment)
}

func hasAvailableIAMCapability(identity iamv1.CurrentIdentity, action iamv1.Action, kind iamv1.ResourceKind, id string) bool {
	return slices.ContainsFunc(identity.Capabilities, func(capability iamv1.ActionCapability) bool {
		return capability.Action == action && capability.Resource.Kind == kind && capability.Resource.ID == id && capability.Available
	})
}

func installationPolicy(attachment iamv1.PolicyAttachment) bool {
	return attachment.Scope == iamv1.AuthorityScopeInstallation && attachment.RevokedAt == nil
}

func installationPolicySource(source iamv1.PolicyGrantSource) bool {
	return source.Kind == iamv1.PolicyGrantDirect && installationPolicy(source.Attachment)
}

// Real application probes share the combined gate's production API client,
// validators, credentials, deployment logic and in-network workload probe.
func verifyIndependentApplication(ctx context.Context, root, id, phase string) error {
	work := filepath.Dir(root)
	key, err := os.ReadFile(filepath.Join(work, "trust.json"))
	if err != nil {
		return fail("independent-key")
	}
	defer clear(key)
	bundle, err := release.VerifyServiceDirectory(filepath.Join(work, id+"-v1.3.0"), key, release.ProductID(id))
	if err != nil {
		return fail("independent-package")
	}
	var account struct{ AdministratorPassword []byte }
	raw, err := os.ReadFile(filepath.Join(work, "private", "retained.json"))
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &account) != nil {
		return fail("independent-credentials")
	}
	defer clear(account.AdministratorPassword)
	dir := layout.HostingRoot
	if id == string(release.ProductDevOps) {
		dir = layout.DevOpsRoot
	}
	g := newGate(options{root: filepath.Join(root, filepath.FromSlash(dir)), edge: os.Getenv("MATRIX_PHASE1_EDGE")}, releasePair{a: bundle})
	g.edge.independent = true
	bearer, err := g.edge.login(ctx, account.AdministratorPassword, "verify-"+phase)
	if err != nil {
		return fail("independent-login")
	}
	defer clear(bearer)
	defer g.edge.logout(ctx, bearer)
	if id == string(release.ProductDevOps) {
		// The composed gate starts empty and creates all configuration in the real browser.
		if phase == "initial" && os.Getenv("MATRIX_COMPOSE_DELIVERY") == "" {
			if err := g.createDevOpsConfiguration(ctx, bearer); err != nil {
				return err
			}
		}
		if g.assertDevOpsConfiguration(ctx, bearer) != nil {
			return fail("independent-pipeline-history")
		}
		if phase == "closed" || phase == "reattached" {
			response, err := g.edge.problem(ctx, http.MethodPost, "/api/devops/v1/projects", bearer,
				devopsv1.CreateDevOpsProjectRequest{ID: "closed-project", Name: "closed-project"},
				map[string]string{"Idempotency-Key": "deny-" + phase}, http.StatusConflict)
			defer clear(response.body)
			if err != nil {
				return fail("independent-project-admission")
			}
		}
		return nil
	}
	if phase == "stop-pool-services" && os.Getenv("MATRIX_COMPOSE_DELIVERY") != "" {
		// Retirement requires every workload stopped and its capacity released.
		// Stop only the three deployments proved by the composed delivery gate.
		for _, target := range []paasv1.ResourceID{"freight-deploy", "tax-deploy", "packing-deploy"} {
			live, err := g.edge.waitDeployment(ctx, bearer, target, 2, paasv1.DeploymentReady)
			if err != nil || live.Metadata.ID != target || live.Spec.ApplicationRevisionID != live.Status.ObservedApplicationRevisionID {
				return fail("pool-service-deployment")
			}
			stopped, err := g.stopApplication(ctx, bearer, live)
			if err != nil {
				return err
			}
			if stopped.Metadata.ID != target || stopped.Spec.DesiredState != paasv1.DeploymentDesiredStopped {
				return fail("pool-service-stop")
			}
			if err := g.assertWorkloadRemoved(ctx, target); err != nil {
				return err
			}
		}
		return nil
	}
	if phase == "starter" && os.Getenv("MATRIX_COMPOSE_DELIVERY") != "" {
		// Only installation-owned material is staged. Application, configuration,
		// revision and deployment must first be created by the console user.
		secret, _, err := g.provisionSecret()
		defer clear(secret)
		image, ok := workloadImage(bundle.Manifest)
		if err != nil || !ok {
			return fail("starter-material")
		}
		metadata, err := json.Marshal(map[string]string{
			"locator": "offline.matrix.invalid/verification", "digest": image.SourceDigest, "placementPolicyId": string(placementPolicyID),
			"secretId": string(secretID), "secretVersion": secretVersion, "setting": settingOne})
		if err != nil || os.WriteFile(filepath.Join(work, "private", "starter.json"), metadata, 0600) != nil {
			return fail("starter-template")
		}
		return nil
	}
	if phase == "initial" {
		secret, _, err := g.provisionSecret()
		defer clear(secret)
		if err != nil {
			return err
		}
		if _, err := g.createApplication(ctx, bearer); err != nil {
			return err
		}
	}
	deployment, err := g.readDeployment(ctx, bearer)
	if err != nil || deployment.Metadata.ID != deploymentID || deployment.Spec.ApplicationRevisionID != applicationRevisionID {
		return fail("independent-deployment-history")
	}
	if phase == "closed" || phase == "reattached" {
		response, err := g.edge.problem(ctx, http.MethodPost, "/api/paas/v1/applications", bearer,
			paasv1.CreateApplicationRequest{ID: "closed-application", Name: "closed-application"},
			map[string]string{"Idempotency-Key": "deny-" + phase}, http.StatusConflict)
		defer clear(response.body)
		if err != nil {
			return fail("independent-hosting-admission")
		}
	}
	if phase == "reattached" || phase == "reopened" {
		if deployment.Generation != 2 || deployment.Status.Phase != paasv1.DeploymentStopped {
			return fail("independent-stopped-history")
		}
		return g.assertWorkloadRemoved(ctx, deploymentID)
	}
	secret, err := os.ReadFile(filepath.Join(g.config.root, filepath.FromSlash(layout.WorkloadSecretRoot), string(secretID), secretVersion))
	defer clear(secret)
	if err != nil || len(secret) != 48 {
		return fail("independent-secret-custody")
	}
	hash := sha256.Sum256(secret)
	expectedGeneration := uint64(1)
	if phase == "rollback-verified" {
		expectedGeneration = 3
	}
	if err := g.assertWorkload(ctx, bundle.Manifest, deployment, expectedGeneration, "1", settingOne, "sha256:"+hex.EncodeToString(hash[:])); err != nil {
		return err
	}
	if phase == "terminate" || phase == "rollback-verified" {
		if _, err := g.stopApplication(ctx, bearer, deployment); err != nil {
			return err
		}
		return g.assertWorkloadRemoved(ctx, deploymentID)
	}
	return nil
}
