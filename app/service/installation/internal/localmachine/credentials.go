package localmachine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	installationv1 "github.com/xiak/matrix/api/adapter/installation/v1"
	nodev1 "github.com/xiak/matrix/api/adapter/node/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/platformcommand"
	"github.com/xiak/matrix/app/service/installation/nodeconfig"
	"github.com/xiak/matrix/app/service/installation/release"
)

const maximumCredentialFile = 16 * 1024

type stagedCredentials struct {
	administrator []byte
	services      map[iamv1.ServicePurpose][]byte
}

func (effects *Effects) ReadSecurityMailConfiguration(
	ctx context.Context,
	path string,
) (platformcommand.SecurityMailInput, error) {
	if effects == nil || ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path || len(path) > 4096 || strings.ContainsAny(path, "\x00\r\n") ||
		validateManagedRoot(filepath.Dir(path)) != nil {
		return platformcommand.SecurityMailInput{}, platformcommand.ErrEffectVerification
	}
	encoded, err := readManagedFile(filepath.Dir(path), filepath.Base(path), installationv1.MaximumSecurityMailConfigurationBytes)
	defer clear(encoded)
	if err != nil {
		return platformcommand.SecurityMailInput{}, platformcommand.ErrEffectVerification
	}
	configuration, err := installationv1.DecodeSecurityMailConfiguration(bytes.NewReader(encoded))
	if err != nil {
		return platformcommand.SecurityMailInput{}, platformcommand.ErrEffectVerification
	}
	digest, err := installationv1.SecurityMailConfigurationDigest(configuration)
	if err != nil {
		configuration.Clear()
		return platformcommand.SecurityMailInput{}, platformcommand.ErrEffectVerification
	}
	return platformcommand.SecurityMailInput{Digest: digest, Configuration: configuration}, nil
}

func readCredentialRecoveryInput(path string) (platformcommand.CredentialRecoveryInput, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 ||
		strings.ContainsAny(path, "\x00\r\n") || validateManagedRoot(filepath.Dir(path)) != nil {
		return platformcommand.CredentialRecoveryInput{}, platformcommand.ErrEffectVerification
	}
	content, err := readManagedFile(
		filepath.Dir(path), filepath.Base(path), platformcommand.MaximumCredentialRecoveryInputBytes,
	)
	if err != nil {
		return platformcommand.CredentialRecoveryInput{}, platformcommand.ErrEffectVerification
	}
	defer clear(content)
	input, err := platformcommand.DecodeCredentialRecoveryInput(content)
	if err != nil {
		return platformcommand.CredentialRecoveryInput{}, platformcommand.ErrEffectVerification
	}
	return input, nil
}

func stageInstallation(plan platformcommand.InstallPlan, entropy io.Reader) error {
	if entropy == nil {
		return errors.New("installation entropy is unavailable")
	}
	for _, directory := range []string{
		"releases", "config", "data", "runtime",
		"secrets", "secrets/database", "secrets/authority",
		"secrets/operator", "backups", "support",
	} {
		if _, err := ensureManagedDirectory(plan.Root, filepath.FromSlash(directory)); err != nil {
			return err
		}
	}
	if _, err := ensurePostgresDataRoot(plan.Root); err != nil {
		return err
	}
	destination, err := managedPath(
		plan.Root,
		filepath.FromSlash(layout.ReleaseDirectory(plan.Bundle.Manifest.Release.ID)),
	)
	if err != nil {
		return err
	}
	staged, err := release.StageDirectory(plan.Bundle, plan.TrustBytes, destination)
	if err != nil {
		if errors.Is(err, release.ErrStageConflict) {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	if err := writeManagedOnce(
		plan.Root, filepath.FromSlash(layout.ReleaseTrust), plan.TrustBytes,
	); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	withPaaS := staged.Manifest.IncludesProduct(release.ProductApplicationPaaS)
	bootstrapKind := iamv1.CombinedBootstrapKind
	if staged.Manifest.Kind == release.ControlPlaneManifestKind {
		bootstrapKind = iamv1.ControlPlaneBootstrapKind
	}
	if withPaaS {
		for _, directory := range []string{layout.ExecutorRoot, layout.WorkloadSecretRoot} {
			if _, err := ensureManagedDirectory(plan.Root, filepath.FromSlash(directory)); err != nil {
				return err
			}
		}
		if err := ensureNodeController(plan.Root, plan.InstallationID, staged.Manifest.Release.PreviousID == ""); err != nil {
			return err
		}
	}

	credentials, err := ensureIAMBootstrap(plan.Root, plan.InstallationID, bootstrapKind, entropy)
	if err != nil {
		return err
	}
	defer credentials.clear()
	if err := ensureAccessKeyWrappingKeyring(plan.Root, plan.InstallationID, entropy); err != nil {
		return err
	}
	if err := ensureTOTPKeyring(plan.Root, plan.InstallationID, entropy); err != nil {
		return err
	}
	if err := ensureSecurityMail(plan.Root, plan.InstallationID, entropy, plan.SecurityMail); err != nil {
		return err
	}
	if err := ensureLocalCredentialRecoveryAuthority(plan.Root, plan.InstallationID, entropy); err != nil {
		return err
	}
	serviceFiles := map[iamv1.ServicePurpose][]string{
		iamv1.ServiceIAM:      {layout.IAMAuditCredential},
		iamv1.ServicePlatform: {layout.PlatformIAMCredential},
		iamv1.ServiceAudit:    {layout.AuditIAMCredential},
	}
	if withPaaS {
		if err := ensureEnrollmentIngress(plan.Root, plan.InstallationID, entropy); err != nil {
			return err
		}
		if err := ensureEnrollmentController(plan.Root, plan.InstallationID, entropy); err != nil {
			return err
		}
		serviceFiles[iamv1.ServicePaaS] = []string{layout.PaaSIAMCredential, layout.PaaSAuditCredential}
		serviceFiles[iamv1.ServiceInstallationVerifier] = []string{layout.InstallationVerifierCredential}
	}
	for purpose, paths := range serviceFiles {
		credential, found := credentials.services[purpose]
		if !found {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("IAM bootstrap service credential is absent"),
			)
		}
		for _, path := range paths {
			if err := writeManagedOnce(plan.Root, filepath.FromSlash(path), credential); err != nil {
				return errors.Join(platformcommand.ErrEffectConflict, err)
			}
		}
	}
	if staged.Manifest.IncludesProduct(release.ProductDevOps) {
		if err := ensureDevOpsStorage(plan, entropy); err != nil {
			return err
		}
	}
	if err := writeManagedOnce(
		plan.Root, filepath.FromSlash(layout.InitialAdministratorPassword), credentials.administrator,
	); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	cursorKey, err := ensureRandomHex(plan.Root, layout.IAMCursorKey, entropy)
	if err != nil {
		return err
	}
	clear(cursorKey)
	cursorKey, err = ensureRandomHex(plan.Root, layout.AuditCursorKey, entropy)
	if err != nil {
		return err
	}
	clear(cursorKey)
	var paasEdgeAssertion []byte
	if withPaaS {
		cursorKey, err = ensureRandomHex(plan.Root, layout.PaaSCursorKey, entropy)
		if err != nil {
			return err
		}
		clear(cursorKey)
		paasEdgeAssertion, err = ensureRandomHex(plan.Root, layout.PaaSEdgeAssertion, entropy)
		if err != nil {
			return err
		}
		defer clear(paasEdgeAssertion)
	}
	auditEdgeAssertion, err := ensureRandomHex(plan.Root, layout.AuditEdgeAssertion, entropy)
	if err != nil {
		return err
	}
	defer clear(auditEdgeAssertion)
	if withPaaS && bytes.Equal(paasEdgeAssertion, auditEdgeAssertion) {
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("product edge assertions reuse credential material"),
		)
	}
	backupKey, err := ensureRandomHex(plan.Root, layout.BackupSealKey, entropy)
	if err != nil {
		return err
	}
	clear(backupKey)
	postgresPassword, err := ensureGeneratedCredential(
		plan.Root, layout.PostgresPassword, entropy, "mxp1.", false,
	)
	if err != nil {
		return err
	}
	defer clear(postgresPassword)
	if err := controlDatabase.ensureExactDSN(
		plan.Root, layout.PostgresMigration, "matrix", postgresPassword,
	); err != nil {
		return err
	}
	for _, login := range []struct {
		path string
		role string
	}{
		{path: layout.IAMAPI, role: "matrix_iam_api_login"},
		{path: layout.IAMWorker, role: "matrix_iam_worker_login"},
		{path: layout.IAMCredentialRecovery, role: "matrix_iam_credential_recovery_login"},
		{path: layout.IAMAuthenticationRecovery, role: "matrix_iam_authentication_recovery_login"},
		{path: layout.IAMBackupCustody, role: "matrix_iam_backup_custody_login"},
		{path: layout.IAMNotificationWorker, role: "matrix_iam_notification_worker_login"},
		{path: layout.IAMAccessAnalysisWorker, role: "matrix_iam_access_analysis_worker_login"},
		{path: layout.AuditRuntime, role: "matrix_audit_runtime_login"},
	} {
		if err := controlDatabase.ensureRuntimeDSN(plan.Root, login.path, login.role, entropy); err != nil {
			return err
		}
	}
	if withPaaS {
		if err := controlDatabase.ensureRuntimeDSN(plan.Root, layout.PaaSAPI, "matrix_paas_api_login", entropy); err != nil {
			return err
		}
		if err := controlDatabase.ensureRuntimeDSN(plan.Root, layout.PaaSWorker, "matrix_paas_worker_login", entropy); err != nil {
			return err
		}
	}
	if staged.Manifest.IncludesProduct(release.ProductDevOps) {
		return controlDatabase.devOpsLogins(plan.Root, entropy)
	}
	return nil
}

func stageUpgradeInstallation(plan platformcommand.UpgradePlan, entropy io.Reader) error {
	source, err := authenticateInstalledPlan(plan.Source)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(source.TrustBytes)
	if err := validateUpgradeIdentity(source, plan.Target); err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	if release.IsLegacyProductlessManifest(source.Bundle.Manifest) {
		if err := ensureNodeController(
			plan.Target.Root, plan.Target.InstallationID, true,
		); err != nil {
			return err
		}
	}
	return stageInstallation(plan.Target, entropy)
}

func ensureEnrollmentIssuer(root, installationID string, entropy io.Reader) error {
	keyPath := filepath.FromSlash(layout.EnrollmentIssuerPrivateKey)
	certificatePath := filepath.FromSlash(layout.EnrollmentIssuerCertificate)
	keyExists, err := managedFileExists(root, keyPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	certificateExists, err := managedFileExists(root, certificatePath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if !keyExists {
		if certificateExists {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment issuer private key is missing"),
			)
		}
		if entropy == nil {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment issuer is missing"),
			)
		}
		_, privateKey, err := ed25519.GenerateKey(entropy)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("generate node enrollment issuer failed"))
		}
		privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
		clear(privateKey)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("encode node enrollment issuer failed"))
		}
		if err := writeManagedOnce(root, keyPath, privateKeyDER); err != nil {
			clear(privateKeyDER)
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		clear(privateKeyDER)
	}
	privateKeyDER, err := readManagedFile(root, keyPath, maximumCredentialFile)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	defer clear(privateKeyDER)
	parsedKey, err := x509.ParsePKCS8PrivateKey(privateKeyDER)
	privateKey, ok := parsedKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(privateKey) != ed25519.PrivateKeySize {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	expectedCertificate, err := enrollmentIssuerCertificate(installationID, privateKey)
	clear(privateKey)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	if !certificateExists {
		if err := writeManagedOnce(root, certificatePath, expectedCertificate); err != nil {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		return nil
	}
	certificate, err := readManagedFile(root, certificatePath, maximumCredentialFile)
	if err != nil || !bytes.Equal(certificate, expectedCertificate) {
		clear(certificate)
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("node enrollment issuer certificate is invalid"),
		)
	}
	clear(certificate)
	return nil
}

func enrollmentIssuerCertificate(installationID string, privateKey ed25519.PrivateKey) ([]byte, error) {
	issuerURI, err := paasv1.NodeEnrollmentIssuerURI(installationID)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("node enrollment issuer identity is invalid")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	serialInput := make([]byte, 0, len(installationID)+len(publicKey)+32)
	serialInput = append(serialInput, "matrix-node-enrollment-issuer/v1\x00"...)
	serialInput = append(serialInput, installationID...)
	serialInput = append(serialInput, publicKey...)
	serialDigest := sha256.Sum256(serialInput)
	clear(serialInput)
	serialNumber := new(big.Int).SetBytes(serialDigest[:20])
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "Matrix node enrollment issuer"},
		NotBefore:             time.Date(1970, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		URIs:                  []*url.URL{issuerURI},
	}
	certificate, err := x509.CreateCertificate(strings.NewReader(""), template, template, publicKey, privateKey)
	if err != nil {
		return nil, errors.New("encode node enrollment issuer certificate failed")
	}
	return certificate, nil
}

func ensureEnrollmentIngress(root, installationID string, entropy io.Reader) error {
	if err := ensureEnrollmentIssuer(root, installationID, entropy); err != nil {
		return err
	}
	keyPath := filepath.FromSlash(layout.EnrollmentIngressPrivateKey)
	certificatePath := filepath.FromSlash(layout.EnrollmentIngressCertificate)
	keyExists, err := managedFileExists(root, keyPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	certificateExists, err := managedFileExists(root, certificatePath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if !keyExists {
		if certificateExists {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment ingress private key is missing"),
			)
		}
		if entropy == nil {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment ingress identity is missing"),
			)
		}
		_, privateKey, err := ed25519.GenerateKey(entropy)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("generate node enrollment ingress failed"))
		}
		privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
		clear(privateKey)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("encode node enrollment ingress failed"))
		}
		encodedKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
		clear(privateKeyDER)
		if len(encodedKey) == 0 {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("encode node enrollment ingress failed"))
		}
		if err := writeManagedOnce(root, keyPath, encodedKey); err != nil {
			clear(encodedKey)
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		clear(encodedKey)
	}

	ingressKeyPEM, err := readManagedFile(root, keyPath, maximumCredentialFile)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment ingress private key is invalid"))
	}
	defer clear(ingressKeyPEM)
	keyBlock, remaining := pem.Decode(ingressKeyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(remaining) != 0 {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment ingress private key is invalid"))
	}
	defer clear(keyBlock.Bytes)
	parsedIngressKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	ingressPrivateKey, ok := parsedIngressKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(ingressPrivateKey) != ed25519.PrivateKeySize {
		clear(ingressPrivateKey)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment ingress private key is invalid"))
	}
	defer clear(ingressPrivateKey)
	canonicalKeyDER, err := x509.MarshalPKCS8PrivateKey(ingressPrivateKey)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment ingress private key is invalid"))
	}
	canonicalKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: canonicalKeyDER})
	clear(canonicalKeyDER)
	if !bytes.Equal(canonicalKeyPEM, ingressKeyPEM) {
		clear(canonicalKeyPEM)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment ingress private key is invalid"))
	}
	clear(canonicalKeyPEM)

	issuerCertificateDER, err := readManagedFile(
		root, filepath.FromSlash(layout.EnrollmentIssuerCertificate), maximumCredentialFile,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer certificate is invalid"))
	}
	defer clear(issuerCertificateDER)
	issuerCertificate, err := x509.ParseCertificate(issuerCertificateDER)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer certificate is invalid"))
	}
	issuerKeyDER, err := readManagedFile(
		root, filepath.FromSlash(layout.EnrollmentIssuerPrivateKey), maximumCredentialFile,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	defer clear(issuerKeyDER)
	parsedIssuerKey, err := x509.ParsePKCS8PrivateKey(issuerKeyDER)
	issuerPrivateKey, ok := parsedIssuerKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(issuerPrivateKey) != ed25519.PrivateKeySize {
		clear(issuerPrivateKey)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	defer clear(issuerPrivateKey)
	expectedCertificate, err := enrollmentIngressCertificate(
		installationID, ingressPrivateKey, issuerPrivateKey, issuerCertificate,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(expectedCertificate)
	if !certificateExists {
		if err := writeManagedOnce(root, certificatePath, expectedCertificate); err != nil {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		return nil
	}
	certificate, err := readManagedFile(root, certificatePath, maximumCredentialFile)
	if err != nil || !bytes.Equal(certificate, expectedCertificate) {
		clear(certificate)
		return errors.Join(
			platformcommand.ErrEffectVerification,
			errors.New("node enrollment ingress certificate is invalid"),
		)
	}
	clear(certificate)
	return nil
}

func enrollmentIngressCertificate(
	installationID string,
	privateKey ed25519.PrivateKey,
	issuerPrivateKey ed25519.PrivateKey,
	issuerCertificate *x509.Certificate,
) ([]byte, error) {
	serverName, err := paasv1.NodeEnrollmentIngressServerName(installationID)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize ||
		len(issuerPrivateKey) != ed25519.PrivateKeySize || issuerCertificate == nil {
		return nil, errors.New("node enrollment ingress identity is invalid")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	issuerPublicKey, ok := issuerCertificate.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(issuerPrivateKey.Public().(ed25519.PublicKey), issuerPublicKey) ||
		issuerCertificate.CheckSignatureFrom(issuerCertificate) != nil {
		return nil, errors.New("node enrollment ingress issuer is invalid")
	}
	serialInput := make([]byte, 0, len(installationID)+len(publicKey)+32)
	serialInput = append(serialInput, "matrix-node-enrollment-ingress-certificate/v1\x00"...)
	serialInput = append(serialInput, installationID...)
	serialInput = append(serialInput, publicKey...)
	serialDigest := sha256.Sum256(serialInput)
	clear(serialInput)
	serialNumber := new(big.Int).SetBytes(serialDigest[:20])
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "Matrix node enrollment ingress"},
		NotBefore:             issuerCertificate.NotBefore,
		NotAfter:              issuerCertificate.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{serverName},
	}
	certificateDER, err := x509.CreateCertificate(
		strings.NewReader(""), template, issuerCertificate, publicKey, issuerPrivateKey,
	)
	if err != nil {
		return nil, errors.New("encode node enrollment ingress certificate failed")
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	clear(certificateDER)
	issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCertificate.Raw})
	if len(certificatePEM) == 0 || len(issuerPEM) == 0 {
		clear(certificatePEM)
		clear(issuerPEM)
		return nil, errors.New("encode node enrollment ingress certificate failed")
	}
	certificatePEM = append(certificatePEM, issuerPEM...)
	clear(issuerPEM)
	return certificatePEM, nil
}

func ensureEnrollmentController(root, installationID string, entropy io.Reader) error {
	if err := ensureEnrollmentIssuer(root, installationID, entropy); err != nil {
		return err
	}
	keyPath := filepath.FromSlash(layout.EnrollmentControllerPrivateKey)
	certificatePath := filepath.FromSlash(layout.EnrollmentControllerCertificate)
	trustPath := filepath.FromSlash(layout.EnrollmentControllerTrust)
	keyExists, err := managedFileExists(root, keyPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	certificateExists, err := managedFileExists(root, certificatePath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	trustExists, err := managedFileExists(root, trustPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if !keyExists {
		if certificateExists || trustExists {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment controller private key is missing"),
			)
		}
		if entropy == nil {
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("node enrollment controller identity is missing"),
			)
		}
		_, privateKey, err := ed25519.GenerateKey(entropy)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("generate node enrollment controller failed"))
		}
		privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
		clear(privateKey)
		if err != nil {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("encode node enrollment controller failed"))
		}
		encodedKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
		clear(privateKeyDER)
		if len(encodedKey) == 0 {
			return errors.Join(platformcommand.ErrEffectUnavailable, errors.New("encode node enrollment controller failed"))
		}
		if err := writeManagedOnce(root, keyPath, encodedKey); err != nil {
			clear(encodedKey)
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
		clear(encodedKey)
	}

	controllerKeyPEM, err := readManagedFile(root, keyPath, maximumCredentialFile)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller private key is invalid"))
	}
	defer clear(controllerKeyPEM)
	keyBlock, remaining := pem.Decode(controllerKeyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(keyBlock.Headers) != 0 || len(remaining) != 0 {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller private key is invalid"))
	}
	defer clear(keyBlock.Bytes)
	parsedControllerKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	controllerPrivateKey, ok := parsedControllerKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(controllerPrivateKey) != ed25519.PrivateKeySize {
		clear(controllerPrivateKey)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller private key is invalid"))
	}
	defer clear(controllerPrivateKey)
	canonicalKeyDER, err := x509.MarshalPKCS8PrivateKey(controllerPrivateKey)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller private key is invalid"))
	}
	canonicalKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: canonicalKeyDER})
	clear(canonicalKeyDER)
	if !bytes.Equal(canonicalKeyPEM, controllerKeyPEM) {
		clear(canonicalKeyPEM)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller private key is invalid"))
	}
	clear(canonicalKeyPEM)

	issuerCertificateDER, err := readManagedFile(
		root, filepath.FromSlash(layout.EnrollmentIssuerCertificate), maximumCredentialFile,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer certificate is invalid"))
	}
	defer clear(issuerCertificateDER)
	issuerCertificate, err := x509.ParseCertificate(issuerCertificateDER)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer certificate is invalid"))
	}
	issuerKeyDER, err := readManagedFile(
		root, filepath.FromSlash(layout.EnrollmentIssuerPrivateKey), maximumCredentialFile,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	defer clear(issuerKeyDER)
	parsedIssuerKey, err := x509.ParsePKCS8PrivateKey(issuerKeyDER)
	issuerPrivateKey, ok := parsedIssuerKey.(ed25519.PrivateKey)
	if err != nil || !ok || len(issuerPrivateKey) != ed25519.PrivateKeySize {
		clear(issuerPrivateKey)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment issuer private key is invalid"))
	}
	defer clear(issuerPrivateKey)
	expectedCertificate, expectedTrust, err := enrollmentControllerCertificate(
		installationID, controllerPrivateKey, issuerPrivateKey, issuerCertificate,
	)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(expectedCertificate)
	defer clear(expectedTrust)
	if !certificateExists {
		if err := writeManagedOnce(root, certificatePath, expectedCertificate); err != nil {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
	} else if certificate, err := readManagedFile(root, certificatePath, maximumCredentialFile); err != nil || !bytes.Equal(certificate, expectedCertificate) {
		clear(certificate)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller certificate is invalid"))
	} else {
		clear(certificate)
	}
	if !trustExists {
		if err := writeManagedOnce(root, trustPath, expectedTrust); err != nil {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
	} else if trust, err := readManagedFile(root, trustPath, maximumCredentialFile); err != nil || !bytes.Equal(trust, expectedTrust) {
		clear(trust)
		return errors.Join(platformcommand.ErrEffectVerification, errors.New("node enrollment controller trust is invalid"))
	} else {
		clear(trust)
	}
	return nil
}

func enrollmentControllerCertificate(
	installationID string,
	privateKey ed25519.PrivateKey,
	issuerPrivateKey ed25519.PrivateKey,
	issuerCertificate *x509.Certificate,
) ([]byte, []byte, error) {
	controllerURI, err := nodev1.ControllerURI(installationID, nodeconfig.DefaultControllerID)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize ||
		len(issuerPrivateKey) != ed25519.PrivateKeySize || issuerCertificate == nil {
		return nil, nil, errors.New("node enrollment controller identity is invalid")
	}
	parsedControllerURI, err := url.Parse(controllerURI)
	issuerPublicKey, ok := issuerCertificate.PublicKey.(ed25519.PublicKey)
	if err != nil || !ok || !bytes.Equal(issuerPrivateKey.Public().(ed25519.PublicKey), issuerPublicKey) ||
		issuerCertificate.CheckSignatureFrom(issuerCertificate) != nil {
		return nil, nil, errors.New("node enrollment controller issuer is invalid")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	serialInput := make([]byte, 0, len(installationID)+len(publicKey)+48)
	serialInput = append(serialInput, "matrix-node-enrollment-controller-certificate/v1\x00"...)
	serialInput = append(serialInput, installationID...)
	serialInput = append(serialInput, publicKey...)
	serialDigest := sha256.Sum256(serialInput)
	clear(serialInput)
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serialDigest[:20]),
		Subject:               pkix.Name{CommonName: "Matrix node enrollment controller"},
		NotBefore:             issuerCertificate.NotBefore,
		NotAfter:              issuerCertificate.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:                  []*url.URL{parsedControllerURI},
	}
	certificateDER, err := x509.CreateCertificate(
		strings.NewReader(""), template, issuerCertificate, publicKey, issuerPrivateKey,
	)
	if err != nil {
		return nil, nil, errors.New("encode node enrollment controller certificate failed")
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	clear(certificateDER)
	trustPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCertificate.Raw})
	if len(certificatePEM) == 0 || len(trustPEM) == 0 {
		clear(certificatePEM)
		clear(trustPEM)
		return nil, nil, errors.New("encode node enrollment controller certificate failed")
	}
	certificatePEM = append(certificatePEM, trustPEM...)
	return certificatePEM, trustPEM, nil
}

func ensureNodeController(root, installationID string, allowCreate bool) error {
	exists, err := managedFileExists(root, filepath.FromSlash(layout.NodeControllerConfiguration))
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		configuration, encoded, err := readNodeController(root, installationID)
		configuration.Clear()
		clear(encoded)
		return err
	}
	if !allowCreate {
		return platformcommand.ErrEffectVerification
	}
	encoded, err := nodeconfig.EncodeController(nodeconfig.EmptyController(installationID))
	if err != nil {
		return platformcommand.ErrEffectVerification
	}
	return writeManagedOnce(root, filepath.FromSlash(layout.NodeControllerConfiguration), encoded)
}

func ensureIAMBootstrap(root, installationID, kind string, entropy io.Reader) (stagedCredentials, error) {
	relative := filepath.FromSlash(layout.IAMBootstrap)
	exists, err := managedFileExists(root, relative)
	if err != nil {
		return stagedCredentials{}, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		content, err := readManagedFile(root, relative, maximumCredentialFile)
		if err != nil {
			return stagedCredentials{}, errors.Join(platformcommand.ErrEffectVerification, err)
		}
		document, err := iamv1.DecodeBootstrapReplayDocument(bytes.NewReader(content))
		clear(content)
		if err != nil || document.InstallationID != installationID || document.Kind != kind {
			return stagedCredentials{}, errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("stored IAM bootstrap is invalid"),
			)
		}
		credentials := credentialsFromBootstrap(document)
		if iamv1.IsLegacyBootstrapReplayDocument(document) {
			platformCredential, err := ensureGeneratedCredential(
				root, layout.PlatformIAMCredential, entropy, "mx1.", false,
			)
			if err != nil {
				credentials.clear()
				return stagedCredentials{}, err
			}
			credentials.services[iamv1.ServicePlatform] = platformCredential
		}
		return credentials, nil
	}

	administratorText, err := randomCredential(entropy, "mxp1.", true)
	if err != nil {
		return stagedCredentials{}, errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	administrator, err := iamv1.NewSecret(administratorText)
	if err != nil {
		return stagedCredentials{}, errors.Join(platformcommand.ErrEffectVerification, err)
	}
	purposes := iamv1.BootstrapServicePurposes()
	if kind == iamv1.ControlPlaneBootstrapKind {
		purposes = iamv1.ControlPlaneBootstrapServicePurposes()
	}
	services := make([]iamv1.BootstrapServiceCredential, 0, len(purposes))
	for _, purpose := range purposes {
		credentialText, err := randomCredential(entropy, "mx1.", false)
		if err != nil {
			return stagedCredentials{}, errors.Join(platformcommand.ErrEffectUnavailable, err)
		}
		credential, err := iamv1.NewSecret(credentialText)
		if err != nil {
			return stagedCredentials{}, errors.Join(platformcommand.ErrEffectVerification, err)
		}
		services = append(services, iamv1.BootstrapServiceCredential{
			Purpose: purpose, PrincipalID: servicePrincipalID(purpose), Credential: credential,
		})
	}
	document := iamv1.BootstrapDocument{
		APIVersion: iamv1.APIVersion, Kind: kind, InstallationID: installationID,
		Organization: iamv1.InitialOrganization{
			ID: "organization-default", DisplayName: "Matrix Organization",
		},
		Administrator: iamv1.InitialAdministrator{
			ID: "principal-admin", LoginName: "admin", DisplayName: "Matrix Administrator",
			Password: administrator,
		},
		Services: services,
	}
	content, err := iamv1.EncodeBootstrapDocument(document)
	if err != nil {
		return stagedCredentials{}, errors.Join(platformcommand.ErrEffectVerification, err)
	}
	if err := writeManagedOnce(root, relative, content); err != nil {
		clear(content)
		return stagedCredentials{}, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	clear(content)
	return credentialsFromBootstrap(document), nil
}

func credentialsFromBootstrap(document iamv1.BootstrapDocument) stagedCredentials {
	result := stagedCredentials{
		administrator: document.Administrator.Password.CopyBytes(),
		services:      make(map[iamv1.ServicePurpose][]byte, len(document.Services)),
	}
	for _, service := range document.Services {
		result.services[service.Purpose] = service.Credential.CopyBytes()
	}
	return result
}

// IAM wrapping material is installation-owned and bound to the sealed
// bootstrap. Staging replay validates the existing material and never
// regenerates it.
func ensureAccessKeyWrappingKeyring(root, installationID string, entropy io.Reader) error {
	relative := filepath.FromSlash(layout.IAMAccessKeyWrappingKeyring)
	exists, err := managedFileExists(root, relative)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		_, err := readAccessKeyWrappingKeyring(root, installationID)
		return err
	}
	scope, err := accessKeyWrappingScope(root, installationID)
	if err != nil {
		return err
	}
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		clear(random)
		return errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	materialText := base64.RawURLEncoding.EncodeToString(random)
	clear(random)
	material, err := iamv1.NewSecret(materialText)
	materialText = ""
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	const keyID = "access-key-wrapping-v1"
	keyring := iamv1.AccessKeyWrappingKeyring{
		APIVersion: iamv1.APIVersion, Kind: "AccessKeyWrappingKeyring",
		Purpose: iamv1.AccessKeyWrappingPurpose, Scope: scope,
		ActiveWrappingKeyID: keyID,
		Keys: []iamv1.AccessKeyWrappingKey{{
			WrappingKeyID: keyID, FormatVersion: 1, KeyMaterial: material,
		}},
	}
	encoded, err := iamv1.EncodeAccessKeyWrappingKeyring(keyring)
	keyring = iamv1.AccessKeyWrappingKeyring{}
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(encoded)
	if err := writeManagedOnce(root, relative, encoded); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return nil
}

func readAccessKeyWrappingKeyring(root, installationID string) (iamv1.AccessKeyWrappingKeyring, error) {
	expected, err := accessKeyWrappingScope(root, installationID)
	if err != nil {
		return iamv1.AccessKeyWrappingKeyring{}, err
	}
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMAccessKeyWrappingKeyring), iamv1.MaxAccessKeyWrappingKeyringBytes)
	if err != nil {
		return iamv1.AccessKeyWrappingKeyring{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	keyring, err := iamv1.DecodeAccessKeyWrappingKeyring(bytes.NewReader(encoded))
	if err != nil || keyring.Scope != expected {
		return iamv1.AccessKeyWrappingKeyring{}, platformcommand.ErrEffectVerification
	}
	return keyring, nil
}

func accessKeyWrappingScope(root, installationID string) (iamv1.AccessKeyWrappingScope, error) {
	sealedInstallationID, bootstrapDigest, err := sealedIAMBootstrapScope(root, installationID)
	if err != nil {
		return iamv1.AccessKeyWrappingScope{}, err
	}
	return iamv1.AccessKeyWrappingScope{InstallationID: sealedInstallationID, BootstrapDigest: bootstrapDigest}, nil
}

func ensureTOTPKeyring(root, installationID string, entropy io.Reader) error {
	relative := filepath.FromSlash(layout.IAMTOTPKeyring)
	exists, err := managedFileExists(root, relative)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		_, err := readTOTPKeyring(root, installationID)
		return err
	}
	scope, err := totpWrappingScope(root, installationID)
	if err != nil {
		return err
	}
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		clear(random)
		return errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	materialText := base64.RawURLEncoding.EncodeToString(random)
	clear(random)
	material, err := iamv1.NewSecret(materialText)
	materialText = ""
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	const keyID = "totp-wrapping-v1"
	keyring := iamv1.TOTPKeyring{
		APIVersion: iamv1.APIVersion, Kind: "TOTPKeyring",
		Purpose: iamv1.TOTPWrappingPurpose, Scope: scope,
		KeysetRevision: 1, ActiveKeyID: keyID,
		Keys: []iamv1.TOTPWrappingKey{{KeyID: keyID, FormatVersion: 1, KeyMaterial: material}},
	}
	encoded, err := iamv1.EncodeTOTPKeyring(keyring)
	keyring = iamv1.TOTPKeyring{}
	if err != nil {
		return errors.Join(platformcommand.ErrEffectVerification, err)
	}
	defer clear(encoded)
	if err := writeManagedOnce(root, relative, encoded); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return nil
}

func readTOTPKeyring(root, installationID string) (iamv1.TOTPKeyring, error) {
	expected, err := totpWrappingScope(root, installationID)
	if err != nil {
		return iamv1.TOTPKeyring{}, err
	}
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMTOTPKeyring), iamv1.MaxTOTPKeyringBytes)
	if err != nil {
		return iamv1.TOTPKeyring{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	keyring, err := iamv1.DecodeTOTPKeyring(bytes.NewReader(encoded))
	if err != nil || keyring.Scope != expected {
		return iamv1.TOTPKeyring{}, platformcommand.ErrEffectVerification
	}
	return keyring, nil
}

func totpWrappingScope(root, installationID string) (iamv1.TOTPWrappingScope, error) {
	sealedInstallationID, bootstrapDigest, err := sealedIAMBootstrapScope(root, installationID)
	if err != nil {
		return iamv1.TOTPWrappingScope{}, err
	}
	return iamv1.TOTPWrappingScope{InstallationID: sealedInstallationID, BootstrapDigest: bootstrapDigest}, nil
}

func sealedIAMBootstrapScope(root, installationID string) (string, string, error) {
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMBootstrap), maximumCredentialFile)
	if err != nil {
		return "", "", platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	document, err := iamv1.DecodeBootstrapReplayDocument(bytes.NewReader(encoded))
	if err != nil || document.InstallationID != installationID {
		return "", "", platformcommand.ErrEffectVerification
	}
	digest, err := iamv1.BootstrapDigest(document)
	if err != nil {
		return "", "", platformcommand.ErrEffectVerification
	}
	return document.InstallationID, digest, nil
}

func ensureSecurityMail(
	root string,
	installationID string,
	entropy io.Reader,
	input platformcommand.SecurityMailInput,
) error {
	if installationv1.ValidateSecurityMailConfiguration(input.Configuration) != nil {
		return platformcommand.ErrEffectVerification
	}
	digest, err := installationv1.SecurityMailConfigurationDigest(input.Configuration)
	if err != nil || digest != input.Digest {
		return platformcommand.ErrEffectVerification
	}
	keyPath := filepath.FromSlash(layout.IAMEmailVerificationKeyring)
	channelPath := filepath.FromSlash(layout.IAMSecurityMailSMTPChannel)
	keyExists, err := managedFileExists(root, keyPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	channelExists, err := managedFileExists(root, channelPath)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if channelExists && !keyExists {
		return platformcommand.ErrEffectVerification
	}
	scope, err := securityMailScope(root, installationID)
	if err != nil {
		return err
	}
	if keyExists {
		if _, err := readEmailVerificationKeyring(root, installationID); err != nil {
			return err
		}
	} else {
		materialBytes := make([]byte, 32)
		if _, err := io.ReadFull(entropy, materialBytes); err != nil {
			clear(materialBytes)
			return errors.Join(platformcommand.ErrEffectUnavailable, err)
		}
		materialText := base64.RawURLEncoding.EncodeToString(materialBytes)
		clear(materialBytes)
		material, err := iamv1.NewSecret(materialText)
		materialText = ""
		if err != nil {
			return platformcommand.ErrEffectVerification
		}
		const keyID = "email-verification-v1"
		keyring := iamv1.EmailVerificationKeyring{
			APIVersion: iamv1.APIVersion, Kind: "EmailVerificationKeyring",
			Purpose: iamv1.EmailVerificationWrappingPurpose, Scope: scope,
			KeysetRevision: 1, ActiveKeyID: keyID,
			Keys: []iamv1.EmailVerificationWrappingKey{{KeyID: keyID, FormatVersion: 1, KeyMaterial: material}},
		}
		encoded, err := iamv1.EncodeEmailVerificationKeyring(keyring)
		keyring = iamv1.EmailVerificationKeyring{}
		if err != nil {
			return platformcommand.ErrEffectVerification
		}
		defer clear(encoded)
		if err := writeManagedOnce(root, keyPath, encoded); err != nil {
			return errors.Join(platformcommand.ErrEffectConflict, err)
		}
	}
	channel := iamv1.SecurityMailSMTPChannel{
		APIVersion: iamv1.APIVersion, Kind: "SecurityMailSMTPChannel",
		Purpose: iamv1.SecurityMailSubmissionPurpose, Scope: scope,
		Host: input.Configuration.Host, Port: input.Configuration.Port,
		TLSMode: input.Configuration.TLSMode, Username: input.Configuration.Username,
		Password: input.Configuration.Password, From: input.Configuration.From,
		TrustedCAPEM: input.Configuration.TrustedCAPEM,
	}
	if channelExists {
		actual, err := readSecurityMailSMTPChannel(root, installationID)
		if err != nil || !equalSecurityMailSMTPChannels(actual, channel) {
			return platformcommand.ErrEffectVerification
		}
		return nil
	}
	encoded, err := iamv1.EncodeSecurityMailSMTPChannel(channel)
	channel = iamv1.SecurityMailSMTPChannel{}
	if err != nil {
		return platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	if err := writeManagedOnce(root, channelPath, encoded); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return nil
}

func equalSecurityMailSMTPChannels(left, right iamv1.SecurityMailSMTPChannel) bool {
	leftEncoded, leftErr := iamv1.EncodeSecurityMailSMTPChannel(left)
	defer clear(leftEncoded)
	rightEncoded, rightErr := iamv1.EncodeSecurityMailSMTPChannel(right)
	defer clear(rightEncoded)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftEncoded, rightEncoded)
}

func securityMailScope(root, installationID string) (iamv1.SecurityMailInstallationScope, error) {
	sealedInstallationID, bootstrapDigest, err := sealedIAMBootstrapScope(root, installationID)
	if err != nil {
		return iamv1.SecurityMailInstallationScope{}, err
	}
	return iamv1.SecurityMailInstallationScope{InstallationID: sealedInstallationID, BootstrapDigest: bootstrapDigest}, nil
}

func readEmailVerificationKeyring(root, installationID string) (iamv1.EmailVerificationKeyring, error) {
	expected, err := securityMailScope(root, installationID)
	if err != nil {
		return iamv1.EmailVerificationKeyring{}, err
	}
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMEmailVerificationKeyring), iamv1.MaxEmailVerificationKeyringBytes)
	if err != nil {
		return iamv1.EmailVerificationKeyring{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	keyring, err := iamv1.DecodeEmailVerificationKeyring(bytes.NewReader(encoded))
	if err != nil || keyring.Scope != expected {
		return iamv1.EmailVerificationKeyring{}, platformcommand.ErrEffectVerification
	}
	return keyring, nil
}

func readSecurityMailSMTPChannel(root, installationID string) (iamv1.SecurityMailSMTPChannel, error) {
	expected, err := securityMailScope(root, installationID)
	if err != nil {
		return iamv1.SecurityMailSMTPChannel{}, err
	}
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMSecurityMailSMTPChannel), iamv1.MaxSecurityMailSMTPChannelBytes)
	if err != nil {
		return iamv1.SecurityMailSMTPChannel{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	channel, err := iamv1.DecodeSecurityMailSMTPChannel(bytes.NewReader(encoded))
	if err != nil || channel.Scope != expected {
		return iamv1.SecurityMailSMTPChannel{}, platformcommand.ErrEffectVerification
	}
	return channel, nil
}

// The local issuing key is installation-owned, not a service credential or
// caller-selected recovery target. Replay preserves it and the bootstrap bytes.
func ensureLocalCredentialRecoveryAuthority(root, installationID string, entropy io.Reader) error {
	scope, err := localCredentialRecoveryScope(root, installationID)
	if err != nil {
		return err
	}
	exists, err := managedFileExists(root, filepath.FromSlash(layout.IAMLocalRecoveryAuthority))
	if err != nil {
		return platformcommand.ErrEffectVerification
	}
	if exists {
		_, err := readLocalCredentialRecoveryAuthority(root, installationID)
		return err
	}
	key, err := randomCredential(entropy, "", false)
	if err != nil {
		return platformcommand.ErrEffectUnavailable
	}
	secret, err := iamv1.NewSecret(key)
	key = ""
	if err != nil {
		return platformcommand.ErrEffectVerification
	}
	authority := iamv1.LocalCredentialRecoveryAuthority{
		APIVersion:    iamv1.APIVersion,
		Kind:          "LocalCredentialRecoveryAuthority",
		Purpose:       iamv1.LocalCredentialRecoveryPurpose,
		Scope:         scope,
		CapabilityKey: secret,
	}
	encoded, err := iamv1.EncodeLocalCredentialRecoveryAuthority(authority)
	if err != nil {
		return platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	if writeManagedOnce(root, filepath.FromSlash(layout.IAMLocalRecoveryAuthority), encoded) != nil {
		return platformcommand.ErrEffectConflict
	}
	return nil
}

func readLocalCredentialRecoveryAuthority(
	root, installationID string,
) (iamv1.LocalCredentialRecoveryAuthority, error) {
	scope, err := localCredentialRecoveryScope(root, installationID)
	if err != nil {
		return iamv1.LocalCredentialRecoveryAuthority{}, err
	}
	encoded, err := readManagedFile(
		root, filepath.FromSlash(layout.IAMLocalRecoveryAuthority), iamv1.MaxLocalCredentialRecoveryBytes,
	)
	if err != nil {
		return iamv1.LocalCredentialRecoveryAuthority{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	authority, err := iamv1.DecodeLocalCredentialRecoveryAuthority(bytes.NewReader(encoded))
	if err != nil || authority.Scope != scope {
		return iamv1.LocalCredentialRecoveryAuthority{}, platformcommand.ErrEffectVerification
	}
	return authority, nil
}

func localCredentialRecoveryScope(root, installationID string) (iamv1.LocalCredentialRecoveryScope, error) {
	encoded, err := readManagedFile(root, filepath.FromSlash(layout.IAMBootstrap), maximumCredentialFile)
	if err != nil {
		return iamv1.LocalCredentialRecoveryScope{}, platformcommand.ErrEffectVerification
	}
	defer clear(encoded)
	document, err := iamv1.DecodeBootstrapReplayDocument(bytes.NewReader(encoded))
	if err != nil || document.InstallationID != installationID {
		return iamv1.LocalCredentialRecoveryScope{}, platformcommand.ErrEffectVerification
	}
	digest, err := iamv1.BootstrapDigest(document)
	if err != nil {
		return iamv1.LocalCredentialRecoveryScope{}, platformcommand.ErrEffectVerification
	}
	return iamv1.LocalCredentialRecoveryScope{
		InstallationID:  document.InstallationID,
		BootstrapDigest: digest,
		AccountID:       document.Organization.ID,
		PrincipalID:     document.Administrator.ID,
	}, nil
}

func (credentials *stagedCredentials) clear() {
	if credentials == nil {
		return
	}
	clear(credentials.administrator)
	for purpose, credential := range credentials.services {
		clear(credential)
		delete(credentials.services, purpose)
	}
}

func servicePrincipalID(purpose iamv1.ServicePurpose) iamv1.PrincipalID {
	switch purpose {
	case iamv1.ServiceIAM:
		return "service-iam"
	case iamv1.ServicePlatform:
		return "service-platform"
	case iamv1.ServicePaaS:
		return "service-paas"
	case iamv1.ServiceDevOps:
		return "service-devops"
	case iamv1.ServiceAudit:
		return "service-audit"
	case iamv1.ServiceInstallationVerifier:
		return "service-installation-verifier"
	default:
		panic("closed IAM service purpose is unsupported")
	}
}

func ensureRandomHex(root, relative string, entropy io.Reader) ([]byte, error) {
	path := filepath.FromSlash(relative)
	exists, err := managedFileExists(root, path)
	if err != nil {
		return nil, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		content, err := readManagedFile(root, path, 64)
		decoded, decodeErr := hex.DecodeString(string(content))
		clear(decoded)
		if err != nil || decodeErr != nil || len(content) != 64 {
			clear(content)
			return nil, errors.Join(platformcommand.ErrEffectVerification, errors.New("stored key is invalid"))
		}
		return content, nil
	}
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		clear(random)
		return nil, errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	content := []byte(hex.EncodeToString(random))
	clear(random)
	if err := writeManagedOnce(root, path, content); err != nil {
		clear(content)
		return nil, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return content, nil
}

func ensureGeneratedCredential(
	root, relative string,
	entropy io.Reader,
	prefix string,
	password bool,
) ([]byte, error) {
	path := filepath.FromSlash(relative)
	exists, err := managedFileExists(root, path)
	if err != nil {
		return nil, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		content, err := readManagedFile(root, path, maximumCredentialFile)
		if err != nil || !validGeneratedCredential(content, prefix, password) {
			clear(content)
			return nil, errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("stored generated credential is invalid"),
			)
		}
		return content, nil
	}
	text, err := randomCredential(entropy, prefix, password)
	if err != nil {
		return nil, errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	content := []byte(text)
	text = ""
	if err := writeManagedOnce(root, path, content); err != nil {
		clear(content)
		return nil, errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return content, nil
}

func randomCredential(entropy io.Reader, prefix string, password bool) (string, error) {
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		clear(random)
		return "", errors.New("generate installation credential failed")
	}
	result := prefix + base64.RawURLEncoding.EncodeToString(random)
	clear(random)
	if password {
		result += "-Aa1!"
	}
	return result, nil
}

func validGeneratedCredential(content []byte, prefix string, password bool) bool {
	suffix := ""
	if password {
		suffix = "-Aa1!"
	}
	if len(content) != len(prefix)+43+len(suffix) ||
		!bytes.HasPrefix(content, []byte(prefix)) ||
		!bytes.HasSuffix(content, []byte(suffix)) {
		return false
	}
	encoded := content[len(prefix) : len(prefix)+43]
	decoded, err := base64.RawURLEncoding.DecodeString(string(encoded))
	defer clear(decoded)
	return err == nil && len(decoded) == 32 &&
		bytes.Equal(encoded, []byte(base64.RawURLEncoding.EncodeToString(decoded)))
}

type databaseEndpoint string

const (
	controlDatabase databaseEndpoint = "postgres:5432"
	managedDatabase databaseEndpoint = "product-db:5432"
)

func (db databaseEndpoint) ensureRuntimeDSN(root, relative, role string, entropy io.Reader) error {
	path := filepath.FromSlash(relative)
	exists, err := managedFileExists(root, path)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if exists {
		content, err := readManagedFile(root, path, maximumCredentialFile)
		if err != nil || db.validateDatabaseDSN(string(content), role) != nil {
			clear(content)
			return errors.Join(
				platformcommand.ErrEffectVerification,
				errors.New("stored database credential is invalid"),
			)
		}
		clear(content)
		return nil
	}
	password, err := randomCredential(entropy, "mxp1.", false)
	if err != nil {
		return errors.Join(platformcommand.ErrEffectUnavailable, err)
	}
	content := []byte(db.formatDatabaseDSN(role, []byte(password)))
	password = ""
	defer clear(content)
	if err := writeManagedOnce(root, path, content); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return nil
}

func (db databaseEndpoint) ensureExactDSN(root, relative, role string, password []byte) error {
	content := []byte(db.formatDatabaseDSN(role, password))
	defer clear(content)
	if err := writeManagedOnce(root, filepath.FromSlash(relative), content); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	return nil
}

func (db databaseEndpoint) formatDatabaseDSN(role string, password []byte) string {
	value := &url.URL{
		Scheme: "postgresql", User: url.UserPassword(role, string(password)),
		Host: string(db), Path: "/matrix",
	}
	query := value.Query()
	query.Set("sslmode", "disable")
	value.RawQuery = query.Encode()
	return value.String()
}

func (db databaseEndpoint) validateDatabaseDSN(content, role string) error {
	value, err := url.Parse(content)
	if err != nil || value.Scheme != "postgresql" || value.Host != string(db) ||
		value.Path != "/matrix" || value.User == nil || value.User.Username() != role ||
		value.Query().Get("sslmode") != "disable" || len(value.Query()) != 1 ||
		value.Fragment != "" {
		return errors.New("database DSN is invalid")
	}
	password, found := value.User.Password()
	if !found || !validGeneratedCredential([]byte(password), "mxp1.", false) ||
		strings.ContainsAny(content, "\r\n\x00") {
		return errors.New("database DSN credential is invalid")
	}
	return nil
}

func ensureDevOpsStorage(plan platformcommand.InstallPlan, entropy io.Reader) error {
	for _, directory := range []string{
		"config/devops", layout.DevOpsSourceTrustRoot,
		"data/devops", layout.DevOpsSourceArchiveRoot,
		layout.DevOpsExecutorSpoolRoot,
		"secrets/devops", layout.DevOpsWebhookCredentialRoot,
		layout.DevOpsFetchCredentialRoot, layout.DevOpsReportCredentialRoot,
		layout.DevOpsExecutorPKIRoot,
	} {
		if _, err := ensureManagedDirectory(plan.Root, filepath.FromSlash(directory)); err != nil {
			return err
		}
	}
	credential, err := ensureGeneratedCredential(
		plan.Root, layout.DevOpsIAMCredential, entropy, "mx1.", false,
	)
	if err != nil {
		return err
	}
	defer clear(credential)
	if err := writeManagedOnce(
		plan.Root, filepath.FromSlash(layout.DevOpsAuditCredential), credential,
	); err != nil {
		return errors.Join(platformcommand.ErrEffectConflict, err)
	}
	if err := ensureDevOpsExecutorPKI(plan, entropy); err != nil {
		return err
	}
	return nil
}

func (db databaseEndpoint) devOpsLogins(root string, entropy io.Reader) error {
	for _, login := range []struct {
		path string
		role string
	}{
		{path: layout.DevOpsAPI, role: "matrix_devops_api_login"},
		{path: layout.DevOpsCheckReporter, role: "matrix_devops_check_reporter_login"},
		{path: layout.DevOpsSourceFetcher, role: "matrix_devops_source_fetcher_login"},
		{path: layout.DevOpsSourceObserver, role: "matrix_devops_source_observer_login"},
		{path: layout.DevOpsWorker, role: "matrix_devops_worker_login"},
	} {
		if err := db.ensureRuntimeDSN(root, login.path, login.role, entropy); err != nil {
			return err
		}
	}
	return nil
}
