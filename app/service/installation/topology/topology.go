// Package topology compiles the one closed Phase 1 Matrix platform topology
// into deterministic Compose JSON. It intentionally has no caller-provided
// service, command, environment, mount, network, or provider-native input.
package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/internal/externalrequest"
)

const (
	ContractVersion                        = "matrix-platform-compose/v1"
	NodeEnrollmentIngressPort              = uint16(8443)
	NodeEnrollmentIngressTargetPort        = uint16(9443)
	NodeEnrollmentIngressLoopbackPort      = uint16(9081)
	NodeEnrollmentIngressCertificateTarget = "/usr/local/apisix/conf/cert/ssl_PLACE_HOLDER.crt"
	NodeEnrollmentIngressPrivateKeyTarget  = "/usr/local/apisix/conf/cert/ssl_PLACE_HOLDER.key"
)
const (
	DevOpsExecutorGatewayServerName = "devops-executor-gateway"
	devOpsExecutorAdminPort         = uint16(8443)
	devOpsExecutorRunnerPort        = uint16(8444)
)

const legacyProductlessContractDigest = "sha256:6f8e3bd951426da4033b3234f2b8fcebd053a9b809d98c8a3476962062a0cf2f"

// Already installed handbook.4 uses this authenticated source topology.
// Retain only its missing endpoint-image input for upgrade/rollback inspection.
const directMySQLContractDigest = "sha256:7cb0360dd17ee421b4d4dfbf58e006e236f3f86e9d1495bebeb90f521ebfa73d"
const mysqlEndpointImagesEnvironment = "MATRIX_PAAS_WORKER_MANAGED_MYSQL_ENDPOINT_IMAGE_IDS"
const productEndpointImagesEnvironment = "MATRIX_PAAS_WORKER_MANAGED_PRODUCT_ENDPOINT_IMAGE_IDS"
const logstashImagesEnvironment = "MATRIX_PAAS_WORKER_MANAGED_LOGSTASH_IMAGE_IDS"
const kibanaImagesEnvironment = "MATRIX_PAAS_WORKER_MANAGED_KIBANA_IMAGE_IDS"
const redisImagesEnvironment = "MATRIX_PAAS_WORKER_MANAGED_REDIS_IMAGE_IDS"
const sixManagedProductsContractDigest = "sha256:a5e88ed17c95e286c9b028d10a669f459f2c280612bc37314fbcf152ec840c6c"

// Accepted seven-product installations predate browser cookie transport.
const bearerOnlyContractDigest = "sha256:f109f3d65a99228e5af69b9f606630ac9cafb9fa316b35b360cd373cc5f231a6"
const fiveManagedProductsContractDigest = "sha256:14d8147b81e9a642c798a6a043c56265d770c0b433e9146729a022291aaaf52d"

// Installed handbook.5 already uses isolated MySQL, without Logstash.
const fourManagedProductsContractDigest = "sha256:1744ab1eed4536c0aaa99a8e8b2b0bb6328b67139bafcf431996f4800883575f"

type compileProfile uint8

const (
	currentProfile compileProfile = iota
	legacyProductlessProfile
)

type Options struct {
	InstallationID   string
	Root             string
	Listener         string
	Port             uint16
	NorthboundOrigin string
}

type Result struct {
	ProjectName    string
	ContractDigest string
	ComposeJSON    []byte
}

type contract struct {
	Version       string          `json:"version"`
	Substitutions []string        `json:"substitutions"`
	Compose       composeDocument `json:"compose"`
}

var platformServiceNames = []string{
	"apisix", "audit", "devops-api", "devops-audit-dispatcher",
	"devops-build-worker", "devops-check-reporter", "devops-executor-gateway",
	"devops-source-fetcher", "devops-source-observer", "iam",
	"iam-access-analysis-worker", "iam-audit-dispatcher", "iam-notification-dispatcher",
	"matrix-ui", "paas-api", "paas-audit-dispatcher", "paas-worker", "platform-api", "postgres",
}

func DevOpsBuildWorkerIdentity(installationID string) string {
	return "spiffe://matrix.xiak.com/installations/" +
		strings.TrimPrefix(installationID, "mxi-") + "/devops/build-worker"
}

func DevOpsRunnerNamespace(installationID string) string {
	return "spiffe://matrix.xiak.com/installations/" +
		strings.TrimPrefix(installationID, "mxi-") + "/devops/runners"
}

const (
	enrollmentIssuerCertificateEnvironment           = "MATRIX_PAAS_ENROLLMENT_ISSUER_CERTIFICATE_FILE"
	enrollmentIssuerPrivateKeyEnvironment            = "MATRIX_PAAS_ENROLLMENT_ISSUER_PRIVATE_KEY_FILE"
	enrollmentIssuerCertificateTarget                = "/run/matrix/node-enrollment-issuer.der"
	enrollmentIssuerPrivateKeyTarget                 = "/run/matrix/node-enrollment-issuer-key.der"
	enrollmentControllerCertificateEnvironment       = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_CERTIFICATE_FILE"
	enrollmentControllerPrivateKeyEnvironment        = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_PRIVATE_KEY_FILE"
	enrollmentControllerTrustEnvironment             = "MATRIX_PAAS_ENROLLMENT_CONTROLLER_TRUST_FILE"
	workerEnrollmentControllerCertificateEnvironment = "MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_CERTIFICATE_FILE"
	workerEnrollmentControllerPrivateKeyEnvironment  = "MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_PRIVATE_KEY_FILE"
	workerEnrollmentControllerTrustEnvironment       = "MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_TRUST_FILE"
)

// Only IAM can read the operator's registrations. A directory mount
// supports atomic file replacement followed by an IAM restart.
func mountFederation(services map[string]serviceConfig, root string) {
	iam := services["iam"]
	iam.Environment["MATRIX_IAM_FEDERATION_FILE"] = "/run/matrix/federation/providers.json"
	iam.Volumes = append(iam.Volumes, bind(path.Join(root, layout.IAMFederationDirectory), "/run/matrix/federation", true))
	services["iam"] = iam
}

func ContractDigest() string {
	return ContractFor(release.Manifest{Kind: release.ManifestKind})
}

// The standalone topology shipped before live directory admission. Rebuild
// its authenticated source for recovery only. It cannot host new admissions.
const managedControlDigest = "sha256:eb1e73eb3185244771832ca37a74ade21cf8dd991ae23a089fcc5cf955c77ca1"

func managedControl(m release.Manifest) bool {
	return m.Kind == release.ControlPlaneManifestKind && m.TopologyDigest == managedControlDigest
}

// SupportsManagedServices also admits the verified, installed first gateway
// for ongoing operations on its existing product class.
func SupportsManagedServices(m release.Manifest) bool {
	return managedControl(m) || m.Kind == release.ControlPlaneManifestKind && SupportsApplicationGateway(m)
}

const staticControlDigest = "sha256:13269e528c6cd9768c8f9db528d27215916b790c30e17a6d4fb77a12d569babe"

func staticControl(m release.Manifest) bool {
	return m.Kind == release.ControlPlaneManifestKind && m.TopologyDigest == staticControlDigest
}

// ControlPlaneContractDigest is independent of tenant images and runtime inputs.
func ControlPlaneContractDigest() string {
	return ContractFor(release.Manifest{Kind: release.ControlPlaneManifestKind})
}

// Before user federation the signed host already supported the live product
// gateway. Its authenticated topology remains an upgrade and rollback source.
func directoryContract(m release.Manifest) contract {
	if m.HasServiceBindings() {
		return describeProducts(m.Kind, m.Products)
	}
	return describeContract(m.Kind)
}

func installedDirectoryHost(m release.Manifest) bool {
	return (m.Kind == release.ControlPlaneManifestKind || m.Kind == release.ManifestKind) &&
		m.TopologyDigest == contractDescriptionDigest(directoryContract(m))
}

func federationContract(m release.Manifest) contract {
	c := directoryContract(m)
	mountFederation(c.Compose.Services, "/matrix-installation-root")
	return c
}

// The installed predecessor already mounts the IAM registry, but its
// gateway inherits the host's worker count. Reproduce it only for lifecycle reads.
func installedFederationHost(m release.Manifest) bool {
	return (m.Kind == release.ControlPlaneManifestKind || m.Kind == release.ManifestKind) &&
		m.TopologyDigest == contractDescriptionDigest(federationContract(m))
}

func SupportsFederation(m release.Manifest) bool {
	return SupportsCandidateContract(m) || installedFederationHost(m)
}

func SupportsApplicationGateway(m release.Manifest) bool {
	return SupportsFederation(m) || installedDirectoryHost(m)
}

// OpenResty auto sizes against host CPUs, not the gateway's one CPU and
// 512 MiB cgroup. Keep the limit in both the signed contract and Compose.
func boundGatewayWorkers(services map[string]serviceConfig) {
	services["apisix"].Environment["APISIX_WORKER_PROCESSES"] = "1"
}

func ContractFor(manifest release.Manifest) string {
	c := federationContract(manifest)
	boundGatewayWorkers(c.Compose.Services)
	return contractDescriptionDigest(c)
}

// SupportsCandidateContract checks the topology of an authenticated new
// release. Installed predecessors remain confined to ValidateInstalledContract.
func SupportsCandidateContract(manifest release.Manifest) bool {
	return (manifest.Kind == release.ManifestKind || manifest.Kind == release.ControlPlaneManifestKind) &&
		manifest.TopologyDigest == ContractFor(manifest)
}

func contractDescriptionDigest(value contract) string {
	content, err := json.Marshal(value)
	if err != nil {
		panic("static platform topology contract cannot be encoded")
	}
	digest := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func bearerOnlyContractDescription() contract {
	previous := contractDescription()
	for _, name := range []string{"iam", "audit", "paas-api", "devops-api"} {
		delete(previous.Compose.Services[name].Environment, "MATRIX_BROWSER_ORIGIN")
	}
	return previous
}

func contractDescription() contract {
	return describeContract(release.ManifestKind)
}

func describeContract(kind string) contract {
	var products []release.Product
	if kind == release.ManifestKind {
		products = []release.Product{release.ApplicationPaaSProduct("v0.0.0"), release.DevOpsProduct("v0.0.0")}
	}
	return describeProducts(kind, products)
}

func describeProducts(kind string, products []release.Product) contract {
	options := Options{
		InstallationID:   "mxi-00000000000000000000000000000000",
		Root:             "/matrix-installation-root",
		Listener:         "0.0.0.0",
		Port:             1,
		NorthboundOrigin: "http://matrix.example.test:1",
	}
	manifest := release.Manifest{Kind: kind, Release: release.ReleaseIdentity{
		ID: "matrix-v0.0.0-000000000000", SourceCommit: strings.Repeat("0", 40),
		BuildID: "matrix-release-build",
	}}
	manifest.Products = products
	images := make(map[string]string, len(release.RequiredImages(manifest.Products)))
	for _, requirement := range release.RequiredImages(manifest.Products) {
		sourceDigest := "sha256:" + strings.Repeat("0", 64)
		image := release.Image{
			Component: requirement.Component, Purpose: requirement.Purpose,
			ImageID: sourceDigest, SourceDigest: sourceDigest,
			LocalReference: release.LocalImageReference(
				requirement.Component, sourceDigest,
			),
		}
		images[requirement.Component] = image.RuntimeReference()
		manifest.Images = append(manifest.Images, image)
	}
	document := composeDocument{
		Name:     "matrix-00000000000000000000000000000000",
		Services: compileServices(manifest, images, options, currentProfile),
		Networks: map[string]networkConfig{
			"control":     {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-control")},
			"edge":        {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-edge")},
			"mail-egress": {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-mail-egress")},
			"management":  {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-management")},
			"source":      {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-source")},
			"web":         {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-web")},
		},
	}
	substitutions := []string{
		"installationId", "installationRoot", "listenerAddress", "listenerPort", "northboundOrigin",
		"releaseId", "releaseBuildId", "sourceCommit", "signedImageIds",
	}
	if kind == release.ControlPlaneManifestKind {
		delete(document.Networks, "management")
		delete(document.Networks, "source")
	} else {
		if manifest.HasServiceBindings() && !manifest.IncludesProduct(release.ProductDevOps) {
			delete(document.Networks, "source")
		}
		substitutions = append(substitutions, "verificationArtifactDigest")
	}
	return contract{Version: ContractVersion, Substitutions: substitutions, Compose: document}
}

func Compile(manifest release.Manifest, options Options) (Result, error) {
	if err := release.ValidateManifest(manifest); err != nil {
		return Result{}, fmt.Errorf("release manifest cannot supply platform topology: %w", err)
	}
	if !SupportsCandidateContract(manifest) {
		return Result{}, errors.New("release topology contract digest is unsupported")
	}
	return compileProductTopology(manifest, options, true)
}

func compileProductTopology(manifest release.Manifest, options Options, isolatedMySQL bool) (Result, error) {
	if err := validateOptions(options); err != nil {
		return Result{}, err
	}
	if manifest.IncludesProduct(release.ProductDevOps) &&
		options.Port == devOpsExecutorRunnerPort {
		return Result{}, errors.New("platform listener port conflicts with the DevOps runner listener")
	}
	if manifest.IncludesProduct(release.ProductApplicationPaaS) && options.Port == NodeEnrollmentIngressPort {
		return Result{}, errors.New("platform listener port conflicts with the node enrollment listener")
	}
	images := make(map[string]string, len(manifest.Images))
	for _, image := range manifest.Images {
		images[image.Component] = image.RuntimeReference()
	}
	document := composeDocument{
		Name:     "matrix-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		Services: compileServices(manifest, images, options, currentProfile),
		Networks: map[string]networkConfig{
			"control":     {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-control")},
			"edge":        {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-edge")},
			"mail-egress": {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-mail-egress")},
			"management":  {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-management")},
			"web":         {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-web")},
		},
	}
	if manifest.Kind == release.ControlPlaneManifestKind {
		delete(document.Networks, "management")
	}
	if manifest.IncludesProduct(release.ProductDevOps) {
		document.Networks["source"] = networkConfig{
			Internal: false,
			Labels: ownershipLabels(
				options.InstallationID, manifest.Release.ID, "network-source",
			),
		}
	}
	if !isolatedMySQL {
		delete(document.Services["paas-worker"].Environment, mysqlEndpointImagesEnvironment)
	}
	if SupportsCandidateContract(manifest) {
		mountFederation(document.Services, options.Root)
		boundGatewayWorkers(document.Services)
	} else if installedFederationHost(manifest) {
		mountFederation(document.Services, options.Root)
	} else if !installedDirectoryHost(manifest) && !staticControl(manifest) && !managedControl(manifest) {
		for _, name := range []string{"iam", "audit", "paas-api", "devops-api"} {
			delete(document.Services[name].Environment, "MATRIX_BROWSER_ORIGIN")
		}
	}
	content, err := json.Marshal(document)
	if err != nil {
		return Result{}, errors.New("encode platform Compose topology failed")
	}
	return Result{
		ProjectName: document.Name, ContractDigest: manifest.TopologyDigest, ComposeJSON: content,
	}, nil
}

// ValidateInstalledContract admits only the current topology contract or the
// exact accepted installed predecessors. New candidates use their own digest.
func ValidateInstalledContract(manifest release.Manifest) error {
	if err := release.ValidateInstalledManifest(manifest); err != nil {
		return errors.New("installed release manifest contract is unsupported")
	}
	if staticControl(manifest) || managedControl(manifest) || installedDirectoryHost(manifest) || installedFederationHost(manifest) {
		return nil
	}
	if manifest.Kind == release.ControlPlaneManifestKind || manifest.HasServiceBindings() {
		if manifest.TopologyDigest != ContractFor(manifest) {
			return errors.New("installed topology contract digest is unsupported")
		}
		return nil
	}
	expected := ContractDigest()
	if manifest.TopologyDigest == bearerOnlyContractDigest {
		expected = bearerOnlyContractDigest
		if contractDescriptionDigest(bearerOnlyContractDescription()) != expected {
			return errors.New("installed bearer-only topology implementation is unsupported")
		}
	}
	if release.IsSixManagedProductsManifest(manifest) {
		previous := bearerOnlyContractDescription()
		delete(previous.Compose.Services["paas-worker"].Environment, redisImagesEnvironment)
		expected = sixManagedProductsContractDigest
		if contractDescriptionDigest(previous) != expected {
			return errors.New("installed ELK topology implementation is unsupported")
		}
	}
	if release.IsFiveManagedProductsManifest(manifest) {
		previous := bearerOnlyContractDescription()
		delete(previous.Compose.Services["paas-worker"].Environment, redisImagesEnvironment)
		delete(previous.Compose.Services["paas-worker"].Environment, kibanaImagesEnvironment)
		expected = fiveManagedProductsContractDigest
		if contractDescriptionDigest(previous) != expected {
			return errors.New("installed five-product topology implementation is unsupported")
		}
	}
	if release.IsFourManagedProductsManifest(manifest) {
		previous := bearerOnlyContractDescription()
		delete(previous.Compose.Services["paas-worker"].Environment, redisImagesEnvironment)
		delete(previous.Compose.Services["paas-worker"].Environment, kibanaImagesEnvironment)
		delete(previous.Compose.Services["paas-worker"].Environment, logstashImagesEnvironment)
		delete(previous.Compose.Services["paas-worker"].Environment, productEndpointImagesEnvironment)
		expected = fourManagedProductsContractDigest
		if manifest.TopologyDigest == directMySQLContractDigest {
			delete(previous.Compose.Services["paas-worker"].Environment, mysqlEndpointImagesEnvironment)
			expected = directMySQLContractDigest
		}
		if contractDescriptionDigest(previous) != expected {
			return errors.New("installed four-product topology implementation is unsupported")
		}
	}
	if release.IsLegacyProductlessManifest(manifest) {
		expected = legacyProductlessContractDigest
		if legacyProductlessImplementationDigest() != expected {
			return errors.New("installed release topology implementation is unsupported")
		}
	}
	if manifest.TopologyDigest != expected {
		return errors.New("installed release topology contract digest is unsupported")
	}
	return nil
}

// CompileInstalled reconstructs provider input for authenticated lifecycle
// source, rollback, and recovery releases. It is intentionally separate from
// the strict current Compile entry point used by installation candidates.
func CompileInstalled(manifest release.Manifest, options Options) (Result, error) {
	if err := ValidateInstalledContract(manifest); err != nil {
		return Result{}, err
	}
	if !release.IsLegacyProductlessManifest(manifest) {
		if staticControl(manifest) || managedControl(manifest) || installedDirectoryHost(manifest) || installedFederationHost(manifest) || manifest.TopologyDigest == bearerOnlyContractDigest || release.IsFiveManagedProductsManifest(manifest) || release.IsSixManagedProductsManifest(manifest) {
			return compileProductTopology(manifest, options, true)
		}
		if release.IsFourManagedProductsManifest(manifest) {
			return compileProductTopology(manifest, options, manifest.TopologyDigest != directMySQLContractDigest)
		}
		return Compile(manifest, options)
	}
	if err := validateLegacyOptions(options); err != nil {
		return Result{}, err
	}
	images := make(map[string]string, len(manifest.Images))
	for _, image := range manifest.Images {
		images[image.Component] = image.ImageID
	}
	document := composeDocument{
		Name: "matrix-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		Services: compileServices(
			manifest, images, options, legacyProductlessProfile,
		),
		Networks: map[string]networkConfig{
			"control": {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-control")},
			"edge":    {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-edge")},
			"web":     {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-web")},
		},
	}
	content, err := json.Marshal(document)
	if err != nil {
		return Result{}, errors.New("encode installed platform Compose topology failed")
	}
	return Result{
		ProjectName: document.Name, ContractDigest: legacyProductlessContractDigest,
		ComposeJSON: content,
	}, nil
}

func legacyProductlessImplementationDigest() string {
	content, err := json.Marshal(legacyProductlessContractDescription())
	if err != nil {
		panic("static legacy platform topology contract cannot be encoded")
	}
	digest := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(digest[:])
}

func legacyProductlessContractDescription() contract {
	options := Options{
		InstallationID: "mxi-00000000000000000000000000000000",
		Root:           "/matrix-installation-root",
		Listener:       "0.0.0.0",
		Port:           1,
	}
	manifest := release.Manifest{Release: release.ReleaseIdentity{
		ID: "matrix-v0.0.0-000000000000", SourceCommit: strings.Repeat("0", 40),
		BuildID: "matrix-release-build",
	}}
	components := []string{
		"apisix", "audit", "iam", "paas", "paas-ui", "postgres", "verification",
	}
	images := make(map[string]string, len(components))
	for _, component := range components {
		images[component] = "sha256:" + strings.Repeat("0", 64)
		purpose := release.ImagePlatform
		if component == "verification" {
			purpose = release.ImageWorkload
		}
		manifest.Images = append(manifest.Images, release.Image{
			Component: component, Purpose: purpose,
			SourceDigest: "sha256:" + strings.Repeat("0", 64),
		})
	}
	document := composeDocument{
		Name: "matrix-00000000000000000000000000000000",
		Services: compileServices(
			manifest, images, options, legacyProductlessProfile,
		),
		Networks: map[string]networkConfig{
			"control": {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-control")},
			"edge":    {Internal: false, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-edge")},
			"web":     {Internal: true, Labels: ownershipLabels(options.InstallationID, manifest.Release.ID, "network-web")},
		},
	}
	return contract{
		Version: ContractVersion,
		Substitutions: []string{
			"installationId", "installationRoot", "listenerAddress", "listenerPort",
			"releaseId", "releaseBuildId", "sourceCommit", "signedImageIds",
			"verificationArtifactDigest",
		},
		Compose: document,
	}
}

func validateOptions(options Options) error {
	if strings.HasPrefix(options.NorthboundOrigin, "https://") && options.Listener != "127.0.0.1" {
		return errors.New("HTTPS proxy ingress must bind to IPv4 loopback")
	}
	return errors.Join(
		validateLegacyOptions(options),
		ValidateNorthboundOrigin(options.NorthboundOrigin, options.Port),
	)
}

func validateLegacyOptions(options Options) error {
	var problems []error
	problems = append(problems, lifecycle.ValidateInstallationID(options.InstallationID))
	if options.Root == "" || len(options.Root) > 4096 || !path.IsAbs(options.Root) ||
		path.Clean(options.Root) != options.Root || options.Root == "/" ||
		strings.ContainsAny(options.Root, "\\$\x00\r\n") {
		problems = append(problems, errors.New("platform installation root is invalid"))
	}
	address, err := netip.ParseAddr(options.Listener)
	if err != nil || !address.Is4() || address.IsMulticast() || address.String() != options.Listener {
		problems = append(problems, errors.New("platform listener address is invalid"))
	}
	if options.Port == 0 {
		problems = append(problems, errors.New("platform listener port is invalid"))
	}
	if options.NorthboundOrigin != "" && externalrequest.ValidateOrigin(options.NorthboundOrigin) != nil {
		problems = append(problems, errors.New("platform northbound origin is invalid"))
	}
	return errors.Join(problems...)
}

// CanonicalNorthboundOrigin accepts the ordinary HTTPS URL supplied by an
// operator and seals its explicit port for request signatures and lifecycle
// replay. Paths, credentials and other URL components are never discarded.
func CanonicalNorthboundOrigin(origin string, listenerPort uint16) (string, error) {
	parsed, err := url.Parse(origin)
	if err == nil && parsed.Scheme == "https" && parsed.Host != "" &&
		origin == "https://"+parsed.Host &&
		parsed.Port() == "" && !strings.HasSuffix(parsed.Host, ":") {
		parsed.Host += ":443"
		origin = parsed.String()
	}
	if err := ValidateNorthboundOrigin(origin, listenerPort); err != nil {
		return "", err
	}
	return origin, nil
}

// NorthboundListener derives the transport boundary from the sealed origin.
// HTTPS is terminated by an operator-owned local proxy (e.g. cloudflared).
// Its plaintext origin is never published on an external host interface.
func NorthboundListener(origin string) string {
	if strings.HasPrefix(origin, "https://") {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

// ValidateNorthboundOrigin admits direct HTTP on the listener port, or HTTPS
// terminated by a local proxy on an independently specified public port.
// Forwarded headers cannot select either the public origin or this mode.
func ValidateNorthboundOrigin(origin string, listenerPort uint16) error {
	if externalrequest.ValidateOrigin(origin) != nil || listenerPort == 0 {
		return errors.New("platform northbound origin is invalid")
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return errors.New("platform northbound origin is invalid")
	}
	host, port, err := net.SplitHostPort(parsed.Host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || number == 0 || strconv.FormatUint(number, 10) != port ||
		(parsed.Scheme == "http" && number != uint64(listenerPort)) {
		return errors.New("platform northbound origin is invalid")
	}
	return nil
}

type composeDocument struct {
	Name     string                   `json:"name"`
	Services map[string]serviceConfig `json:"services"`
	Networks map[string]networkConfig `json:"networks"`
}

type serviceConfig struct {
	Image       string                `json:"image"`
	PullPolicy  string                `json:"pull_policy"`
	Restart     string                `json:"restart"`
	User        string                `json:"user,omitempty"`
	ReadOnly    bool                  `json:"read_only,omitempty"`
	Init        bool                  `json:"init,omitempty"`
	Entrypoint  []string              `json:"entrypoint,omitempty"`
	Environment map[string]string     `json:"environment,omitempty"`
	DependsOn   map[string]dependency `json:"depends_on,omitempty"`
	Networks    []string              `json:"networks"`
	Ports       []string              `json:"ports,omitempty"`
	Volumes     []mount               `json:"volumes,omitempty"`
	Tmpfs       []string              `json:"tmpfs,omitempty"`
	SecurityOpt []string              `json:"security_opt"`
	CapAdd      []string              `json:"cap_add,omitempty"`
	CapDrop     []string              `json:"cap_drop"`
	Healthcheck healthcheck           `json:"healthcheck"`
	Deploy      deploy                `json:"deploy"`
	Labels      map[string]string     `json:"labels"`
}

type dependency struct {
	Condition string `json:"condition"`
}

type mount struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

type healthcheck struct {
	Test        []string `json:"test"`
	Interval    string   `json:"interval"`
	Timeout     string   `json:"timeout"`
	Retries     uint8    `json:"retries"`
	StartPeriod string   `json:"start_period"`
}

type deploy struct {
	Resources resources `json:"resources"`
}

type resources struct {
	Limits limits `json:"limits"`
}

type limits struct {
	CPUs   string `json:"cpus"`
	Memory string `json:"memory"`
}

type networkConfig struct {
	Internal bool              `json:"internal"`
	Labels   map[string]string `json:"labels"`
}

func compileServices(
	manifest release.Manifest,
	images map[string]string,
	options Options,
	profile compileProfile,
) map[string]serviceConfig {
	root := options.Root
	postgresPassword := path.Join(root, layout.PostgresPassword)
	iamAPIDSN := path.Join(root, layout.IAMAPI)
	iamWorkerDSN := path.Join(root, layout.IAMWorker)
	iamNotificationDSN := path.Join(root, layout.IAMNotificationWorker)
	iamAccessAnalysisDSN := path.Join(root, layout.IAMAccessAnalysisWorker)
	accessKeyWrappingKeyring := path.Join(root, layout.IAMAccessKeyWrappingKeyring)
	totpKeyring := path.Join(root, layout.IAMTOTPKeyring)
	emailKeyring := path.Join(root, layout.IAMEmailVerificationKeyring)
	securityMailChannel := path.Join(root, layout.IAMSecurityMailSMTPChannel)
	iamCursorKey := path.Join(root, layout.IAMCursorKey)
	auditRuntimeDSN := path.Join(root, layout.AuditRuntime)
	paasAPIDSN := path.Join(root, layout.PaaSAPI)
	paasWorkerDSN := path.Join(root, layout.PaaSWorker)
	devopsAPIDSN := path.Join(root, layout.DevOpsAPI)
	devopsCheckReporterDSN := path.Join(root, layout.DevOpsCheckReporter)
	devopsWorkerDSN := path.Join(root, layout.DevOpsWorker)
	devopsSourceFetcherDSN := path.Join(root, layout.DevOpsSourceFetcher)
	devopsSourceObserverDSN := path.Join(root, layout.DevOpsSourceObserver)
	bootstrapIAM := path.Join(root, layout.IAMBootstrap)
	auditIAMCredential := path.Join(root, layout.AuditIAMCredential)
	iamAuditCredential := path.Join(root, layout.IAMAuditCredential)
	paasIAMCredential := path.Join(root, layout.PaaSIAMCredential)
	paasAuditCredential := path.Join(root, layout.PaaSAuditCredential)
	devopsIAMCredential := path.Join(root, layout.DevOpsIAMCredential)
	devopsAuditCredential := path.Join(root, layout.DevOpsAuditCredential)
	platformIAMCredential := path.Join(root, layout.PlatformIAMCredential)
	enrollmentIssuerCertificate := path.Join(root, layout.EnrollmentIssuerCertificate)
	enrollmentIssuerPrivateKey := path.Join(root, layout.EnrollmentIssuerPrivateKey)
	enrollmentIngressCertificate := path.Join(root, layout.EnrollmentIngressCertificate)
	enrollmentIngressPrivateKey := path.Join(root, layout.EnrollmentIngressPrivateKey)
	auditCursorKey := path.Join(root, layout.AuditCursorKey)
	releaseTrust := path.Join(root, layout.ReleaseTrust)
	releaseRoot := path.Join(root, layout.ReleaseDirectory(manifest.Release.ID))
	releaseManifest := path.Join(releaseRoot, release.ManifestFilename)
	releaseSignature := path.Join(releaseRoot, release.SignatureFilename)
	paasCursorKey := path.Join(root, layout.PaaSCursorKey)
	auditEdgeAssertion := path.Join(root, layout.AuditEdgeAssertion)
	paasEdgeAssertion := path.Join(root, layout.PaaSEdgeAssertion)
	apisixRoutes := path.Join(root, layout.APISIXRoutes)
	apisixConfig := path.Join(root, layout.APISIXConfig)
	apisixUID := path.Join(root, layout.APISIXUID)
	apisixNginx := path.Join(root, layout.APISIXNginx)
	artifactCatalog := path.Join(root, layout.ArtifactCatalog)
	executorRoot := path.Join(root, layout.ExecutorRoot)
	workloadSecretRoot := path.Join(root, layout.WorkloadSecretRoot)
	devopsWebhookCredentialRoot := path.Join(root, layout.DevOpsWebhookCredentialRoot)
	devopsFetchCredentialRoot := path.Join(root, layout.DevOpsFetchCredentialRoot)
	devopsReportCredentialRoot := path.Join(root, layout.DevOpsReportCredentialRoot)
	devopsSourceTrustRoot := path.Join(root, layout.DevOpsSourceTrustRoot)
	devopsSourceArchiveRoot := path.Join(root, layout.DevOpsSourceArchiveRoot)
	devopsExecutorSpoolRoot := path.Join(root, layout.DevOpsExecutorSpoolRoot)
	devopsExecutorServerCA := path.Join(root, layout.DevOpsExecutorServerCA)
	devopsExecutorServerCert := path.Join(root, layout.DevOpsExecutorServerCert)
	devopsExecutorServerKey := path.Join(root, layout.DevOpsExecutorServerKey)
	devopsExecutorAdminCA := path.Join(root, layout.DevOpsExecutorAdminCA)
	devopsExecutorRunnerCA := path.Join(root, layout.DevOpsExecutorRunnerCA)
	devopsBuildWorkerClientCert := path.Join(root, layout.DevOpsBuildWorkerClientCert)
	devopsBuildWorkerClientKey := path.Join(root, layout.DevOpsBuildWorkerClientKey)
	service := func(name, component, image string, networks, entrypoint []string, cpu, memory, readinessURL string) serviceConfig {
		return processService(options.InstallationID, manifest, name, component, image, networks, entrypoint, cpu, memory, readinessURL)
	}
	postgres := service(
		"postgres", "postgres", images["postgres"], []string{"control"}, nil,
		"2.0", "2G", "",
	)
	postgres.ReadOnly = false
	postgres.Init = false
	postgres.Environment = map[string]string{
		"POSTGRES_DB": "matrix", "POSTGRES_USER": "matrix",
		"POSTGRES_PASSWORD_FILE": "/run/secrets/postgres-password",
	}
	postgres.Volumes = []mount{
		bind(path.Join(root, layout.PostgresData), "/var/lib/postgresql", false),
		bind(postgresPassword, "/run/secrets/postgres-password", true),
	}
	postgres.CapAdd = []string{
		"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETGID", "CAP_SETUID",
	}
	postgres.Tmpfs = []string{"/tmp:rw,noexec,nosuid,size=64m", "/var/run/postgresql:rw,nosuid,size=16m"}
	// The PostgreSQL image's temporary initialization server listens only on
	// Unix sockets. A TCP probe prevents migrations from starting until the
	// final server has taken over.
	postgres.Healthcheck.Test = []string{
		"CMD", "pg_isready", "-h", "127.0.0.1", "-U", "matrix", "-d", "matrix",
	}

	iam := service(
		"iam", "iam", images["iam"], []string{"control"}, []string{"/matrix/bin/matrix-iam"},
		"1.0", "512M", "http://127.0.0.1:8080/ready",
	)
	iam.Environment = map[string]string{
		"MATRIX_IAM_DATABASE_DSN_FILE": "/run/matrix/iam-api-dsn",
		"MATRIX_IAM_BOOTSTRAP_FILE":    "/run/matrix/iam-bootstrap.json",
		"MATRIX_IAM_LISTEN_ADDRESS":    "0.0.0.0:8080",
	}
	iam.Volumes = []mount{
		bind(iamAPIDSN, "/run/matrix/iam-api-dsn", true),
		bind(bootstrapIAM, "/run/matrix/iam-bootstrap.json", true),
	}
	if profile == currentProfile {
		iam.Environment["MATRIX_IAM_ACCESS_KEY_WRAPPING_KEYRING_FILE"] = "/run/matrix/iam-access-key-wrapping-keyring.json"
		iam.Environment["MATRIX_IAM_TOTP_KEYRING_FILE"] = "/run/matrix/iam-totp-keyring.json"
		iam.Environment["MATRIX_IAM_CURSOR_KEY_FILE"] = "/run/matrix/iam-cursor-key"
		iam.Environment["MATRIX_IAM_EMAIL_VERIFICATION_KEYRING_FILE"] = "/run/matrix/iam-email-verification-keyring.json"
		iam.Volumes = append(iam.Volumes,
			bind(accessKeyWrappingKeyring, "/run/matrix/iam-access-key-wrapping-keyring.json", true),
			bind(totpKeyring, "/run/matrix/iam-totp-keyring.json", true),
			bind(emailKeyring, "/run/matrix/iam-email-verification-keyring.json", true),
			bind(iamCursorKey, "/run/matrix/iam-cursor-key", true),
		)
	}
	iam.DependsOn = healthy("postgres")

	audit := service(
		"audit", "audit", images["audit"], []string{"control"}, []string{"/matrix/bin/matrix-audit"},
		"1.0", "512M", "http://127.0.0.1:8080/ready",
	)
	audit.Environment = map[string]string{
		"MATRIX_AUDIT_DATABASE_DSN_FILE":       "/run/matrix/audit-runtime-dsn",
		"MATRIX_AUDIT_IAM_ENDPOINT":            "http://iam:8080",
		"MATRIX_AUDIT_SERVICE_CREDENTIAL_FILE": "/run/matrix/audit-iam-credential",
		"MATRIX_AUDIT_CURSOR_KEY_FILE":         "/run/matrix/audit-cursor-key",
		"MATRIX_AUDIT_LISTEN_ADDRESS":          "0.0.0.0:8080",
	}
	audit.Volumes = []mount{
		bind(auditRuntimeDSN, "/run/matrix/audit-runtime-dsn", true),
		bind(auditIAMCredential, "/run/matrix/audit-iam-credential", true),
		bind(auditCursorKey, "/run/matrix/audit-cursor-key", true),
	}
	if profile == currentProfile {
		audit.Environment["MATRIX_AUDIT_EDGE_ASSERTION_FILE"] = "/run/matrix/audit-edge-assertion"
		audit.Environment["MATRIX_AUDIT_INSTALLATION_ID"] = options.InstallationID
		audit.Environment["MATRIX_AUDIT_NORTHBOUND_ORIGIN"] = options.NorthboundOrigin
		audit.Volumes = append(audit.Volumes,
			bind(auditEdgeAssertion, "/run/matrix/audit-edge-assertion", true),
		)
	}
	audit.DependsOn = healthy("postgres", "iam")

	iamAudit := service(
		"iam-audit-dispatcher", "iam", images["iam"], []string{"control"},
		[]string{"/matrix/bin/matrix-iam-audit-dispatcher"},
		"0.5", "384M", "http://127.0.0.1:8080/ready",
	)
	iamAudit.Environment = map[string]string{
		"MATRIX_IAM_AUDIT_DATABASE_DSN_FILE": "/run/matrix/iam-worker-dsn",
		"MATRIX_IAM_AUDIT_ENDPOINT":          "http://audit:8080",
		"MATRIX_IAM_AUDIT_CREDENTIAL_FILE":   "/run/matrix/iam-audit-credential",
		"MATRIX_IAM_AUDIT_WORKER_ID":         "iam-audit-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		"MATRIX_IAM_AUDIT_LISTEN_ADDRESS":    "0.0.0.0:8080",
	}
	iamAudit.Volumes = []mount{
		bind(iamWorkerDSN, "/run/matrix/iam-worker-dsn", true),
		bind(iamAuditCredential, "/run/matrix/iam-audit-credential", true),
	}
	iamAudit.DependsOn = healthy("postgres", "audit")

	iamNotification := service(
		"iam-notification-dispatcher", "iam", images["iam"], []string{"control", "mail-egress"},
		[]string{"/matrix/bin/matrix-iam-notification-dispatcher"},
		"0.5", "384M", "http://127.0.0.1:8080/ready",
	)
	iamNotification.Environment = map[string]string{
		"MATRIX_IAM_NOTIFICATION_DATABASE_DSN_FILE":  "/run/matrix/iam-notification-worker-dsn",
		"MATRIX_IAM_SECURITY_MAIL_SMTP_CHANNEL_FILE": "/run/matrix/iam-security-mail-smtp-channel.json",
		"MATRIX_IAM_EMAIL_VERIFICATION_KEYRING_FILE": "/run/matrix/iam-email-verification-keyring.json",
		"MATRIX_IAM_NOTIFICATION_WORKER_ID":          "iam-notification-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		"MATRIX_IAM_NOTIFICATION_LISTEN_ADDRESS":     "0.0.0.0:8080",
	}
	iamNotification.Volumes = []mount{
		bind(iamNotificationDSN, "/run/matrix/iam-notification-worker-dsn", true),
		bind(securityMailChannel, "/run/matrix/iam-security-mail-smtp-channel.json", true),
		bind(emailKeyring, "/run/matrix/iam-email-verification-keyring.json", true),
	}
	iamNotification.DependsOn = healthy("postgres", "iam")

	iamAccessAnalysis := service(
		"iam-access-analysis-worker", "iam", images["iam"], []string{"control"},
		[]string{"/matrix/bin/matrix-iam-access-analysis-worker"},
		"0.5", "384M", "http://127.0.0.1:8080/ready",
	)
	iamAccessAnalysis.Environment = map[string]string{
		"MATRIX_IAM_ACCESS_ANALYSIS_DATABASE_DSN_FILE": "/run/matrix/iam-access-analysis-worker-dsn",
		"MATRIX_IAM_ACCESS_ANALYSIS_WORKER_ID":         "iam-access-analysis-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		"MATRIX_IAM_ACCESS_ANALYSIS_LISTEN_ADDRESS":    "0.0.0.0:8080",
	}
	iamAccessAnalysis.Volumes = []mount{
		bind(iamAccessAnalysisDSN, "/run/matrix/iam-access-analysis-worker-dsn", true),
	}
	iamAccessAnalysis.DependsOn = healthy("postgres", "iam")

	paasAPI := service(
		"paas-api", "paas", images["paas"], []string{"control"}, []string{"/matrix/bin/matrix-paas"},
		"1.0", "768M", "http://127.0.0.1:8080/ready",
	)
	paasAPI.Environment = map[string]string{
		"MATRIX_PAAS_DATABASE_DSN_FILE":            "/run/matrix/paas-api-dsn",
		"MATRIX_PAAS_IAM_ENDPOINT":                 "http://iam:8080",
		"MATRIX_PAAS_INSTALLATION_ID":              options.InstallationID,
		"MATRIX_PAAS_RELEASE_ID":                   manifest.Release.ID,
		"MATRIX_PAAS_SERVICE_CREDENTIAL_FILE":      "/run/matrix/paas-iam-credential",
		"MATRIX_PAAS_VERIFICATION_ARTIFACT_DIGEST": verificationArtifactDigest(manifest),
		"MATRIX_PAAS_LISTEN_ADDRESS":               "0.0.0.0:8080",
	}
	paasAPI.Volumes = []mount{
		bind(paasAPIDSN, "/run/matrix/paas-api-dsn", true),
		bind(paasIAMCredential, "/run/matrix/paas-iam-credential", true),
	}
	if profile == currentProfile {
		paasAPI.Networks = append(paasAPI.Networks, "management")
		paasAPI.Environment["MATRIX_PAAS_NORTHBOUND_ORIGIN"] = options.NorthboundOrigin
		paasAPI.Environment["MATRIX_PAAS_CURSOR_KEY_FILE"] = "/run/matrix/paas-cursor-key"
		paasAPI.Environment["MATRIX_PAAS_EDGE_ASSERTION_FILE"] = "/run/matrix/paas-edge-assertion"
		paasAPI.Environment["MATRIX_PAAS_NODE_CONNECTIONS_FILE"] = "/run/matrix/node-controller/configuration.json"
		paasAPI.Environment[enrollmentControllerCertificateEnvironment] = "/run/matrix/node-controller/enrollment-controller.pem"
		paasAPI.Environment[enrollmentControllerPrivateKeyEnvironment] = "/run/matrix/node-controller/enrollment-controller-key.pem"
		paasAPI.Environment[enrollmentControllerTrustEnvironment] = "/run/matrix/node-controller/enrollment-controller-trust.pem"
		paasAPI.Environment[enrollmentIssuerCertificateEnvironment] = enrollmentIssuerCertificateTarget
		paasAPI.Environment[enrollmentIssuerPrivateKeyEnvironment] = enrollmentIssuerPrivateKeyTarget
		paasAPI.Environment["MATRIX_PAAS_PUBLIC_BASE_PATH"] = "/api/paas/v1"
		paasAPI.Environment["MATRIX_PAAS_TERMINAL_COOKIE_SECURE"] = strconv.FormatBool(strings.HasPrefix(options.NorthboundOrigin, "https://"))
		paasAPI.Volumes = append(paasAPI.Volumes,
			bind(paasCursorKey, "/run/matrix/paas-cursor-key", true),
			bind(paasEdgeAssertion, "/run/matrix/paas-edge-assertion", true),
			bind(enrollmentIssuerCertificate, enrollmentIssuerCertificateTarget, true),
			bind(enrollmentIssuerPrivateKey, enrollmentIssuerPrivateKeyTarget, true),
			bind(path.Join(root, layout.NodeControllerDirectory), "/run/matrix/node-controller", true),
		)
	}
	paasAPI.Tmpfs = append(paasAPI.Tmpfs, "/var/lib/docker:rw,noexec,nosuid,size=16m")
	paasAPI.DependsOn = healthy("postgres", "iam")

	paasWorker := service(
		"paas-worker", "paas", images["paas"], []string{"control"},
		[]string{"/matrix/bin/matrix-paas-worker"},
		"2.0", "1G", "http://127.0.0.1:8080/ready",
	)
	paasWorker.Environment = map[string]string{
		"MATRIX_PAAS_WORKER_DATABASE_DSN_FILE":     "/run/matrix/paas-worker-dsn",
		"MATRIX_PAAS_WORKER_ID":                    "paas-worker-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		"MATRIX_PAAS_WORKER_BINDING_REF":           "compose-local-v1",
		"MATRIX_PAAS_WORKER_BINDING_ROOT":          executorRoot,
		"MATRIX_PAAS_WORKER_SECRET_ROOT":           workloadSecretRoot,
		"MATRIX_PAAS_WORKER_ARTIFACT_CATALOG_FILE": "/run/matrix/artifact-catalog.json",
		"MATRIX_PAAS_WORKER_EXECUTION_TENANT_ID":   "organization-default",
		"MATRIX_PAAS_WORKER_MACHINE_BINDING_REF":   "local-machine-v1",
		"MATRIX_PAAS_WORKER_LISTEN_ADDRESS":        "0.0.0.0:8080",
		"DOCKER_HOST":                              "unix:///var/run/docker.sock",
		"DOCKER_CONFIG":                            "/tmp/docker-config",
	}
	if profile == currentProfile {
		paasWorker.Networks = append(paasWorker.Networks, "management")
		paasWorker.Environment["MATRIX_PAAS_WORKER_INSTALLATION_ID"] = options.InstallationID
		paasWorker.Environment["MATRIX_PAAS_WORKER_NODE_CONNECTIONS_FILE"] = "/run/matrix/node-controller/configuration.json"
		paasWorker.Environment[workerEnrollmentControllerCertificateEnvironment] = "/run/matrix/node-controller/enrollment-controller.pem"
		paasWorker.Environment[workerEnrollmentControllerPrivateKeyEnvironment] = "/run/matrix/node-controller/enrollment-controller-key.pem"
		paasWorker.Environment[workerEnrollmentControllerTrustEnvironment] = "/run/matrix/node-controller/enrollment-controller-trust.pem"
		if manifest.HasServiceBindings() {
			bindings := manifest.ManagedBindings()
			encoded, _ := json.Marshal(bindings)
			paasAPI.Environment[managedserviceadapterv1.BindingsEnvironment] = string(encoded)
			paasWorker.Environment[managedserviceadapterv1.BindingsEnvironment] = string(encoded)
			ids := make(map[string]string, len(manifest.Images))
			for _, image := range manifest.Images {
				ids[image.Component] = strings.Join(image.RuntimeImageIDs(), ",")
			}
			for _, product := range manifest.Products {
				provider, ok := managedserviceadapterv1.Provider(string(product.ID))
				if !ok {
					continue
				}
				if provider.PrivatePostgres {
					paasWorker.Environment[managedserviceadapterv1.StoreImageEnvironment] = ids["postgres"]
				}
				paasWorker.Environment[provider.ImageEnvironment()] = ids[product.RequiredComponents[0]]
				if key := provider.EndpointEnvironment(); key != "" {
					paasWorker.Environment[key] = ids["paas"]
				}
			}
		} else {
			for _, image := range manifest.Images {
				switch image.Component {
				case "paas":
					paasWorker.Environment[mysqlEndpointImagesEnvironment] = strings.Join(image.RuntimeImageIDs(), ",")
					if images["logstash"] != "" {
						paasWorker.Environment[productEndpointImagesEnvironment] = strings.Join(image.RuntimeImageIDs(), ",")
					}
				case "postgres", "mysql", "elasticsearch", "rabbitmq", "logstash", "kibana", "redis":
					paasWorker.Environment["MATRIX_PAAS_WORKER_MANAGED_"+strings.ToUpper(image.Component)+"_IMAGE_IDS"] =
						strings.Join(image.RuntimeImageIDs(), ",")
				}
			}
		}
	}
	paasWorker.Volumes = []mount{
		bind(paasWorkerDSN, "/run/matrix/paas-worker-dsn", true),
		bind(artifactCatalog, "/run/matrix/artifact-catalog.json", true),
		bind(executorRoot, executorRoot, false),
		bind(workloadSecretRoot, workloadSecretRoot, true),
		bind("/var/run/docker.sock", "/var/run/docker.sock", false),
	}
	if profile == currentProfile {
		paasWorker.Volumes = append(
			paasWorker.Volumes,
			bind(path.Join(root, layout.NodeControllerDirectory), "/run/matrix/node-controller", true),
		)
	}
	paasWorker.Tmpfs = append(paasWorker.Tmpfs, "/var/lib/docker:rw,noexec,nosuid,size=16m")
	paasWorker.DependsOn = healthy("postgres")

	paasAudit := service(
		"paas-audit-dispatcher", "paas", images["paas"], []string{"control"},
		[]string{"/matrix/bin/matrix-paas-audit-dispatcher"},
		"0.5", "384M", "http://127.0.0.1:8080/ready",
	)
	paasAudit.Environment = map[string]string{
		"MATRIX_PAAS_AUDIT_DATABASE_DSN_FILE": "/run/matrix/paas-worker-dsn",
		"MATRIX_PAAS_AUDIT_ENDPOINT":          "http://audit:8080",
		"MATRIX_PAAS_AUDIT_CREDENTIAL_FILE":   "/run/matrix/paas-audit-credential",
		"MATRIX_PAAS_AUDIT_WORKER_ID":         "paas-audit-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		"MATRIX_PAAS_AUDIT_LISTEN_ADDRESS":    "0.0.0.0:8080",
	}
	paasAudit.Volumes = []mount{
		bind(paasWorkerDSN, "/run/matrix/paas-worker-dsn", true),
		bind(paasAuditCredential, "/run/matrix/paas-audit-credential", true),
	}
	paasAudit.Tmpfs = append(paasAudit.Tmpfs, "/var/lib/docker:rw,noexec,nosuid,size=16m")
	paasAudit.DependsOn = healthy("postgres", "audit")

	uiName := "matrix-ui"
	uiComponent := "matrix-ui"
	uiEntrypoint := "/matrix/bin/matrix-ui"
	uiEnvironmentKey := "MATRIX_PAAS_UI_LISTEN_ADDRESS"
	if profile == legacyProductlessProfile {
		uiName = "paas-ui"
		uiComponent = "paas-ui"
		uiEntrypoint = "/matrix/bin/matrix-paas-ui"
		uiEnvironmentKey = "MATRIX_PAAS_UI_LISTEN_ADDRESS"
	}
	ui := service(
		uiName, uiComponent, images[uiComponent], []string{"web"},
		[]string{uiEntrypoint},
		"0.5", "256M", "http://127.0.0.1:8080/ready",
	)
	ui.Environment = map[string]string{uiEnvironmentKey: "0.0.0.0:8080"}

	apisix := service(
		"apisix", "apisix", images["apisix"], []string{"control", "edge", "web"}, nil,
		"1.0", "512M", "http://127.0.0.1:9080/ready",
	)
	apisix.User = "0:0"
	apisix.Environment = map[string]string{"APISIX_STAND_ALONE": "true"}
	apisix.Ports = []string{net.JoinHostPort(options.Listener, fmt.Sprint(options.Port)) + ":9080/tcp"}
	apisix.Volumes = []mount{
		bind(apisixConfig, "/usr/local/apisix/conf/config.yaml", true),
		bind(apisixRoutes, "/usr/local/apisix/conf/apisix.yaml", true),
		bind(apisixUID, "/usr/local/apisix/conf/apisix.uid", true),
		bind(apisixNginx, "/usr/local/apisix/conf/nginx.conf", false),
	}
	if profile == currentProfile {
		apisix.Volumes = append(apisix.Volumes, bind(auditEdgeAssertion, "/run/matrix/audit-edge-assertion", true))
	}
	if profile == currentProfile && manifest.IncludesProduct(release.ProductApplicationPaaS) {
		apisix.Ports = append(
			apisix.Ports,
			net.JoinHostPort(options.Listener, fmt.Sprint(NodeEnrollmentIngressPort))+":"+
				fmt.Sprint(NodeEnrollmentIngressTargetPort)+"/tcp",
		)
		apisix.Volumes = append(apisix.Volumes,
			bind(paasEdgeAssertion, "/run/matrix/paas-edge-assertion", true),
			bind(enrollmentIngressCertificate, NodeEnrollmentIngressCertificateTarget, true),
			bind(enrollmentIngressPrivateKey, NodeEnrollmentIngressPrivateKeyTarget, true),
		)
	}
	apisix.Tmpfs = append(
		apisix.Tmpfs,
		"/usr/local/apisix/logs:rw,nosuid,size=16m,mode=0700,uid=0,gid=0",
	)
	apisix.CapAdd = []string{"CAP_CHOWN", "CAP_SETGID", "CAP_SETUID"}
	services := map[string]serviceConfig{
		"apisix": apisix, "audit": audit, "iam": iam,
		"iam-audit-dispatcher": iamAudit, uiName: ui,
		"postgres": postgres,
	}
	if profile == legacyProductlessProfile || manifest.IncludesProduct(release.ProductApplicationPaaS) {
		services["paas-api"] = paasAPI
		services["paas-audit-dispatcher"] = paasAudit
		services["paas-worker"] = paasWorker
	}
	if profile == currentProfile {
		services["iam-access-analysis-worker"] = iamAccessAnalysis
		services["iam-notification-dispatcher"] = iamNotification
	}
	if profile == currentProfile && manifest.IncludesProduct(release.ProductDevOps) {
		devopsAPI := service(
			"devops-api", "devops", images["devops"], []string{"control"},
			[]string{"/matrix/bin/matrix-devops"},
			"1.0", "768M", "http://127.0.0.1:8080/ready",
		)
		devopsAPI.Environment = map[string]string{
			"MATRIX_DEVOPS_DATABASE_DSN_FILE":       "/run/matrix/devops-api-dsn",
			"MATRIX_DEVOPS_IAM_ENDPOINT":            "http://iam:8080",
			"MATRIX_DEVOPS_LISTEN_ADDRESS":          "0.0.0.0:8080",
			"MATRIX_DEVOPS_SERVICE_CREDENTIAL_FILE": "/run/matrix/devops-iam-credential",
			"MATRIX_DEVOPS_WEBHOOK_SECRET_ROOT":     "/run/matrix/devops-source-secrets",
		}
		devopsAPI.Volumes = []mount{
			bind(devopsAPIDSN, "/run/matrix/devops-api-dsn", true),
			bind(devopsIAMCredential, "/run/matrix/devops-iam-credential", true),
			bind(devopsWebhookCredentialRoot, "/run/matrix/devops-source-secrets", true),
		}
		devopsAPI.DependsOn = healthy("postgres", "iam")

		devopsAudit := service(
			"devops-audit-dispatcher", "devops", images["devops"], []string{"control"},
			[]string{"/matrix/bin/matrix-devops-audit-dispatcher"},
			"0.5", "384M", "http://127.0.0.1:8080/ready",
		)
		devopsAudit.Environment = map[string]string{
			"MATRIX_DEVOPS_AUDIT_CREDENTIAL_FILE":   "/run/matrix/devops-audit-credential",
			"MATRIX_DEVOPS_AUDIT_DATABASE_DSN_FILE": "/run/matrix/devops-worker-dsn",
			"MATRIX_DEVOPS_AUDIT_ENDPOINT":          "http://audit:8080",
			"MATRIX_DEVOPS_AUDIT_LISTEN_ADDRESS":    "0.0.0.0:8080",
			"MATRIX_DEVOPS_AUDIT_WORKER_ID":         "devops-audit-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		}
		devopsAudit.Volumes = []mount{
			bind(devopsWorkerDSN, "/run/matrix/devops-worker-dsn", true),
			bind(devopsAuditCredential, "/run/matrix/devops-audit-credential", true),
		}
		devopsAudit.DependsOn = healthy("postgres", "audit")

		devopsExecutorGateway := service(
			"devops-executor-gateway", "devops", images["devops"], []string{"control", "edge"},
			[]string{"/matrix/bin/matrix-devops-executor-gateway"},
			"1.0", "512M", "http://127.0.0.1:8080/ready",
		)
		devopsExecutorGateway.Environment = map[string]string{
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_CLIENT_CA_FILE":     "/run/matrix/executor-admin-client-ca.crt",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_CLIENT_IDENTITY":    DevOpsBuildWorkerIdentity(options.InstallationID),
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_LISTEN_ADDRESS":     fmt.Sprintf("0.0.0.0:%d", devOpsExecutorAdminPort),
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_READINESS_LISTEN_ADDRESS": "127.0.0.1:8080",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_CLIENT_CA_FILE":    "/run/matrix/executor-runner-client-ca.crt",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_LISTEN_ADDRESS":    fmt.Sprintf("0.0.0.0:%d", devOpsExecutorRunnerPort),
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_NAMESPACE":         DevOpsRunnerNamespace(options.InstallationID),
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SERVER_CERT_FILE":         "/run/matrix/executor-gateway-server.crt",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SERVER_KEY_FILE":          "/run/matrix/executor-gateway-server.key",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SPOOL_ROOT":               "/var/lib/matrix/executor-spool",
		}
		devopsExecutorGateway.Ports = []string{
			net.JoinHostPort(options.Listener, fmt.Sprint(devOpsExecutorRunnerPort)) +
				fmt.Sprintf(":%d/tcp", devOpsExecutorRunnerPort),
		}
		devopsExecutorGateway.Volumes = []mount{
			bind(devopsExecutorSpoolRoot, "/var/lib/matrix/executor-spool", false),
			bind(devopsExecutorServerCert, "/run/matrix/executor-gateway-server.crt", true),
			bind(devopsExecutorServerKey, "/run/matrix/executor-gateway-server.key", true),
			bind(devopsExecutorAdminCA, "/run/matrix/executor-admin-client-ca.crt", true),
			bind(devopsExecutorRunnerCA, "/run/matrix/executor-runner-client-ca.crt", true),
		}

		devopsBuildWorker := service(
			"devops-build-worker", "devops", images["devops"], []string{"control"},
			[]string{"/matrix/bin/matrix-devops-build-worker"},
			"1.0", "512M", "http://127.0.0.1:8080/ready",
		)
		devopsBuildWorker.Environment = map[string]string{
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_CERT_FILE":    "/run/matrix/build-worker.crt",
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_IDENTITY":     DevOpsBuildWorkerIdentity(options.InstallationID),
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_KEY_FILE":     "/run/matrix/build-worker.key",
			"MATRIX_DEVOPS_BUILD_WORKER_DATABASE_DSN_FILE":   "/run/matrix/devops-worker-dsn",
			"MATRIX_DEVOPS_BUILD_WORKER_GATEWAY_ORIGIN":      fmt.Sprintf("https://devops-executor-gateway:%d", devOpsExecutorAdminPort),
			"MATRIX_DEVOPS_BUILD_WORKER_GATEWAY_SERVER_NAME": DevOpsExecutorGatewayServerName,
			"MATRIX_DEVOPS_BUILD_WORKER_ID":                  "devops-build-worker-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
			"MATRIX_DEVOPS_BUILD_WORKER_LISTEN_ADDRESS":      "0.0.0.0:8080",
			"MATRIX_DEVOPS_BUILD_WORKER_SERVER_CA_FILE":      "/run/matrix/executor-server-ca.crt",
			"MATRIX_DEVOPS_BUILD_WORKER_SOURCE_ARCHIVE_ROOT": "/var/lib/matrix/source-archives",
		}
		devopsBuildWorker.Volumes = []mount{
			bind(devopsWorkerDSN, "/run/matrix/devops-worker-dsn", true),
			bind(devopsSourceArchiveRoot, "/var/lib/matrix/source-archives", true),
			bind(devopsBuildWorkerClientCert, "/run/matrix/build-worker.crt", true),
			bind(devopsBuildWorkerClientKey, "/run/matrix/build-worker.key", true),
			bind(devopsExecutorServerCA, "/run/matrix/executor-server-ca.crt", true),
		}
		devopsBuildWorker.DependsOn = healthy("postgres", "devops-executor-gateway")

		devopsCheckReporter := service(
			"devops-check-reporter", "devops", images["devops"],
			[]string{"control", "source"},
			[]string{"/matrix/bin/matrix-devops-check-reporter"},
			"0.5", "384M", "http://127.0.0.1:8080/ready",
		)
		devopsCheckReporter.Environment = map[string]string{
			"MATRIX_DEVOPS_CHECK_REPORTER_DATABASE_DSN_FILE": "/run/matrix/devops-check-reporter-dsn",
			"MATRIX_DEVOPS_CHECK_REPORTER_LISTEN_ADDRESS":    "0.0.0.0:8080",
			"MATRIX_DEVOPS_CHECK_REPORTER_REPORT_ROOT":       "/run/matrix/devops-source-report",
			"MATRIX_DEVOPS_CHECK_REPORTER_TRUST_ROOT":        "/run/matrix/devops-source-trust",
			"MATRIX_DEVOPS_CHECK_REPORTER_WORKER_ID":         "devops-check-reporter-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		}
		devopsCheckReporter.Volumes = []mount{
			bind(devopsCheckReporterDSN, "/run/matrix/devops-check-reporter-dsn", true),
			bind(devopsReportCredentialRoot, "/run/matrix/devops-source-report", true),
			bind(devopsSourceTrustRoot, "/run/matrix/devops-source-trust", true),
		}
		devopsCheckReporter.DependsOn = healthy("postgres")

		devopsSourceFetcher := service(
			"devops-source-fetcher", "devops", images["devops"],
			[]string{"control", "source"},
			[]string{"/matrix/bin/matrix-devops-source-fetcher"},
			"1.0", "1536M", "http://127.0.0.1:8080/ready",
		)
		devopsSourceFetcher.Environment = map[string]string{
			"MATRIX_DEVOPS_SOURCE_FETCHER_ARCHIVE_ROOT":      "/var/lib/matrix/source-archives",
			"MATRIX_DEVOPS_SOURCE_FETCHER_DATABASE_DSN_FILE": "/run/matrix/devops-source-fetcher-dsn",
			"MATRIX_DEVOPS_SOURCE_FETCHER_FETCH_ROOT":        "/run/matrix/devops-source-fetch",
			"MATRIX_DEVOPS_SOURCE_FETCHER_LISTEN_ADDRESS":    "0.0.0.0:8080",
			"MATRIX_DEVOPS_SOURCE_FETCHER_TRUST_ROOT":        "/run/matrix/devops-source-trust",
			"MATRIX_DEVOPS_SOURCE_FETCHER_WORKER_ID":         "devops-source-fetcher-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		}
		devopsSourceFetcher.Volumes = []mount{
			bind(devopsSourceFetcherDSN, "/run/matrix/devops-source-fetcher-dsn", true),
			bind(devopsFetchCredentialRoot, "/run/matrix/devops-source-fetch", true),
			bind(devopsSourceTrustRoot, "/run/matrix/devops-source-trust", true),
			bind(devopsSourceArchiveRoot, "/var/lib/matrix/source-archives", false),
		}
		devopsSourceFetcher.DependsOn = healthy("postgres")

		devopsSourceObserver := service(
			"devops-source-observer", "devops", images["devops"],
			[]string{"control", "source"},
			[]string{"/matrix/bin/matrix-devops-source-observer"},
			"0.5", "384M", "http://127.0.0.1:8080/ready",
		)
		devopsSourceObserver.Environment = map[string]string{
			"MATRIX_DEVOPS_SOURCE_OBSERVER_DATABASE_DSN_FILE": "/run/matrix/devops-source-observer-dsn",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_FETCH_ROOT":        "/run/matrix/devops-source-fetch",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_LISTEN_ADDRESS":    "0.0.0.0:8080",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_REPORT_ROOT":       "/run/matrix/devops-source-report",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_TRUST_ROOT":        "/run/matrix/devops-source-trust",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_WEBHOOK_ROOT":      "/run/matrix/devops-source-webhooks",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_WORKER_ID":         "devops-source-observer-" + strings.TrimPrefix(options.InstallationID, "mxi-"),
		}
		devopsSourceObserver.Volumes = []mount{
			bind(devopsSourceObserverDSN, "/run/matrix/devops-source-observer-dsn", true),
			bind(devopsWebhookCredentialRoot, "/run/matrix/devops-source-webhooks", true),
			bind(devopsFetchCredentialRoot, "/run/matrix/devops-source-fetch", true),
			bind(devopsReportCredentialRoot, "/run/matrix/devops-source-report", true),
			bind(devopsSourceTrustRoot, "/run/matrix/devops-source-trust", true),
		}
		devopsSourceObserver.DependsOn = healthy("postgres")
		services["devops-api"] = devopsAPI
		services["devops-audit-dispatcher"] = devopsAudit
		services["devops-build-worker"] = devopsBuildWorker
		services["devops-check-reporter"] = devopsCheckReporter
		services["devops-executor-gateway"] = devopsExecutorGateway
		services["devops-source-fetcher"] = devopsSourceFetcher
		services["devops-source-observer"] = devopsSourceObserver
	}
	if profile == legacyProductlessProfile {
		apisix.DependsOn = healthy("audit", "iam", "paas-api", "paas-ui")
		services["apisix"] = apisix
		return services
	}

	platformAPI := service(
		"platform-api", "platform", images["platform"], []string{"control"},
		[]string{"/matrix/bin/matrix-platform"},
		"0.5", "256M", "http://127.0.0.1:8080/ready",
	)
	platformAPI.Environment = map[string]string{
		"MATRIX_PLATFORM_IAM_CREDENTIAL_FILE":    "/run/matrix/platform-iam-credential",
		"MATRIX_PLATFORM_IAM_ENDPOINT":           "http://iam:8080",
		"MATRIX_PLATFORM_INSTALLATION_ID":        options.InstallationID,
		"MATRIX_PLATFORM_LISTEN_ADDRESS":         "0.0.0.0:8080",
		"MATRIX_PLATFORM_RELEASE_ID":             manifest.Release.ID,
		"MATRIX_PLATFORM_RELEASE_MANIFEST_FILE":  "/run/matrix/release.json",
		"MATRIX_PLATFORM_RELEASE_SIGNATURE_FILE": "/run/matrix/release.sig",
		"MATRIX_PLATFORM_RELEASE_TRUST_FILE":     "/run/matrix/release-trust.json",
	}
	platformAPI.Volumes = []mount{
		bind(platformIAMCredential, "/run/matrix/platform-iam-credential", true),
		bind(releaseManifest, "/run/matrix/release.json", true),
		bind(releaseSignature, "/run/matrix/release.sig", true),
		bind(releaseTrust, "/run/matrix/release-trust.json", true),
	}
	if manifest.Kind == release.ControlPlaneManifestKind && !staticControl(manifest) {
		if !managedControl(manifest) {
			platformAPI.Environment["MATRIX_PLATFORM_APPLICATION_GATEWAY"] = "v1"
		}
		platformAPI.Environment["MATRIX_PLATFORM_SERVICE_DIRECTORY"] = "/run/matrix/discovery"
		platformAPI.Volumes = append(platformAPI.Volumes, bind(path.Join(root, layout.ServiceDirectory), "/run/matrix/discovery", true))
	}
	if (manifest.Kind == release.ControlPlaneManifestKind || manifest.HasServiceBindings()) && options.NorthboundOrigin != "" {
		platformAPI.Environment["MATRIX_BROWSER_ORIGIN"] = options.NorthboundOrigin
	}
	platformAPI.DependsOn = healthy("iam")
	apisixDependencies := []string{"audit", "iam", "matrix-ui", "platform-api"}
	if manifest.IncludesProduct(release.ProductApplicationPaaS) {
		platformAPI.Environment["MATRIX_PLATFORM_PAAS_ENDPOINT"] = "http://paas-api:8080"
		if !manifest.HasServiceBindings() {
			platformAPI.DependsOn["paas-api"] = dependency{Condition: "service_healthy"}
			apisixDependencies = append(apisixDependencies, "paas-api")
		}
	}
	if manifest.IncludesProduct(release.ProductDevOps) {
		platformAPI.Environment["MATRIX_PLATFORM_DEVOPS_ENDPOINT"] = "http://devops-api:8080"
		if !manifest.HasServiceBindings() {
			platformAPI.DependsOn["devops-api"] = dependency{Condition: "service_healthy"}
			apisixDependencies = append(apisixDependencies, "devops-api")
		}
	}
	apisix.DependsOn = healthy(apisixDependencies...)
	services["apisix"] = apisix
	services["platform-api"] = platformAPI
	if options.NorthboundOrigin != "" {
		for _, name := range []string{"iam", "audit", "paas-api", "devops-api"} {
			if component, ok := services[name]; ok {
				component.Environment["MATRIX_BROWSER_ORIGIN"] = options.NorthboundOrigin
				services[name] = component
			}
		}
	}
	return services
}

func platformServiceLabels(
	installationID string,
	manifest release.Manifest,
	component string,
	role string,
) map[string]string {
	labels := ownershipLabels(installationID, manifest.Release.ID, role)
	if component == "postgres" {
		return labels
	}
	for key, value := range release.BuiltImageLabels(manifest.BuildIdentity(component), component) {
		labels[key] = value
	}
	return labels
}

func verificationArtifactDigest(manifest release.Manifest) string {
	for _, image := range manifest.Images {
		if image.Component == "verification" && image.Purpose == release.ImageWorkload {
			return image.SourceDigest
		}
	}
	return ""
}

func bind(source, target string, readOnly bool) mount {
	return mount{Type: "bind", Source: source, Target: target, ReadOnly: readOnly}
}

func healthy(names ...string) map[string]dependency {
	result := make(map[string]dependency, len(names))
	for _, name := range names {
		result[name] = dependency{Condition: "service_healthy"}
	}
	return result
}

func ownershipLabels(installationID, releaseID, role string) map[string]string {
	return map[string]string{
		"com.xiak.matrix.managed":      "true",
		"com.xiak.matrix.installation": installationID,
		"com.xiak.matrix.release":      releaseID,
		"com.xiak.matrix.role":         role,
	}
}

func processService(installationID string, manifest release.Manifest,
	name string,
	component string,
	image string,
	networks []string,
	entrypoint []string,
	cpu string,
	memory string,
	readinessURL string,
) serviceConfig {
	return serviceConfig{
		Image: image, PullPolicy: "never", Restart: "unless-stopped", ReadOnly: true, Init: true,
		Entrypoint: entrypoint, Networks: networks, Tmpfs: []string{"/tmp:rw,noexec,nosuid,size=64m"},
		SecurityOpt: []string{"no-new-privileges:true"}, CapDrop: []string{"ALL"},
		Healthcheck: healthcheck{
			Test:     []string{"CMD", "/matrix/bin/matrix-health", readinessURL},
			Interval: "10s", Timeout: "3s",
			Retries: 12, StartPeriod: "10s",
		},
		Deploy: deploy{Resources: resources{Limits: limits{CPUs: cpu, Memory: memory}}},
		Labels: platformServiceLabels(installationID, manifest, component, name),
	}
}
