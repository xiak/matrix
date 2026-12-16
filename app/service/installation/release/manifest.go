// Package release owns the authenticated offline release contract consumed by
// Matrix installation lifecycle commands.
package release

import (
	"slices"
	"strings"
	"time"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	ManifestAPIVersion = "installation.matrix.xiak.com/v2"
	// LegacyManifestAPIVersion is the published Phase 1 signed format. Its
	// canonical bytes remain valid, but its scalar is not a new schema profile.
	LegacyManifestAPIVersion = "installation.matrix.xiak.com/v1"
	ManifestKind             = "OfflineRelease"
	ControlPlaneManifestKind = "OfflineControlPlaneRelease"
	NodeManifestKind         = "OfflineNodeRelease"
	ServiceManifestKind      = "OfflineServiceRelease"
	TrustAPIVersion          = "installation.matrix.xiak.com/v1"
	TrustKind                = "ReleaseTrustRoot"
	SignatureAlgorithm       = "Ed25519"

	BuiltImageLabelReleaseBuild = "com.xiak.matrix.release-build"
	BuiltImageLabelComponent    = "com.xiak.matrix.component"
	BuiltImageLabelSourceCommit = "com.xiak.matrix.source-commit"
	BuiltImageLabelBuildID      = "com.xiak.matrix.build-id"

	IAMProductAuthorizationPath      = "config/iam/product-authorization.json"
	IAMProductAuthorizationMediaType = "application/vnd.matrix.iam.product-authorization-catalog+json"

	// The productless predecessor is accepted only as an authenticated
	// installed source. New release assembly always emits the current product
	// inventory and never recreates this legacy shape.
	legacyProductlessSourceCommit = "c88a84f379afcf94431e2aca7332fe6ec3136dc7"
	legacyProductlessDocker       = "27.5.1"
	legacyProductlessCompose      = "2.33.0"
	legacyProductlessFreeBytes    = uint64(4 * 1024 * 1024 * 1024)

	RunnerBinaryPath                    = "runner/linux-amd64/bin/matrix-devops-runner"
	RunnerToolchainArchivePath          = "runner/linux-amd64/images/go-1.26-offline-v1.tar"
	RunnerGVisorArchivePath             = "runner/linux-amd64/runtime/gvisor-x86_64.tar.zstd"
	RunnerGVisorChecksumPath            = "runner/linux-amd64/runtime/gvisor-x86_64.tar.zstd.sha256"
	RunnerGVisorRelease                 = "release-20260831.0"
	RunnerGVisorArchiveSHA256           = "sha256:b9ccc6e14ca4eb2c2e65ff66e011f3b7e79d3275fb12eab747b19f95caf8e891"
	RunnerToolchainID                   = "GO_1_26_OFFLINE_V1"
	RunnerToolchainSourceReference      = "docker.io/library/golang@" + devopsv1.Go126OfflineToolchainImageDigest
	RunnerToolchainSourceDigest         = devopsv1.Go126OfflineToolchainImageDigest
	RunnerToolchainArchiveConfigDigest  = devopsv1.Go126OfflineToolchainArchiveConfigDigest
	RunnerToolchainLocalReference       = devopsv1.Go126OfflineToolchainLocalReference
	RunnerToolchainLocalDigestReference = devopsv1.Go126OfflineToolchainLocalDigestReference
	RunnerEngineAPIVersion              = "1.46"
	RunnerDockerRelease                 = "29.x"
	RunnerRuntimeName                   = "runsc"
	RunnerMaximumSlots                  = uint8(4)
	RunnerMinimumLogicalCPUs            = uint16(4)
	RunnerMinimumMemoryBytes            = uint64(8 * 1024 * 1024 * 1024)
	RunnerMinimumStorageBytes           = uint64(20 * 1024 * 1024 * 1024)
)

type Manifest struct {
	APIVersion       string          `json:"apiVersion"`
	Kind             string          `json:"kind"`
	Release          ReleaseIdentity `json:"release"`
	Signer           Signer          `json:"signer"`
	Host             HostProfile     `json:"host"`
	MinimumFreeBytes uint64          `json:"minimumFreeBytes"`
	Database         DatabaseProfile `json:"database,omitzero"`
	Products         []Product       `json:"products,omitempty"`
	Node             *NodeProfile    `json:"node,omitempty"`
	TopologyDigest   string          `json:"topologyDigest"`
	Files            []File          `json:"files"`
	Images           []Image         `json:"images,omitempty"`
}

// legacyProductlessManifest preserves the exact canonical wire shape emitted
// by the accepted Phase 1 release builder. Do not add fields: its sole purpose
// is signature-preserving authentication of an installed predecessor.
type legacyProductlessManifest struct {
	APIVersion       string          `json:"apiVersion"`
	Kind             string          `json:"kind"`
	Release          ReleaseIdentity `json:"release"`
	Signer           Signer          `json:"signer"`
	Host             HostProfile     `json:"host"`
	MinimumFreeBytes uint64          `json:"minimumFreeBytes"`
	Database         DatabaseProfile `json:"database"`
	TopologyDigest   string          `json:"topologyDigest"`
	Files            []File          `json:"files"`
	Images           []Image         `json:"images"`
}

type ReleaseIdentity struct {
	ID              string    `json:"id"`
	Version         string    `json:"version"`
	SourceCommit    string    `json:"sourceCommit"`
	BuildID         string    `json:"buildId"`
	CreatedAt       time.Time `json:"createdAt"`
	PreviousID      string    `json:"previousId,omitempty"`
	PreviousVersion string    `json:"previousVersion,omitempty"`
}

type Signer struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
}

type HostProfile struct {
	OS              string `json:"os"`
	Architecture    string `json:"architecture"`
	MinimumDocker   string `json:"minimumDocker"`
	MinimumCompose  string `json:"minimumCompose"`
	CommandContract string `json:"commandContract"`
	MinimumSystemd  uint64 `json:"minimumSystemd,omitempty"`
}

type NodeProfile struct {
	ProtocolAPIVersion string `json:"protocolApiVersion"`
	RuntimeRevision    uint64 `json:"runtimeRevision"`
	CollectorVersion   string `json:"collectorVersion"`
}

type DatabaseProfile struct {
	SchemaVersion    uint64           `json:"schemaVersion,omitempty"`
	Compatibility    string           `json:"compatibility"`
	Authorities      AuthoritySchemas `json:"authorities,omitzero"`
	ContractRevision uint64           `json:"contractRevision,omitempty"`
}

// AuthoritySchemas keeps the independently owned databases explicit. It is
// not a promise that a binary can use another version's schema or functions.
type AuthoritySchemas struct {
	IAM   uint64 `json:"iam"`
	Audit uint64 `json:"audit"`
	PaaS  uint64 `json:"paas"`
}

// CurrentDatabaseProfile is the release composition supported by this source.
// Cross-profile upgrades need a separately proven retained-data/N-1 path.
// ContractRevision changes for incompatible function, wire or managed-runtime
// contracts even when services retain the same schema-version numbers.
func CurrentDatabaseProfile() DatabaseProfile {
	profile := ControlPlaneDatabaseProfile()
	profile.Authorities.PaaS = 9
	profile.ContractRevision = 41
	return profile
}

// ControlPlaneDatabaseProfile names only the schemas the control plane owns.
func ControlPlaneDatabaseProfile() DatabaseProfile {
	return DatabaseProfile{
		Compatibility:    "identical-authority-profile",
		Authorities:      AuthoritySchemas{IAM: 88, Audit: 40},
		ContractRevision: 1,
	}
}

// IsCurrentDatabaseProfile limits IAM recovery and authentication custody
// to the two complete compositions supported by this release.
func IsCurrentDatabaseProfile(profile DatabaseProfile) bool {
	return profile == ControlPlaneDatabaseProfile() || profile == CurrentDatabaseProfile()
}

type ProductID string

const (
	ProductApplicationPaaS ProductID = "APPLICATION_PAAS"
	ProductDevOps          ProductID = "DEVOPS"
)

type Product struct {
	ID                 ProductID      `json:"id"`
	Version            string         `json:"version"`
	RouteKey           string         `json:"routeKey"`
	ReadinessContract  string         `json:"readinessContract"`
	RequiredComponents []string       `json:"requiredComponents"`
	Dependencies       []ProductID    `json:"dependencies"`
	SalesClosed        bool           `json:"salesClosed,omitempty"`
	Origin             *ServiceOrigin `json:"origin,omitempty"`
}

type File struct {
	Path       string `json:"path"`
	MediaType  string `json:"mediaType"`
	Size       uint64 `json:"size"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

type Image struct {
	Component   string       `json:"component"`
	Purpose     ImagePurpose `json:"purpose"`
	ArchivePath string       `json:"archivePath"`
	ImageID     string       `json:"imageId"`
	// SourceDigest identifies the archive's OCI source descriptor (or its
	// configuration for a classic-only archive), not the online build cache.
	SourceDigest   string `json:"sourceDigest"`
	LocalReference string `json:"localReference,omitempty"`
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
	HealthContract string `json:"healthContract"`
}

// LocalImageReference is the deterministic installation-owned Docker
// reference for one authenticated release image. The signed source digest is
// retained in the tag so two releases cannot silently reuse a mutable name.
func LocalImageReference(component, sourceDigest string) string {
	return "matrix.local/matrix/" + component + ":sha256-" +
		strings.TrimPrefix(sourceDigest, "sha256:")
}

// RuntimeReference returns the provider reference used by Compose and direct
// Docker effects. The image ID fallback exists only for the one accepted
// productless predecessor contract.
func (image Image) RuntimeReference() string {
	if image.LocalReference != "" {
		return image.LocalReference
	}
	return image.ImageID
}

// RuntimeImageIDs returns the exact content identities to which the runtime
// reference may resolve. Docker's containerd and classic image stores restore
// the same authenticated archive under different immutable IDs.
func (image Image) RuntimeImageIDs() []string {
	if image.LocalReference == "" || image.SourceDigest == image.ImageID {
		return []string{image.ImageID}
	}
	return []string{image.SourceDigest, image.ImageID}
}

type ImagePurpose string

const (
	ImagePlatform ImagePurpose = "PLATFORM"
	ImageWorkload ImagePurpose = "WORKLOAD"
)

type ImageRequirement struct {
	Component      string
	Purpose        ImagePurpose
	HealthContract string
}

type TrustRoot struct {
	APIVersion           string `json:"apiVersion"`
	Kind                 string `json:"kind"`
	KeyID                string `json:"keyId"`
	Algorithm            string `json:"algorithm"`
	PublicKey            string `json:"publicKey"`
	PublicKeyFingerprint string `json:"publicKeyFingerprint"`
}

type releaseProfile uint8

const (
	currentReleaseProfile releaseProfile = iota
	// The installed handbook.4/.5 releases contain four managed products.
	fourManagedProductsProfile
	// Accepted Logstash .1/.2/.3 candidates have five managed products.
	fiveManagedProductsProfile
	// Accepted ELK .3/.4 candidates have six managed products.
	sixManagedProductsProfile
)

func RequiredImages(products []Product) []ImageRequirement {
	return requiredImages(products, currentReleaseProfile)
}

func requiredImages(products []Product, profile releaseProfile) []ImageRequirement {
	required := []ImageRequirement{
		{Component: "apisix", Purpose: ImagePlatform, HealthContract: "northbound-ready-v1"},
		{Component: "audit", Purpose: ImagePlatform, HealthContract: "audit-ready-deduplicate-v1"},
		{Component: "iam", Purpose: ImagePlatform, HealthContract: "iam-ready-authorize-v1"},
		{Component: "matrix-ui", Purpose: ImagePlatform, HealthContract: "matrix-ui-ready-v1"},
		{Component: "platform", Purpose: ImagePlatform, HealthContract: "product-discovery-ready-v1"},
		{Component: "postgres", Purpose: ImagePlatform, HealthContract: "postgres-ready-schema-v1"},
	}
	for _, product := range products {
		switch product.ID {
		case ProductApplicationPaaS:
			required = append(required, ImageRequirement{Component: "paas", Purpose: ImagePlatform, HealthContract: "paas-ready-worker-compose-v1"}, ImageRequirement{Component: "verification", Purpose: ImageWorkload, HealthContract: "application-probe-v1"})
			if product.ReadinessContract == hostingContract {
				continue
			}
			if profile != fourManagedProductsProfile {
				required = append(required, ImageRequirement{Component: "logstash", Purpose: ImagePlatform, HealthContract: "logstash-ready-protocol-v1"})
			}
			if profile == currentReleaseProfile || profile == sixManagedProductsProfile {
				required = append(required, ImageRequirement{Component: "kibana", Purpose: ImagePlatform, HealthContract: "kibana-ready-protocol-v1"})
			}
			if profile == currentReleaseProfile {
				required = append(required, ImageRequirement{Component: "redis", Purpose: ImagePlatform, HealthContract: "redis-ready-protocol-v1"})
			}
			required = append(required,
				ImageRequirement{Component: "elasticsearch", Purpose: ImagePlatform, HealthContract: "elasticsearch-ready-protocol-v1"},
				ImageRequirement{Component: "mysql", Purpose: ImagePlatform, HealthContract: "mysql-ready-protocol-v1"},
				ImageRequirement{Component: "rabbitmq", Purpose: ImagePlatform, HealthContract: "rabbitmq-ready-protocol-v1"},
			)
		case ProductDevOps:
			required = append(required, ImageRequirement{
				Component: "devops", Purpose: ImagePlatform, HealthContract: "devops-ready-v1",
			})
		default:
			if _, ok := managedserviceadapterv1.Provider(string(product.ID)); ok && len(product.RequiredComponents) == 1 && product.RequiredComponents[0] != "postgres" {
				required = append(required, ImageRequirement{Component: product.RequiredComponents[0], Purpose: ImagePlatform, HealthContract: product.ReadinessContract})
			}
		}
	}
	slices.SortFunc(required, func(left, right ImageRequirement) int {
		return strings.Compare(left.Component, right.Component)
	})
	return required
}

func legacyProductlessRequiredImages() []ImageRequirement {
	return []ImageRequirement{
		{Component: "apisix", Purpose: ImagePlatform, HealthContract: "northbound-ready-v1"},
		{Component: "audit", Purpose: ImagePlatform, HealthContract: "audit-ready-deduplicate-v1"},
		{Component: "iam", Purpose: ImagePlatform, HealthContract: "iam-ready-authorize-v1"},
		{Component: "paas", Purpose: ImagePlatform, HealthContract: "paas-ready-worker-compose-v1"},
		{Component: "paas-ui", Purpose: ImagePlatform, HealthContract: "paas-ui-ready-v1"},
		{Component: "postgres", Purpose: ImagePlatform, HealthContract: "postgres-ready-schema-v1"},
		{Component: "verification", Purpose: ImageWorkload, HealthContract: "application-probe-v1"},
	}
}

const hostingContract = "application-hosting-ready-v1"

// ApplicationHostingProduct owns only hosting. Managed services have their
// own versions, dependency edges and sales state in the signed inventory.
func ApplicationHostingProduct(version string) Product {
	return Product{ID: ProductApplicationPaaS, Version: version, RouteKey: "paas", ReadinessContract: hostingContract,
		RequiredComponents: []string{"paas"}, Dependencies: []ProductID{}}
}

func ManagedProduct(id ProductID, version string, salesClosed bool) (Product, bool) {
	provider, ok := managedserviceadapterv1.Provider(string(id))
	if !ok {
		return Product{}, false
	}
	product := Product{ID: id, Version: version, SalesClosed: salesClosed, RouteKey: "managed-services", ReadinessContract: provider.ID + "-ready-protocol-v1",
		RequiredComponents: []string{provider.Component}, Dependencies: []ProductID{}}
	if provider.Dependency != "" {
		product.Dependencies = append(product.Dependencies, ProductID(provider.Dependency))
	}
	return product, true
}

func (manifest Manifest) HasServiceBindings() bool {
	return len(manifest.Products) > 0 && manifest.Products[0].ID == ProductApplicationPaaS && manifest.Products[0].ReadinessContract == hostingContract
}

// ShellProducts are the independently routed applications. Managed service
// discovery requires its own resource-scoped IAM check in the tenant API.
func (manifest Manifest) ShellProducts() []Product {
	var result []Product
	for _, p := range manifest.Products {
		if p.ID == ProductApplicationPaaS || p.ID == ProductDevOps {
			result = append(result, p)
		}
	}
	return result
}

// ManagedBindings returns the installation projection for the tenant API
// and worker. An earlier combined release implicitly shipped PostgreSQL and
// every provider in its authenticated application component list.
func (manifest Manifest) ManagedBindings() []managedserviceadapterv1.Binding {
	bindings := []managedserviceadapterv1.Binding{}
	for _, p := range manifest.Products {
		if p.ID == ProductApplicationPaaS && !manifest.HasServiceBindings() {
			for _, profile := range managedserviceadapterv1.ProviderProfiles() {
				if profile.Component == "postgres" || slices.Contains(p.RequiredComponents, profile.Component) {
					bindings = append(bindings, managedserviceadapterv1.Binding{ID: profile.ID})
				}
			}
		} else if p.RouteKey == "managed-services" {
			bindings = append(bindings, managedserviceadapterv1.Binding{ID: string(p.ID), SalesClosed: p.SalesClosed})
		}
	}
	return bindings
}

// ApplicationPaaSProduct describes the signed, combined predecessor profile.
func ApplicationPaaSProduct(version string) Product {
	return applicationPaaSProduct(version, currentReleaseProfile)
}

func applicationPaaSProduct(version string, profile releaseProfile) Product {
	components := []string{"elasticsearch", "mysql", "paas", "rabbitmq"}
	if profile != fourManagedProductsProfile {
		components = append(components, "logstash")
	}
	if profile == currentReleaseProfile || profile == sixManagedProductsProfile {
		components = append(components, "kibana")
	}
	if profile == currentReleaseProfile {
		components = append(components, "redis")
	}
	slices.Sort(components)
	return Product{
		ID:                 ProductApplicationPaaS,
		Version:            version,
		RouteKey:           "paas",
		ReadinessContract:  "application-paas-ready-v1",
		RequiredComponents: components,
		Dependencies:       []ProductID{},
	}
}

func DevOpsProduct(version string) Product {
	return Product{
		ID:                 ProductDevOps,
		Version:            version,
		RouteKey:           "devops",
		ReadinessContract:  "devops-ready-v1",
		RequiredComponents: []string{"devops"},
		Dependencies:       []ProductID{},
	}
}

// IncludesProduct reports membership in the authenticated product inventory.
// Callers must validate the manifest before using the result as authority.
func (manifest Manifest) IncludesProduct(id ProductID) bool {
	for _, product := range manifest.Products {
		if product.ID == id {
			return true
		}
	}
	return false
}

// RunnerPayloadPaths is the closed independently transferable payload carried
// by every DevOps-selected release. bin/mx is shared with the platform bundle
// and is added by RunnerReleasePayloadPaths for node-side verification.
func RunnerPayloadPaths() []string {
	return []string{
		RunnerBinaryPath,
		RunnerToolchainArchivePath,
		RunnerGVisorArchivePath,
		RunnerGVisorChecksumPath,
	}
}

// RunnerReleasePayloadPaths returns the exact signed subset required on a
// dedicated runner node. Callers receive a new slice and cannot mutate the
// release package's static contract.
func RunnerReleasePayloadPaths() []string {
	paths := append([]string{"bin/mx"}, RunnerPayloadPaths()...)
	slices.Sort(paths)
	return paths
}

// BuiltImageLabels is the authenticated build-metadata surface inherited by
// every Matrix-built release image. Fixed upstream product images are not
// Matrix-built and callers intentionally do not apply these labels to them.
func BuiltImageLabels(identity ReleaseIdentity, component string) map[string]string {
	return map[string]string{
		BuiltImageLabelReleaseBuild: "true",
		BuiltImageLabelComponent:    component,
		BuiltImageLabelSourceCommit: identity.SourceCommit,
		BuiltImageLabelBuildID:      identity.BuildID,
	}
}
