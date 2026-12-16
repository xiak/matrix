package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	nodev1 "github.com/xiak/matrix/api/adapter/node/v1"
)

const (
	maximumManifestBytes = 1024 * 1024
	maximumTrustBytes    = 16 * 1024
	minimumFreeBytes     = 1024 * 1024 * 1024
	maximumFreeBytes     = uint64(1) << 50
	maximumPayloadBytes  = uint64(1) << 40

	mediaExecutable    = "application/vnd.matrix.executable"
	mediaDockerArchive = "application/vnd.docker.image.archive"
	mediaGVisorArchive = "application/vnd.matrix.gvisor.tar+zstd"
	mediaMarkdown      = "text/markdown"
	mediaPlainText     = "text/plain"
)

var (
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	versionPattern     = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z](?:[0-9A-Za-z.-]{0,62}[0-9A-Za-z])?)?$`)
	commitPattern      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	shortCommitPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
	safeTokenPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$`)
	keyIDPattern       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._@+-]{0,126}[A-Za-z0-9])?$`)
	pathPartPattern    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$`)
)

func EncodeCanonical(manifest Manifest) ([]byte, error) {
	if err := ValidateManifest(manifest); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, errors.New("encode release manifest failed")
	}
	return encoded, nil
}

func DecodeCanonical(content []byte) (Manifest, error) {
	if len(content) == 0 || len(content) > maximumManifestBytes {
		return Manifest{}, errors.New("release manifest size is invalid")
	}
	var manifest Manifest
	if err := decodeStrict(content, &manifest); err != nil {
		return Manifest{}, errors.New("release manifest is invalid")
	}
	encoded, err := EncodeCanonical(manifest)
	if err != nil || !bytes.Equal(encoded, content) {
		return Manifest{}, errors.New("release manifest is not canonical")
	}
	return manifest, nil
}

// DecodeInstalledCanonical authenticates the current manifest contract or the
// fixed installed predecessor contracts. It must never be used
// for a new installation or an upgrade target.
func DecodeInstalledCanonical(content []byte) (Manifest, error) {
	if manifest, err := DecodeCanonical(content); err == nil {
		return manifest, nil
	}
	if len(content) == 0 || len(content) > maximumManifestBytes {
		return Manifest{}, errors.New("installed release manifest size is invalid")
	}
	var previous Manifest
	if decodeStrict(content, &previous) == nil && (IsFourManagedProductsManifest(previous) || IsFiveManagedProductsManifest(previous) || IsSixManagedProductsManifest(previous)) {
		encoded, err := json.Marshal(previous)
		if err == nil && bytes.Equal(encoded, content) {
			return previous, nil
		}
		return Manifest{}, errors.New("installed release manifest is not canonical")
	}
	var legacy legacyProductlessManifest
	if err := decodeStrict(content, &legacy); err != nil {
		return Manifest{}, errors.New("installed release manifest is invalid")
	}
	manifest := manifestFromLegacyProductless(legacy)
	if err := validateLegacyProductlessManifest(manifest); err != nil {
		return Manifest{}, errors.New("installed release manifest is unsupported")
	}
	encoded, err := json.Marshal(legacy)
	if err != nil || !bytes.Equal(encoded, content) {
		return Manifest{}, errors.New("installed release manifest is not canonical")
	}
	return manifest, nil
}

func ValidateManifest(manifest Manifest) error {
	return validateManifest(manifest, currentReleaseProfile)
}

func validateManifest(manifest Manifest, profile releaseProfile) error {
	var problems []error
	if manifest.Kind == NodeManifestKind {
		if manifest.APIVersion != ManifestAPIVersion || manifest.Database != (DatabaseProfile{}) ||
			len(manifest.Products) != 0 || manifest.Node == nil ||
			manifest.Node.ProtocolAPIVersion != nodev1.APIVersion ||
			manifest.Node.RuntimeRevision == 0 || manifest.Node.RuntimeRevision > 9007199254740991 ||
			!versionPattern.MatchString("v"+manifest.Node.CollectorVersion) || len(manifest.Images) != 0 ||
			manifest.Host.MinimumSystemd < 247 || manifest.Host.MinimumSystemd > 9999 {
			problems = append(problems, errors.New("node release profile is invalid"))
		}
		problems = append(problems,
			ValidateReleaseIdentity(manifest.Release),
			validateSigner(manifest.Signer),
			validateHost(manifest.Host),
			validateDigest("topologyDigest", manifest.TopologyDigest),
			validateFiles(manifest.Files, manifest.Kind),
		)
		if manifest.MinimumFreeBytes < minimumFreeBytes || manifest.MinimumFreeBytes > maximumFreeBytes {
			problems = append(problems, errors.New("minimum free space is outside the supported range"))
		}
		return errors.Join(problems...)
	}
	if manifest.Kind == ControlPlaneManifestKind {
		// An empty catalog must be an explicit signed choice. Never infer it
		// from a damaged combined release or a legacy installation.
		if manifest.APIVersion != ManifestAPIVersion || manifest.Products != nil ||
			manifest.Database != ControlPlaneDatabaseProfile() || profile != currentReleaseProfile {
			problems = append(problems, errors.New("control plane release inventory is invalid"))
		}
	} else {
		if (manifest.APIVersion != ManifestAPIVersion && manifest.APIVersion != LegacyManifestAPIVersion) ||
			manifest.Kind != ManifestKind {
			problems = append(problems, errors.New("release type is unsupported"))
		}
		problems = append(problems,
			ValidateDatabaseProfile(manifest.Database),
			validateProducts(manifest.Products, manifest.Images, profile),
		)
	}
	if manifest.HasServiceBindings() && (manifest.APIVersion != ManifestAPIVersion || manifest.Database != CurrentDatabaseProfile() || profile != currentReleaseProfile) {
		return errors.New("unsupported tenant product profile")
	}
	for _, file := range manifest.Files {
		if file.MediaType == mediaDockerArchive && strings.HasPrefix(file.Path, "images/") && !slices.ContainsFunc(manifest.Images, func(image Image) bool { return image.ArchivePath == file.Path }) {
			return errors.New("release contains an undeclared image archive")
		}
	}
	if (manifest.APIVersion == LegacyManifestAPIVersion) != (manifest.Database.SchemaVersion != 0) ||
		manifest.Node != nil || manifest.Host.MinimumSystemd != 0 {
		problems = append(problems, errors.New("release database profile differs from its manifest version"))
	}
	problems = append(problems,
		ValidateReleaseIdentity(manifest.Release),
		validateSigner(manifest.Signer),
		validateHost(manifest.Host),
		validateDigest("topologyDigest", manifest.TopologyDigest),
		validateFiles(manifest.Files, manifest.Kind),
		validateRunnerPayloads(manifest.Products, manifest.Files),
		validateRequiredReleaseFiles(manifest),
		validateImagesAgainst(manifest.Images, manifest.Files, requiredImages(manifest.Products, profile), true),
	)
	if manifest.MinimumFreeBytes < minimumFreeBytes || manifest.MinimumFreeBytes > maximumFreeBytes {
		problems = append(problems, errors.New("minimum free space is outside the supported range"))
	}
	return errors.Join(problems...)
}

func validateRunnerPayloads(products []Product, files []File) error {
	wantsRunner := false
	for _, product := range products {
		if product.ID == ProductDevOps {
			wantsRunner = true
			break
		}
	}
	declared := make(map[string]File, len(RunnerPayloadPaths()))
	for _, file := range files {
		for _, runnerPath := range RunnerPayloadPaths() {
			if file.Path == runnerPath {
				declared[file.Path] = file
				break
			}
		}
	}
	if !wantsRunner {
		if len(declared) != 0 {
			return errors.New("unselected DevOps runner payload is present")
		}
		return nil
	}
	if len(declared) != len(RunnerPayloadPaths()) {
		return errors.New("selected DevOps runner payload is incomplete")
	}
	return nil
}

// ValidateInstalledManifest supports authenticated installed predecessors for
// lifecycle operations. Candidate releases always use ValidateManifest.
func ValidateInstalledManifest(manifest Manifest) error {
	if err := ValidateManifest(manifest); err == nil {
		return nil
	}
	if IsFourManagedProductsManifest(manifest) || IsFiveManagedProductsManifest(manifest) || IsSixManagedProductsManifest(manifest) {
		return nil
	}
	return validateLegacyProductlessManifest(manifest)
}

// IsFourManagedProductsManifest checks the complete installed product contract.
// Its exact accepted topology is checked independently by the installed compiler.
func IsFourManagedProductsManifest(manifest Manifest) bool {
	return manifest.Kind == ManifestKind && validateManifest(manifest, fourManagedProductsProfile) == nil
}

// IsFiveManagedProductsManifest recognizes the accepted revision-40 Logstash
// installation contract. This permits authenticated source inspection only;
// it does not admit a cross-profile upgrade or rollback.
func IsFiveManagedProductsManifest(manifest Manifest) bool {
	return manifest.Kind == ManifestKind && manifest.Database == (DatabaseProfile{
		Compatibility: "identical-authority-profile", Authorities: AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 8}, ContractRevision: 40,
	}) && validateManifest(manifest, fiveManagedProductsProfile) == nil
}

// IsSixManagedProductsManifest recognizes the accepted ELK runtime inventory.
// Authentication of this installed source never makes it a new candidate or a
// rollback target that can retain Redis resources.
func IsSixManagedProductsManifest(manifest Manifest) bool {
	return manifest.Kind == ManifestKind && manifest.Database == (DatabaseProfile{
		Compatibility: "identical-authority-profile", Authorities: AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 9}, ContractRevision: 41,
	}) && validateManifest(manifest, sixManagedProductsProfile) == nil
}

// IsLegacyProductlessManifest reports only manifests that satisfy the complete
// fixed predecessor release contract. The topology package separately pins its
// accepted contract digest before compiling provider configuration.
func IsLegacyProductlessManifest(manifest Manifest) bool {
	return validateLegacyProductlessManifest(manifest) == nil
}

func validateLegacyProductlessManifest(manifest Manifest) error {
	var problems []error
	if manifest.APIVersion != LegacyManifestAPIVersion || manifest.Kind != ManifestKind {
		problems = append(problems, errors.New("release type is unsupported"))
	}
	if manifest.Release.SourceCommit != legacyProductlessSourceCommit {
		problems = append(problems, errors.New("legacy release lineage is unsupported"))
	}
	if manifest.Products != nil {
		problems = append(problems, errors.New("legacy release product inventory must be absent"))
	}
	if manifest.Host != (HostProfile{
		OS: "linux", Architecture: "amd64",
		MinimumDocker: legacyProductlessDocker, MinimumCompose: legacyProductlessCompose,
		CommandContract: "v1",
	}) || manifest.MinimumFreeBytes != legacyProductlessFreeBytes ||
		manifest.Database != (DatabaseProfile{
			SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one",
		}) || len(manifest.Files) != len(legacyProductlessRequiredImages())+1 {
		problems = append(problems, errors.New("legacy release build profile is unsupported"))
	}
	problems = append(problems,
		ValidateReleaseIdentity(manifest.Release),
		validateSigner(manifest.Signer),
		validateHost(manifest.Host),
		ValidateDatabaseProfile(manifest.Database),
		validateDigest("topologyDigest", manifest.TopologyDigest),
		validateFiles(manifest.Files, manifest.Kind),
		validateImagesAgainst(
			manifest.Images, manifest.Files, legacyProductlessRequiredImages(), false,
		),
	)
	if manifest.MinimumFreeBytes < minimumFreeBytes || manifest.MinimumFreeBytes > maximumFreeBytes {
		problems = append(problems, errors.New("minimum free space is outside the supported range"))
	}
	return errors.Join(problems...)
}

func manifestFromLegacyProductless(value legacyProductlessManifest) Manifest {
	return Manifest{
		APIVersion: value.APIVersion, Kind: value.Kind, Release: value.Release,
		Signer: value.Signer, Host: value.Host,
		MinimumFreeBytes: value.MinimumFreeBytes, Database: value.Database,
		Products: nil, TopologyDigest: value.TopologyDigest,
		Files: value.Files, Images: value.Images,
	}
}

func ValidateReleaseIdentity(value ReleaseIdentity) error {
	var problems []error
	if !versionPattern.MatchString(value.Version) || !commitPattern.MatchString(value.SourceCommit) {
		problems = append(problems, errors.New("release version or source commit is invalid"))
	} else if value.ID != "matrix-"+value.Version+"-"+value.SourceCommit[:12] {
		problems = append(problems, errors.New("release identity does not match version and source commit"))
	}
	if !safeTokenPattern.MatchString(value.BuildID) {
		problems = append(problems, errors.New("release build identity is invalid"))
	}
	if !canonicalTime(value.CreatedAt) {
		problems = append(problems, errors.New("release creation time is invalid"))
	}
	hasPreviousID := value.PreviousID != ""
	hasPreviousVersion := value.PreviousVersion != ""
	if hasPreviousID != hasPreviousVersion {
		problems = append(problems, errors.New("previous release identity is incomplete"))
	} else if hasPreviousID {
		prefix := "matrix-" + value.PreviousVersion + "-"
		shortCommit := strings.TrimPrefix(value.PreviousID, prefix)
		forward, comparable := compareReleaseVersions(value.Version, value.PreviousVersion)
		if !versionPattern.MatchString(value.PreviousVersion) || value.PreviousID == value.ID ||
			value.PreviousVersion == value.Version || !strings.HasPrefix(value.PreviousID, prefix) ||
			!shortCommitPattern.MatchString(shortCommit) || !comparable || forward <= 0 {
			problems = append(problems, errors.New("previous release constraint is invalid"))
		}
	}
	return errors.Join(problems...)
}

// compareReleaseVersions applies Semantic Version precedence to the closed
// release-version grammar. Build metadata is deliberately not admitted by the
// manifest contract, so only core and prerelease identifiers participate.
func compareReleaseVersions(left, right string) (int, bool) {
	leftCore, leftPrerelease, leftOK := splitReleaseVersion(left)
	rightCore, rightPrerelease, rightOK := splitReleaseVersion(right)
	if !leftOK || !rightOK {
		return 0, false
	}
	for index := range leftCore {
		if compared := compareNumericVersionIdentifier(
			leftCore[index], rightCore[index],
		); compared != 0 {
			return compared, true
		}
	}
	switch {
	case len(leftPrerelease) == 0 && len(rightPrerelease) == 0:
		return 0, true
	case len(leftPrerelease) == 0:
		return 1, true
	case len(rightPrerelease) == 0:
		return -1, true
	}
	limit := min(len(leftPrerelease), len(rightPrerelease))
	for index := 0; index < limit; index++ {
		leftIdentifier := leftPrerelease[index]
		rightIdentifier := rightPrerelease[index]
		leftNumeric := allDecimalDigits(leftIdentifier)
		rightNumeric := allDecimalDigits(rightIdentifier)
		switch {
		case leftNumeric && rightNumeric:
			if compared := compareNumericVersionIdentifier(
				leftIdentifier, rightIdentifier,
			); compared != 0 {
				return compared, true
			}
		case leftNumeric:
			return -1, true
		case rightNumeric:
			return 1, true
		default:
			if compared := strings.Compare(leftIdentifier, rightIdentifier); compared != 0 {
				return compared, true
			}
		}
	}
	switch {
	case len(leftPrerelease) < len(rightPrerelease):
		return -1, true
	case len(leftPrerelease) > len(rightPrerelease):
		return 1, true
	default:
		return 0, true
	}
}

func splitReleaseVersion(value string) ([3]string, []string, bool) {
	if !versionPattern.MatchString(value) {
		return [3]string{}, nil, false
	}
	value = strings.TrimPrefix(value, "v")
	coreText, prereleaseText, hasPrerelease := strings.Cut(value, "-")
	core := strings.Split(coreText, ".")
	if len(core) != 3 {
		return [3]string{}, nil, false
	}
	result := [3]string{core[0], core[1], core[2]}
	if !hasPrerelease {
		return result, nil, true
	}
	return result, strings.Split(prereleaseText, "."), true
}

func compareNumericVersionIdentifier(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if left == "" {
		left = "0"
	}
	if right == "" {
		right = "0"
	}
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}

func allDecimalDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func validateSigner(value Signer) error {
	if !keyIDPattern.MatchString(value.KeyID) || value.Algorithm != SignatureAlgorithm {
		return errors.New("release signer is invalid")
	}
	return nil
}

func validateHost(value HostProfile) error {
	if value.OS != "linux" || value.Architecture != "amd64" ||
		!versionPattern.MatchString("v"+value.MinimumDocker) ||
		!versionPattern.MatchString("v"+value.MinimumCompose) ||
		value.CommandContract != "v1" {
		return errors.New("release host profile is invalid")
	}
	return nil
}

// ValidateDatabaseProfile also validates sealed backup input. The legacy and
// authority forms are disjoint; a scalar must never mask a missing authority.
func ValidateDatabaseProfile(value DatabaseProfile) error {
	validVersion := func(version uint64) bool {
		return version > 0 && version <= 9007199254740991
	}
	if value.SchemaVersion != 0 {
		if !validVersion(value.SchemaVersion) || value.Authorities != (AuthoritySchemas{}) || value.ContractRevision != 0 ||
			value.Compatibility != "expand-contract-n-minus-one" {
			return errors.New("legacy release database profile is invalid")
		}
		return nil
	}
	if value.Compatibility != "identical-authority-profile" || !validVersion(value.ContractRevision) ||
		!validVersion(value.Authorities.IAM) || !validVersion(value.Authorities.Audit) ||
		!validVersion(value.Authorities.PaaS) {
		return errors.New("release database profile is invalid")
	}
	return nil
}

func validateProducts(products []Product, images []Image, profile releaseProfile) error {
	if len(products) == 0 || len(products) > 16 ||
		products[0].ID != ProductApplicationPaaS {
		return errors.New("release product inventory is invalid")
	}
	availableComponents := make(map[string]struct{}, len(images))
	for _, image := range images {
		if image.Purpose == ImagePlatform {
			availableComponents[image.Component] = struct{}{}
		}
	}
	independent := products[0].ReadinessContract == hostingContract
	knownProducts := make(map[ProductID]struct{}, len(products))
	previous := ProductID("")
	for _, product := range products {
		if _, duplicate := knownProducts[product.ID]; duplicate || previous >= product.ID {
			return errors.New("release products are duplicated or not sorted")
		}
		knownProducts[product.ID] = struct{}{}
		previous = product.ID
		var expected Product
		known := true
		switch product.ID {
		case ProductApplicationPaaS:
			if independent {
				expected = ApplicationHostingProduct(product.Version)
			} else {
				expected = applicationPaaSProduct(product.Version, profile)
			}
		case ProductDevOps:
			expected = DevOpsProduct(product.Version)
		default:
			if !independent {
				return errors.New("combined inventory cannot add individual services")
			}
			if product.Origin != nil {
				expected, known = ServiceProduct(product.ID, product.Version)
				expected.SalesClosed = product.SalesClosed
			} else {
				expected, known = ManagedProduct(product.ID, product.Version, product.SalesClosed)
			}
		}
		if product.Origin != nil && (!independent || !product.Origin.valid()) {
			return errors.New("invalid service release provenance")
		}
		if !known || product.SalesClosed != expected.SalesClosed || !versionPattern.MatchString(product.Version) ||
			product.RouteKey != expected.RouteKey ||
			product.ReadinessContract != expected.ReadinessContract ||
			!slices.Equal(product.RequiredComponents, expected.RequiredComponents) ||
			!slices.Equal(product.Dependencies, expected.Dependencies) {
			return errors.New("release product declaration is invalid")
		}
		for _, component := range product.RequiredComponents {
			if _, available := availableComponents[component]; !available {
				return errors.New("release product component is unavailable")
			}
		}
	}
	for _, product := range products {
		for _, dependency := range product.Dependencies {
			if _, installed := knownProducts[dependency]; !installed || dependency == product.ID {
				return errors.New("release product dependency is unavailable")
			}
		}
	}
	if productDependenciesCycle(products) {
		return errors.New("release product dependencies contain a cycle")
	}
	return nil
}

func productDependenciesCycle(products []Product) bool {
	dependencies := make(map[ProductID][]ProductID, len(products))
	for _, product := range products {
		dependencies[product.ID] = product.Dependencies
	}
	const (
		visiting = uint8(1)
		visited  = uint8(2)
	)
	state := make(map[ProductID]uint8, len(products))
	var visit func(ProductID) bool
	visit = func(id ProductID) bool {
		switch state[id] {
		case visiting:
			return true
		case visited:
			return false
		}
		state[id] = visiting
		for _, dependency := range dependencies[id] {
			if visit(dependency) {
				return true
			}
		}
		state[id] = visited
		return false
	}
	for id := range dependencies {
		if visit(id) {
			return true
		}
	}
	return false
}

func validateFiles(files []File, kind string) error {
	node := kind == NodeManifestKind
	service := kind == ServiceManifestKind
	if len(files) > 128 || (!node && !service && len(files) < 7) || (node && len(files) != 5) || (service && len(files) == 0) {
		return errors.New("release payload inventory size is invalid")
	}
	seen := make(map[string]struct{}, len(files))
	previous := ""
	foundExecutable := false
	for _, file := range files {
		if err := validateRelativePath(file.Path); err != nil {
			return err
		}
		folded := strings.ToLower(file.Path)
		if _, duplicate := seen[folded]; duplicate || previous >= file.Path {
			return errors.New("release payload paths are duplicated or not sorted")
		}
		seen[folded] = struct{}{}
		previous = file.Path
		if file.Size == 0 || file.Size > maximumPayloadBytes || validateDigest("file digest", file.SHA256) != nil {
			return errors.New("release payload metadata is invalid")
		}
		switch {
		case file.Path == "bin/mx":
			if file.MediaType != mediaExecutable || !file.Executable {
				return errors.New("release mx payload is invalid")
			}
			foundExecutable = true
		case node && (file.Path == "bin/matrix-node-agent" || file.Path == "bin/node-exporter"):
			if file.MediaType != mediaExecutable || !file.Executable {
				return errors.New("release node executable payload is invalid")
			}
		case !node && strings.HasPrefix(file.Path, "images/") && strings.HasSuffix(file.Path, ".tar"):
			if file.MediaType != mediaDockerArchive || file.Executable {
				return errors.New("release image archive payload is invalid")
			}
		case !node && file.Path == RunnerBinaryPath:
			if file.MediaType != mediaExecutable || !file.Executable {
				return errors.New("release runner executable payload is invalid")
			}
		case !node && file.Path == RunnerToolchainArchivePath:
			if file.MediaType != mediaDockerArchive || file.Executable {
				return errors.New("release runner toolchain payload is invalid")
			}
		case !node && file.Path == RunnerGVisorArchivePath:
			if file.MediaType != mediaGVisorArchive || file.Executable {
				return errors.New("release runner gVisor payload is invalid")
			}
		case !node && file.Path == RunnerGVisorChecksumPath:
			if file.MediaType != mediaPlainText || file.Executable ||
				file.Size > maximumManifestBytes {
				return errors.New("release runner gVisor checksum payload is invalid")
			}
		case strings.HasPrefix(file.Path, "docs/") && strings.HasSuffix(file.Path, ".md"):
			if file.MediaType != mediaMarkdown || file.Executable || file.Size > maximumManifestBytes {
				return errors.New("release documentation payload is invalid")
			}
		case strings.HasPrefix(file.Path, "licenses/") && strings.HasSuffix(file.Path, ".txt"):
			if file.MediaType != mediaPlainText || file.Executable || file.Size > maximumManifestBytes {
				return errors.New("release license payload is invalid")
			}
		case !node && file.Path == IAMProductAuthorizationPath:
			if file.MediaType != IAMProductAuthorizationMediaType || file.Executable || file.Size > maximumManifestBytes {
				return errors.New("release IAM product authorization catalog is invalid")
			}
		default:
			return errors.New("release payload kind is unsupported")
		}
	}
	if !foundExecutable && !service {
		return errors.New("release mx payload is missing")
	}
	if node {
		for _, required := range []string{
			"bin/matrix-node-agent", "bin/mx", "bin/node-exporter",
			"licenses/node-exporter-license.txt", "licenses/node-exporter-notice.txt",
		} {
			if _, found := seen[required]; !found {
				return errors.New("node release payload is missing")
			}
		}
	}
	return nil
}

func validateRequiredReleaseFiles(manifest Manifest) error {
	if manifest.APIVersion == LegacyManifestAPIVersion {
		return nil
	}
	for _, file := range manifest.Files {
		if file.Path == IAMProductAuthorizationPath && file.MediaType == IAMProductAuthorizationMediaType && !file.Executable {
			return nil
		}
	}
	return errors.New("release IAM product authorization catalog is missing")
}

func validateImagesAgainst(
	images []Image,
	files []File,
	required []ImageRequirement,
	requireLocalReference bool,
) error {
	if len(images) != len(required) {
		return errors.New("release image inventory is incomplete")
	}
	fileByPath := make(map[string]File, len(files))
	for _, file := range files {
		fileByPath[file.Path] = file
	}
	seenImageIDs := make(map[string]struct{}, len(images))
	seenSourceDigests := make(map[string]struct{}, len(images))
	seenLocalReferences := make(map[string]struct{}, len(images))
	for index, image := range images {
		requirement := required[index]
		localReferenceValid := image.LocalReference == ""
		if requireLocalReference {
			localReferenceValid = image.LocalReference == LocalImageReference(
				requirement.Component, image.SourceDigest,
			)
		}
		if image.Component != requirement.Component || image.Purpose != requirement.Purpose ||
			image.ArchivePath != "images/"+requirement.Component+".tar" ||
			!digestPattern.MatchString(image.ImageID) ||
			!digestPattern.MatchString(image.SourceDigest) ||
			!localReferenceValid ||
			image.OS != "linux" || image.Architecture != "amd64" ||
			image.HealthContract != requirement.HealthContract {
			return errors.New("release image declaration is invalid")
		}
		file, found := fileByPath[image.ArchivePath]
		if !found || file.MediaType != mediaDockerArchive {
			return errors.New("release image archive is absent from payload inventory")
		}
		if _, duplicate := seenImageIDs[image.ImageID]; duplicate {
			return errors.New("release image identities are duplicated")
		}
		if _, duplicate := seenSourceDigests[image.SourceDigest]; duplicate {
			return errors.New("release image source identities are duplicated")
		}
		if image.LocalReference != "" {
			if _, duplicate := seenLocalReferences[image.LocalReference]; duplicate {
				return errors.New("release image local references are duplicated")
			}
			seenLocalReferences[image.LocalReference] = struct{}{}
		}
		seenImageIDs[image.ImageID] = struct{}{}
		seenSourceDigests[image.SourceDigest] = struct{}{}
	}
	return nil
}

func validateRelativePath(value string) error {
	if value == "" || len(value) > 512 || value == "release.json" || value == "release.sig" ||
		strings.ContainsAny(value, "\\:\x00\r\n") || strings.HasPrefix(value, "/") ||
		path.Clean(value) != value {
		return errors.New("release payload path is unsafe")
	}
	parts := strings.Split(value, "/")
	if len(parts) < 2 || slices.Contains(parts, "") {
		return errors.New("release payload path is unsafe")
	}
	for _, part := range parts {
		if !pathPartPattern.MatchString(part) {
			return errors.New("release payload path is unsafe")
		}
	}
	return nil
}

func validateDigest(label, value string) error {
	if !digestPattern.MatchString(value) {
		return fmt.Errorf("%s is invalid", label)
	}
	return nil
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value == value.Round(0) &&
		value.Nanosecond()%1000 == 0
}

func decodeStrict(content []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON has trailing content")
	}
	return nil
}
