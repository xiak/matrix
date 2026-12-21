// Package releasebuild assembles the fixed Phase 1 offline distribution. It
// consumes the installation-owned release and topology contracts and cannot
// accept arbitrary packages, images, Dockerfiles, commands, or payloads.
package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	installationrelease "github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

const minimumFreeBytes = 4 * 1024 * 1024 * 1024

type SigningMaterial struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
}

type Config struct {
	ServiceID     installationrelease.ProductID
	ServiceInputs map[installationrelease.ProductID]ServiceInput
	// Only the explicit combined target defaults to all services. An empty list
	// selects no managed products. Only fixed provider IDs are build inputs.
	Services         []string
	ClosedServices   []string
	OmitDevOps       bool
	Kind             string
	CollectorArchive string
	RepositoryRoot   string
	Output           string
	GVisorArchive    string
	Version          string
	BuildID          string
	SourceCommit     string
	CreatedAt        time.Time
	PreviousID       string
	PreviousVersion  string
	Signer           SigningMaterial
	Entropy          io.Reader
	// Progress contains only fixed stage/component names, never tool output,
	// signing material, caller paths or environment values.
	Progress io.Writer
}

type Result struct {
	Output    string
	Manifest  installationrelease.Manifest
	TrustRoot installationrelease.TrustRoot
}

type ImageMetadata struct {
	ID string
	// ArchiveSourceDigest is populated by SaveImage from the authenticated
	// archive descriptor, which can differ from the build engine's source ID.
	ArchiveSourceDigest string
	RepositoryDigests   []string
	OS                  string
	Architecture        string
}

type RunnerSandboxMetadata struct {
	SHA256 string
	Size   uint64
}

type Effects interface {
	BuildBinaries(context.Context, string, []binarySpecification, string) error
	InspectImage(context.Context, string) (ImageMetadata, error)
	BuildImage(context.Context, string, string) error
	SaveImage(context.Context, string, string) (ImageMetadata, error)
	StageRunnerSandbox(context.Context, string, string) (RunnerSandboxMetadata, error)
	VerifyPaaSCLI(context.Context, string) error
	VerifyServiceArchives(string, installationrelease.Manifest) error
	RemoveBuildTag(context.Context, string) error
}

func Assemble(ctx context.Context, config Config, effects Effects) (Result, error) {
	if ctx == nil || effects == nil {
		return Result{}, errors.New("release build boundary is unavailable")
	}
	config, trust, err := validateConfig(config)
	if err != nil {
		return Result{}, err
	}
	var iamProductAuthorization []byte
	var baseImages map[string]ImageMetadata
	products := builtProducts(config)
	standalone := config.Kind == installationrelease.ServiceManifestKind
	packages, err := authenticateServices(config, products)
	if err != nil {
		return Result{}, err
	}
	var inputs buildInputs
	if config.Kind != installationrelease.NodeManifestKind {
		reportBuildStage(config, "verify-fixed-inputs")
		inputs = resolveInputs(products, standalone)
		if config.Kind == installationrelease.ControlPlaneManifestKind {
			iamProductAuthorization, err = iamv1.EncodeProductAuthorizationReleaseCatalog(iamv1.ProductAuthorizationReleaseCatalog{
				APIVersion: iamv1.APIVersion, Kind: iamv1.ProductAuthorizationReleaseCatalogKind,
				Profiles: []iamv1.AuthorizationProfile{}, ProfileHistory: []iamv1.AuthorizationProfile{},
				ServiceRolePolicies: []iamv1.ProductServiceRolePolicy{}, ServiceRoleTemplates: []iamv1.ServiceRoleTemplate{},
			})
		} else if !standalone {
			iamProductAuthorization, err = readIAMProductAuthorization(config.RepositoryRoot)
		}
		if err != nil {
			return Result{}, err
		}
		baseImages, err = verifyBaseImages(ctx, effects, inputs.bases)
		if err != nil {
			return Result{}, err
		}
	}

	workspace, err := os.MkdirTemp(filepath.Dir(config.Output), ".matrix-release-build-")
	if err != nil {
		return Result{}, errors.New("create release build workspace failed")
	}
	defer os.RemoveAll(workspace)
	if err := os.Chmod(workspace, 0o700); err != nil {
		return Result{}, errors.New("protect release build workspace failed")
	}
	bundle := filepath.Join(workspace, "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil ||
		(!standalone && os.Mkdir(filepath.Join(bundle, "bin"), 0o700) != nil) {
		return Result{}, errors.New("create release bundle workspace failed")
	}
	if config.Kind == installationrelease.NodeManifestKind {
		files, err := assembleNodePayloads(ctx, config, effects, bundle)
		if err != nil {
			return Result{}, err
		}
		return publishBundle(config, bundle, trust, files, nil, nil)
	}
	if err := os.Mkdir(filepath.Join(bundle, "images"), 0o700); err != nil ||
		(!standalone && os.MkdirAll(filepath.Join(bundle, "config", "iam"), 0o700) != nil) {
		return Result{}, errors.New("create release bundle workspace failed")
	}
	if !standalone {
		if err := writeExclusive(
			filepath.Join(bundle, filepath.FromSlash(installationrelease.IAMProductAuthorizationPath)),
			iamProductAuthorization, 0o600,
		); err != nil {
			return Result{}, err
		}
	}
	binaries, err := buildBinaries(ctx, config, effects, workspace, inputs.binaries)
	if err != nil {
		return Result{}, err
	}
	if !standalone {
		if err := copyRegularFile(binaries["mx"], filepath.Join(bundle, "bin", "mx"), 0o700); err != nil {
			return Result{}, err
		}
	}
	if inputs.runner {
		if err := stageRunnerPayloads(ctx, config, effects, bundle, binaries, baseImages[RunnerToolchainReference]); err != nil {
			return Result{}, err
		}
	}

	imported, err := stageServiceInputs(bundle, packages)
	if err != nil {
		return Result{}, err
	}
	images, tags, err := buildImages(
		ctx, config, effects, workspace, bundle, binaries, baseImages, inputs, imported,
	)
	defer removeBuildTags(tags, effects)
	if err != nil {
		return Result{}, err
	}
	files, err := inventoryPayloads(bundle, products, inputs.required, standalone)
	if err != nil {
		return Result{}, err
	}
	if err := verifyStagedServices(bundle, effects, packages, files, images); err != nil {
		return Result{}, err
	}
	return publishBundle(config, bundle, trust, files, images, products)
}

func publishBundle(
	config Config,
	bundle string,
	trust installationrelease.TrustRoot,
	files []installationrelease.File,
	images []installationrelease.Image,
	products []installationrelease.Product,
) (Result, error) {
	reportBuildStage(config, "sign-and-verify-bundle")
	manifest := newManifest(config, files, images, products)
	encode := installationrelease.EncodeCanonical
	verify := installationrelease.VerifyDirectory
	if config.Kind == installationrelease.ServiceManifestKind {
		encode = installationrelease.EncodeServiceCanonical
		verify = func(path string, key []byte) (installationrelease.VerifiedBundle, error) {
			return installationrelease.VerifyServiceDirectory(path, key, config.ServiceID)
		}
	}
	manifestBytes, err := encode(manifest)
	if err != nil {
		return Result{}, errors.New("release manifest construction failed")
	}
	signature := ed25519.Sign(config.Signer.PrivateKey, manifestBytes)
	if err := writeExclusive(filepath.Join(bundle, installationrelease.ManifestFilename), manifestBytes, 0o600); err != nil {
		return Result{}, err
	}
	if err := writeExclusive(filepath.Join(bundle, installationrelease.SignatureFilename), signature, 0o600); err != nil {
		return Result{}, err
	}
	trustBytes, err := installationrelease.EncodeTrustRoot(trust)
	if err != nil {
		return Result{}, errors.New("release trust root construction failed")
	}
	verified, err := verify(bundle, trustBytes)
	if err != nil || verified.Manifest.Release.ID != manifest.Release.ID {
		return Result{}, errors.New("assembled release verification failed")
	}
	if err := os.Rename(bundle, config.Output); err != nil {
		return Result{}, errors.New("publish assembled release failed")
	}
	return Result{Output: config.Output, Manifest: manifest, TrustRoot: trust}, nil
}

func validateConfig(config Config) (Config, installationrelease.TrustRoot, error) {
	if config.Kind == "" {
		config.Kind = installationrelease.ControlPlaneManifestKind
	}
	if config.Kind != installationrelease.ManifestKind && config.Kind != installationrelease.NodeManifestKind && config.Kind != installationrelease.ControlPlaneManifestKind && config.Kind != installationrelease.ServiceManifestKind {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release target is invalid")
	}
	if config.Kind == installationrelease.NodeManifestKind {
		if config.CollectorArchive == "" || len(config.CollectorArchive) > 4096 ||
			!filepath.IsAbs(config.CollectorArchive) || filepath.Clean(config.CollectorArchive) != config.CollectorArchive ||
			isFilesystemRoot(config.CollectorArchive) {
			return Config{}, installationrelease.TrustRoot{}, errors.New("pinned node collector archive is required")
		}
	} else if config.CollectorArchive != "" {
		return Config{}, installationrelease.TrustRoot{}, errors.New("platform release cannot contain node input")
	}
	if config.Entropy == nil {
		config.Entropy = rand.Reader
	}
	for _, candidate := range []string{config.RepositoryRoot, config.Output} {
		if candidate == "" || len(candidate) > 4096 || !filepath.IsAbs(candidate) ||
			filepath.Clean(candidate) != candidate || isFilesystemRoot(candidate) {
			return Config{}, installationrelease.TrustRoot{}, errors.New("release build path is invalid")
		}
	}
	if config.Kind == installationrelease.ServiceManifestKind {
		if _, ok := installationrelease.ServiceProduct(config.ServiceID, config.Version); !ok {
			return Config{}, installationrelease.TrustRoot{}, errors.New("unknown service package")
		}
	} else if config.ServiceID != "" {
		return Config{}, installationrelease.TrustRoot{}, errors.New("service ID requires standalone packaging")
	}
	if config.Kind != installationrelease.ManifestKind && (len(config.ServiceInputs) > 0 || config.OmitDevOps || config.Services != nil || config.ClosedServices != nil) {
		return Config{}, installationrelease.TrustRoot{}, errors.New("tenant products require a workload release")
	}
	if config.Kind == installationrelease.ManifestKind {
		if config.OmitDevOps && config.Services == nil {
			config.Services = []string{}
		}
		if config.Services == nil {
			for _, profile := range managedserviceadapterv1.ProviderProfiles() {
				if profile.ExplicitOnly {
					continue
				}
				config.Services = append(config.Services, profile.ID)
			}
		} else {
			config.Services = slices.Clone(config.Services)
		}
		slices.Sort(config.Services)
		for i, id := range config.Services {
			if _, ok := managedserviceadapterv1.Provider(id); !ok || (i > 0 && id == config.Services[i-1]) {
				return Config{}, installationrelease.TrustRoot{}, errors.New("invalid managed service selection")
			}
		}
		for i, id := range config.ClosedServices {
			if !slices.Contains(config.Services, id) || slices.Contains(config.ClosedServices[:i], id) {
				return Config{}, installationrelease.TrustRoot{}, errors.New("invalid service sales closure")
			}
		}
	}
	_, externalDevOps := config.ServiceInputs[installationrelease.ProductDevOps]
	runner := config.Kind == installationrelease.ManifestKind && !config.OmitDevOps && !externalDevOps || config.ServiceID == installationrelease.ProductDevOps
	if !runner && config.GVisorArchive != "" {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release without DevOps cannot contain runner input")
	}
	if runner && (config.GVisorArchive == "" || len(config.GVisorArchive) > 4096 ||
		!filepath.IsAbs(config.GVisorArchive) ||
		filepath.Clean(config.GVisorArchive) != config.GVisorArchive ||
		isFilesystemRoot(config.GVisorArchive)) {
		return Config{}, installationrelease.TrustRoot{}, errors.New("runner gVisor archive path is invalid")
	}
	repositoryInfo, err := os.Lstat(config.RepositoryRoot)
	if err != nil || !repositoryInfo.IsDir() || repositoryInfo.Mode()&os.ModeSymlink != 0 {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release repository root is unsafe")
	}
	moduleInfo, err := os.Lstat(filepath.Join(config.RepositoryRoot, "go.mod"))
	if err != nil || !moduleInfo.Mode().IsRegular() || moduleInfo.Mode()&os.ModeSymlink != 0 {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release repository module is unavailable")
	}
	parentInfo, err := os.Lstat(filepath.Dir(config.Output))
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release output parent is unsafe")
	}
	if _, err := os.Lstat(config.Output); !errors.Is(err, os.ErrNotExist) {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release output already exists or cannot be inspected")
	}
	if len(config.Signer.PrivateKey) != ed25519.PrivateKeySize {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release signing key is invalid")
	}
	publicKey, ok := config.Signer.PrivateKey.Public().(ed25519.PublicKey)
	if !ok {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release signing key is invalid")
	}
	trust, err := installationrelease.NewTrustRoot(config.Signer.KeyID, publicKey)
	if err != nil {
		return Config{}, installationrelease.TrustRoot{}, err
	}
	products := builtProducts(config)
	standalone := config.Kind == installationrelease.ServiceManifestKind
	placeholderFiles, placeholderImages := placeholderPayloads(products, standalone)
	if config.Kind == installationrelease.NodeManifestKind {
		placeholderFiles, placeholderImages = nodePlaceholderPayloads(), nil
	}
	validate := installationrelease.ValidateManifest
	if standalone {
		validate = installationrelease.ValidateServiceManifest
	}
	if err := validate(newManifest(config, placeholderFiles, placeholderImages, products)); err != nil {
		return Config{}, installationrelease.TrustRoot{}, errors.New("release build metadata is invalid")
	}
	return config, trust, nil
}

func buildBinaries(ctx context.Context, config Config, effects Effects, workspace string, specs []binarySpecification) (map[string]string, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	root := filepath.Join(workspace, "binaries")
	if err := os.Mkdir(root, 0o700); err != nil {
		return nil, errors.New("create release binary workspace failed")
	}
	reportBuildStage(config, "build-binaries")
	if err := effects.BuildBinaries(ctx, config.RepositoryRoot, specs, root); err != nil {
		return nil, errors.New("build fixed release executables failed")
	}
	result := make(map[string]string, len(specs))
	for _, specification := range specs {
		target := filepath.Join(root, specification.name)
		info, err := os.Lstat(target)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("built release executable is invalid")
		}
		result[specification.name] = target
	}
	return result, nil
}

func buildImages(
	ctx context.Context,
	config Config,
	effects Effects,
	workspace string,
	bundle string,
	binaries map[string]string,
	baseImages map[string]ImageMetadata,
	inputs buildInputs,
	imported map[string]installationrelease.Image,
) ([]installationrelease.Image, []string, error) {
	token, err := randomBuildToken(config.Entropy)
	if err != nil {
		return nil, nil, err
	}
	required, recipes := inputs.required, inputs.recipes
	metadata := make(map[string]ImageMetadata, len(required))
	for _, image := range required {
		if reference, found := prebuiltImages[image.Component]; found {
			metadata[image.Component] = baseImages[reference]
		}
	}
	tags := make([]string, 0, len(recipes))
	for _, recipe := range recipes {
		contextRoot := filepath.Join(workspace, "images", recipe.component)
		if err := writeImageContext(contextRoot, recipe, config, binaries); err != nil {
			return nil, tags, err
		}
		tag := "matrix-release-build/" + recipe.component + ":" + token
		reportBuildStage(config, "build-image-"+recipe.component)
		if err := effects.BuildImage(ctx, contextRoot, tag); err != nil {
			return nil, tags, errors.New("build fixed release image failed")
		}
		tags = append(tags, tag)
		image, err := effects.InspectImage(ctx, tag)
		if err != nil || validateImageMetadata(image) != nil {
			return nil, tags, errors.New("built release image identity is invalid")
		}
		metadata[recipe.component] = image
	}
	if paas, included := metadata["paas"]; included {
		reportBuildStage(config, "verify-paas-compose")
		if err := effects.VerifyPaaSCLI(ctx, paas.ID); err != nil {
			return nil, tags, errors.New("PaaS image Docker Compose contract failed")
		}
	}

	images := make([]installationrelease.Image, 0, len(required))
	for _, requirement := range required {
		reportBuildStage(config, "save-image-"+requirement.Component)
		if image, ok := imported[requirement.Component]; ok {
			images = append(images, image)
			continue
		}
		image, found := metadata[requirement.Component]
		if !found || validateImageMetadata(image) != nil {
			return nil, tags, errors.New("release image inventory is incomplete")
		}
		archive := filepath.Join(bundle, "images", requirement.Component+".tar")
		loadIdentity, err := effects.SaveImage(ctx, image.ID, archive)
		if err != nil || validateImageMetadata(loadIdentity) != nil || !validImageDigest(loadIdentity.ArchiveSourceDigest) {
			return nil, tags, errors.New("save fixed release image failed")
		}
		images = append(images, installationrelease.Image{
			Component: requirement.Component, Purpose: requirement.Purpose,
			ArchivePath: "images/" + requirement.Component + ".tar",
			ImageID:     loadIdentity.ID, SourceDigest: loadIdentity.ArchiveSourceDigest,
			LocalReference: installationrelease.LocalImageReference(
				requirement.Component, loadIdentity.ArchiveSourceDigest,
			),
			OS: loadIdentity.OS, Architecture: loadIdentity.Architecture,
			HealthContract: requirement.HealthContract,
		})
	}
	return images, tags, nil
}

func stageRunnerPayloads(
	ctx context.Context,
	config Config,
	effects Effects,
	bundle string,
	binaries map[string]string,
	toolchainImage ImageMetadata,
) error {
	for _, directory := range []string{"bin", "images", "runtime"} {
		if err := os.MkdirAll(filepath.Join(bundle, "runner", "linux-amd64", directory), 0o700); err != nil {
			return errors.New("create runner bundle workspace failed")
		}
	}
	// A digest-authenticated pull has different local IDs in Docker's classic
	// and containerd stores. Save the identity actually observed on this host;
	// the archive must still resolve to the one pinned configuration below.
	if validateImageMetadata(toolchainImage) != nil ||
		(toolchainImage.ID != RunnerToolchainSourceID && toolchainImage.ID != RunnerToolchainArchiveConfigID) {
		return errors.New("fixed runner toolchain local identity is invalid")
	}
	reportBuildStage(config, "stage-runner-binary")
	runnerBinary, found := binaries["matrix-devops-runner"]
	if !found {
		return errors.New("runner release executable is missing")
	}
	if err := copyRegularFile(
		runnerBinary,
		filepath.Join(bundle, filepath.FromSlash(installationrelease.RunnerBinaryPath)),
		0o700,
	); err != nil {
		return err
	}
	toolchainTarget := filepath.Join(
		bundle, filepath.FromSlash(installationrelease.RunnerToolchainArchivePath),
	)
	reportBuildStage(config, "save-runner-toolchain")
	toolchain, err := effects.SaveImage(ctx, toolchainImage.ID, toolchainTarget)
	if err != nil || toolchain.ID != RunnerToolchainArchiveConfigID ||
		validateImageMetadata(toolchain) != nil {
		return errors.New("save fixed runner toolchain image failed")
	}
	gvisorTarget := filepath.Join(
		bundle, filepath.FromSlash(installationrelease.RunnerGVisorArchivePath),
	)
	reportBuildStage(config, "stage-runner-gvisor")
	gvisor, err := effects.StageRunnerSandbox(ctx, config.GVisorArchive, gvisorTarget)
	if err != nil || gvisor.SHA256 != RunnerGVisorSHA256 || gvisor.Size == 0 {
		return errors.New("stage fixed runner gVisor archive failed")
	}
	size, _, err := hashRegularFile(gvisorTarget)
	if err != nil || size != gvisor.Size {
		return errors.New("staged runner gVisor archive is invalid")
	}
	checksumTarget := filepath.Join(
		bundle, filepath.FromSlash(installationrelease.RunnerGVisorChecksumPath),
	)
	if err := writeExclusive(
		checksumTarget, installationrelease.RunnerGVisorChecksumContent(), 0o600,
	); err != nil {
		return errors.New("write runner gVisor checksum failed")
	}
	return nil
}

func reportBuildStage(config Config, stage string) {
	if config.Progress != nil {
		_, _ = fmt.Fprintln(config.Progress, "release-build:", stage)
	}
}

func verifyBaseImages(ctx context.Context, effects Effects, specs []baseImageSpecification) (map[string]ImageMetadata, error) {
	verified := make(map[string]ImageMetadata, len(specs))
	for _, required := range specs {
		image, err := effects.InspectImage(ctx, required.reference)
		if err != nil || validateImageMetadata(image) != nil ||
			!hasRepositoryDigest(image.RepositoryDigests, required.repository, required.manifestDigest) {
			return nil, errors.New("required fixed base image is unavailable or changed")
		}
		verified[required.reference] = image
	}
	return verified, nil
}

func hasRepositoryDigest(values []string, repository, digest string) bool {
	if repository == "" || len(values) == 0 || len(values) > 32 || !validImageDigest(digest) {
		return false
	}
	found := false
	for _, value := range values {
		name, actualDigest, ok := strings.Cut(value, "@")
		if !ok || name == "" || !validImageDigest(actualDigest) {
			return false
		}
		if actualDigest == digest && repositoryNameMatches(name, repository) {
			found = true
		}
	}
	return found
}

func repositoryNameMatches(actual, expected string) bool {
	if actual == expected || actual == "docker.io/"+expected {
		return true
	}
	return !strings.Contains(expected, "/") &&
		(actual == "library/"+expected || actual == "docker.io/library/"+expected)
}

func validImageDigest(value string) bool {
	if len(value) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func inventoryPayloads(bundle string, products []installationrelease.Product, required []installationrelease.ImageRequirement, standalone bool) ([]installationrelease.File, error) {
	var paths []string
	if !standalone {
		paths = []string{"bin/mx", installationrelease.IAMProductAuthorizationPath}
	}
	for _, requirement := range required {
		paths = append(paths, "images/"+requirement.Component+".tar")
	}
	for _, product := range products {
		if product.ID == installationrelease.ProductDevOps {
			paths = append(paths, installationrelease.RunnerPayloadPaths()...)
			break
		}
	}
	slices.Sort(paths)
	files := make([]installationrelease.File, 0, len(paths))
	for _, relative := range paths {
		target := filepath.Join(bundle, filepath.FromSlash(relative))
		size, digest, err := hashRegularFile(target)
		if err != nil {
			return nil, err
		}
		file := installationrelease.File{
			Path: relative, Size: size, SHA256: digest,
			MediaType: "application/vnd.docker.image.archive",
		}
		switch relative {
		case "bin/mx", installationrelease.RunnerBinaryPath:
			file.MediaType = "application/vnd.matrix.executable"
			file.Executable = true
		case installationrelease.IAMProductAuthorizationPath:
			file.MediaType = installationrelease.IAMProductAuthorizationMediaType
		case installationrelease.RunnerGVisorArchivePath:
			file.MediaType = "application/vnd.matrix.gvisor.tar+zstd"
		case installationrelease.RunnerGVisorChecksumPath:
			file.MediaType = "text/plain"
		}
		files = append(files, file)
	}
	return files, nil
}

func newManifest(
	config Config,
	files []installationrelease.File,
	images []installationrelease.Image,
	products []installationrelease.Product,
) installationrelease.Manifest {
	releaseID := ""
	if len(config.SourceCommit) >= 12 {
		releaseID = "matrix-" + config.Version + "-" + config.SourceCommit[:12]
	}
	manifest := installationrelease.Manifest{
		APIVersion: installationrelease.ManifestAPIVersion,
		Kind:       config.Kind,
		Release: installationrelease.ReleaseIdentity{
			ID: releaseID, Version: config.Version, SourceCommit: config.SourceCommit,
			BuildID: config.BuildID, CreatedAt: config.CreatedAt,
			PreviousID: config.PreviousID, PreviousVersion: config.PreviousVersion,
		},
		Signer: installationrelease.Signer{
			KeyID: config.Signer.KeyID, Algorithm: installationrelease.SignatureAlgorithm,
		},
		Host: installationrelease.HostProfile{
			OS: "linux", Architecture: "amd64",
			MinimumDocker: minimumDockerVersion, MinimumCompose: minimumComposeVersion,
			CommandContract: "v1",
		},
		MinimumFreeBytes: minimumFreeBytes,
		Products:         products,
		Files:            files,
		Images:           images,
	}
	switch config.Kind {
	case installationrelease.ServiceManifestKind:
		manifest.MinimumFreeBytes = 0
	case installationrelease.NodeManifestKind:
		manifest = nodeManifest(manifest)
	case installationrelease.ControlPlaneManifestKind:
		manifest.Database = installationrelease.ControlPlaneDatabaseProfile()
		manifest.TopologyDigest = topology.ControlPlaneContractDigest()
	default:
		manifest.Database = installationrelease.CurrentDatabaseProfile()
		manifest.TopologyDigest = topology.ContractFor(manifest)
	}
	return manifest
}

func placeholderPayloads(
	products []installationrelease.Product, standalone bool,
) ([]installationrelease.File, []installationrelease.Image) {
	files := []installationrelease.File{{
		Path: "bin/mx", MediaType: "application/vnd.matrix.executable",
		Size: 1, SHA256: placeholderDigest("mx"), Executable: true,
	}, {
		Path:      installationrelease.IAMProductAuthorizationPath,
		MediaType: installationrelease.IAMProductAuthorizationMediaType,
		Size:      1, SHA256: placeholderDigest(installationrelease.IAMProductAuthorizationPath),
	}}
	if standalone {
		files = nil
	}
	for _, product := range products {
		if product.ID != installationrelease.ProductDevOps {
			continue
		}
		for _, runnerPath := range installationrelease.RunnerPayloadPaths() {
			file := installationrelease.File{
				Path: runnerPath, MediaType: "application/vnd.docker.image.archive",
				Size: 1, SHA256: placeholderDigest(runnerPath),
			}
			switch runnerPath {
			case installationrelease.RunnerBinaryPath:
				file.MediaType = "application/vnd.matrix.executable"
				file.Executable = true
			case installationrelease.RunnerGVisorArchivePath:
				file.MediaType = "application/vnd.matrix.gvisor.tar+zstd"
			case installationrelease.RunnerGVisorChecksumPath:
				file.MediaType = "text/plain"
			}
			files = append(files, file)
		}
		break
	}
	required := resolveInputs(products, standalone).required
	images := make([]installationrelease.Image, 0, len(required))
	for _, requirement := range required {
		archive := "images/" + requirement.Component + ".tar"
		files = append(files, installationrelease.File{
			Path: archive, MediaType: "application/vnd.docker.image.archive",
			Size: 1, SHA256: placeholderDigest(archive),
		})
		images = append(images, installationrelease.Image{
			Component: requirement.Component, Purpose: requirement.Purpose,
			ArchivePath: archive, ImageID: placeholderDigest("image:" + requirement.Component),
			SourceDigest: placeholderDigest("source:" + requirement.Component),
			LocalReference: installationrelease.LocalImageReference(
				requirement.Component, placeholderDigest("source:"+requirement.Component),
			),
			OS: "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right installationrelease.File) int {
		return strings.Compare(left.Path, right.Path)
	})
	return files, images
}

func builtProducts(config Config) []installationrelease.Product {
	if config.Kind == installationrelease.ServiceManifestKind {
		product, _ := installationrelease.ServiceProduct(config.ServiceID, config.Version)
		return []installationrelease.Product{product}
	}
	if config.Kind != installationrelease.ManifestKind {
		return nil
	}
	products := []installationrelease.Product{installationrelease.ApplicationHostingProduct(config.Version)}
	if !config.OmitDevOps {
		products = append(products, installationrelease.DevOpsProduct(config.Version))
	}
	for _, provider := range managedserviceadapterv1.ProviderProfiles() {
		if (config.Services == nil && provider.ExplicitOnly) || (config.Services != nil && !slices.Contains(config.Services, provider.ID)) {
			continue
		}
		product, _ := installationrelease.ManagedProduct(installationrelease.ProductID(provider.ID), config.Version, slices.Contains(config.ClosedServices, provider.ID))
		products = append(products, product)
	}
	return products
}

func readIAMProductAuthorization(repository string) ([]byte, error) {
	target := filepath.Join(repository, filepath.FromSlash("deploy/releasebuild/iam-product-authorization.json"))
	before, err := os.Lstat(target)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 ||
		before.Size() <= 0 || before.Size() > iamv1.MaxProductAuthorizationReleaseCatalogBytes {
		return nil, errors.New("release IAM product authorization catalog is unavailable")
	}
	file, err := os.Open(target)
	if err != nil {
		return nil, errors.New("open release IAM product authorization catalog failed")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("release IAM product authorization catalog changed while opening")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, iamv1.MaxProductAuthorizationReleaseCatalogBytes+1))
	after, statErr := file.Stat()
	if err != nil || int64(len(encoded)) != opened.Size() || statErr != nil ||
		!os.SameFile(opened, after) || opened.Size() != after.Size() || opened.ModTime() != after.ModTime() {
		return nil, errors.New("read release IAM product authorization catalog failed")
	}
	catalog, err := iamv1.DecodeProductAuthorizationReleaseCatalog(bytes.NewReader(bytes.TrimSpace(encoded)))
	if err != nil {
		return nil, errors.New("release IAM product authorization catalog is invalid")
	}
	canonical, err := iamv1.EncodeProductAuthorizationReleaseCatalog(catalog)
	if err != nil {
		return nil, errors.New("release IAM product authorization catalog is invalid")
	}
	return canonical, nil
}

func placeholderDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

func randomBuildToken(entropy io.Reader) (string, error) {
	var value [12]byte
	if _, err := io.ReadFull(entropy, value[:]); err != nil {
		return "", errors.New("generate release build identity failed")
	}
	return hex.EncodeToString(value[:]), nil
}

func validateImageMetadata(image ImageMetadata) error {
	if !validImageDigest(image.ID) || image.OS != "linux" || image.Architecture != "amd64" {
		return errors.New("image metadata is invalid")
	}
	return nil
}

func hashRegularFile(target string) (uint64, string, error) {
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Mode()&os.ModeSymlink != 0 {
		return 0, "", errors.New("release payload is invalid")
	}
	file, err := os.Open(target)
	if err != nil {
		return 0, "", errors.New("open release payload failed")
	}
	defer file.Close()
	digest := sha256.New()
	written, err := io.Copy(digest, file)
	openedInfo, statErr := file.Stat()
	if err != nil || written != info.Size() || statErr != nil || !os.SameFile(info, openedInfo) {
		return 0, "", errors.New("hash release payload failed")
	}
	return uint64(written), "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

func copyRegularFile(source, target string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return errors.New("open release executable failed")
	}
	defer input.Close()
	return copyPayload(input, target, mode)
}

func copyPayload(input io.Reader, target string, mode os.FileMode) error {
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return errors.New("create release executable failed")
	}
	succeeded := false
	defer func() {
		_ = output.Close()
		if !succeeded {
			_ = os.Remove(target)
		}
	}()
	if err := os.Chmod(target, mode); err != nil {
		return errors.New("protect release executable failed")
	}
	if _, err := io.Copy(output, input); err != nil || output.Sync() != nil || output.Close() != nil {
		return errors.New("copy release executable failed")
	}
	succeeded = true
	return nil
}

func writeExclusive(target string, content []byte, mode os.FileMode) error {
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return errors.New("create release metadata failed")
	}
	succeeded := false
	defer func() {
		_ = file.Close()
		if !succeeded {
			_ = os.Remove(target)
		}
	}()
	if err := os.Chmod(target, mode); err != nil {
		return errors.New("protect release metadata failed")
	}
	if _, err := file.Write(content); err != nil || file.Sync() != nil || file.Close() != nil {
		return errors.New("write release metadata failed")
	}
	succeeded = true
	return nil
}

func removeBuildTags(tags []string, effects Effects) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, tag := range tags {
		_ = effects.RemoveBuildTag(ctx, tag)
	}
}

func isFilesystemRoot(target string) bool {
	volume := filepath.VolumeName(target)
	root := string(filepath.Separator)
	if volume != "" {
		root = volume + string(filepath.Separator)
	}
	return filepath.Clean(target) == filepath.Clean(root)
}
