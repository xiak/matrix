// Package releasetest builds small authenticated bundle fixtures for tests of
// installation consumers. Payloads are metadata fixtures, never runtime image
// substitutes or accepted release artifacts.
package releasetest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	nodev1 "github.com/xiak/matrix/api/adapter/node/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/installation/nodeconfig"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

type Fixture struct {
	Root           string
	TrustPath      string
	Trust          release.TrustRoot
	Manifest       release.Manifest
	ManifestDigest string
}

func Write(base string) (Fixture, error) {
	fixtures, err := writeManifests(base, []release.Manifest{Manifest()})
	if err != nil {
		return Fixture{}, err
	}
	return fixtures[0], nil
}

func WriteControlPlane(base string) (Fixture, error) {
	fixtures, err := writeManifests(base, []release.Manifest{ControlPlaneManifest()})
	if err != nil {
		return Fixture{}, err
	}
	return fixtures[0], nil
}

func WriteDevOps(base string) (Fixture, error) {
	fixtures, err := writeManifests(base, []release.Manifest{DevOpsManifest()})
	if err != nil {
		return Fixture{}, err
	}
	return fixtures[0], nil
}

func WriteNode(base string) (Fixture, error) {
	fixtures, err := writeManifests(base, []release.Manifest{NodeManifest()})
	if err != nil {
		return Fixture{}, err
	}
	return fixtures[0], nil
}

func NodeManifest() release.Manifest {
	manifest := Manifest()
	manifest.Kind = release.NodeManifestKind
	manifest.Database = release.DatabaseProfile{}
	manifest.Products = nil
	manifest.Images = nil
	manifest.Node = &release.NodeProfile{
		ProtocolAPIVersion: nodev1.APIVersion,
		RuntimeRevision:    nodeconfig.RuntimeRevision,
		CollectorVersion:   nodeconfig.CollectorVersion,
	}
	manifest.Host.MinimumSystemd = nodeconfig.MinimumSystemd
	manifest.Host.MinimumDocker = nodeconfig.MinimumDocker
	manifest.Host.MinimumCompose = nodeconfig.MinimumCompose
	manifest.TopologyDigest = nodeconfig.ContractDigest()
	manifest.Files = nil
	for _, name := range []string{
		"bin/matrix-node-agent", "bin/mx", "bin/node-exporter",
		"licenses/node-exporter-license.txt", "licenses/node-exporter-notice.txt",
	} {
		file := release.File{Path: name, MediaType: "text/plain", Size: 1, SHA256: stableDigest(name)}
		if strings.HasPrefix(name, "bin/") {
			file.MediaType, file.Executable = "application/vnd.matrix.executable", true
		}
		manifest.Files = append(manifest.Files, file)
	}
	return manifest
}

// WriteSequence creates signed immediate-successor fixtures under one trust
// root. It is intentionally metadata-only and never substitutes for a real
// offline release in runtime acceptance.
func WriteSequence(base string, count int, profiles ...release.DatabaseProfile) ([]Fixture, error) {
	return writeSequence(base, count, Manifest, profiles...)
}

func WriteControlPlaneSequence(base string, count int) ([]Fixture, error) {
	return writeSequence(base, count, ControlPlaneManifest)
}

func writeSequence(base string, count int, newManifest func() release.Manifest, profiles ...release.DatabaseProfile) ([]Fixture, error) {
	if count < 1 || count > 8 || (len(profiles) != 0 && len(profiles) != count) {
		return nil, errors.New("fixture release sequence length is invalid")
	}
	manifests := make([]release.Manifest, count)
	for index := range manifests {
		manifest := newManifest()
		if len(profiles) != 0 {
			manifest.Database = profiles[index]
			if manifest.Database.SchemaVersion != 0 {
				manifest.APIVersion = release.LegacyManifestAPIVersion
				// The published v1 envelope predates the signed IAM product
				// catalog. A compatibility fixture must preserve that exact
				// authenticated inventory instead of adding a payload that the
				// published executable correctly rejects as unknown.
				manifest.Files = slices.DeleteFunc(manifest.Files, func(file release.File) bool {
					return file.Path == release.IAMProductAuthorizationPath
				})
			}
		}
		commit := strings.Repeat(string("abcdef12"[index]), 40)
		version := fmt.Sprintf("v0.%d.0", index+1)
		manifest.Release.ID = "matrix-" + version + "-" + commit[:12]
		manifest.Release.Version = version
		manifest.Release.SourceCommit = commit
		manifest.Release.BuildID = fmt.Sprintf("installation-consumer-test-%d", index+1)
		manifest.Release.CreatedAt = manifest.Release.CreatedAt.Add(time.Duration(index) * time.Hour)
		if index > 0 {
			manifest.Release.PreviousID = manifests[index-1].Release.ID
			manifest.Release.PreviousVersion = manifests[index-1].Release.Version
		}
		manifests[index] = manifest
	}
	return writeManifests(base, manifests)
}

func WriteNodeSequence(base string, count int) ([]Fixture, error) {
	return writeNodeSequence(base, count, nil)
}

func WriteNodeRuntimeSequence(base string, revisions ...uint64) ([]Fixture, error) {
	return writeNodeSequence(base, len(revisions), revisions)
}

func writeNodeSequence(base string, count int, revisions []uint64) ([]Fixture, error) {
	if count < 1 || count > 8 || (len(revisions) != 0 && len(revisions) != count) {
		return nil, errors.New("fixture node release sequence length is invalid")
	}
	manifests := make([]release.Manifest, count)
	for index := range manifests {
		manifest := NodeManifest()
		if len(revisions) != 0 {
			manifest.Node.RuntimeRevision = revisions[index]
			switch revisions[index] {
			case nodeconfig.RuntimeRevision:
				manifest.TopologyDigest = nodeconfig.ContractDigest()
			case nodeconfig.DeploymentRuntimePredecessorRevision:
				manifest.TopologyDigest = nodeconfig.DeploymentRuntimePredecessorContractDigest()
			default:
				return nil, errors.New("fixture node runtime revision is unsupported")
			}
		}
		commit := strings.Repeat(string("abcdef12"[index]), 40)
		version := fmt.Sprintf("v0.%d.0", index+1)
		manifest.Release.ID = "matrix-" + version + "-" + commit[:12]
		manifest.Release.Version = version
		manifest.Release.SourceCommit = commit
		manifest.Release.BuildID = fmt.Sprintf("node-installation-consumer-test-%d", index+1)
		manifest.Release.CreatedAt = manifest.Release.CreatedAt.Add(time.Duration(index) * time.Hour)
		if index > 0 {
			manifest.Release.PreviousID = manifests[index-1].Release.ID
			manifest.Release.PreviousVersion = manifests[index-1].Release.Version
		}
		manifests[index] = manifest
	}
	return writeManifests(base, manifests)
}

// WriteProductFoundationUpgrade creates an exact productless predecessor and
// a strict current immediate successor under one test trust root. It exercises
// compatibility consumers but is never a runtime release assembler.
func WriteProductFoundationUpgrade(base string) ([]Fixture, error) {
	legacy := ProductlessManifest()
	target := Manifest()
	targetCommit := strings.Repeat("b", 40)
	target.Release = release.ReleaseIdentity{
		ID: "matrix-v0.2.0-" + targetCommit[:12], Version: "v0.2.0",
		SourceCommit: targetCommit, BuildID: "product-foundation-target",
		CreatedAt:       legacy.Release.CreatedAt.Add(time.Hour),
		PreviousID:      legacy.Release.ID,
		PreviousVersion: legacy.Release.Version,
	}
	target.Products = []release.Product{release.ApplicationPaaSProduct(target.Release.Version)}
	return writeManifestsWithLegacy(base, []release.Manifest{legacy, target}, map[int]bool{0: true})
}

func writeManifests(base string, manifests []release.Manifest) ([]Fixture, error) {
	return writeManifestsWithLegacy(base, manifests, nil)
}

func writeManifestsWithLegacy(
	base string,
	manifests []release.Manifest,
	legacyIndexes map[int]bool,
) ([]Fixture, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("generate fixture release key failed")
	}
	trust, err := release.NewTrustRoot("xiak-release-2026", publicKey)
	if err != nil {
		return nil, err
	}
	trustBytes, err := release.EncodeTrustRoot(trust)
	if err != nil {
		return nil, err
	}
	trustPath := filepath.Join(base, "release-trust.json")
	if err := os.WriteFile(trustPath, trustBytes, 0o600); err != nil {
		return nil, errors.New("write fixture trust root failed")
	}

	fixtures := make([]Fixture, 0, len(manifests))
	for index, manifest := range manifests {
		root := filepath.Join(base, fmt.Sprintf("bundle-%d", index+1))
		if err := os.Mkdir(root, 0o700); err != nil {
			return nil, errors.New("create fixture bundle failed")
		}
		for fileIndex := range manifest.Files {
			declaration := &manifest.Files[fileIndex]
			content := []byte("matrix-release-payload:" + declaration.Path)
			if manifest.Kind == release.NodeManifestKind && declaration.Executable {
				content = append(content, []byte(":"+manifest.Release.ID)...)
			}
			if declaration.Path == release.IAMProductAuthorizationPath {
				content, err = iamv1.EncodeProductAuthorizationReleaseCatalog(iamv1.ProductAuthorizationReleaseCatalog{
					APIVersion: iamv1.APIVersion, Kind: iamv1.ProductAuthorizationReleaseCatalogKind,
					Profiles: []iamv1.AuthorizationProfile{}, ProfileHistory: []iamv1.AuthorizationProfile{},
					ServiceRolePolicies: []iamv1.ProductServiceRolePolicy{}, ServiceRoleTemplates: []iamv1.ServiceRoleTemplate{},
				})
				if err != nil {
					return nil, errors.New("encode fixture IAM product authorization catalog failed")
				}
			}
			mode := os.FileMode(0o600)
			if declaration.Executable {
				mode = 0o700
			}
			target := filepath.Join(root, filepath.FromSlash(declaration.Path))
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return nil, errors.New("create fixture payload directory failed")
			}
			if err := os.WriteFile(target, content, mode); err != nil {
				return nil, errors.New("write fixture payload failed")
			}
			declaration.Size = uint64(len(content))
			digest := sha256.Sum256(content)
			declaration.SHA256 = "sha256:" + hex.EncodeToString(digest[:])
		}
		var manifestBytes []byte
		if legacyIndexes[index] {
			manifestBytes, err = encodeProductlessManifest(manifest)
		} else if manifest.Kind == release.ServiceManifestKind {
			manifestBytes, err = release.EncodeServiceCanonical(manifest)
		} else {
			manifestBytes, err = release.EncodeCanonical(manifest)
		}
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(
			filepath.Join(root, release.ManifestFilename), manifestBytes, 0o600,
		); err != nil {
			return nil, errors.New("write fixture release manifest failed")
		}
		if err := os.WriteFile(
			filepath.Join(root, release.SignatureFilename),
			ed25519.Sign(privateKey, manifestBytes), 0o600,
		); err != nil {
			return nil, errors.New("write fixture release signature failed")
		}
		digest := sha256.Sum256(manifestBytes)
		fixtures = append(fixtures, Fixture{
			Root: root, TrustPath: trustPath, Trust: trust, Manifest: manifest,
			ManifestDigest: "sha256:" + hex.EncodeToString(digest[:]),
		})
	}
	return fixtures, nil
}

type productlessManifest struct {
	APIVersion       string                  `json:"apiVersion"`
	Kind             string                  `json:"kind"`
	Release          release.ReleaseIdentity `json:"release"`
	Signer           release.Signer          `json:"signer"`
	Host             release.HostProfile     `json:"host"`
	MinimumFreeBytes uint64                  `json:"minimumFreeBytes"`
	Database         release.DatabaseProfile `json:"database"`
	TopologyDigest   string                  `json:"topologyDigest"`
	Files            []release.File          `json:"files"`
	Images           []release.Image         `json:"images"`
}

func encodeProductlessManifest(manifest release.Manifest) ([]byte, error) {
	return json.Marshal(productlessManifest{
		APIVersion: manifest.APIVersion, Kind: manifest.Kind, Release: manifest.Release,
		Signer: manifest.Signer, Host: manifest.Host,
		MinimumFreeBytes: manifest.MinimumFreeBytes, Database: manifest.Database,
		TopologyDigest: manifest.TopologyDigest, Files: manifest.Files, Images: manifest.Images,
	})
}

func Manifest() release.Manifest {
	products := []release.Product{release.ApplicationPaaSProduct("v0.1.0")}
	return manifest(products)
}

func ControlPlaneManifest() release.Manifest {
	value := manifest(nil)
	value.Kind = release.ControlPlaneManifestKind
	value.Database = release.ControlPlaneDatabaseProfile()
	value.TopologyDigest = topology.ControlPlaneContractDigest()
	return value
}

func DevOpsManifest() release.Manifest {
	products := []release.Product{
		release.ApplicationPaaSProduct("v0.1.0"),
		release.DevOpsProduct("v0.1.0"),
	}
	return manifest(products)
}

func manifest(products []release.Product) release.Manifest {
	required := release.RequiredImages(products)
	files := []release.File{{
		Path: "bin/mx", MediaType: "application/vnd.matrix.executable",
		Size: 1, SHA256: stableDigest("executable:mx"), Executable: true,
	}, {
		Path:      release.IAMProductAuthorizationPath,
		MediaType: release.IAMProductAuthorizationMediaType,
		Size:      1, SHA256: stableDigest("iam-product-authorization"),
	}}
	images := make([]release.Image, 0, len(required))
	for _, product := range products {
		if product.ID != release.ProductDevOps {
			continue
		}
		for _, runnerPath := range release.RunnerPayloadPaths() {
			file := release.File{
				Path: runnerPath, MediaType: "application/vnd.docker.image.archive",
				Size: 1, SHA256: stableDigest("runner:" + runnerPath),
			}
			switch runnerPath {
			case release.RunnerBinaryPath:
				file.MediaType = "application/vnd.matrix.executable"
				file.Executable = true
			case release.RunnerGVisorArchivePath:
				file.MediaType = "application/vnd.matrix.gvisor.tar+zstd"
			case release.RunnerGVisorChecksumPath:
				file.MediaType = "text/plain"
			}
			files = append(files, file)
		}
		break
	}
	for _, requirement := range required {
		archive := "images/" + requirement.Component + ".tar"
		files = append(files, release.File{
			Path: archive, MediaType: "application/vnd.docker.image.archive",
			Size: 1, SHA256: stableDigest("archive:" + requirement.Component),
		})
		sourceDigest := stableDigest("source:" + requirement.Component)
		images = append(images, release.Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID:      stableDigest("image:" + requirement.Component),
			SourceDigest: sourceDigest,
			LocalReference: release.LocalImageReference(
				requirement.Component, sourceDigest,
			),
			OS: "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right release.File) int {
		return strings.Compare(left.Path, right.Path)
	})
	commit := strings.Repeat("a", 40)
	return release.Manifest{
		APIVersion: release.ManifestAPIVersion, Kind: release.ManifestKind,
		Release: release.ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0",
			SourceCommit: commit, BuildID: "installation-consumer-test",
			CreatedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
		},
		Signer: release.Signer{KeyID: "xiak-release-2026", Algorithm: release.SignatureAlgorithm},
		Host: release.HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: "29.0.0",
			MinimumCompose: "2.40.0", CommandContract: "v1",
		},
		MinimumFreeBytes: 1024 * 1024 * 1024,
		Database:         release.CurrentDatabaseProfile(),
		TopologyDigest:   topology.ContractDigest(), Products: products, Files: files, Images: images,
	}
}

func ProductlessManifest() release.Manifest {
	requirements := []release.ImageRequirement{
		{Component: "apisix", Purpose: release.ImagePlatform, HealthContract: "northbound-ready-v1"},
		{Component: "audit", Purpose: release.ImagePlatform, HealthContract: "audit-ready-deduplicate-v1"},
		{Component: "iam", Purpose: release.ImagePlatform, HealthContract: "iam-ready-authorize-v1"},
		{Component: "paas", Purpose: release.ImagePlatform, HealthContract: "paas-ready-worker-compose-v1"},
		{Component: "paas-ui", Purpose: release.ImagePlatform, HealthContract: "paas-ui-ready-v1"},
		{Component: "postgres", Purpose: release.ImagePlatform, HealthContract: "postgres-ready-schema-v1"},
		{Component: "verification", Purpose: release.ImageWorkload, HealthContract: "application-probe-v1"},
	}
	files := []release.File{{
		Path: "bin/mx", MediaType: "application/vnd.matrix.executable",
		Size: 1, SHA256: stableDigest("legacy-executable:mx"), Executable: true,
	}}
	images := make([]release.Image, 0, len(requirements))
	for _, requirement := range requirements {
		archive := "images/" + requirement.Component + ".tar"
		files = append(files, release.File{
			Path: archive, MediaType: "application/vnd.docker.image.archive",
			Size: 1, SHA256: stableDigest("legacy-archive:" + requirement.Component),
		})
		images = append(images, release.Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID:      stableDigest("legacy-image:" + requirement.Component),
			SourceDigest: stableDigest("legacy-source:" + requirement.Component),
			OS:           "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right release.File) int {
		return strings.Compare(left.Path, right.Path)
	})
	commit := "c88a84f379afcf94431e2aca7332fe6ec3136dc7"
	return release.Manifest{
		APIVersion: release.LegacyManifestAPIVersion, Kind: release.ManifestKind,
		Release: release.ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0",
			SourceCommit: commit, BuildID: "accepted-productless-release",
			CreatedAt: time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC),
		},
		Signer: release.Signer{KeyID: "xiak-release-2026", Algorithm: release.SignatureAlgorithm},
		Host: release.HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: "27.5.1",
			MinimumCompose: "2.33.0", CommandContract: "v1",
		},
		MinimumFreeBytes: 4 * 1024 * 1024 * 1024,
		Database: release.DatabaseProfile{
			SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one",
		},
		Products:       nil,
		TopologyDigest: "sha256:6f8e3bd951426da4033b3234f2b8fcebd053a9b809d98c8a3476962062a0cf2f",
		Files:          files, Images: images,
	}
}

func stableDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

// WriteProductAdmission signs the execution adapter with its host and signs
// both engine versions with a separate, stable publisher key.
func WriteProductAdmission(base string) ([]Fixture, error) {
	service := func(id release.ProductID) release.Manifest {
		product, _ := release.ServiceProduct(id, "v0.1.0")
		m := manifest([]release.Product{product})
		m.Kind = release.ServiceManifestKind
		m.MinimumFreeBytes = 0
		m.Database = release.DatabaseProfile{}
		m.TopologyDigest = ""
		required := release.ServiceImages(id)
		m.Images = slices.DeleteFunc(m.Images, func(image release.Image) bool {
			return !slices.ContainsFunc(required, func(r release.ImageRequirement) bool { return r.Component == image.Component })
		})
		m.Files = slices.DeleteFunc(m.Files, func(file release.File) bool {
			return !(id == release.ProductDevOps && slices.Contains(release.RunnerPayloadPaths(), file.Path)) && !slices.ContainsFunc(m.Images, func(image release.Image) bool { return image.ArchivePath == file.Path })
		})
		return m
	}
	root := filepath.Join(base, "publisher")
	if err := os.Mkdir(root, 0700); err != nil {
		return nil, err
	}
	first, next := service("redis"), service("redis")
	next.Release.PreviousID, next.Release.PreviousVersion = first.Release.ID, first.Release.Version
	next.Release.ID = "matrix-v0.2.0-aaaaaaaaaaaa"
	next.Release.Version = "v0.2.0"
	next.Products[0].Version = next.Release.Version
	next.Release.CreatedAt = first.Release.CreatedAt.Add(time.Hour)
	successor := ControlPlaneManifest()
	successor.Release = next.Release
	host, err := writeManifests(base, []release.Manifest{ControlPlaneManifest(), service(release.ProductApplicationPaaS), successor, service(release.ProductDevOps)})
	if err != nil {
		return nil, err
	}
	engines, err := writeManifests(root, []release.Manifest{first, next, service(release.ProductApplicationPaaS), service(release.ProductDevOps)})
	if err != nil {
		return nil, err
	}
	return []Fixture{host[0], host[1], engines[0], engines[1], host[2], host[3], engines[2], engines[3]}, nil
}
