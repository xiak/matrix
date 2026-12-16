package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// ServiceOrigin is the evidence retained by the installation signer after
// authenticating the service team's release against an out-of-band key.
type ServiceOrigin struct {
	ManifestSHA256    string `json:"manifestSha256"`
	SignerFingerprint string `json:"signerFingerprint"`
	SourceCommit      string `json:"sourceCommit"`
	BuildID           string `json:"buildId"`
}

func (origin ServiceOrigin) valid() bool {
	return digestPattern.MatchString(origin.ManifestSHA256) && publicKeyFingerprintPattern.MatchString(origin.SignerFingerprint) &&
		commitPattern.MatchString(origin.SourceCommit) && safeTokenPattern.MatchString(origin.BuildID)
}

// BuildIdentity projects the supplier's labels for an imported image. The
// installation ID and release ownership labels still belong to the installer.
func (manifest Manifest) BuildIdentity(component string) ReleaseIdentity {
	identity := manifest.Release
	for _, p := range manifest.Products {
		if p.Origin == nil || component == "postgres" {
			continue
		}
		if slices.Contains(p.RequiredComponents, component) || (p.ID == ProductApplicationPaaS && component == "verification") {
			identity.SourceCommit = p.Origin.SourceCommit
			identity.BuildID = p.Origin.BuildID
			break
		}
	}
	return identity
}

// ServiceProduct names one deliverable. Dependencies are checked when
// composing an installation, never inserted into the service package.
func ServiceProduct(id ProductID, version string) (Product, bool) {
	switch id {
	case ProductApplicationPaaS:
		return ApplicationHostingProduct(version), true
	case ProductDevOps:
		return DevOpsProduct(version), true
	default:
		product, ok := ManagedProduct(id, version, false)
		if ok && id == "postgresql" {
			// The supplier owns only the tenant engine. The platform archive
			// remains mandatory even when both engines use the same upstream.
			product.RequiredComponents = []string{"postgresql"}
		}
		return product, ok
	}
}

// ServiceImages excludes all implicit control-plane requirements, even
// when an engine also has a platform use.
func ServiceImages(id ProductID) []ImageRequirement {
	p, known := ServiceProduct(id, "v0.0.0")
	if !known {
		return nil
	}
	base := RequiredImages([]Product{p})
	var required []ImageRequirement
	for _, image := range base {
		if slices.Contains(p.RequiredComponents, image.Component) || (id == ProductApplicationPaaS && image.Component == "verification") {
			required = append(required, image)
		}
	}
	return required
}

// ValidateServiceManifest is deliberately separate from ValidateManifest.
// A service signing key can never issue an mx installation or node bundle.
func ValidateServiceManifest(m Manifest) error {
	if m.Kind != ServiceManifestKind || m.APIVersion != ManifestAPIVersion || m.Node != nil ||
		m.Database != (DatabaseProfile{}) || m.TopologyDigest != "" || m.MinimumFreeBytes != 0 ||
		m.Host.MinimumSystemd != 0 || len(m.Products) != 1 {
		return errors.New("invalid service release profile")
	}
	p := m.Products[0]
	expected, ok := ServiceProduct(p.ID, m.Release.Version)
	if !ok || p.Version != expected.Version || p.SalesClosed || p.Origin != nil || p.RouteKey != expected.RouteKey ||
		p.ReadinessContract != expected.ReadinessContract || !slices.Equal(p.RequiredComponents, expected.RequiredComponents) ||
		!slices.Equal(p.Dependencies, expected.Dependencies) {
		return errors.New("invalid service release declaration")
	}
	required := ServiceImages(p.ID)
	count := len(required)
	if p.ID == ProductDevOps {
		count += len(RunnerPayloadPaths())
	}
	if len(m.Files) != count {
		return errors.New("service release contains missing or unrelated payloads")
	}
	return errors.Join(ValidateReleaseIdentity(m.Release), validateSigner(m.Signer), validateHost(m.Host),
		validateFiles(m.Files, m.Kind), validateRunnerPayloads(m.Products, m.Files), validateImagesAgainst(m.Images, m.Files, required, true))
}

func EncodeServiceCanonical(m Manifest) ([]byte, error) {
	if err := ValidateServiceManifest(m); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

func VerifyServiceDirectory(root string, trust []byte, expected ProductID) (VerifiedBundle, error) {
	return verifyDirectory(root, trust, func(raw, sig, key []byte) (Manifest, error) {
		return verifyService(raw, sig, key, expected)
	})
}

func verifyService(raw, sig, key []byte, expected ProductID) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > maximumManifestBytes || decodeStrict(raw, &m) != nil {
		return Manifest{}, errors.New("invalid service release")
	}
	canonical, err := EncodeServiceCanonical(m)
	if err != nil || !bytes.Equal(canonical, raw) || m.Products[0].ID != expected {
		return Manifest{}, errors.New("service identity or canonical encoding mismatch")
	}
	return verifyDecodedManifest(m, nil, raw, sig, key)
}
