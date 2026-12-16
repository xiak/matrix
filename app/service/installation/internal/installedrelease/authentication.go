// Package installedrelease authenticates a release already committed by the
// sealed installation journal.
package installedrelease

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
	"github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/app/service/installation/topology"
)

func Authenticate(
	root string,
	releaseID string,
	digest string,
	trustBytes []byte,
) (release.VerifiedBundle, error) {
	releaseRoot := filepath.Join(
		root, filepath.FromSlash(layout.ReleaseDirectory(releaseID)),
	)
	bundle, err := release.VerifyInstalledDirectory(releaseRoot, trustBytes)
	if err != nil || bundle.Manifest.Release.ID != releaseID ||
		bundle.ManifestSHA256 != digest ||
		topology.ValidateInstalledContract(bundle.Manifest) != nil {
		return release.VerifiedBundle{}, errors.New("committed release authentication failed")
	}
	return bundle, nil
}

// AuthenticateCurrent binds the installation-owned trust root to the sealed
// journal before authenticating its current release.
func AuthenticateCurrent(
	root string,
	state lifecycle.Journal,
) (release.VerifiedBundle, error) {
	if state.CurrentReleaseID == "" || state.CurrentReleaseDigest == "" {
		return release.VerifiedBundle{}, errors.New("committed release is absent")
	}
	trustPath := filepath.Join(root, filepath.FromSlash(layout.ReleaseTrust))
	trustBytes, trust, err := release.ReadTrustRootFile(trustPath)
	if err != nil {
		clear(trustBytes)
		return release.VerifiedBundle{}, errors.New("committed release trust is invalid")
	}
	defer clear(trustBytes)
	if trust.KeyID != state.ReleaseTrust.KeyID ||
		trust.PublicKeyFingerprint != state.ReleaseTrust.Fingerprint {
		return release.VerifiedBundle{}, errors.New("committed release trust is invalid")
	}
	return Authenticate(
		root, state.CurrentReleaseID, state.CurrentReleaseDigest, trustBytes,
	)
}

// DevOps selects exactly one current authority for source credentials, source
// trust and runner enrollment. Never fall back to an uninstalled directory.
func DevOps(root string, state lifecycle.Journal, host release.VerifiedBundle) (release.VerifiedBundle, string, error) {
	if state.Inventory().Pending != nil {
		return release.VerifiedBundle{}, "", errors.New("product inventory in transition")
	}
	if host.Manifest.IncludesProduct(release.ProductDevOps) {
		return host, root, nil
	}
	b, ok := state.Inventory().Binding(string(release.ProductDevOps))
	if !ok {
		return host, "", nil
	}
	if host.Manifest.Kind != release.ControlPlaneManifestKind || b.Current.Signer != state.ReleaseTrust.Fingerprint {
		return release.VerifiedBundle{}, "", errors.New("invalid product authority")
	}
	key, trust, err := release.ReadTrustRootFile(filepath.Join(root, filepath.FromSlash(layout.ReleaseTrust)))
	defer clear(key)
	if err != nil || trust.PublicKeyFingerprint != b.Current.Signer || trust.KeyID != state.ReleaseTrust.KeyID {
		return release.VerifiedBundle{}, "", errors.New("invalid product trust")
	}
	path := filepath.Join(root, filepath.FromSlash(layout.ProductPackages), strings.TrimPrefix(b.Current.Digest, "sha256:"), "package")
	pkg, err := release.VerifyServiceDirectory(path, key, release.ProductDevOps)
	if err != nil || pkg.Manifest.Release != b.Current.Release || pkg.ManifestSHA256 != b.Current.Digest {
		return release.VerifiedBundle{}, "", errors.New("invalid enrolled service")
	}
	return pkg, filepath.Join(root, filepath.FromSlash(layout.DevOpsRoot)), nil
}
