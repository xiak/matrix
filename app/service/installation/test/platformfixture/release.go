// Package platformfixture supplies a disposable signed PaaS release to
// independent-process tests. The platform binary verifies the release itself.
package platformfixture

import (
	"path/filepath"

	"github.com/xiak/matrix/app/service/installation/internal/releasetest"
	"github.com/xiak/matrix/app/service/installation/release"
)

// ReleaseEnvironment returns only public release inputs. The signing key stays
// inside the installation fixture and is never passed to the process.
func ReleaseEnvironment(dir string) ([]string, error) {
	f, err := releasetest.Write(dir)
	if err != nil {
		return nil, err
	}
	return []string{
		"MATRIX_PLATFORM_RELEASE_ID=" + f.Manifest.Release.ID,
		"MATRIX_PLATFORM_RELEASE_MANIFEST_FILE=" + filepath.Join(f.Root, release.ManifestFilename),
		"MATRIX_PLATFORM_RELEASE_SIGNATURE_FILE=" + filepath.Join(f.Root, release.SignatureFilename),
		"MATRIX_PLATFORM_RELEASE_TRUST_FILE=" + f.TrustPath,
	}, nil
}
