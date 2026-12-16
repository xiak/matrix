package releasebuild

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/xiak/matrix/app/service/installation/release"
)

// ServiceInput is supplied per product by the installation release owner.
// Trust never comes from the directory being authenticated.
type ServiceInput struct {
	Directory string
	TrustFile string
}

func authenticateServices(config Config, products []release.Product) ([]release.VerifiedBundle, error) {
	var packages []release.VerifiedBundle
	for i, p := range products {
		input, found := config.ServiceInputs[p.ID]
		if !found {
			continue
		}
		trustBytes, trust, err := release.ReadTrustRootFile(input.TrustFile)
		if err != nil {
			return nil, err
		}
		bundle, err := release.VerifyServiceDirectory(input.Directory, trustBytes, p.ID)
		if err != nil {
			return nil, err
		}
		identity := bundle.Manifest.Release
		products[i] = bundle.Manifest.Products[0]
		products[i].SalesClosed = p.SalesClosed
		products[i].Origin = &release.ServiceOrigin{
			SourceCommit: identity.SourceCommit, BuildID: identity.BuildID,
			ManifestSHA256: bundle.ManifestSHA256, SignerFingerprint: trust.PublicKeyFingerprint,
		}
		packages = append(packages, bundle)
	}
	if len(packages) != len(config.ServiceInputs) {
		return nil, errors.New("unselected service package")
	}
	return packages, nil
}

func stageServiceInputs(root string, packages []release.VerifiedBundle) (map[string]release.Image, error) {
	imported := make(map[string]release.Image)
	for _, bundle := range packages {
		for _, image := range bundle.Manifest.Images {
			imported[image.Component] = image
		}
		for _, file := range bundle.Manifest.Files {
			target := filepath.Join(root, filepath.FromSlash(file.Path))
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return nil, err
			}
			src, declaration, err := bundle.OpenVerifiedPayload(file.Path)
			if err != nil {
				return nil, err
			}
			mode := os.FileMode(0600)
			if declaration.Executable {
				mode = 0700
			}
			err = copyPayload(io.LimitReader(src, int64(declaration.Size)+1), target, mode)
			closeErr := src.Close()
			if err != nil || closeErr != nil {
				return nil, errors.New("service payload copy failed")
			}
		}
	}
	return imported, nil
}

// Bind the actual private staging bytes to the authenticated declarations
// again before the installation signer takes responsibility for them.
func verifyStagedServices(root string, effects Effects, packages []release.VerifiedBundle, files []release.File, images []release.Image) error {
	for _, bundle := range packages {
		for _, image := range bundle.Manifest.Images {
			if !slices.Contains(images, image) {
				return errors.New("service and installation image identities differ")
			}
		}
		if err := effects.VerifyServiceArchives(root, bundle.Manifest); err != nil {
			return err
		}
		for _, file := range bundle.Manifest.Files {
			if !slices.Contains(files, file) {
				return errors.New("copied service payload identity changed")
			}
		}
	}
	return nil
}
