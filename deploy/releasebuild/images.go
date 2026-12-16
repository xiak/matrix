package releasebuild

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	installationrelease "github.com/xiak/matrix/app/service/installation/release"
)

func writeImageContext(
	root string,
	recipe imageRecipe,
	config Config,
	binaries map[string]string,
) error {
	if err := os.MkdirAll(root, 0o700); err != nil || os.Chmod(root, 0o700) != nil {
		return errors.New("create release image context failed")
	}
	for _, name := range recipe.binaries {
		source, found := binaries[name]
		if !found {
			return errors.New("release image executable is missing")
		}
		if err := copyRegularFile(source, filepath.Join(root, name), 0o600); err != nil {
			return err
		}
	}
	dockerfile, err := encodeDockerfile(recipe, config)
	if err != nil {
		return err
	}
	return writeExclusive(filepath.Join(root, "Dockerfile"), dockerfile, 0o600)
}

func encodeDockerfile(recipe imageRecipe, config Config) ([]byte, error) {
	if recipe.component == "" || recipe.baseReference == "" || (len(recipe.binaries) == 0 && recipe.component != "postgresql") {
		return nil, errors.New("release image recipe is invalid")
	}
	var document strings.Builder
	if recipe.systemRoots {
		document.WriteString("FROM ")
		document.WriteString(AlpineBasePinnedReference)
		document.WriteString(" AS matrix-system-roots\n")
	}
	document.WriteString("FROM ")
	document.WriteString(recipe.baseReference)
	document.WriteByte('\n')
	document.WriteString("LABEL ")
	document.WriteString(installationrelease.BuiltImageLabelReleaseBuild)
	document.WriteString("=\"true\" ")
	document.WriteString(installationrelease.BuiltImageLabelComponent)
	document.WriteString("=\"")
	document.WriteString(recipe.component)
	document.WriteString("\" ")
	document.WriteString(installationrelease.BuiltImageLabelSourceCommit)
	document.WriteString("=\"")
	document.WriteString(config.SourceCommit)
	document.WriteString("\" ")
	document.WriteString(installationrelease.BuiltImageLabelBuildID)
	document.WriteString("=\"")
	document.WriteString(config.BuildID)
	document.WriteString("\"\n")
	if recipe.systemRoots {
		document.WriteString("COPY --from=matrix-system-roots /etc/ssl/cert.pem /etc/ssl/cert.pem\n")
		document.WriteString("COPY --from=matrix-system-roots /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt\n")
	}
	for _, name := range recipe.binaries {
		document.WriteString("COPY --chmod=0555 ")
		document.WriteString(name)
		document.WriteString(" /matrix/bin/")
		document.WriteString(name)
		document.WriteByte('\n')
	}
	if recipe.entrypoint != "" {
		encoded, err := json.Marshal([]string{recipe.entrypoint})
		if err != nil {
			return nil, errors.New("encode release image entrypoint failed")
		}
		document.WriteString("ENTRYPOINT ")
		document.Write(encoded)
		document.WriteByte('\n')
	}
	return []byte(document.String()), nil
}
