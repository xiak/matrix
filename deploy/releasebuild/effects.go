package releasebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	installationrelease "github.com/xiak/matrix/app/service/installation/release"
)

const maximumCommandOutputBytes = 1024 * 1024

var buildTagPattern = regexp.MustCompile(`^matrix-release-build/(?:apisix|audit|devops|iam|matrix-ui|paas|platform|postgresql|verification):[0-9a-f]{24}$`)

type localCommand struct {
	program string
	args    []string
	dir     string
	env     []string
	capture bool
}

type LocalEffects struct {
	run func(context.Context, localCommand) ([]byte, error)
}

// A workload build may omit DevOps, the MySQL endpoint, or the shared
// product endpoint. Never accept arbitrary Bazel labels or incomplete roles.
func allowedBinaryProfile(specs []binarySpecification) bool {
	if slices.Equal(specs, nodeBinarySpecifications) || slices.Equal(specs, inputsFor(nil).binaries) {
		return true
	}
	for _, id := range []installationrelease.ProductID{installationrelease.ProductApplicationPaaS, installationrelease.ProductDevOps} {
		product, _ := installationrelease.ServiceProduct(id, "v0.0.0")
		if slices.Equal(specs, resolveInputs([]installationrelease.Product{product}, true).binaries) {
			return true
		}
	}
	config := Config{Kind: installationrelease.ManifestKind, Services: []string{}}
	for _, spec := range specs {
		switch spec.name {
		case "matrix-mysql-endpoint":
			config.Services = append(config.Services, "mysql")
		case "matrix-product-endpoint":
			config.Services = append(config.Services, "redis")
		}
	}
	config.OmitDevOps = !slices.ContainsFunc(specs, func(s binarySpecification) bool { return s.name == "matrix-devops" })
	products := builtProducts(config)
	if !slices.ContainsFunc(specs, func(s binarySpecification) bool { return s.name == "matrix-paas" }) {
		products[0].Origin = &installationrelease.ServiceOrigin{}
	}
	return slices.Equal(specs, inputsFor(products).binaries)
}

func NewLocalEffects() *LocalEffects {
	return &LocalEffects{run: runLocalCommand}
}

// Build a complete release profile in one Bazel invocation. Only the
// fixed specifications can choose executable labels and destination names.
func (effects *LocalEffects) BuildBinaries(
	ctx context.Context,
	repositoryRoot string,
	specs []binarySpecification,
	output string,
) error {
	if effects == nil || effects.run == nil || !filepath.IsAbs(repositoryRoot) || !filepath.IsAbs(output) ||
		!allowedBinaryProfile(specs) {
		return errors.New("release build profile is invalid")
	}
	targets := make([]string, 0, len(specs))
	pending := make(map[string]string, len(specs))
	for _, spec := range specs {
		targets = append(targets, spec.target)
		pending[spec.target] = spec.name
	}
	if _, err := effects.run(ctx, localCommand{
		program: "bazel", dir: repositoryRoot,
		args: append([]string{"build", "--config=release", "--lockfile_mode=error"}, targets...),
	}); err != nil {
		return errors.New("Bazel release build failed")
	}
	// Resolve the configured files instead of assuming rules_go's output
	// directory layout. Never accept extra, duplicate or missing artifacts.
	listing, err := effects.run(ctx, localCommand{
		program: "bazel", dir: repositoryRoot, capture: true,
		args: []string{"cquery", "--config=release", "--lockfile_mode=error",
			"set(" + strings.Join(targets, " ") + ")", "--output=starlark",
			`--starlark:expr="//" + target.label.package + " " + target.files.to_list()[0].path`},
	})
	if err != nil {
		return errors.New("resolve Bazel release outputs failed")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(listing)), "\n") {
		target, file, _ := strings.Cut(strings.TrimSpace(line), " ")
		name, ok := pending[target]
		if !ok || !strings.HasPrefix(file, "bazel-out/") || !filepath.IsLocal(file) ||
			filepath.ToSlash(filepath.Clean(file)) != file || filepath.Base(file) != filepath.Base(target) {
			return errors.New("unexpected Bazel release output")
		}
		source := filepath.Join(repositoryRoot, filepath.FromSlash(file))
		info, err := os.Lstat(source)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("invalid Bazel release executable")
		}
		if err := copyRegularFile(source, filepath.Join(output, name), 0o700); err != nil {
			return err
		}
		delete(pending, target)
	}
	if len(pending) != 0 {
		return errors.New("incomplete Bazel release outputs")
	}
	return nil
}

func (effects *LocalEffects) InspectImage(ctx context.Context, reference string) (ImageMetadata, error) {
	if effects == nil || effects.run == nil || !allowedImageReference(reference) {
		return ImageMetadata{}, errors.New("Docker image inspection effect is invalid")
	}
	output, err := effects.run(ctx, localCommand{
		program: "docker", args: []string{"image", "inspect", reference}, capture: true,
	})
	if err != nil {
		return ImageMetadata{}, errors.New("Docker image inspection effect failed")
	}
	var records []struct {
		ID                string   `json:"Id"`
		RepositoryDigests []string `json:"RepoDigests"`
		OS                string   `json:"Os"`
		Architecture      string   `json:"Architecture"`
	}
	if err := json.Unmarshal(output, &records); err != nil || len(records) != 1 {
		return ImageMetadata{}, errors.New("Docker image inspection output is invalid")
	}
	result := ImageMetadata{
		ID: records[0].ID, RepositoryDigests: append([]string(nil), records[0].RepositoryDigests...),
		OS: records[0].OS, Architecture: records[0].Architecture,
	}
	if validateImageMetadata(result) != nil {
		return ImageMetadata{}, errors.New("Docker image inspection output is invalid")
	}
	return result, nil
}

func (effects *LocalEffects) BuildImage(ctx context.Context, contextRoot, tag string) error {
	if effects == nil || effects.run == nil || !filepath.IsAbs(contextRoot) ||
		!buildTagPattern.MatchString(tag) {
		return errors.New("Docker image build effect is invalid")
	}
	dockerfile := filepath.Join(contextRoot, "Dockerfile")
	info, err := os.Lstat(dockerfile)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Docker image build context is invalid")
	}
	_, err = effects.run(ctx, localCommand{
		program: "docker",
		args: []string{
			"build", "--network=none", "--pull=false", "--file", dockerfile,
			"--tag", tag, contextRoot,
		},
	})
	if err != nil {
		return errors.New("Docker image build effect failed")
	}
	return nil
}

func (effects *LocalEffects) SaveImage(
	ctx context.Context,
	imageID string,
	output string,
) (ImageMetadata, error) {
	if effects == nil || effects.run == nil || validateImageMetadata(ImageMetadata{
		ID: imageID, OS: "linux", Architecture: "amd64",
	}) != nil || !filepath.IsAbs(output) || filepath.Ext(output) != ".tar" {
		return ImageMetadata{}, errors.New("Docker image save effect is invalid")
	}
	_, err := effects.run(ctx, localCommand{
		program: "docker", args: []string{"image", "save", "--output", output, imageID},
	})
	if err != nil {
		return ImageMetadata{}, errors.New("Docker image save effect failed")
	}
	info, statErr := os.Lstat(output)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Mode()&os.ModeSymlink != 0 {
		return ImageMetadata{}, errors.New("Docker image archive effect is invalid")
	}
	identity, inspectErr := inspectImageArchive(output, imageID)
	if inspectErr != nil {
		return ImageMetadata{}, errors.New("Docker image archive identity is invalid")
	}
	return identity, nil
}

func (effects *LocalEffects) StageRunnerSandbox(
	ctx context.Context,
	source string,
	output string,
) (RunnerSandboxMetadata, error) {
	if effects == nil || ctx == nil || source == "" || output == "" ||
		!filepath.IsAbs(source) || filepath.Clean(source) != source ||
		!filepath.IsAbs(output) || filepath.Clean(output) != output {
		return RunnerSandboxMetadata{}, errors.New("runner sandbox staging effect is invalid")
	}
	if err := ctx.Err(); err != nil {
		return RunnerSandboxMetadata{}, err
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 ||
		info.Mode()&os.ModeSymlink != 0 {
		return RunnerSandboxMetadata{}, errors.New("runner sandbox input is unsafe")
	}
	input, err := os.Open(source)
	if err != nil {
		return RunnerSandboxMetadata{}, errors.New("open runner sandbox input failed")
	}
	defer input.Close()
	openedInfo, statErr := input.Stat()
	if statErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return RunnerSandboxMetadata{}, errors.New("runner sandbox input is unsafe")
	}
	target, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return RunnerSandboxMetadata{}, errors.New("create runner sandbox payload failed")
	}
	succeeded := false
	defer func() {
		_ = target.Close()
		if !succeeded {
			_ = os.Remove(output)
		}
	}()
	if err := os.Chmod(output, 0o600); err != nil {
		return RunnerSandboxMetadata{}, errors.New("protect runner sandbox payload failed")
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(target, hasher), input)
	finalInfo, finalStatErr := input.Stat()
	digest := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if copyErr != nil || written != info.Size() || finalStatErr != nil ||
		!os.SameFile(info, finalInfo) || finalInfo.Size() != info.Size() ||
		digest != RunnerGVisorSHA256 || target.Sync() != nil || target.Close() != nil {
		return RunnerSandboxMetadata{}, errors.New("copy runner sandbox payload failed")
	}
	succeeded = true
	return RunnerSandboxMetadata{SHA256: digest, Size: uint64(written)}, nil
}

func (effects *LocalEffects) VerifyPaaSCLI(ctx context.Context, imageID string) error {
	if effects == nil || effects.run == nil || validateImageMetadata(ImageMetadata{
		ID: imageID, OS: "linux", Architecture: "amd64",
	}) != nil {
		return errors.New("PaaS image verification effect is invalid")
	}
	output, err := effects.run(ctx, localCommand{
		program: "docker", capture: true,
		args: []string{
			"run", "--rm", "--pull", "never", "--network", "none", "--read-only",
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
			"--env", "DOCKER_CONFIG=/tmp/docker-config",
			"--entrypoint", "docker", imageID, "compose", "version", "--short",
		},
	})
	if err != nil || compareVersion(strings.TrimSpace(string(output)), minimumComposeVersion) < 0 {
		return errors.New("PaaS image Docker Compose verification failed")
	}
	return nil
}

func (effects *LocalEffects) RemoveBuildTag(ctx context.Context, tag string) error {
	if effects == nil || effects.run == nil || !buildTagPattern.MatchString(tag) {
		return errors.New("Docker build tag cleanup effect is invalid")
	}
	_, err := effects.run(ctx, localCommand{
		program: "docker", args: []string{"image", "rm", "--no-prune", tag},
	})
	if err != nil {
		return errors.New("Docker build tag cleanup effect failed")
	}
	return nil
}

func runLocalCommand(ctx context.Context, command localCommand) ([]byte, error) {
	if ctx == nil || command.program == "" {
		return nil, errors.New("release provider command is invalid")
	}
	process := exec.CommandContext(ctx, command.program, command.args...)
	process.Dir = command.dir
	process.Env = commandEnvironment(command.env)
	process.Stdin = nil
	process.Stderr = io.Discard
	if !command.capture {
		process.Stdout = io.Discard
		if err := process.Run(); err != nil {
			return nil, errors.New("release provider command failed")
		}
		return nil, nil
	}
	output := &boundedBuffer{maximum: maximumCommandOutputBytes}
	process.Stdout = output
	if err := process.Run(); err != nil || output.exceeded {
		return nil, errors.New("release provider command failed")
	}
	return append([]byte(nil), output.Bytes()...), nil
}

type boundedBuffer struct {
	bytes.Buffer
	maximum  int
	exceeded bool
}

func (buffer *boundedBuffer) Write(content []byte) (int, error) {
	if buffer.Len()+len(content) > buffer.maximum {
		buffer.exceeded = true
		remaining := buffer.maximum - buffer.Len()
		if remaining > 0 {
			_, _ = buffer.Buffer.Write(content[:remaining])
		}
		return len(content), nil
	}
	return buffer.Buffer.Write(content)
}

func commandEnvironment(overrides []string) []string {
	keys := make(map[string]struct{}, len(overrides))
	for _, value := range overrides {
		key, _, _ := strings.Cut(value, "=")
		keys[strings.ToUpper(key)] = struct{}{}
	}
	result := make([]string, 0, len(os.Environ())+len(overrides))
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if _, replaced := keys[strings.ToUpper(key)]; !replaced {
			result = append(result, value)
		}
	}
	return append(result, overrides...)
}

func allowedImageReference(value string) bool {
	for _, specification := range baseImageSpecifications {
		if value == specification.reference {
			return true
		}
	}
	return buildTagPattern.MatchString(value)
}

func compareVersion(left, right string) int {
	parse := func(value string) ([]int, bool) {
		parts := strings.Split(value, ".")
		if len(parts) != 3 {
			return nil, false
		}
		result := make([]int, 3)
		for index, part := range parts {
			parsed, err := strconv.Atoi(part)
			if err != nil || parsed < 0 {
				return nil, false
			}
			result[index] = parsed
		}
		return result, true
	}
	leftParts, leftOK := parse(left)
	rightParts, rightOK := parse(right)
	if !leftOK || !rightOK {
		return -1
	}
	for index := range leftParts {
		if leftParts[index] < rightParts[index] {
			return -1
		}
		if leftParts[index] > rightParts[index] {
			return 1
		}
	}
	return 0
}

// VerifyServiceArchives applies the same offline archive inspection as a
// local save. The supplier signature does not replace the runner's pins.
func (effects *LocalEffects) VerifyServiceArchives(root string, manifest installationrelease.Manifest) error {
	for _, image := range manifest.Images {
		actual, err := inspectImageArchive(filepath.Join(root, filepath.FromSlash(image.ArchivePath)), image.ImageID)
		if err != nil || actual.ID != image.ImageID || actual.ArchiveSourceDigest != image.SourceDigest || actual.OS != image.OS || actual.Architecture != image.Architecture {
			return errors.New("service archive differs from authenticated image")
		}
	}
	if manifest.IncludesProduct(installationrelease.ProductDevOps) {
		runner := func(relative string) string { return filepath.Join(root, filepath.FromSlash(relative)) }
		toolchain, err := inspectImageArchive(runner(installationrelease.RunnerToolchainArchivePath), RunnerToolchainArchiveConfigID)
		if err != nil || toolchain.ID != RunnerToolchainArchiveConfigID {
			return errors.New("service runner toolchain differs from pinned image")
		}
		_, digest, err := hashRegularFile(runner(installationrelease.RunnerGVisorArchivePath))
		if err != nil || digest != RunnerGVisorSHA256 {
			return errors.New("service runner sandbox differs from pinned runtime")
		}
		want := installationrelease.RunnerGVisorChecksumContent()
		info, err := os.Stat(runner(installationrelease.RunnerGVisorChecksumPath))
		if err != nil || info.Size() != int64(len(want)) {
			return errors.New("invalid runner checksum size")
		}
		checksum, err := os.ReadFile(runner(installationrelease.RunnerGVisorChecksumPath))
		if err != nil || !bytes.Equal(checksum, want) {
			return errors.New("invalid runner checksum")
		}
	}
	return nil
}
