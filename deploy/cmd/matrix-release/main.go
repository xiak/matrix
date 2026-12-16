// matrix-release is the repository-owned build entry point for authenticated
// offline releases. It is not shipped as an operator command; mx remains the
// only user-facing product CLI.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	installationrelease "github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/deploy/releasebuild"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "matrix release build failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, arguments []string, output io.Writer) error {
	if ctx == nil || output == nil || len(arguments) == 0 {
		return errors.New("release build command is required")
	}
	switch arguments[0] {
	case "keygen":
		return runKeygen(arguments[1:], output)
	case "verify-service":
		return runVerifyService(arguments[1:], output)
	case "assemble":
		return runAssemble(ctx, arguments[1:], output)
	default:
		return errors.New("release build command is unsupported")
	}
}

func runKeygen(arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyID := flags.String("key-id", "", "release signer key ID")
	privatePath := flags.String("private-key", "", "private signing key path")
	trustPath := flags.String("trust-key", "", "public trust root path")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("release key generation input is invalid")
	}
	privateAbsolute, err := absolutePath(*privatePath)
	if err != nil {
		return err
	}
	trustAbsolute, err := absolutePath(*trustPath)
	if err != nil {
		return err
	}
	trust, err := releasebuild.GenerateSigningFiles(
		*keyID, privateAbsolute, trustAbsolute, rand.Reader,
	)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "created signer %s\n", trust.KeyID)
	return err
}

// Both parameters are keyed by the product the installation signer
// expects. The signed package cannot choose a trust root or its own role.
func runVerifyService(arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet("verify-service", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	id := flags.String("service-id", "", "expected product ID")
	directory := flags.String("bundle", "", "signed service directory")
	key := flags.String("trust-key", "", "independently supplied public trust root")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *directory == "" || *key == "" {
		return errors.New("service verification input is invalid")
	}
	product := installationrelease.ProductID(*id)
	if _, ok := installationrelease.ServiceProduct(product, "v0.0.0"); !ok {
		return errors.New("unknown service package")
	}
	trust, _, err := installationrelease.ReadTrustRootFile(*key)
	if err != nil {
		return err
	}
	verified, err := installationrelease.VerifyServiceDirectory(*directory, trust, product)
	if err != nil {
		return err
	}
	if err := releasebuild.NewLocalEffects().VerifyServiceArchives(*directory, verified.Manifest); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "verified %s %s %s\n", product, verified.Manifest.Release.Version, verified.ManifestSHA256)
	return err
}

func servicePathFlag(paths map[installationrelease.ProductID]string) func(string) error {
	return func(argument string) error {
		name, value, found := strings.Cut(argument, "=")
		id := installationrelease.ProductID(name)
		if _, known := installationrelease.ServiceProduct(id, "v0.0.0"); !found || !known || value == "" || paths[id] != "" {
			return errors.New("invalid service package argument")
		}
		path, err := absolutePath(value)
		if err != nil {
			return err
		}
		paths[id] = path
		return nil
	}
}

func runAssemble(ctx context.Context, arguments []string, output io.Writer) error {
	flags := flag.NewFlagSet("assemble", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repository := flags.String("repository", ".", "clean repository root")
	bundle := flags.String("output", "", "new bundle directory")
	version := flags.String("version", "", "release semantic version")
	buildID := flags.String("build-id", "", "release build identity")
	createdAtText := flags.String("created-at", "", "UTC RFC3339 build time")
	privatePath := flags.String("private-key", "", "private signing key path")
	trustPath := flags.String("trust-key", "", "public trust root path")
	gvisorPath := flags.String("gvisor-archive", "", "fixed offline gVisor x86-64 archive")
	previousID := flags.String("previous-id", "", "immediate predecessor release ID")
	previousVersion := flags.String("previous-version", "", "immediate predecessor version")
	target := flags.String("target", "control-plane", "release target: control-plane, service, hosting, combined or node")
	serviceID := flags.String("service-id", "", "one product ID for a standalone service release")
	dirs := map[installationrelease.ProductID]string{}
	keys := map[installationrelease.ProductID]string{}
	flags.Func("service-bundle", "product ID=verified service directory (repeatable)", servicePathFlag(dirs))
	flags.Func("service-trust", "product ID=public trust root (repeatable)", servicePathFlag(keys))
	services := flags.String("services", "", "comma-separated managed service IDs or none")
	closed := flags.String("close-sales", "", "comma-separated installed service IDs closed to new orders")
	collectorArchive := flags.String("collector-archive", "", "fixed node collector release archive")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return errors.New("release assembly input is invalid")
	}
	inputs := map[installationrelease.ProductID]releasebuild.ServiceInput{}
	if (*target == "service") != (*serviceID != "") || len(dirs) != len(keys) || (len(dirs) > 0 && *target != "combined" && *target != "hosting") {
		return errors.New("invalid service input scope")
	}
	for id, dir := range dirs {
		if keys[id] == "" {
			return errors.New("missing service trust root")
		}
		inputs[id] = releasebuild.ServiceInput{Directory: dir, TrustFile: keys[id]}
	}
	blankSelection := false
	flags.Visit(func(f *flag.Flag) {
		if (f.Name == "services" || f.Name == "close-sales") && f.Value.String() == "" {
			blankSelection = true
		}
	})
	if blankSelection {
		return errors.New("empty service selection is ambiguous")
	}
	var selected, closedServices []string
	omitDevOps := *target == "hosting"
	if omitDevOps || *services == "none" {
		selected = []string{}
	}
	if *services != "" && *services != "none" {
		selected = strings.Split(*services, ",")
	}
	if *closed != "" {
		closedServices = strings.Split(*closed, ",")
	}
	if (*target != "combined" && !omitDevOps && (selected != nil || closedServices != nil)) || (omitDevOps && *gvisorPath != "") {
		return errors.New("release service selection is invalid")
	}
	kind := installationrelease.ManifestKind
	collectorAbsolute := ""
	if *target == "node" {
		kind = installationrelease.NodeManifestKind
		if *gvisorPath != "" {
			return errors.New("release target input is invalid")
		}
		var err error
		collectorAbsolute, err = absolutePath(*collectorArchive)
		if err != nil {
			return err
		}
	} else if *target == "service" {
		if *collectorArchive != "" || (*gvisorPath != "" && installationrelease.ProductID(*serviceID) != installationrelease.ProductDevOps) {
			return errors.New("release target input is invalid")
		}
		kind = installationrelease.ServiceManifestKind
	} else if *target == "control-plane" {
		if *gvisorPath != "" || *collectorArchive != "" {
			return errors.New("release target input is invalid")
		}
		kind = installationrelease.ControlPlaneManifestKind
	} else if (*target != "combined" && !omitDevOps) || *collectorArchive != "" {
		return errors.New("release target input is invalid")
	}
	repositoryAbsolute, err := absolutePath(*repository)
	if err != nil {
		return err
	}
	bundleAbsolute, err := absolutePath(*bundle)
	if err != nil {
		return err
	}
	privateAbsolute, err := absolutePath(*privatePath)
	if err != nil {
		return err
	}
	trustAbsolute, err := absolutePath(*trustPath)
	if err != nil {
		return err
	}
	gvisorAbsolute := ""
	if *gvisorPath != "" {
		gvisorAbsolute, err = absolutePath(*gvisorPath)
		if err != nil {
			return err
		}
	}
	createdAt, err := time.Parse(time.RFC3339Nano, *createdAtText)
	if err != nil {
		return errors.New("release creation time is invalid")
	}
	sourceCommit, err := cleanSourceCommit(ctx, repositoryAbsolute)
	if err != nil {
		return err
	}
	signer, derivedTrust, err := releasebuild.ReadSigningKey(privateAbsolute)
	if err != nil {
		return err
	}
	defer clear(signer.PrivateKey)
	trustBytes, suppliedTrust, err := installationrelease.ReadTrustRootFile(trustAbsolute)
	if err != nil {
		return err
	}
	defer clear(trustBytes)
	derivedBytes, err := installationrelease.EncodeTrustRoot(derivedTrust)
	if err != nil {
		return err
	}
	defer clear(derivedBytes)
	suppliedBytes, err := installationrelease.EncodeTrustRoot(suppliedTrust)
	if err != nil || subtle.ConstantTimeCompare(derivedBytes, suppliedBytes) != 1 {
		clear(suppliedBytes)
		return errors.New("release signing key and trust root do not match")
	}
	clear(suppliedBytes)
	result, err := releasebuild.Assemble(ctx, releasebuild.Config{
		Kind: kind, CollectorArchive: collectorAbsolute,
		ServiceID: installationrelease.ProductID(*serviceID), ServiceInputs: inputs,
		Services: selected, ClosedServices: closedServices, OmitDevOps: omitDevOps,
		RepositoryRoot: repositoryAbsolute, Output: bundleAbsolute,
		GVisorArchive: gvisorAbsolute,
		Version:       *version, BuildID: *buildID, SourceCommit: sourceCommit,
		CreatedAt: createdAt, PreviousID: *previousID,
		PreviousVersion: *previousVersion, Signer: signer, Progress: output,
	}, releasebuild.NewLocalEffects())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "assembled %s\n", result.Manifest.Release.ID)
	return err
}

func cleanSourceCommit(ctx context.Context, repository string) (string, error) {
	status, err := gitOutput(ctx, repository, "status", "--porcelain=v1", "--untracked-files=normal")
	if err != nil || len(bytes.TrimSpace(status)) != 0 {
		return "", errors.New("release repository is not a clean Git worktree")
	}
	commit, err := gitOutput(ctx, repository, "rev-parse", "HEAD")
	if err != nil {
		return "", errors.New("release source commit is unavailable")
	}
	value := strings.TrimSpace(string(commit))
	if len(value) != 40 {
		return "", errors.New("release source commit is invalid")
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return "", errors.New("release source commit is invalid")
		}
	}
	return value, nil
}

func gitOutput(ctx context.Context, repository string, arguments ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, "git", append([]string{"-C", repository}, arguments...)...)
	command.Stdin = nil
	command.Stderr = io.Discard
	output := &boundedOutput{maximum: 64 * 1024}
	command.Stdout = output
	if err := command.Run(); err != nil || output.exceeded {
		return nil, errors.New("Git release source query failed")
	}
	return append([]byte(nil), output.Bytes()...), nil
}

type boundedOutput struct {
	bytes.Buffer
	maximum  int
	exceeded bool
}

func (output *boundedOutput) Write(content []byte) (int, error) {
	if output.Len()+len(content) > output.maximum {
		output.exceeded = true
		remaining := output.maximum - output.Len()
		if remaining > 0 {
			_, _ = output.Buffer.Write(content[:remaining])
		}
		return len(content), nil
	}
	return output.Buffer.Write(content)
}

func absolutePath(value string) (string, error) {
	if value == "" {
		return "", errors.New("release build path is required")
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", errors.New("release build path is invalid")
	}
	return filepath.Clean(absolute), nil
}
