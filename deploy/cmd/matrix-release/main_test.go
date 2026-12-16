package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	installationrelease "github.com/xiak/matrix/app/service/installation/release"
	"github.com/xiak/matrix/deploy/releasebuild"
)

func TestKeygenProducesSeparateMatchingTrustWithoutSecretOutput(t *testing.T) {
	root := t.TempDir()
	privatePath := filepath.Join(root, "release-signing-key.json")
	trustPath := filepath.Join(root, "release-trust.json")
	var output bytes.Buffer
	if err := run(context.Background(), []string{
		"keygen", "--key-id", "xiak-release-2026",
		"--private-key", privatePath, "--trust-key", trustPath,
	}, &output); err != nil {
		t.Fatal(err)
	}
	material, derivedTrust, err := releasebuild.ReadSigningKey(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(material.PrivateKey)
	trustBytes, storedTrust, err := installationrelease.ReadTrustRootFile(trustPath)
	if err != nil {
		t.Fatal(err)
	}
	clear(trustBytes)
	if derivedTrust != storedTrust {
		t.Fatal("generated private and public files do not match")
	}
	if strings.Contains(output.String(), privatePath) || strings.Contains(output.String(), trustPath) ||
		strings.Contains(output.String(), derivedTrust.PublicKey) {
		t.Fatal("key generation output disclosed key material or local paths")
	}
}

func TestReleaseBuildRejectsUnknownCommand(t *testing.T) {
	if err := run(context.Background(), []string{"shell"}, &bytes.Buffer{}); err == nil {
		t.Fatal("arbitrary release build command was accepted")
	}
}

func TestControlPlaneRejectsNodeAndRunnerPayloads(t *testing.T) {
	for _, flag := range []string{"--gvisor-archive", "--collector-archive"} {
		err := run(context.Background(), []string{
			"assemble", "--target", "control-plane", flag, "unexpected",
		}, &bytes.Buffer{})
		if err == nil || err.Error() != "release target input is invalid" {
			t.Fatalf("did not reject %s before assembly: %v", flag, err)
		}
	}
}

func TestServiceVerificationRequiresIndependentTrustAndAProduct(t *testing.T) {
	for _, args := range [][]string{
		{"--service-id", "redis", "--bundle", "package"},
		{"--service-id", "postgres", "--bundle", "package", "--trust-key", "public"},
		{"--service-id", "redis", "--bundle", "package", "--trust-key", "public", "--private-key", "secret"},
	} {
		var output bytes.Buffer
		if err := run(context.Background(), append([]string{"verify-service"}, args...), &output); err == nil || output.Len() != 0 || (err.Error() != "unknown service package" && err.Error() != "service verification input is invalid") {
			t.Fatalf("invalid service verification scope: %v", err)
		}
	}
}

func TestServiceInputScopeFailsBeforeReadingKeys(t *testing.T) {
	for _, args := range [][]string{
		{"--target", "service"}, {"--target", "combined", "--service-id", "redis"},
		{"--target", "service", "--service-id", "redis", "--gvisor-archive", "x"},
		{"--target", "control-plane", "--service-bundle", "redis=package", "--service-trust", "redis=key"},
		{"--target", "combined", "--service-bundle", "mysql=package"},
		{"--target", "combined", "--service-bundle", "postgres=package", "--service-trust", "postgres=key"},
		{"--target", "hosting", "--service-bundle", "redis=package", "--service-trust", "mysql=key"},
		{"--target", "hosting", "--service-bundle", "redis=package", "--service-bundle", "redis=other", "--service-trust", "redis=key"},
	} {
		err := run(context.Background(), append([]string{"assemble"}, args...), &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "input") && !strings.Contains(err.Error(), "service trust root") {
			t.Fatalf("unsafe service scope %v: %v", args, err)
		}
	}
}

func TestAssemblyDefaultsToControlPlaneAndRejectsAmbiguousServiceInputs(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"--gvisor-archive", "x"}, "release target input is invalid"},
		{[]string{"--services", "postgresql"}, "release service selection is invalid"},
		{[]string{"--target", "node", "--services", "mysql"}, "release service selection is invalid"},
		{[]string{"--target", "hosting", "--gvisor-archive", "x"}, "release service selection is invalid"},
		{[]string{"--target", "combined", "--services="}, "empty service selection is ambiguous"},
	} {
		if err := run(context.Background(), append([]string{"assemble"}, test.args...), &bytes.Buffer{}); err == nil || err.Error() != test.want {
			t.Fatalf("unexpected admission of %v: %v", test.args, err)
		}
	}
}
