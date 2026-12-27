package main

import (
	"os"
	"testing"
)

func TestProjectLimitRequiresExplicitPositiveInteger(t *testing.T) {
	for _, name := range []string{databaseDSNFileEnvironment, iamEndpointEnvironment, serviceCredentialFileEnvironment, webhookSecretRootEnvironment, listenAddressEnvironment} {
		t.Setenv(name, "configured")
	}
	t.Setenv(projectLimitEnvironment, "")
	if err := os.Unsetenv(projectLimitEnvironment); err != nil {
		t.Fatal(err)
	}
	if c, err := loadConfiguration(); err != nil || c.projectLimitPerTenant != 0 {
		t.Fatalf("unconfigured installation limit = %d: %v", c.projectLimitPerTenant, err)
	}
	for _, raw := range []string{"", "0", "-1", "1.5", " 2", "2 ", "+2", "02", "4294967296"} {
		t.Setenv(projectLimitEnvironment, raw)
		if _, err := loadConfiguration(); err == nil {
			t.Fatalf("accepted invalid project capacity %q", raw)
		}
	}
	t.Setenv(projectLimitEnvironment, "10")
	if c, err := loadConfiguration(); err != nil || c.projectLimitPerTenant != 10 {
		t.Fatalf("configured limit = %d: %v", c.projectLimitPerTenant, err)
	}
}
