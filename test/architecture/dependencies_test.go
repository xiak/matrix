package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/xiak/matrix/"

func TestSourceDependenciesFollowRepositoryBoundaries(t *testing.T) {
	root := repositoryRoot(t)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			default:
				return nil
			}
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}

		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", relative, err)
			return nil
		}
		for _, declaration := range file.Imports {
			imported, err := strconv.Unquote(declaration.Path.Value)
			if err != nil {
				t.Errorf("decode import %s in %s: %v", declaration.Path.Value, relative, err)
				continue
			}
			assertAllowedDependency(t, relative, imported, declaration)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}

func TestPlacementCoreKeepsItsPureDependencyBoundary(t *testing.T) {
	root := repositoryRoot(t)
	placementRoot := filepath.Join(
		root,
		"app",
		"service",
		"paas",
		"internal",
		"apphosting",
		"domain",
		"placement",
	)
	allowed := map[string]struct{}{
		"crypto/sha256":                      {},
		"encoding/binary":                    {},
		"encoding/hex":                       {},
		"errors":                             {},
		"fmt":                                {},
		"hash":                               {},
		"math":                               {},
		"math/big":                           {},
		"github.com/xiak/matrix/api/paas/v1": {},
		"sort":                               {},
		"time":                               {},
	}
	err := filepath.WalkDir(placementRoot, func(
		path string,
		entry fs.DirEntry,
		walkErr error,
	) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, declaration := range file.Imports {
			imported, err := strconv.Unquote(declaration.Path.Value)
			if err != nil {
				return err
			}
			if _, found := allowed[imported]; !found {
				relative, relativeErr := filepath.Rel(root, path)
				if relativeErr != nil {
					return relativeErr
				}
				t.Errorf(
					"%s: pure placement core cannot import %q",
					filepath.ToSlash(relative),
					imported,
				)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect placement dependencies: %v", err)
	}
}

func TestPaaSApphostingUsesPragmaticDDDDependencies(t *testing.T) {
	root := repositoryRoot(t)
	apphostingRoot := filepath.Join(root, "app", "service", "paas", "internal", "apphosting")
	err := filepath.WalkDir(apphostingRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(path) != ".go" {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, declaration := range file.Imports {
			imported, err := strconv.Unquote(declaration.Path.Value)
			if err != nil {
				return err
			}
			assertApphostingDDDDependency(t, relative, imported)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect PaaS apphosting DDD dependencies: %v", err)
	}
}

func TestAuthorityDomainsKeepPureDependencies(t *testing.T) {
	root := repositoryRoot(t)
	contexts := map[string]string{
		"iam":   modulePath + "api/iam/v1",
		"audit": modulePath + "api/audit/v1",
	}
	for context, owningAPI := range contexts {
		t.Run(context, func(t *testing.T) {
			authorityRoot := filepath.Join(root, "app", "service", context, "internal", "authority")
			err := filepath.WalkDir(authorityRoot, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				relative, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				for _, declaration := range file.Imports {
					imported, err := strconv.Unquote(declaration.Path.Value)
					if err != nil {
						return err
					}
					if strings.HasPrefix(imported, modulePath) && imported != owningAPI {
						t.Errorf("%s: authority domain cannot import %q", filepath.ToSlash(relative), imported)
					}
					// IAM reuses only the reviewed pure OTP construction. Keep
					// provider, persistence and transport dependencies closed.
					approvedOTP := context == "iam" && (imported == "github.com/pquerna/otp" || imported == "github.com/pquerna/otp/hotp")
					if isThirdPartyImport(imported) && imported != "golang.org/x/crypto/argon2" && !approvedOTP {
						t.Errorf("%s: authority domain has unapproved external dependency %q", filepath.ToSlash(relative), imported)
					}
					for _, forbidden := range []string{"database/", "net", "os", "syscall"} {
						if imported == strings.TrimSuffix(forbidden, "/") || strings.HasPrefix(imported, forbidden) {
							t.Errorf("%s: authority domain cannot import side-effect package %q", filepath.ToSlash(relative), imported)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("inspect %s authority dependencies: %v", context, err)
			}
		})
	}
}

func TestAuthoritiesUsePragmaticDDDDependencies(t *testing.T) {
	root := repositoryRoot(t)
	for _, boundedContext := range []string{"iam", "audit", "tenancy", "businessaudit", "commerce", "notification"} {
		t.Run(boundedContext, func(t *testing.T) {
			contextRoot := filepath.Join(root, "app", "service", boundedContext, "internal")
			err := filepath.WalkDir(contextRoot, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				relative, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				relative = filepath.ToSlash(relative)
				file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				contextPrefix := modulePath + "app/service/" + boundedContext + "/internal/"
				sourcePrefix := "app/service/" + boundedContext + "/internal/"
				for _, declaration := range file.Imports {
					imported, err := strconv.Unquote(declaration.Path.Value)
					if err != nil {
						return err
					}
					if boundedContext == "tenancy" || boundedContext == "businessaudit" || boundedContext == "commerce" || boundedContext == "notification" {
						pure := []string{"errors", "regexp", "strings", "time", "unicode", "unicode/utf8"}
						if boundedContext == "commerce" {
							pure = append(pure, "math/big")
							for _, area := range []string{"cost", "quote", "publication"} {
								if strings.HasPrefix(relative, sourcePrefix+"domain/"+area+"/") && strings.HasPrefix(imported, contextPrefix+"domain/") {
									t.Errorf("%s: commercial domains must be independent of %q", relative, imported)
								}
							}
						}
						if boundedContext == "businessaudit" || boundedContext == "commerce" {
							pure = append(pure, "crypto/sha256", "encoding/hex", "encoding/json", "math", "slices")
						}
						if strings.HasPrefix(relative, sourcePrefix+"domain/") && !slices.Contains(pure, imported) {
							t.Errorf("%s: product domain cannot import %q", relative, imported)
						}
						if strings.HasPrefix(imported, modulePath+"app/service/") && !strings.HasPrefix(imported, contextPrefix) {
							t.Errorf("%s: isolated service cannot depend on another product %q", relative, imported)
						}
					}
					switch {
					case strings.HasPrefix(relative, sourcePrefix+"usecase/") &&
						(strings.HasPrefix(imported, contextPrefix+"data/") ||
							strings.HasPrefix(imported, contextPrefix+"service/")):
						t.Errorf("%s: authority use case cannot import %q", relative, imported)
					case strings.HasPrefix(relative, sourcePrefix+"service/") &&
						strings.HasPrefix(imported, contextPrefix+"data/"):
						t.Errorf("%s: authority transport cannot import data adapter %q", relative, imported)
					case strings.HasPrefix(relative, sourcePrefix+"data/") &&
						strings.HasPrefix(imported, contextPrefix+"service/"):
						t.Errorf("%s: authority data adapter cannot import transport %q", relative, imported)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("inspect %s DDD dependencies: %v", boundedContext, err)
			}
		})
	}
}

func TestPaaSApphostingBusinessTypesAvoidAmbiguousNames(t *testing.T) {
	root := repositoryRoot(t)
	apphostingRoot := filepath.Join(root, "app", "service", "paas", "internal", "apphosting")
	forbiddenSuffixes := []string{"Manager", "Helper", "Logic", "DAO", "Model", "DTO"}
	err := filepath.WalkDir(apphostingRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, specification := range general.Specs {
				typeSpec, ok := specification.(*ast.TypeSpec)
				if !ok || !ast.IsExported(typeSpec.Name.Name) {
					continue
				}
				for _, suffix := range forbiddenSuffixes {
					if strings.HasSuffix(typeSpec.Name.Name, suffix) {
						t.Errorf(
							"%s: exported business type %q has ambiguous DDD suffix %q",
							filepath.ToSlash(relative),
							typeSpec.Name.Name,
							suffix,
						)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect PaaS apphosting business names: %v", err)
	}
}

func TestInstallationKeepsGoOnlyClosedLifecycleBoundaries(t *testing.T) {
	root := repositoryRoot(t)
	installationRoot := filepath.Join(root, "app", "service", "installation")
	allowedExternal := map[string]struct{}{
		"github.com/klauspost/compress/zstd": {},
		"github.com/spf13/cobra":             {},
		"github.com/spf13/pflag":             {},
		"golang.org/x/sys/unix":              {},
		"golang.org/x/sys/windows":           {},
	}
	err := filepath.WalkDir(installationRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		switch strings.ToLower(filepath.Ext(path)) {
		case ".py", ".sh", ".ps1", ".bat", ".cmd":
			t.Errorf("%s: installation lifecycle product code must be Go", relative)
			return nil
		case ".go":
		default:
			return nil
		}

		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		osAliases := make(map[string]struct{})
		for _, declaration := range file.Imports {
			imported, err := strconv.Unquote(declaration.Path.Value)
			if err != nil {
				return err
			}
			// The acceptance fixture speaks the real PostgreSQL protocol so a
			// stable host endpoint can survive container role changes. Keep that
			// dependency confined to this test owner; product installation code
			// still has no database client or HA runtime dependency.
			postgresHAFixtureDependency := strings.HasPrefix(
				relative,
				"app/service/installation/test/postgresqlha/",
			) && (imported == "github.com/jackc/pgx/v5" ||
				imported == "github.com/jackc/pgx/v5/pgconn")
			// The signed release fixture proves that the packaged managed
			// products are usable through their native protocols. Keep these
			// clients confined to that cross-product acceptance owner; neither
			// installation production code nor the lifecycle adapters may import
			// them.
			signedManagedProductFixtureDependency := relative ==
				"app/service/installation/test/phase1e2e/gate.go" &&
				(imported == "github.com/go-sql-driver/mysql" ||
					imported == "github.com/jackc/pgx/v5" ||
					imported == "github.com/rabbitmq/amqp091-go")
			if strings.HasPrefix(imported, "k8s.io/") {
				t.Errorf("%s: installation command cannot import Kubernetes CLI closure %q", relative, imported)
			}
			if strings.Contains(strings.Split(imported, "/")[0], ".") &&
				!strings.HasPrefix(imported, modulePath) && !postgresHAFixtureDependency &&
				!signedManagedProductFixtureDependency {
				if _, allowed := allowedExternal[imported]; !allowed {
					nativeSupervisor := strings.HasPrefix(relative, "app/service/installation/internal/localmachine/") &&
						(imported == "github.com/coreos/go-systemd/v22/dbus" || imported == "github.com/godbus/dbus/v5")

					// The installation's clock probe is the sole NTP consumer.
					clockProbe := filepath.ToSlash(filepath.Dir(relative)) == "app/service/installation/internal/cluster" &&
						imported == "github.com/beevik/ntp"
					if !nativeSupervisor && !clockProbe {
						t.Errorf("%s: installation has unapproved external dependency %q", relative, imported)
					}
				}
			}
			if imported == "os" {
				alias := "os"
				if declaration.Name != nil {
					alias = declaration.Name.Name
				}
				osAliases[alias] = struct{}{}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Exit" {
				return true
			}
			identifier, ok := selector.X.(*ast.Ident)
			if !ok {
				return true
			}
			if _, isOS := osAliases[identifier.Name]; isOS &&
				relative != "app/service/installation/cmd/mx/main.go" &&
				relative != "app/service/installation/cmd/matrix-health/main.go" &&
				relative != "app/service/installation/cmd/matrix-platform/main.go" &&
				relative != "app/service/installation/cmd/matrix-verification/main.go" {
				t.Errorf("%s: only installation process entry points may call os.Exit", relative)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("inspect installation dependencies: %v", err)
	}
}

func TestSoftwareTOTPAuthenticatorRemainsAnInstallationTestDependency(t *testing.T) {
	root := repositoryRoot(t)
	const authenticator = "github.com/xiak/matrix/test/totpauthenticator"
	var consumers []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if name == ".git" || name == "build" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.ToLower(filepath.Ext(path)) != ".go" {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, declaration := range file.Imports {
			imported, err := strconv.Unquote(declaration.Path.Value)
			if err != nil {
				return err
			}
			if imported == authenticator {
				relative, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				consumers = append(consumers, filepath.ToSlash(relative))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect software TOTP authenticator consumers: %v", err)
	}
	slices.Sort(consumers)
	want := []string{"app/service/installation/test/phase1e2e/security_mfa.go"}
	if !slices.Equal(consumers, want) {
		t.Fatalf("software TOTP authenticator consumers = %v, want %v", consumers, want)
	}
}

func TestOfflineReleaseAssemblyUsesGoOrchestration(t *testing.T) {
	root := repositoryRoot(t)
	deployRoot := filepath.Join(root, "deploy")
	err := filepath.WalkDir(deployRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".py", ".sh", ".ps1", ".bat", ".cmd":
			t.Errorf("%s: offline release orchestration must be Go", filepath.ToSlash(relative))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect offline release assembly: %v", err)
	}
}

func assertApphostingDDDDependency(t *testing.T, source, imported string) {
	t.Helper()
	const contextPrefix = modulePath + "app/service/paas/internal/apphosting/"

	if strings.HasPrefix(source, "app/service/paas/internal/apphosting/domain/") &&
		(strings.HasPrefix(imported, contextPrefix+"usecase/") ||
			strings.HasPrefix(imported, contextPrefix+"data/") ||
			strings.HasPrefix(imported, contextPrefix+"port/") ||
			strings.HasPrefix(imported, modulePath+"app/adapter/")) {
		t.Errorf("%s: domain cannot import %q", source, imported)
	}

	if strings.HasPrefix(source, "app/service/paas/internal/apphosting/usecase/") &&
		(strings.HasPrefix(imported, contextPrefix+"data/") ||
			strings.HasPrefix(imported, modulePath+"app/adapter/")) {
		t.Errorf("%s: use case cannot import concrete adapter %q", source, imported)
	}
}

func assertAllowedDependency(
	t *testing.T,
	source string,
	imported string,
	declaration *ast.ImportSpec,
) {
	t.Helper()
	_ = declaration

	const solution = "app/service/paas/internal/composition/"
	if strings.HasPrefix(source, solution) && !strings.HasSuffix(source, "_test.go") {
		if strings.HasPrefix(source, solution+"domain/") && !slices.Contains([]string{"cmp", "crypto/rsa", "crypto/x509", "crypto/sha256", "encoding/base64", "encoding/json", "errors", "fmt", "regexp", "slices", "strings", "time"}, imported) {
			t.Errorf("%s: solution calculations may not import %q", source, imported)
		}
		if strings.HasPrefix(source, solution+"usecase/") && (strings.Contains(imported, "/data/") || strings.Contains(imported, "/service/nethttp") || strings.HasPrefix(imported, "github.com/jackc/") || imported == "net/http" || imported == "os/exec") {
			t.Errorf("%s: workflow must use ports for %q", source, imported)
		}
	}

	if strings.HasPrefix(source, "api/") &&
		(strings.HasPrefix(imported, modulePath+"app/") ||
			strings.HasPrefix(imported, modulePath+"deploy/")) {
		t.Errorf("%s: public API cannot import implementation package %q", source, imported)
	}

	if (strings.HasPrefix(source, "api/") || strings.HasPrefix(source, "app/")) &&
		strings.HasPrefix(imported, modulePath+"deploy/") {
		t.Errorf("%s: application code cannot import deployment package %q", source, imported)
	}

	const servicePrefix = modulePath + "app/service/"
	if strings.HasPrefix(imported, servicePrefix) {
		remainder := strings.TrimPrefix(imported, servicePrefix)
		parts := strings.Split(remainder, "/")
		if len(parts) >= 2 && parts[1] == "internal" {
			ownerPrefix := "app/service/" + parts[0] + "/"
			if !strings.HasPrefix(source, ownerPrefix) {
				t.Errorf(
					"%s: service internal package %q is owned by %s",
					source,
					imported,
					ownerPrefix,
				)
			}
		}
	}

	if strings.HasPrefix(source, "app/service/") &&
		strings.HasPrefix(imported, modulePath+"app/adapter/") &&
		!strings.HasSuffix(source, "_test.go") &&
		!isServiceCompositionRoot(source) {
		t.Errorf(
			"%s: concrete adapter %q may only be imported by an owning service cmd package",
			source,
			imported,
		)
	}

	if !strings.HasSuffix(source, "_test.go") &&
		strings.HasPrefix(source, "app/service/devops/internal/delivery/usecase/") &&
		strings.HasPrefix(imported, modulePath+"app/service/devops/internal/delivery/data/") {
		t.Errorf(
			"%s: DevOps delivery use case cannot import concrete data adapter %q",
			source,
			imported,
		)
	}

	if executorGatewaySource(source) && executorGatewayAuthority(imported) {
		t.Errorf(
			"%s: executor gateway boundary cannot import authority-bearing package %q",
			source,
			imported,
		)
	}

	if buildWorkerSource(source) && buildWorkerAuthority(imported) {
		t.Errorf(
			"%s: build worker boundary cannot import unrelated authority-bearing package %q",
			source,
			imported,
		)
	}

	if checkReporterSource(source) && checkReporterAuthority(imported) {
		t.Errorf(
			"%s: check reporter boundary cannot import unrelated authority-bearing package %q",
			source,
			imported,
		)
	}

	if runnerSource(source) && runnerAuthority(imported) {
		t.Errorf(
			"%s: runner boundary cannot import unrelated authority-bearing package %q",
			source,
			imported,
		)
	}
}

func buildWorkerSource(source string) bool {
	return !strings.HasSuffix(source, "_test.go") && strings.HasPrefix(
		source,
		"app/service/devops/cmd/matrix-devops-build-worker/",
	)
}

func buildWorkerAuthority(imported string) bool {
	if imported == "os/exec" || strings.HasPrefix(imported, "github.com/docker/") ||
		strings.HasPrefix(imported, "k8s.io/") {
		return true
	}
	for _, forbidden := range []string{
		modulePath + "app/service/paas/",
		modulePath + "app/service/iam/",
		modulePath + "app/service/audit/",
		modulePath + "app/service/devops/internal/delivery/data/audithttp",
		modulePath + "app/service/devops/internal/delivery/data/executorspoolfile",
		modulePath + "app/service/devops/internal/delivery/data/gitea",
		modulePath + "app/service/devops/internal/delivery/data/gitlab",
		modulePath + "app/service/devops/internal/delivery/data/sourcegit",
		modulePath + "app/service/devops/internal/delivery/data/iamhttp",
		modulePath + "app/service/devops/internal/delivery/data/paashttp",
		modulePath + "app/service/devops/internal/delivery/data/runnerjournalfile",
		modulePath + "app/service/devops/internal/delivery/data/sourcecredentialfile",
	} {
		if strings.HasPrefix(imported, forbidden) {
			return true
		}
	}
	return false
}

func checkReporterSource(source string) bool {
	return !strings.HasSuffix(source, "_test.go") && strings.HasPrefix(
		source,
		"app/service/devops/cmd/matrix-devops-check-reporter/",
	)
}

func checkReporterAuthority(imported string) bool {
	if imported == "os/exec" || strings.HasPrefix(imported, "github.com/docker/") ||
		strings.HasPrefix(imported, "k8s.io/") {
		return true
	}
	// Only the reviewed providers are wired into this process. In particular
	// it cannot import a fetch, observer, account or execution use case.
	if !strings.HasPrefix(imported, modulePath+"app/service/") {
		return false
	}
	switch imported {
	case modulePath + "app/service/devops/internal/delivery/data/gitea",
		modulePath + "app/service/devops/internal/delivery/data/gitlab",
		modulePath + "app/service/devops/internal/delivery/data/postgres",
		modulePath + "app/service/devops/internal/delivery/data/sourcecredentialfile",
		modulePath + "app/service/devops/internal/delivery/data/sourcetrustfile",
		modulePath + "app/service/devops/internal/delivery/usecase/checkreporting",
		modulePath + "app/service/devops/sourcecredential",
		modulePath + "app/service/internal/processconfig",
		modulePath + "app/service/internal/processhttp":
		return false
	}
	return true
}

func executorGatewaySource(source string) bool {
	if strings.HasSuffix(source, "_test.go") {
		return false
	}
	return strings.HasPrefix(
		source,
		"app/service/devops/cmd/matrix-devops-executor-gateway/",
	) || strings.HasPrefix(
		source,
		"app/service/devops/internal/delivery/data/executorgatewayhttp/",
	) || strings.HasPrefix(
		source,
		"app/service/devops/internal/delivery/data/executorspoolfile/",
	)
}

func executorGatewayAuthority(imported string) bool {
	if imported == "os/exec" || strings.HasPrefix(imported, "github.com/jackc/pgx/") ||
		strings.HasPrefix(imported, "github.com/docker/") ||
		strings.HasPrefix(imported, "k8s.io/") {
		return true
	}
	for _, forbidden := range []string{
		modulePath + "app/service/paas/",
		modulePath + "app/service/iam/",
		modulePath + "app/service/audit/",
		modulePath + "app/service/devops/internal/delivery/usecase/",
		modulePath + "app/service/devops/internal/delivery/data/audithttp",
		modulePath + "app/service/devops/internal/delivery/data/gitea",
		modulePath + "app/service/devops/internal/delivery/data/gitlab",
		modulePath + "app/service/devops/internal/delivery/data/sourcegit",
		modulePath + "app/service/devops/internal/delivery/data/iamhttp",
		modulePath + "app/service/devops/internal/delivery/data/paashttp",
		modulePath + "app/service/devops/internal/delivery/data/postgres",
		modulePath + "app/service/devops/internal/delivery/data/sourcearchivefile",
		modulePath + "app/service/devops/internal/delivery/data/sourcecredentialfile",
	} {
		if strings.HasPrefix(imported, forbidden) {
			return true
		}
	}
	return false
}

func runnerSource(source string) bool {
	return !strings.HasSuffix(source, "_test.go") && strings.HasPrefix(
		source,
		"app/service/devops/cmd/matrix-devops-runner/",
	)
}

func runnerAuthority(imported string) bool {
	if imported == "database/sql" || imported == "os/exec" ||
		strings.HasPrefix(imported, "github.com/jackc/pgx/") ||
		strings.HasPrefix(imported, "github.com/docker/") ||
		strings.HasPrefix(imported, "k8s.io/") {
		return true
	}
	if !strings.HasPrefix(imported, modulePath+"app/service/") {
		return false
	}
	for _, allowed := range []string{
		modulePath + "app/service/devops/internal/delivery/data/executorgatewayhttp",
		modulePath + "app/service/devops/internal/delivery/data/runnerjournalfile",
		modulePath + "app/service/devops/internal/delivery/data/runnersandboxdocker",
		modulePath + "app/service/devops/internal/delivery/data/runnerworkspacefile",
		modulePath + "app/service/devops/internal/delivery/usecase/runnerexecution",
		modulePath + "app/service/internal/processhttp",
		modulePath + "app/service/internal/processmtls",
	} {
		if imported == allowed {
			return false
		}
	}
	return true
}

func isThirdPartyImport(imported string) bool {
	if strings.HasPrefix(imported, modulePath) {
		return false
	}
	first, _, _ := strings.Cut(imported, "/")
	return strings.Contains(first, ".")
}

func isServiceCompositionRoot(source string) bool {
	parts := strings.Split(source, "/")
	return len(parts) >= 5 &&
		parts[0] == "app" &&
		parts[1] == "service" &&
		parts[3] == "cmd"
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}
