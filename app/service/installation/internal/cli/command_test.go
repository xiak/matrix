package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/service/devops/sourcecredential"
	"github.com/xiak/matrix/app/service/installation/internal/lifecycle"
)

func TestPlatformCredentialRecoveryHasExplicitResumeAndNoAuthoritySelectors(t *testing.T) {
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{"--format", "json", "platform", "recover-credentials", "--root", "/srv/platform", "--resume"},
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
		testBackends(backendFunc(func(_ context.Context, request Request) (Result, error) {
			if request.Subject != SubjectPlatform || request.Action != lifecycle.ActionRecoverCredentials ||
				!request.Resume || request.RecoveryInput != "" {
				t.Fatal("credential recovery resume lost its closed intent")
			}
			return Result{State: "PASSWORD_CHANGE_REQUIRED", CorrelationID: "cmd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
		})))
	if exit != ExitSuccess || !strings.Contains(out.String(), `"action":"RECOVER_CREDENTIALS"`) ||
		strings.Contains(out.String(), "/srv/") || errOut.Len() != 0 {
		t.Fatal("credential recovery did not return a sanitized platform result")
	}
	for _, extra := range [][]string{
		nil,
		{"--recovery-input", " "},
		{"--resume", "--recovery-input", "/private/recovery.json"},
		{"--password", "raw-secret-value"},
		{"--recovery-input", "/private/recovery.json", "--principal-id", "principal-other"},
		{"--recovery-input", "/private/recovery.json", "--organization-id", "organization-other"},
		{"--recovery-input", "/private/recovery.json", "--database-dsn", "postgres://secret@wrong-host/foreign"},
		{"--recovery-input", "/private/recovery.json", "--backup", "backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"--recovery-input", "/private/recovery.json", "--force"},
	} {
		out.Reset()
		errOut.Reset()
		args := append([]string{"--format", "json", "platform", "recover-credentials", "--root", "/srv/platform"}, extra...)
		exit := Run(context.Background(), args, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
			testBackends(backendFunc(func(context.Context, Request) (Result, error) {
				t.Fatal("invalid recovery input reached the backend")
				return Result{}, nil
			})))
		if exit != ExitInvalidInput || out.Len() != 0 || strings.Contains(errOut.String(), "raw-secret-value") ||
			strings.Contains(errOut.String(), "wrong-host") || strings.Contains(errOut.String(), "/private/") {
			t.Fatal("credential recovery accepted an unrelated authority selector or exposed raw input")
		}
	}
	for _, args := range [][]string{
		{"node", "recover-credentials", "--root", "/srv/node", "--resume"},
		{"platform", "recover", "--root", "/srv/platform", "--recovery-input", "/private/recovery.json"},
		{"platform", "status", "--root", "/srv/platform", "--resume"},
	} {
		out.Reset()
		errOut.Reset()
		if Run(context.Background(), args, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
			testBackends(backendFunc(func(context.Context, Request) (Result, error) {
				t.Fatal("credential recovery crossed a command purpose")
				return Result{}, nil
			}))) != ExitInvalidInput {
			t.Fatal("credential recovery entered a different command purpose")
		}
	}
}

func TestNodeCommandsStaySeparateAndRequireProtectedEnrollment(t *testing.T) {
	for _, action := range []string{"install", "start", "verify", "status", "rotate-credentials", "upgrade", "rollback", "support"} {
		t.Run(action, func(t *testing.T) {
			var request Request
			backend := backendFunc(func(_ context.Context, value Request) (Result, error) {
				request = value
				return Result{State: "READY", ExecutionTargetID: "target-a"}, nil
			})
			args := []string{"--format", "json", "node", action, "--root", "/srv/node"}
			if action == "install" {
				args = append(args, "--bundle", "/media/node", "--trust-key", "/media/trust.json", "--join", "/private/join.json")
			}
			if action == "rotate-credentials" {
				args = append(args, "--configuration", "/private/enrollment.json", "--expected-configuration-digest", "sha256:"+strings.Repeat("a", 64))
			}
			if action == "upgrade" {
				args = append(args, "--bundle", "/media/node-successor")
			}
			if action == "support" {
				args = append(args, "--output", "/srv/node/support/snapshot.json")
			}
			var out, errOut bytes.Buffer
			exit := Run(context.Background(), args, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
			if exit != ExitSuccess || request.Subject != SubjectNode || request.Action != lifecycle.Action(strings.ReplaceAll(strings.ToUpper(action), "-", "_")) {
				t.Fatalf("node request not routed: %d / %#v / %s", exit, request, errOut.String())
			}
			if action == "rotate-credentials" && !request.RevokePreviousCredentials {
				t.Fatal("node rotation defaulted to retaining the previous trust set")
			}
			if action == "install" && request.Join != "/private/join.json" {
				t.Fatal("node install lost its one-time join input")
			}
			if action == "support" && request.SupportOutput != "/srv/node/support/snapshot.json" {
				t.Fatal("node support lost its explicit evidence destination")
			}
			var result successEnvelope
			if json.Unmarshal(out.Bytes(), &result) != nil || result.Kind != "NodeCommandResult" || result.Result.ExecutionTargetID != "target-a" {
				t.Fatal("node result lost its scope")
			}
		})
	}
	for _, args := range [][]string{
		{"node", "install", "--root", "/srv/node", "--bundle", "/media/node", "--trust-key", "/media/trust.json"},
		{"node", "install", "--root", "/srv/node", "--bundle", "/media/node", "--trust-key", "/media/trust.json", "--configuration", "/private/enrollment.json"},
		{"node", "backup", "--root", "/srv/node"},
		{"node", "recover", "--root", "/srv/node"},
		{"node", "start", "--root", "/srv/node", "--configuration", "/private/other.json"},
		{"platform", "install", "--root", "/srv/platform", "--configuration", "/private/enrollment.json"},
		{"platform", "rotate-credentials", "--root", "/srv/platform"},
		{"node", "rotate-credentials", "--root", "/srv/node", "--configuration", "/private/enrollment.json"},
		{"node", "rotate-credentials", "--root", "/srv/node", "--configuration", "/private/enrollment.json", "--expected-configuration-digest", "../credentials"},
		{"node", "upgrade", "--root", "/srv/node"},
		{"node", "upgrade", "--root", "/srv/node", "--bundle", "/media/node", "--resume"},
		{"node", "upgrade", "--root", "/srv/node", "--bundle", "/media/node", "--configuration", "/private/enrollment.json"},
		{"node", "upgrade", "--root", "/srv/node", "--bundle", "/media/node", "--trust-key", "/private/other-trust"},
		{"node", "rollback", "--root", "/srv/node", "--bundle", "/media/node"},
		{"node", "rollback", "--root", "/srv/node", "--backup", "backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"node", "rollback", "--root", "/srv/node", "--force"},
		{"node", "support", "--root", "/srv/node"},
		{"node", "support", "--root", "/srv/node", "--output", "/srv/node/support/snapshot.json", "--configuration", "/private/other.json"},
		{"node", "support", "--root", "/srv/node", "--output", "/srv/node/support/snapshot.json", "--bundle", "/media/other"},
		{"node", "support", "--root", "/srv/node", "--output", "/srv/node/support/snapshot.json", "--force"},
	} {
		var out, errOut bytes.Buffer
		exit := Run(context.Background(), append([]string{"--format", "json"}, args...), Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
			testBackends(backendFunc(func(context.Context, Request) (Result, error) {
				t.Fatal("invalid command reached backend")
				return Result{}, nil
			})))
		if exit != ExitInvalidInput || out.Len() != 0 {
			t.Fatalf("invalid node input accepted: %v", args)
		}
	}
}

func TestNodeUpgradeResumeUsesOnlyItsSealedIntent(t *testing.T) {
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{"node", "upgrade", "--root", "/srv/node", "--resume"},
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
		testBackends(backendFunc(func(_ context.Context, request Request) (Result, error) {
			if request != (Request{Subject: SubjectNode, Action: lifecycle.ActionUpgrade, Root: "/srv/node", Resume: true}) {
				t.Fatal("node upgrade resume accepted another release selector")
			}
			return Result{State: "READY"}, nil
		})))
	if exit != ExitSuccess || errOut.Len() != 0 {
		t.Fatal("node upgrade resume did not reach its purpose-bound backend")
	}
}

func TestNodeSameTrustRenewalRequiresExplicitOptOut(t *testing.T) {
	var out, errOut bytes.Buffer
	expected := "sha256:" + strings.Repeat("a", 64)
	exit := Run(context.Background(), []string{"node", "rotate-credentials", "--root", "/srv/node",
		"--configuration", "/private/enrollment.json", "--expected-configuration-digest", expected, "--revoke-previous=false"},
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
		testBackends(backendFunc(func(_ context.Context, request Request) (Result, error) {
			if request.Action != lifecycle.ActionRotateCredentials || request.RevokePreviousCredentials || request.ExpectedConfigurationDigest != expected {
				t.Fatal("explicit renewal policy was lost")
			}
			return Result{State: "READY", ConfigurationDigest: expected}, nil
		})))
	if exit != ExitSuccess || !strings.Contains(out.String(), expected) || strings.Contains(out.String(), "/private/") {
		t.Fatal("node result omitted its usable commitment or exposed an input path")
	}
}

func TestPlatformNodeConfigurationHasExplicitPurposeBoundResume(t *testing.T) {
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{"platform", "configure-nodes", "--root", "/srv/platform", "--resume"}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backendFunc(func(_ context.Context, request Request) (Result, error) {
		if request.Subject != SubjectPlatform || request.Action != lifecycle.ActionConfigureNodes || !request.Resume || request.Configuration != "" || request.ExpectedConfigurationDigest != "" {
			t.Fatal("node configuration resume changed purpose")
		}
		return Result{State: "READY"}, nil
	})))
	if exit != ExitSuccess {
		t.Fatal("valid resume rejected")
	}
	for _, args := range [][]string{
		{"platform", "configure-nodes", "--root", "/srv/platform"},
		{"platform", "configure-nodes", "--root", "/srv/platform", "--configuration", "/private/nodes.json"},
		{"platform", "configure-nodes", "--root", "/srv/platform", "--resume", "--configuration", "/private/nodes.json"},
		{"platform", "configure-nodes", "--root", "/srv/platform", "--resume", "--endpoint", "https://127.0.0.1:1"},
		{"platform", "configure-nodes", "--root", "/srv/platform", "--resume", "--principal-id", "caller"},
		{"node", "configure-nodes", "--root", "/srv/node", "--resume"},
	} {
		out.Reset()
		errOut.Reset()
		if Run(context.Background(), args, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backendFunc(func(context.Context, Request) (Result, error) {
			t.Fatal("unsafe node input reached backend")
			return Result{}, nil
		}))) != ExitInvalidInput {
			t.Fatal("ambiguous node configuration input accepted")
		}
	}
}

func TestPlatformCommandSurfaceBuildsExactRequests(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want Request
	}{
		{"install", []string{"platform", "install", "--bundle", "/media/release", "--root", "/srv/matrix", "--trust-key", "/media/trust.json", "--security-mail-configuration", "/media/security-mail.json", "--northbound-origin", "http://matrix.example.test:8080"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionInstall, Root: "/srv/matrix", Bundle: "/media/release", TrustKey: "/media/trust.json", SecurityMailConfiguration: "/media/security-mail.json", NorthboundOrigin: "http://matrix.example.test:8080"}},
		{"install HTTPS default port", []string{"platform", "install", "--bundle", "/media/release", "--root", "/srv/matrix", "--trust-key", "/media/trust.json", "--security-mail-configuration", "/media/security-mail.json", "--northbound-origin", "https://matrix.example.test"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionInstall, Root: "/srv/matrix", Bundle: "/media/release", TrustKey: "/media/trust.json", SecurityMailConfiguration: "/media/security-mail.json", NorthboundOrigin: "https://matrix.example.test"}},
		{"verify", []string{"platform", "verify", "--root", "/srv/matrix"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionVerify, Root: "/srv/matrix"}},
		{"status", []string{"platform", "status", "--root", "/srv/matrix"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionStatus, Root: "/srv/matrix"}},
		{"backup", []string{"platform", "backup", "--root", "/srv/matrix"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionBackup, Root: "/srv/matrix"}},
		{"upgrade", []string{"platform", "upgrade", "--bundle", "/media/release-b", "--root", "/srv/matrix", "--security-mail-configuration", "/media/security-mail.json"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionUpgrade, Root: "/srv/matrix", Bundle: "/media/release-b", SecurityMailConfiguration: "/media/security-mail.json"}},
		{"rollback", []string{"platform", "rollback", "--root", "/srv/matrix"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionRollback, Root: "/srv/matrix"}},
		{"recover", []string{"platform", "recover", "--root", "/srv/matrix", "--backup", "backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionRecover, Root: "/srv/matrix", BackupID: "backup-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		{"support", []string{"platform", "support", "--root", "/srv/matrix", "--output", "/safe/support.json"}, Request{Subject: SubjectPlatform, Action: lifecycle.ActionSupport, Root: "/srv/matrix", SupportOutput: "/safe/support.json"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got Request
			backend := backendFunc(func(_ context.Context, request Request) (Result, error) {
				got = request
				return Result{State: "READY", ReleaseID: "matrix-v0.1.0-aaaaaaaaaaaa"}, nil
			})
			var out, errOut bytes.Buffer
			command, err := NewCommand(
				Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
				testBackends(backend),
			)
			if err != nil {
				t.Fatalf("construct command: %v", err)
			}
			command.SetArgs(test.args)
			if err := command.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("execute command: %v", err)
			}
			if got != test.want {
				t.Fatalf("backend request = %#v, want %#v", got, test.want)
			}
			if errOut.Len() != 0 || !strings.HasPrefix(out.String(), string(test.want.Action)+" SUCCEEDED") {
				t.Fatalf("command output = %q / %q", out.String(), errOut.String())
			}
		})
	}
}

func TestPlatformCommandNamesHaveNoCompatibilityAliases(t *testing.T) {
	command, err := NewCommand(
		Streams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard},
		testBackends(backendFunc(func(context.Context, Request) (Result, error) {
			return Result{State: "READY"}, nil
		})),
	)
	if err != nil {
		t.Fatalf("construct command: %v", err)
	}
	platform, _, err := command.Find([]string{"platform"})
	if err != nil {
		t.Fatalf("find platform command: %v", err)
	}
	got := make([]string, 0, len(platform.Commands()))
	for _, child := range platform.Commands() {
		if len(child.Aliases) != 0 {
			t.Fatalf("command %q has compatibility aliases %v", child.Name(), child.Aliases)
		}
		got = append(got, child.Name())
	}
	slices.Sort(got)
	want := []string{"backup", "cluster", "configure-nodes", "install", "recover", "recover-credentials", "rollback", "status", "support", "upgrade", "verify"}
	if !slices.Equal(got, want) {
		t.Fatalf("platform command surface = %v, want %v", got, want)
	}
	if command.PersistentFlags().Lookup("output") != nil || command.PersistentFlags().Lookup("format") == nil {
		t.Fatal("global output contract must use --format and not support's --output")
	}
}

func TestSourceCredentialCommandSurfaceBuildsExactRequests(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want SourceCredentialRequest
	}{
		{
			name: "apply webhook",
			args: []string{
				"devops", "source-credential", "apply", "--root", "/srv/matrix",
				"--tenant", "tenant:one", "--purpose", "WEBHOOK",
				"--reference", "webhook:v1", "--from-file", "/secure/webhook",
			},
			want: SourceCredentialRequest{
				Operation: SourceCredentialApply, Root: "/srv/matrix", TenantID: "tenant:one",
				Purpose: sourcecredential.PurposeWebhook, Reference: "webhook:v1",
				FromFile: "/secure/webhook",
			},
		},
		{
			name: "apply GitLab API credential",
			args: []string{
				"devops", "source-credential", "apply", "--root", "/srv/matrix",
				"--tenant", "tenant-one", "--purpose", "GITLAB_API",
				"--connection-id", "gitlab-team", "--endpoint-origin", "https://gitlab.example.org",
				"--reference", "team.v1", "--from-file", "/secure/project-api",
			},
			want: SourceCredentialRequest{
				Operation: SourceCredentialApply, Root: "/srv/matrix", TenantID: "tenant-one",
				ConnectionID: "gitlab-team", EndpointOrigin: "https://gitlab.example.org",
				Purpose: sourcecredential.PurposeGitLabAPI, Reference: "team.v1", FromFile: "/secure/project-api",
			},
		},
		{
			name: "apply fetch",
			args: []string{
				"devops", "source-credential", "apply", "--root", "/srv/matrix",
				"--tenant", "tenant-one", "--purpose", "FETCH",
				"--reference", "fetch.v1", "--from-file", "/secure/fetch",
			},
			want: SourceCredentialRequest{
				Operation: SourceCredentialApply, Root: "/srv/matrix", TenantID: "tenant-one",
				Purpose: sourcecredential.PurposeFetch, Reference: "fetch.v1",
				FromFile: "/secure/fetch",
			},
		},
		{
			name: "retire previous",
			args: []string{
				"devops", "source-credential", "retire-previous", "--root", "/srv/matrix",
				"--tenant", "tenant-one", "--purpose", "WEBHOOK",
				"--reference", "webhook.v1",
			},
			want: SourceCredentialRequest{
				Operation: SourceCredentialRetirePrevious, Root: "/srv/matrix",
				TenantID: "tenant-one", Purpose: sourcecredential.PurposeWebhook,
				Reference: "webhook.v1",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got SourceCredentialRequest
			sourceBackend := sourceCredentialBackendFunc(func(
				_ context.Context,
				request SourceCredentialRequest,
			) (SourceCredentialResult, error) {
				got = request
				state := "APPLIED"
				if request.Operation == SourceCredentialRetirePrevious {
					state = "PREVIOUS_RETIRED"
				}
				return sourceCredentialResult(request, state), nil
			})
			var out, errOut bytes.Buffer
			command, err := NewCommand(
				Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
				Backends{Platform: noopPlatformBackend(), Node: noopPlatformBackend(), SourceCredential: sourceBackend, SourceTrust: noopSourceTrustBackend(), RunnerNode: noopRunnerNodeBackend()},
			)
			if err != nil {
				t.Fatal(err)
			}
			command.SetArgs(test.args)
			if err := command.ExecuteContext(context.Background()); err != nil {
				t.Fatalf("execute source credential command: %v", err)
			}
			if got != test.want {
				t.Fatalf("source credential request=%#v want=%#v", got, test.want)
			}
			if errOut.Len() != 0 || !strings.Contains(out.String(), "tenant="+test.want.TenantID) ||
				test.want.FromFile != "" && strings.Contains(out.String(), test.want.FromFile) {
				t.Fatalf("source credential output=%q / %q", out.String(), errOut.String())
			}
		})
	}
}

func TestSourceCredentialCommandsHaveNoAliasesOrSecretArgument(t *testing.T) {
	command, err := NewCommand(
		Streams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard},
		testBackends(noopPlatformBackend()),
	)
	if err != nil {
		t.Fatal(err)
	}
	source, _, err := command.Find([]string{"devops", "source-credential"})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(source.Commands()))
	for _, child := range source.Commands() {
		if len(child.Aliases) != 0 || child.Flags().Lookup("value") != nil ||
			child.Flags().Lookup("secret") != nil {
			t.Fatalf("unsafe source credential surface on %q", child.Name())
		}
		got = append(got, child.Name())
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"apply", "retire-previous"}) {
		t.Fatalf("source credential commands=%v", got)
	}
}

func TestSourceCredentialJSONAndFailureNeverExposeNativeMaterial(t *testing.T) {
	requestArgs := []string{
		"--format", "json", "devops", "source-credential", "apply",
		"--root", "/srv/matrix", "--tenant", "tenant-one", "--purpose", "REPORT",
		"--reference", "report.v1", "--from-file", "/secure/report-token",
	}
	sourceBackend := sourceCredentialBackendFunc(func(
		_ context.Context,
		request SourceCredentialRequest,
	) (SourceCredentialResult, error) {
		return sourceCredentialResult(request, "UNCHANGED"), nil
	})
	var out, errOut bytes.Buffer
	exit := Run(
		context.Background(), requestArgs,
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
		Backends{Platform: noopPlatformBackend(), Node: noopPlatformBackend(), SourceCredential: sourceBackend, SourceTrust: noopSourceTrustBackend(), RunnerNode: noopRunnerNodeBackend()},
	)
	if exit != ExitSuccess || errOut.Len() != 0 ||
		strings.Contains(out.String(), "/secure/report-token") {
		t.Fatalf("source credential success exit=%d output=%q / %q", exit, out.String(), errOut.String())
	}
	var envelope sourceCredentialSuccessEnvelope
	if err := json.Unmarshal(out.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Kind != "SourceCredentialCommandResult" ||
		envelope.Action != actionSourceCredentialApply || envelope.Result.State != "UNCHANGED" ||
		envelope.Result.Purpose != sourcecredential.PurposeReport {
		t.Fatalf("source credential envelope=%#v", envelope)
	}

	sourceBackend = sourceCredentialBackendFunc(func(
		context.Context, SourceCredentialRequest,
	) (SourceCredentialResult, error) {
		return SourceCredentialResult{}, errors.New(
			"report-secret-value /secure/report-token: native filesystem failure",
		)
	})
	out.Reset()
	errOut.Reset()
	exit = Run(
		context.Background(), requestArgs,
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
		Backends{Platform: noopPlatformBackend(), Node: noopPlatformBackend(), SourceCredential: sourceBackend, SourceTrust: noopSourceTrustBackend(), RunnerNode: noopRunnerNodeBackend()},
	)
	if exit != ExitInternal || out.Len() != 0 ||
		strings.Contains(errOut.String(), "report-secret-value") ||
		strings.Contains(errOut.String(), "/secure") ||
		strings.Contains(errOut.String(), "filesystem") {
		t.Fatalf("native source credential failure leaked: exit=%d output=%q", exit, errOut.String())
	}
}

func TestSourceCredentialUsageFailsBeforeBackend(t *testing.T) {
	called := false
	sourceBackend := sourceCredentialBackendFunc(func(
		context.Context, SourceCredentialRequest,
	) (SourceCredentialResult, error) {
		called = true
		return SourceCredentialResult{}, nil
	})
	for name, args := range map[string][]string{
		"apply missing file": {
			"devops", "source-credential", "apply", "--root", "/srv/matrix",
			"--tenant", "tenant-one", "--purpose", "WEBHOOK", "--reference", "webhook.v1",
		},
		"retire fetch": {
			"devops", "source-credential", "retire-previous", "--root", "/srv/matrix",
			"--tenant", "tenant-one", "--purpose", "FETCH", "--reference", "fetch.v1",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			exit := Run(
				context.Background(), args,
				Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut},
				Backends{Platform: noopPlatformBackend(), Node: noopPlatformBackend(), SourceCredential: sourceBackend, SourceTrust: noopSourceTrustBackend(), RunnerNode: noopRunnerNodeBackend()},
			)
			if exit != ExitInvalidInput || out.Len() != 0 ||
				!strings.Contains(errOut.String(), "INVALID_COMMAND_INPUT") {
				t.Fatalf("usage exit=%d output=%q / %q", exit, out.String(), errOut.String())
			}
		})
	}
	if called {
		t.Fatal("source credential backend was called for invalid usage")
	}
}

func TestSourceTrustCommandsBuildExactClosedRequests(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		want  SourceTrustRequest
		state string
	}{
		{
			name: "apply",
			args: []string{
				"--format", "json", "devops", "source-trust", "apply",
				"--root", "/srv/matrix", "--tenant", "tenant-one",
				"--endpoint-origin", "https://git.internal.example:3443",
				"--from-file", "/secure/provider-ca.pem",
			},
			want: SourceTrustRequest{
				Operation: SourceTrustApply, Root: "/srv/matrix", TenantID: "tenant-one",
				EndpointOrigin: "https://git.internal.example:3443",
				FromFile:       "/secure/provider-ca.pem",
			},
			state: "APPLIED",
		},
		{
			name: "remove",
			args: []string{
				"--format", "json", "devops", "source-trust", "remove",
				"--root", "/srv/matrix", "--tenant", "tenant-one",
				"--endpoint-origin", "https://git.internal.example:3443",
			},
			want: SourceTrustRequest{
				Operation: SourceTrustRemove, Root: "/srv/matrix", TenantID: "tenant-one",
				EndpointOrigin: "https://git.internal.example:3443",
			},
			state: "REMOVED",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got SourceTrustRequest
			backend := sourceTrustBackendFunc(func(
				_ context.Context,
				request SourceTrustRequest,
			) (SourceTrustResult, error) {
				got = request
				return SourceTrustResult{
					State: test.state, TenantID: request.TenantID,
					EndpointOrigin: request.EndpointOrigin,
				}, nil
			})
			backends := testBackends(noopPlatformBackend())
			backends.SourceTrust = backend
			var out, errOut bytes.Buffer
			exit := Run(
				context.Background(), test.args,
				Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, backends,
			)
			if exit != ExitSuccess || got != test.want || errOut.Len() != 0 {
				t.Fatalf("source trust result=%d request=%#v output=%q", exit, got, errOut.String())
			}
			if test.want.FromFile != "" && strings.Contains(out.String(), test.want.FromFile) ||
				!strings.Contains(out.String(), `"kind":"SourceTrustCommandResult"`) ||
				!strings.Contains(out.String(), `"endpointOrigin":"https://git.internal.example:3443"`) {
				t.Fatalf("source trust output=%q", out.String())
			}
		})
	}
}

func TestSourceTrustSurfaceRejectsMaterialAndNoncanonicalOrigin(t *testing.T) {
	command, err := NewCommand(
		Streams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard},
		testBackends(noopPlatformBackend()),
	)
	if err != nil {
		t.Fatal(err)
	}
	trust, _, err := command.Find([]string{"devops", "source-trust"})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(trust.Commands()))
	for _, child := range trust.Commands() {
		for _, forbidden := range []string{"certificate", "pem", "value", "secret"} {
			if child.Flags().Lookup(forbidden) != nil {
				t.Fatalf("source trust command %q exposes --%s", child.Name(), forbidden)
			}
		}
		got = append(got, child.Name())
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"apply", "remove"}) {
		t.Fatalf("source trust commands=%v", got)
	}

	called := false
	backends := testBackends(noopPlatformBackend())
	backends.SourceTrust = sourceTrustBackendFunc(func(
		context.Context, SourceTrustRequest,
	) (SourceTrustResult, error) {
		called = true
		return SourceTrustResult{}, nil
	})
	var out, errOut bytes.Buffer
	exit := Run(
		context.Background(), []string{
			"devops", "source-trust", "apply", "--root", "/srv/matrix",
			"--tenant", "tenant-one", "--endpoint-origin", "http://git.internal.example",
			"--from-file", "/secure/provider-ca.pem",
		},
		Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, backends,
	)
	if exit != ExitInvalidInput || called || out.Len() != 0 ||
		!strings.Contains(errOut.String(), "INVALID_COMMAND_INPUT") {
		t.Fatalf("invalid source trust result=%d called=%t output=%q", exit, called, errOut.String())
	}
}

func TestRunnerNodeCommandsBuildClosedRequests(t *testing.T) {
	serverCAPin := "sha256:" + strings.Repeat("a", 64)
	runnerCAPin := "sha256:" + strings.Repeat("b", 64)
	tests := []struct {
		name string
		args []string
		want RunnerNodeRequest
	}{
		{
			name: "export",
			args: []string{"devops", "runner-node", "export-release", "--root", "/srv/matrix", "--output", "/media/runner-release"},
			want: RunnerNodeRequest{Operation: RunnerNodeExportRelease, Root: "/srv/matrix", Output: "/media/runner-release"},
		},
		{
			name: "request",
			args: []string{
				"devops", "runner-node", "request", "--root", "/srv/matrix-runner",
				"--release", "/media/runner-release", "--trust-key", "/media/release-trust.json",
				"--installation", "mxi-11111111111111111111111111111111",
				"--node", "runner-one", "--slots", "4",
				"--gateway-origin", "https://192.0.2.10:8444",
				"--server-ca-fingerprint", serverCAPin,
				"--runner-ca-fingerprint", runnerCAPin,
			},
			want: RunnerNodeRequest{
				Operation: RunnerNodeCreateRequest, Root: "/srv/matrix-runner",
				Release: "/media/runner-release", TrustKey: "/media/release-trust.json",
				InstallationID: "mxi-11111111111111111111111111111111",
				NodeID:         "runner-one", Slots: 4, GatewayOrigin: "https://192.0.2.10:8444",
				ServerCAPin: serverCAPin, RunnerCAPin: runnerCAPin,
			},
		},
		{
			name: "enroll",
			args: []string{
				"devops", "runner-node", "enroll", "--root", "/srv/matrix",
				"--request", "/media/enrollment-request.json",
				"--output", "/media/enrollment.json",
			},
			want: RunnerNodeRequest{
				Operation: RunnerNodeEnroll, Root: "/srv/matrix",
				RequestFile: "/media/enrollment-request.json", Output: "/media/enrollment.json",
			},
		},
		{
			name: "install",
			args: []string{
				"devops", "runner-node", "install", "--root", "/srv/matrix-runner",
				"--release", "/media/runner-release", "--trust-key", "/media/release-trust.json",
				"--enrollment", "/media/enrollment.json",
			},
			want: RunnerNodeRequest{
				Operation: RunnerNodeInstall, Root: "/srv/matrix-runner",
				Release: "/media/runner-release", TrustKey: "/media/release-trust.json",
				EnrollmentFile: "/media/enrollment.json",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got RunnerNodeRequest
			backend := runnerNodeBackendFunc(func(
				_ context.Context, request RunnerNodeRequest,
			) (RunnerNodeResult, error) {
				got = request
				result := RunnerNodeResult{
					State: "EXPORTED", ReleaseID: "matrix-v0.1.0-aaaaaaaaaaaa",
					ServerCAPin: serverCAPin, RunnerCAPin: runnerCAPin,
				}
				if request.Operation != RunnerNodeExportRelease {
					result.ServerCAPin = ""
					result.RunnerCAPin = ""
					result.State = "ENROLLED"
					if request.Operation == RunnerNodeCreateRequest {
						result.State = "REQUESTED"
					} else if request.Operation == RunnerNodeInstall {
						result.State = "INSTALLED"
					}
					result.InstallationID = "mxi-11111111111111111111111111111111"
					result.NodeID = "runner-one"
					result.Slots = 4
					result.RequestDigest = "sha256:" + strings.Repeat("a", 64)
				}
				return result, nil
			})
			backends := testBackends(noopPlatformBackend())
			backends.RunnerNode = backend
			var out, errOut bytes.Buffer
			exit := Run(
				context.Background(), test.args,
				Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, backends,
			)
			if exit != ExitSuccess || got != test.want || errOut.Len() != 0 {
				t.Fatalf("runner command exit=%d request=%#v output=%q", exit, got, errOut.String())
			}
			for _, secretPath := range []string{
				test.want.TrustKey, test.want.RequestFile, test.want.EnrollmentFile, test.want.Output,
			} {
				if secretPath != "" && strings.Contains(out.String(), secretPath) {
					t.Fatalf("runner command disclosed native path %q", secretPath)
				}
			}
		})
	}
}

func TestRunnerNodeUsageRejectsFifthSlotBeforeBackend(t *testing.T) {
	called := false
	backends := testBackends(noopPlatformBackend())
	backends.RunnerNode = runnerNodeBackendFunc(func(
		context.Context, RunnerNodeRequest,
	) (RunnerNodeResult, error) {
		called = true
		return RunnerNodeResult{}, nil
	})
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{
		"devops", "runner-node", "request", "--root", "/srv/runner",
		"--release", "/media/release", "--trust-key", "/media/trust",
		"--installation", "mxi-11111111111111111111111111111111",
		"--node", "runner-one", "--slots", "5",
		"--gateway-origin", "https://192.0.2.10:8444",
		"--server-ca-fingerprint", "sha256:" + strings.Repeat("a", 64),
		"--runner-ca-fingerprint", "sha256:" + strings.Repeat("b", 64),
	}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, backends)
	if exit != ExitInvalidInput || called || out.Len() != 0 ||
		!strings.Contains(errOut.String(), "INVALID_COMMAND_INPUT") {
		t.Fatalf("invalid runner slots exit=%d called=%t output=%q", exit, called, errOut.String())
	}
}

func TestRunWritesVersionedStableJSON(t *testing.T) {
	backend := backendFunc(func(_ context.Context, request Request) (Result, error) {
		if request.Action != lifecycle.ActionInstall {
			t.Fatalf("backend action = %s", request.Action)
		}
		return Result{
			State: "READY", ReleaseID: "matrix-v0.1.0-aaaaaaaaaaaa", Changed: true,
			CorrelationID: "cmd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}, nil
	})
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{
		"--format", "json", "platform", "install", "--bundle", "/media/release",
		"--root", "/srv/matrix", "--trust-key", "/media/trust.json",
		"--security-mail-configuration", "/media/security-mail.json",
		"--northbound-origin", "http://matrix.example.test:8080",
	}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
	if exit != ExitSuccess || errOut.Len() != 0 {
		t.Fatalf("run exit/output = %d / %q", exit, errOut.String())
	}
	var envelope map[string]any
	if err := json.Unmarshal(out.Bytes(), &envelope); err != nil {
		t.Fatalf("decode JSON output: %v", err)
	}
	if envelope["apiVersion"] != OutputAPIVersion || envelope["kind"] != "PlatformCommandResult" ||
		envelope["action"] != "INSTALL" || envelope["status"] != "SUCCEEDED" {
		t.Fatalf("success envelope = %#v", envelope)
	}
	result := envelope["result"].(map[string]any)
	if result["state"] != "READY" || result["releaseId"] != "matrix-v0.1.0-aaaaaaaaaaaa" ||
		result["changed"] != true {
		t.Fatalf("success result = %#v", result)
	}
}

func TestRunMapsFaultsToStableExitClassesWithoutNativeLeakage(t *testing.T) {
	tests := []struct {
		class FaultClass
		exit  int
	}{
		{FaultInvalidArgument, ExitInvalidInput},
		{FaultPrecondition, ExitPrecondition},
		{FaultConflict, ExitConflict},
		{FaultVerification, ExitVerification},
		{FaultUnavailable, ExitUnavailable},
		{FaultInternal, ExitInternal},
	}
	for _, test := range tests {
		t.Run(string(test.class), func(t *testing.T) {
			fault, err := NewFault(test.class, "PLATFORM_TEST_FAILURE")
			if err != nil {
				t.Fatalf("construct fault: %v", err)
			}
			backend := backendFunc(func(context.Context, Request) (Result, error) { return Result{}, fault })
			var out, errOut bytes.Buffer
			exit := Run(context.Background(), []string{
				"--format", "json", "platform", "verify", "--root", "/srv/matrix",
			}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
			if exit != test.exit || out.Len() != 0 {
				t.Fatalf("fault exit/output = %d / %q", exit, out.String())
			}
			var envelope failureEnvelope
			if err := json.Unmarshal(errOut.Bytes(), &envelope); err != nil {
				t.Fatalf("decode failure envelope: %v", err)
			}
			if envelope.APIVersion != OutputAPIVersion || envelope.Action != commandAction(lifecycle.ActionVerify) ||
				envelope.Error.Class != test.class || envelope.Error.Code != "PLATFORM_TEST_FAILURE" {
				t.Fatalf("failure envelope = %#v", envelope)
			}
		})
	}

	backend := backendFunc(func(context.Context, Request) (Result, error) {
		return Result{}, errors.New("secret-value /customer/private/path: native Docker payload")
	})
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{
		"--format", "json", "platform", "verify", "--root", "/srv/matrix",
	}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
	if exit != ExitInternal || strings.Contains(errOut.String(), "secret-value") ||
		strings.Contains(errOut.String(), "/customer") || strings.Contains(errOut.String(), "Docker") {
		t.Fatalf("native backend failure leaked: exit=%d output=%q", exit, errOut.String())
	}
}

func TestRunClassifiesUsageAndCancellation(t *testing.T) {
	backendCalled := false
	backend := backendFunc(func(context.Context, Request) (Result, error) {
		backendCalled = true
		return Result{State: "READY"}, nil
	})
	var out, errOut bytes.Buffer
	exit := Run(context.Background(), []string{
		"--format", "json", "platform", "install", "--root", "/srv/matrix",
	}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
	if exit != ExitInvalidInput || backendCalled || !strings.Contains(errOut.String(), "INVALID_COMMAND_INPUT") {
		t.Fatalf("usage result = exit %d called %t output %q", exit, backendCalled, errOut.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	backend = backendFunc(func(ctx context.Context, _ Request) (Result, error) {
		return Result{}, ctx.Err()
	})
	out.Reset()
	errOut.Reset()
	exit = Run(ctx, []string{
		"--format", "json", "platform", "status", "--root", "/srv/matrix",
	}, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}, testBackends(backend))
	if exit != ExitInterrupted || !strings.Contains(errOut.String(), "COMMAND_INTERRUPTED") {
		t.Fatalf("cancellation result = exit %d output %q", exit, errOut.String())
	}
}

type backendFunc func(context.Context, Request) (Result, error)

func (function backendFunc) Run(ctx context.Context, request Request) (Result, error) {
	return function(ctx, request)
}

type sourceCredentialBackendFunc func(
	context.Context,
	SourceCredentialRequest,
) (SourceCredentialResult, error)

func (function sourceCredentialBackendFunc) RunSourceCredential(
	ctx context.Context,
	request SourceCredentialRequest,
) (SourceCredentialResult, error) {
	return function(ctx, request)
}

type sourceTrustBackendFunc func(
	context.Context,
	SourceTrustRequest,
) (SourceTrustResult, error)

func (function sourceTrustBackendFunc) RunSourceTrust(
	ctx context.Context,
	request SourceTrustRequest,
) (SourceTrustResult, error) {
	return function(ctx, request)
}

type runnerNodeBackendFunc func(
	context.Context,
	RunnerNodeRequest,
) (RunnerNodeResult, error)

func (function runnerNodeBackendFunc) RunRunnerNode(
	ctx context.Context,
	request RunnerNodeRequest,
) (RunnerNodeResult, error) {
	return function(ctx, request)
}

func noopPlatformBackend() backendFunc {
	return backendFunc(func(context.Context, Request) (Result, error) {
		return Result{State: "READY"}, nil
	})
}

func noopRunnerNodeBackend() runnerNodeBackendFunc {
	return runnerNodeBackendFunc(func(
		context.Context,
		RunnerNodeRequest,
	) (RunnerNodeResult, error) {
		return RunnerNodeResult{State: "EXPORTED", ReleaseID: "matrix-v0.1.0-aaaaaaaaaaaa"}, nil
	})
}

func noopSourceTrustBackend() sourceTrustBackendFunc {
	return sourceTrustBackendFunc(func(
		_ context.Context,
		request SourceTrustRequest,
	) (SourceTrustResult, error) {
		state := "UNCHANGED"
		if request.Operation == SourceTrustRemove {
			state = "REMOVED"
		}
		return SourceTrustResult{
			State: state, TenantID: request.TenantID, EndpointOrigin: request.EndpointOrigin,
		}, nil
	})
}

func testBackends(platform PlatformBackend) Backends {
	return Backends{
		Platform: platform,
		Node:     platform,
		SourceCredential: sourceCredentialBackendFunc(func(
			_ context.Context,
			request SourceCredentialRequest,
		) (SourceCredentialResult, error) {
			return sourceCredentialResult(request, "UNCHANGED"), nil
		}),
		SourceTrust: noopSourceTrustBackend(),
		RunnerNode:  noopRunnerNodeBackend(),
	}
}

func sourceCredentialResult(
	request SourceCredentialRequest,
	state string,
) SourceCredentialResult {
	return SourceCredentialResult{
		State: state, Purpose: request.Purpose, TenantID: request.TenantID,
		Reference: request.Reference,
	}
}

type productCLI struct {
	backendFunc
	calls []ProductRequest
}

func (p *productCLI) RunProduct(_ context.Context, req ProductRequest) (lifecycle.ProductInventory, error) {
	p.calls = append(p.calls, req)
	if req.Generation == 7 {
		return lifecycle.ProductInventory{}, mustFault(FaultVerification, "PRODUCT_CHANGE_ROLLED_BACK")
	}
	return lifecycle.ProductInventory{Generation: req.Generation + 1, Bindings: []lifecycle.ProductBinding{}}, nil
}
func TestProductCLIRequiresObservedGenerationAndNoRawCredentials(t *testing.T) {
	backend := &productCLI{backendFunc: noopPlatformBackend()}
	root := t.TempDir()
	invoke := func(want int, args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		exit := Run(context.Background(), append([]string{"--format", "json", "product"}, args...), Streams{In: strings.NewReader(""), Out: &out, ErrOut: &stderr}, testBackends(backend))
		if want != ExitSuccess {
			out, stderr = stderr, out
		}
		if exit != want || stderr.Len() != 0 || !json.Valid(out.Bytes()) || strings.Contains(out.String(), root) || strings.Contains(out.String(), "raw") {
			t.Fatalf("exit %d output %s", exit, out.String())
		}
		return out.String()
	}
	args := []string{"install", "--root", root, "--service-id", "redis", "--bundle", filepath.Join(root, "package"), "--trust-key", filepath.Join(root, "public"), "--runtime-bundle", filepath.Join(root, "execution")}
	invoke(ExitInvalidInput, args...)
	args = append(args, "--expected-generation", "0")
	invoke(ExitInvalidInput, append(args, "--password", "raw")...)
	if !strings.Contains(invoke(ExitSuccess, args...), "ProductInventory") || len(backend.calls) != 1 || backend.calls[0].Action != lifecycle.InstallProduct {
		t.Fatal("invalid intent")
	}
	if !strings.Contains(invoke(ExitVerification, "uninstall", "--root", root, "--service-id", "redis", "--expected-generation", "7"), "PRODUCT_CHANGE_ROLLED_BACK") {
		t.Fatal("lost failed change receipt")
	}
}

func TestPlatformClusterDiscoversOnlyAdmittedEndpoints(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(t.TempDir(), "proposal.json")
	if err := os.WriteFile(file, []byte(`{"Installation":"lab","Revision":1,"Nodes":[{"Name":"alpha","Domain":"a","Address":"10.0.0.7","State":"active","Services":{"postgres":5432}},{"Name":"beta","Domain":"b","Address":"10.0.0.8","State":"joining","Services":{"postgres":5432}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(success bool, args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		all := append([]string{"--format", "json", "platform", "cluster"}, args...)
		exit := Run(context.Background(), append(all, "--directory", dir), Streams{In: strings.NewReader(""), Out: &out, ErrOut: &stderr}, testBackends(noopPlatformBackend()))
		if success != (exit == ExitSuccess) || success && !json.Valid(out.Bytes()) || strings.Contains(stderr.String(), dir) {
			t.Fatal(exit, out.String(), stderr.String())
		}
		return out.String()
	}
	invoke(true, "apply", "--file", file)
	invoke(false, "apply", "--file", file)
	result := invoke(true, "discover", "--service", "postgres")
	if !strings.Contains(result, "10.0.0.7:5432") || strings.Contains(result, "beta") {
		t.Fatal(result)
	}
}

func TestClusterTimeHealthRejectsUnregisteredReference(t *testing.T) {
	var out, failures bytes.Buffer
	args := []string{"platform", "cluster", "time-health", "--format", "json", "--directory", t.TempDir(), "--node", "worker", "--reference", "192.0.2.10"}
	code := Run(t.Context(), args, Streams{In: strings.NewReader(""), Out: &out, ErrOut: &failures}, testBackends(noopPlatformBackend()))
	if code != ExitInvalidInput || out.Len() != 0 || !strings.Contains(failures.String(), "CLUSTER_TIME_HEALTH") || strings.Contains(failures.String(), "192.0.2.10") {
		t.Fatalf("exit=%d output=%s error=%s", code, out.String(), failures.String())
	}
}
