package buildexecution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
)

type trialFiles map[string][]byte

func (fs trialFiles) Open(_ context.Context, r sourcearchive.Receipt) (io.ReadCloser, error) {
	data, ok := fs[r.ArchiveDigest]
	if !ok {
		return nil, ErrArchiveUnavailable
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func jointFixture(t *testing.T, alter func(map[string]string, map[string]string)) (JointClaim, trialFiles) {
	t.Helper()
	host := map[string]string{
		"go.mod": "module example.org/checkout\n\ngo 1.26.0\n\nrequire example.org/freight v1.0.0\n",
		"checkout_test.go": `package checkout
import ("testing"; "example.org/freight")
func TestRate(t *testing.T) {if freight.Limit!=99{t.Fatal("wrong threshold")}}
`,
		"vendor/modules.txt":                       "# example.org/freight v1.0.0\n## explicit; go 1.26.0\nexample.org/freight\n",
		"vendor/example.org/freight/rate.go":       "package freight\nconst Limit=129\n",
		"vendor/example.org/freight/legacy/old.go": "package legacy\n",
	}
	freight := map[string]string{"go.mod": "module example.org/freight\n\ngo 1.26.0\n", "rate.go": "package freight\nconst Limit=99\n"}
	if alter != nil {
		alter(host, freight)
	}
	fs := trialFiles{}
	p := domain.JointPlan{Scope: devops.ResourceScope{TenantID: "shop"}, Project: "store", Release: "winter", Digest: domain.ContentDigest([]byte("basis")), Attempt: 1}
	c := JointClaim{Nodes: devops.PoolRunnerPrefix("shop") + strings.Repeat("c", 64), Worker: "build-worker-one", Started: time.Now().UTC().Truncate(time.Microsecond), Fence: 1}
	for i, contents := range []map[string]string{host, freight} {
		var inputs []sourcearchive.File
		for name, value := range contents {
			inputs = append(inputs, sourcearchive.File{Path: name, Size: int64(len(value)), Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(value)), nil }})
		}
		var data bytes.Buffer
		info, e := sourcearchive.Write(t.Context(), &data, inputs)
		if e != nil {
			t.Fatal(e)
		}
		hash := domain.ContentDigest(data.Bytes())
		fs[hash] = data.Bytes()
		id := []string{"checkout", "freight"}[i]
		run := devops.ResourceID("pipeline-run-" + hash[7:55])
		ch := domain.RequirementChange{Pipeline: devops.ResourceID(id), Run: run, InputDigest: domain.ContentDigest([]byte(id))}
		p.Sources = append(p.Sources, domain.JointSource{RequirementChange: ch, Binding: devops.ResourceID(id + "-repo"), Digest: hash})
		c.Archives = append(c.Archives, sourcearchive.Receipt{TenantID: "shop", RunID: run, CommandID: string(run) + ":fetch:1", InputDigest: ch.InputDigest, ArchiveDigest: hash, ArchiveBytes: int64(data.Len()), ExpandedBytes: info.ExpandedBytes, PathCount: info.PathCount, HeadCommit: strings.Repeat("1", 40), TrustedBaseCommit: strings.Repeat("2", 40), MergeBase: strings.Repeat("3", 40), MediaType: sourcearchive.MediaType})
	}
	c.Plan = p
	return c, fs
}

func TestJointWorkspaceUsesOnlyTheCandidateForEverySelectedModule(t *testing.T) {
	c, store := jointFixture(t, nil)
	ctx := t.Context()
	data, _, err := jointWorkspace(ctx, store, c.Plan, c.Archives)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := jointWorkspace(ctx, store, c.Plan, c.Archives)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatal("workspace changed", err)
	}
	files := map[string]string{}
	_, err = sourcearchive.Visit(ctx, bytes.NewReader(data), func(m sourcearchive.Member, r io.Reader) error {
		b, e := io.ReadAll(r)
		files[m.Path] = string(b)
		return e
	})
	if err != nil || !strings.Contains(files["go.work"], "./_matrix_modules/1") || !strings.Contains(files["_matrix_modules/1/rate.go"], "Limit=99") || !strings.HasPrefix(files["vendor/modules.txt"], "## workspace\n") || files["checkout_test.go"] == "" {
		t.Fatal("wrong modules", err)
	}
	for name := range files {
		if strings.HasPrefix(name, "vendor/example.org/freight/") {
			t.Fatal("old source included", name)
		}
	}
	for _, bad := range []string{"foreign", "wrong run", "wrong input", "wrong digest", "not trial", "oversize", "corrupt", "missing"} {
		t.Run(bad, func(t *testing.T) {
			claim, store := jointFixture(t, nil)
			r := &claim.Archives[1]
			switch bad {
			case "foreign":
				r.TenantID = "other"
			case "wrong run":
				r.RunID = claim.Archives[0].RunID
			case "wrong input":
				r.InputDigest = claim.Archives[0].InputDigest
			case "wrong digest":
				r.ArchiveDigest = claim.Archives[0].ArchiveDigest
			case "not trial":
				r.MergeBase = ""
			case "oversize":
				r.ExpandedBytes = jointExpandedLimit
			case "corrupt":
				store[r.ArchiveDigest][0] ^= 1
			case "missing":
				delete(store, r.ArchiveDigest)
			}
			if _, _, e := jointWorkspace(ctx, store, claim.Plan, claim.Archives); e == nil {
				t.Fatal("unverified input")
			}
		})
	}
}

func TestJointUnsupportedLayoutNeverFallsBackToVendor(t *testing.T) {
	for name, alter := range map[string]func(map[string]string, map[string]string){
		"duplicate": func(h, d map[string]string) { d["go.mod"] = h["go.mod"] },
		"nested":    func(h, d map[string]string) { d["sub/go.mod"] = d["go.mod"] },
		"replace":   func(h, d map[string]string) { h["go.mod"] += "replace example.org/freight => ./old\n" },
		"workspace": func(h, d map[string]string) { h["go.work"] = "go 1.26.0" },
		"unused":    func(h, d map[string]string) { d["go.mod"] = "module example.org/new" },
		"vendored only": func(h, d map[string]string) {
			h["checkout_test.go"] = "package checkout\nimport \"testing\"\nfunc TestOK(t *testing.T){}"
		},
		"testdata": func(h, d map[string]string) {
			h["testdata/checkout_test.go"] = h["checkout_test.go"]
			delete(h, "checkout_test.go")
		},
		"platform": func(h, d map[string]string) {
			h["checkout_windows_test.go"] = h["checkout_test.go"]
			delete(h, "checkout_test.go")
		},
		"tag": func(h, d map[string]string) {
			h["checkout_test.go"] = "//go:build excluded\n\n" + h["checkout_test.go"]
		},
		"no tests": func(h, d map[string]string) {
			h["checkout_test.go"] = strings.Replace(h["checkout_test.go"], "TestRate", "testRate", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, store := jointFixture(t, alter)
			if _, _, e := jointWorkspace(t.Context(), store, c.Plan, c.Archives); !errors.Is(e, sourcearchive.ErrInvalid) {
				t.Fatal("layout", e)
			}
		})
	}
}

type jointLease struct {
	JointClaim
	status  string
	receipt *build.Receipt
}

func (l *jointLease) ClaimJoint(context.Context, string) (JointClaim, bool, error) {
	return l.JointClaim, true, nil
}
func (l *jointLease) AdvanceJoint(_ context.Context, c JointClaim, status string, receipt *build.Receipt) error {
	if status != "RENEW" {
		l.status = status
		l.Request = c.Request
		l.receipt = receipt
	}
	return nil
}
func TestJointRecoveryOnlyObservesPinnedRequest(t *testing.T) {
	c, fs := jointFixture(t, nil)
	repo := &jointLease{JointClaim: c}
	exec := &fakeBuildExecutor{executeErr: ErrExecutionUncertain}
	svc := buildService(t, &fakeBuildRepository{}, fs, exec)
	once := func() error { _, e := svc.JointOnce(t.Context(), repo); return e }
	if e := once(); !errors.Is(e, ErrExecutionUncertain) || exec.executeCalls != 1 || repo.status != "DISPATCH" || repo.Request == nil {
		t.Fatalf("lost dispatch: %s %v %d", repo.status, e, exec.executeCalls)
	}
	q := *repo.Request
	if domain.ContentDigest(exec.archive) != q.SourceArchiveDigest || q.RunID == c.Archives[0].RunID || q.RunnerSet != c.Nodes {
		t.Fatal("wrong submission")
	}
	repo.Fence++
	clear(fs)
	if e := once(); !errors.Is(e, ErrExecutionUncertain) || exec.observeCalls != 1 {
		t.Fatal("unobserved", e)
	}
	exec.observeFound = true
	exec.mutateReceipt = func(r *build.Receipt) { r.ExecutorID = c.Nodes }
	if e := once(); !errors.Is(e, ErrInvalidReceipt) || repo.receipt != nil {
		t.Fatal("accepted unsigned", e)
	}
	exec.mutateReceipt = func(r *build.Receipt) {
		r.ExecutorID = c.Nodes
		r.ContentDigest = build.DigestReceipt(*r)
		pub, key, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		der, e := x509.MarshalPKIXPublicKey(pub)
		if e != nil {
			t.Fatal(e)
		}
		id, e := build.ExecutionID(q)
		if e != nil {
			t.Fatal(e)
		}
		payload, e := build.CompletionSigningBytes(q, build.Completion{APIVersion: build.APIVersion, Kind: build.CompletionKind, ExecutionID: id, FencingToken: 1, Receipt: *r})
		if e != nil {
			t.Fatal(e)
		}
		*r, e = build.AttestReceipt(q, *r, 1, der, ed25519.Sign(key, payload))
		if e != nil {
			t.Fatal(e)
		}
	}
	if e := once(); e != nil || repo.status != "PASSED" || exec.executeCalls != 1 || exec.observeCalls != 3 || repo.receipt == nil {
		t.Fatal("lost receipt", e)
	}
}

func TestJointAssemblyFailureDoesNotDispatch(t *testing.T) {
	for _, state := range []string{"UNSUPPORTED", "UNAVAILABLE"} {
		c, fs := jointFixture(t, func(h, d map[string]string) { d["go.mod"] = "module other" })
		if state == "UNAVAILABLE" {
			clear(fs)
		}
		repo := &jointLease{JointClaim: c}
		exec := &fakeBuildExecutor{}
		svc := buildService(t, &fakeBuildRepository{}, fs, exec)
		if _, e := svc.JointOnce(t.Context(), repo); e != nil || repo.status != state || exec.executeCalls != 0 || repo.Request != nil {
			t.Fatal(state, repo.status, e)
		}
	}
}
