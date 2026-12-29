package domain

import (
	"encoding/json"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// CheckBuildOrigin is the bounded projection of the accepted build and
// check records for one VERIFY attempt. No key, log or worker address crosses
// the persistence boundary. Signature verification belongs to the executor
// gateway and worker that accepted these records.
type CheckBuildOrigin struct {
	Archive string `json:"archive"`
	Build   string `json:"build"`
	Check   string `json:"check"`
	Graph   bool   `json:"graph"`
	Bound   bool   `json:"bound"`
	Signed  bool   `json:"signed"`
}

type ExecutionOrigin struct {
	RequirementChange
	Item     int    `json:"itemOrdinal"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	Mode     string `json:"mode,omitempty"`
	Revision string `json:"revisionDigest,omitempty"`
	Archive  string `json:"archiveDigest,omitempty"`
	Build    string `json:"buildDigest,omitempty"`
	Check    string `json:"checkDigest,omitempty"`
	Evidence string `json:"evidenceDigest,omitempty"`
	Attempt  int    `json:"verificationAttempt,omitempty"`
	Signed   int    `json:"signedResults,omitempty"`
}

type ExecutionProvenance struct {
	Checker        string            `json:"checker"`
	CheckerVersion int               `json:"checkerVersion"`
	Policy         string            `json:"policy"`
	PolicyVersion  int               `json:"policyVersion"`
	Entry          uint64            `json:"entry"`
	Basis          string            `json:"basisDigest"`
	IssuedAt       time.Time         `json:"issuedAt"`
	ExpiresAt      time.Time         `json:"expiresAt"`
	Status         string            `json:"status"`
	Items          []ExecutionOrigin `json:"items"`
	Digest         string            `json:"reportDigest,omitempty"`
}

// Verify the original successful run only. A retry of VERIFY must not borrow
// any part of the proof from a previous attempt, replay or child workflow.
func AssessExecutionOrigin(link RequirementChange, run devops.PipelineRun, revision devops.PipelineRevision, tasks []CheckTaskWindow) ExecutionOrigin {
	bad := ExecutionOrigin{RequirementChange: link, Status: "MISMATCH", Reason: "MISMATCH"}
	missing := func(reason string) ExecutionOrigin {
		return ExecutionOrigin{RequirementChange: link, Status: "MISSING", Reason: reason}
	}
	if run.Replay != nil || link.Run != run.ID || link.Pipeline != run.PipelineID || link.InputDigest != run.InputDigest || run.Status.State != devops.PipelineRunSucceeded {
		return bad
	}
	var fetch, verify, report CheckTaskWindow
	for _, t := range tasks {
		switch t.Stage {
		case devops.PipelineRunStageFetch:
			fetch = t
		case devops.PipelineRunStageVerify:
			verify = t
		case devops.PipelineRunStageReport:
			report = t
		}
	}
	if fetch.Snapshot == nil || fetch.CompletedAt == nil {
		return missing("NO_SOURCE")
	}
	b := verify.Origin
	if verify.Verification == nil || verify.CompletedAt == nil || b == nil || b.Build == "" {
		return missing("NO_BUILD")
	}
	if !report.ReportConfirmed || report.CompletedAt == nil || b.Check == "" {
		return missing("NO_REPORT")
	}
	if !b.Bound || b.Archive != fetch.Snapshot.ArchiveDigest || verify.Verification.Conclusion != "PASSED" ||
		b.Graph != (revision.Spec.VerificationGraph != nil) ||
		devops.ValidateDigest("build", b.Build) != nil || devops.ValidateDigest("check", b.Check) != nil {
		return bad
	}
	if !b.Signed {
		return missing("NO_SIGNATURE")
	}
	mode, count := "SEQUENTIAL", 1
	if g := revision.Spec.VerificationGraph; g != nil {
		mode, count = "GRAPH", len(g.Nodes)
		if len(verify.NodeReceipts) < count {
			return missing("NO_SIGNATURE")
		}
		for _, n := range g.Nodes {
			if verify.NodeStates[n.Key()] != "PASSED" {
				return bad
			}
		}
	}
	if _, err := ObserveCheck(run, revision, tasks); err != nil {
		return bad
	}
	// Include the instance keys, task versions, toolchain and exact accepted
	// digests. Stable JSON map ordering keeps the receipt independent of the
	// order in which parallel commands finished.
	evidence, _ := json.Marshal([]any{"execution-origin/v1", run.Scope, run.ProjectID, link, revision.ContentDigest, revision.Spec.ToolchainImageDigest,
		fetch.Attempt, fetch.Snapshot, verify.Attempt, verify.NodeReceipts, report.Attempt, *b})
	return ExecutionOrigin{RequirementChange: link, Status: "PASSED", Reason: "VERIFIED", Mode: mode,
		Revision: revision.ContentDigest, Archive: b.Archive, Build: b.Build, Check: b.Check,
		Evidence: ContentDigest(evidence), Attempt: verify.Attempt, Signed: count}
}

func (v ExecutionOrigin) valid() bool {
	empty := ExecutionOrigin{RequirementChange: v.RequirementChange, Item: v.Item, Status: v.Status, Reason: v.Reason}
	switch v.Status {
	case "PASSED":
		for _, digest := range []string{v.Revision, v.Archive, v.Build, v.Check, v.Evidence} {
			if devops.ValidateDigest("origin", digest) != nil {
				return false
			}
		}
		return v.Reason == "VERIFIED" && v.Attempt >= 1 && v.Attempt <= 100 &&
			(v.Mode == "SEQUENTIAL" && v.Signed == 1 || v.Mode == "GRAPH" && v.Signed >= 2 && v.Signed <= devops.MaxVerificationNodes)
	case "MISMATCH":
		return v == empty && v.Reason == "MISMATCH"
	case "MISSING":
		return v == empty && (v.Reason == "NO_SOURCE" || v.Reason == "NO_BUILD" || v.Reason == "NO_REPORT" || v.Reason == "NO_SIGNATURE")
	}
	return false
}

// Issue exactly one report for this application. The immutable material
// can be recovered even when the repository has since changed or closed.
func IssueProvenance(changes []RequirementChange, entry uint64, basis string, at time.Time, facts []ExecutionOrigin) (*ExecutionProvenance, error) {
	if len(changes) == 0 || len(changes) > 8 || len(changes) != len(facts) || entry == 0 || entry > devops.MaximumContractInteger || devops.ValidateDigest("basis", basis) != nil || at.IsZero() {
		return nil, ErrRequirementConflict
	}
	p := &ExecutionProvenance{Checker: "MATRIX_EXECUTION_ORIGIN", CheckerVersion: 1, Policy: "SIGNED_SOURCE", PolicyVersion: 1, Entry: entry, Basis: basis,
		IssuedAt: at.UTC(), ExpiresAt: at.UTC().Add(24 * time.Hour), Status: "PASSED"}
	for i, row := range facts {
		if row.RequirementChange != changes[i] || row.Item != 0 && row.Item != i+1 || !row.valid() {
			return nil, ErrRequirementConflict
		}
		row.Item = i + 1
		p.Items = append(p.Items, row)
		if row.Status == "MISMATCH" || row.Status == "MISSING" && p.Status == "PASSED" {
			p.Status = row.Status
		}
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, ErrRequirementConflict
	}
	p.Digest = ContentDigest(data)
	return p, nil
}

func (p *ExecutionProvenance) Matches(d IntegrationDecision, changes []RequirementChange) bool {
	if d.Definition != 2 {
		return p == nil && (d.Version == 0 || d.Definition == 1)
	}
	if p == nil || p.Digest != d.ProvenanceDigest || p.Status != d.ProvenanceStatus {
		return false
	}
	for i, row := range p.Items {
		if row.Item != i+1 {
			return false
		}
	}
	expected, err := IssueProvenance(changes, d.Entry, d.Basis, d.SubmittedAt, p.Items)
	return err == nil && expected.Digest == p.Digest && expected.Status == p.Status &&
		p.Checker == expected.Checker && p.Policy == expected.Policy && p.CheckerVersion == expected.CheckerVersion && p.PolicyVersion == expected.PolicyVersion &&
		p.Entry == d.Entry && p.Basis == d.Basis && p.IssuedAt.Equal(d.SubmittedAt) && p.ExpiresAt.Equal(d.ExpiresAt)
}
