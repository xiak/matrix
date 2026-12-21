package domain

import (
	"strings"
	"testing"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
)

func TestMainlineRequiresTheActiveRevisionAndExactMerge(t *testing.T) {
	pending := lifecycleRunAtState(t, devops.PipelineRunReporting)
	run, err := AdvancePipelineRun(pending, devops.PipelineRunSucceeded, devops.PipelineRunReasonCompleted, pending.UpdatedAt.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	conn, binding := readySource(t)
	p := mustNewPipeline(t)
	activation, err := ActivatePipeline(p, p.Metadata.ResourceVersion, devops.SubjectRef{Kind: devops.SubjectUser, ID: "user-lifecycle"}, binding, domainTime().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	d := Destination{Scope: run.Scope, ProjectID: run.ProjectID, PipelineID: run.PipelineID, RevisionDigest: run.Input.PipelineRevisionDigest, RegistryPin: ContentDigest([]byte("registry")), Repository: "team/service"}
	if err := AuthorizeMainline(d, run, activation.Pipeline, binding, conn); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Destination){
		func(v *Destination) { v.Scope.TenantID = "tenant-two" },
		func(v *Destination) { v.ProjectID = "another-project" },
		func(v *Destination) { v.RevisionDigest = ContentDigest([]byte("other")) },
		func(v *Destination) { v.Repository = "team/../secret" },
		func(v *Destination) { v.Repository = "team/service:latest" },
	} {
		v := d
		change(&v)
		if AuthorizeMainline(v, run, activation.Pipeline, binding, conn) == nil {
			t.Fatal("foreign or mutable destination accepted")
		}
	}
	if AuthorizeMainline(d, pending, activation.Pipeline, binding, conn) == nil {
		t.Fatal("unfinished run authorized")
	}
	parents := []string{run.Input.Change.TrustedBaseCommit, run.Input.Change.HeadCommit}
	merge := strings.Repeat("e", 40)
	if SelectMerge(run, merge, parents) != nil {
		t.Fatal("exact merge rejected")
	}
	for _, invalid := range [][]string{nil, parents[:1], {parents[1], parents[0]}, {merge, parents[1]}, {parents[0], merge}} {
		if SelectMerge(run, merge, invalid) == nil {
			t.Fatal("unrelated merge accepted")
		}
	}
}
