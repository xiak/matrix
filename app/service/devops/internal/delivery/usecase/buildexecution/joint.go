package buildexecution

import (
	"bytes"
	"context"
	"errors"
	"time"

	build "github.com/xiak/matrix/api/adapter/devopsbuild/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
)

type JointClaim struct {
	Plan          domain.JointPlan
	Archives      []sourcearchive.Receipt
	Worker, Nodes string
	Fence         uint64
	Started       time.Time
	Request       *build.Request
}

type JointRepository interface {
	ClaimJoint(context.Context, string) (JointClaim, bool, error)
	AdvanceJoint(context.Context, JointClaim, string, *build.Receipt) error
}

// Joint executions have their own revision identity and command namespace.
// They use the fixed two-step profile, never the graph of an individual MR.
func (c JointClaim) request(digest string, size, expanded int64, count uint64) build.Request {
	rev := domain.ContentDigest([]byte("go-workspace-check/v1:" + devops.Go126OfflineToolchainImageDigest))
	steps := devops.FixedVerificationSteps()
	return build.Request{
		RunnerSet: c.Nodes, TenantID: c.Plan.Scope.TenantID, RunID: c.Plan.ExecutionID(),
		CommandID: string(c.Plan.ExecutionID()) + ":verify:1", InputDigest: c.Plan.InputDigest(),
		SourceArchiveDigest: digest, SourceArchiveBytes: size, SourceExpandedBytes: expanded, SourcePathCount: count,
		PipelineRevisionID: devops.ResourceID("pipeline-revision-" + rev[7:55]), PipelineRevisionDigest: rev,
		VerificationProfile: devops.VerificationGo126OfflineV1, ExecutorProfile: devops.ExecutorMatrixNativeIsolatedV1,
		ToolchainImageDigest: devops.Go126OfflineToolchainImageDigest, DependencyEgress: devops.DependencyEgressNone,
		Steps: build.Steps[devops.VerificationStep]{steps[0], steps[1]}, Limits: devops.FixedVerificationLimits(),
		StartedAt: c.Started, DeadlineAt: c.Started.Add(ExecutionDeadline),
	}
}

func (s *Service) JointOnce(ctx context.Context, repo JointRepository) (Result, error) {
	claim, found, err := repo.ClaimJoint(ctx, s.config.WorkerID)
	if err != nil || !found {
		return Result{}, err
	}
	if !claim.Plan.Valid() || claim.Fence == 0 || claim.Worker != s.config.WorkerID ||
		claim.Nodes == "" || !devops.ValidPoolNodes(claim.Plan.Scope.TenantID, claim.Nodes) || claim.Started.IsZero() {
		return Result{}, ErrInvalidCommand
	}
	result := Result{Claimed: true, CommandID: string(claim.Plan.ExecutionID()) + ":verify:1"}
	life, stop := context.WithDeadline(ctx, claim.Started.Add(ExecutionDeadline))
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-ticker.C:
				renew, cancel := context.WithTimeout(life, HeartbeatInterval)
				err := repo.AdvanceJoint(renew, claim, "RENEW", nil)
				cancel()
				if err != nil {
					stop()
					return
				}
			}
		}
	}()
	err = s.runJoint(life, repo, claim)
	stop()
	<-done
	if err != nil {
		return result, errors.Join(ErrExecutionUncertain, err)
	}
	return result, nil
}

func (s *Service) runJoint(ctx context.Context, repo JointRepository, c JointClaim) error {
	var receipt build.Receipt
	var err error
	if c.Request == nil {
		data, content, e := jointWorkspace(ctx, s.archives, c.Plan, c.Archives)
		if e != nil {
			if errors.Is(e, sourcearchive.ErrInvalid) {
				return repo.AdvanceJoint(ctx, c, "UNSUPPORTED", nil)
			}
			return repo.AdvanceJoint(ctx, c, "UNAVAILABLE", nil)
		}
		q := c.request(domain.ContentDigest(data), int64(len(data)), content.ExpandedBytes, content.PathCount)
		if build.ValidateRequest(q) != nil {
			return ErrInvalidCommand
		}
		c.Request = &q
		if err := repo.AdvanceJoint(ctx, c, "DISPATCH", nil); err != nil {
			return err
		}
		receipt, err = s.executor.Execute(ctx, q, bytes.NewReader(data))
	} else {
		q := *c.Request
		if build.ValidateRequest(q) != nil || q != c.request(q.SourceArchiveDigest, q.SourceArchiveBytes, q.SourceExpandedBytes, q.SourcePathCount) {
			return ErrInvalidCommand
		}
		var retained bool
		receipt, retained, err = s.executor.Observe(ctx, q)
		if err == nil && !retained {
			return ErrExecutionUncertain
		}
	}
	if err != nil {
		if errors.Is(err, port.ErrBuildUnavailable) {
			return repo.AdvanceJoint(ctx, c, "UNAVAILABLE", nil)
		}
		return err
	}
	if validateGatewayReceipt(*c.Request, receipt) != nil {
		return ErrInvalidReceipt
	}
	if receipt.Conclusion == build.ConclusionCancelled {
		return repo.AdvanceJoint(ctx, c, "UNAVAILABLE", nil)
	}
	return repo.AdvanceJoint(ctx, c, string(receipt.Conclusion), &receipt)
}
