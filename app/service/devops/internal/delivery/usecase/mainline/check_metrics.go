package mainline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type CheckSelection struct {
	Window domain.CheckWindow
	// Nonempty only with project collection access and explicit project grants.
	TerminalProjects []devops.ResourceID
}

type CheckKey struct {
	ProjectID  devops.ResourceID
	PipelineID devops.ResourceID
	RunID      devops.ResourceID
	StartedAt  time.Time
}

type CheckRecord struct {
	Run      devops.PipelineRun
	Tasks    []domain.CheckTaskWindow
	Receipt  *HistoryReceipt
	Delivery *DeliveryEvidence
}

// Only immutable admission keys are paged before per-instance authorization.
// Keep a fingerprint rather than retaining a directory of denied runs.
func scanChecks(ctx context.Context, window domain.CheckWindow,
	read func(CheckKey, int) ([]CheckKey, error), visit func(CheckKey) error) ([]byte, error) {
	const batch = 64
	sum := sha256.New()
	encoder := json.NewEncoder(sum)
	var after CheckKey
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		keys, err := read(after, batch)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if devops.ValidatePipelineRunID("runId", k.RunID) != nil || devops.ValidateID("pipelineId", string(k.PipelineID)) != nil ||
				k.StartedAt.Before(window.From) || !k.StartedAt.Before(window.Until) ||
				(window.PipelineID != "" && window.PipelineID != k.PipelineID) || after.RunID != "" &&
				(k.StartedAt.After(after.StartedAt) || k.StartedAt.Equal(after.StartedAt) && k.RunID >= after.RunID) {
				return nil, errEvidence
			}
			if err := encoder.Encode(k); err != nil {
				return nil, err
			}
			if visit != nil {
				if err := visit(k); err != nil {
					return nil, err
				}
			}
			after = k
		}
		if len(keys) < batch {
			return sum.Sum(nil), nil
		}
	}
}

var errTooManyChecks = errors.New("narrow the authorized check window")

func (l Ledger) CheckMetrics(ctx context.Context, project devops.ResourceID, a, collection port.Authorization, window domain.CheckWindow,
	authorize func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error)) (domain.CheckMetrics, error) {
	var empty domain.CheckMetrics
	if !canListChanges(project, a, collection) || !window.Valid() || authorize == nil {
		return empty, domain.ErrPublicationDenied
	}
	scope := devops.ResourceScope{TenantID: a.TenantID}
	records, observed, err := l.visibleChecks(ctx, a, CheckSelection{Window: window}, authorize)
	if errors.Is(err, errTooManyChecks) {
		return domain.CheckMetrics{Scope: scope, ProjectID: project, Window: window, ObservedAt: observed, Status: "LIMIT", Items: []domain.CheckSample{}}, nil
	}
	if err != nil {
		return empty, err
	}
	rows := make([]domain.CheckSample, len(records))
	for i, record := range records {
		rows[i], err = domain.SampleCheck(record.Run, record.Tasks)
		if err != nil {
			return empty, err
		}
	}
	return domain.SummarizeChecks(scope, project, window, observed, rows)
}

func (l Ledger) visibleChecks(ctx context.Context, a port.Authorization, selection CheckSelection, authorize ProjectAuthorization) ([]CheckRecord, time.Time, error) {
	window := selection.Window
	allowed := func(action iam.Action, kind iam.ResourceKind, id devops.ResourceID) (bool, error) {
		auth, err := authorize(action, kind, id)
		if errors.Is(err, port.ErrPermissionDenied) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !sameReader(a, auth) || port.ValidateAuthorizationForRequest(auth, action, kind, id) != nil {
			return false, port.ErrAuthorizationUnavailable
		}
		return true, nil
	}
	pipelines := map[devops.ResourceID]bool{}
	var selected []CheckKey
	var ids []devops.ResourceID
	var observed time.Time
	index, err := scanChecks(ctx, window, func(after CheckKey, limit int) (keys []CheckKey, err error) {
		err = l.Store.WithinMainline(ctx, a, func(tx Transaction, at time.Time) error {
			observed = at
			var e error
			keys, e = tx.CheckIndex(ctx, selection, after, limit)
			return e
		})
		return
	}, func(k CheckKey) error {
		if len(selection.TerminalProjects) > 0 && !slices.Contains(selection.TerminalProjects, k.ProjectID) {
			return errEvidence
		}
		if _, seen := pipelines[k.PipelineID]; !seen {
			ok, err := allowed(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, k.PipelineID)
			if err != nil {
				return err
			}
			pipelines[k.PipelineID] = ok
		}
		if !pipelines[k.PipelineID] {
			return nil
		}
		ok, err := allowed(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, k.RunID)
		if err != nil || !ok {
			return err
		}
		if len(ids) == domain.MaxCheckSamples {
			return errTooManyChecks
		}
		selected = append(selected, k)
		ids = append(ids, k.RunID)
		return nil
	})
	if err != nil {
		return nil, observed, err
	}

	// No network calls while holding this snapshot. A concurrent admission
	// must not produce a report assembled from two different windows.
	var records []CheckRecord
	err = l.Store.WithinMainline(ctx, a, func(tx Transaction, at time.Time) error {
		observed = at
		current, e := scanChecks(ctx, window, func(after CheckKey, limit int) ([]CheckKey, error) {
			return tx.CheckIndex(ctx, selection, after, limit)
		}, nil)
		if e != nil {
			return e
		}
		if !bytes.Equal(index, current) {
			return ErrStale
		}
		if len(ids) > 0 {
			if len(selection.TerminalProjects) > 0 {
				records, e = tx.CheckHistory(ctx, ids)
			} else {
				records, e = tx.CheckEvidence(ctx, ids)
			}
		}
		return e
	})
	if err != nil {
		return nil, observed, err
	}
	if len(records) != len(selected) {
		return nil, observed, ErrStale
	}
	for i, record := range records {
		run, key := record.Run, selected[i]
		if run.Scope.TenantID != a.TenantID || run.ProjectID != key.ProjectID || run.PipelineID != key.PipelineID || run.ID != key.RunID || !run.CreatedAt.Equal(key.StartedAt) ||
			(len(selection.TerminalProjects) == 0 && string(key.ProjectID) != a.Resource.ID) {
			return nil, observed, errEvidence
		}
	}
	return records, observed, nil
}
