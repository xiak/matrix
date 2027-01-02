package mainline

import (
	"context"
	"errors"
	"regexp"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type PublicationKey struct {
	ArtifactID        string
	PipelineID, RunID devops.ResourceID
	ConfirmedAt       time.Time
}

type ModulePublication struct {
	ArtifactID      string                 `json:"artifactId"`
	PipelineID      devops.ResourceID      `json:"pipelineId"`
	RunID           devops.ResourceID      `json:"runId"`
	ManifestDigest  string                 `json:"manifestDigest"`
	MergeCommit     string                 `json:"mergeCommit"`
	RecordedAt      time.Time              `json:"recordedAt"`
	InventoryStatus string                 `json:"inventoryStatus"`
	Inventory       *domain.GoInventory    `json:"inventory,omitempty"`
	Target          *domain.DeliveryTarget `json:"target,omitempty"`
}

type ModuleUsagePage struct {
	Scope      devops.ResourceScope `json:"scope"`
	ProjectID  devops.ResourceID    `json:"projectId"`
	ObservedAt time.Time            `json:"observedAt"`
	Items      []ModulePublication  `json:"items"`
	NextAfter  string               `json:"nextAfter,omitempty"`
}

var publicationID = regexp.MustCompile("^artifact-[a-f0-9]{64}$")

func ValidPublicationID(id string) bool { return publicationID.MatchString(id) }

// ModuleUsage replays the original signed publication. A later deployment
// receipt is neither another publication nor proof of the running binary.
func (l Ledger) ModuleUsage(ctx context.Context, project devops.ResourceID, a, collection port.Authorization, anchor string,
	authorize func(iam.Action, iam.ResourceKind, devops.ResourceID) (port.Authorization, error)) (ModuleUsagePage, error) {
	var zero ModuleUsagePage
	if !canListChanges(project, a, collection) || authorize == nil || anchor != "" && !ValidPublicationID(anchor) {
		return zero, domain.ErrPublicationDenied
	}
	page := ModuleUsagePage{Scope: devops.ResourceScope{TenantID: a.TenantID}, ProjectID: project, Items: []ModulePublication{}}
	const batch = 32
	const size = 8 // each signed inventory is independently bounded to 64 KiB
	var after PublicationKey
	var visible []PublicationKey
	authorizeKey := func(k PublicationKey) (port.Authorization, port.Authorization, error) {
		read, err := authorize(iam.ActionDevOpsPipelineRead, iam.ResourcePipeline, k.PipelineID)
		if err != nil {
			return read, port.Authorization{}, err
		}
		run, err := authorize(iam.ActionDevOpsRunRead, iam.ResourcePipelineRun, k.RunID)
		if err == nil && !canReadChange(project, k.PipelineID, k.RunID, a, read, run) {
			err = port.ErrAuthorizationUnavailable
		}
		return read, run, err
	}
scan:
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		var keys []PublicationKey
		err := l.Store.WithinMainline(ctx, a, func(tx Transaction, now time.Time) error {
			var e error
			keys, e = tx.PublicationIndex(ctx, anchor, after, batch)
			page.ObservedAt = now.UTC()
			return e
		})
		if err != nil {
			return zero, err
		}
		if anchor != "" && (len(keys) != 1 || keys[0].ArtifactID != anchor) {
			return zero, ErrStale
		}
		for _, k := range keys {
			if !ValidPublicationID(k.ArtifactID) || devops.ValidateID("pipelineId", string(k.PipelineID)) != nil ||
				devops.ValidatePipelineRunID("runId", k.RunID) != nil || k.ConfirmedAt.IsZero() ||
				after.ArtifactID != "" && (k.ConfirmedAt.After(after.ConfirmedAt) || k.ConfirmedAt.Equal(after.ConfirmedAt) && k.ArtifactID >= after.ArtifactID) {
				return zero, errEvidence
			}
			after = k
			read, run, err := authorizeKey(k)
			if errors.Is(err, port.ErrPermissionDenied) {
				if anchor != "" {
					return zero, ErrStale
				}
				continue
			}
			if err != nil {
				return zero, err
			}
			visible = append(visible, k)
			if anchor != "" {
				anchor = ""
				continue scan
			}
			if len(page.Items) == size {
				page.NextAfter = page.Items[size-1].ArtifactID
				break scan
			}
			var proof SupplyChain
			detail, err := l.change(ctx, project, k.PipelineID, k.RunID, a, read, run, &proof, nil)
			if err != nil {
				return zero, err
			}
			if proof.ArtifactID != k.ArtifactID {
				return zero, errEvidence
			}
			page.Items = append(page.Items, ModulePublication{
				ArtifactID: k.ArtifactID, PipelineID: k.PipelineID, RunID: k.RunID, RecordedAt: proof.RecordedAt,
				ManifestDigest: proof.ManifestDigest, MergeCommit: proof.MergeCommit, InventoryStatus: proof.InventoryStatus,
				Inventory: proof.Inventory, Target: detail.Target,
			})
		}
		if len(keys) < batch {
			break
		}
	}
	// Include the anchor and the lookahead in the final check. A cursor
	// alone must not reveal whether any other publication is visible.
	for _, k := range visible {
		if _, _, err := authorizeKey(k); err != nil {
			if errors.Is(err, port.ErrPermissionDenied) {
				return zero, domain.ErrPublicationDenied
			}
			return zero, err
		}
	}
	return page, nil
}
