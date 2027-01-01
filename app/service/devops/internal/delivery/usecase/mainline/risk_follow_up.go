package mainline

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	iam "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
)

type RiskRecord struct {
	Event                    domain.RiskEvent
	KeyDigest, RequestDigest string
	Decisions                []string
}

type RiskSelection struct {
	Project     devops.ResourceID  `json:"projectId"`
	Window      domain.CheckWindow `json:"window"`
	Digest      string             `json:"evidenceDigest"`
	Kind        string             `json:"kind"`
	RunID       devops.ResourceID  `json:"runId"`
	StepVersion uint64             `json:"stepVersion"`
}

func (s RiskSelection) Valid() bool {
	if !s.Window.Valid() || s.Window.PipelineID != "" || devops.ValidateID("projectId", string(s.Project)) != nil ||
		devops.ValidateDigest("evidenceDigest", s.Digest) != nil || devops.ValidatePipelineRunID("runId", s.RunID) != nil {
		return false
	}
	switch s.Kind {
	case "STALLED", "DELIVERY_FAILURE":
		return s.StepVersion > 0 && s.StepVersion <= MaxFlowSteps
	case "SLOW_DELIVERY", "CHECK_FAILURES":
		return s.StepVersion == 0
	}
	return false
}

type RiskView struct {
	Viewer     string               `json:"viewerId"`
	Scope      devops.ResourceScope `json:"scope"`
	Project    devops.ResourceID    `json:"projectId"`
	Digest     string               `json:"evidenceDigest"`
	Risk       domain.DeliveryRisk  `json:"risk"`
	ObservedAt time.Time            `json:"observedAt"`
	domain.RiskFollowUp
	Actions []string `json:"actions"`
	Applied uint64   `json:"appliedVersion,omitempty"`
}

func RiskPermission(action string) iam.Action {
	switch action {
	case "CLAIM", "REPORT", "RELEASE":
		return iam.ActionDevOpsRiskHandle
	case "VERIFY", "RETURN", "REASSIGN":
		return iam.ActionDevOpsRiskReview
	}
	return ""
}

// Follow-up is shared by the project. A filtered subset is fine for personal
// metrics, but not for adjudicating a recovery on behalf of others. Rebuild
// the exact complete window in the same transaction as the append.
func (prev CheckHistory) completeRisks(ctx context.Context, tx Transaction, at time.Time) ([]domain.DeliveryRisk, error) {
	keys, err := tx.CheckIndex(ctx, CheckSelection{Window: prev.Window, TerminalProjects: []devops.ResourceID{prev.Projects[0]}}, CheckKey{}, domain.MaxCheckSamples+1)
	if err != nil {
		return nil, err
	}
	if len(keys) != len(prev.Items) {
		return nil, ErrStale
	}
	ids := make([]devops.ResourceID, len(keys))
	for i, k := range keys {
		if k.ProjectID != prev.Projects[0] || k.RunID != prev.Items[i].Check.RunID || k.PipelineID != prev.Items[i].Check.PipelineID {
			return nil, ErrStale
		}
		ids[i] = k.RunID
	}
	rows, err := tx.CheckHistory(ctx, ids)
	if err != nil {
		return nil, err
	}
	if len(rows) != len(keys) {
		return nil, ErrStale
	}
	fresh := CheckHistory{Scope: prev.Scope, Projects: prev.Projects, Window: prev.Window, ObservedAt: at.UTC()}
	if err := fresh.reconcile(rows); err != nil {
		return nil, err
	}
	if fresh.Digest != prev.Digest || fresh.Risks == nil || fresh.Risks.PolicyVersion != 1 {
		return nil, ErrStale
	}
	return fresh.Risks.Items, nil
}

func (s RiskSelection) resolve(ctx context.Context, tx Transaction, prev CheckHistory, at time.Time) (domain.DeliveryRisk, error) {
	var zero domain.DeliveryRisk
	risks, err := prev.completeRisks(ctx, tx, at)
	if err != nil {
		return zero, err
	}
	for _, r := range risks {
		if r.Kind == s.Kind && r.RunIDs[0] == s.RunID && r.StepVersion == s.StepVersion {
			return r, nil
		}
	}
	return zero, ErrStale
}

type riskAccess struct {
	history               CheckHistory
	grant, handle, review port.Authorization
	canHandle, canReview  bool
}

func (l Ledger) riskAccess(ctx context.Context, a, pipelines port.Authorization, project devops.ResourceID, w domain.CheckWindow, authorize ProjectAuthorization) (riskAccess, error) {
	var empty riskAccess
	if a.Subject.Kind != devops.SubjectUser {
		return empty, domain.ErrPublicationDenied
	}
	history, err := l.CheckHistory(ctx, a, pipelines, []devops.ResourceID{project}, w, authorize)
	if err != nil {
		return empty, err
	}
	access, err := riskDuties(a, project, authorize)
	if err != nil {
		return empty, err
	}
	if history.Status != "READY" {
		return empty, ErrStale
	}
	access.history = history
	return access, nil
}

func riskDuties(a port.Authorization, project devops.ResourceID, authorize ProjectAuthorization) (riskAccess, error) {
	var empty riskAccess
	grant, err := authorize.require(a, iam.ActionDevOpsRiskRead, iam.ResourceDevOpsProject, project)
	if err != nil {
		return empty, err
	}
	handle, h, err := authorize.inspect(a, iam.ActionDevOpsRiskHandle, iam.ResourceDevOpsProject, project)
	if err != nil {
		return empty, err
	}
	review, v, err := authorize.inspect(a, iam.ActionDevOpsRiskReview, iam.ResourceDevOpsProject, project)
	if err != nil {
		return empty, err
	}
	if h && !sameReader(a, handle) || v && !sameReader(a, review) {
		return empty, port.ErrAuthorizationUnavailable
	}
	return riskAccess{grant: grant, handle: handle, review: review, canHandle: h, canReview: v}, nil
}

func (l Ledger) FollowRisk(ctx context.Context, a, pipelines port.Authorization, s RiskSelection, cmd *domain.RiskCommand, key string, authorize ProjectAuthorization) (RiskView, error) {
	var empty, out RiskView
	if !s.Valid() || authorize == nil || (cmd == nil) != (key == "") || cmd != nil && !cmd.Valid() {
		return empty, domain.ErrInvalidRisk
	}
	access, err := l.riskAccess(ctx, a, pipelines, s.Project, s.Window, authorize)
	if err != nil {
		return empty, err
	}
	history, grant := access.history, access.grant
	if history.Digest != s.Digest {
		return empty, ErrStale
	}
	handle, review, h, v := access.handle, access.review, access.canHandle, access.canReview
	var incoming RiskRecord
	if cmd != nil {
		ability, ok := handle, h
		if RiskPermission(cmd.Action) == iam.ActionDevOpsRiskReview {
			ability, ok = review, v
		}
		if !ok {
			return empty, domain.ErrPublicationDenied
		}
		incoming.Decisions = []string{grant.DecisionID, ability.DecisionID}
		if err := distinctDecisions(incoming.Decisions); err != nil {
			return empty, err
		}
		incoming.KeyDigest = domain.ContentDigest([]byte(key))
		raw, _ := json.Marshal([]any{s, cmd})
		incoming.RequestDigest = domain.ContentDigest(raw)
	}
	err = l.Store.WithinMainline(ctx, grant, func(tx Transaction, at time.Time) error {
		risk, e := s.resolve(ctx, tx, history, at)
		if e != nil {
			return e
		}
		id := risk.Episode()
		byEpisode, e := tx.RiskRecords(ctx, []string{id})
		if e != nil {
			return e
		}
		out = RiskView{Viewer: a.Subject.ID, Scope: history.Scope, Project: s.Project, Digest: s.Digest, Risk: risk, ObservedAt: at.UTC()}
		records := byEpisode[id]
		events := make([]domain.RiskEvent, len(records))
		for i, r := range records {
			events[i] = r.Event
			if cmd != nil && r.Event.Actor == a.Subject.ID && r.KeyDigest == incoming.KeyDigest {
				if r.RequestDigest != incoming.RequestDigest {
					return domain.ErrRiskConflict
				}
				out.Applied = r.Event.Version
			}
		}
		f, e := domain.RestoreRiskFollowUp(events, risk, at)
		if e != nil {
			return e
		}
		if cmd != nil && out.Applied == 0 {
			if *cmd.Expected != uint64(len(events)) {
				return ErrStale
			}
			if !slices.Contains(f.Actions(a.Subject.ID, risk, h, v), cmd.Action) {
				return domain.ErrPublicationDenied
			}
			incoming.Event = domain.RiskEvent{Version: *cmd.Expected + 1, Actor: a.Subject.ID, Action: cmd.Action, Reason: cmd.Reason,
				RecordedAt: at.UTC(), Window: s.Window, Digest: s.Digest, Risk: risk}
			f, e = domain.RestoreRiskFollowUp(append(events, incoming.Event), risk, at)
			if e != nil {
				return e
			}
			if e = tx.AppendRiskRecord(ctx, id, incoming); e != nil {
				return e
			}
			out.Applied = incoming.Event.Version
		}
		out.RiskFollowUp = f
		out.Actions = f.Actions(a.Subject.ID, risk, h, v)
		return nil
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}

type RiskReference struct {
	EvidenceWindow *domain.CheckWindow `json:"evidenceWindow,omitempty"`
	Version        int                 `json:"version"`
	Pipeline       devops.ResourceID   `json:"pipelineId"`
	Binding        devops.ResourceID   `json:"repositoryBindingId"`
	Risk           domain.DeliveryRisk `json:"risk"`
}

type RiskReminder struct {
	RiskReference
	domain.RiskDuty
	Read bool `json:"read"`
}

// A register entry carries only responsibility and the evidence locator.
// It cannot be used as a personal reminder or as authority for an action.
type RiskRegisterEntry struct {
	RiskReference
	domain.RiskWork
	Owner  string `json:"owner,omitempty"`
	Digest string `json:"evidenceDigest"`
}

type RiskRegister struct {
	Viewer          string               `json:"viewerId"`
	Scope           devops.ResourceScope `json:"scope"`
	Project         devops.ResourceID    `json:"projectId"`
	Window          domain.CheckWindow   `json:"window"`
	ObservedAt      time.Time            `json:"observedAt"`
	PriorIncomplete bool                 `json:"priorIncomplete,omitempty"`
	Items           []RiskRegisterEntry  `json:"items"`
}

type RiskInbox struct {
	Viewer          string               `json:"viewerId"`
	Scope           devops.ResourceScope `json:"scope"`
	Project         devops.ResourceID    `json:"projectId"`
	Window          domain.CheckWindow   `json:"window"`
	ObservedAt      time.Time            `json:"observedAt"`
	PriorIncomplete bool                 `json:"priorIncomplete,omitempty"`
	Items           []RiskReminder       `json:"items"`
}

// RiskOrigin locates an existing open decision without reading its notes or
// trusting its past authorization. The version pins discovery to the final read.
type RiskOrigin struct {
	Episode string
	Version uint64
	Kind    string
	Window  domain.CheckWindow
}

const maxPriorWindows = 8

// Look up the oldest earlier admission within the reporting bound. Never
// truncate to a prefix: that could manufacture a trigger or hide recovery.
// These keys only locate the window. CheckHistory authorizes the actual rows.
func claimWindow(ctx context.Context, tx Transaction, h CheckHistory) (domain.CheckWindow, bool, error) {
	before := h.Window.EarlierChecks()
	if !before.Valid() {
		return domain.CheckWindow{}, false, nil
	}
	remaining := domain.MaxCheckSamples - len(h.Items)
	keys, err := tx.CheckIndex(ctx, CheckSelection{Window: before, TerminalProjects: h.Projects}, CheckKey{}, remaining+1)
	if err != nil || len(keys) == 0 {
		return domain.CheckWindow{}, false, err
	}
	if len(keys) > remaining {
		return domain.CheckWindow{}, true, nil
	}
	// Keep unused days available for later evidence after a first claim.
	oldest := keys[len(keys)-1].StartedAt.UTC().Truncate(time.Second)
	return domain.CheckWindow{From: oldest, Until: h.Window.Until}, false, nil
}

type priorRisks struct {
	discover   bool
	discovery  domain.CheckWindow
	unsettled  []CheckKey
	heads      []RiskOrigin
	histories  []CheckHistory
	incomplete bool
}

// Bound the number of additional authorization rounds independently of the
// existing follow-up windows. A complete admission second remains mandatory
// even if only one run in it was identified by the index.
func (p *priorRisks) deliveryWindows(w domain.CheckWindow) map[domain.CheckWindow][]CheckKey {
	groups := make(map[domain.CheckWindow][]CheckKey)
	for i, key := range p.unsettled {
		window := w.EarlierDelivery(key.StartedAt)
		if i >= domain.MaxCheckSamples || len(groups) == maxPriorWindows && groups[window] == nil {
			p.incomplete = true
			break
		}
		if !window.Valid() {
			p.incomplete = true
			continue
		}
		groups[window] = append(groups[window], key)
	}
	return groups
}

func (l Ledger) priorRisks(ctx context.Context, a, pipelines port.Authorization, access riskAccess, discover bool, authorize ProjectAuthorization) (priorRisks, error) {
	var prior priorRisks
	w := access.history.Window
	err := l.Store.WithinMainline(ctx, access.grant, func(tx Transaction, _ time.Time) error {
		var e error
		prior.heads, e = tx.OpenRiskOrigins(ctx, w, domain.MaxCheckSamples+1)
		if e == nil && discover {
			prior.discover = true
			prior.discovery, prior.incomplete, e = claimWindow(ctx, tx, access.history)
			if e == nil {
				prior.unsettled, e = tx.UnsettledDeliveries(ctx, w.ClaimStart(), domain.MaxCheckSamples+1)
			}
		}
		return e
	})
	if err != nil {
		return prior, err
	}
	// Read each distinct source only once, outside any open transaction.
	current := make(map[string]bool)
	for _, r := range access.history.Risks.Items {
		current[r.Episode()] = true
	}
	seen := make(map[domain.CheckWindow]bool)
	for i, o := range prior.heads {
		if i >= domain.MaxCheckSamples {
			prior.incomplete = true
			break
		}
		window := domain.FollowUpWindow(o.Kind, o.Window, w)
		if current[o.Episode] || seen[window] {
			continue
		}
		if len(seen) == maxPriorWindows {
			prior.incomplete = true
			continue
		}
		seen[window] = true
	}
	if prior.discovery.Valid() {
		seen[prior.discovery] = true
	}
	for window := range prior.deliveryWindows(w) {
		seen[window] = true
	}
	for window := range seen {
		h, err := l.CheckHistory(ctx, a, pipelines, access.history.Projects, window, authorize)
		if err != nil {
			return prior, err
		}
		if h.Status != "READY" {
			prior.incomplete = true
			continue
		}
		prior.histories = append(prior.histories, h)
	}
	return prior, nil
}

type riskSource struct {
	window  domain.CheckWindow
	initial bool
}

// Recorded windows alone only contribute their exact decisions. Initial
// claims require a complete trend window or a matching delivery index key.
func (p priorRisks) collect(ctx context.Context, tx Transaction, at time.Time, h CheckHistory, risks []domain.DeliveryRisk, samples map[devops.ResourceID]domain.RiskEvidence) ([]domain.DeliveryRisk, map[string]riskSource, bool, error) {
	heads, err := tx.OpenRiskOrigins(ctx, h.Window, domain.MaxCheckSamples+1)
	if err != nil {
		return nil, nil, false, err
	}
	if !slices.Equal(heads, p.heads) {
		return nil, nil, false, ErrStale
	}
	if p.discover {
		source, limited, err := claimWindow(ctx, tx, h)
		if err != nil {
			return nil, nil, false, err
		}
		if limited || source != p.discovery {
			p.incomplete = true
			p.discovery = domain.CheckWindow{}
		}
		unsettled, err := tx.UnsettledDeliveries(ctx, h.Window.ClaimStart(), domain.MaxCheckSamples+1)
		if err != nil {
			return nil, nil, false, err
		}
		if !slices.Equal(unsettled, p.unsettled) {
			p.incomplete = true
			p.unsettled = nil
		}
	}
	active := make(map[string]bool)
	for _, r := range risks {
		active[r.Episode()] = true
	}
	var candidates []domain.DeliveryRisk
	earlier := make(map[domain.CheckWindow]map[string]domain.DeliveryRisk)
	for _, history := range p.histories {
		rows, e := history.completeRisks(ctx, tx, at)
		if errors.Is(e, ErrStale) {
			continue
		}
		if e != nil {
			return nil, nil, false, e
		}
		if history.Window == p.discovery {
			candidates = rows
		}
		earlier[history.Window] = make(map[string]domain.DeliveryRisk)
		for _, r := range rows {
			earlier[history.Window][r.Episode()] = r
		}
		for _, item := range history.Items {
			samples[item.Check.RunID] = item.riskEvidence()
		}
	}
	carried := make(map[string]riskSource)
	for i, o := range heads {
		if i >= domain.MaxCheckSamples {
			break
		}
		if active[o.Episode] {
			continue
		}
		window := domain.FollowUpWindow(o.Kind, o.Window, h.Window)
		r, ok := earlier[window][o.Episode]
		if !ok {
			p.incomplete = true
			continue
		}
		risks = append(risks, r)
		carried[o.Episode] = riskSource{window: window}
		active[o.Episode] = true
	}
	if p.discovery.Valid() && earlier[p.discovery] == nil {
		p.incomplete = true
	}
	for _, r := range candidates {
		id := r.Episode()
		if !active[id] && r.OpenedBefore(h.Window.From, samples) {
			risks = append(risks, r)
			carried[id] = riskSource{window: p.discovery, initial: true}
			active[id] = true
		}
	}
	byWindow := p.deliveryWindows(h.Window)
	for _, key := range p.unsettled {
		window := h.Window.EarlierDelivery(key.StartedAt)
		if !slices.Contains(byWindow[window], key) {
			continue
		}
		sample, found := samples[key.RunID]
		if earlier[window] == nil || !found || sample.ProjectID != key.ProjectID || sample.Check.PipelineID != key.PipelineID ||
			!sample.Check.StartedAt.Equal(key.StartedAt) {
			p.incomplete = true
			continue
		}
		for id, r := range earlier[window] {
			if !active[id] && r.OpenOnRun(key.RunID) {
				risks = append(risks, r)
				carried[id] = riskSource{window: window, initial: true}
				active[id] = true
			}
		}
	}
	return risks, carried, p.incomplete, nil
}

// Both projections authorize the same evidence. The register is an
// explicit project read. Only the inbox requires a personal duty.
func (l Ledger) riskWindows(ctx context.Context, a, pipelines port.Authorization, project devops.ResourceID, w domain.CheckWindow, personal bool, authorize ProjectAuthorization) (riskAccess, priorRisks, error) {
	if !w.Valid() || w.PipelineID != "" || devops.ValidateID("projectId", string(project)) != nil || authorize == nil {
		return riskAccess{}, priorRisks{}, domain.ErrInvalidRisk
	}
	access, err := l.riskAccess(ctx, a, pipelines, project, w, authorize)
	if err != nil {
		return riskAccess{}, priorRisks{}, err
	}
	if personal && !access.canHandle && !access.canReview {
		return riskAccess{}, priorRisks{}, domain.ErrPublicationDenied
	}
	prior, err := l.priorRisks(ctx, a, pipelines, access, !personal || access.canHandle, authorize)
	if err != nil {
		return riskAccess{}, priorRisks{}, err
	}
	if len(prior.histories) > 0 {
		duties, err := riskDuties(a, project, authorize)
		if err != nil {
			return riskAccess{}, priorRisks{}, err
		}
		if duties.canHandle != access.canHandle || duties.canReview != access.canReview {
			return riskAccess{}, priorRisks{}, ErrStale
		}
		access.grant = duties.grant
	}
	return access, prior, nil
}

type riskCase struct {
	RiskReference
	follow domain.RiskFollowUp
	digest string
}

// Reconcile current and earlier episodes inside the final transaction.
// Neither projection may publish a partial result on a failed replay.
func (prior priorRisks) replay(ctx context.Context, tx Transaction, at time.Time, history CheckHistory, visit func(riskCase, map[devops.ResourceID]domain.RiskEvidence) error) (bool, error) {
	risks, e := history.completeRisks(ctx, tx, at)
	if e != nil {
		return false, e
	}
	samples := make(map[devops.ResourceID]domain.RiskEvidence)
	for _, item := range history.Items {
		samples[item.Check.RunID] = item.riskEvidence()
	}
	current := len(risks)
	risks, carried, incomplete, e := prior.collect(ctx, tx, at, history, risks, samples)
	if e != nil {
		return false, e
	}
	episodes := make([]string, len(risks))
	for i, risk := range risks {
		episodes[i] = risk.Episode()
	}
	records, e := tx.RiskRecords(ctx, episodes)
	if e != nil {
		return false, e
	}
	for i, risk := range risks {
		log := records[episodes[i]]
		var source *domain.CheckWindow
		if origin, ok := carried[episodes[i]]; ok {
			if origin.initial {
				if len(log) != 0 || slices.ContainsFunc(risks, func(other domain.DeliveryRisk) bool {
					return len(records[other.Episode()]) != 0 && (other.CoversTrigger(risk) || risk.CoversTrigger(other))
				}) {
					continue
				}
			} else if len(log) == 0 {
				return false, ErrStale
			}
			source = &origin.window
		} else if len(log) == 0 && slices.ContainsFunc(risks[current:], func(older domain.DeliveryRisk) bool { return older.CoversTrigger(risk) }) {
			continue
		}
		events := make([]domain.RiskEvent, len(log))
		for j, r := range log {
			events[j] = r.Event
		}
		f, e := domain.RestoreRiskFollowUp(events, risk, at)
		if e != nil {
			return false, e
		}
		sample := samples[risk.RunIDs[0]].Check
		ref := RiskReference{EvidenceWindow: source, Version: len(events), Pipeline: sample.PipelineID, Binding: sample.BindingID, Risk: risk}
		digest := history.Digest
		if source != nil {
			digest = ""
			for _, previous := range prior.histories {
				if previous.Window == *source {
					digest = previous.Digest
					break
				}
			}
			if digest == "" {
				return false, ErrStale
			}
		}
		if err := visit(riskCase{RiskReference: ref, follow: f, digest: digest}, samples); err != nil {
			return false, err
		}
	}
	return incomplete, nil
}

func (l Ledger) RiskRegister(ctx context.Context, a, pipelines port.Authorization, project devops.ResourceID, w domain.CheckWindow, authorize ProjectAuthorization) (RiskRegister, error) {
	access, prior, err := l.riskWindows(ctx, a, pipelines, project, w, false, authorize)
	if err != nil {
		return RiskRegister{}, err
	}
	out := RiskRegister{Viewer: a.Subject.ID, Scope: access.history.Scope, Project: project, Window: w, Items: []RiskRegisterEntry{}}
	err = l.Store.WithinMainline(ctx, access.grant, func(tx Transaction, at time.Time) error {
		out.ObservedAt = at.UTC()
		var e error
		out.PriorIncomplete, e = prior.replay(ctx, tx, at, access.history, func(c riskCase, samples map[devops.ResourceID]domain.RiskEvidence) error {
			work, err := c.follow.Pending(c.Risk, at, samples)
			if err != nil {
				return err
			}
			if work.Task != "" {
				out.Items = append(out.Items, RiskRegisterEntry{RiskReference: c.RiskReference, RiskWork: work, Owner: c.follow.Owner, Digest: c.digest})
			}
			return nil
		})
		return e
	})
	if err != nil {
		return RiskRegister{}, err
	}
	return out, nil
}

// Evaluate with the viewer's current permissions. No worker impersonation,
// persisted copy of the evidence, recipient list or background grants.
func (l Ledger) RiskInbox(ctx context.Context, a, pipelines port.Authorization, project devops.ResourceID, w domain.CheckWindow, readID string, authorize ProjectAuthorization) (RiskInbox, error) {
	var empty, out RiskInbox
	if readID != "" && devops.ValidateDigest("reminderId", readID) != nil {
		return empty, domain.ErrInvalidRisk
	}
	access, prior, err := l.riskWindows(ctx, a, pipelines, project, w, true, authorize)
	if err != nil {
		return empty, err
	}
	err = l.Store.WithinMainline(ctx, access.grant, func(tx Transaction, at time.Time) error {
		out = RiskInbox{Viewer: a.Subject.ID, Scope: access.history.Scope, Project: project, Window: w, ObservedAt: at.UTC(), Items: []RiskReminder{}}
		var ids []string
		var e error
		out.PriorIncomplete, e = prior.replay(ctx, tx, at, access.history, func(c riskCase, samples map[devops.ResourceID]domain.RiskEvidence) error {
			duty, err := c.follow.Reminder(string(a.TenantID), string(project), a.Subject.ID, c.Risk, access.canHandle, access.canReview, at, samples)
			if err != nil {
				return err
			}
			if duty.Task != "" {
				ids = append(ids, duty.ID)
				out.Items = append(out.Items, RiskReminder{RiskReference: c.RiskReference, RiskDuty: duty})
			}
			return nil
		})
		if e != nil {
			return e
		}
		if readID != "" {
			if !slices.Contains(ids, readID) {
				return ErrStale
			}
			if e := tx.ReadRiskReminder(ctx, readID, at); e != nil {
				return e
			}
		}
		if len(ids) == 0 {
			return nil
		}
		receipts, e := tx.RiskReceipts(ctx, ids)
		if e != nil {
			return e
		}
		for i, item := range out.Items {
			out.Items[i].Read = receipts[item.ID]
		}
		if readID != "" && !receipts[readID] {
			return ErrStale
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}

type RiskSubscriptionRecord struct {
	domain.RiskSubscriptions
	KeyDigest, RequestDigest string
}

type RiskSubscriptionList struct {
	Viewer string               `json:"viewerId"`
	Scope  devops.ResourceScope `json:"scope"`
	domain.RiskSubscriptions
}

// Only an opt-in needs project duties. Losing access to a project must
// not prevent the original user from unsubscribing by number.
func (l Ledger) RiskSubscriptions(ctx context.Context, a, pipelines port.Authorization, cmd *domain.RiskSubscriptionChange, key string, authorize ProjectAuthorization) (RiskSubscriptionList, error) {
	var empty RiskSubscriptionList
	if !a.List || a.Subject.Kind != devops.SubjectUser || a.Action != iam.ActionDevOpsProjectRead ||
		a.Resource != (iam.ResourceReference{Kind: iam.ResourceDevOpsProject, ID: "collection"}) || port.ValidateAuthorization(a) != nil || authorize == nil {
		return empty, domain.ErrPublicationDenied
	}
	if (cmd == nil) != (key == "") || cmd != nil && !cmd.Valid() {
		return empty, domain.ErrInvalidRisk
	}
	grant := a
	if cmd != nil && cmd.Subscribe != nil {
		id := *cmd.Subscribe
		project, err := authorize.require(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, id)
		if err != nil {
			return empty, err
		}
		if !canListChanges(id, project, pipelines) {
			return empty, domain.ErrPublicationDenied
		}
		access, err := riskDuties(a, id, authorize)
		if err != nil {
			return empty, err
		}
		if !access.canHandle && !access.canReview {
			return empty, domain.ErrPublicationDenied
		}
		grant = access.grant
	}
	var subscriptions domain.RiskSubscriptions
	err := l.Store.WithinMainline(ctx, grant, func(tx Transaction, _ time.Time) error {
		rec, e := tx.RiskSubscriptions(ctx)
		if e != nil {
			return e
		}
		if !rec.Valid() {
			return domain.ErrRiskConflict
		}
		subscriptions = rec.RiskSubscriptions
		if cmd == nil {
			return nil
		}
		raw, _ := json.Marshal(cmd)
		k, d := domain.ContentDigest([]byte(key)), domain.ContentDigest(raw)
		if k == rec.KeyDigest {
			if rec.RequestDigest != d {
				return domain.ErrRiskConflict
			}
			return nil
		}
		if subscriptions.Revision != *cmd.Expected {
			return ErrStale
		}
		subscriptions, e = subscriptions.Change(*cmd)
		if e != nil {
			return e
		}
		return tx.AppendRiskSubscriptions(ctx, RiskSubscriptionRecord{subscriptions, k, d})
	})
	if err != nil {
		return empty, err
	}

	// Never make IAM calls inside a database transaction. The numeric slot
	// remains visible only to this principal, even when project read is lost.
	subscriptions.Items = slices.Clone(subscriptions.Items)
	for i, item := range subscriptions.Items {
		p, ok, e := authorize.inspect(a, iam.ActionDevOpsProjectRead, iam.ResourceDevOpsProject, item.Project)
		if e != nil {
			return empty, e
		}
		if ok && !sameReader(a, p) {
			return empty, port.ErrAuthorizationUnavailable
		}
		if !ok {
			subscriptions.Items[i].Project = ""
		}
	}
	return RiskSubscriptionList{a.Subject.ID, devops.ResourceScope{TenantID: a.TenantID}, subscriptions}, nil
}
