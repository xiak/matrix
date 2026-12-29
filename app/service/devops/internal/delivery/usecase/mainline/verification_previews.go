package mainline

import (
	"context"
	"slices"
	"sync"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// VerificationPreviews holds transient output only on the API replica that
// authorized its publication. Silent slots, a full store or restarts cannot
// impede verification or change the evidence returned by the log reader.
type VerificationPreviews struct {
	mu    sync.Mutex
	slots map[previewKey]*previewSlot
}

type previewKey struct {
	tenant   devops.TenantID
	run      devops.ResourceID
	instance string
}
type previewSlot struct {
	access domain.VerificationAccess
	grant  VerificationGrant
	expiry *time.Timer
}

func (s *VerificationPreviews) record(v domain.VerificationAccess, g VerificationGrant) bool {
	if s == nil {
		return false
	}
	p := *v.Preview
	v.Preview = &p
	key := previewKey{v.Tenant, v.Run, p.Node.Key()}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Before(p.ObservedAt) || !now.Before(p.ExpiresAt) {
		return false
	}
	if s.slots == nil {
		s.slots = make(map[previewKey]*previewSlot)
	}
	if old := s.slots[key]; old != nil {
		previous := old.access
		if previous.Preview.Node.Attempt > p.Node.Attempt ||
			previous.Command == v.Command && (previous.Fence > v.Fence || previous.Fence == v.Fence &&
				(previous.Runner != v.Runner || previous.Key != v.Key || previous.Preview.ThroughBytes >= p.ThroughBytes || previous.Preview.ObservedAt.After(p.ObservedAt))) {
			return false
		}
		old.expiry.Stop()
	} else if len(s.slots) >= 128 {
		return false
	}
	slot := &previewSlot{access: v, grant: g}
	s.slots[key] = slot
	slot.expiry = time.AfterFunc(time.Until(p.ExpiresAt), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.slots[key] == slot {
			delete(s.slots, key)
		}
	})
	return true
}

// LogPreviews is called only after the stream's exact, audited run and log
// read. Recheck each lease without holding the cache lock. A stale decision,
// takeover, stop, terminal approval or a lost dependency drops the sample.
func (l *Ledger) LogPreviews(ctx context.Context, tenant devops.TenantID, run devops.ResourceID, at time.Time, node *devops.VerificationLogNode) []devops.VerificationLogPreview {
	if l == nil || l.Previews == nil || l.Verifications == nil {
		return nil
	}
	s := l.Previews
	var result []devops.VerificationLogPreview
	// Capture only this run's instance keys. Never hold the mutex across an
	// IAM or lease check, or return a sample replaced during that check.
	var ids []string
	s.mu.Lock()
	for key := range s.slots {
		if key.tenant == tenant && key.run == run && (node == nil || node.Key() == key.instance) {
			ids = append(ids, key.instance)
		}
	}
	s.mu.Unlock()
	slices.Sort(ids)
	for _, id := range ids {
		key := previewKey{tenant, run, id}
		s.mu.Lock()
		slot := s.slots[key]
		s.mu.Unlock()
		if slot == nil {
			continue
		}
		v := slot.access
		p := v.Preview
		if node != nil && p.Node != *node || at.Before(p.ObservedAt) || !at.Before(p.ExpiresAt) {
			continue
		}
		check, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		g, err := l.Verifications.LiveVerification(check, v)
		valid := err == nil && check.Err() == nil && g == slot.grant && g.Node && !g.Cancelling
		cancel()
		s.mu.Lock()
		if valid && slot == s.slots[key] && time.Now().Before(p.ExpiresAt) {
			result = append(result, *p)
		}
		s.mu.Unlock()
	}
	return result
}
