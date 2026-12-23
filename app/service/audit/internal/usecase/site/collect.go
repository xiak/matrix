package site

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

// InputBinding is provisioned locally. It cannot change the source identity
// or grant any authority to write to the centre.
type InputBinding struct {
	Epoch       uint64
	Fingerprint string
}

type Record struct {
	Offset int64
	Body   []byte
}

type Rejection struct {
	Batch        string
	Count, Index int
	Offset       int64
	Reason       string
}

var ErrBusy = errors.New("site capacity exhausted")
var ErrNotReady = errors.New("site not ready")

// Evidence verifies an offered range against read-only source material.
// With no records it only checks coverage and rotation, never tails the file.
type Evidence interface {
	Verify(*Progress, []Record) error
}

type Conflict struct{ Index int }

func (c Conflict) Error() string { return "source evidence mismatch" }

type FileCursor struct {
	Identity, Generation, Anchor string
	Offset                       int64
}
type Progress struct {
	Cursor, Sealed, Successor FileCursor
	Binding                   InputBinding
	Staged                    []site.Observation
	Rejected                  *Rejection
	Ack                       site.Checkpoint
	Pending                   []site.Observation
	Coverage                  string
	Suspended                 bool
}
type Journal interface {
	Save(Progress) error
}
type Channel interface {
	Send(context.Context, site.Transfer) (site.Receipt, error)
}

type Collector struct {
	Source      string
	Local       Journal
	Evidence    Evidence
	Input       InputBinding
	ready       bool
	Remote      Channel
	Progress    Progress
	NextContact time.Time
}

// Accept is a single-writer operation, serialized with Tick by the site
// runtime. An HTTP success requires a durable local handoff of the whole batch.
func (c *Collector) Accept(records []Record, digest string) error {
	p := c.Progress
	if p.Suspended {
		return site.ErrForbidden
	}
	if !c.ready || p.Binding != c.Input || p.Binding.Epoch == 0 {
		return ErrNotReady
	}
	if p.Coverage == "GAP" {
		return site.ErrGap
	}
	if len(records) == 0 {
		return nil
	}
	p.Pending = slices.Clone(p.Pending)
	p.Staged = slices.Clone(p.Staged)
	err := c.Evidence.Verify(&p, records)
	var mismatch Conflict
	if errors.As(err, &mismatch) || errors.Is(err, site.ErrGap) {
		// Keep only an encrypted reference. A malformed row must not commit
		// any other row, even if the verifier already matched a prefix.
		p = c.Progress
		rejection := &Rejection{Batch: digest, Count: len(records), Index: -1, Offset: -1, Reason: "UNPROVEN_RANGE"}
		if errors.As(err, &mismatch) {
			rejection.Index = mismatch.Index
			rejection.Offset = records[mismatch.Index].Offset
			rejection.Reason = "RECORD_CONFLICT"
		}
		p.Coverage, p.Rejected = "GAP", rejection
		c.NextContact = time.Time{}
		if err := c.persist(p); err != nil {
			return ErrNotReady
		}
		return site.ErrGap
	}
	if err != nil {
		return err
	}
	if moved(p, c.Progress) {
		if err := c.persist(p); err != nil {
			return ErrNotReady
		}
		c.NextContact = time.Time{}
	}
	return nil
}

func moved(a, b Progress) bool {
	return a.Cursor != b.Cursor || a.Sealed != b.Sealed || a.Successor != b.Successor ||
		len(a.Pending) != len(b.Pending) || len(a.Staged) != len(b.Staged) || a.Coverage != b.Coverage
}

func reconcile(source string, p *Progress, head site.Checkpoint) error {
	n := head.Sequence - p.Ack.Sequence
	if n < 0 || n > int64(len(p.Pending)) {
		return site.ErrGap
	}
	check := p.Ack
	for _, o := range p.Pending[:n] {
		var err error
		check, err = check.Append(source, o)
		if err != nil {
			return err
		}
	}
	if check != head {
		return site.ErrGap
	}
	p.Ack = head
	p.Pending = p.Pending[n:]
	return nil
}

func (c *Collector) persist(p Progress) error {
	if err := c.Local.Save(p); err != nil {
		return err
	}
	c.Progress = p
	return nil
}

// A transport outage permits locally authorized buffering. An explicit
// denial instead freezes further reads, including across process restarts.
func (c *Collector) contact(ctx context.Context, r site.Transfer) (site.Receipt, error) {
	ack, err := c.Remote.Send(ctx, r)
	if errors.Is(err, site.ErrForbidden) && !c.Progress.Suspended && c.Progress.Coverage != "" {
		c.Progress.Suspended = true
		if saveErr := c.persist(c.Progress); saveErr != nil {
			return site.Receipt{}, saveErr
		}
	}
	return ack, err
}

func (c *Collector) Tick(ctx context.Context, now time.Time) error {
	p := c.Progress
	// A blank volume cannot enroll offline or assume the identity of a
	// previously running reader from the central position alone.
	first := p.Coverage == ""
	if c.Input.Epoch < p.Binding.Epoch || c.Input.Epoch == p.Binding.Epoch && c.Input != p.Binding ||
		c.Input.Epoch > p.Binding.Epoch && c.Input.Fingerprint == p.Binding.Fingerprint {
		return site.ErrForbidden
	}
	if c.ready && !first && !p.Suspended && p.Coverage != "GAP" {
		if err := c.Evidence.Verify(&p, nil); err != nil {
			if errors.Is(err, site.ErrGap) {
				p.Coverage = "GAP"
			} else {
				p.Coverage = "UNAVAILABLE"
			}
		}
		if moved(p, c.Progress) {
			if err := c.persist(p); err != nil {
				return err
			}
			c.NextContact = time.Time{}
		}
	}
	if now.Before(c.NextContact) {
		return nil
	}
	c.NextContact = now.Add(time.Second)
	ack, err := c.contact(ctx, site.Transfer{Source: c.Source, Sent: now})
	if err != nil {
		return err
	}
	if ack.Revision <= 0 {
		return site.ErrForbidden
	}
	if first {
		p.Coverage = "UNAVAILABLE"
	}
	if err = reconcile(c.Source, &p, ack.Head); err != nil {
		p.Coverage = "GAP"
		if saveErr := c.persist(p); saveErr != nil {
			return saveErr
		}
		// Signal the mismatch without adopting the remote prefix or sending
		// potentially duplicated or displaced data.
		_, _ = c.Remote.Send(ctx, site.Transfer{Source: c.Source, Sent: time.Now(), Revision: ack.Revision, After: ack.Head, Coverage: "GAP"})
		return err
	}
	if first || p.Suspended || p.Ack != c.Progress.Ack || p.Binding != c.Input {
		p.Binding = c.Input
		p.Suspended = false
		if err = c.persist(p); err != nil {
			return err
		}
	}
	c.ready = true
	n := min(len(p.Pending), site.BatchSize)
	status := p.Coverage
	if len(p.Pending) > n {
		status = "CATCHING_UP"
	}
	sent := site.Transfer{Source: c.Source, Sent: time.Now(), Revision: ack.Revision, After: p.Ack, Coverage: status, Items: p.Pending[:n]}
	result, err := c.contact(ctx, sent)
	if err != nil {
		return err
	}
	if result.Revision != ack.Revision || result.Head.Sequence != p.Ack.Sequence+int64(n) {
		return site.ErrConflict
	}
	if err = reconcile(c.Source, &p, result.Head); err != nil {
		return err
	}
	if n > 0 {
		if err = c.persist(p); err != nil {
			return err
		}
	}
	c.NextContact = now.Add(3 * time.Second)
	if len(p.Pending) > 0 || first {
		c.NextContact = time.Time{}
	}
	return nil
}
