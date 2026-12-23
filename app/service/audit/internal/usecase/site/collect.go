package site

import (
	"context"
	"errors"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

// Progress is a single encrypted, atomically replaced journal. The reader
// cursor never outruns the durable batch it produced.
type FileCursor struct {
	Identity, Generation, Anchor string
	Offset                       int64
}
type Progress struct {
	Cursor, Sealed FileCursor
	Ack            site.Checkpoint
	Pending        []site.Observation
	Coverage       string
	Suspended      bool
}
type Journal interface {
	Scan(*Progress) error
	Save(Progress) error
}
type Channel interface {
	Send(context.Context, site.Transfer) (site.Receipt, error)
}

type Collector struct {
	Source      string
	Local       Journal
	Remote      Channel
	Progress    Progress
	NextContact time.Time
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
	if !first && !p.Suspended && p.Coverage != "GAP" {
		if err := c.Local.Scan(&p); err != nil {
			return err
		}
		if p.Cursor != c.Progress.Cursor || p.Sealed != c.Progress.Sealed || len(p.Pending) != len(c.Progress.Pending) || p.Coverage != c.Progress.Coverage {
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
	if first || p.Suspended || p.Ack != c.Progress.Ack {
		p.Suspended = false
		if err = c.persist(p); err != nil {
			return err
		}
	}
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
