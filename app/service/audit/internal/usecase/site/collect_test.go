package site

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/audit/internal/domain/site"
)

type lostReply struct {
	disk    Progress
	head    site.Checkpoint
	revoked bool
	uploads int
}

func (j *lostReply) Verify(*Progress, []Record) error { return nil }

func (j *lostReply) Save(p Progress) error { j.disk = p; return nil }

func (j *lostReply) Send(_ context.Context, r site.Transfer) (site.Receipt, error) {
	if len(r.Items) > 0 {
		j.uploads++
	}
	if j.revoked {
		return site.Receipt{}, site.ErrForbidden
	}
	if len(r.Items) > 0 {
		j.head, _ = j.head.Append(r.Source, r.Items[0])
		return site.Receipt{}, errors.New("reply lost after commit")
	}
	return site.Receipt{Revision: 3, Head: j.head}, nil
}

func TestLostReplyAndRevokedReconnect(t *testing.T) {
	id := strings.Repeat("a", 32)
	s := &lostReply{}
	now := time.Now().UTC()
	p := Progress{Coverage: "OBSERVING", Pending: []site.Observation{{File: id, End: 2, At: now, RequestID: id, Method: "GET", Status: 200, RawDigest: site.Hash([]byte("file"))}}}
	s.disk = p
	c := Collector{Source: id, Local: s, Evidence: s, Remote: s, Progress: p}
	if c.Tick(t.Context(), now) == nil || s.uploads != 1 || s.head.Sequence != 1 {
		t.Fatal("no lost response")
	}
	c = Collector{Source: id, Local: s, Evidence: s, Remote: s, Progress: s.disk}
	s.revoked = true
	if c.Tick(t.Context(), now) != site.ErrForbidden || s.uploads != 1 || !s.disk.Suspended || len(s.disk.Pending) != 1 {
		t.Fatal("data on revoked probe")
	}
	s.revoked = false
	if err := c.Tick(t.Context(), now.Add(2*time.Second)); err != nil || s.uploads != 1 || s.disk.Suspended || len(s.disk.Pending) != 0 || s.disk.Ack != s.head {
		t.Fatal("duplicate", err)
	}
	corrupt := s.head
	corrupt.Receipt = "altered"
	if reconcile(id, &s.disk, corrupt) != site.ErrGap {
		t.Fatal("accepted different receipt")
	}
	if reconcile(id, &s.disk, site.Checkpoint{}) != site.ErrGap {
		t.Fatal("rewind")
	}
}

type rejectingProof struct{}

func (rejectingProof) Verify(p *Progress, _ []Record) error {
	p.Pending = append(p.Pending, site.Observation{End: 1})
	p.Cursor.Offset = 1
	return Conflict{Index: 1}
}
func TestHandoffPreservesRejectionAndFencesEpoch(t *testing.T) {
	id := strings.Repeat("f", 32)
	j := &lostReply{}
	b := InputBinding{Epoch: 2, Fingerprint: "new"}
	p := Progress{Coverage: "OBSERVING", Binding: InputBinding{Epoch: 1, Fingerprint: "original"}}
	c := Collector{Source: id, Input: b, Local: j, Progress: p, Remote: j, Evidence: rejectingProof{}}
	rows := []Record{{Offset: 0}, {Offset: 5}}
	if c.Accept(rows, "h") != ErrNotReady {
		t.Fatal("received before fresh probe")
	}
	if err := c.Tick(t.Context(), time.Now()); err != nil || j.disk.Binding != b {
		t.Fatal(err)
	}
	if c.Accept(rows, "h") != site.ErrGap || j.disk.Rejected == nil || j.disk.Rejected.Offset != 5 || j.disk.Rejected.Batch != "h" || j.disk.Coverage != "GAP" || len(j.disk.Pending) != 0 || j.disk.Cursor.Offset != 0 {
		t.Fatal("partial advance", j.disk)
	}
	for _, input := range []InputBinding{{Epoch: 1, Fingerprint: "original"}, {Epoch: 2, Fingerprint: "wrong"}, {Epoch: 3, Fingerprint: "new"}} {
		retired := Collector{Input: input, Progress: j.disk}
		if err := retired.Tick(t.Context(), time.Now()); err != site.ErrForbidden {
			t.Fatal("stale binding", input, err)
		}
	}
}

type unavailableDisk struct{}

func (unavailableDisk) Save(Progress) error { return errors.New("storage unavailable") }

type matchingProof struct{}

func (matchingProof) Verify(p *Progress, rows []Record) error {
	p.Cursor.Offset += int64(len(rows))
	return nil
}

func TestNoAcknowledgementOrPositionOnFailedSnapshot(t *testing.T) {
	input := InputBinding{Epoch: 1, Fingerprint: "approved"}
	p := Progress{Binding: input, Coverage: "OBSERVING"}
	for _, verifier := range []Evidence{matchingProof{}, rejectingProof{}} {
		c := Collector{Input: input, Local: unavailableDisk{}, Progress: p, Evidence: verifier, ready: true}
		if err := c.Accept([]Record{{Offset: 0}, {Offset: 1}}, "batch"); err != ErrNotReady || c.Progress.Cursor.Offset != 0 || c.Progress.Rejected != nil || c.Progress.Coverage != "OBSERVING" {
			t.Fatal("released or modified an uncommitted batch", err, c.Progress)
		}
	}
}
