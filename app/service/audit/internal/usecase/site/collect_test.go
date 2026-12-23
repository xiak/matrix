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

func (j *lostReply) Scan(*Progress) error { return nil }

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
	c := Collector{Source: id, Local: s, Remote: s, Progress: p}
	if c.Tick(t.Context(), now) == nil || s.uploads != 1 || s.head.Sequence != 1 {
		t.Fatal("no lost response")
	}
	c = Collector{Source: id, Local: s, Remote: s, Progress: s.disk}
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
