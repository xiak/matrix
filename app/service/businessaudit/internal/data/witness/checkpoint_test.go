package witness

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

func TestIndependentPublishedPrefix(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := Directory{t.TempDir(), hex.EncodeToString(pub)}
	src := domain.Source{Space: "beta", ID: "app", Actions: []string{"approved"}}
	plan := domain.Plan{RetentionDays: 30, EventsPerSecond: 50, ConcurrentQueries: 2, MaxExport: 10, Revision: "v1", EventsPerDay: 2, MaxPending: 2, MaxEventBytes: 4096}
	var records []domain.Record
	h := domain.Head{}
	for _, id := range []string{"a", "b"} {
		e := domain.Event{ID: id, OccurredAt: "2026-01-01T00:00:00Z", Actor: "person", Target: "doc", Action: "approved", Outcome: "success", Correlation: "link"}
		receipt, err := domain.Accept(src, plan, h, nil, e, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, domain.Record{Receipt: receipt, Event: e})
		h.Previous = receipt.Digest
		h.Sequence++
	}
	if s, err := d.Read("beta", "app"); s != nil || err != nil {
		t.Fatal(err)
	}
	if err := d.Seal("beta", "app", records, make([]byte, 32)); err != domain.Denied {
		t.Fatal("wrong signer", err)
	}
	for _, batch := range [][]domain.Record{records[:1], records, records} {
		if err := d.Seal("beta", "app", batch, priv.Seed()); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Seal("beta", "app", records[:1], priv.Seed()); err != domain.Corrupt {
		t.Fatal("rollback", err)
	}
	s, err := d.Read("beta", "app")
	if err != nil || s.Through != 2 {
		t.Fatal("last good proof lost", err)
	}
	b, err := os.ReadFile(d.name("beta", "app"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(d.name("other", "app"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("other", "app"); err != domain.Corrupt {
		t.Fatal("cross-space proof")
	}
	b[len(b)-14] ^= 1
	if err = os.WriteFile(d.name("beta", "app"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("beta", "app"); err != domain.Corrupt {
		t.Fatal("damaged proof")
	}
}
