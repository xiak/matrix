package archive

import (
	"testing"
	"time"

	audit "github.com/xiak/matrix/api/audit/v1"
)

func TestVersionNeedsIndependentProofOfAllProperties(t *testing.T) {
	data := []byte("sealed evidence")
	until := time.Now().UTC().Add(time.Hour)
	v := Version{"bytes", "v1", Digest(data), len(data)}
	p := Proof{"COMPLIANCE", until, true}
	if err := v.Check(data, p, until); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Proof{{"GOVERNANCE", until, true}, {"COMPLIANCE", until, false}, {"COMPLIANCE", until.Add(-time.Second), true}} {
		if v.Check(data, bad, until) == nil {
			t.Fatal("accepted weaker protection")
		}
	}
	for _, x := range []Version{{v.Key, "null", v.SHA256, v.Size}, {v.Key, "", v.SHA256, v.Size}, {v.Key, v.ID, v.SHA256, v.Size + 1}, {v.Key, v.ID, Digest(nil), v.Size}} {
		if x.Check(data, p, until) == nil {
			t.Fatal("unidentified, truncated or substituted object")
		}
	}
}

func TestOneApprovedPartitionOneWindow(t *testing.T) {
	at := time.Now().UTC()
	rows := []audit.AuditRecord{{IngestedAt: at}, {IngestedAt: at.Add(Window - time.Millisecond)}, {IngestedAt: at.Add(Window)}}
	cut, err := Cut(rows)
	if err != nil || len(cut) != 2 {
		t.Fatal(err, len(cut))
	}
	h := Head{Number: 1, High: 10, Gaps: []Gap{{Sequence: 7}}}
	r := Request{ID: "r", Reason: "incident", Approval: "ticket", Kind: "normal", Limit: 3}
	for _, bad := range [][]uint64{{10}, {12, 11}, {11, 11}, {14}, {11, 12, 13}} {
		r.Withhold = bad
		if r.Validate(h) == nil {
			t.Fatal("invalid missing ranges", bad)
		}
	}
	r = Request{ID: "r2", Reason: "incident", Approval: "ticket2", Kind: "recovery", Limit: 1, Repair: 6}
	if r.Validate(h) == nil {
		t.Fatal("invented gap")
	}
	r.Repair = 7
	if err := r.Validate(h); err != nil {
		t.Fatal(err)
	}
}

func TestIndependentClockAndRenewalBoundaries(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, foreign := range []time.Time{{}, now.Add(-6 * time.Second), now.Add(6 * time.Second)} {
		if CheckClock(now, foreign) == nil {
			t.Fatal("untrusted clock admitted")
		}
	}
	if CheckClock(now, now.Add(-5*time.Second)) != nil {
		t.Fatal("skew boundary rejected")
	}
	if _, due := Renewal(now, now.Add(21*time.Second), 60); due {
		t.Fatal("premature renewal")
	}
	if next, due := Renewal(now, now.Add(20*time.Second), 60); !due || next.Before(now.Add(time.Minute)) {
		t.Fatal("retention gap")
	}
	b := Binding{Alias: "site", Policy: "ref", Keys: Digest(nil), Epoch: 4, Target: Digest([]byte("one")), RetainSeconds: 60}
	next := b
	next.Epoch++
	if next.Follows(b) {
		t.Fatal("reused key generation")
	}
	next.Keys = Digest([]byte("new"))
	if !next.Follows(b) || b.Follows(next) {
		t.Fatal("wrong rotation order")
	}
	next.Target = Digest([]byte("other"))
	if next.Follows(b) {
		t.Fatal("unapproved relocation")
	}
}

func TestSignedPhysicalLocationsAreExplicit(t *testing.T) {
	for _, id := range []string{"", "null", `[]`, `["",""]`, `["null","valid"]`, `["x","y","z"]`, `["left"]`, `[null,"right"]`} {
		if _, err := ParseLocations(id); err == nil {
			t.Fatal("noncanonical version reference accepted", id)
		}
	}
	for _, ids := range []Locations{{"left", "right"}, {"", "right"}, {"left", ""}} {
		actual, err := ParseLocations(ids.ID())
		if err != nil || actual != ids {
			t.Fatal("lost physical reference", actual, err)
		}
	}
}
