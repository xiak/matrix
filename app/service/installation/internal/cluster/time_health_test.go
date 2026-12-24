package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/internal/processmtls"
)

func TestTimeTargets(t *testing.T) {
	const ms = time.Millisecond
	tests := []struct {
		name           string
		offsets        [3]int
		rtt, distance  int
		unsynced       bool
		status, reason string
	}{
		{"nominal", [3]int{2, 1, 3}, 1, 27, false, "healthy", "within_target"},
		{"behind", [3]int{-9, -10, -9}, 1, 27, false, "warning", "outside_target"},
		{"delay", [3]int{}, 10, 27, false, "warning", "outside_target"},
		{"jitter", [3]int{3, -2, 1}, 1, 27, false, "warning", "outside_target"},
		{"peak", [3]int{0, 50, 1}, 1, 27, false, "unhealthy", "clock_skew"},
		{"negative", [3]int{-50, 1, 0}, 1, 27, false, "unhealthy", "clock_skew"},
		{"jump", [3]int{10, -10, 1}, 1, 27, false, "unhealthy", "unstable_clock"},
		{"slow", [3]int{}, 100, 27, false, "unhealthy", "slow_reference"},
		{"root", [3]int{}, 1, 1000, false, "unhealthy", "reference_uncertain"},
		{"kernel", [3]int{}, 1, 27, true, "unhealthy", "kernel_unsynchronized"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := TimeHealth{KernelSynchronized: !tc.unsynced}
			s := make([]sample, 3)
			for i, d := range tc.offsets {
				s[i] = sample{offset: time.Duration(d) * ms, stratum: 3}
			}
			s[0].distance = time.Duration(tc.distance) * ms
			s[1].rtt = time.Duration(tc.rtt) * ms
			r.assess(s, 0)
			if r.Status != tc.status || r.Reason != tc.reason || r.Measurement == nil || r.Measurement.Samples != 3 {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestClockStepRejectsAnOtherwiseHealthyWindow(t *testing.T) {
	for _, step := range []time.Duration{-6 * time.Millisecond, 6 * time.Millisecond} {
		r := TimeHealth{KernelSynchronized: true}
		r.assess(make([]sample, 3), step)
		if r.Reason != "clock_step" || r.Measurement != nil || r.Status != "unhealthy" {
			t.Fatalf("accepted step %v", step)
		}
	}
}

func clockDirectory() processmtls.Directory {
	return processmtls.Directory{Installation: "mx", Revision: 8, Nodes: []processmtls.Node{
		{Name: "worker", Address: "10.0.0.2", State: "joining", Domain: "one", Services: map[string]uint16{"postgres": 5432}},
		{Name: "reference", Address: "10.0.0.3", State: "active", Domain: "two", Services: map[string]uint16{"ntp": 123}},
	}}
}

func TestTimeHealthUsesApprovedPeersOnly(t *testing.T) {
	d := clockDirectory()
	checks := 0
	read := func(local, remote string) (sample, string) {
		if local != "10.0.0.2" || remote != "10.0.0.3:123" {
			t.Error("unapproved path")
		}
		checks++
		return sample{time.Duration([]int{1, -3, -2}[checks-1]) * time.Millisecond, 123 * time.Microsecond, 20 * time.Millisecond, 4}, ""
	}
	synced := func() bool { return true }
	r, err := checkTime(t.Context(), d, "worker", []string{"reference"}, read, synced, 0)
	if err != nil || r.Status != "healthy" || r.Revision != 8 || r.ObservedAt.IsZero() || r.Measurement == nil || *r.Measurement != (TimeMeasurement{3, 4, -2000, 3000, 4000, 123, 20000}) {
		t.Fatalf("result %+v, %v", r, err)
	}
	deny := func(node, reference string) {
		t.Helper()
		if _, err := checkTime(t.Context(), d, node, []string{reference}, read, synced, 0); !errors.Is(err, processmtls.ErrDirectory) || checks != 3 {
			t.Fatal("probed an unapproved peer")
		}
	}
	deny("unknown", "reference")
	deny("reference", "reference")
	deny("worker", "10.0.0.3")
	deny("worker", "worker")
	d.Nodes[0].State = "retired"
	deny("worker", "reference")
	d.Nodes[0].State = "active"
	for _, state := range []string{"joining", "retired", "draining"} {
		d.Nodes[1].State = state
		deny("worker", "reference")
	}
	d.Nodes[1].State = "active"
	d.Nodes[1].Services["ntp"] = 1123
	deny("worker", "reference")
	delete(d.Nodes[1].Services, "ntp")
	deny("worker", "reference")
}

func TestTimeHealthRequiresCompleteObservations(t *testing.T) {
	d := clockDirectory()
	good := func() bool { return true }
	calls := 0
	r, err := checkTime(t.Context(), d, "worker", []string{"reference"}, func(string, string) (sample, string) {
		calls++
		if calls == 2 {
			return sample{}, "reference_unavailable"
		}
		return sample{}, ""
	}, good, 0)
	if err != nil || calls != 2 || r.Measurement != nil || r.Status != "unhealthy" || r.Reason != "reference_unavailable" {
		t.Fatal("missing measurement treated as zero")
	}
	polls := 0
	r, err = checkTime(t.Context(), d, "worker", []string{"reference"}, func(string, string) (sample, string) { return sample{}, "" }, func() bool { polls++; return polls == 1 }, 0)
	if err != nil || r.KernelSynchronized || r.Reason != "kernel_unsynchronized" {
		t.Fatal("kernel sync lost mid-probe")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = checkTime(ctx, d, "worker", []string{"reference"}, func(string, string) (sample, string) { cancel(); return sample{}, "" }, good, time.Hour)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Use loopback, never the machine's real time server. A valid response must
// correlate with the request and report a fresh, synchronized reference.
func TestTimeReadNTP(t *testing.T) {
	for _, mode := range []string{"valid", "unsynchronized", "unrelated", "stale"} {
		t.Run(mode, func(t *testing.T) {
			sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			done := make(chan error, 1)
			go func() {
				var b [48]byte
				n, peer, err := sock.ReadFromUDP(b[:])
				if err != nil {
					done <- err
					return
				}
				if n != 48 || b[0]&0x3f != 0x23 {
					done <- errors.New("not an NTPv4 client")
					return
				}
				var reply [48]byte
				reply[0], reply[1], reply[2], reply[3] = 0x24, 3, 6, 236
				copy(reply[24:32], b[40:48])
				now := time.Now().Add(-2 * time.Second)
				set := func(pos int, ts time.Time) {
					binary.BigEndian.PutUint32(reply[pos:], uint32(ts.Unix()+2208988800))
					binary.BigEndian.PutUint32(reply[pos+4:], uint32(uint64(ts.Nanosecond())<<32/1e9))
				}
				set(16, now.Add(-time.Minute))
				set(32, now)
				set(40, now)
				switch mode {
				case "unsynchronized":
					reply[0] |= 0xc0
				case "unrelated":
					reply[24] ^= 1
				case "stale":
					set(16, now.Add(-2*time.Hour))
				}
				_, err = sock.WriteToUDP(reply[:], peer)
				done <- err
			}()
			s, reason := readClock("127.0.0.1", sock.LocalAddr().String())
			sock.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if mode == "valid" {
				if reason != "" || s.stratum != 3 || s.offset < time.Second || s.offset > 3*time.Second {
					t.Fatalf("sample=%+v reason=%s", s, reason)
				}
			} else if reason != "reference_invalid" {
				t.Fatal("invalid response measured as healthy")
			}
		})
	}
}

func TestRedundantReferences(t *testing.T) {
	d := clockDirectory()
	d.Nodes = append(d.Nodes, processmtls.Node{Name: "other", Domain: "three", State: "active", Address: "10.0.0.4", Services: map[string]uint16{"ntp": 123}})
	for _, tc := range []struct {
		name, first, other   string
		a, b                 int
		same, unsynced       bool
		status, reason, pick string
	}{
		{"healthy", "", "", -1, 3, false, false, "healthy", "within_target", "reference"},
		{"primary down", "reference_unavailable", "", 0, 2, false, false, "warning", "redundancy_degraded", "other"},
		{"standby down", "", "reference_unavailable", 2, 0, false, false, "warning", "redundancy_degraded", "reference"},
		{"lost both", "reference_unavailable", "reference_unavailable", 0, 0, false, false, "unhealthy", "no_reference", ""},
		{"invalid", "reference_invalid", "", 0, 0, false, false, "unhealthy", "unsafe_reference", ""},
		{"prefer healthy", "", "", 11, 4, false, false, "warning", "outside_target", "other"},
		{"conflicting", "", "", 25, -25, false, false, "unhealthy", "references_disagree", ""},
		{"different", "", "", 5, -5, false, false, "warning", "references_disagree", "reference"},
		{"same domain", "", "", 0, 0, true, false, "warning", "shared_reference_domain", "reference"},
		{"kernel lost", "", "", 0, 0, false, true, "unhealthy", "kernel_unsynchronized", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.Nodes[2].Domain = "three"
			if tc.same {
				d.Nodes[2].Domain = d.Nodes[1].Domain
			}
			r, e := checkTime(t.Context(), d, "worker", []string{"reference", "other"}, func(local, peer string) (sample, string) {
				if peer == "10.0.0.3:123" {
					return sample{offset: time.Duration(tc.a) * time.Millisecond}, tc.first
				}
				return sample{offset: time.Duration(tc.b) * time.Millisecond}, tc.other
			}, func() bool { return !tc.unsynced }, 0)
			if e != nil || r.Status != tc.status || r.Reference != tc.pick || r.Reason != tc.reason || len(r.Sources) != 2 || (r.Measurement == nil) != (tc.pick == "") {
				t.Fatalf("observation=%+v error=%v", r, e)
			}
			if tc.first == "" && tc.other == "" {
				if r.ReferenceSpreadUS == nil || *r.ReferenceSpreadUS != (time.Duration(tc.a-tc.b)*time.Millisecond).Abs().Microseconds() {
					t.Fatal("lost inter-source disagreement")
				}
			} else if r.ReferenceSpreadUS != nil {
				t.Fatal("invented comparison")
			}
		})
	}
	for _, refs := range [][]string{nil, {"reference", "other", "reference"}, {"reference", "unknown"}, {"reference", "worker"}, {"a", "b", "c", "d", "e"}} {
		_, err := checkTime(t.Context(), d, "worker", refs, func(string, string) (sample, string) {
			t.Error("packet sent before validating all references")
			return sample{}, ""
		}, func() bool { return true }, 0)
		if !errors.Is(err, processmtls.ErrDirectory) {
			t.Errorf("accepted %v", refs)
		}
	}
}

func TestReferenceOutageDoesNotBlockHealthyWindow(t *testing.T) {
	d := clockDirectory()
	d.Nodes = append(d.Nodes, processmtls.Node{Name: "backup", Domain: "three", State: "active", Address: "10.0.0.4", Services: map[string]uint16{"ntp": 123}})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	sampled := make(chan struct{})
	count := 0
	read := func(_, peer string) (sample, string) {
		if peer == "10.0.0.3:123" {
			select {
			case <-sampled:
			case <-ctx.Done():
			}
			return sample{}, "reference_unavailable"
		}
		count++
		if count == 3 {
			close(sampled)
		}
		return sample{offset: time.Millisecond}, ""
	}
	r, err := checkTime(ctx, d, "worker", []string{"reference", "backup"}, read, func() bool { return true }, 0)
	if err != nil || r.Reference != "backup" || r.Reason != "redundancy_degraded" || r.Measurement == nil || r.Measurement.Samples != 3 {
		t.Fatalf("independent probe window: %+v, %v", r, err)
	}
}
