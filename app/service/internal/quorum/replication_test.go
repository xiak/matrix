package quorum

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

type savedVotes struct{ *raft.MemoryStorage }

func (m savedVotes) InitialState() (*pb.HardState, *pb.ConfState, error) {
	h, _, err := m.MemoryStorage.InitialState()
	return h, &pb.ConfState{Voters: []uint64{1, 2, 3}}, err
}
func (m savedVotes) Save(_ context.Context, h *pb.HardState, entries []*pb.Entry) error {
	if e := m.Append(entries); e != nil {
		return e
	}
	if !raft.IsEmptyHardState(h) {
		return m.SetHardState(h)
	}
	return nil
}
func TestThreeVotersRequireFreshMajority(t *testing.T) {
	if testing.Short() {
		t.Skip("live quorum")
	}
	var peers []Peer
	var sockets []net.Listener
	var keys [][]byte
	for i := 1; i <= 3; i++ {
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i)), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		raw, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
		if e != nil {
			t.Fatal(e)
		}
		key, e := x509.MarshalPKCS8PrivateKey(priv)
		if e != nil {
			t.Fatal(e)
		}
		peers = append(peers, Peer{Address: listener.Addr().String(), Region: "zone-" + cert.SerialNumber.String(), Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))})
		keys = append(keys, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		t.Cleanup(func() { listener.Close() })
		sockets = append(sockets, listener)
	}
	binding := strings.Repeat("6", 64)
	if _, e := New(1, peers, keys[2], binding); e == nil {
		t.Fatal("wrong voter key")
	}
	same := slices.Clone(peers)
	same[1].Certificate = same[0].Certificate
	if _, e := New(1, same, keys[0], binding); e == nil {
		t.Fatal("shared voter identity")
	}
	same = slices.Clone(peers)
	same[2].Region = same[0].Region
	if _, err := New(1, same, keys[0], binding); err == nil {
		t.Fatal("one region holds a majority")
	}
	var nodes [3]*Voter
	var halt [3]context.CancelFunc
	var stores [3]savedVotes
	var done [3]chan error
	for i := range peers {
		node, e := New(uint64(i+1), peers, keys[i], binding)
		if e != nil {
			t.Fatal(e)
		}
		nodes[i] = node
		stores[i] = savedVotes{raft.NewMemoryStorage()}
		done[i] = make(chan error, 1)
	}
	for _, l := range sockets {
		l.Close()
	}
	start := func(i int) {
		ctx, cancel := context.WithCancel(t.Context())
		halt[i] = cancel
		// Different transport capacities must agree on the same log
		// and still require live votes after a partition.
		if i == 1 {
			for _, limit := range []int{0, 9} {
				if err := nodes[i].Listen(ctx, stores[i], peers[i].Address, limit); err != invalid {
					t.Fatal("unbounded peer transport", err)
				}
			}
			go func() { done[i] <- nodes[i].Listen(ctx, stores[i], peers[i].Address, 8) }()
		} else {
			go func() { done[i] <- nodes[i].Run(ctx, stores[i]) }()
		}
	}
	stop := func(i int) {
		halt[i]()
		select {
		case e := <-done[i]:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("did not stop")
		}
	}
	for i := range nodes {
		start(i)
	}
	defer func() {
		for _, cancel := range halt {
			cancel()
		}
	}()
	waitFor := func(i int, after uint64) uint64 {
		limit := time.Now().Add(10 * time.Second)
		for time.Now().Before(limit) {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			n, err := nodes[i].Barrier(ctx)
			cancel()
			if err == nil && n > after {
				return n
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("no durable majority", i, after)
		return 0
	}
	// A single read submitted during election must survive discovery of
	// the leader. Do not mask dropped forwarding by polling from the test.
	firstRead, endRead := context.WithTimeout(t.Context(), 8*time.Second)
	startAt, err := nodes[0].Barrier(firstRead)
	endRead()
	if err != nil || startAt == 0 {
		t.Fatal("read stranded during election", startAt, err)
	}
	// Receipt lookup and the stream may ask the same voter for a
	// fresh prefix concurrently. Neither may steal another reply.
	results := make(chan error, 8)
	round, finish := context.WithTimeout(t.Context(), 3*time.Second)
	defer finish()
	for range cap(results) {
		go func() {
			n, err := nodes[0].Barrier(round)
			if err == nil && n < startAt {
				t.Error("regressed read watermark")
			}
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error("concurrent read", err)
		}
	}
	// Wait out the election marker. A hint is useful only after the
	// corresponding commitment has reached local durable storage.
	waitStored := func(minimum uint64) {
		t.Helper()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-nodes[1].Changes():
				h, _, err := stores[1].InitialState()
				if err != nil {
					t.Fatal(err)
				}
				if h.GetCommit() >= minimum {
					return
				}
			case <-timer.C:
				t.Fatal("committed proposal did not wake the replica", minimum)
			}
		}
	}
	waitStored(startAt)
	if e := nodes[0].Propose(t.Context(), []byte("first")); e != nil {
		t.Fatal(e)
	}
	waitStored(startAt + 1)
	at := waitFor(1, startAt)
	stop(0)
	// A single read sent to the lost primary must survive the change
	// of leadership. Repeated application reads could mask a lost proof.
	takeover, stopTakeover := context.WithTimeout(t.Context(), 5*time.Second)
	prior, err := nodes[1].Barrier(takeover)
	stopTakeover()
	if err != nil || prior <= at {
		t.Fatal("standby did not prove a new term", prior, at, err)
	}
	if e := nodes[1].Propose(t.Context(), []byte("second")); e != nil {
		t.Fatal(e)
	}
	second := waitFor(2, max(at, prior))
	stop(1)
	ctx, cancel := context.WithTimeout(t.Context(), 1900*time.Millisecond)
	defer cancel()
	if n, e := nodes[2].Barrier(ctx); e == nil {
		t.Fatal("minority served", n)
	}
	// Only the witness has the second command among the survivors.
	// Its lower pre-vote priority must not prevent it from taking over.
	start(0)
	rejoin, stopRejoin := context.WithTimeout(t.Context(), 5*time.Second)
	restored, err := nodes[0].Barrier(rejoin)
	stopRejoin()
	if err != nil || restored <= second {
		t.Fatal("witness with newer log could not lead", restored, second, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		h, _, e := stores[0].InitialState()
		if e != nil {
			t.Fatal(e)
		}
		if h.GetCommit() >= second {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("returning voter did not catch up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	entries, err := stores[0].Entries(1, second+1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, op := range entries {
		if len(op.Data) > 0 {
			commands = append(commands, string(op.Data))
		}
	}
	if !slices.Equal(commands, []string{"first", "second"}) {
		t.Fatal("committed data lost", commands)
	}
	// Restore a healthy majority without the preferred entrance. Read
	// proofs alone must not preempt it. Under sustained local demand the
	// incumbent can voluntarily transfer and all entries must survive.
	stop(0)
	start(1)
	prefix := waitFor(1, second-1)
	start(0)
	prefix = waitFor(0, prefix-1)
	for _, value := range []string{"third", "fourth", "fifth"} {
		if e := nodes[0].Propose(t.Context(), []byte(value)); e != nil {
			t.Fatal(e)
		}
		prefix = waitFor(0, prefix)
		// A ReadIndex may arrive before the follower's local save.
		deadline := time.Now().Add(4 * time.Second)
		for {
			state, _, err := stores[0].InitialState()
			if err != nil || time.Now().After(deadline) {
				t.Fatal("forwarded entry not durable", err)
			}
			if state.GetCommit() >= prefix {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		waitFor(0, prefix-1)
	}
	nodes[1].ReportProgress(startAt)
	after := waitFor(0, prefix)
	state, _, err := stores[0].InitialState()
	if err != nil || state.GetVote() != 1 || state.GetCommit() < after {
		t.Fatal("preferred entrance did not regain leadership", err, state, after)
	}
	entries, err = stores[0].Entries(second+1, after+1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	commands = nil
	for _, op := range entries {
		if len(op.Data) > 0 {
			commands = append(commands, string(op.Data))
		}
	}
	if !slices.Equal(commands, []string{"third", "fourth", "fifth"}) {
		t.Fatal("handoff lost forwarded data", commands)
	}
	deadline = time.Now().Add(3 * time.Second)
	for nodes[0].ReportProgress(after) != startAt {
		if time.Now().After(deadline) {
			t.Fatal("missing published standby position over authenticated peer link")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Promote and recover without giving the witness any publishing role.
	deadline = time.Now().Add(3 * time.Second)
	for nodes[1].ReportProgress(after) != after {
		if time.Now().After(deadline) {
			t.Fatal("returning site did not report its published position")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if nodes[2].ReportProgress(after) != 0 || nodes[2].published.Load() != 0 {
		t.Fatal("witness reported search progress")
	}
	stop(0)
	stop(1)
	stop(2)
}

func TestForwardingNeedsSustainedLocalDemandAndFreshDurability(t *testing.T) {
	var f forwarding
	if f.caughtUp(3, 8, 8, 8) {
		t.Fatal("idle follower")
	}
	for _, term := range []uint64{3, 4} {
		for i := uint64(8); i < 10; i++ {
			f.proposal(term, i)
			f.proposal(term, i)
			if f.caughtUp(term, i+1, i+1, i+1) || f.caughtUp(term, i+1, i+1, i+1) {
				t.Fatal("failed to distinguish sustained traffic from one forwarded burst")
			}
		}
	}
	f.proposal(4, 10)
	if f.caughtUp(3, 11, 11, 11) || f.caughtUp(4, 10, 10, 10) || f.caughtUp(4, 11, 10, 11) || f.caughtUp(4, 11, 11, 12) {
		t.Fatal("stale, uncommitted or incomplete local prefix")
	}
	if !f.caughtUp(4, 11, 11, 11) {
		t.Fatal("sustained forwarding did not request handoff")
	}
	for i := uint64(11); i < 16; i++ {
		f.proposal(4, i)
		if f.caughtUp(4, i+1, i+1, i+1) {
			t.Fatal("repeated transfer in same term")
		}
	}
}

func TestPeerPositionIsOnlyAFreshBoundedHint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &Voter{id: 1}
		for _, raw := range []string{"", "-1", "0", "bad", "18446744073709551616"} {
			p.observePartner(raw)
			if p.ReportProgress(42) != 0 {
				t.Fatal("invalid peer hint")
			}
		}
		p.observePartner("29")
		p.observePartner("20")
		if p.ReportProgress(42) != 29 || p.ReportProgress(28) != 0 {
			t.Fatal("stale or future publication")
		}
		time.Sleep(time.Second)
		if p.ReportProgress(42) != 0 {
			t.Fatal("stale progress paced a healthy writer")
		}
		p.observePartner("21")
		if p.ReportProgress(42) != 21 {
			t.Fatal("fresh peer continuity")
		}
	})
}
