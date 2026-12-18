package exchange

import (
	"bytes"
	"context"
	"encoding/hex"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBindingRejectsSameHostAndUnrelatedDestinations(t *testing.T) {
	l := Link{From: Site{"a", "north"}, To: Site{"b", "south"}, Key: strings.Repeat("01", 32), Directory: t.TempDir()}
	open := func(space string) (Mailbox, error) {
		return l.Open("spare", "home", strings.Repeat("a", 64), space, "feed", "index", "plan", false)
	}
	b, e := open("ws")
	if e != nil {
		t.Fatal(e)
	}
	review, e := l.Open("spare", "home", strings.Repeat("a", 64), "ws", "feed", "index", "plan", true)
	if e != nil || review.Binding() == b.Binding() {
		t.Fatal("review requires its own verified identity")
	}
	other, e := open("peer")
	if e != nil || other.binding == b.binding {
		t.Fatal("tenant scope")
	}
	l.To.Host = l.From.Host
	if _, e := open("ws"); e == nil {
		t.Fatal("same host")
	}
	l.To.Host = "c"
	l.To.Region = l.From.Region
	next, e := open("ws")
	if e != nil || next.binding == b.binding {
		t.Fatal("in-region host scope")
	}
	l.Key = "bad"
	if _, e := open("ws"); e == nil {
		t.Fatal("missing credentials")
	}
}

func TestOnlyAuthenticatedRepliesCanCompleteAShipment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX provider directories")
	}
	dir := t.TempDir()
	for _, s := range []string{"in", "out"} {
		if e := os.Mkdir(filepath.Join(dir, s), 0700); e != nil {
			t.Fatal(e)
		}
	}
	link := Link{From: Site{"a", "one"}, To: Site{"b", "two"}, Key: strings.Repeat("02", 32), Directory: dir}
	open := func(space string) Mailbox {
		b, e := link.Open("spare", "home", strings.Repeat("c", 64), space, "feed", "index", "plan", false)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	b := open("main")
	const secret = "synthetic-private-receipt"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var reply domain.ProjectionReply
	done := make(chan error, 1)
	go func() {
		var e error
		reply, e = b.Send(ctx, 5, []domain.Record{{Receipt: domain.Receipt{Digest: secret}}})
		done <- e
	}()
	var name string
	for name == "" {
		if ctx.Err() != nil {
			t.Fatal("missing encrypted batch")
		}
		items, _ := os.ReadDir(filepath.Join(dir, "out"))
		for _, f := range items {
			if strings.HasSuffix(f.Name(), ".batch") {
				name = f.Name()
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	copyOne := func(file string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, "out", file))
		if err != nil || bytes.Contains(raw, []byte(secret)) {
			t.Fatal("unsealed data")
		}
		if err = os.WriteFile(filepath.Join(dir, "in", file), raw, 0600); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := copyOne(name)
	var packet shipment
	if open("peer").read(name, &packet) == nil {
		t.Fatal("other workspace opened batch")
	}
	if b.read(name, &packet) != nil || packet.Rows[0].Receipt.Digest != secret {
		t.Fatal("authorized read")
	}
	raw[len(raw)-1] ^= 1
	if os.WriteFile(filepath.Join(dir, "in", name), raw, 0600) != nil || b.read(name, &packet) == nil {
		t.Fatal("tampered batch")
	}
	proof := strings.TrimSuffix(name, ".batch") + ".proof"
	if e := b.write(proof, domain.ProjectionReply{Epoch: 5, Count: 1, Digest: secret}); e != nil {
		t.Fatal(e)
	}
	copyOne(proof)
	if err := <-done; err != nil || reply.Digest != secret {
		t.Fatal("verified proof", err)
	}
	token := hex.EncodeToString(make([]byte, 16)) + ".proof"
	if err := os.Rename(filepath.Join(dir, "in", proof), filepath.Join(dir, "in", token)); err != nil || b.read(token, &reply) == nil {
		t.Fatal("proof not bound to request")
	}
	if e := os.Chmod(filepath.Join(dir, "in"), 0755); e != nil || b.read(name, &packet) != domain.Denied {
		t.Fatal("shared inbox")
	}
}
