// Package exchange transports only one approved, encrypted stream between
// two private drop directories. A transport never needs database or ELK access.
package exchange

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type Site struct {
	Host   string `json:"host"`
	Region string `json:"region"`
}

type Link struct {
	From      Site   `json:"from"`
	To        Site   `json:"to"`
	Directory string `json:"directory"`
	Key       string `json:"key"`
}

type Mailbox struct {
	heartbeat bool
	dir       string
	binding   string
	aead      cipher.AEAD
}

func (l Link) Open(from, to, reservation, space, stream, index, revision string, review bool) (Mailbox, error) {
	var b Mailbox
	for _, s := range []string{l.From.Host, l.From.Region, l.To.Host, l.To.Region, from, to, space, stream, index, revision} {
		if !domain.ValidID(s) {
			return b, domain.Invalid
		}
	}
	key, err := hex.DecodeString(l.Key)
	if err != nil || len(key) != 32 || !filepath.IsAbs(l.Directory) || l.From.Host == l.To.Host || from == to {
		return b, domain.Invalid
	}
	defer clear(key)
	if id, e := hex.DecodeString(reservation); e != nil || len(id) != 32 {
		return b, domain.Invalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return b, err
	}
	b.aead, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return b, err
	}
	raw, _ := json.Marshal([]any{"matrix.audit.movement.v1", l.From, l.To, from, to, reservation, space, stream, index, revision, review})
	digest := sha256.Sum256(raw)
	b.binding = hex.EncodeToString(digest[:])
	b.dir = l.Directory
	return b, nil
}

// For site protection even an empty journal proves PG and index readiness.
// Domain-separate heartbeats from projection migration commands.
func (b Mailbox) ForRecovery() Mailbox {
	b.binding = "site-v1/" + b.binding
	b.heartbeat = true
	return b
}
func (b Mailbox) Binding() string { return b.binding }

const maxBatch = 16 << 20

type shipment struct {
	Epoch int64           `json:"epoch"`
	Until time.Time       `json:"until"`
	Rows  []domain.Record `json:"rows"`
}

func (b Mailbox) path(side, name string) (string, error) {
	dir := filepath.Join(b.dir, side)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || filepath.Base(name) != name {
		return "", domain.Denied
	}
	return filepath.Join(dir, name), nil
}
func (b Mailbox) read(name string, v any) error {
	path, err := b.path("in", name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxBatch || info.Size() < int64(b.aead.Overhead()) {
		return domain.Corrupt
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, err := b.aead.Open(nil, nil, raw, []byte(b.binding+"/"+name))
	if err != nil {
		return domain.Corrupt
	}
	defer clear(data)
	return contractjson.DecodeObjectBytes(data, maxBatch, v)
}
func (b Mailbox) write(name string, v any) error {
	target, err := b.path("out", name)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(v)
	if err != nil || len(plain)+b.aead.Overhead() > maxBatch {
		return domain.Invalid
	}
	defer clear(plain)
	raw := b.aead.Seal(nil, nil, plain, []byte(b.binding+"/"+name))
	f, err := os.CreateTemp(filepath.Dir(target), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), target)
}

func (b Mailbox) Send(ctx context.Context, epoch int64, rows []domain.Record) (domain.ProjectionReply, error) {
	var reply domain.ProjectionReply
	if ctx.Err() != nil {
		return reply, ctx.Err()
	}
	until, ok := ctx.Deadline()
	if !ok || epoch <= 0 || (!b.heartbeat && len(rows) == 0) || len(rows) > 4096 {
		return reply, domain.Invalid
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return reply, err
	}
	token := hex.EncodeToString(id[:])
	if err := b.write(token+".batch", shipment{epoch, until.UTC(), rows}); err != nil {
		return reply, err
	}
	for {
		if ctx.Err() != nil {
			return reply, ctx.Err()
		}
		err := b.read(token+".proof", &reply)
		if !errors.Is(err, os.ErrNotExist) {
			return reply, err
		}
		select {
		case <-ctx.Done():
			return reply, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Files are immutable. The receiver can restart after a partial delivery:
// replay converges on document IDs and a published proof is never rewritten.
func (b Mailbox) Receive(ctx context.Context, apply func(context.Context, int64, []domain.Record) (domain.ProjectionReply, error)) error {
	for ctx.Err() == nil {
		entries, err := os.ReadDir(filepath.Join(b.dir, "in"))
		if err != nil {
			return err
		}
		for _, f := range entries {
			if !strings.HasSuffix(f.Name(), ".batch") {
				continue
			}
			token := strings.TrimSuffix(f.Name(), ".batch")
			if id, e := hex.DecodeString(token); e != nil || len(id) != 16 {
				continue
			}
			name := token + ".proof"
			path, err := b.path("out", name)
			if err != nil {
				return err
			}
			if _, err = os.Lstat(path); err == nil {
				continue
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			var batch shipment
			if b.read(f.Name(), &batch) != nil || batch.Epoch < 1 || (!b.heartbeat && len(batch.Rows) == 0) || time.Until(batch.Until) <= 0 || time.Until(batch.Until) > 3*time.Minute {
				continue
			}
			attempt, cancel := context.WithDeadline(ctx, batch.Until)
			reply, e := apply(attempt, batch.Epoch, batch.Rows)
			cancel()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e != nil {
				reply = domain.ProjectionReply{Epoch: batch.Epoch, Failed: true}
			}
			if err := b.write(name, reply); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return ctx.Err()
}
