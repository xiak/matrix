// Package witness signs only in an offline operator invocation. The serving
// process needs a public key and a read-only mount of the published records.
package witness

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
)

type Directory struct {
	Root   string `json:"directory"`
	Public string `json:"publicKey"`
}
type Envelope struct {
	Stamp     domain.Checkpoint `json:"checkpoint"`
	Signature []byte            `json:"signature"`
}

func (d Directory) Valid() bool {
	key, err := hex.DecodeString(d.Public)
	info, stat := os.Lstat(d.Root)
	return err == nil && len(key) == ed25519.PublicKeySize && filepath.IsAbs(d.Root) && filepath.Clean(d.Root) == d.Root && stat == nil && info.IsDir()
}
func (d Directory) name(space, source string) string {
	id := sha256.Sum256([]byte(space + "\x00" + source))
	return filepath.Join(d.Root, hex.EncodeToString(id[:])+".json")
}
func message(c domain.Checkpoint) []byte {
	b, _ := json.Marshal(c)
	return append([]byte("matrix/audit/checkpoint/v1\x00"), b...)
}

func (d Directory) Read(space, source string) (*domain.Checkpoint, error) {
	if !d.Valid() {
		return nil, domain.Corrupt
	}
	path := d.name(space, source)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, domain.Corrupt
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, domain.Corrupt
	}
	defer file.Close()
	var proof Envelope
	key, _ := hex.DecodeString(d.Public)
	if contractjson.DecodeObject(io.LimitReader(file, 4097), 4096, &proof) != nil || proof.Stamp.Space != space || proof.Stamp.Source != source ||
		proof.Stamp.Issued.After(time.Now().UTC().Add(time.Minute)) ||
		!ed25519.Verify(key, message(proof.Stamp), proof.Signature) {
		return nil, domain.Corrupt
	}
	return &proof.Stamp, nil
}

// Seal requires a single authorized publisher. It verifies the previous
// independently retained prefix before advancing the high-water mark.
func (d Directory) Seal(space, source string, records []domain.Record, seed []byte) error {
	if len(seed) != ed25519.SeedSize || len(records) == 0 {
		return domain.Invalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != d.Public {
		return domain.Denied
	}
	previous, err := d.Read(space, source)
	if err != nil {
		return err
	}
	n, err := domain.Inspect(space, source, records, previous)
	if err != nil || n == int64(len(records)) {
		return err
	}
	r := records[len(records)-1].Receipt
	stamp := domain.Checkpoint{Space: space, Source: source, Through: r.Sequence, Digest: r.Digest, Issued: time.Now().UTC()}
	if stamp.Issued.Before(r.Received) {
		return domain.Corrupt
	}
	proof := Envelope{stamp, ed25519.Sign(key, message(stamp))}
	f, err := os.CreateTemp(d.Root, ".checkpoint-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(proof); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return domain.Corrupt
	}
	return os.Rename(f.Name(), d.name(space, source))
}
