// Package archive coordinates a local reservation, versioned storage and
// independently verifiable checkpoints. It never dispatches restored facts.
package archive

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/json"
	"io"

	d "github.com/xiak/matrix/app/service/audit/internal/domain/archive"
)

// Custody is supplied by the installation. A recovery reader has only the
// public verification key and the decryption key, never a signing seed.
type Custody struct {
	Data   []byte
	Public ed25519.PublicKey
	Signer ed25519.PrivateKey
}

func (k Custody) ID() string { return d.Digest(append(bytes.Clone(k.Public), k.Data...)) }
func (k Custody) Valid(b d.Binding, write bool) bool {
	return len(k.Public) == ed25519.PublicKeySize && len(k.Data) == 32 && k.ID() == b.Keys && (!write || len(k.Signer) == ed25519.PrivateKeySize && k.Signer.Public().(ed25519.PublicKey).Equal(k.Public))
}

type Signed struct {
	Document  json.RawMessage
	Signature []byte
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (k Custody) sign(v any) Signed {
	b := encode(v)
	return Signed{b, ed25519.Sign(k.Signer, b)}
}
func (k Custody) authentic(s Signed, out any) bool {
	return len(k.Public) == ed25519.PublicKeySize && ed25519.Verify(k.Public, s.Document, s.Signature) && json.Unmarshal(s.Document, out) == nil && bytes.Equal(s.Document, encode(out))
}

func (k Custody) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.Data)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (k Custody) pack(p d.WindowPlan, body []byte, z *gzip.Writer) ([]byte, int, error) {
	var compressed bytes.Buffer
	if z == nil {
		z = gzip.NewWriter(&compressed)
	} else {
		z.Reset(&compressed)
		defer z.Reset(io.Discard)
	}
	if _, err := z.Write(body); err != nil {
		return nil, 0, err
	}
	if err := z.Close(); err != nil {
		return nil, 0, err
	}
	a, err := k.aead()
	if err != nil {
		return nil, 0, err
	}
	return a.Seal(nil, nil, compressed.Bytes(), encode(p)), compressed.Len(), nil
}
func (k Custody) unpack(p d.WindowPlan, packed []byte, size int) ([]byte, error) {
	if p.Size <= 0 || p.Size > d.MaxBytes {
		return nil, d.ErrConflict
	}
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	data, err := a.Open(nil, nil, packed, encode(p))
	if err != nil || len(data) != size {
		return nil, d.ErrConflict
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, d.ErrConflict
	}
	body, err := io.ReadAll(io.LimitReader(z, int64(p.Size+1)))
	if z.Close() != nil || err != nil || len(body) != p.Size || d.Digest(body) != p.SHA256 {
		return nil, d.ErrConflict
	}
	return body, nil
}
