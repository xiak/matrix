package usecase

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
)

// Grant is only called for a committed hold. The worker can replay a pending
// grant with a fresh secret. No envelope is visible until the grant commits.
func Grant(ctx context.Context, provider adapter.ConsumerAccess, c adapter.Consumer, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if c.Revoke {
		return "", provider.Reconcile(ctx, c, nil)
	}
	public, err := domain.PublicKey(key)
	if err != nil {
		return "", err
	}
	var random [32]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", err
	}
	password := make([]byte, 64)
	hex.Encode(password, random[:])
	clear(random[:])
	defer clear(password)
	envelope, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, password, []byte(c.User))
	if err != nil {
		return "", err
	}
	if err = provider.Reconcile(ctx, c, password); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(envelope), nil
}
