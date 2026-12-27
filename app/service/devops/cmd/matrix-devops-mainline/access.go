package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

var (
	errAuthentication = fmt.Errorf("gateway authentication required: %w", domain.ErrPublicationDenied)
	errPermission     = fmt.Errorf("gateway permission denied: %w", domain.ErrPublicationDenied)
)

// One installation shares a gateway credential across routes. A 401 stops
// that credential. A 403 stops only the rejected method and target. Never
// remember an allow or expose a token to a worker, error or log.
type gatewayAccess struct {
	devops, hosting credentialRefusals
}

type credentialRefusals struct {
	mu              sync.Mutex
	current         [sha256.Size]byte
	unauthenticated bool
	forbidden       map[string]bool
}

func (g *gatewayAccess) product(hosting bool) *credentialRefusals {
	if g == nil {
		return nil
	}
	if hosting {
		return &g.hosting
	}
	return &g.devops
}

func gatewayRefused(err error) bool {
	return errors.Is(err, errAuthentication) || errors.Is(err, errPermission)
}

// Serialize file observations, not HTTP calls. Concurrent routes cannot
// restore the old generation by checking a token they read before rotation.
func (c *credentialRefusals) load(o operator, file string, operations ...string) ([]byte, [sha256.Size]byte, error) {
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	token, err := o.read(file)
	if err != nil || len(token) == 0 {
		clear(token)
		return nil, [sha256.Size]byte{}, errAuthentication
	}
	key := sha256.Sum256(token)
	if c != nil {
		if c.current != key {
			c.current, c.unauthenticated, c.forbidden = key, false, nil
		}
		if c.unauthenticated {
			clear(token)
			return nil, key, errAuthentication
		}
		for _, operation := range operations {
			if c.forbidden[operation] {
				clear(token)
				return nil, key, errPermission
			}
		}
	}
	return token, key, nil
}

func (c *credentialRefusals) reject(key [sha256.Size]byte, operation string, status int) error {
	if c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		// A late response cannot disable a replacement credential.
		if c.current == key {
			if status == http.StatusUnauthorized {
				c.unauthenticated = true
			} else {
				if c.forbidden == nil {
					c.forbidden = make(map[string]bool)
				}
				c.forbidden[operation] = true
			}
		}
	}
	if status == http.StatusUnauthorized {
		return errAuthentication
	}
	return errPermission
}
