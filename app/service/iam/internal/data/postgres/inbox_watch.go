package postgres

import (
	"context"
	"sync"
	"time"

	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
)

// One bounded batch per active server, independent of the number of tabs.
// A waiter never holds a SQL connection, transaction, credential or message.
// The authoritative rows survive a lost wake-up, restart or replica change.
type inboxObservers struct {
	mu      sync.Mutex
	active  map[chan error]identityaccess.InboxObservation
	running bool
}

const (
	watchLimit    = 512
	perUserLimit  = 8
	watchInterval = 400 * time.Millisecond
	watchTimeout  = 12 * time.Second
)

func (repository *Repository) WaitForInbox(ctx context.Context, current identityaccess.InboxObservation) error {
	obs := &repository.observers
	done := make(chan error, 1)
	obs.mu.Lock()
	if obs.active == nil {
		obs.active = make(map[chan error]identityaccess.InboxObservation)
	}
	if len(obs.active) >= watchLimit {
		obs.mu.Unlock()
		return identityaccess.ErrInboxBusy
	}
	count := 0
	for _, v := range obs.active {
		if v.Account == current.Account && v.User == current.User {
			count++
		}
	}
	if count >= perUserLimit {
		obs.mu.Unlock()
		return identityaccess.ErrInboxBusy
	}
	obs.active[done] = current
	if !obs.running {
		obs.running = true
		go repository.watchInboxes()
	}
	obs.mu.Unlock()
	defer func() { obs.mu.Lock(); delete(obs.active, done); obs.mu.Unlock() }()
	timer := time.NewTimer(watchTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	case err := <-done:
		return err
	}
}

func (repository *Repository) watchInboxes() {
	obs := &repository.observers
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for range ticker.C {
		obs.mu.Lock()
		if len(obs.active) == 0 {
			obs.running = false
			obs.mu.Unlock()
			return
		}
		var waiters []chan error
		var accounts, users, sessions, positions []string
		var counts []int64
		for done, v := range obs.active {
			waiters = append(waiters, done)
			accounts = append(accounts, string(v.Account))
			users = append(users, string(v.User))
			sessions = append(sessions, string(v.Session))
			positions = append(positions, v.Through)
			counts = append(counts, v.UnreadCount)
		}
		obs.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var changed []bool
		err := repository.pool.QueryRow(ctx, "SELECT iam.changed_personal_inboxes($1,$2,$3,$4,$5)", accounts, users, sessions, positions, counts).Scan(&changed)
		cancel()
		if err != nil || len(changed) != len(waiters) {
			err = identityaccess.ErrUnavailable
		}
		for i, done := range waiters {
			if err != nil || changed[i] {
				select {
				case done <- err:
				default:
				}
			}
		}
	}
}
