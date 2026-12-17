// Package usecase coordinates direct provisioning and enterprise access.
// Each deployment serves one customer application. Its ID and audience are
// bound once to a dedicated database, never supplied by a login request.
package usecase

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/xiak/matrix/app/service/tenancy/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

type Database interface {
	Within(context.Context, func(Tx) error) error
	CloseSubscription(context.Context, string, string) (time.Time, error)
}

type Tx interface {
	Create(domain.Enterprise) error
	Usage() (domain.Usage, error)
	LockEnterprise(string) (domain.Enterprise, error)
	ReadEnterprise(string) (domain.Enterprise, error)
	SaveEnterprise(domain.Enterprise) error
	SaveInvitation(domain.Invitation, []byte) error
	FindInvitation([]byte) (domain.Invitation, error)
	Enroll(domain.Invitation, []byte, []byte) error
	LockMember(string, string) (Credential, error)
	SaveAttempts(string, string, int, time.Time) error
	Disable(domain.Member) error
	SaveSession(domain.Session, []byte) error
	Session([]byte) (domain.Session, error)
	ForgetSession([]byte) error
	Record(string, string, string, int64) error
}

type Credential struct {
	Member     domain.Member
	Hash       []byte
	Failures   int
	RetryAfter time.Time
}

type Service struct {
	DB                 Database
	Instance, Audience string
	Retention          time.Duration
	Now                func() time.Time
}

func randomToken() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func digest(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func (s Service) Open(ctx context.Context, id, name string) (domain.Enterprise, error) {
	if !domain.ValidID(id) || !domain.ValidName(name) {
		return domain.Enterprise{}, domain.Invalid
	}
	var result domain.Enterprise
	err := s.DB.Within(ctx, func(tx Tx) error {
		e := domain.Enterprise{ID: id, Name: name, State: domain.Active, Version: 1}
		if err := tx.Create(e); err != nil {
			return err
		}
		usage, err := tx.Usage()
		if err != nil {
			return err
		}
		if err = usage.CheckCapacity(); err != nil {
			return err
		}
		current, err := tx.LockEnterprise(id)
		if err != nil {
			return err
		}
		if current.Name != name || current.State == domain.Purged {
			return domain.Conflict
		}
		result = current
		return tx.Record(id, "open", "", 1)
	})
	return result, err
}

func (s Service) Usage(ctx context.Context) (domain.Usage, error) {
	var u domain.Usage
	err := s.DB.Within(ctx, func(tx Tx) error {
		var err error
		u, err = tx.Usage()
		return err
	})
	return u, err
}

func (s Service) Inspect(ctx context.Context, id string) (domain.Enterprise, error) {
	var result domain.Enterprise
	err := s.DB.Within(ctx, func(tx Tx) error {
		var err error
		result, err = tx.ReadEnterprise(id)
		return err
	})
	return result, err
}

func (s Service) Transition(ctx context.Context, id string, action domain.Action, expected int64) (domain.Enterprise, error) {
	var result domain.Enterprise
	err := s.DB.Within(ctx, func(tx Tx) error {
		e, err := tx.LockEnterprise(id)
		if err != nil {
			return err
		}
		next, err := e.Transition(action, expected, s.Now(), s.Retention)
		if err != nil {
			return err
		}
		if err = tx.SaveEnterprise(next); err != nil {
			return err
		}
		result = next
		return tx.Record(id, string(action), "", next.Version)
	})
	return result, err
}

// Replacement invitations invalidate the previous secret. A revoked, enrolled
// subject cannot be re-created by a delayed invitation.
func (s Service) Invite(ctx context.Context, id, subject string) (string, error) {
	if !domain.ValidID(id) || !domain.ValidID(subject) {
		return "", domain.Invalid
	}
	token := randomToken()
	err := s.DB.Within(ctx, func(tx Tx) error {
		e, err := tx.LockEnterprise(id)
		if err != nil {
			return err
		}
		if e.State != domain.Active {
			return domain.Conflict
		}
		i := domain.Invitation{Enterprise: id, Subject: subject, Version: e.Version, Expires: s.Now().Add(time.Hour)}
		if err = tx.SaveInvitation(i, digest(token)); err != nil {
			return err
		}
		return tx.Record(id, "invite", subject, e.Version)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s Service) Accept(ctx context.Context, token, password string) error {
	if len(token) != 43 || len(password) < 12 || len(password) > 72 {
		return domain.Invalid
	}
	key := digest(token)
	// Reject invalid capabilities before doing expensive password work. Check
	// again under the enterprise lock when redeeming the one-use invitation.
	if err := s.DB.Within(ctx, func(tx Tx) error {
		i, err := tx.FindInvitation(key)
		if err != nil {
			return err
		}
		if i.Consumed || !s.Now().Before(i.Expires) {
			return domain.Denied
		}
		return nil
	}); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return domain.Invalid
	}
	return s.DB.Within(ctx, func(tx Tx) error {
		i, err := tx.FindInvitation(key)
		if err != nil {
			return err
		}
		e, err := tx.LockEnterprise(i.Enterprise)
		if err != nil {
			return err
		}
		if !e.CanAccept(i, s.Now()) {
			return domain.Denied
		}
		if err = tx.Enroll(i, key, hash); err != nil {
			return err
		}
		return tx.Record(e.ID, "join", i.Subject, e.Version)
	})
}

func (s Service) Revoke(ctx context.Context, id, subject string) error {
	if !domain.ValidID(subject) {
		return domain.Invalid
	}
	return s.DB.Within(ctx, func(tx Tx) error {
		e, err := tx.LockEnterprise(id)
		if err != nil {
			return err
		}
		if e.State == domain.Purged || e.State == domain.Retained {
			return domain.Conflict
		}
		if err = tx.Disable(domain.Member{Enterprise: id, Subject: subject}); err != nil {
			return err
		}
		return tx.Record(id, "revoke", subject, e.Version)
	})
}

// Login uses an explicit enterprise and a fresh credential challenge on
// every switch. Never interpret a transport header as the selected company.
func (s Service) Login(ctx context.Context, id, subject, password string) (string, error) {
	if !domain.ValidID(id) || !domain.ValidID(subject) || len(password) < 12 || len(password) > 72 {
		return "", domain.Denied
	}
	token := randomToken()
	var issued bool
	err := s.DB.Within(ctx, func(tx Tx) error {
		e, err := tx.ReadEnterprise(id)
		if err != nil {
			return err
		}
		if e.State != domain.Active {
			return domain.Denied
		}
		c, err := tx.LockMember(id, subject)
		if err != nil {
			return err
		}
		now := s.Now()
		if !c.Member.Enabled || now.Before(c.RetryAfter) {
			return domain.Denied
		}
		if bcrypt.CompareHashAndPassword(c.Hash, []byte(password)) != nil {
			failures := c.Failures + 1
			var retry time.Time
			if failures >= 5 {
				retry = now.Add(time.Minute)
				failures = 0
			}
			// Commit the failed attempt, but never issue a token on this branch.
			return tx.SaveAttempts(id, subject, failures, retry)
		}
		if err = tx.SaveAttempts(id, subject, 0, time.Time{}); err != nil {
			return err
		}
		session := domain.Session{Enterprise: id, Subject: subject, Audience: s.Audience, Version: e.Version, Expires: now.Add(15 * time.Minute)}
		if err = tx.SaveSession(session, digest(token)); err != nil {
			return err
		}
		issued = true
		return nil
	})
	if err != nil {
		return "", err
	}
	if !issued {
		return "", domain.Denied
	}
	return token, nil
}

func (s Service) Resolve(ctx context.Context, token string) (domain.Session, error) {
	if len(token) != 43 {
		return domain.Session{}, domain.Denied
	}
	var current domain.Session
	err := s.DB.Within(ctx, func(tx Tx) error {
		key := digest(token)
		lookup, err := tx.Session(key)
		if err != nil {
			return err
		}
		e, err := tx.ReadEnterprise(lookup.Enterprise)
		if err != nil {
			return err
		}
		// Re-read after acquiring the lock so concurrent logout cannot revive a token.
		session, err := tx.Session(key)
		if err != nil {
			return err
		}
		c, err := tx.LockMember(e.ID, session.Subject)
		if err != nil {
			return err
		}
		if !e.Permits(c.Member, session, s.Audience, s.Now()) {
			return domain.Denied
		}
		current = session
		return nil
	})
	return current, err
}

func (s Service) Logout(ctx context.Context, token string) error {
	if len(token) != 43 {
		return domain.Denied
	}
	return s.DB.Within(ctx, func(tx Tx) error { return tx.ForgetSession(digest(token)) })
}

// Unsubscribe terminates the direct grant, not the customer's retained data.
// Only an explicit confirmation of the instance and access impact is valid.
func (s Service) Unsubscribe(ctx context.Context, instance string, confirmStop bool) (time.Time, error) {
	if instance != s.Instance || !confirmStop {
		return time.Time{}, domain.Conflict
	}
	return s.DB.CloseSubscription(ctx, s.Instance, s.Audience)
}
