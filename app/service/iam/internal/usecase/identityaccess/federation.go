package identityaccess

import (
	"context"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/authority"
)

// FederationSource contains only the public facts of an installation-approved
// client. Trust binds a mapping to the exact issuer, client and tenant.
type FederationSource struct {
	iamv1.Federation
	AccountID                  iamv1.AccountID
	DisplayName, Issuer, Trust string
}

type FederationLogin struct {
	iamv1.Federation
	AccountID                    iamv1.AccountID
	Trust, Subject, SessionIndex string
}

type FederationProof struct {
	FederationLogin
	Version uint64
}

type federationTransaction interface {
	FederationSettings(context.Context, authority.SubjectContext, FederationSource, *iamv1.SetFederationRequest) (iamv1.FederationProvider, error)
	FederationMatch(context.Context, FederationSource, string) (uint64, iamv1.PrincipalID, error)
	IssueFederationSession(context.Context, SessionMutation, FederationProof) (iamv1.Session, error)
	FederationLogin(context.Context, authority.SubjectContext) (FederationLogin, error)
}

func (s *Authority) federationSource(account iamv1.AccountID, id string) (FederationSource, bool) {
	for _, source := range s.config.FederationSources {
		if source.AccountID == account && source.ProviderID == id {
			return source, true
		}
	}
	return FederationSource{}, false
}

func (s *Authority) FederationSettings(ctx context.Context, credential iamv1.Secret, id string, cmd *iamv1.SetFederationRequest) (iamv1.FederationSettings, error) {
	var result iamv1.FederationSettings
	if cmd != nil && !authority.ValidFederationSettings(*cmd) {
		return result, ErrInvalidArgument
	}
	err := s.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		now, err := transactionTime(ctx, tx)
		if err != nil {
			return err
		}
		b, err := s.authenticateSession(ctx, tx, credential, now)
		if err != nil {
			return err
		}
		actor := b.Subject
		if b.Federation != nil || actor.Principal.MustChangePassword {
			return ErrForbidden
		}
		account, err := tx.ReadAccount(ctx, actor.Organization.ID, actor.Principal.ID)
		if err != nil {
			return err
		}
		if account.RootIdentity.PrincipalID != actor.Principal.ID {
			return ErrForbidden
		}
		if cmd != nil {
			if _, ok := s.federationSource(account.ID, id); !ok {
				return ErrForbidden
			}
		}
		result.Providers = []iamv1.FederationProvider{}
		for _, src := range s.config.FederationSources {
			if src.AccountID != account.ID {
				continue
			}
			store, ok := tx.(federationTransaction)
			if !ok {
				return ErrUnavailable
			}
			var change *iamv1.SetFederationRequest
			if src.ProviderID == id {
				change = cmd
			}
			p, err := store.FederationSettings(ctx, actor, src, change)
			if err != nil {
				return err
			}
			p.ProviderID, p.Protocol, p.DisplayName, p.Issuer = src.ProviderID, src.Protocol, src.DisplayName, src.Issuer
			result.Providers = append(result.Providers, p)
		}
		return nil
	})
	return result, err
}

func (s *Authority) FederationVersion(ctx context.Context, request iamv1.StartFederationRequest) (uint64, error) {
	src, ok := s.federationSource(request.AccountID, request.ProviderID)
	if !ok {
		return 0, ErrUnauthenticated
	}
	var version uint64
	err := s.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		store, ok := tx.(federationTransaction)
		if !ok {
			return ErrUnavailable
		}
		v, _, err := store.FederationMatch(ctx, src, "")
		version = v
		return err
	})
	return version, err
}

// CompleteFederation accepts only a protocol adapter's verified response to a
// single-use challenge. IdP roles, email, names and groups never enter the PEP.
func (s *Authority) CompleteFederation(ctx context.Context, proof FederationProof) (iamv1.Session, iamv1.Secret, error) {
	src, ok := s.federationSource(proof.AccountID, proof.ProviderID)
	var session iamv1.Session
	var secret iamv1.Secret
	if !ok || proof.Trust != src.Trust || proof.Protocol != src.Protocol || proof.Version == 0 ||
		!authority.ValidExternalSubject(proof.Subject) || len(proof.SessionIndex) > 512 {
		return session, secret, ErrUnauthenticated
	}
	err := s.withinTransaction(ctx, func(ctx context.Context, tx Transaction) error {
		store, ok := tx.(federationTransaction)
		if !ok {
			return ErrUnavailable
		}
		if err := s.checkTOTPCustody(ctx, tx); err != nil {
			return err
		}
		version, user, err := store.FederationMatch(ctx, src, proof.Subject)
		if err != nil {
			return err
		}
		if version != proof.Version || user == "" {
			return ErrUnauthenticated
		}
		request, err := s.config.NewID("federation")
		if err != nil {
			return ErrUnavailable
		}
		digest, err := digestSanitized("federation", []any{src.Trust, version, user, request})
		if err != nil {
			return err
		}
		mutation, credential, err := s.issueSessionMutation(ctx, tx, src.AccountID, user, request, digest, "sso")
		if err != nil {
			return err
		}
		session, err = store.IssueFederationSession(ctx, mutation, proof)
		if err != nil {
			return err
		}
		secret = credential
		return nil
	})
	if err != nil {
		return iamv1.Session{}, iamv1.Secret{}, err
	}
	return session, secret, nil
}

func (s *Authority) LogoutFederation(ctx context.Context, credential iamv1.Secret, cmd iamv1.LogoutRequest) (FederationLogin, error) {
	var login FederationLogin
	if _, err := s.logout(ctx, credential, cmd, &login); err != nil {
		return FederationLogin{}, err
	}
	return login, nil
}
