package sourceobservation

import (
	"context"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

// Discovery is optional and distinct from publication and hook management.
type RepositoryReader interface {
	ReadRepositories(context.Context, devops.SourceConnection, domain.RepositoryLookup) domain.RepositoryObservation
}

type Lookup struct {
	Scope   devops.ResourceScope
	Ticket  string
	Version uint64
	Source  devops.SourceConnection
	Request domain.RepositoryLookup
}

type LookupQueue interface {
	ClaimLookup(context.Context) (Lookup, bool, error)
	ReplyLookup(context.Context, Lookup, domain.RepositoryObservation) error
}

func (s *Service) DiscoverOnce(ctx context.Context, queue LookupQueue) (bool, error) {
	work, ok, err := queue.ClaimLookup(ctx)
	if err != nil || !ok {
		return false, err
	}
	c, q := work.Source, work.Request
	if q.Actor != "" {
		q.Ticket = work.Ticket
	}
	result := domain.RepositoryObservation{Status: domain.SourceChanged}
	if work.Scope == c.Metadata.Scope && work.Version == c.Metadata.ResourceVersion && devops.ValidateSourceConnection(c) == nil && q.Valid(c.Metadata.ID) {
		result.Status = domain.SourceUnsupported
		provider, registered := s.providers.For(c.Spec)
		if reader, yes := provider.(RepositoryReader); registered && yes {
			probe, stop := context.WithTimeout(ctx, 9*time.Second)
			result = reader.ReadRepositories(probe, c, q)
			stop()
			if !result.Valid(c.Metadata.ID, q) {
				result = domain.RepositoryObservation{Status: domain.SourceUnavailable}
			}
		}
	}
	return true, queue.ReplyLookup(ctx, work, result)
}
