package sourceingress

import (
	"context"
	"errors"
	"fmt"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/port"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runadmission"
)

type Usecase struct {
	connections SourceRepository
	secrets     WebhookSecretResolver
	admission   AdmissionWorkflow
	SalesClosed bool
	adapters    port.SourceAdapters[ProviderAdapter]
}

func NewUsecase(
	connections SourceRepository,
	secrets WebhookSecretResolver,
	admission AdmissionWorkflow,
	adapters ...ProviderAdapter,
) (*Usecase, error) {
	if connections == nil || secrets == nil || admission == nil {
		return nil, errors.New("source ingress dependencies are required")
	}
	registered, err := port.RegisterSourceAdapters(adapters...)
	if err != nil {
		return nil, err
	}
	return &Usecase{
		connections: connections, secrets: secrets, admission: admission, adapters: registered,
	}, nil
}

func (usecase *Usecase) Receive(ctx context.Context, command Command) (Receipt, error) {
	if usecase == nil || usecase.connections == nil || usecase.secrets == nil || usecase.admission == nil {
		return Receipt{}, ErrUnavailable
	}
	if ctx == nil {
		return Receipt{}, fmt.Errorf("%w: context is nil", ErrInvalidArgument)
	}
	if err := validateCommand(command); err != nil {
		return Receipt{}, err
	}
	connection, found, err := usecase.connections.ReadSourceConnection(
		ctx, command.Scope, command.SourceConnectionID,
	)
	if err != nil {
		return Receipt{}, mapUnavailable(ctx, err)
	}
	if !found {
		return Receipt{}, ErrUnauthenticated
	}
	if devopsv1.ValidateSourceConnection(connection) != nil ||
		connection.Metadata.Scope != command.Scope ||
		connection.Metadata.ID != command.SourceConnectionID {
		return Receipt{}, ErrUnavailable
	}
	adapter, found := usecase.adapters.For(connection.Spec)
	if !found {
		return Receipt{}, ErrPrecondition
	}
	// A compatibility header from a different provider cannot change the
	// route or grant access to the selected connection's credentials.
	fields := command.Headers[connection.Spec.AdapterID]
	if len(fields) == 0 {
		return Receipt{}, ErrInvalidHeaders
	}
	secrets, err := usecase.secrets.ResolveWebhookSecrets(
		ctx, command.Scope, connection.Spec.WebhookSecretRef,
	)
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) {
			return Receipt{}, ErrUnauthenticated
		}
		return Receipt{}, mapUnavailable(ctx, err)
	}
	defer secrets.Clear()
	if !secrets.valid() {
		return Receipt{}, ErrUnavailable
	}

	body := append([]byte(nil), command.Body...)
	defer clear(body)
	digest := domain.ContentDigest(command.Body)
	providerChange, err := adapter.AuthenticateAndNormalize(ctx, ProviderRequest{
		Connection: connection, Headers: fields, Body: body, SecretSet: secrets,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthenticated), errors.Is(err, ErrInvalidArgument),
			errors.Is(err, ErrUnsupportedEvent), errors.Is(err, ErrPrecondition):
			return Receipt{}, err
		default:
			return Receipt{}, mapUnavailable(ctx, err)
		}
	}
	// MR and mainline receipts must both use a canonical, scoped identity.
	if _, err := devopsv1.SourceEventID(command.Scope, command.SourceConnectionID, providerChange.DeliveryID); err != nil {
		return Receipt{}, ErrUnavailable
	}
	if signal := providerChange.Mainline; signal != nil {
		if providerChange.Change != (devopsv1.ChangeIdentity{}) || providerChange.TrustedBaseBranch != "" {
			return Receipt{}, ErrUnavailable
		}
		if usecase.SalesClosed || connection.Status.Health != devopsv1.SourceConnectionReady || signal.Validate() != nil ||
			devopsv1.ValidateID("externalRepositoryId", string(providerChange.ExternalRepositoryID)) != nil {
			return Receipt{}, ErrPrecondition
		}
		event := MainlineEvent{Scope: command.Scope, ConnectionID: command.SourceConnectionID,
			Version: connection.Metadata.ResourceVersion, RepositoryID: providerChange.ExternalRepositoryID,
			DeliveryID: providerChange.DeliveryID, PayloadDigest: digest, Signal: *signal}
		if err := usecase.connections.RecordMainline(ctx, event); err != nil {
			return Receipt{}, err
		}
		return Receipt{RecordedMainline: true}, nil
	}
	if validateProviderChange(providerChange) != nil {
		return Receipt{}, ErrUnavailable
	}
	normalized := domain.NormalizedChange{
		Scope:                           command.Scope,
		SourceConnectionID:              command.SourceConnectionID,
		VerifiedSourceConnectionVersion: connection.Metadata.ResourceVersion,
		ExternalRepositoryID:            providerChange.ExternalRepositoryID,
		TrustedBaseBranch:               providerChange.TrustedBaseBranch,
		DeliveryID:                      providerChange.DeliveryID,
		CanonicalPayloadDigest:          digest,
		Change:                          providerChange.Change,
	}
	result, err := usecase.admission.Admit(ctx, runadmission.Command{
		Change: normalized, RequestID: command.RequestID,
		CorrelationID: command.CorrelationID, TraceParent: command.TraceParent,
	})
	if err != nil {
		return Receipt{}, err
	}
	return Receipt{Result: result}, nil
}

func validateCommand(value Command) error {
	var problems []error
	problems = append(problems,
		devopsv1.ValidateResourceScope(value.Scope),
		devopsv1.ValidateID("sourceConnectionId", string(value.SourceConnectionID)),
		devopsv1.ValidateID("requestId", value.RequestID),
		devopsv1.ValidateID("correlationId", value.CorrelationID),
	)
	if value.TraceParent != "" {
		problems = append(problems, port.ValidateTraceParent(value.TraceParent))
	}
	if len(value.Body) == 0 || len(value.Body) > MaximumWebhookBodyBytes {
		problems = append(problems, errors.New("webhook body is invalid"))
	}
	if err := errors.Join(problems...); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArgument, err)
	}
	return nil
}

func mapUnavailable(ctx context.Context, _ error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	return fmt.Errorf("%w: dependency failed", ErrUnavailable)
}
