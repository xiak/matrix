// Package managedcatalog translates the installation-owned binding into the
// same immutable service catalog for the API and the provisioning worker.
package managedcatalog

import (
	"errors"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
)

func FromRelease(raw string) (domain.Catalog, error) {
	bindings, err := managedserviceadapterv1.DecodeBindings(raw)
	if err != nil {
		return domain.Catalog{}, err
	}
	supported := domain.SupportedCatalog()
	definitions := make([]managedservicev1.ServiceDefinition, 0, len(bindings))
	offerings := make([]managedservicev1.ServiceOffering, 0, len(bindings))
	all := supported.List()
	for _, binding := range bindings {
		definition, found := supported.ResolveService(binding.ID)
		if !found {
			return domain.Catalog{}, errors.New("installed service definition is unavailable")
		}
		if binding.SalesClosed {
			definition.State = managedservicev1.ServiceDefinitionUnavailable
		}
		definitions = append(definitions, definition)
		for _, offering := range all {
			if offering.Service.ID == binding.ID {
				offerings = append(offerings, offering)
			}
		}
	}
	return domain.NewCatalog(definitions, offerings)
}
