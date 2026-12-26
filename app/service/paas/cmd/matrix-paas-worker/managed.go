package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
	composeadapter "github.com/xiak/matrix/app/adapter/apphosting/compose"
	localcontaineradapter "github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	localelasticsearchadapter "github.com/xiak/matrix/app/adapter/managedservice/localelasticsearch"
	"github.com/xiak/matrix/app/adapter/managedservice/localgitea"
	"github.com/xiak/matrix/app/adapter/managedservice/localkeycloak"
	localkibanaadapter "github.com/xiak/matrix/app/adapter/managedservice/localkibana"
	locallogstashadapter "github.com/xiak/matrix/app/adapter/managedservice/locallogstash"
	localmysqladapter "github.com/xiak/matrix/app/adapter/managedservice/localmysql"
	localpostgresadapter "github.com/xiak/matrix/app/adapter/managedservice/localpostgres"
	localrabbitmqadapter "github.com/xiak/matrix/app/adapter/managedservice/localrabbitmq"
	localredisadapter "github.com/xiak/matrix/app/adapter/managedservice/localredis"
	"github.com/xiak/matrix/app/adapter/managedservice/localzot"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/domain"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/usecase/reconcileinstallation"
)

// Resolve only the selected artifacts before opening provider state. The
// environment can supply immutable identities but cannot enable a provider.
func localProviders(ctx context.Context, root string, catalog domain.Catalog, runtime *composeadapter.LocalRuntime,
	resolve func(context.Context, []string) (string, error)) (*localRegistry, error) {
	images := map[string]string{}
	endpoints := map[string]string{}
	roots := map[string]string{}
	for _, service := range catalog.ListServices() {
		profile, ok := managedserviceadapterv1.Provider(service.ID)
		if !ok {
			return nil, errors.New("unrecognized managed service provider")
		}
		directory, err := localcontaineradapter.ProviderDirectoryName(profile.Component)
		if err != nil {
			return nil, err
		}
		roots[service.ID] = filepath.Join(root, directory)
		image, err := resolve(ctx, strings.Split(os.Getenv(profile.ImageEnvironment()), ","))
		if err != nil {
			return nil, err
		}
		images[service.ID] = image
		if key := profile.EndpointEnvironment(); key != "" && endpoints[key] == "" {
			endpoint, err := resolve(ctx, strings.Split(os.Getenv(key), ","))
			if err != nil {
				return nil, err
			}
			endpoints[key] = endpoint
		}
	}

	providers := make(map[string]managedserviceadapterv1.Provisioner)
	for _, offering := range catalog.List() {
		id := offering.Service.ID
		profile, _ := managedserviceadapterv1.Provider(id)
		dir, image, endpoint := roots[id], images[id], endpoints[profile.EndpointEnvironment()]
		var provider managedserviceadapterv1.Provisioner
		var err error
		switch offering.ID {
		case domain.ZotOfferingID:
			provider, err = localzot.New(localzot.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime})
		case domain.KeycloakOfferingID:
			store, storeErr := resolve(ctx, strings.Split(os.Getenv(managedserviceadapterv1.StoreImageEnvironment), ","))
			if storeErr != nil {
				return nil, storeErr
			}
			provider, err = localkeycloak.New(localkeycloak.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, StoreImageID: store, Runtime: runtime})
		case domain.GiteaOfferingID:
			provider, err = localgitea.New(localgitea.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime})
		case domain.PostgreSQLOfferingID:
			provider, err = localpostgresadapter.New(localpostgresadapter.Config{Root: dir, ImageID: image, Runtime: runtime})
		case domain.MySQLOfferingID:
			p, e := localmysqladapter.New(localmysqladapter.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime})
			if e != nil {
				return nil, e
			}
			provider, err = p, p.UpgradeNetwork(ctx)
		case domain.ElasticsearchOfferingID:
			p, e := localelasticsearchadapter.New(localelasticsearchadapter.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime})
			if e != nil {
				return nil, e
			}
			provider, err = p, p.UpgradeNetwork(ctx)
		case domain.RabbitMQOfferingID:
			provider, err = localrabbitmqadapter.New(localrabbitmqadapter.Config{Root: dir, ImageID: image, Runtime: runtime})
		case domain.LogstashOfferingID:
			provider, err = locallogstashadapter.New(locallogstashadapter.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime,
				ElasticsearchRoot: roots[managedservicev1.ElasticsearchServiceID], ElasticsearchImageID: images[managedservicev1.ElasticsearchServiceID]})
		case domain.KibanaOfferingID:
			provider, err = localkibanaadapter.New(localkibanaadapter.Config{Root: dir, ImageID: image, EndpointImageID: endpoint,
				ElasticsearchRoot: roots[profile.Dependency], ElasticsearchImageID: images[profile.Dependency], Runtime: runtime})
		case domain.RedisOfferingID:
			provider, err = localredisadapter.New(localredisadapter.Config{Root: dir, ImageID: image, EndpointImageID: endpoint, Runtime: runtime})
		default:
			return nil, errors.New("installed offering has no provisioner")
		}
		if err != nil {
			return nil, err
		}
		providers[offering.ID] = provider
	}
	registry, err := reconcileinstallation.NewProviderRegistry(catalog, providers)
	if err != nil {
		return nil, err
	}
	allowed := map[string]string{}
	for _, o := range catalog.List() {
		allowed[o.ID] = images[o.Service.ID]
	}
	return &localRegistry{registry, localcontaineradapter.ConsumerRuntime{Root: root, Images: allowed}}, nil
}

type localRegistry struct {
	*reconcileinstallation.ProviderRegistry
	access localcontaineradapter.ConsumerRuntime
}
