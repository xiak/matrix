package managedserviceadapterv1

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	managedservicev1 "github.com/xiak/matrix/api/managedservice/v1"
)

// ExecutionEnvironment selects which signed execution boundary owns this process.
// An empty value belongs to the existing combined distribution.
const ExecutionEnvironment = "MATRIX_PAAS_EXECUTION_PROFILE"
const ManagedOnly = "managed-services"

func ManagedProcess(value string) (bool, error) {
	switch value {
	case "":
		return false, nil
	case ManagedOnly:
		return true, nil
	default:
		return false, errors.New("unknown execution profile")
	}
}

// StoreImageEnvironment supplies a signed engine binary for instance-private
// storage. It never grants the PostgreSQL offering or access to platform data.
const StoreImageEnvironment = "MATRIX_PAAS_WORKER_MANAGED_PRIVATE_POSTGRES_IMAGE_IDS"

// BindingsEnvironment is supplied by the verified release topology to both
// consumers. An explicit [] selects no providers. Missing input is an error.
const BindingsEnvironment = "MATRIX_MANAGED_SERVICE_BINDINGS"

type Binding struct {
	ID          string `json:"id"`
	SalesClosed bool   `json:"salesClosed,omitempty"`
}

// ProviderProfile names a fixed adapter. Component is an artifact role, never
// an entitlement. Two roles can deliberately share immutable image content.
type ProviderProfile struct {
	ID              string
	Component       string
	Dependency      string
	Endpoint        string
	PrivatePostgres bool
	// ExplicitOnly keeps a newly introduced product out of existing default bundles.
	ExplicitOnly bool
}

func (p ProviderProfile) ImageEnvironment() string {
	return "MATRIX_PAAS_WORKER_MANAGED_" + strings.ToUpper(p.Component) + "_IMAGE_IDS"
}

func (p ProviderProfile) EndpointEnvironment() string {
	if p.Endpoint == "" {
		return ""
	}
	return "MATRIX_PAAS_WORKER_MANAGED_" + strings.ToUpper(p.Endpoint) + "_ENDPOINT_IMAGE_IDS"
}

func ProviderProfiles() []ProviderProfile {
	return []ProviderProfile{
		{ID: managedservicev1.ElasticsearchServiceID, Component: "elasticsearch", Endpoint: "product"},
		{ID: managedservicev1.GiteaServiceID, Component: "gitea", Endpoint: "product", ExplicitOnly: true},
		{ID: managedservicev1.KeycloakServiceID, Component: "keycloak", Endpoint: "product", PrivatePostgres: true, ExplicitOnly: true},
		{ID: managedservicev1.KibanaServiceID, Component: "kibana", Dependency: managedservicev1.ElasticsearchServiceID, Endpoint: "product"},
		{ID: managedservicev1.LogstashServiceID, Component: "logstash", Endpoint: "product"},
		{ID: managedservicev1.MySQLServiceID, Component: "mysql", Endpoint: "mysql"},
		{ID: managedservicev1.PostgreSQLServiceID, Component: "postgres"},
		{ID: managedservicev1.RabbitMQServiceID, Component: "rabbitmq"},
		{ID: managedservicev1.RedisServiceID, Component: "redis", Endpoint: "product"},
		{ID: managedservicev1.ZotServiceID, Component: "zot", Endpoint: "product", ExplicitOnly: true},
	}
}

func Provider(id string) (ProviderProfile, bool) {
	for _, profile := range ProviderProfiles() {
		if profile.ID == id {
			return profile, true
		}
	}
	return ProviderProfile{}, false
}

func ValidateBindings(bindings []Binding) error {
	if bindings == nil || len(bindings) > len(ProviderProfiles()) {
		return errors.New("invalid managed service bindings")
	}
	for i, b := range bindings {
		profile, known := Provider(b.ID)
		if !known || (i > 0 && bindings[i-1].ID >= b.ID) {
			return errors.New("unknown, duplicate or unordered managed service")
		}
		if profile.Dependency != "" && !slices.ContainsFunc(bindings, func(other Binding) bool {
			return other.ID == profile.Dependency
		}) {
			return errors.New("missing managed service dependency")
		}
	}
	return nil
}

func DecodeBindings(raw string) ([]Binding, error) {
	var bindings []Binding
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &bindings) != nil || ValidateBindings(bindings) != nil {
		return nil, errors.New("invalid managed service bindings")
	}
	canonical, err := json.Marshal(bindings)
	if err != nil || string(canonical) != raw {
		return nil, errors.New("non-canonical managed service bindings")
	}
	return bindings, nil
}
