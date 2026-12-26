package topology

import (
	"encoding/json"
	"errors"
	"path"
	"strings"

	managed "github.com/xiak/matrix/api/adapter/managedservice/v1"
	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/release"
)

// The adapter is installed under the platform trust root. Engine signers
// control only their own provider image, never the process or its mounts.
type ManagedService struct {
	Package     release.VerifiedBundle
	SalesClosed bool
}

// ProductInstallationLabel binds the adapter to an installation without
// enrolling its containers in the host's migration cleanup inventory.
const ProductInstallationLabel = "com.xiak.matrix.product-installation"

func productLabels(installationID string, labels map[string]string) map[string]string {
	delete(labels, "com.xiak.matrix.installation")
	labels[ProductInstallationLabel] = installationID
	return labels
}

func ManagedProject(installationID string) string {
	return "mx-services-" + strings.TrimPrefix(installationID, "mxi-")
}

func CompileManaged(host release.Manifest, options Options, adapter release.VerifiedBundle, products []ManagedService) (Result, error) {
	if host.Kind != release.ControlPlaneManifestKind || !SupportsManagedServices(host) || validateOptions(options) != nil ||
		release.ValidateServiceManifest(adapter.Manifest) != nil || adapter.Manifest.Products[0].ID != release.ProductApplicationPaaS {
		return Result{}, errors.New("invalid managed service host")
	}
	root := path.Join(options.Root, layout.ProductRoot)
	var runtime, postgres release.Image
	for _, image := range host.Images {
		if image.Component == "postgres" {
			postgres = image
		}
	}
	for _, image := range adapter.Manifest.Images {
		if image.Component == "paas" {
			runtime = image
		}
	}
	if runtime.ImageID == "" || postgres.ImageID == "" {
		return Result{}, errors.New("incomplete managed execution images")
	}
	private := options
	private.Root = root
	db := compileServices(host, map[string]string{"postgres": postgres.RuntimeReference()}, private, currentProfile)["postgres"]
	productOwner := func(labels map[string]string) map[string]string {
		return productLabels(options.InstallationID, labels)
	}
	db.Labels = productOwner(ownershipLabels(options.InstallationID, adapter.Manifest.Release.ID, "product-db"))
	process := func(role, binary string, control bool) serviceConfig {
		networks := []string{"control"}
		if control {
			networks = append(networks, "platform")
		}
		service := processService(options.InstallationID, adapter.Manifest, role, "paas", runtime.RuntimeReference(), networks, []string{"/matrix/bin/" + binary}, "1.0", "512M", "http://127.0.0.1:8080/ready")
		service.Labels = productOwner(service.Labels)
		service.DependsOn = healthy("product-db")
		service.Environment = map[string]string{managed.ExecutionEnvironment: managed.ManagedOnly}
		return service
	}
	api := process("matrix-managed-api", "matrix-paas", true)
	worker := process("managed-worker", "matrix-paas-worker", false)
	audit := process("managed-audit", "matrix-paas-audit-dispatcher", true)
	mountFile := func(service *serviceConfig, env, relative string) {
		target := "/run/matrix/" + path.Base(relative)
		service.Environment[env] = target
		service.Volumes = append(service.Volumes, bind(path.Join(root, relative), target, true))
	}
	mountFile(&api, "MATRIX_PAAS_DATABASE_DSN_FILE", layout.PaaSAPI)
	mountFile(&api, "MATRIX_PAAS_SERVICE_CREDENTIAL_FILE", layout.PaaSIAMCredential)
	api.Environment["MATRIX_PAAS_IAM_ENDPOINT"] = "http://iam:8080"
	api.Environment["MATRIX_PAAS_LISTEN_ADDRESS"] = "0.0.0.0:8080"
	mountFile(&audit, "MATRIX_PAAS_AUDIT_DATABASE_DSN_FILE", layout.PaaSWorker)
	mountFile(&audit, "MATRIX_PAAS_AUDIT_CREDENTIAL_FILE", layout.PaaSIAMCredential)
	audit.Environment["MATRIX_PAAS_AUDIT_WORKER_ID"] = "managed-audit"
	audit.Environment["MATRIX_PAAS_AUDIT_ENDPOINT"] = "http://audit:8080"
	audit.Environment["MATRIX_PAAS_AUDIT_LISTEN_ADDRESS"] = "0.0.0.0:8080"
	mountFile(&worker, "MATRIX_PAAS_WORKER_DATABASE_DSN_FILE", layout.PaaSWorker)
	executor := path.Join(root, layout.ExecutorRoot)
	worker.Environment["MATRIX_PAAS_WORKER_ID"] = "managed-worker"
	worker.Environment["MATRIX_PAAS_WORKER_LISTEN_ADDRESS"] = "0.0.0.0:8080"
	worker.Environment["MATRIX_PAAS_WORKER_BINDING_ROOT"] = executor
	worker.Volumes = append(worker.Volumes, bind(executor, executor, false), bind("/var/run/docker.sock", "/var/run/docker.sock", false))
	worker.Tmpfs = append(worker.Tmpfs, "/var/lib/docker:rw,noexec,nosuid,size=16m")
	bindings := make([]managed.Binding, 0, len(products))
	for _, product := range products {
		m := product.Package.Manifest
		if release.ValidateServiceManifest(m) != nil || len(m.Images) != 1 {
			return Result{}, errors.New("invalid service image inventory")
		}
		id := string(m.Products[0].ID)
		provider, ok := managed.Provider(id)
		if !ok {
			return Result{}, errors.New("unrecognized service binding")
		}
		bindings = append(bindings, managed.Binding{ID: id, SalesClosed: product.SalesClosed})
		if provider.PrivatePostgres {
			worker.Environment[managed.StoreImageEnvironment] = strings.Join(postgres.RuntimeImageIDs(), ",")
		}
		worker.Environment[provider.ImageEnvironment()] = strings.Join(m.Images[0].RuntimeImageIDs(), ",")
		if key := provider.EndpointEnvironment(); key != "" {
			worker.Environment[key] = strings.Join(runtime.RuntimeImageIDs(), ",")
		}
		for _, labels := range []map[string]string{api.Labels, worker.Labels} {
			labels["com.xiak.matrix.product."+id] = product.Package.ManifestSHA256
		}
	}
	if managed.ValidateBindings(bindings) != nil {
		return Result{}, errors.New("invalid execution bindings")
	}
	raw, err := json.Marshal(bindings)
	if err != nil {
		return Result{}, err
	}
	api.Environment[managed.BindingsEnvironment] = string(raw)
	worker.Environment[managed.BindingsEnvironment] = string(raw)
	project := ManagedProject(options.InstallationID)
	document := struct {
		Name     string                   `json:"name"`
		Services map[string]serviceConfig `json:"services"`
		Networks map[string]any           `json:"networks"`
	}{
		Name: project, Services: map[string]serviceConfig{"product-db": db, "matrix-managed-api": api, "managed-worker": worker, "managed-audit": audit},
		Networks: map[string]any{
			"control":  networkConfig{Internal: true, Labels: productOwner(ownershipLabels(options.InstallationID, adapter.Manifest.Release.ID, "network-control"))},
			"platform": map[string]any{"external": true, "name": "matrix-" + strings.TrimPrefix(options.InstallationID, "mxi-") + "_control"},
		},
	}
	content, err := json.Marshal(document)
	return Result{ProjectName: project, ComposeJSON: content}, err
}
