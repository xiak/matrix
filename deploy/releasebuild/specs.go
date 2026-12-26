package releasebuild

import (
	"slices"
	"strings"

	managedserviceadapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	installationrelease "github.com/xiak/matrix/app/service/installation/release"
)

const (
	APISIXBaseReference            = "apache/apisix:3.17.0-debian"
	APISIXBaseManifestDigest       = "sha256:6cbf65f3085d1386bfd636b7e88400c163c3641841909e674af7896a5766b092"
	APISIXBasePinnedReference      = APISIXBaseReference + "@" + APISIXBaseManifestDigest
	AlpineBaseReference            = "alpine:3.24.1"
	AlpineBaseManifestDigest       = "sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b"
	AlpineBasePinnedReference      = AlpineBaseReference + "@" + AlpineBaseManifestDigest
	DockerBaseReference            = "docker:27.5.1-dind-alpine3.21"
	DockerBaseManifestDigest       = "sha256:aa3df78ecf320f5fafdce71c659f1629e96e9de0968305fe1de670e0ca9176ce"
	DockerBasePinnedReference      = DockerBaseReference + "@" + DockerBaseManifestDigest
	PostgresReference              = "postgres:18"
	PostgresManifestDigest         = "sha256:3a82e1f56c8f0f5616a11103ac3d47e632c3938698946a7ad26da0df1334744a"
	PostgresPinnedReference        = PostgresReference + "@" + PostgresManifestDigest
	MySQLReference                 = "mysql:8.4"
	MySQLManifestDigest            = "sha256:6ea90827b1100f8f2ae306a539f86d2c264a26ed435a2a9f75551dd5c3aeb242"
	MySQLPinnedReference           = MySQLReference + "@" + MySQLManifestDigest
	ElasticsearchReference         = "docker.elastic.co/elasticsearch/elasticsearch:8.19.23"
	ElasticsearchManifestDigest    = "sha256:4d0724bb8d78d7a2330693623e26ca4d621079d062ecc8a30b3e1fc180ec14c1"
	ElasticsearchPinnedReference   = ElasticsearchReference + "@" + ElasticsearchManifestDigest
	LogstashReference              = "docker.elastic.co/logstash/logstash:8.19.23"
	LogstashManifestDigest         = "sha256:a77c29e406ddc6311b302703889f0953b5620dd5aa2445b0cdbcf7f88e285766"
	LogstashPinnedReference        = LogstashReference + "@" + LogstashManifestDigest
	KibanaReference                = "docker.elastic.co/kibana/kibana:8.19.23"
	KibanaManifestDigest           = "sha256:920b24f689833d34205f426f5359864378a572e829c53016073f0a6837c2e995"
	KibanaPinnedReference          = KibanaReference + "@" + KibanaManifestDigest
	RedisReference                 = "redis:8.2.11-bookworm"
	RedisManifestDigest            = "sha256:8faf1ffc0fa573b9b0f5a8f886e45e27b498cdd5e9c7ee3c611856d30d0d4401"
	RedisPinnedReference           = RedisReference + "@" + RedisManifestDigest
	KeycloakReference              = "quay.io/keycloak/keycloak:26.8.4"
	KeycloakManifestDigest         = "sha256:0e7db0ed311b10b5e379c6a6315a6c107b05e58e4b2eeb3ee551a9d2c8400f4f"
	KeycloakPinnedReference        = KeycloakReference + "@" + KeycloakManifestDigest
	GiteaReference                 = "docker.gitea.com/gitea:1.27.3-rootless"
	GiteaManifestDigest            = "sha256:95b0ae18fb99b4a579b3dd383ea5ad8d8f77534c030c1fe554e6378ac8a5c496"
	GiteaPinnedReference           = GiteaReference + "@" + GiteaManifestDigest
	ZotReference                   = "ghcr.io/project-zot/zot:v2.1.24-nonroot"
	ZotManifestDigest              = "sha256:972acf1fab87f0dbd9ea5096553bfa79823bf4959b6c48badd884dd1278938ad"
	ZotPinnedReference             = ZotReference + "@" + ZotManifestDigest
	RabbitMQReference              = "rabbitmq:4.1.8"
	RabbitMQManifestDigest         = "sha256:a82b5a24f4434a33cd15e1e47c444d1e07440261358e46c179539998557d4e29"
	RabbitMQPinnedReference        = RabbitMQReference + "@" + RabbitMQManifestDigest
	RunnerToolchainReference       = installationrelease.RunnerToolchainSourceReference
	RunnerToolchainSourceID        = installationrelease.RunnerToolchainSourceDigest
	RunnerToolchainArchiveConfigID = installationrelease.RunnerToolchainArchiveConfigDigest
	RunnerGVisorSHA256             = installationrelease.RunnerGVisorArchiveSHA256
	minimumDockerVersion           = "28.0.0"
	minimumComposeVersion          = "2.33.0"
)

type baseImageSpecification struct {
	reference      string
	repository     string
	manifestDigest string
}

var baseImageSpecifications = []baseImageSpecification{
	{APISIXBasePinnedReference, "apache/apisix", APISIXBaseManifestDigest},
	{AlpineBasePinnedReference, "alpine", AlpineBaseManifestDigest},
	{DockerBasePinnedReference, "docker", DockerBaseManifestDigest},
	{PostgresPinnedReference, "postgres", PostgresManifestDigest},
	{MySQLPinnedReference, "mysql", MySQLManifestDigest},
	{ElasticsearchPinnedReference, "docker.elastic.co/elasticsearch/elasticsearch", ElasticsearchManifestDigest},
	{RabbitMQPinnedReference, "rabbitmq", RabbitMQManifestDigest},
	{LogstashPinnedReference, "docker.elastic.co/logstash/logstash", LogstashManifestDigest},
	{KibanaPinnedReference, "docker.elastic.co/kibana/kibana", KibanaManifestDigest},
	{RedisPinnedReference, "redis", RedisManifestDigest},
	{KeycloakPinnedReference, "quay.io/keycloak/keycloak", KeycloakManifestDigest},
	{GiteaPinnedReference, "docker.gitea.com/gitea", GiteaManifestDigest},
	{ZotPinnedReference, "ghcr.io/project-zot/zot", ZotManifestDigest},
	{RunnerToolchainReference, "golang", RunnerToolchainSourceID},
}

type binarySpecification struct {
	name   string
	target string
}

var binarySpecifications = []binarySpecification{
	{name: "matrix-audit", target: "//app/service/audit/cmd/matrix-audit"},
	{name: "matrix-audit-migrate", target: "//app/service/audit/cmd/matrix-audit-migrate"},
	{name: "matrix-health", target: "//app/service/installation/cmd/matrix-health"},
	{name: "matrix-devops", target: "//app/service/devops/cmd/matrix-devops"},
	{name: "matrix-devops-audit-dispatcher", target: "//app/service/devops/cmd/matrix-devops-audit-dispatcher"},
	{name: "matrix-devops-build-worker", target: "//app/service/devops/cmd/matrix-devops-build-worker"},
	{name: "matrix-devops-check-reporter", target: "//app/service/devops/cmd/matrix-devops-check-reporter"},
	{name: "matrix-devops-executor-gateway", target: "//app/service/devops/cmd/matrix-devops-executor-gateway"},
	{name: "matrix-devops-mainline", target: "//app/service/devops/cmd/matrix-devops-mainline"},
	{name: "matrix-devops-migrate", target: "//app/service/devops/cmd/matrix-devops-migrate"},
	{name: "matrix-devops-runner", target: "//app/service/devops/cmd/matrix-devops-runner"},
	{name: "matrix-devops-source-fetcher", target: "//app/service/devops/cmd/matrix-devops-source-fetcher"},
	{name: "matrix-devops-source-observer", target: "//app/service/devops/cmd/matrix-devops-source-observer"},
	{name: "matrix-iam", target: "//app/service/iam/cmd/matrix-iam"},
	{name: "matrix-iam-access-analysis-worker", target: "//app/service/iam/cmd/matrix-iam-access-analysis-worker"},
	{name: "matrix-iam-authentication-recovery", target: "//app/service/iam/cmd/matrix-iam-authentication-recovery"},
	{name: "matrix-iam-audit-dispatcher", target: "//app/service/iam/cmd/matrix-iam-audit-dispatcher"},
	{name: "matrix-iam-backup-custody", target: "//app/service/iam/cmd/matrix-iam-backup-custody"},
	{name: "matrix-iam-migrate", target: "//app/service/iam/cmd/matrix-iam-migrate"},
	{name: "matrix-iam-notification-dispatcher", target: "//app/service/iam/cmd/matrix-iam-notification-dispatcher"},
	{name: "matrix-ui", target: "//app/ui/platform/cmd/matrix-ui"},
	{name: "matrix-paas", target: "//app/service/paas/cmd/matrix-paas"},
	{name: "matrix-paas-audit-dispatcher", target: "//app/service/paas/cmd/matrix-paas-audit-dispatcher"},
	{name: "matrix-paas-migrate", target: "//app/service/paas/cmd/matrix-paas-migrate"},
	{name: "matrix-paas-worker", target: "//app/service/paas/cmd/matrix-paas-worker"},
	{name: "matrix-mysql-endpoint", target: "//app/service/paas/cmd/matrix-mysql-endpoint"},
	{name: "matrix-product-endpoint", target: "//app/service/paas/cmd/matrix-product-endpoint"},
	{name: "matrix-platform", target: "//app/service/installation/cmd/matrix-platform"},
	{name: "matrix-verification", target: "//app/service/installation/cmd/matrix-verification"},
	{name: "mx", target: "//app/service/installation/cmd/mx"},
}

type imageRecipe struct {
	component     string
	baseReference string
	binaries      []string
	entrypoint    string
	systemRoots   bool
}

// These components ship unmodified. Other images must have a reviewed build
// recipe. Both kinds are selected only by the installation contract.
var prebuiltImages = map[string]string{
	"postgres":      PostgresPinnedReference,
	"mysql":         MySQLPinnedReference,
	"elasticsearch": ElasticsearchPinnedReference,
	"rabbitmq":      RabbitMQPinnedReference,
	"logstash":      LogstashPinnedReference,
	"kibana":        KibanaPinnedReference,
	"redis":         RedisPinnedReference,
	"gitea":         GiteaPinnedReference,
	"keycloak":      KeycloakPinnedReference,
	"zot":           ZotPinnedReference,
}

type buildInputs struct {
	required []installationrelease.ImageRequirement
	bases    []baseImageSpecification
	binaries []binarySpecification
	recipes  []imageRecipe
	runner   bool
}

// Resolve the complete fixed input set before the first Docker or Bazel
// operation. An unselected service cannot require even a local image inspect.
func inputsFor(products []installationrelease.Product) buildInputs {
	return resolveInputs(products, false)
}

func resolveInputs(products []installationrelease.Product, standalone bool) buildInputs {
	var inputs buildInputs
	if standalone {
		inputs.required = installationrelease.ServiceImages(products[0].ID)
	} else {
		inputs.required = installationrelease.RequiredImages(products)
	}
	external := map[string]bool{}
	for _, p := range products {
		if p.Origin == nil {
			continue
		}
		for _, image := range installationrelease.ServiceImages(p.ID) {
			external[image.Component] = true
		}
	}
	components := make(map[string]bool)
	references := make(map[string]bool)
	binaries := map[string]bool{"mx": !standalone}
	for _, image := range inputs.required {
		if external[image.Component] {
			continue
		}
		components[image.Component] = true
		if reference, found := prebuiltImages[image.Component]; found {
			references[reference] = true
		}
	}
	for _, product := range products {
		if product.ID == installationrelease.ProductDevOps && product.Origin == nil {
			inputs.runner = true
			references[RunnerToolchainReference] = true
			binaries["matrix-devops-runner"] = true
		}
	}
	endpoints := map[string]bool{}
	for _, binding := range (installationrelease.Manifest{Products: products}).ManagedBindings() {
		profile, _ := managedserviceadapterv1.Provider(binding.ID)
		if profile.Endpoint != "" {
			endpoints["matrix-"+profile.Endpoint+"-endpoint"] = true
		}
	}
	for _, recipe := range imageRecipes {
		if !components[recipe.component] {
			continue
		}
		if recipe.component == "paas" && !standalone {
			recipe.binaries = slices.DeleteFunc(slices.Clone(recipe.binaries), func(name string) bool {
				return (name == "matrix-mysql-endpoint" || name == "matrix-product-endpoint") && !endpoints[name]
			})
		}
		inputs.recipes = append(inputs.recipes, recipe)
		references[recipe.baseReference] = true
		if recipe.systemRoots {
			references[AlpineBasePinnedReference] = true
		}
		for _, name := range recipe.binaries {
			binaries[name] = true
		}
	}
	for _, spec := range baseImageSpecifications {
		if references[spec.reference] {
			inputs.bases = append(inputs.bases, spec)
		}
	}
	for _, spec := range binarySpecifications {
		if binaries[spec.name] {
			if spec.name == "matrix-ui" && len(products) == 0 {
				spec.target = "//app/ui/platform/cmd/matrix-control-ui"
			}
			inputs.binaries = append(inputs.binaries, spec)
		}
	}
	return inputs
}

// AcceptanceImages provides the exact pinned inputs for an offline acceptance
// build. The fixture must not maintain a separate list of product images.
func AcceptanceImages(profile string) []string {
	if id, ok := strings.CutPrefix(profile, "dynamic/"); ok {
		if id == string(installationrelease.ProductApplicationPaaS) || id == string(installationrelease.ProductDevOps) {
			pins := append(AcceptanceImages("control-plane"), AcceptanceImages("service/"+id)...)
			slices.Sort(pins)
			return slices.Compact(pins)
		}
		provider, known := managedserviceadapterv1.Provider(id)
		if !known {
			return nil
		}
		// Preload only the signed participants. Their archives remain separate.
		pins := AcceptanceImages("control-plane")
		for _, service := range []string{"APPLICATION_PAAS", provider.Dependency, id} {
			if service != "" {
				pins = append(pins, AcceptanceImages("service/"+service)...)
			}
		}
		slices.Sort(pins)
		return slices.Compact(pins)
	}
	var config Config
	switch profile {
	case "combined":
		config.Kind = installationrelease.ManifestKind
	case "control-plane":
		config.Kind = installationrelease.ControlPlaneManifestKind
	case "redis":
		config = Config{Kind: installationrelease.ManifestKind, Services: []string{"redis"}, OmitDevOps: true}
	default:
		id, ok := strings.CutPrefix(profile, "service/")
		if _, found := installationrelease.ServiceProduct(installationrelease.ProductID(id), "v0.0.0"); !ok || !found {
			return nil
		}
		config = Config{Kind: installationrelease.ServiceManifestKind, ServiceID: installationrelease.ProductID(id)}
	}
	inputs := resolveInputs(builtProducts(config), config.Kind == installationrelease.ServiceManifestKind)
	images := make([]string, 0, len(inputs.bases))
	for _, base := range inputs.bases {
		images = append(images, base.reference)
	}
	return images
}

var imageRecipes = []imageRecipe{
	// A distinct signed engine identity keeps a supplier from replacing
	// the control-plane PostgreSQL archive during service composition.
	{component: "postgresql", baseReference: PostgresPinnedReference},
	{
		component: "apisix", baseReference: APISIXBasePinnedReference,
		binaries: []string{"matrix-health"},
	},
	{
		component: "audit", baseReference: "scratch",
		binaries: []string{"matrix-audit", "matrix-audit-migrate", "matrix-health"},
	},
	{
		component: "devops", baseReference: "scratch",
		binaries: []string{
			"matrix-devops", "matrix-devops-audit-dispatcher", "matrix-devops-build-worker",
			"matrix-devops-check-reporter", "matrix-devops-executor-gateway", "matrix-devops-mainline", "matrix-devops-migrate",
			"matrix-devops-source-fetcher", "matrix-devops-source-observer", "matrix-health",
		},
		systemRoots: true,
	},
	{
		component: "iam", baseReference: "scratch",
		binaries: []string{
			"matrix-iam", "matrix-iam-access-analysis-worker", "matrix-iam-authentication-recovery",
			"matrix-iam-audit-dispatcher", "matrix-iam-backup-custody", "matrix-iam-migrate",
			"matrix-iam-notification-dispatcher", "matrix-health",
		},
		systemRoots: true,
	},
	{
		component: "paas", baseReference: DockerBasePinnedReference,
		binaries: []string{
			"matrix-paas", "matrix-paas-audit-dispatcher", "matrix-paas-migrate",
			"matrix-paas-worker", "matrix-mysql-endpoint", "matrix-product-endpoint", "matrix-health",
		},
	},
	{
		component: "matrix-ui", baseReference: "scratch",
		binaries:   []string{"matrix-ui", "matrix-health"},
		entrypoint: "/matrix/bin/matrix-ui",
	},
	{
		component: "platform", baseReference: "scratch",
		binaries:   []string{"matrix-platform", "matrix-health"},
		entrypoint: "/matrix/bin/matrix-platform",
	},
	{
		component: "verification", baseReference: "scratch",
		binaries:   []string{"matrix-verification"},
		entrypoint: "/matrix/bin/matrix-verification",
	},
}
