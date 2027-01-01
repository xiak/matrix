package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/release"
)

func TestInstalledCompilerReproducesAcceptedProductlessTopology(t *testing.T) {
	if actual := legacyProductlessImplementationDigest(); actual != legacyProductlessContractDigest {
		t.Fatalf("productless topology implementation drifted: %s", actual)
	}
	manifest := legacyTopologyManifest()
	options := Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32),
		Root:           "/srv/matrix", Listener: "127.0.0.1", Port: 8443,
	}
	if _, err := Compile(manifest, options); err == nil {
		t.Fatal("strict candidate compiler admitted the productless predecessor")
	}
	result, err := CompileInstalled(manifest, options)
	if err != nil {
		t.Fatalf("compile installed productless predecessor: %v", err)
	}
	digest := sha256.Sum256(result.ComposeJSON)
	if actual := "sha256:" + hex.EncodeToString(digest[:]); actual != "sha256:885a2478e75f43719f54d89db4f51b653316ee099c8e85be938ba420832b4936" {
		t.Fatalf("productless Compose bytes drifted: %s", actual)
	}
	var document composeDocument
	if err := json.Unmarshal(result.ComposeJSON, &document); err != nil {
		t.Fatalf("decode productless Compose: %v", err)
	}
	wantServices := []string{
		"apisix", "audit", "iam", "iam-audit-dispatcher", "paas-api",
		"paas-audit-dispatcher", "paas-ui", "paas-worker", "postgres",
	}
	actualServices := make([]string, 0, len(document.Services))
	for name := range document.Services {
		actualServices = append(actualServices, name)
	}
	slices.Sort(actualServices)
	if !slices.Equal(actualServices, wantServices) {
		t.Fatalf("productless services = %v, want %v", actualServices, wantServices)
	}

	drifted := manifest
	drifted.TopologyDigest = digestValue('0')
	if err := ValidateInstalledContract(drifted); err == nil {
		t.Fatal("a different productless topology digest must fail")
	}
}

func TestInstalledDirectMySQLSourceCanUpgradeWithoutInventingEndpointImage(t *testing.T) {
	manifest := topologyManifest()
	manifest = fourProductTopologyManifest(manifest)
	manifest.TopologyDigest = directMySQLContractDigest
	options := Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
	if _, err := Compile(manifest, options); err == nil {
		t.Fatal("old topology accepted as a new candidate")
	}
	result, err := CompileInstalled(manifest, options)
	if err != nil {
		t.Fatal(err)
	}
	var document composeDocument
	if json.Unmarshal(result.ComposeJSON, &document) != nil || result.ContractDigest != directMySQLContractDigest || document.Services["paas-worker"].Environment[mysqlEndpointImagesEnvironment] != "" {
		t.Fatal("source topology changed")
	}
}

func TestCompilePinsManagedServiceImagesForBothDockerStores(t *testing.T) {
	manifest := topologyManifest()
	result, err := Compile(manifest, Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
		Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	var document composeDocument
	if err := json.Unmarshal(result.ComposeJSON, &document); err != nil {
		t.Fatal(err)
	}
	for _, image := range manifest.Images {
		switch image.Component {
		case "paas":
			if actual := strings.Split(document.Services["paas-worker"].Environment[mysqlEndpointImagesEnvironment], ","); !slices.Equal(actual, image.RuntimeImageIDs()) {
				t.Fatal("MySQL ingress image is not release authenticated")
			}
			if actual := strings.Split(document.Services["paas-worker"].Environment[productEndpointImagesEnvironment], ","); !slices.Equal(actual, image.RuntimeImageIDs()) {
				t.Fatal("shared product ingress image is not release authenticated")
			}
		case "postgres", "mysql", "elasticsearch", "rabbitmq", "logstash", "kibana", "redis":
			variable := "MATRIX_PAAS_WORKER_MANAGED_" + strings.ToUpper(image.Component) + "_IMAGE_IDS"
			actual := strings.Split(document.Services["paas-worker"].Environment[variable], ",")
			if !slices.Equal(actual, image.RuntimeImageIDs()) || len(actual) != 2 {
				t.Fatalf("managed %s identities = %v, want signed config and manifest identities", image.Component, actual)
			}
		}
	}
}

func TestCompileProducesClosedOfflinePlatformTopology(t *testing.T) {
	manifest := topologyManifest()
	options := Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32),
		Root:           "/srv/matrix", Listener: "127.0.0.1", Port: 8080,
		NorthboundOrigin: "http://matrix.example.test:8080",
	}
	result, err := Compile(manifest, options)
	if err != nil {
		t.Fatalf("compile platform topology: %v", err)
	}
	if result.ProjectName != "matrix-"+strings.Repeat("a", 32) ||
		result.ContractDigest != manifest.TopologyDigest {
		t.Fatalf("compiled topology identity = %#v", result)
	}
	var document map[string]any
	if err := json.Unmarshal(result.ComposeJSON, &document); err != nil {
		t.Fatalf("decode Compose JSON: %v", err)
	}
	services, ok := document["services"].(map[string]any)
	if !ok {
		t.Fatal("compiled topology has no services object")
	}
	expectedServices := slices.Clone(platformServiceNames)
	actualServices := make([]string, 0, len(services))
	for name := range services {
		actualServices = append(actualServices, name)
	}
	slices.Sort(actualServices)
	if !slices.Equal(actualServices, expectedServices) {
		t.Fatalf("compiled services = %v, want %v", actualServices, expectedServices)
	}
	networks, ok := document["networks"].(map[string]any)
	if !ok {
		t.Fatal("compiled topology has no networks object")
	}
	expectedNetworks := map[string]bool{
		"control": true, "edge": false, "mail-egress": false,
		"management": false, "source": false, "web": true,
	}
	actualNetworks := make([]string, 0, len(networks))
	for name, raw := range networks {
		network, valid := raw.(map[string]any)
		internal, hasInternal := network["internal"].(bool)
		labels, hasLabels := network["labels"].(map[string]any)
		if !valid || !hasInternal || internal != expectedNetworks[name] || !hasLabels ||
			labels["com.xiak.matrix.managed"] != "true" ||
			labels["com.xiak.matrix.installation"] != options.InstallationID ||
			labels["com.xiak.matrix.release"] != manifest.Release.ID ||
			labels["com.xiak.matrix.role"] != "network-"+name {
			t.Fatalf("network %q violates the fixed ingress/isolation boundary: %#v", name, raw)
		}
		actualNetworks = append(actualNetworks, name)
	}
	slices.Sort(actualNetworks)
	if !slices.Equal(actualNetworks, []string{"control", "edge", "mail-egress", "management", "source", "web"}) {
		t.Fatalf("compiled networks = %v", actualNetworks)
	}

	portCount := 0
	foundExecutorRoot := false
	foundDockerSocket := false
	foundPostgresData := false
	foundAPISIXRuntimeBoundary := false
	foundDevOpsSourceSecrets := false
	foundDevOpsSourceFetcherBoundary := false
	foundDevOpsSourceObserverBoundary := false
	foundDevOpsBuildWorkerBoundary := false
	foundDevOpsCheckReporterBoundary := false
	foundDevOpsExecutorGatewayBoundary := false
	emailKeyringMounts := 0
	securityMailChannelMounts := 0
	notificationDSNMounts := 0
	accessAnalysisDSNMounts := 0
	paasCursorKeyMounts := 0
	auditEdgeAssertionMounts := 0
	paasEdgeAssertionMounts := 0
	expectedEntrypoints := map[string]string{
		"audit":                       "/matrix/bin/matrix-audit",
		"devops-api":                  "/matrix/bin/matrix-devops",
		"devops-audit-dispatcher":     "/matrix/bin/matrix-devops-audit-dispatcher",
		"devops-build-worker":         "/matrix/bin/matrix-devops-build-worker",
		"devops-check-reporter":       "/matrix/bin/matrix-devops-check-reporter",
		"devops-executor-gateway":     "/matrix/bin/matrix-devops-executor-gateway",
		"devops-source-fetcher":       "/matrix/bin/matrix-devops-source-fetcher",
		"devops-source-observer":      "/matrix/bin/matrix-devops-source-observer",
		"iam":                         "/matrix/bin/matrix-iam",
		"iam-access-analysis-worker":  "/matrix/bin/matrix-iam-access-analysis-worker",
		"iam-audit-dispatcher":        "/matrix/bin/matrix-iam-audit-dispatcher",
		"iam-notification-dispatcher": "/matrix/bin/matrix-iam-notification-dispatcher",
		"paas-api":                    "/matrix/bin/matrix-paas",
		"paas-audit-dispatcher":       "/matrix/bin/matrix-paas-audit-dispatcher",
		"paas-worker":                 "/matrix/bin/matrix-paas-worker",
		"matrix-ui":                   "/matrix/bin/matrix-ui",
		"platform-api":                "/matrix/bin/matrix-platform",
	}
	expectedEnvironmentKeys := map[string][]string{
		"audit": {
			"MATRIX_BROWSER_ORIGIN",
			"MATRIX_AUDIT_CURSOR_KEY_FILE", "MATRIX_AUDIT_DATABASE_DSN_FILE",
			"MATRIX_AUDIT_EDGE_ASSERTION_FILE",
			"MATRIX_AUDIT_IAM_ENDPOINT", "MATRIX_AUDIT_INSTALLATION_ID", "MATRIX_AUDIT_LISTEN_ADDRESS",
			"MATRIX_AUDIT_NORTHBOUND_ORIGIN",
			"MATRIX_AUDIT_SERVICE_CREDENTIAL_FILE",
		},
		"iam": {
			"MATRIX_BROWSER_ORIGIN",
			"MATRIX_IAM_ACCESS_KEY_WRAPPING_KEYRING_FILE", "MATRIX_IAM_BOOTSTRAP_FILE",
			"MATRIX_IAM_CURSOR_KEY_FILE", "MATRIX_IAM_DATABASE_DSN_FILE",
			"MATRIX_IAM_EMAIL_VERIFICATION_KEYRING_FILE", "MATRIX_IAM_FEDERATION_FILE", "MATRIX_IAM_LISTEN_ADDRESS", "MATRIX_IAM_TOTP_KEYRING_FILE",
		},
		"devops-api": {
			"MATRIX_BROWSER_ORIGIN",
			"MATRIX_DEVOPS_DATABASE_DSN_FILE", "MATRIX_DEVOPS_IAM_ENDPOINT",
			"MATRIX_DEVOPS_LISTEN_ADDRESS", "MATRIX_DEVOPS_SERVICE_CREDENTIAL_FILE",
			"MATRIX_DEVOPS_WEBHOOK_SECRET_ROOT",
		},
		"devops-audit-dispatcher": {
			"MATRIX_DEVOPS_AUDIT_CREDENTIAL_FILE", "MATRIX_DEVOPS_AUDIT_DATABASE_DSN_FILE",
			"MATRIX_DEVOPS_AUDIT_ENDPOINT", "MATRIX_DEVOPS_AUDIT_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_AUDIT_WORKER_ID",
		},
		"devops-build-worker": {
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_CERT_FILE",
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_IDENTITY",
			"MATRIX_DEVOPS_BUILD_WORKER_CLIENT_KEY_FILE",
			"MATRIX_DEVOPS_BUILD_WORKER_DATABASE_DSN_FILE",
			"MATRIX_DEVOPS_BUILD_WORKER_GATEWAY_ORIGIN",
			"MATRIX_DEVOPS_BUILD_WORKER_GATEWAY_SERVER_NAME",
			"MATRIX_DEVOPS_BUILD_WORKER_ID",
			"MATRIX_DEVOPS_BUILD_WORKER_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_BUILD_WORKER_SERVER_CA_FILE",
			"MATRIX_DEVOPS_BUILD_WORKER_SOURCE_ARCHIVE_ROOT",
		},
		"devops-check-reporter": {
			"MATRIX_DEVOPS_CHECK_REPORTER_DATABASE_DSN_FILE",
			"MATRIX_DEVOPS_CHECK_REPORTER_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_CHECK_REPORTER_REPORT_ROOT",
			"MATRIX_DEVOPS_CHECK_REPORTER_TRUST_ROOT",
			"MATRIX_DEVOPS_CHECK_REPORTER_WORKER_ID",
		},
		"devops-executor-gateway": {
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_CLIENT_CA_FILE",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_CLIENT_IDENTITY",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_ADMIN_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_READINESS_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_CLIENT_CA_FILE",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_RUNNER_NAMESPACE",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SERVER_CERT_FILE",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SERVER_KEY_FILE",
			"MATRIX_DEVOPS_EXECUTOR_GATEWAY_SPOOL_ROOT",
		},
		"devops-source-fetcher": {
			"MATRIX_DEVOPS_SOURCE_FETCHER_ARCHIVE_ROOT",
			"MATRIX_DEVOPS_SOURCE_FETCHER_DATABASE_DSN_FILE",
			"MATRIX_DEVOPS_SOURCE_FETCHER_FETCH_ROOT",
			"MATRIX_DEVOPS_SOURCE_FETCHER_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_SOURCE_FETCHER_TRUST_ROOT",
			"MATRIX_DEVOPS_SOURCE_FETCHER_WORKER_ID",
		},
		"devops-source-observer": {
			"MATRIX_DEVOPS_SOURCE_OBSERVER_DATABASE_DSN_FILE",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_FETCH_ROOT",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_LISTEN_ADDRESS",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_REPORT_ROOT",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_TRUST_ROOT",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_WEBHOOK_ROOT",
			"MATRIX_DEVOPS_SOURCE_OBSERVER_WORKER_ID",
		},
		"iam-audit-dispatcher": {
			"MATRIX_IAM_AUDIT_CREDENTIAL_FILE", "MATRIX_IAM_AUDIT_DATABASE_DSN_FILE",
			"MATRIX_IAM_AUDIT_ENDPOINT", "MATRIX_IAM_AUDIT_LISTEN_ADDRESS",
			"MATRIX_IAM_AUDIT_WORKER_ID",
		},
		"iam-access-analysis-worker": {
			"MATRIX_IAM_ACCESS_ANALYSIS_DATABASE_DSN_FILE", "MATRIX_IAM_ACCESS_ANALYSIS_LISTEN_ADDRESS",
			"MATRIX_IAM_ACCESS_ANALYSIS_WORKER_ID",
		},
		"iam-notification-dispatcher": {
			"MATRIX_IAM_EMAIL_VERIFICATION_KEYRING_FILE", "MATRIX_IAM_NOTIFICATION_DATABASE_DSN_FILE",
			"MATRIX_IAM_NOTIFICATION_LISTEN_ADDRESS", "MATRIX_IAM_NOTIFICATION_WORKER_ID",
			"MATRIX_IAM_SECURITY_MAIL_SMTP_CHANNEL_FILE",
		},
		"paas-api": {
			"MATRIX_BROWSER_ORIGIN",
			"MATRIX_PAAS_CURSOR_KEY_FILE", "MATRIX_PAAS_DATABASE_DSN_FILE",
			"MATRIX_PAAS_EDGE_ASSERTION_FILE",
			"MATRIX_PAAS_ENROLLMENT_CONTROLLER_CERTIFICATE_FILE",
			"MATRIX_PAAS_ENROLLMENT_CONTROLLER_PRIVATE_KEY_FILE",
			"MATRIX_PAAS_ENROLLMENT_CONTROLLER_TRUST_FILE",
			"MATRIX_PAAS_ENROLLMENT_ISSUER_CERTIFICATE_FILE",
			"MATRIX_PAAS_ENROLLMENT_ISSUER_PRIVATE_KEY_FILE",
			"MATRIX_PAAS_IAM_ENDPOINT",
			"MATRIX_PAAS_INSTALLATION_ID", "MATRIX_PAAS_LISTEN_ADDRESS",
			"MATRIX_PAAS_NODE_CONNECTIONS_FILE",
			"MATRIX_PAAS_NORTHBOUND_ORIGIN",
			"MATRIX_PAAS_PUBLIC_BASE_PATH",
			"MATRIX_PAAS_RELEASE_ID", "MATRIX_PAAS_SERVICE_CREDENTIAL_FILE",
			"MATRIX_PAAS_TERMINAL_COOKIE_SECURE",
			"MATRIX_PAAS_VERIFICATION_ARTIFACT_DIGEST",
		},
		"paas-audit-dispatcher": {
			"MATRIX_PAAS_AUDIT_CREDENTIAL_FILE", "MATRIX_PAAS_AUDIT_DATABASE_DSN_FILE",
			"MATRIX_PAAS_AUDIT_ENDPOINT", "MATRIX_PAAS_AUDIT_LISTEN_ADDRESS",
			"MATRIX_PAAS_AUDIT_WORKER_ID",
		},
		"matrix-ui": {"MATRIX_PAAS_UI_LISTEN_ADDRESS"},
		"paas-worker": {
			"DOCKER_CONFIG", "DOCKER_HOST",
			"MATRIX_PAAS_WORKER_ARTIFACT_CATALOG_FILE", "MATRIX_PAAS_WORKER_BINDING_REF",
			"MATRIX_PAAS_WORKER_BINDING_ROOT", "MATRIX_PAAS_WORKER_DATABASE_DSN_FILE",
			"MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_CERTIFICATE_FILE",
			"MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_PRIVATE_KEY_FILE",
			"MATRIX_PAAS_WORKER_ENROLLMENT_CONTROLLER_TRUST_FILE",
			"MATRIX_PAAS_WORKER_EXECUTION_TENANT_ID", "MATRIX_PAAS_WORKER_ID",
			"MATRIX_PAAS_WORKER_INSTALLATION_ID",
			"MATRIX_PAAS_WORKER_LISTEN_ADDRESS", "MATRIX_PAAS_WORKER_MACHINE_BINDING_REF",
			"MATRIX_PAAS_WORKER_MANAGED_ELASTICSEARCH_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_LOGSTASH_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_KIBANA_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_REDIS_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_PRODUCT_ENDPOINT_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_MYSQL_ENDPOINT_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_MYSQL_IMAGE_IDS", "MATRIX_PAAS_WORKER_MANAGED_POSTGRES_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_MANAGED_RABBITMQ_IMAGE_IDS",
			"MATRIX_PAAS_WORKER_NODE_CONNECTIONS_FILE",
			"MATRIX_PAAS_WORKER_SECRET_ROOT",
		},
		"platform-api": {
			"MATRIX_PLATFORM_DEVOPS_ENDPOINT", "MATRIX_PLATFORM_IAM_CREDENTIAL_FILE",
			"MATRIX_PLATFORM_IAM_ENDPOINT",
			"MATRIX_PLATFORM_INSTALLATION_ID", "MATRIX_PLATFORM_LISTEN_ADDRESS",
			"MATRIX_PLATFORM_PAAS_ENDPOINT", "MATRIX_PLATFORM_RELEASE_ID",
			"MATRIX_PLATFORM_RELEASE_MANIFEST_FILE", "MATRIX_PLATFORM_RELEASE_SIGNATURE_FILE",
			"MATRIX_PLATFORM_RELEASE_TRUST_FILE",
		},
	}
	expectedImageComponents := map[string]string{
		"apisix": "apisix", "audit": "audit",
		"devops-api": "devops", "devops-audit-dispatcher": "devops",
		"devops-build-worker": "devops", "devops-check-reporter": "devops",
		"devops-executor-gateway": "devops", "devops-source-fetcher": "devops",
		"devops-source-observer": "devops", "iam": "iam",
		"iam-access-analysis-worker": "iam", "iam-audit-dispatcher": "iam",
		"iam-notification-dispatcher": "iam", "matrix-ui": "matrix-ui",
		"paas-api": "paas", "paas-audit-dispatcher": "paas",
		"paas-worker": "paas", "platform-api": "platform",
	}
	manifestImages := make(map[string]release.Image, len(manifest.Images))
	for _, image := range manifest.Images {
		manifestImages[image.Component] = image
	}
	for name, raw := range services {
		service, ok := raw.(map[string]any)
		if !ok || service["pull_policy"] != "never" {
			t.Fatalf("service %q is not pull-never", name)
		}
		for _, forbidden := range []string{"build", "command", "privileged", "env_file", "network_mode"} {
			if _, found := service[forbidden]; found {
				t.Fatalf("service %q expresses forbidden capability %q", name, forbidden)
			}
		}
		image, ok := service["image"].(string)
		component := expectedImageComponents[name]
		if name == "postgres" {
			component = "postgres"
		}
		expectedImage, found := manifestImages[component]
		if !ok || !found || image != expectedImage.RuntimeReference() {
			t.Fatalf("service %q image is not immutable: %#v", name, service["image"])
		}
		if name == "apisix" {
			if service["user"] != "0:0" {
				t.Fatalf("APISIX runtime user=%#v", service["user"])
			}
		} else if _, found := service["user"]; found {
			t.Fatalf("service %q unexpectedly overrides its image user", name)
		}
		serviceNetworks, ok := service["networks"].([]any)
		if !ok {
			t.Fatalf("service %q has no fixed network inventory", name)
		}
		actualServiceNetworks := make([]string, 0, len(serviceNetworks))
		for _, network := range serviceNetworks {
			value, valid := network.(string)
			if !valid {
				t.Fatalf("service %q network is invalid: %#v", name, network)
			}
			actualServiceNetworks = append(actualServiceNetworks, value)
		}
		slices.Sort(actualServiceNetworks)
		if name == "apisix" {
			if !slices.Equal(actualServiceNetworks, []string{"control", "edge", "web"}) {
				t.Fatalf("APISIX network boundary=%v", actualServiceNetworks)
			}
		} else if name == "devops-executor-gateway" {
			if !slices.Equal(actualServiceNetworks, []string{"control", "edge"}) {
				t.Fatalf("DevOps executor gateway network boundary=%v", actualServiceNetworks)
			}
		} else if name == "devops-source-fetcher" || name == "devops-source-observer" ||
			name == "devops-check-reporter" {
			if !slices.Equal(actualServiceNetworks, []string{"control", "source"}) {
				t.Fatalf("DevOps source service %q network boundary=%v", name, actualServiceNetworks)
			}
		} else if slices.Contains(actualServiceNetworks, "edge") ||
			slices.Contains(actualServiceNetworks, "source") {
			t.Fatalf("service %q can join an undeclared external network", name)
		}
		if slices.Contains(actualServiceNetworks, "mail-egress") != (name == "iam-notification-dispatcher") {
			t.Fatalf("service %q crosses the SMTP egress boundary", name)
		}
		if slices.Contains(actualServiceNetworks, "management") != (name == "paas-api" || name == "paas-worker") {
			t.Fatalf("service %q crosses the node management boundary", name)
		}
		labels, ok := service["labels"].(map[string]any)
		if !ok || labels["com.xiak.matrix.managed"] != "true" ||
			labels["com.xiak.matrix.installation"] != options.InstallationID ||
			labels["com.xiak.matrix.release"] != manifest.Release.ID ||
			labels["com.xiak.matrix.role"] != name {
			t.Fatalf("service %q ownership labels=%#v", name, service["labels"])
		}
		if component, built := expectedImageComponents[name]; built {
			if labels[release.BuiltImageLabelReleaseBuild] != "true" ||
				labels[release.BuiltImageLabelComponent] != component ||
				labels[release.BuiltImageLabelSourceCommit] != manifest.Release.SourceCommit ||
				labels[release.BuiltImageLabelBuildID] != manifest.Release.BuildID {
				t.Fatalf("service %q signed build labels=%#v", name, labels)
			}
		} else {
			for key := range release.BuiltImageLabels(manifest.Release, "postgres") {
				if _, found := labels[key]; found {
					t.Fatalf("upstream PostgreSQL declares Matrix build label %q", key)
				}
			}
		}
		if binary, expected := expectedEntrypoints[name]; expected {
			entrypoint, ok := service["entrypoint"].([]any)
			if !ok || len(entrypoint) != 1 || entrypoint[0] != binary {
				t.Fatalf("service %q entrypoint=%#v want=%q", name, service["entrypoint"], binary)
			}
		}
		if keys, expected := expectedEnvironmentKeys[name]; expected {
			environment, ok := service["environment"].(map[string]any)
			if !ok {
				t.Fatalf("service %q has no environment", name)
			}
			actualKeys := make([]string, 0, len(environment))
			for key := range environment {
				actualKeys = append(actualKeys, key)
			}
			slices.Sort(actualKeys)
			slices.Sort(keys)
			if !slices.Equal(actualKeys, keys) {
				t.Fatalf("service %q environment keys=%v want=%v", name, actualKeys, keys)
			}
			if name == "iam" || name == "audit" || name == "paas-api" || name == "devops-api" {
				if environment["MATRIX_BROWSER_ORIGIN"] != options.NorthboundOrigin {
					t.Fatalf("service %q lost the browser origin boundary", name)
				}
			}
			if name == "audit" || name == "paas-api" {
				if environment["MATRIX_"+strings.ToUpper(strings.TrimSuffix(name, "-api"))+"_NORTHBOUND_ORIGIN"] != options.NorthboundOrigin {
					t.Fatalf("service %q lost the sealed northbound origin", name)
				}
			}
		}
		switch name {
		case "postgres":
			actual := make([]string, 0)
			for _, value := range service["cap_add"].([]any) {
				actual = append(actual, value.(string))
			}
			expected := []string{
				"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETGID", "CAP_SETUID",
			}
			if !slices.Equal(actual, expected) {
				t.Fatalf("PostgreSQL bootstrap capabilities=%v want=%v", actual, expected)
			}
		case "apisix":
			actual := make([]string, 0)
			for _, value := range service["cap_add"].([]any) {
				actual = append(actual, value.(string))
			}
			expected := []string{"CAP_CHOWN", "CAP_SETGID", "CAP_SETUID"}
			if !slices.Equal(actual, expected) {
				t.Fatalf("APISIX bootstrap capabilities=%v want=%v", actual, expected)
			}
		default:
			if _, found := service["cap_add"]; found {
				t.Fatalf("service %q has unnecessary added capabilities", name)
			}
		}
		if name == "postgres" {
			health, ok := service["healthcheck"].(map[string]any)
			test, testOK := health["test"].([]any)
			arguments := make([]string, 0, len(test))
			for _, raw := range test {
				value, valid := raw.(string)
				if !valid {
					t.Fatalf("PostgreSQL health argument is invalid: %#v", raw)
				}
				arguments = append(arguments, value)
			}
			host := slices.Index(arguments, "-h")
			if !ok || !testOK || len(arguments) < 4 || arguments[0] != "CMD" ||
				arguments[1] != "pg_isready" || host < 2 || host+1 >= len(arguments) ||
				arguments[host+1] != "127.0.0.1" {
				t.Fatalf(
					"PostgreSQL health contract can admit its temporary init server: %#v",
					service["healthcheck"],
				)
			}
		} else {
			health, ok := service["healthcheck"].(map[string]any)
			test, testOK := health["test"].([]any)
			if !ok || !testOK || len(test) != 3 || test[0] != "CMD" ||
				test[1] != "/matrix/bin/matrix-health" ||
				!strings.HasPrefix(test[2].(string), "http://127.0.0.1:") {
				t.Fatalf("service %q health contract=%#v", name, service["healthcheck"])
			}
		}
		tmpfsValues := make([]string, 0)
		for _, value := range service["tmpfs"].([]any) {
			tmpfsValues = append(tmpfsValues, value.(string))
		}
		hasDockerStateTmpfs := slices.Contains(
			tmpfsValues, "/var/lib/docker:rw,noexec,nosuid,size=16m",
		)
		paasImageService := name == "paas-api" || name == "paas-worker" ||
			name == "paas-audit-dispatcher"
		if hasDockerStateTmpfs != paasImageService {
			t.Fatalf("service %q Docker image-volume suppression=%t", name, hasDockerStateTmpfs)
		}
		if (name == "apisix") != slices.Contains(
			tmpfsValues,
			"/usr/local/apisix/logs:rw,nosuid,size=16m,mode=0700,uid=0,gid=0",
		) {
			t.Fatalf("service %q APISIX log runtime boundary=%v", name, tmpfsValues)
		}
		if ports, found := service["ports"].([]any); found {
			portCount += len(ports)
			joinsExternalNetwork := false
			for _, network := range actualServiceNetworks {
				internal, known := expectedNetworks[network]
				joinsExternalNetwork = joinsExternalNetwork || known && !internal
			}
			if !joinsExternalNetwork {
				t.Fatalf(
					"service %q publishes a host port without an external network: %v",
					name, actualServiceNetworks,
				)
			}
			validAPISIX := name == "apisix" && len(ports) == 2 &&
				ports[0] == "127.0.0.1:8080:9080/tcp" &&
				ports[1] == "127.0.0.1:8443:9443/tcp"
			validRunner := name == "devops-executor-gateway" && len(ports) == 1 &&
				ports[0] == "127.0.0.1:8444:8444/tcp"
			if !validAPISIX && !validRunner {
				t.Fatalf("service %q has unexpected northbound ports %#v", name, ports)
			}
		}
		if volumes, found := service["volumes"].([]any); found {
			for _, rawMount := range volumes {
				mount := rawMount.(map[string]any)
				source := mount["source"].(string)
				target := mount["target"].(string)
				if source != "/var/run/docker.sock" &&
					!strings.HasPrefix(source, options.Root+"/") {
					t.Fatalf("service %q mount escapes installation root: %#v", name, mount)
				}
				if strings.Contains(source, "/secrets/") && mount["read_only"] != true {
					t.Fatalf("service %q secret mount is writable: %#v", name, mount)
				}
				if source == path.Join(options.Root, layout.IAMEmailVerificationKeyring) {
					emailKeyringMounts++
					if (name != "iam" && name != "iam-notification-dispatcher") ||
						target != "/run/matrix/iam-email-verification-keyring.json" || mount["read_only"] != true {
						t.Fatalf("email verification keyring crossed its IAM/notification boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.IAMSecurityMailSMTPChannel) {
					securityMailChannelMounts++
					if name != "iam-notification-dispatcher" || target != "/run/matrix/iam-security-mail-smtp-channel.json" || mount["read_only"] != true {
						t.Fatalf("SMTP channel crossed its notification-only boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.IAMNotificationWorker) {
					notificationDSNMounts++
					if name != "iam-notification-dispatcher" || target != "/run/matrix/iam-notification-worker-dsn" || mount["read_only"] != true {
						t.Fatalf("notification database identity crossed its worker boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.IAMAccessAnalysisWorker) {
					accessAnalysisDSNMounts++
					if name != "iam-access-analysis-worker" || target != "/run/matrix/iam-access-analysis-worker-dsn" || mount["read_only"] != true {
						t.Fatalf("access analysis database identity crossed its worker boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.PaaSCursorKey) {
					paasCursorKeyMounts++
					if name != "paas-api" || target != "/run/matrix/paas-cursor-key" || mount["read_only"] != true {
						t.Fatalf("PaaS cursor key crossed its API-only boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.AuditEdgeAssertion) {
					auditEdgeAssertionMounts++
					if (name != "audit" && name != "apisix") ||
						target != "/run/matrix/audit-edge-assertion" || mount["read_only"] != true {
						t.Fatalf("Audit edge assertion crossed its edge/Audit boundary: %#v", mount)
					}
				}
				if source == path.Join(options.Root, layout.PaaSEdgeAssertion) {
					paasEdgeAssertionMounts++
					if (name != "paas-api" && name != "apisix") ||
						target != "/run/matrix/paas-edge-assertion" || mount["read_only"] != true {
						t.Fatalf("PaaS edge assertion crossed its edge/PaaS boundary: %#v", mount)
					}
				}
				if name == "paas-worker" && source == options.Root+"/runtime/executor" {
					foundExecutorRoot = target == source
				}
				if name == "paas-worker" && source == "/var/run/docker.sock" {
					foundDockerSocket = target == source
				}
				if name == "postgres" && source == options.Root+"/data/postgres" {
					foundPostgresData = target == "/var/lib/postgresql" && mount["read_only"] != true
				}
				if name == "devops-api" && source == options.Root+"/secrets/devops/source-webhooks" {
					foundDevOpsSourceSecrets = target == "/run/matrix/devops-source-secrets" && mount["read_only"] == true
				}
			}
			if name == "apisix" {
				expected := map[string]struct {
					source   string
					readOnly bool
				}{
					"/usr/local/apisix/conf/config.yaml": {
						path.Join(options.Root, layout.APISIXConfig), true,
					},
					"/usr/local/apisix/conf/apisix.yaml": {
						path.Join(options.Root, layout.APISIXRoutes), true,
					},
					"/usr/local/apisix/conf/apisix.uid": {
						path.Join(options.Root, layout.APISIXUID), true,
					},
					"/usr/local/apisix/conf/nginx.conf": {
						path.Join(options.Root, layout.APISIXNginx), false,
					},
					"/run/matrix/audit-edge-assertion": {
						path.Join(options.Root, layout.AuditEdgeAssertion), true,
					},
					"/run/matrix/paas-edge-assertion": {
						path.Join(options.Root, layout.PaaSEdgeAssertion), true,
					},
					NodeEnrollmentIngressCertificateTarget: {
						path.Join(options.Root, layout.EnrollmentIngressCertificate), true,
					},
					NodeEnrollmentIngressPrivateKeyTarget: {
						path.Join(options.Root, layout.EnrollmentIngressPrivateKey), true,
					},
				}
				if len(volumes) != len(expected) {
					t.Fatalf("APISIX mount count=%d want=%d", len(volumes), len(expected))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					want, found := expected[target]
					readOnly, _ := mount["read_only"].(bool)
					if !found || mount["source"] != want.source || readOnly != want.readOnly {
						t.Fatalf("APISIX mount=%#v", mount)
					}
				}
				foundAPISIXRuntimeBoundary = true
			}
			if name == "devops-source-observer" {
				expected := map[string]string{
					"/run/matrix/devops-source-observer-dsn": options.Root + "/secrets/database/devops-source-observer-dsn",
					"/run/matrix/devops-source-webhooks":     options.Root + "/secrets/devops/source-webhooks",
					"/run/matrix/devops-source-fetch":        options.Root + "/secrets/devops/source-fetch",
					"/run/matrix/devops-source-report":       options.Root + "/secrets/devops/source-report",
					"/run/matrix/devops-source-trust":        options.Root + "/config/devops/source-trust",
				}
				if len(volumes) != len(expected) {
					t.Fatalf("DevOps source observer mount count=%d", len(volumes))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					if expected[target] != mount["source"] || mount["read_only"] != true {
						t.Fatalf("DevOps source observer mount=%#v", mount)
					}
				}
				dependencies := service["depends_on"].(map[string]any)
				if len(dependencies) != 1 || dependencies["postgres"] == nil {
					t.Fatalf("DevOps source observer dependencies=%#v", dependencies)
				}
				foundDevOpsSourceObserverBoundary = true
			}
			if name == "devops-source-fetcher" {
				expected := map[string]struct {
					source   string
					readOnly bool
				}{
					"/run/matrix/devops-source-fetcher-dsn": {
						options.Root + "/secrets/database/devops-source-fetcher-dsn", true,
					},
					"/run/matrix/devops-source-fetch": {
						options.Root + "/secrets/devops/source-fetch", true,
					},
					"/run/matrix/devops-source-trust": {
						options.Root + "/config/devops/source-trust", true,
					},
					"/var/lib/matrix/source-archives": {
						options.Root + "/data/devops/source-archives", false,
					},
				}
				if len(volumes) != len(expected) {
					t.Fatalf("DevOps source fetcher mount count=%d", len(volumes))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					want, found := expected[target]
					readOnly, _ := mount["read_only"].(bool)
					if !found || mount["source"] != want.source || readOnly != want.readOnly {
						t.Fatalf("DevOps source fetcher mount=%#v", mount)
					}
				}
				dependencies := service["depends_on"].(map[string]any)
				if len(dependencies) != 1 || dependencies["postgres"] == nil {
					t.Fatalf("DevOps source fetcher dependencies=%#v", dependencies)
				}
				foundDevOpsSourceFetcherBoundary = true
			}
			if name == "devops-build-worker" {
				expected := map[string]struct {
					source   string
					readOnly bool
				}{
					"/run/matrix/devops-worker-dsn": {
						options.Root + "/secrets/database/devops-worker-dsn", true,
					},
					"/var/lib/matrix/source-archives": {
						options.Root + "/data/devops/source-archives", true,
					},
					"/run/matrix/build-worker.crt": {
						options.Root + "/secrets/devops/executor-pki/build-worker.crt", true,
					},
					"/run/matrix/build-worker.key": {
						options.Root + "/secrets/devops/executor-pki/build-worker.key", true,
					},
					"/run/matrix/executor-server-ca.crt": {
						options.Root + "/secrets/devops/executor-pki/server-ca.crt", true,
					},
				}
				if len(volumes) != len(expected) {
					t.Fatalf("DevOps build worker mount count=%d", len(volumes))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					want, found := expected[target]
					readOnly, _ := mount["read_only"].(bool)
					if !found || mount["source"] != want.source || readOnly != want.readOnly {
						t.Fatalf("DevOps build worker mount=%#v", mount)
					}
				}
				dependencies := service["depends_on"].(map[string]any)
				if len(dependencies) != 2 || dependencies["postgres"] == nil ||
					dependencies["devops-executor-gateway"] == nil {
					t.Fatalf("DevOps build worker dependencies=%#v", dependencies)
				}
				foundDevOpsBuildWorkerBoundary = true
			}
			if name == "devops-check-reporter" {
				expected := map[string]string{
					"/run/matrix/devops-check-reporter-dsn": options.Root + "/secrets/database/devops-check-reporter-dsn",
					"/run/matrix/devops-source-report":      options.Root + "/secrets/devops/source-report",
					"/run/matrix/devops-source-trust":       options.Root + "/config/devops/source-trust",
				}
				if len(volumes) != len(expected) {
					t.Fatalf("DevOps check reporter mount count=%d", len(volumes))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					if expected[target] != mount["source"] || mount["read_only"] != true {
						t.Fatalf("DevOps check reporter mount=%#v", mount)
					}
				}
				dependencies := service["depends_on"].(map[string]any)
				if len(dependencies) != 1 || dependencies["postgres"] == nil {
					t.Fatalf("DevOps check reporter dependencies=%#v", dependencies)
				}
				foundDevOpsCheckReporterBoundary = true
			}
			if name == "devops-executor-gateway" {
				expected := map[string]struct {
					source   string
					readOnly bool
				}{
					"/var/lib/matrix/executor-spool": {
						options.Root + "/data/devops/executor-spool", false,
					},
					"/run/matrix/executor-gateway-server.crt": {
						options.Root + "/secrets/devops/executor-pki/gateway-server.crt", true,
					},
					"/run/matrix/executor-gateway-server.key": {
						options.Root + "/secrets/devops/executor-pki/gateway-server.key", true,
					},
					"/run/matrix/executor-admin-client-ca.crt": {
						options.Root + "/secrets/devops/executor-pki/admin-client-ca.crt", true,
					},
					"/run/matrix/executor-runner-client-ca.crt": {
						options.Root + "/secrets/devops/executor-pki/runner-client-ca.crt", true,
					},
				}
				if len(volumes) != len(expected) {
					t.Fatalf("DevOps executor gateway mount count=%d", len(volumes))
				}
				for _, rawMount := range volumes {
					mount := rawMount.(map[string]any)
					target := mount["target"].(string)
					want, found := expected[target]
					readOnly, _ := mount["read_only"].(bool)
					if !found || mount["source"] != want.source || readOnly != want.readOnly {
						t.Fatalf("DevOps executor gateway mount=%#v", mount)
					}
				}
				if _, found := service["depends_on"]; found {
					t.Fatal("DevOps executor gateway unexpectedly depends on a product service")
				}
				foundDevOpsExecutorGatewayBoundary = true
			}
		}
	}
	if portCount != 3 || !foundExecutorRoot || !foundDockerSocket || !foundPostgresData ||
		!foundAPISIXRuntimeBoundary || !foundDevOpsSourceSecrets ||
		!foundDevOpsSourceFetcherBoundary || !foundDevOpsSourceObserverBoundary ||
		!foundDevOpsBuildWorkerBoundary || !foundDevOpsCheckReporterBoundary ||
		!foundDevOpsExecutorGatewayBoundary {
		t.Fatalf(
			"platform capability closure: ports=%d executor=%t socket=%t postgres-data=%t apisix=%t devops-source-secrets=%t source-fetcher=%t source-observer=%t build-worker=%t check-reporter=%t executor-gateway=%t",
			portCount, foundExecutorRoot, foundDockerSocket, foundPostgresData,
			foundAPISIXRuntimeBoundary, foundDevOpsSourceSecrets,
			foundDevOpsSourceFetcherBoundary, foundDevOpsSourceObserverBoundary,
			foundDevOpsBuildWorkerBoundary, foundDevOpsCheckReporterBoundary,
			foundDevOpsExecutorGatewayBoundary,
		)
	}
	if emailKeyringMounts != 2 || securityMailChannelMounts != 1 || notificationDSNMounts != 1 ||
		accessAnalysisDSNMounts != 1 || paasCursorKeyMounts != 1 ||
		auditEdgeAssertionMounts != 2 || paasEdgeAssertionMounts != 2 {
		t.Fatalf("private mount closure: mail-keyring=%d mail-channel=%d mail-dsn=%d analysis-dsn=%d paas-cursor=%d audit-edge=%d paas-edge=%d",
			emailKeyringMounts, securityMailChannelMounts, notificationDSNMounts,
			accessAnalysisDSNMounts, paasCursorKeyMounts, auditEdgeAssertionMounts, paasEdgeAssertionMounts)
	}
	encoded := string(result.ComposeJSON)
	for _, forbidden := range []string{"latest", "secret-value", "dockerfile", "registry"} {
		if strings.Contains(strings.ToLower(encoded), forbidden) {
			t.Fatalf("compiled topology contains forbidden plaintext/provider input %q", forbidden)
		}
	}
}

func assertGatewayWorkerBoundary(t *testing.T, current release.Manifest, opt Options, previousDigest string) {
	t.Helper()
	next, err := Compile(current, opt)
	if err != nil {
		t.Fatal(err)
	}
	var doc composeDocument
	if err := json.Unmarshal(next.ComposeJSON, &doc); err != nil {
		t.Fatal(err)
	}
	const setting = "APISIX_WORKER_PROCESSES"
	for name, service := range doc.Services {
		n, ok := service.Environment[setting]
		if (name == "apisix") != ok || ok && n != "1" {
			t.Fatalf("unexpected worker count for %s: %q", name, n)
		}
	}
	previous := current
	previous.TopologyDigest = previousDigest
	if _, err := Compile(previous, opt); err == nil || !SupportsFederation(previous) || !SupportsApplicationGateway(previous) {
		t.Fatal("only installed hosts may retain the unbounded federation profile")
	}
	old, err := CompileInstalled(previous, opt)
	if err != nil {
		t.Fatal(err)
	}
	delete(doc.Services["apisix"].Environment, setting)
	var original composeDocument
	if err := json.Unmarshal(old.ComposeJSON, &original); err != nil || !reflect.DeepEqual(doc, original) {
		t.Fatalf("prior gateway or IAM configuration changed: %v", err)
	}
}

func TestOfflineGatewayCountsWorkersWithinItsQuota(t *testing.T) {
	assertGatewayWorkerBoundary(t, topologyManifest(), Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
		Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "https://matrix.example.test:443",
	}, "sha256:e24c95abc5c1b42606b7f0a748e37e7bf3b295190bf5ae0b63bc0eb4e2eff521")
}

func TestControlPlaneStartsWithoutTenantRuntimes(t *testing.T) {
	manifest := topologyManifest()
	manifest.Kind = release.ControlPlaneManifestKind
	manifest.Products = nil
	manifest.Database = release.ControlPlaneDatabaseProfile()
	manifest.TopologyDigest = ControlPlaneContractDigest()
	required := release.RequiredImages(nil)
	manifest.Images = slices.DeleteFunc(manifest.Images, func(image release.Image) bool {
		return !slices.ContainsFunc(required, func(r release.ImageRequirement) bool { return image.Component == r.Component })
	})
	manifest.Files = slices.DeleteFunc(manifest.Files, func(file release.File) bool {
		return slices.Contains(release.RunnerPayloadPaths(), file.Path) ||
			(strings.HasPrefix(file.Path, "images/") && !slices.ContainsFunc(manifest.Images, func(image release.Image) bool { return image.ArchivePath == file.Path }))
	})
	options := Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
		Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "https://matrix.example.test:443",
	}
	result, err := Compile(manifest, options)
	if err != nil {
		t.Fatal(err)
	}
	assertGatewayWorkerBoundary(t, manifest, options, "sha256:ddd8d28f2b1a65015062a9631cb571fd65d0f9e5fc00540c050660e11ee6cc2e")
	installed, err := CompileInstalled(manifest, options)
	if err != nil || !slices.Equal(installed.ComposeJSON, result.ComposeJSON) {
		t.Fatalf("cannot reproduce installed control plane: %v", err)
	}
	var doc composeDocument
	if err := json.Unmarshal(result.ComposeJSON, &doc); err != nil {
		t.Fatal(err)
	}
	for role, process := range doc.Services {
		conf := process.Environment["MATRIX_IAM_FEDERATION_FILE"]
		present := false
		for _, v := range process.Volumes {
			if v.Source == "/srv/matrix/secrets/federation" {
				if role != "iam" || !v.ReadOnly || v.Target+"/providers.json" != conf {
					t.Fatalf("unsafe federation access for %s", role)
				}
				present = true
			}
		}
		if (role == "iam") != present || (conf != "") != present {
			t.Fatalf("wrong registration owner %s", role)
		}
	}
	if doc.Services["platform-api"].Environment["MATRIX_PLATFORM_SERVICE_DIRECTORY"] == "" {
		t.Fatal("missing read-only discovery channel")
	}
	previous := manifest
	previous.TopologyDigest = managedControlDigest
	first, err := CompileInstalled(previous, options)
	if err != nil || !SupportsManagedServices(previous) || SupportsCandidateContract(previous) || strings.Contains(string(first.ComposeJSON), "MATRIX_PLATFORM_APPLICATION_GATEWAY") {
		t.Fatal("installed managed gateway profile changed", err)
	}
	var previousDoc composeDocument
	if json.Unmarshal(first.ComposeJSON, &previousDoc) != nil || previousDoc.Services["iam"].Environment["MATRIX_BROWSER_ORIGIN"] != options.NorthboundOrigin ||
		previousDoc.Services["platform-api"].Environment["MATRIX_PLATFORM_SERVICE_DIRECTORY"] == "" {
		t.Fatal("lost installed identity or discovery")
	}
	for _, id := range []release.ProductID{release.ProductApplicationPaaS, release.ProductDevOps} {
		t.Run(string(id), func(t *testing.T) {
			m := topologyManifest()
			product, _ := release.ServiceProduct(id, m.Release.Version)
			m.Kind, m.Products, m.TopologyDigest, m.MinimumFreeBytes, m.Database = release.ServiceManifestKind, []release.Product{product}, "", 0, release.DatabaseProfile{}
			m.Images = slices.DeleteFunc(m.Images, func(img release.Image) bool {
				return !slices.ContainsFunc(release.ServiceImages(id), func(req release.ImageRequirement) bool { return req.Component == img.Component })
			})
			m.Files = slices.DeleteFunc(m.Files, func(f release.File) bool {
				return !(id == release.ProductDevOps && slices.Contains(release.RunnerPayloadPaths(), f.Path)) && !slices.ContainsFunc(m.Images, func(img release.Image) bool { return img.ArchivePath == f.Path })
			})
			if err := release.ValidateServiceManifest(m); err != nil {
				t.Fatal(err)
			}
			pkg := release.VerifiedBundle{Manifest: m, ManifestSHA256: digest('1')}
			if _, err := CompileApplication(previous, options, pkg, false); err == nil {
				t.Fatal("admitted on incompatible host")
			}
			app, err := CompileApplication(manifest, options, pkg, true)
			if err != nil {
				t.Fatal(err)
			}
			var project composeDocument
			if err := json.Unmarshal(app.ComposeJSON, &project); err != nil {
				t.Fatal(err)
			}
			p, _ := Application(options.InstallationID, id)
			if project.Name != p.ProjectName || !project.Networks["control"].Internal || project.Services[p.Database()].Image == "" ||
				project.Services[p.Component+"-api"].Environment["MATRIX_PRODUCT_SALES_CLOSED"] != "true" {
				t.Fatal("missing application authority or sales fence")
			}
			for role, service := range project.Services {
				if !strings.HasPrefix(role, p.Component+"-") || service.Image == "" || service.Labels[ProductInstallationLabel] != options.InstallationID || service.Labels["com.xiak.matrix.installation"] != "" {
					t.Fatal("foreign or unowned process", role)
				}
				if slices.Contains(service.Networks, "platform") != slices.Contains(p.Clients(), role) {
					t.Fatal("unexpected access to control network", role)
				}
				for _, mount := range service.Volumes {
					if mount.Source != "/var/run/docker.sock" && !strings.HasPrefix(mount.Source, path.Join(options.Root, p.Root)+"/") {
						t.Fatal("application escaped its storage boundary", role, mount.Source)
					}
				}
				for required := range service.DependsOn {
					if _, ok := project.Services[required]; !ok {
						t.Fatal("undeclared dependency", role, required)
					}
				}
			}
		})
	}
	previous.TopologyDigest = staticControlDigest
	prior, err := CompileInstalled(previous, options)
	if err != nil || strings.Contains(string(prior.ComposeJSON), "MATRIX_PLATFORM_SERVICE_DIRECTORY") || SupportsCandidateContract(previous) {
		t.Fatal("predecessor discovery boundary changed", err)
	}
	for _, name := range []string{"platform-api", "postgres", "iam", "audit", "matrix-ui", "apisix"} {
		if doc.Services[name].Image == "" {
			t.Fatalf("required control-plane service %s is absent", name)
		}
	}
	for name, s := range doc.Services {
		if strings.HasPrefix(name, "paas-") || strings.HasPrefix(name, "devops-") {
			t.Fatalf("unselected service %s started", name)
		}
		for dep := range s.DependsOn {
			if _, ok := doc.Services[dep]; !ok {
				t.Fatalf("%s waits for absent service %s", name, dep)
			}
		}
		for _, volume := range s.Volumes {
			if strings.Contains(volume.Target, "paas") || strings.Contains(volume.Target, "docker.sock") {
				t.Fatalf("unexpected product capability on %s", name)
			}
		}
	}
	if len(doc.Services["apisix"].Ports) != 1 ||
		doc.Services["platform-api"].Environment["MATRIX_BROWSER_ORIGIN"] != options.NorthboundOrigin ||
		doc.Services["platform-api"].Environment["MATRIX_PLATFORM_PAAS_ENDPOINT"] != "" ||
		doc.Services["platform-api"].Environment["MATRIX_PLATFORM_DEVOPS_ENDPOINT"] != "" {
		t.Fatal("control plane exposed a product endpoint")
	}
	manifest.TopologyDigest = ContractDigest()
	if _, err := Compile(manifest, options); err == nil || ValidateInstalledContract(manifest) == nil {
		t.Fatal("control plane trusted a combined release topology")
	}
}

func TestCompileOmitsUnselectedDevOpsProduct(t *testing.T) {
	manifest := topologyManifest()
	manifest.Products = manifest.Products[:1]
	manifest.Images = slices.DeleteFunc(manifest.Images, func(image release.Image) bool {
		return image.Component == "devops"
	})
	manifest.Files = slices.DeleteFunc(manifest.Files, func(file release.File) bool {
		return file.Path == "images/devops.tar" || slices.Contains(release.RunnerPayloadPaths(), file.Path)
	})
	result, err := Compile(manifest, Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
		Listener: "127.0.0.1", Port: 8080,
		NorthboundOrigin: "http://matrix.example.test:8080",
	})
	if err != nil {
		t.Fatalf("compile PaaS-only topology: %v", err)
	}
	var document composeDocument
	if err := json.Unmarshal(result.ComposeJSON, &document); err != nil {
		t.Fatalf("decode PaaS-only topology: %v", err)
	}
	if _, found := document.Services["devops-api"]; found {
		t.Fatal("PaaS-only topology contains DevOps API")
	}
	if _, found := document.Services["devops-audit-dispatcher"]; found {
		t.Fatal("PaaS-only topology contains DevOps Audit dispatcher")
	}
	if _, found := document.Services["devops-build-worker"]; found {
		t.Fatal("PaaS-only topology contains DevOps build worker")
	}
	if _, found := document.Services["devops-check-reporter"]; found {
		t.Fatal("PaaS-only topology contains DevOps check reporter")
	}
	if _, found := document.Services["devops-executor-gateway"]; found {
		t.Fatal("PaaS-only topology contains DevOps executor gateway")
	}
	if _, found := document.Services["devops-source-fetcher"]; found {
		t.Fatal("PaaS-only topology contains DevOps source fetcher")
	}
	if _, found := document.Services["devops-source-observer"]; found {
		t.Fatal("PaaS-only topology contains DevOps source observer")
	}
	if _, found := document.Networks["source"]; found {
		t.Fatal("PaaS-only topology contains DevOps provider-egress network")
	}
	platform := document.Services["platform-api"]
	if _, found := platform.Environment["MATRIX_PLATFORM_DEVOPS_ENDPOINT"]; found {
		t.Fatal("PaaS-only product discovery can probe an undeclared DevOps endpoint")
	}
	if _, found := document.Services["apisix"].DependsOn["devops-api"]; found {
		t.Fatal("PaaS-only gateway depends on unselected DevOps")
	}
	if _, err := Compile(manifest, Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
		Listener: "127.0.0.1", Port: devOpsExecutorRunnerPort,
		NorthboundOrigin: "http://matrix.example.test:8444",
	}); err != nil {
		t.Fatalf("PaaS-only topology unnecessarily reserved the DevOps runner port: %v", err)
	}
}

func TestCompileRejectsUntrustedTopologyInputs(t *testing.T) {
	valid := Options{
		InstallationID: "mxi-" + strings.Repeat("a", 32),
		Root:           "/srv/matrix", Listener: "0.0.0.0", Port: 9080,
		NorthboundOrigin: "http://matrix.example.test:9080",
	}
	tests := map[string]func(*Options){
		"relative root": func(value *Options) { value.Root = "srv/matrix" },
		"volume root":   func(value *Options) { value.Root = "/" },
		"root traversal": func(value *Options) {
			value.Root = "/srv/../matrix"
		},
		"Compose interpolation root": func(value *Options) { value.Root = "/srv/$matrix" },
		"listener hostname":          func(value *Options) { value.Listener = "localhost" },
		"listener multicast":         func(value *Options) { value.Listener = "224.0.0.1" },
		"listener port":              func(value *Options) { value.Port = 0 },
		"missing northbound origin":  func(value *Options) { value.NorthboundOrigin = "" },
		"TLS without edge transport": func(value *Options) { value.NorthboundOrigin = "https://matrix.example.test:9080" },
		"origin port mismatch":       func(value *Options) { value.NorthboundOrigin = "http://matrix.example.test:9443" },
		"installation ID": func(value *Options) {
			value.InstallationID = "customer"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			options := valid
			mutate(&options)
			if _, err := Compile(topologyManifest(), options); err == nil {
				t.Fatal("untrusted topology input must fail")
			}
		})
	}
	manifest := topologyManifest()
	manifest.TopologyDigest = digest('0')
	if _, err := Compile(manifest, valid); err == nil {
		t.Fatal("an unrecognized topology contract digest must fail")
	}
}

func TestHTTPSProxyTopologyIsLoopbackAndPreservesPublicIdentity(t *testing.T) {
	for _, origin := range []string{"https://matrix.example.test:443", "https://matrix.example.test:18443"} {
		options := Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix",
			Listener: NorthboundListener(origin), Port: 8080, NorthboundOrigin: origin}
		result, err := Compile(topologyManifest(), options)
		if err != nil {
			t.Fatal(err)
		}
		var document composeDocument
		if err := json.Unmarshal(result.ComposeJSON, &document); err != nil {
			t.Fatal(err)
		}
		for name, service := range document.Services {
			for _, port := range service.Ports {
				if !strings.HasPrefix(port, "127.0.0.1:") {
					t.Fatalf("HTTPS ingress published %s outside loopback", name)
				}
			}
		}
		if document.Services["paas-api"].Environment["MATRIX_PAAS_TERMINAL_COOKIE_SECURE"] != "true" ||
			document.Services["paas-api"].Environment["MATRIX_PAAS_NORTHBOUND_ORIGIN"] != origin ||
			document.Services["audit"].Environment["MATRIX_AUDIT_NORTHBOUND_ORIGIN"] != origin {
			t.Fatal("HTTPS public identity or cookie protection was lost")
		}
		options.Listener = "0.0.0.0"
		if _, err := Compile(topologyManifest(), options); err == nil {
			t.Fatal("HTTPS proxy origin exposed publicly")
		}
	}
}

func TestCanonicalNorthboundOriginPreservesOnlySupportedURLs(t *testing.T) {
	for raw, want := range map[string]string{
		"https://matrix.example.test":       "https://matrix.example.test:443",
		"https://matrix.example.test:443":   "https://matrix.example.test:443",
		"https://matrix.example.test:18443": "https://matrix.example.test:18443",
		"http://matrix.example.test:8080":   "http://matrix.example.test:8080",
	} {
		got, err := CanonicalNorthboundOrigin(raw, 8080)
		if err != nil || got != want {
			t.Fatalf("origin %q => %q / %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"https://:443", "http://:8080",
		"https://matrix.example.test/", "https://matrix.example.test?", "https://matrix.example.test#",
		"https://user:secret@matrix.example.test", "https://matrix.example.test:",
		"https://matrix.example.test:0", "https://matrix.example.test:65536", "https://matrix.example.test:0443",
		"https://MATRIX.example.test", "http://matrix.example.test", "http://matrix.example.test:443",
	} {
		if _, err := CanonicalNorthboundOrigin(raw, 8080); err == nil {
			t.Fatalf("invalid origin admitted: %q", raw)
		}
	}
}

func TestOptionsCannotCarryProviderNativeTopology(t *testing.T) {
	typeOfOptions := reflect.TypeFor[Options]()
	want := []string{"InstallationID", "Root", "Listener", "Port", "NorthboundOrigin"}
	got := make([]string, 0, typeOfOptions.NumField())
	for index := 0; index < typeOfOptions.NumField(); index++ {
		got = append(got, typeOfOptions.Field(index).Name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("topology input capability surface = %v, want %v", got, want)
	}
}

func TestInstalledBrowserTransportPredecessorKeepsItsExactTopology(t *testing.T) {
	if actual := contractDescriptionDigest(bearerOnlyContractDescription()); actual != bearerOnlyContractDigest {
		t.Fatalf("accepted predecessor digest = %s", actual)
	}
	manifest := topologyManifest()
	manifest.TopologyDigest = bearerOnlyContractDigest
	options := Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
	if _, err := Compile(manifest, options); err == nil {
		t.Fatal("installed predecessor admitted as a new release")
	}
	result, err := CompileInstalled(manifest, options)
	if err != nil {
		t.Fatal(err)
	}
	var document composeDocument
	if json.Unmarshal(result.ComposeJSON, &document) != nil {
		t.Fatal("invalid predecessor topology")
	}
	for _, name := range []string{"iam", "audit", "paas-api", "devops-api"} {
		if _, found := document.Services[name].Environment["MATRIX_BROWSER_ORIGIN"]; found {
			t.Fatal("invented browser transport for old image")
		}
	}
}

func topologyManifest() release.Manifest {
	commit := strings.Repeat("a", 40)
	files := []release.File{{
		Path: "bin/mx", MediaType: "application/vnd.matrix.executable",
		Size: 1024, SHA256: digest('1'), Executable: true,
	}, {
		Path:      release.IAMProductAuthorizationPath,
		MediaType: release.IAMProductAuthorizationMediaType,
		Size:      1024, SHA256: digest('9'),
	}}
	products := []release.Product{
		release.ApplicationPaaSProduct("v0.1.0"),
		release.DevOpsProduct("v0.1.0"),
	}
	required := release.RequiredImages(products)
	images := make([]release.Image, 0, len(required))
	runnerDigests := "cdef"
	for index, runnerPath := range release.RunnerPayloadPaths() {
		file := release.File{
			Path: runnerPath, MediaType: "application/vnd.docker.image.archive",
			Size: 1024, SHA256: digest(runnerDigests[index]),
		}
		switch runnerPath {
		case release.RunnerBinaryPath:
			file.MediaType = "application/vnd.matrix.executable"
			file.Executable = true
		case release.RunnerGVisorArchivePath:
			file.MediaType = "application/vnd.matrix.gvisor.tar+zstd"
		case release.RunnerGVisorChecksumPath:
			file.MediaType = "text/plain"
		}
		files = append(files, file)
	}
	fileDigests := "02345678abcdef9"
	imageDigests := "456789abcdef0123"
	sourceDigests := "f0123456789abcde"
	for index, requirement := range required {
		archive := "images/" + requirement.Component + ".tar"
		sourceDigest := digest(sourceDigests[index])
		files = append(files, release.File{
			Path: archive, MediaType: "application/vnd.docker.image.archive",
			Size: 1024 + uint64(index), SHA256: digest(fileDigests[index]),
		})
		images = append(images, release.Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID: digest(imageDigests[index]), SourceDigest: sourceDigest,
			LocalReference: release.LocalImageReference(requirement.Component, sourceDigest),
			OS:             "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right release.File) int {
		return strings.Compare(left.Path, right.Path)
	})
	return release.Manifest{
		APIVersion: release.ManifestAPIVersion, Kind: release.ManifestKind,
		Release: release.ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0", SourceCommit: commit,
			BuildID: "build-gate-a", CreatedAt: time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC),
		},
		Signer: release.Signer{KeyID: "xiak-release-2026", Algorithm: release.SignatureAlgorithm},
		Host: release.HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: "29.0.0",
			MinimumCompose: "2.40.0", CommandContract: "v1",
		},
		MinimumFreeBytes: 1 << 30,
		Database:         release.CurrentDatabaseProfile(),
		Products:         products,
		TopologyDigest:   ContractDigest(), Files: files, Images: images,
	}
}

func legacyTopologyManifest() release.Manifest {
	commit := "c88a84f379afcf94431e2aca7332fe6ec3136dc7"
	requirements := []release.ImageRequirement{
		{Component: "apisix", Purpose: release.ImagePlatform, HealthContract: "northbound-ready-v1"},
		{Component: "audit", Purpose: release.ImagePlatform, HealthContract: "audit-ready-deduplicate-v1"},
		{Component: "iam", Purpose: release.ImagePlatform, HealthContract: "iam-ready-authorize-v1"},
		{Component: "paas", Purpose: release.ImagePlatform, HealthContract: "paas-ready-worker-compose-v1"},
		{Component: "paas-ui", Purpose: release.ImagePlatform, HealthContract: "paas-ui-ready-v1"},
		{Component: "postgres", Purpose: release.ImagePlatform, HealthContract: "postgres-ready-schema-v1"},
		{Component: "verification", Purpose: release.ImageWorkload, HealthContract: "application-probe-v1"},
	}
	files := []release.File{{
		Path: "bin/mx", MediaType: "application/vnd.matrix.executable",
		Size: 1024, SHA256: digestValue('1'), Executable: true,
	}}
	images := make([]release.Image, 0, len(requirements))
	fileDigests := "2345678"
	imageDigests := "89abcde"
	sourceDigests := "ef01234"
	for index, requirement := range requirements {
		archive := "images/" + requirement.Component + ".tar"
		files = append(files, release.File{
			Path: archive, MediaType: "application/vnd.docker.image.archive",
			Size: 1024 + uint64(index), SHA256: digestValue(fileDigests[index]),
		})
		images = append(images, release.Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID: digestValue(imageDigests[index]), SourceDigest: digestValue(sourceDigests[index]),
			OS: "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right release.File) int {
		return strings.Compare(left.Path, right.Path)
	})
	return release.Manifest{
		APIVersion: release.LegacyManifestAPIVersion, Kind: release.ManifestKind,
		Release: release.ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0", SourceCommit: commit,
			BuildID: "build-gate-a", CreatedAt: time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC),
		},
		Signer: release.Signer{KeyID: "xiak-release-2026", Algorithm: release.SignatureAlgorithm},
		Host: release.HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: "27.5.1",
			MinimumCompose: "2.33.0", CommandContract: "v1",
		},
		MinimumFreeBytes: 4 * 1024 * 1024 * 1024,
		Database: release.DatabaseProfile{
			SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one",
		},
		Products: nil, TopologyDigest: legacyProductlessContractDigest,
		Files: files, Images: images,
	}
}

func digestValue(value byte) string {
	return "sha256:" + strings.Repeat(string(value), 64)
}

func digest(value byte) string {
	return "sha256:" + strings.Repeat(string(value), 64)
}

// Reconstruct the installed manifest inventory, not a new candidate with a forged digest.
func fourProductTopologyManifest(manifest release.Manifest) release.Manifest {
	manifest.TopologyDigest = fourManagedProductsContractDigest
	for index := range manifest.Products {
		if manifest.Products[index].ID == release.ProductApplicationPaaS {
			manifest.Products[index].RequiredComponents = []string{"elasticsearch", "mysql", "paas", "rabbitmq"}
		}
	}
	manifest.Images = slices.DeleteFunc(manifest.Images, func(image release.Image) bool {
		return image.Component == "logstash" || image.Component == "kibana" || image.Component == "redis"
	})
	manifest.Files = slices.DeleteFunc(manifest.Files, func(file release.File) bool {
		return file.Path == "images/logstash.tar" || file.Path == "images/kibana.tar" || file.Path == "images/redis.tar"
	})
	return manifest
}

func TestInstalledFourProductTopologyRemainsExactAndCannotBeANewCandidate(t *testing.T) {
	manifest := fourProductTopologyManifest(topologyManifest())
	options := Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
	if _, err := Compile(manifest, options); err == nil {
		t.Fatal("installed predecessor accepted as candidate")
	}
	result, err := CompileInstalled(manifest, options)
	if err != nil {
		t.Fatal(err)
	}
	var document composeDocument
	if json.Unmarshal(result.ComposeJSON, &document) != nil {
		t.Fatal("invalid installed topology")
	}
	env := document.Services["paas-worker"].Environment
	if env[mysqlEndpointImagesEnvironment] == "" || env[productEndpointImagesEnvironment] != "" || env[logstashImagesEnvironment] != "" {
		t.Fatal("installed worker inputs were changed")
	}
	manifest.TopologyDigest = ContractDigest()
	if _, err := CompileInstalled(manifest, options); err == nil {
		t.Fatal("mixed predecessor inventory and current topology accepted")
	}
}

func TestInstalledExpandedProductTopologyRetainsExactWorkerInputs(t *testing.T) {
	for _, count := range []int{5, 6} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			manifest := topologyManifest()
			manifest.Database = release.DatabaseProfile{Compatibility: "identical-authority-profile", Authorities: release.AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 8}, ContractRevision: 40}
			manifest.TopologyDigest = fiveManagedProductsContractDigest
			for i := range manifest.Products {
				if manifest.Products[i].ID == release.ProductApplicationPaaS {
					manifest.Products[i].RequiredComponents = []string{"elasticsearch", "logstash", "mysql", "paas", "rabbitmq"}
				}
			}
			if count == 6 {
				manifest.Database = release.CurrentDatabaseProfile()
				manifest.TopologyDigest = sixManagedProductsContractDigest
				for i := range manifest.Products {
					if manifest.Products[i].ID == release.ProductApplicationPaaS {
						manifest.Products[i].RequiredComponents = []string{"elasticsearch", "kibana", "logstash", "mysql", "paas", "rabbitmq"}
					}
				}
			}
			manifest.Images = slices.DeleteFunc(manifest.Images, func(image release.Image) bool {
				return image.Component == "redis" || count == 5 && image.Component == "kibana"
			})
			manifest.Files = slices.DeleteFunc(manifest.Files, func(file release.File) bool {
				return file.Path == "images/redis.tar" || count == 5 && file.Path == "images/kibana.tar"
			})
			options := Options{InstallationID: "mxi-" + strings.Repeat("a", 32), Root: "/srv/matrix", Listener: "127.0.0.1", Port: 8080, NorthboundOrigin: "http://matrix.example.test:8080"}
			if _, err := Compile(manifest, options); err == nil {
				t.Fatal("installed predecessor became a new candidate")
			}
			result, err := CompileInstalled(manifest, options)
			if err != nil {
				t.Fatal(err)
			}
			var document composeDocument
			if json.Unmarshal(result.ComposeJSON, &document) != nil {
				t.Fatal("invalid installed topology")
			}
			env := document.Services["paas-worker"].Environment
			if env[productEndpointImagesEnvironment] == "" || env[logstashImagesEnvironment] == "" || (env[kibanaImagesEnvironment] != "") != (count == 6) || env[redisImagesEnvironment] != "" {
				t.Fatal("accepted predecessor worker inputs changed")
			}
			manifest.TopologyDigest = ContractDigest()
			if _, err := CompileInstalled(manifest, options); err == nil {
				t.Fatal("mixed old product inventory and new topology admitted")
			}
		})
	}
}
