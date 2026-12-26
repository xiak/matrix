// Package localkeycloak provisions a private identity server. A signed engine
// image does not implicitly grant trust in any tenant of MATRIX IAM.
package localkeycloak

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
)

const Version = "26.8.4"

type Config struct {
	Root, ImageID, EndpointImageID, StoreImageID string
	Runtime                                      compose.Runtime
}

func New(c Config) (adapter.Provisioner, error) {
	pinned := regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	if !pinned.MatchString(c.EndpointImageID) || !pinned.MatchString(c.StoreImageID) || c.StoreImageID == c.ImageID || c.EndpointImageID == c.StoreImageID || c.EndpointImageID == c.ImageID {
		return nil, errors.New("Keycloak requires separate pinned endpoint, store and engine images")
	}
	return localcontainer.New(localcontainer.Config{
		Root: c.Root, ImageID: c.ImageID, Runtime: c.Runtime, ServiceName: "keycloak", EndpointServiceName: "keycloak-endpoint", DependencyServiceName: "keycloak-db", CleanupImageID: c.StoreImageID,
		CredentialFiles:   []localcontainer.CredentialFile{{Name: "bootstrap-password", Mode: 0640}, {Name: "store-password", Mode: 0640}, {Name: "database-password", Mode: 0640}},
		DataDirectoryMode: os.ModeSticky | 0777,
		ValidateRequest: func(r adapter.ProvisionRequest) error {
			q := r.QuotaShape
			if q.ID != "keycloak-small" || q.CPUMillicores != 2000 || q.MemoryMiB != 3072 || q.StorageGiB != 20 {
				return errors.New("invalid Keycloak quota")
			}
			return profile(r.OfferingID, r.EngineVersion, r.RegionID)
		},
		ValidateDeletion: func(r adapter.DeprovisionRequest) error { return profile(r.OfferingID, r.EngineVersion, r.RegionID) },
		CompileDocument: func(i localcontainer.DocumentInput) ([]byte, error) {
			return compile(i, c.EndpointImageID, c.StoreImageID)
		},
		Endpoint: func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d", port) },
	})
}

func profile(id, version, region string) error {
	if id != managed.KeycloakOfferingID || version != Version || region != "local-primary" {
		return errors.New("invalid Keycloak profile")
	}
	return nil
}

// Only the database container can read the superuser credential. The application
// owns its database but has no cluster privileges. Never interpolate credentials
// into the Compose document, the Docker environment or process arguments.
const initialize = `set -eu
export APP_PASSWORD="$(cat /run/matrix/database-password)"
psql --no-psqlrc --username postgres --dbname postgres --set ON_ERROR_STOP=1 <<'EOSQL'
\getenv app_password APP_PASSWORD
CREATE ROLE keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
CREATE DATABASE keycloak OWNER keycloak;
EOSQL
unset APP_PASSWORD
`

// Bootstrap is consumed by Keycloak only on creation of the master realm.
const start = `set -eu
export KC_DB_PASSWORD="$$(< /run/matrix/database-password)"
export KC_BOOTSTRAP_ADMIN_PASSWORD="$$(< /run/matrix/bootstrap-password)"
exec /opt/keycloak/bin/kc.sh start`

const ready = `exec 3<>/dev/tcp/127.0.0.1/9000
printf 'GET /health/ready HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
read -r status <&3 && [[ "$$status" == *" 200 "* ]]`

func compile(i localcontainer.DocumentInput, endpoint, store string) ([]byte, error) {
	dir := filepath.Dir(i.DataDirectory)
	if err := localcontainer.BindHTTPSInstallation(i, endpoint, "keycloak-v1:"+store); err != nil {
		return nil, err
	}
	bundle, err := localcontainer.ReadPrivate(filepath.Join(dir, "server.pem"), 0640, 16384)
	if err != nil {
		return nil, err
	}
	defer clear(bundle)
	_, key := pem.Decode(bundle)
	if len(key) == 0 {
		return nil, errors.New("missing Keycloak TLS key")
	}
	if err := localcontainer.WriteImmutable(filepath.Join(dir, "server.key"), key, 0640); err != nil {
		return nil, err
	}
	if err := localcontainer.WriteImmutable(filepath.Join(dir, "database.sh"), []byte(initialize), 0640); err != nil {
		return nil, err
	}
	r := i.Request
	labels := map[string]string{"com.xiak.matrix.managed": "true", "com.xiak.matrix.managedservice.installation": r.InstallationID, "com.xiak.matrix.managedservice.offering": r.OfferingID, "com.xiak.matrix.managedservice.region": r.RegionID}
	mount := func(file, target string) map[string]any {
		return map[string]any{"type": "bind", "source": filepath.Join(dir, file), "target": target, "read_only": true}
	}
	service := func(image, user, mem, cpu string) map[string]any {
		return map[string]any{
			"image": image, "user": user, "group_add": []string{fmt.Sprint(i.CredentialGroupIDs["database-password"])},
			"pull_policy": "never", "restart": "unless-stopped", "networks": []string{"private"}, "cap_drop": []string{"ALL"}, "security_opt": []string{"no-new-privileges:true"},
			"mem_limit": mem, "cpus": cpu, "pids_limit": 384, "labels": labels, "init": true,
		}
	}
	db := service(store, "999:999", "512m", "0.500")
	db["environment"] = map[string]string{"POSTGRES_PASSWORD_FILE": "/run/matrix/store-password", "PGDATA": "/var/lib/postgresql/18/docker", "POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256"}
	db["volumes"] = []map[string]any{{"type": "bind", "source": i.DataDirectory, "target": "/var/lib/postgresql"}, mount("store-password", "/run/matrix/store-password"), mount("database-password", "/run/matrix/database-password"), mount("database.sh", "/docker-entrypoint-initdb.d/10-keycloak.sh")}
	db["read_only"] = true
	db["tmpfs"] = []string{"/tmp:rw,nosuid,nodev,noexec,size=64m", "/var/run/postgresql:rw,nosuid,nodev,noexec,size=8m,uid=999,gid=999"}
	db["healthcheck"] = map[string]any{"test": []string{"CMD", "pg_isready", "-h", "127.0.0.1", "-U", "keycloak", "-d", "keycloak"}, "interval": "2s", "timeout": "3s", "retries": 20}
	kc := service(i.ImageID, "1000:0", "2560m", "1.500")
	kc["entrypoint"] = []string{"/bin/bash", "-ec"}
	kc["command"] = []string{start}
	kc["environment"] = map[string]string{
		"KC_DB": "postgres", "KC_DB_URL": "jdbc:postgresql://keycloak-db:5432/keycloak", "KC_DB_USERNAME": "keycloak",
		"KC_HOSTNAME": fmt.Sprintf("https://127.0.0.1:%d", i.PublishedPort), "KC_BOOTSTRAP_ADMIN_USERNAME": "matrix_bootstrap",
		"KC_HEALTH_ENABLED": "true", "KC_HTTP_MANAGEMENT_SCHEME": "http", "KC_HTTPS_CERTIFICATE_FILE": "/run/matrix/server.crt", "KC_HTTPS_CERTIFICATE_KEY_FILE": "/run/matrix/server.key", "KC_CACHE": "local", "KC_HTTP_ENABLED": "false",
	}
	kc["volumes"] = []map[string]any{mount("bootstrap-password", "/run/matrix/bootstrap-password"), mount("database-password", "/run/matrix/database-password"), mount("server.crt", "/run/matrix/server.crt"), mount("server.key", "/run/matrix/server.key")}
	kc["depends_on"] = map[string]any{"keycloak-db": map[string]string{"condition": "service_healthy"}}
	kc["healthcheck"] = map[string]any{"test": []string{"CMD", "/bin/bash", "-ec", ready}, "interval": "2s", "timeout": "4s", "start_period": "15s", "retries": 42}
	return json.Marshal(map[string]any{"name": i.ProjectName, "networks": localcontainer.PrivateNetworks(), "services": map[string]any{"keycloak": kc, "keycloak-db": db, "keycloak-endpoint": localcontainer.EndpointService(endpoint, i.PublishedPort, "keycloak", 8443, labels)}})
}
