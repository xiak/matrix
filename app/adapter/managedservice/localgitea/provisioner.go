// Package localgitea owns the rootless, private HTTPS code hosting profile.
package localgitea

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

const Version = "1.27.3"

type Config struct {
	Root, ImageID, EndpointImageID string
	Runtime                        compose.Runtime
}

func New(config Config) (adapter.Provisioner, error) {
	if !regexp.MustCompile("^sha256:[0-9a-f]{64}$").MatchString(config.EndpointImageID) {
		return nil, errors.New("Gitea requires a pinned endpoint")
	}
	return localcontainer.New(localcontainer.Config{
		Root: config.Root, ImageID: config.ImageID, Runtime: config.Runtime, ServiceName: "gitea", EndpointServiceName: "gitea-endpoint",
		CredentialFiles: []localcontainer.CredentialFile{
			{Name: "gitea-jwt", Mode: 0o600},
			{Name: "gitea-admin", Mode: 0o640}, {Name: "gitea-password", Mode: 0o640},
			{Name: "gitea-secret", Mode: 0o600}, {Name: "gitea-internal", Mode: 0o600}},
		DataDirectoryMode: os.ModeSticky | 0o777,
		ValidateRequest: func(r adapter.ProvisionRequest) error {
			q := r.QuotaShape
			if q.ID != "gitea-small" || q.CPUMillicores != 1000 || q.MemoryMiB != 1024 || q.StorageGiB != 10 {
				return errors.New("invalid Gitea quota")
			}
			return profile(r.OfferingID, r.EngineVersion, r.RegionID)
		},
		ValidateDeletion: func(r adapter.DeprovisionRequest) error { return profile(r.OfferingID, r.EngineVersion, r.RegionID) },
		CompileDocument:  func(i localcontainer.DocumentInput) ([]byte, error) { return compile(i, config.EndpointImageID) },
		Endpoint:         func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d", port) },
	})
}

func profile(id, version, region string) error {
	if id != managed.GiteaOfferingID || version != Version || region != "local-primary" {
		return errors.New("invalid Gitea profile")
	}
	return nil
}

// Bootstrap is completed before serving any requests. Once the marker is
// durable, restarting must never recreate an account deleted by the owner.
const start = `set -eu
umask 077
mkdir -p /var/lib/gitea/git /var/lib/gitea/custom /tmp/gitea
if [ ! -e /var/lib/gitea/.initialized ]; then
  gitea migrate
  gitea admin user list > /tmp/users
  if ! grep -Eq '^[0-9]+[[:space:]]+matrix_operator[[:space:]]' /tmp/users; then
    gitea admin user create --username matrix_operator --admin --email operator@matrix.invalid --password "$$(cat /run/matrix/admin)" --must-change-password=false >/dev/null
  fi
  if ! grep -Eq '^[0-9]+[[:space:]]+matrix_owner[[:space:]]' /tmp/users; then
    gitea admin user create --username matrix_owner --email owner@matrix.invalid --password "$$(cat /run/matrix/password)" --must-change-password=false >/dev/null
  fi
  touch /var/lib/gitea/.initialized
fi
# Keep the durable installation configuration immutable. A private hook
# receiver can be attached to this instance by its operator. Other product
# networks and generic private/loopback destinations are never allowlisted.
sed '/^\[security\]/a ALLOWED_HOST_LIST = matrix-events' /etc/gitea/app.ini > /tmp/gitea/active.ini
exec gitea web --config /tmp/gitea/active.ini`

const ini = `APP_NAME = Matrix Git
RUN_USER = git
RUN_MODE = prod
[database]
DB_TYPE = sqlite3
PATH = /var/lib/gitea/gitea.db
[server]
PROTOCOL = https
ROOT_URL = https://127.0.0.1:%d/
LOCAL_ROOT_URL = https://127.0.0.1:3000/
HTTP_PORT = 3000
CERT_FILE = /run/matrix/server.crt
KEY_FILE = /run/matrix/server.pem
DISABLE_SSH = true
OFFLINE_MODE = true
LFS_START_SERVER = false
[security]
INSTALL_LOCK = true
SECRET_KEY = %s
INTERNAL_TOKEN = %s
DISABLE_GIT_HOOKS = true
[service]
DISABLE_REGISTRATION = true
REQUIRE_SIGNIN_VIEW = true
[repository]
FORCE_PRIVATE = true
DISABLE_MIGRATIONS = true
DISABLE_HTTP_GIT = false
[actions]
ENABLED = false
[oauth2]
ENABLED = false
JWT_SECRET = %s
[packages]
ENABLED = false
[mirror]
ENABLED = false
[picture]
DISABLE_GRAVATAR = true
[log]
MODE = console
LEVEL = Warn
`

func compile(i localcontainer.DocumentInput, endpoint string) ([]byte, error) {
	dir := filepath.Dir(i.DataDirectory)
	if err := localcontainer.BindHTTPSInstallation(i, endpoint, "private-gitea-v1"); err != nil {
		return nil, err
	}
	secret, err := localcontainer.ReadProtectedSecret(i.CredentialPaths["gitea-secret"])
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	internal, err := localcontainer.ReadProtectedSecret(i.CredentialPaths["gitea-internal"])
	if err != nil {
		return nil, err
	}
	defer clear(internal)
	jwt, err := localcontainer.ReadProtectedSecret(i.CredentialPaths["gitea-jwt"])
	if err != nil {
		return nil, err
	}
	defer clear(jwt)
	// Gitea rewrites app.ini unless the JWT key decodes to exactly 32 bytes.
	key, err := hex.DecodeString(string(jwt))
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid Gitea signing key")
	}
	defer clear(key)
	cfg := fmt.Appendf(nil, ini, i.PublishedPort, secret, internal, base64.RawURLEncoding.EncodeToString(key))
	defer clear(cfg)
	if err := localcontainer.WriteImmutable(filepath.Join(dir, "app.ini"), cfg, 0o640); err != nil {
		return nil, err
	}
	request := i.Request
	labels := map[string]string{
		"com.xiak.matrix.managed":                     "true",
		"com.xiak.matrix.managedservice.installation": request.InstallationID,
		"com.xiak.matrix.managedservice.offering":     request.OfferingID,
		"com.xiak.matrix.managedservice.region":       request.RegionID,
	}
	mount := func(file, target string) map[string]any {
		return map[string]any{"type": "bind", "source": filepath.Join(dir, file), "target": target, "read_only": true}
	}
	service := map[string]any{
		"image": i.ImageID, "pull_policy": "never", "restart": "unless-stopped", "user": "1000:1000", "group_add": []string{fmt.Sprint(i.CredentialGroupIDs["gitea-password"])},
		"networks": []string{"private"}, "entrypoint": []string{"/bin/sh", "-ec"}, "command": []string{start},
		"init": true, "read_only": true, "cap_drop": []string{"ALL"}, "security_opt": []string{"no-new-privileges:true"},
		"pids_limit": 256, "tmpfs": []string{"/tmp:rw,nosuid,nodev,noexec,size=128m"},
		"mem_limit": fmt.Sprintf("%dm", request.QuotaShape.MemoryMiB), "cpus": localcontainer.FormatCPUs(request.QuotaShape.CPUMillicores),
		"volumes": []map[string]any{
			{"type": "bind", "source": i.DataDirectory, "target": "/var/lib/gitea"},
			mount("app.ini", "/etc/gitea/app.ini"), mount("server.pem", "/run/matrix/server.pem"), mount("server.crt", "/run/matrix/server.crt"),
			mount("gitea-password", "/run/matrix/password"), mount("gitea-admin", "/run/matrix/admin"),
		},
		"healthcheck": map[string]any{"test": []string{"CMD", "curl", "--fail", "--silent", "--cacert", "/run/matrix/server.crt", "https://127.0.0.1:3000/api/healthz"}, "interval": "2s", "timeout": "3s", "retries": 30, "start_period": "4s"},
		"labels":      labels,
	}
	return json.Marshal(map[string]any{"name": i.ProjectName, "networks": localcontainer.PrivateNetworks(), "services": map[string]any{
		"gitea": service, "gitea-endpoint": localcontainer.EndpointService(endpoint, i.PublishedPort, "gitea", 3000, labels),
	}})
}
