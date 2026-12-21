// Package localzot runs the private OCI registry without a CI dependency.
package localzot

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	adapter "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"golang.org/x/crypto/bcrypt"
)

const (
	Version     = "2.1.24"
	Publisher   = "matrix_publisher"
	Reader      = "matrix_reader"
	capacityGiB = 10
)

type Config struct {
	Root, ImageID, EndpointImageID string
	Runtime                        compose.Runtime
}

func New(c Config) (adapter.Provisioner, error) {
	if c.EndpointImageID == "" {
		return nil, errors.New("Zot requires a trusted ingress image")
	}
	return localcontainer.New(localcontainer.Config{
		Root: c.Root, ImageID: c.ImageID, Runtime: c.Runtime, CleanupImageID: c.EndpointImageID, ServiceName: "zot", EndpointServiceName: "zot-endpoint",
		CredentialFiles:   []localcontainer.CredentialFile{{Name: "zot-password", Mode: 0o640}, {Name: "zot-reader", Mode: 0o600}},
		DataDirectoryMode: os.ModeSticky | 0o777,
		ValidateRequest: func(r adapter.ProvisionRequest) error {
			q := r.QuotaShape
			if q.ID != "zot-small" || q.StorageGiB != capacityGiB || q.MemoryMiB != 1024 || q.CPUMillicores != 1000 {
				return errors.New("invalid Zot quota")
			}
			return profile(r.OfferingID, r.EngineVersion, r.RegionID)
		},
		ValidateDeletion: func(r adapter.DeprovisionRequest) error { return profile(r.OfferingID, r.EngineVersion, r.RegionID) },
		CompileDocument:  func(i localcontainer.DocumentInput) ([]byte, error) { return compile(i, c.EndpointImageID) },
		Endpoint:         func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d", port) },
	})
}
func profile(id, version, region string) error {
	if id != managed.ZotOfferingID || version != Version || region != "local-primary" {
		return errors.New("invalid Zot profile")
	}
	return nil
}

const settings = `{
 "storage":{"rootDirectory":"/store","gc":false,"dedupe":false},
 "http":{"address":"0.0.0.0","port":"5000",
 "auth":{"htpasswd":{"path":"/run/matrix/htpasswd"}},
 "accessControl":{"disableAnonymousCatalog":true,"repositories":{"team/**":{"policies":[
 {"users":["matrix_publisher"],"actions":["read","create","update"]},
 {"users":["matrix_reader"],"actions":["read"]}]}}}},
 "log":{"level":"warn"}
}`

// Only password verifiers enter the registry. Reuse and verify the exact
// existing file on retry instead of regenerating salted values.
func prepareAccess(i localcontainer.DocumentInput, dir string) error {
	file := filepath.Join(dir, "htpasswd")
	saved, err := localcontainer.ReadPrivate(file, 0o640, 512)
	create := errors.Is(err, os.ErrNotExist)
	if err != nil && !create {
		return err
	}
	lines := bytes.Split(saved, []byte("\n"))
	if !create && (len(lines) != 3 || len(lines[2]) != 0) {
		return errors.New("invalid registry credential file")
	}
	var spec bytes.Buffer
	for n, role := range []struct{ name, file string }{{Publisher, "zot-password"}, {Reader, "zot-reader"}} {
		secret, err := localcontainer.ReadProtectedSecret(i.CredentialPaths[role.file])
		if err != nil {
			return err
		}
		defer clear(secret)
		if create {
			hash, err := bcrypt.GenerateFromPassword(secret, bcrypt.DefaultCost)
			if err != nil {
				return errors.New("cannot prepare registry credential")
			}
			fmt.Fprintf(&spec, "%s:%s\n", role.name, hash)
		} else {
			user, hash, ok := bytes.Cut(lines[n], []byte(":"))
			if !ok || string(user) != role.name || bcrypt.CompareHashAndPassword(hash, secret) != nil {
				return errors.New("registry credential changed")
			}
		}
	}
	if create {
		return localcontainer.WriteImmutable(file, spec.Bytes(), 0o640)
	}
	return nil
}

func compile(i localcontainer.DocumentInput, endpointImage string) ([]byte, error) {
	if err := localcontainer.BindHTTPSInstallation(i, endpointImage, "private-oci-v1"); err != nil {
		return nil, err
	}
	dir := filepath.Dir(i.DataDirectory)
	if err := prepareAccess(i, dir); err != nil {
		return nil, err
	}
	if err := localcontainer.WriteImmutable(filepath.Join(dir, "registry.json"), []byte(settings), 0o640); err != nil {
		return nil, err
	}
	labels := map[string]string{
		"com.xiak.matrix.managed":                     "true",
		"com.xiak.matrix.managedservice.installation": i.Request.InstallationID,
		"com.xiak.matrix.managedservice.offering":     i.Request.OfferingID,
		"com.xiak.matrix.managedservice.region":       i.Request.RegionID,
	}
	mount := func(file, target string) map[string]any {
		return map[string]any{"type": "bind", "source": filepath.Join(dir, file), "target": target, "read_only": true}
	}
	group := []string{fmt.Sprint(i.CredentialGroupIDs["zot-password"])}
	endpoint := localcontainer.EndpointService(endpointImage, i.PublishedPort, "zot", 5000, labels)
	endpoint["group_add"] = group
	endpoint["command"] = []string{"--zot"}
	endpoint["volumes"] = []map[string]any{mount("server.pem", "/run/matrix/server.pem"), mount("server.crt", "/run/matrix/server.crt"), mount("data", "/store")}
	endpoint["healthcheck"].(map[string]any)["test"] = []string{"CMD", "/matrix/bin/matrix-product-endpoint", "--check-zot"}
	registry := map[string]any{
		"image": i.ImageID, "pull_policy": "never", "restart": "unless-stopped", "user": "65532:65532", "group_add": group,
		"networks": []string{"private"}, "read_only": true, "cap_drop": []string{"ALL"}, "security_opt": []string{"no-new-privileges:true"},
		"command": []string{"serve", "/run/matrix/registry.json"},
		"tmpfs":   []string{"/tmp:rw,noexec,nosuid,nodev,size=32m"}, "pids_limit": 128,
		"mem_limit": fmt.Sprintf("%dm", i.Request.QuotaShape.MemoryMiB), "cpus": localcontainer.FormatCPUs(i.Request.QuotaShape.CPUMillicores),
		"volumes": []map[string]any{{"type": "bind", "source": i.DataDirectory, "target": "/store"}, mount("registry.json", "/run/matrix/registry.json"), mount("htpasswd", "/run/matrix/htpasswd")},
		"labels":  labels, "healthcheck": map[string]any{"test": strings.Fields("CMD /usr/local/bin/zot-linux-amd64 healthcheck --url http://127.0.0.1:5000/readyz"), "interval": "2s", "timeout": "4s", "retries": 30, "start_period": "3s"},
	}
	return json.Marshal(map[string]any{"name": i.ProjectName, "networks": localcontainer.PrivateNetworks(), "services": map[string]any{"zot": registry, "zot-endpoint": endpoint}})
}
