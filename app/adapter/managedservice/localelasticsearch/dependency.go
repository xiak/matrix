package localelasticsearch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strconv"

	adapterv1 "github.com/xiak/matrix/api/adapter/managedservice/v1"
	managedv1 "github.com/xiak/matrix/api/managedservice/v1"
	compose "github.com/xiak/matrix/app/adapter/apphosting/compose"
	localcontainer "github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
)

var errDependency = errors.New("Elasticsearch dependency is unavailable")
var imageIdentity = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

// Target retains the observed backend identity for a single provisioning operation.
// A product never receives the administrator password.
type Target struct {
	Directory   string
	containerID string
	password    []byte
	http        compose.ContainerHTTP
}

func (t Target) Close() { clear(t.password) }

// Resolve verifies protected state, both running containers and their ownership.
func Resolve(ctx context.Context, runtime compose.Runtime, root, image, tenant string, dependency *adapterv1.ElasticsearchDependency) (Target, error) {
	empty := Target{}
	protocol, ok := runtime.(compose.ContainerHTTP)
	if !ok || !imageIdentity.MatchString(image) || !filepath.IsAbs(root) || filepath.Base(root) != "managed-elasticsearch" || localcontainer.ProtectedDirectory(filepath.Dir(root)) != nil || dependency == nil || localcontainer.ProtectedDirectory(root) != nil {
		return empty, errDependency
	}
	projectName := localcontainer.ProjectName(tenant, dependency.InstallationID)
	directory := filepath.Join(root, projectName)
	if localcontainer.ProtectedDirectory(directory) != nil {
		return empty, errDependency
	}
	content, err := localcontainer.ReadPrivate(filepath.Join(directory, "compose.json"), 0o600, 65536)
	if err != nil {
		return empty, err
	}
	defer clear(content)
	var document struct {
		Name     string
		Services map[string]struct {
			Image           string
			Labels          map[string]string
			Networks, Ports []string
		}
	}
	if json.Unmarshal(content, &document) != nil || document.Name != projectName || len(document.Services) != 2 {
		return empty, errDependency
	}
	backend := document.Services["elasticsearch"]
	endpoint := document.Services["elasticsearch-endpoint"]
	if backend.Image != image || len(backend.Ports) != 0 || len(backend.Networks) != 1 || backend.Networks[0] != "private" ||
		!imageIdentity.MatchString(endpoint.Image) || len(endpoint.Ports) != 1 ||
		backend.Labels["com.xiak.matrix.managed"] != "true" || backend.Labels["com.xiak.matrix.managedservice.installation"] != dependency.InstallationID ||
		backend.Labels["com.xiak.matrix.managedservice.offering"] != managedv1.ElasticsearchOfferingID || backend.Labels["com.xiak.matrix.managedservice.region"] != dependency.RegionID {
		return empty, errDependency
	}
	portBytes, err := localcontainer.ReadPrivate(filepath.Join(directory, "published-port"), 0o600, 5)
	if err != nil {
		return empty, err
	}
	port, err := strconv.Atoi(string(portBytes))
	if err != nil || port < 20000 || port > 39999 || string(portBytes) != strconv.Itoa(port) || endpoint.Ports[0] != "127.0.0.1:"+strconv.Itoa(port)+":13306/tcp" {
		return empty, errDependency
	}
	project := compose.RuntimeProject{Name: projectName, Directory: directory, EffectDocument: filepath.Join(directory, "compose.json"), ObservationDocument: filepath.Join(directory, "observe.json"), TimeoutSeconds: 120}
	observed, err := runtime.Observe(ctx, project)
	if err != nil || len(observed) != 2 {
		return empty, errDependency
	}
	expected := map[string]uint32{"elasticsearch": 0, "elasticsearch-endpoint": 1}
	containerID := ""
	for _, c := range observed {
		ports, exists := expected[c.Service]
		if !exists || c.Project != projectName || c.OneOff || c.State != "running" || c.Health != "healthy" || c.PublishedPorts != ports {
			return empty, errDependency
		}
		for _, key := range []string{"com.xiak.matrix.managed", "com.xiak.matrix.managedservice.installation", "com.xiak.matrix.managedservice.offering", "com.xiak.matrix.managedservice.region"} {
			if c.Labels[key] != backend.Labels[key] {
				return empty, errDependency
			}
		}
		delete(expected, c.Service)
		if c.Service == "elasticsearch" {
			containerID = c.ID
		}
	}
	password, err := localcontainer.ReadProtectedSecret(filepath.Join(directory, "elasticsearch-password"))
	if err != nil {
		return empty, errDependency
	}
	return Target{http: protocol, Directory: directory, containerID: containerID, password: password}, nil
}

func (target Target) Request(ctx context.Context, method, path, authorization string, payload []byte) (int, []byte, error) {
	if authorization == "" {
		credential := append([]byte("elastic:"), target.password...)
		authorization = "Basic " + base64.StdEncoding.EncodeToString(credential)
		clear(credential)
	}
	status, body, err := target.http.RequestContainerHTTP(ctx, compose.ContainerHTTPRequest{
		ContainerID: target.containerID, Port: 9200, Method: method, Path: path, Authorization: authorization, JSON: payload,
	})
	if err != nil {
		clear(body)
		return 0, nil, errDependency
	}
	if len(body) > 65536 {
		clear(body)
		return 0, nil, errDependency
	}
	return status, body, nil
}
