package compose

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	maxRuntimeOutputBytes = 4 * 1024 * 1024
	maxRuntimeContainers  = 1000
)

var (
	// ErrEffectOutcomeUnknown means a provider effect was started but its final
	// result could not be established. Callers must observe before retrying.
	ErrEffectOutcomeUnknown = errors.New("Compose effect outcome is unknown")
	ErrRuntimeUnavailable   = errors.New("Docker Compose runtime is unavailable")
	ErrRuntimeOutputInvalid = errors.New("Docker Compose returned an invalid observation")
)

type RuntimeProject struct {
	Name                string
	Directory           string
	EffectDocument      string
	ObservationDocument string
	TimeoutSeconds      uint32
}

type RuntimeContainer struct {
	ID             string
	Name           string
	Project        string
	Service        string
	State          string
	Health         string
	ExitCode       int
	OneOff         bool
	Labels         map[string]string
	PublishedPorts uint32
}

// Runtime exposes closed provider operations rather than arbitrary command
// execution. The production implementation below is the only code that forms
// Docker/Compose CLI arguments.
type Runtime interface {
	Apply(context.Context, RuntimeProject) error
	Observe(context.Context, RuntimeProject) ([]RuntimeContainer, error)
	Stop(context.Context, RuntimeProject) error
}

// DataPurger is a narrower, destructive boundary used only after a managed
// product runtime has been stopped and observed absent. It mounts only that
// project's data directory into a fixed, network-isolated helper; credentials
// and Compose evidence are never exposed to the helper image.
type DataPurger interface {
	PurgeData(context.Context, RuntimeProject, string) error
}

// ContainerHTTP performs a bounded request inside an already observed container.
// It reaches only that container's loopback, independently of the worker's
// network namespace. Authorization travels on stdin, never in argv or logs.
type ContainerHTTP interface {
	RequestContainerHTTP(context.Context, ContainerHTTPRequest) (int, []byte, error)
}

type ContainerHTTPRequest struct {
	ContainerID, Method, Path, Authorization string
	JSON                                     []byte
	Port                                     uint16
}

type runtimeReadiness func(context.Context) error

type LocalRuntime struct {
	readiness runtimeReadiness
	resources *dockerResourceCollector
}

type runtimeReadinessContextKey struct{}

type runtimeReadinessProof struct {
	runtime *LocalRuntime
}

func NewLocalRuntime() *LocalRuntime {
	return &LocalRuntime{
		readiness: probeLocalRuntimeReadiness,
		resources: newDockerResourceCollector(),
	}
}

// ResolveImageID selects a locally available immutable identity from the
// release-authenticated config/manifest identities. It never resolves a tag,
// pulls an image, or accepts a different identity returned by the daemon.
func (*LocalRuntime) ResolveImageID(ctx context.Context, identities []string) (string, error) {
	return resolveImageID(ctx, identities, runDocker)
}

func resolveImageID(ctx context.Context, identities []string, run dockerCommandRunner) (string, error) {
	if ctx == nil || run == nil || len(identities) == 0 || len(identities) > 2 {
		return "", ErrRuntimeOutputInvalid
	}
	for index, identity := range identities {
		digest, err := hex.DecodeString(strings.TrimPrefix(identity, "sha256:"))
		if err != nil || len(digest) != sha256.Size || identity != "sha256:"+hex.EncodeToString(digest) ||
			(index > 0 && identity == identities[0]) {
			return "", ErrRuntimeOutputInvalid
		}
	}
	for _, identity := range identities {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		var output boundedBuffer
		output.maximum = 1024
		started, err := run(ctx, &output, "image", "inspect", "--format", "{{.Id}}|{{.Os}}|{{.Architecture}}", identity)
		if output.exceeded {
			return "", ErrRuntimeOutputInvalid
		}
		if err != nil {
			if !started {
				return "", ErrRuntimeUnavailable
			}
			continue
		}
		if strings.TrimSpace(output.String()) != identity+"|linux|amd64" {
			return "", ErrRuntimeOutputInvalid
		}
		return identity, nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", ErrRuntimeUnavailable
}

// Ready proves that both the local Docker Engine and the Compose plugin can
// accept commands. Version/profile admission remains the installation
// preflight's responsibility; the worker only needs a live effect boundary.
func (runtime *LocalRuntime) Ready(ctx context.Context) error {
	if ctx == nil {
		return errors.New("Docker Compose readiness context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	proof, proved := ctx.Value(runtimeReadinessContextKey{}).(runtimeReadinessProof)
	if proved && proof.runtime == runtime {
		return nil
	}
	if runtime == nil || runtime.readiness == nil {
		return ErrRuntimeUnavailable
	}
	return runtime.readiness(ctx)
}

// ProveReady performs one live runtime check and returns a derived context
// that lets dependencies sharing this exact runtime reuse that result within
// the same readiness request. A different runtime or request still probes the
// live boundary independently.
func (runtime *LocalRuntime) ProveReady(ctx context.Context) (context.Context, error) {
	if err := runtime.Ready(ctx); err != nil {
		return nil, err
	}
	return context.WithValue(
		ctx,
		runtimeReadinessContextKey{},
		runtimeReadinessProof{runtime: runtime},
	), nil
}

func probeLocalRuntimeReadiness(ctx context.Context) error {
	return readyDockerRuntime(ctx, runDocker)
}

type dockerCommandRunner func(context.Context, io.Writer, ...string) (bool, error)

func readyDockerRuntime(ctx context.Context, run dockerCommandRunner) error {
	if ctx == nil || run == nil {
		return ErrRuntimeUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	probeContext, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 2)
	for _, arguments := range [][]string{
		{"version", "--format", "{{.Server.Version}}"},
		{"compose", "version", "--short"},
	} {
		arguments := arguments
		go func() {
			_, err := run(probeContext, nil, arguments...)
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			cancel()
			return ErrRuntimeUnavailable
		}
	}
	return nil
}

func (*LocalRuntime) Apply(ctx context.Context, project RuntimeProject) error {
	if err := validateRuntimeProject(project); err != nil {
		return err
	}
	arguments := append(runtimePrefix(project, project.EffectDocument),
		"up",
		"--detach",
		"--pull", "never",
		"--no-build",
		"--remove-orphans",
		"--wait",
		"--wait-timeout", strconv.FormatUint(uint64(project.TimeoutSeconds), 10),
		"--no-color",
	)
	started, err := runDocker(ctx, nil, arguments...)
	if err == nil {
		return nil
	}
	if started {
		return ErrEffectOutcomeUnknown
	}
	return ErrRuntimeUnavailable
}

func (*LocalRuntime) Stop(ctx context.Context, project RuntimeProject) error {
	if err := validateRuntimeProject(project); err != nil {
		return err
	}
	arguments := append(runtimePrefix(project, project.ObservationDocument),
		"down",
		"--remove-orphans",
		"--timeout", strconv.FormatUint(uint64(project.TimeoutSeconds), 10),
	)
	started, err := runDocker(ctx, nil, arguments...)
	if err == nil {
		return nil
	}
	if started {
		return ErrEffectOutcomeUnknown
	}
	return ErrRuntimeUnavailable
}

func (*LocalRuntime) PurgeData(ctx context.Context, project RuntimeProject, imageID string) error {
	if err := validateRuntimeProject(project); err != nil {
		return err
	}
	digest := strings.TrimPrefix(imageID, "sha256:")
	decoded, err := hex.DecodeString(digest)
	if !strings.HasPrefix(imageID, "sha256:") || len(decoded) != sha256.Size || err != nil {
		return errors.New("managed data cleanup image identity is invalid")
	}
	dataDirectory := filepath.Join(project.Directory, "data")
	info, err := os.Lstat(dataDirectory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		filepath.Dir(dataDirectory) != project.Directory || strings.Contains(dataDirectory, ",") {
		return errors.New("managed data cleanup target is invalid")
	}
	owner, err := dataCleanupOwner()
	if err != nil {
		return err
	}
	arguments := []string{
		"run", "--rm",
		"--label", "com.xiak.matrix.managed=true",
		"--label", "com.xiak.matrix.role=managed-storage-cleanup",
		"--label", "com.xiak.matrix.project=" + project.Name,
		"--network", "none", "--read-only",
		"--cpus", "0.25", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "32",
		"--security-opt", "no-new-privileges:true", "--cap-drop", "ALL",
		"--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
		"--user", "0:0",
		"--mount", "type=bind,source=" + dataDirectory + ",target=/matrix-data",
		"--entrypoint", "sh", imageID,
		"-c", `set -eu; rm -rf -- /matrix-data/* /matrix-data/.[!.]* /matrix-data/..?*; chown "$1" /matrix-data; chmod 700 /matrix-data; test -z "$(ls -A /matrix-data)"`,
		"sh", owner,
	}
	started, err := runDocker(ctx, nil, arguments...)
	if err == nil {
		return nil
	}
	if started {
		return ErrEffectOutcomeUnknown
	}
	return ErrRuntimeUnavailable
}

func dataCleanupOwner() (string, error) {
	if runtime.GOOS == "windows" {
		// Docker Desktop maps container ownership through the host filesystem;
		// keep the historical root owner inside the utility container. Windows
		// removal is governed by the host ACL rather than this numeric owner.
		return "0:0", nil
	}
	current, err := user.Current()
	if err != nil {
		return "", errors.New("managed data cleanup owner is unavailable")
	}
	uid, uidErr := strconv.ParseUint(current.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(current.Gid, 10, 32)
	if uidErr != nil || gidErr != nil {
		return "", errors.New("managed data cleanup owner is invalid")
	}
	return strconv.FormatUint(uid, 10) + ":" + strconv.FormatUint(gid, 10), nil
}

func (*LocalRuntime) Observe(
	ctx context.Context,
	project RuntimeProject,
) ([]RuntimeContainer, error) {
	if err := validateRuntimeProject(project); err != nil {
		return nil, err
	}
	var output boundedBuffer
	output.maximum = maxRuntimeOutputBytes
	arguments := append(runtimePrefix(project, project.ObservationDocument),
		"ps",
		"--all",
		"--no-trunc",
		"--orphans=true",
		"--format", "json",
	)
	_, err := runDocker(ctx, &output, arguments...)
	if err != nil || output.exceeded {
		return nil, ErrRuntimeUnavailable
	}
	containers, err := decodeRuntimeContainers(output.Bytes())
	if err != nil {
		return nil, ErrRuntimeOutputInvalid
	}
	return containers, nil
}

func runtimePrefix(project RuntimeProject, document string) []string {
	return []string{
		"compose",
		"--ansi", "never",
		"--progress", "quiet",
		"--project-name", project.Name,
		"--project-directory", project.Directory,
		"--file", document,
	}
}

func validateRuntimeProject(project RuntimeProject) error {
	if !strings.HasPrefix(project.Name, "matrix-") || len(project.Name) != len("matrix-")+24 {
		return errors.New("Compose project identity is invalid")
	}
	if project.TimeoutSeconds == 0 || project.TimeoutSeconds > 300 {
		return errors.New("Compose timeout is outside the supported range")
	}
	if !filepath.IsAbs(project.Directory) || filepath.Clean(project.Directory) != project.Directory {
		return errors.New("Compose project directory is invalid")
	}
	for _, document := range []string{project.EffectDocument, project.ObservationDocument} {
		if !filepath.IsAbs(document) || filepath.Clean(document) != document || filepath.Dir(document) != project.Directory {
			return errors.New("Compose document path is invalid")
		}
	}
	return nil
}

func runDocker(ctx context.Context, output io.Writer, arguments ...string) (bool, error) {
	return runDockerInput(ctx, nil, output, arguments...)
}

func runDockerInput(ctx context.Context, input io.Reader, output io.Writer, arguments ...string) (bool, error) {
	if ctx == nil {
		return false, errors.New("Docker command context is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	command := exec.CommandContext(ctx, "docker", arguments...)
	command.Stdin = input
	command.Stdout = io.Discard
	if output != nil {
		command.Stdout = output
	}
	command.Stderr = io.Discard
	command.Env = append(os.Environ(),
		"COMPOSE_MENU=0",
		"COMPOSE_INTERACTIVE_NO_CLI=1",
		"DOCKER_CLI_HINTS=false",
	)
	if err := command.Start(); err != nil {
		return false, err
	}
	return true, command.Wait()
}

func (*LocalRuntime) RequestContainerHTTP(ctx context.Context, request ContainerHTTPRequest) (int, []byte, error) {
	return requestContainerHTTP(ctx, request, runDockerInput)
}

func requestContainerHTTP(ctx context.Context, request ContainerHTTPRequest,
	run func(context.Context, io.Reader, io.Writer, ...string) (bool, error),
) (int, []byte, error) {
	path, err := url.ParseRequestURI(request.Path)
	identity, identityErr := hex.DecodeString(request.ContainerID)
	if ctx == nil || run == nil || err != nil || path == nil || path.Host != "" || path.Scheme != "" ||
		!strings.HasPrefix(request.Path, "/") || strings.HasPrefix(request.Path, "//") || len(request.Path) > 2048 ||
		strings.ContainsAny(request.Path, "\r\n\x00\\\"#") || request.Port == 0 || identityErr != nil || len(identity) != 32 ||
		request.ContainerID != hex.EncodeToString(identity) ||
		(request.Method != "GET" && request.Method != "POST" && request.Method != "DELETE" && request.Method != "PUT") {
		return 0, nil, ErrRuntimeOutputInvalid
	}
	scheme, credential, found := strings.Cut(request.Authorization, " ")
	if !found || (scheme != "Basic" && scheme != "Bearer") || len(credential) == 0 || len(credential) > 2048 {
		return 0, nil, ErrRuntimeOutputInvalid
	}
	for _, character := range credential {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-", character) {
			return 0, nil, ErrRuntimeOutputInvalid
		}
	}
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var output boundedBuffer
	output.maximum = 65540 // bounded body plus newline and three-digit status
	defer func() { clear(output.Bytes()) }()
	configuration := []byte("header = \"Authorization: " + request.Authorization + "\"\n")
	if len(request.JSON) != 0 {
		var compact bytes.Buffer
		if len(request.JSON) > 32768 || (request.Method != "POST" && request.Method != "PUT") || json.Compact(&compact, request.JSON) != nil || compact.Bytes()[0] != '{' {
			clear(configuration)
			return 0, nil, ErrRuntimeOutputInvalid
		}
		// Curl reads an escaped, single-line data-raw value. Never expose a secret
		// as a command argument or interpret an @ path, URL or config directive.
		encoded := strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(compact.String())
		clear(compact.Bytes())
		h := configuration
		configuration = append(configuration, []byte("header = \"Content-Type: application/json\"\ndata-raw = \""+encoded+"\"\n")...)
		if &h[0] != &configuration[0] {
			clear(h)
		}
	}
	defer clear(configuration)
	_, err = run(requestContext, bytes.NewReader(configuration), &output,
		"exec", "--interactive", request.ContainerID, "curl", "--disable", "--silent", "--show-error",
		"--globoff", "--noproxy", "*", "--proto", "=http", "--connect-timeout", "2", "--max-time", "10",
		"--max-filesize", "65536", "--request", request.Method, "--url", "http://127.0.0.1:"+strconv.Itoa(int(request.Port))+request.Path,
		"--config", "-", "--write-out", "\n%{http_code}")
	if err != nil || output.exceeded || output.Len() < 4 || output.Bytes()[output.Len()-4] != '\n' {
		return 0, nil, ErrRuntimeUnavailable
	}
	status, err := strconv.Atoi(string(output.Bytes()[output.Len()-3:]))
	if err != nil || status < 100 || status > 599 {
		return 0, nil, ErrRuntimeOutputInvalid
	}
	return status, append([]byte(nil), output.Bytes()[:output.Len()-4]...), nil
}

type boundedBuffer struct {
	bytes.Buffer
	maximum  int
	exceeded bool
}

func (buffer *boundedBuffer) Write(content []byte) (int, error) {
	if buffer.exceeded {
		return 0, errors.New("runtime output exceeds the size limit")
	}
	remaining := buffer.maximum - buffer.Len()
	if len(content) > remaining {
		if remaining > 0 {
			_, _ = buffer.Buffer.Write(content[:remaining])
		}
		buffer.exceeded = true
		return 0, errors.New("runtime output exceeds the size limit")
	}
	return buffer.Buffer.Write(content)
}

type composePSRecord struct {
	ID         string         `json:"ID"`
	Name       string         `json:"Name"`
	Project    string         `json:"Project"`
	Service    string         `json:"Service"`
	State      string         `json:"State"`
	Health     string         `json:"Health"`
	ExitCode   int            `json:"ExitCode"`
	OneOff     bool           `json:"OneOff"`
	Labels     providerLabels `json:"Labels"`
	Publishers []struct {
		PublishedPort uint32 `json:"PublishedPort"`
	} `json:"Publishers"`
}

type providerLabels map[string]string

func (labels *providerLabels) UnmarshalJSON(content []byte) error {
	var object map[string]string
	if len(content) > 0 && content[0] == '{' {
		if err := json.Unmarshal(content, &object); err != nil {
			return err
		}
		*labels = object
		return nil
	}
	var flat string
	if err := json.Unmarshal(content, &flat); err != nil {
		return err
	}
	object = make(map[string]string)
	for _, item := range strings.Split(flat, ",") {
		key, value, found := strings.Cut(item, "=")
		if found && key != "" {
			object[key] = value
		}
	}
	*labels = object
	return nil
}

func decodeRuntimeContainers(content []byte) ([]RuntimeContainer, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return []RuntimeContainer{}, nil
	}
	records := make([]composePSRecord, 0)
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &records); err != nil {
			return nil, err
		}
	} else {
		decoder := json.NewDecoder(bytes.NewReader(trimmed))
		for {
			var record composePSRecord
			if err := decoder.Decode(&record); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, err
			}
			records = append(records, record)
			if len(records) > maxRuntimeContainers {
				return nil, errors.New("too many provider records")
			}
		}
	}
	if len(records) > maxRuntimeContainers {
		return nil, errors.New("too many provider records")
	}
	result := make([]RuntimeContainer, 0, len(records))
	for _, record := range records {
		published := uint32(0)
		for _, publisher := range record.Publishers {
			if publisher.PublishedPort != 0 {
				published++
			}
		}
		result = append(result, RuntimeContainer{
			ID: record.ID, Name: record.Name, Project: record.Project,
			Service: record.Service, State: strings.ToLower(record.State),
			Health: strings.ToLower(record.Health), ExitCode: record.ExitCode,
			OneOff: record.OneOff, Labels: map[string]string(record.Labels),
			PublishedPorts: published,
		})
	}
	return result, nil
}
