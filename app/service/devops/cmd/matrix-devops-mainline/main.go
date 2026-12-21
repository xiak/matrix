// The installed, one-shot post-merge entry point. A trusted operator supplies
// one protected, explicitly approved request. No command text, endpoints or
// secrets come from repository files. The sandbox receives only a source tree.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/gitea"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/mainlinefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/oci"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnersandboxdocker"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/data/runnerworkspacefile"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

type operator struct{ root string }
type request struct {
	mainline.Approval
	Gateway  string `json:"gateway"`
	Registry string `json:"registry"`
	Socket   string `json:"runnerSocket"`
}

var gateway = regexp.MustCompile(`^https?://127\.0\.0\.1:[1-9][0-9]{0,4}$`)

func (o operator) read(name string) ([]byte, error) {
	return processconfig.ReadFile(filepath.Join(o.root, name), 16384, true)
}

func (o operator) grant() (request, error) {
	var req request
	raw, err := o.read("request.json")
	if err != nil {
		return req, domain.ErrPublicationDenied
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || !gateway.MatchString(req.Gateway) ||
		req.Destination.Validate() != nil || devops.ValidatePipelineRunID("runId", req.RunID) != nil || !filepath.IsAbs(req.Socket) || filepath.Clean(req.Socket) != req.Socket {
		return request{}, domain.ErrPublicationDenied
	}
	return req, nil
}

func client(roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, ResponseHeaderTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (o operator) source(ctx context.Context, grant request) (mainline.Approval, mainline.Source, error) {
	var s mainline.Source
	req, err := o.grant()
	if err != nil || grant != req {
		return req.Approval, s, domain.ErrPublicationDenied
	}
	token, err := o.read("gateway-token")
	if err != nil || len(token) == 0 {
		return req.Approval, s, domain.ErrPublicationDenied
	}
	defer clear(token)
	var roots *x509.CertPool
	if raw, err := o.read("gateway.crt"); err == nil {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return req.Approval, s, domain.ErrPublicationDenied
		}
	} else if _, err := os.Lstat(filepath.Join(o.root, "gateway.crt")); !errors.Is(err, os.ErrNotExist) {
		return req.Approval, s, domain.ErrPublicationDenied
	}
	c := client(roots)
	defer c.CloseIdleConnections()
	get := func(collection string, id devops.ResourceID, dst any) bool {
		if devops.ValidateID(collection, string(id)) != nil {
			return false
		}
		r, err := http.NewRequestWithContext(ctx, "GET", req.Gateway+"/api/platform/devops/v1/"+collection+"/"+string(id), nil)
		if err != nil {
			return false
		}
		r.Header.Set("Authorization", "Bearer "+string(token))
		resp, err := c.Do(r)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil || len(data) >= 1<<20 {
			return false
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		return decoder.Decode(dst) == nil && decoder.Decode(new(any)) == io.EOF
	}
	if !get("runs", req.RunID, &s.Run) || devops.ValidatePipelineRun(s.Run) != nil ||
		!get("pipelines", req.Destination.PipelineID, &s.Pipeline) ||
		!get("repository-bindings", s.Run.Input.RepositoryBindingID, &s.Binding) ||
		!get("source-connections", s.Binding.Spec.SourceConnectionID, &s.Connection) {
		return req.Approval, s, domain.ErrPublicationDenied
	}
	return req.Approval, s, nil
}

func (o operator) fetch(ctx context.Context, s mainline.Source, commit string) ([]byte, error) {
	cert, err := o.read("git.crt")
	if err != nil {
		return nil, err
	}
	roots, err := sourcetrust.EndpointPool(s.Connection.Spec.EndpointOrigin, cert, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	secret, err := o.read("fetch")
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	c := client(roots)
	defer c.CloseIdleConnections()
	var archive bytes.Buffer
	if err := gitea.FetchMerge(ctx, c, secret, s.Run, s.Binding, s.Connection, commit, &archive); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

func (o operator) run(ctx context.Context) (domain.ArtifactVersion, error) {
	grant, err := o.grant()
	if err != nil {
		return domain.ArtifactVersion{}, err
	}
	work := filepath.Join(o.root, "workspace")
	if err := os.Mkdir(work, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return domain.ArtifactVersion{}, mainline.ErrBuild
	}
	if i, err := os.Lstat(work); err != nil || !i.IsDir() || i.Mode().Perm() != 0700 {
		return domain.ArtifactVersion{}, mainline.ErrBuild
	}
	journal := mainlinefile.Journal{Root: o.root}
	service := mainline.Service{
		Current: func(ctx context.Context) (mainline.Approval, mainline.Source, error) { return o.source(ctx, grant) },
		Fetch:   o.fetch,
		Build: func(ctx context.Context, archive []byte) ([]byte, error) {
			sandbox, err := runnersandboxdocker.New(grant.Socket, work)
			if err != nil {
				return nil, err
			}
			return runnerworkspacefile.BuildSnapshot(ctx, work, archive, sandbox.BuildMainline)
		},
		Package: func(input domain.MainlineInput, raw []byte) (string, func(context.Context, bool) error, error) {
			image, err := oci.Build(input, raw)
			if err != nil {
				return "", nil, err
			}
			return image.Digest(), func(ctx context.Context, write bool) error {
				cert, err := o.read("registry.crt")
				if err != nil {
					return err
				}
				reader, err := o.read("registry-reader")
				if err != nil {
					return err
				}
				defer clear(reader)
				writer, err := o.read("registry-writer")
				if err != nil {
					return err
				}
				defer clear(writer)
				registry, err := oci.NewRegistry(input.Destination, grant.Registry, cert, writer, reader)
				if err != nil {
					return err
				}
				defer registry.Close()
				return registry.Confirm(ctx, input, image, write)
			}, nil
		},
		Record: journal.Record,
	}
	return service.Deliver(ctx)
}

func main() {
	if len(os.Args) != 2 || !filepath.IsAbs(os.Args[1]) || filepath.Clean(os.Args[1]) != os.Args[1] {
		os.Exit(2)
	}
	root := os.Args[1]
	info, err := os.Lstat(root)
	actual, resolveErr := filepath.EvalSymlinks(root)
	if err != nil || resolveErr != nil || actual != root || !info.IsDir() || info.Mode().Perm() != 0700 {
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	v, err := (operator{root}).run(ctx)
	if err != nil {
		// Service returns a closed set of public reasons. Never print underlying
		// filesystem, transport, registry or source error text.
		for _, reason := range []error{domain.ErrPublicationDenied, mainline.ErrBuild, mainline.ErrEvidence, mainline.ErrPublish, mainline.ErrSource} {
			if errors.Is(err, reason) {
				fmt.Fprintln(os.Stderr, reason)
				break
			}
		}
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(v) != nil {
		os.Exit(1)
	}
}
