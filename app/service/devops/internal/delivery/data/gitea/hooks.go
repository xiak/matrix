package gitea

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	sourcev1 "github.com/xiak/matrix/api/adapter/devopssource/v1"
	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

const eventSink = "http://matrix-events:8181" + sourcev1.GiteaRelayPath

type nativeHook struct {
	ID     int64             `json:"id"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Branch string            `json:"branch_filter"`
	Active bool              `json:"active"`
	Config map[string]string `json:"config"`
	Events []string          `json:"events"`
}

func (h nativeHook) matches(name, branch string) bool {
	return h.ID > 0 && h.Name == name && h.Type == "gitea" && h.Active && h.Branch == branch &&
		h.Config["url"] == eventSink && h.Config["content_type"] == "json" &&
		slices.Contains(h.Events, "push") && slices.Contains(h.Events, "pull_request")
}

// Only the provider adapter knows the private relay address. Never take a
// URL from a console request or attach a second hook after a lost response.
func (*Adapter) EnsureNativeHook(ctx context.Context, client *http.Client, p domain.ExecutorProfile, token, secret []byte) error {
	origin, managed := sourcetrust.PublicOrigin(p.Source.EndpointOrigin)
	if !managed || p.Source.AdapterID != AdapterID || client == nil || client.CheckRedirect == nil || p.Validate(sourcev1.ManagedRepository) != nil || len(token) < 32 || len(secret) < 32 {
		return domain.ErrPublicationDenied
	}
	repo := "/api/v1/repos/" + p.Binding.RepositoryPath
	var observed repositoryResponse
	status, err := providerJSON(ctx, client, origin, repo, token, &observed)
	if err != nil || status != http.StatusOK || !repositoryMatches(devops.SourceConnection{Spec: p.Source}, devops.RepositoryBinding{Spec: p.Binding}, observed) {
		return domain.ErrPublicationDenied
	}
	path := repo + "/hooks"
	name := "matrix-" + p.Digest()[7:31]
	var hooks []nativeHook
	status, err = providerJSON(ctx, client, origin, path, token, &hooks)
	if err != nil || status != http.StatusOK {
		return domain.ErrPublicationDenied
	}
	found := false
	for _, h := range hooks {
		if h.Name != name && h.Config["url"] != eventSink {
			continue
		}
		if found || !h.matches(name, p.Binding.TrustedDefaultBranch) {
			return domain.ErrPublicationDenied
		}
		found = true
	}
	if found {
		return nil
	}
	raw, err := json.Marshal(map[string]any{"type": "gitea", "name": name, "active": true, "branch_filter": p.Binding.TrustedDefaultBranch, "events": []string{"pull_request", "push"},
		"config": map[string]string{"url": eventSink, "content_type": "json", "secret": string(secret)}})
	if err != nil {
		return domain.ErrPublicationDenied
	}
	defer clear(raw)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
	if err != nil {
		return domain.ErrPublicationDenied
	}
	r.Header.Set("Authorization", "token "+string(token))
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return domain.ErrPublicationDenied
	}
	defer resp.Body.Close()
	var created nativeHook
	if resp.StatusCode != http.StatusCreated || json.NewDecoder(io.LimitReader(resp.Body, maximumResponseBody)).Decode(&created) != nil ||
		!created.matches(name, p.Binding.TrustedDefaultBranch) {
		return domain.ErrPublicationDenied
	}
	return nil
}

// ManagedRepositories lists only repositories owned and administered by
// the linked Gitea account. A collaborator cannot authorize a foreign hook.
func (*Adapter) ManagedRepositories(ctx context.Context, client *http.Client, source devops.SourceConnectionSpec, id devops.ResourceID, token []byte) ([]devops.RepositoryBindingSpec, error) {
	origin, ok := sourcetrust.PublicOrigin(source.EndpointOrigin)
	if !ok || source.AdapterID != AdapterID || client == nil || client.CheckRedirect == nil || len(token) < 32 {
		return nil, domain.ErrPublicationDenied
	}
	var actor userResponse
	code, err := providerJSON(ctx, client, origin, "/api/v1/user", token, &actor)
	if err != nil || code != http.StatusOK || !validUser(actor) {
		return nil, domain.ErrPublicationDenied
	}
	var candidates []repositoryResponse
	code, err = providerJSON(ctx, client, origin, "/api/v1/user/repos?limit=50", token, &candidates)
	if err != nil || code != http.StatusOK {
		return nil, domain.ErrPublicationDenied
	}
	var out []devops.RepositoryBindingSpec
	for _, r := range candidates {
		if r.Permissions == nil || !r.Permissions.Admin || !r.Permissions.Push || !r.Permissions.Pull || !strings.HasPrefix(r.FullName, actor.Login+"/") {
			continue
		}
		b := devops.RepositoryBindingSpec{SourceConnectionID: id, ExternalRepositoryID: devops.ResourceID(strconv.FormatInt(r.ID, 10)), RepositoryPath: r.FullName, TrustedDefaultBranch: r.DefaultBranch}
		if devops.ValidateRepositoryBindingSpec(b) == nil && repositoryMatches(devops.SourceConnection{Spec: source}, devops.RepositoryBinding{Spec: b}, r) {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil, domain.ErrPublicationDenied
	}
	slices.SortFunc(out, func(a, b devops.RepositoryBindingSpec) int {
		return strings.Compare(a.RepositoryPath, b.RepositoryPath)
	})
	return out, nil
}
