package gitea

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/sourcetrust"
)

const eventSink = "http://matrix-events:8181/gitea"

type nativeHook struct {
	ID     int64             `json:"id"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Branch string            `json:"branch_filter"`
	Active bool              `json:"active"`
	Config map[string]string `json:"config"`
	Events []string          `json:"events"`
}

// Only the provider adapter knows the private relay address. Never take a
// URL from a console request or attach a second hook after a lost response.
func EnsureNativeHook(ctx context.Context, client *http.Client, p domain.ExecutorProfile, token, secret []byte) error {
	origin, managed := sourcetrust.PublicOrigin(p.Source.EndpointOrigin)
	if !managed || client == nil || client.CheckRedirect == nil || p.Validate() != nil || len(token) < 32 || len(secret) < 32 {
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
		if found || h.ID < 1 || h.Name != name || h.Config["url"] != eventSink || h.Config["content_type"] != "json" || h.Type != "gitea" ||
			!h.Active || h.Branch != p.Binding.TrustedDefaultBranch || !slices.Contains(h.Events, "push") || !slices.Contains(h.Events, "pull_request") {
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
		created.ID <= 0 || created.Name != name || !created.Active || created.Config["url"] != eventSink || created.Branch != p.Binding.TrustedDefaultBranch {
		return domain.ErrPublicationDenied
	}
	return nil
}
