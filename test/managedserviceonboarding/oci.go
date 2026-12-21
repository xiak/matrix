package managedserviceonboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// VerifyRegistry uses the native Distribution protocol with no Docker daemon
// credentials. A retained probe never writes or silently repairs its witness.
func VerifyRegistry(ctx context.Context, client *http.Client, endpoint, user string, password []byte, retained bool) error {
	if !strings.HasPrefix(endpoint, "https://127.0.0.1:") {
		return errors.New("invalid registry origin")
	}
	const prefix = "/v2/team/orders/"
	const media = "application/vnd.oci.image.manifest.v1+json"
	call := func(method, path, kind string, body []byte, want int) (http.Header, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.SetBasicAuth(user, string(password))
		req.Header.Set("Accept", media+", application/octet-stream")
		if kind != "" {
			req.Header.Set("Content-Type", kind)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, errors.New("registry transport failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			return nil, nil, fmt.Errorf("registry %s returned %d, expected %d", method, resp.StatusCode, want)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.Header, data, err
	}
	digest := func(content []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(content)) }
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	desc := func(kind string, raw []byte) map[string]any {
		return map[string]any{"mediaType": kind, "digest": digest(raw), "size": len(raw)}
	}
	layers := []any{}
	blobs := [][]byte{config, []byte("orders-v1"), []byte("settlement-v1")}
	for n, raw := range blobs {
		if n > 0 {
			layers = append(layers, desc("application/vnd.matrix.acceptance.v1", raw))
		}
		if !retained {
			header, _, err := call("POST", prefix+"blobs/uploads/", "", nil, http.StatusAccepted)
			if err != nil {
				return err
			}
			location, err := url.Parse(header.Get("Location"))
			if err != nil || location.IsAbs() || location.Host != "" || !strings.HasPrefix(location.Path, prefix+"blobs/uploads/") {
				return errors.New("unexpected upload location")
			}
			q := location.Query()
			q.Set("digest", digest(raw))
			location.RawQuery = q.Encode()
			if _, _, err := call("PUT", location.RequestURI(), "application/octet-stream", raw, 201); err != nil {
				return err
			}
		}
		_, got, err := call("GET", prefix+"blobs/"+digest(raw), "", nil, 200)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, raw) {
			return errors.New("registry blob differs")
		}
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": media, "config": desc("application/vnd.oci.image.config.v1+json", config), "layers": layers})
	if err != nil {
		return err
	}
	if !retained {
		if _, _, err := call("PUT", prefix+"manifests/stable", media, manifest, 201); err != nil {
			return err
		}
		moved := bytes.Replace(manifest, []byte(`"schemaVersion":2`), []byte(`"annotations":{"org.opencontainers.image.version":"2"},"schemaVersion":2`), 1)
		if _, _, err := call("PUT", prefix+"manifests/stable", media, moved, 201); err != nil {
			return err
		}
	}
	h, read, err := call("GET", prefix+"manifests/"+digest(manifest), "", nil, 200)
	if err != nil {
		return err
	}
	if h.Get("Docker-Content-Digest") != digest(manifest) || !bytes.Equal(read, manifest) {
		return errors.New("retained OCI manifest mismatch")
	}
	return nil
}
