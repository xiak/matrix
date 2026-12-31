// Package sourcecredential owns the portable, purpose-bound filesystem
// contract for source credentials shared by the installer and DevOps runtime.
package sourcecredential

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	materialAPIVersion = "devops.matrix.xiak.com/v1"
	materialKind       = "SourceCredentialMaterial"

	MaterialFilename     = "material.json"
	MaximumMaterialBytes = 1024
)

type Purpose string

const (
	PurposeWebhook           Purpose = "WEBHOOK"
	PurposeFetch             Purpose = "FETCH"
	PurposeGitLabAPI         Purpose = "GITLAB_API"
	PurposeGitLabReport      Purpose = "GITLAB_REPORT"
	PurposeGitLabDevelopment Purpose = "GITLAB_DEVELOPMENT"
	PurposeGitLabOAuth       Purpose = "GITLAB_OAUTH"
	PurposeReport            Purpose = "REPORT"
)

// Material is a copied credential set. Call Clear as soon as the values are
// no longer needed.
type Material struct {
	Current  []byte
	Previous []byte
}

type materialDocument struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Current    []byte `json:"current"`
	Previous   []byte `json:"previous,omitempty"`
}

func ValidatePurpose(value Purpose) error {
	switch value {
	case PurposeWebhook, PurposeFetch, PurposeReport, PurposeGitLabAPI, PurposeGitLabReport, PurposeGitLabDevelopment, PurposeGitLabOAuth:
		return nil
	default:
		return errors.New("source credential purpose is invalid")
	}
}

func NewMaterial(purpose Purpose, current, previous []byte) (Material, error) {
	if ValidatePurpose(purpose) != nil || !validValue(purpose, current) ||
		len(previous) != 0 && (purpose != PurposeWebhook || !validValue(purpose, previous)) ||
		len(previous) != 0 && subtle.ConstantTimeCompare(current, previous) == 1 {
		return Material{}, errors.New("source credential material is invalid")
	}
	return Material{
		Current: append([]byte(nil), current...), Previous: append([]byte(nil), previous...),
	}, nil
}

func Encode(purpose Purpose, material Material) ([]byte, error) {
	validated, err := NewMaterial(purpose, material.Current, material.Previous)
	if err != nil {
		return nil, err
	}
	defer validated.Clear()
	content, err := json.Marshal(materialDocument{
		APIVersion: materialAPIVersion, Kind: materialKind,
		Current: validated.Current, Previous: validated.Previous,
	})
	if err != nil || len(content) == 0 || len(content) > MaximumMaterialBytes {
		clear(content)
		return nil, errors.New("encode source credential material failed")
	}
	return content, nil
}

func Decode(purpose Purpose, content []byte) (Material, error) {
	if ValidatePurpose(purpose) != nil || len(content) == 0 || len(content) > MaximumMaterialBytes {
		return Material{}, errors.New("source credential material is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var document materialDocument
	if err := decoder.Decode(&document); err != nil {
		clear(document.Current)
		clear(document.Previous)
		return Material{}, errors.New("source credential material is invalid")
	}
	if err := requireJSONEnd(decoder); err != nil || document.APIVersion != materialAPIVersion ||
		document.Kind != materialKind {
		clear(document.Current)
		clear(document.Previous)
		return Material{}, errors.New("source credential material is invalid")
	}
	material, err := NewMaterial(purpose, document.Current, document.Previous)
	clear(document.Current)
	clear(document.Previous)
	if err != nil {
		return Material{}, err
	}
	canonical, err := Encode(purpose, material)
	if err != nil || len(canonical) != len(content) ||
		subtle.ConstantTimeCompare(canonical, content) != 1 {
		clear(canonical)
		material.Clear()
		return Material{}, errors.New("source credential material is not canonical")
	}
	clear(canonical)
	return material, nil
}

func (material *Material) Clear() {
	if material == nil {
		return
	}
	clear(material.Current)
	clear(material.Previous)
	material.Current = nil
	material.Previous = nil
}

// DirectoryName frames the purpose, tenant, and opaque reference into one
// portable path segment. The digest is configuration metadata, not a secret.
func DirectoryName(
	purpose Purpose,
	scope devopsv1.ResourceScope,
	reference devopsv1.ResourceID,
) (string, error) {
	if err := errors.Join(
		ValidatePurpose(purpose),
		devopsv1.ValidateResourceScope(scope),
		devopsv1.ValidateID("sourceCredentialRef", string(reference)),
	); err != nil {
		return "", errors.New("source credential identity is invalid")
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("matrix-devops-source-credential-directory-v1"))
	writeFramed(digest, string(purpose))
	writeFramed(digest, string(scope.TenantID))
	writeFramed(digest, string(reference))
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// GitLabAPIReference locks an API token to an operator-approved connection
// and HTTPS authority. DirectoryName also partitions by tenant and purpose.
func GitLabAPIReference(connection devopsv1.ResourceID, origin string, ref devopsv1.ResourceID) (devopsv1.ResourceID, error) {
	if devopsv1.ValidateID("connection", string(connection)) != nil || devopsv1.ValidateEndpointOrigin(origin) != nil || devopsv1.ValidateGitLabCredentialRef(ref) != nil {
		return "", errors.New("invalid GitLab credential route")
	}
	h := sha256.New()
	writeFramed(h, "matrix-gitlab-api-v1")
	writeFramed(h, string(connection))
	writeFramed(h, origin)
	writeFramed(h, string(ref))
	return devopsv1.ResourceID(hex.EncodeToString(h.Sum(nil))), nil
}

// GitLabReportReference grants status writes only for one GitLab project
// on the service connection. Installing the API credential never opts in.
func GitLabReportReference(connection devopsv1.ResourceID, origin string, ref, repository devopsv1.ResourceID) (devopsv1.ResourceID, error) {
	return gitLabWriteReference("matrix-gitlab-report-v1", connection, origin, ref, repository)
}

// GitLabDevelopmentReference opts one project into task branches and draft MRs.
func GitLabDevelopmentReference(connection devopsv1.ResourceID, origin string, ref, repository devopsv1.ResourceID) (devopsv1.ResourceID, error) {
	return gitLabWriteReference("matrix-gitlab-development-v1", connection, origin, ref, repository)
}
func gitLabWriteReference(purpose string, connection devopsv1.ResourceID, origin string, ref, repository devopsv1.ResourceID) (devopsv1.ResourceID, error) {
	api, err := GitLabAPIReference(connection, origin, ref)
	if err != nil || !devopsv1.RepositoryMatchesSource(devopsv1.GitLabAdapterID, devopsv1.RepositoryBindingSpec{ExternalRepositoryID: repository}) {
		return "", errors.New("invalid GitLab project write route")
	}
	h := sha256.New()
	writeFramed(h, purpose)
	writeFramed(h, string(api))
	writeFramed(h, string(repository))
	return devopsv1.ResourceID(hex.EncodeToString(h.Sum(nil))), nil
}

// GitLabApplication is operator-provisioned. A public OAuth client uses
// PKCE. The key seals the observer's own grants, it is never sent to GitLab.
type GitLabApplication struct {
	ClientID    string `json:"clientId"`
	RedirectURI string `json:"redirectUri"`
	Key         []byte `json:"key"`
}

const GitLabApplicationLimit = 640

func ParseGitLabApplication(data []byte) (GitLabApplication, error) {
	var app GitLabApplication
	invalid := errors.New("invalid GitLab OAuth application")
	if len(data) == 0 || len(data) > GitLabApplicationLimit {
		return app, invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if first, e := d.Token(); e != nil || first != json.Delim('{') {
		return app, invalid
	}
	fields := map[any]any{"key": &app.Key, "clientId": &app.ClientID, "redirectUri": &app.RedirectURI}
	for d.More() {
		name, e := d.Token()
		if e != nil || fields[name] == nil || d.Decode(fields[name]) != nil {
			clear(app.Key)
			return GitLabApplication{}, invalid
		}
		delete(fields, name)
	}
	if last, e := d.Token(); e != nil || last != json.Delim('}') || requireJSONEnd(d) != nil ||
		len(fields) > 0 || len(app.Key) != 32 || bytes.Equal(app.Key, make([]byte, 32)) ||
		!devopsv1.ValidateGitLabApplication(app.ClientID, app.RedirectURI) {
		clear(app.Key)
		return GitLabApplication{}, invalid
	}
	return app, nil
}

func validValue(purpose Purpose, value []byte) bool {
	if purpose == PurposeGitLabOAuth {
		app, err := ParseGitLabApplication(value)
		clear(app.Key)
		return err == nil
	}
	minimum := 32
	if purpose == PurposeGitLabAPI || purpose == PurposeGitLabReport || purpose == PurposeGitLabDevelopment {
		// Self-managed GitLab also issues 20-character tokens without a prefix.
		minimum = 20
	}
	maximum := 256
	if purpose == PurposeWebhook {
		maximum = 128
	}
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func requireJSONEnd(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("source credential material has trailing content")
	}
	return nil
}

func writeFramed(writer hash.Hash, value string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = writer.Write(size[:])
	_, _ = writer.Write([]byte(value))
}
