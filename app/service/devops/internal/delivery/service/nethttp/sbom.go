package nethttp

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/mainline"
)

// This is a bounded projection of a verified receipt. Export never resolves
// a mutable tag or fetches dependencies under the server's credentials.
func writeSupplyChain(w http.ResponseWriter, r *http.Request, proof mainline.SupplyChain, export bool) {
	report := struct {
		mainline.SupplyChain
		SBOMDigest string `json:"sbomDigest,omitempty"`
	}{SupplyChain: proof}
	if proof.Inventory != nil {
		data, err := cycloneDX(proof)
		if err != nil || len(data) > 512<<10 {
			writeDelivery(w, r, nil, mainline.ErrStale)
			return
		}
		if export {
			w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Disposition", `attachment; filename="`+proof.ArtifactID+`.cdx.json"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		report.SBOMDigest = domain.ContentDigest(data)
	} else if export {
		writeDelivery(w, r, nil, mainline.ErrStale)
		return
	}
	writeDelivery(w, r, report, nil)
}

// Only linked modules are known. Do not invent module-to-module dependency
// edges, package checksums, license conclusions or coverage of the filesystem.
func cycloneDX(proof mainline.SupplyChain) ([]byte, error) {
	type object = map[string]any
	hashes := func(d string) []object {
		return []object{{"alg": "SHA-256", "content": strings.TrimPrefix(d, "sha256:")}}
	}
	prop := func(n, v string) object { return object{"name": "matrix:" + n, "value": v} }
	v := proof.Inventory
	app := object{"type": "application", "name": v.Module, "version": proof.MergeCommit, "hashes": hashes(v.BinaryDigest)}
	components := make([]object, 0, len(v.Modules)+2)
	components = append(components, app, object{"type": "library", "name": "Go standard library", "version": v.GoVersion})
	for _, m := range v.Modules {
		part := object{"type": "library", "name": m.Path}
		switch {
		case m.Local:
			part["properties"] = []object{prop("replacement", "local"), prop("requested-version", m.Version)}
		case m.Replacement != nil:
			part["name"] = m.Replacement.Path
			part["version"] = m.Replacement.Version
			part["properties"] = []object{prop("requested-module", m.Path), prop("requested-version", m.Version)}
		default:
			part["version"] = m.Version
		}
		components = append(components, part)
	}
	return json.Marshal(object{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": object{
			"timestamp": proof.RecordedAt,
			"component": object{"type": "container", "bom-ref": "artifact", "name": proof.ArtifactID,
				"version": proof.ManifestDigest, "hashes": hashes(proof.ManifestDigest)},
			"properties": []object{prop("inventory", "go-linked-modules"), prop("source-digest", proof.SourceDigest),
				prop("input-digest", proof.InputDigest), prop("pipeline-revision", proof.RevisionDigest),
				prop("toolchain-digest", proof.Toolchain), prop("signer-digest", proof.SignerDigest)},
		},
		"components":   components,
		"compositions": []object{{"aggregate": "incomplete", "assemblies": []string{"artifact"}}},
	})
}
