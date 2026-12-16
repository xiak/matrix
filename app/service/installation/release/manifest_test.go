package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCurrentDatabaseProfile(t *testing.T) {
	want := DatabaseProfile{
		Compatibility:    "identical-authority-profile",
		Authorities:      AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 9},
		ContractRevision: 41,
	}
	if got := CurrentDatabaseProfile(); got != want {
		t.Fatalf("current database profile = %#v, want %#v", got, want)
	}
}

func TestReadTrustRootFileUsesExactCanonicalRegularFile(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	trust, err := NewTrustRoot("xiak-release-2026", publicKey)
	if err != nil {
		t.Fatalf("create release trust root: %v", err)
	}
	content, err := EncodeTrustRoot(trust)
	if err != nil {
		t.Fatalf("encode release trust root: %v", err)
	}
	target := filepath.Join(t.TempDir(), "release-trust.json")
	if err := os.WriteFile(target, content, 0o600); err != nil {
		t.Fatalf("write release trust root: %v", err)
	}
	read, decoded, err := ReadTrustRootFile(target)
	if err != nil || !slices.Equal(read, content) || decoded != trust {
		t.Fatalf("read trust root = %#v / %v", decoded, err)
	}

	link := filepath.Join(t.TempDir(), "release-trust.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links are unavailable to this test user: %v", err)
	}
	if _, _, err := ReadTrustRootFile(link); err == nil {
		t.Fatal("linked trust root must fail")
	}
}

func TestManifestCanonicalSignatureAndTamperRejection(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	trust, err := NewTrustRoot("xiak-release-2026", publicKey)
	if err != nil {
		t.Fatalf("create release trust root: %v", err)
	}
	trustBytes, err := EncodeTrustRoot(trust)
	if err != nil {
		t.Fatalf("encode release trust root: %v", err)
	}
	manifest := validManifest()
	manifestBytes, err := EncodeCanonical(manifest)
	if err != nil {
		t.Fatalf("encode release manifest: %v", err)
	}
	signature := ed25519.Sign(privateKey, manifestBytes)
	verified, err := Verify(manifestBytes, signature, trustBytes)
	if err != nil || verified.Release.ID != manifest.Release.ID {
		t.Fatalf("verify release manifest = %#v / %v", verified.Release, err)
	}

	pretty, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("pretty encode manifest: %v", err)
	}
	if _, err := Verify(pretty, ed25519.Sign(privateKey, pretty), trustBytes); err == nil {
		t.Fatal("non-canonical manifest must fail even with a valid signature")
	}
	tampered := append([]byte(nil), manifestBytes...)
	index := strings.Index(string(tampered), "build-gate-a")
	if index < 0 {
		t.Fatal("manifest fixture does not contain build identity")
	}
	tampered[index] = 'B'
	if _, err := Verify(tampered, signature, trustBytes); err == nil {
		t.Fatal("tampered manifest must fail signature verification")
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other release key: %v", err)
	}
	otherTrust, err := NewTrustRoot("xiak-release-2026", otherPublic)
	if err != nil {
		t.Fatalf("create other trust root: %v", err)
	}
	otherTrustBytes, _ := EncodeTrustRoot(otherTrust)
	if _, err := Verify(manifestBytes, signature, otherTrustBytes); err == nil {
		t.Fatal("another public key must not verify the release")
	}
}

func TestInstalledManifestAdmitsOnlyAcceptedProductlessPredecessor(t *testing.T) {
	legacy := validLegacyProductlessManifest()
	content := encodeLegacyProductlessForTest(t, legacy)
	if _, err := DecodeCanonical(content); err == nil {
		t.Fatal("strict candidate decoder admitted the productless predecessor")
	}
	decoded, err := DecodeInstalledCanonical(content)
	if err != nil || !IsLegacyProductlessManifest(decoded) ||
		decoded.Release.ID != legacy.Release.ID || decoded.Products != nil {
		t.Fatalf("decode installed predecessor = %#v / %v", decoded, err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate predecessor signing key: %v", err)
	}
	trust, err := NewTrustRoot(legacy.Signer.KeyID, publicKey)
	if err != nil {
		t.Fatalf("create predecessor trust root: %v", err)
	}
	trustBytes, err := EncodeTrustRoot(trust)
	if err != nil {
		t.Fatalf("encode predecessor trust root: %v", err)
	}
	if _, err := VerifyInstalled(
		content, ed25519.Sign(privateKey, content), trustBytes,
	); err != nil {
		t.Fatalf("verify signed installed predecessor: %v", err)
	}
	if _, err := Verify(content, ed25519.Sign(privateKey, content), trustBytes); err == nil {
		t.Fatal("strict candidate verifier admitted the productless predecessor")
	}

	wrongLineage := legacy
	wrongLineage.Release.SourceCommit = strings.Repeat("b", 40)
	wrongLineage.Release.ID = "matrix-v0.1.0-" + wrongLineage.Release.SourceCommit[:12]
	if _, err := DecodeInstalledCanonical(
		encodeLegacyProductlessForTest(t, wrongLineage),
	); err == nil {
		t.Fatal("an unaccepted productless source lineage must fail")
	}
	wrongInventory := legacy
	wrongInventory.Images = slices.Clone(legacy.Images)
	wrongInventory.Images[4].HealthContract = "matrix-ui-ready-v1"
	if _, err := DecodeInstalledCanonical(
		encodeLegacyProductlessForTest(t, wrongInventory),
	); err == nil {
		t.Fatal("a changed predecessor image contract must fail")
	}
	pretty, err := json.MarshalIndent(legacyProductlessFromManifest(legacy), "", "  ")
	if err != nil {
		t.Fatalf("pretty encode predecessor manifest: %v", err)
	}
	if _, err := DecodeInstalledCanonical(pretty); err == nil {
		t.Fatal("a non-canonical predecessor manifest must fail")
	}
}

func TestManifestRejectsUnsafeOrIncompleteInventory(t *testing.T) {
	tests := map[string]func(*Manifest){
		"path traversal": func(value *Manifest) {
			value.Files[0].Path = "../bin/mx"
		},
		"case-fold collision": func(value *Manifest) {
			value.Files = append(value.Files, File{
				Path: "docs/OPERATOR.md", MediaType: mediaMarkdown,
				Size: 1, SHA256: digest('d'),
			})
		},
		"duplicate path": func(value *Manifest) {
			value.Files = append(value.Files, value.Files[len(value.Files)-1])
		},
		"payload metadata": func(value *Manifest) {
			value.Files[0].Size = 0
		},
		"missing IAM product authorization": func(value *Manifest) {
			value.Files = slices.DeleteFunc(value.Files, func(file File) bool {
				return file.Path == IAMProductAuthorizationPath
			})
		},
		"IAM product authorization media": func(value *Manifest) {
			for index := range value.Files {
				if value.Files[index].Path == IAMProductAuthorizationPath {
					value.Files[index].MediaType = mediaPlainText
				}
			}
		},
		"missing image": func(value *Manifest) {
			value.Images = value.Images[:len(value.Images)-1]
		},
		"image identity": func(value *Manifest) {
			value.Images[0].ImageID = "apisix:latest"
		},
		"source identity": func(value *Manifest) {
			value.Images[0].SourceDigest = "apisix:latest"
		},
		"missing local reference": func(value *Manifest) {
			value.Images[0].LocalReference = ""
		},
		"mutable local reference": func(value *Manifest) {
			value.Images[0].LocalReference = "matrix.local/matrix/apisix:latest"
		},
		"mismatched local reference": func(value *Manifest) {
			value.Images[0].LocalReference = LocalImageReference(
				value.Images[0].Component, value.Images[1].SourceDigest,
			)
		},
		"duplicate local reference": func(value *Manifest) {
			value.Images[1].LocalReference = value.Images[0].LocalReference
		},
		"duplicate image identity": func(value *Manifest) {
			value.Images[1].ImageID = value.Images[0].ImageID
		},
		"duplicate source identity": func(value *Manifest) {
			value.Images[1].SourceDigest = value.Images[0].SourceDigest
		},
		"architecture": func(value *Manifest) {
			value.Host.Architecture = "arm64"
		},
		"signer": func(value *Manifest) {
			value.Signer.Algorithm = "RSA"
		},
		"health contract": func(value *Manifest) {
			value.Images[1].HealthContract = "ready"
		},
		"image purpose": func(value *Manifest) {
			value.Images[0].Purpose = ImageWorkload
		},
		"previous release": func(value *Manifest) {
			value.Release.PreviousID = "matrix-v0.0.9-0123456789ab"
		},
		"previous release identity": func(value *Manifest) {
			value.Release.PreviousVersion = "v0.0.9"
			value.Release.PreviousID = "matrix-v0.0.9-not-a-commit"
		},
		"missing IAM schema":                     func(value *Manifest) { value.Database.Authorities.IAM = 0 },
		"missing Audit schema":                   func(value *Manifest) { value.Database.Authorities.Audit = 0 },
		"missing PaaS schema":                    func(value *Manifest) { value.Database.Authorities.PaaS = 0 },
		"missing authority contract":             func(value *Manifest) { value.Database.ContractRevision = 0 },
		"unbounded schema":                       func(value *Manifest) { value.Database.Authorities.PaaS = 9007199254740992 },
		"mixed scalar and authority profile":     func(value *Manifest) { value.Database.SchemaVersion = 1 },
		"unproved compatibility":                 func(value *Manifest) { value.Database.Compatibility = "expand-contract-n-minus-one" },
		"legacy envelope with authority profile": func(value *Manifest) { value.APIVersion = LegacyManifestAPIVersion },
		"new envelope with legacy scalar": func(value *Manifest) {
			value.Database = DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := validManifest()
			mutate(&value)
			if _, err := EncodeCanonical(value); err == nil {
				t.Fatal("invalid release manifest must fail")
			}
		})
	}
}

func TestPublishedManifestCanonicalDatabaseBytesRemainVerifiable(t *testing.T) {
	manifest := validManifest()
	current, err := EncodeCanonical(manifest)
	if err != nil {
		t.Fatal(err)
	}
	currentDatabase, err := json.Marshal(manifest.Database)
	if err != nil {
		t.Fatal(err)
	}
	// These are the database fields and order in the published Phase 1 v1
	// format. The rest of the signed envelope/payload contract is unchanged.
	legacyBytes := bytes.Replace(current, []byte(ManifestAPIVersion), []byte(LegacyManifestAPIVersion), 1)
	legacyBytes = bytes.Replace(legacyBytes,
		append([]byte(`"database":`), currentDatabase...),
		[]byte(`"database":{"schemaVersion":1,"compatibility":"expand-contract-n-minus-one"}`), 1)
	legacy, err := DecodeCanonical(legacyBytes)
	if err != nil || legacy.Database.SchemaVersion != 1 || legacy.Database.Authorities != (AuthoritySchemas{}) {
		t.Fatalf("decode published database format: %#v / %v", legacy.Database, err)
	}
	roundTrip, err := EncodeCanonical(legacy)
	if err != nil || !bytes.Equal(roundTrip, legacyBytes) {
		t.Fatalf("published canonical bytes changed: %v", err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustRoot(legacy.Signer.KeyID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	trustBytes, err := EncodeTrustRoot(trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(legacyBytes, ed25519.Sign(privateKey, legacyBytes), trustBytes); err != nil {
		t.Fatalf("verify published manifest: %v", err)
	}
}

func TestManifestAdmitsOnlyForwardSemanticSuccessors(t *testing.T) {
	tests := []struct {
		name     string
		previous string
		target   string
		valid    bool
	}{
		{name: "minor", previous: "v0.1.0", target: "v0.2.0", valid: true},
		{name: "downgrade", previous: "v0.2.0", target: "v0.1.0"},
		{name: "stable to prerelease", previous: "v0.2.0", target: "v0.2.0-rc.1"},
		{name: "prerelease to stable", previous: "v0.2.0-rc.1", target: "v0.2.0", valid: true},
		{name: "prerelease increment", previous: "v0.2.0-rc.1", target: "v0.2.0-rc.2", valid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := validManifest()
			manifest.Release.Version = test.target
			manifest.Release.ID = "matrix-" + test.target + "-" + manifest.Release.SourceCommit[:12]
			manifest.Release.PreviousVersion = test.previous
			manifest.Release.PreviousID = "matrix-" + test.previous + "-0123456789ab"
			_, err := EncodeCanonical(manifest)
			if (err == nil) != test.valid {
				t.Fatalf("successor validation error = %v, valid=%t", err, test.valid)
			}
		})
	}
}

func TestManifestStrictDecodersRejectUnknownMetadataAndSignatureShape(t *testing.T) {
	manifestBytes, err := EncodeCanonical(validManifest())
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	withUnknown := append([]byte(nil), manifestBytes[:len(manifestBytes)-1]...)
	withUnknown = append(withUnknown, []byte(`,"unknown":true}`)...)
	if _, err := DecodeCanonical(withUnknown); err == nil {
		t.Fatal("unknown release metadata must fail")
	}
	iamField := fmt.Sprintf(`"iam":%d`, validManifest().Database.Authorities.IAM)
	for _, field := range []string{
		iamField + "," + iamField, `"iam":null`, `"iam":-1`, iamField + ".0",
		iamField + `,"unregisteredAuthority":2`,
	} {
		malformed := bytes.Replace(manifestBytes, []byte(iamField), []byte(field), 1)
		if _, err := DecodeCanonical(malformed); err == nil {
			t.Fatalf("ambiguous authority schema field accepted: %s", field)
		}
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	trust, err := NewTrustRoot("xiak-release-2026", publicKey)
	if err != nil {
		t.Fatalf("create trust root: %v", err)
	}
	trustBytes, err := EncodeTrustRoot(trust)
	if err != nil {
		t.Fatalf("encode trust root: %v", err)
	}
	signature := ed25519.Sign(privateKey, manifestBytes)
	if _, err := Verify(manifestBytes, signature[:len(signature)-1], trustBytes); err == nil {
		t.Fatal("non-Ed25519 signature length must fail")
	}
	changedKeyID := validManifest()
	changedKeyID.Signer.KeyID = "other-release-key"
	changedBytes, err := EncodeCanonical(changedKeyID)
	if err != nil {
		t.Fatalf("encode changed signer manifest: %v", err)
	}
	if _, err := Verify(changedBytes, ed25519.Sign(privateKey, changedBytes), trustBytes); err == nil {
		t.Fatal("manifest signer identity must match the pinned trust root")
	}
}

func TestControlPlaneHasNoTenantServiceInventory(t *testing.T) {
	control := validManifestForProducts(nil)
	control.Kind = ControlPlaneManifestKind
	control.Database = ControlPlaneDatabaseProfile()
	encoded, err := EncodeCanonical(control)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeCanonical(encoded); err != nil || decoded.Kind != ControlPlaneManifestKind || len(decoded.Products) != 0 {
		t.Fatalf("control plane inventory could not round trip: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*Manifest)
	}{
		{"missing combined inventory", func(m *Manifest) { m.Kind = ManifestKind; m.Database = CurrentDatabaseProfile() }},
		{"business schema", func(m *Manifest) { m.Database = CurrentDatabaseProfile() }},
		{"internal component advertised", func(m *Manifest) { m.Products = []Product{{ID: "postgres"}} }},
		{"hidden tenant image", func(m *Manifest) {
			m.Files = append(slices.Clone(m.Files), File{Path: "images/rabbitmq.tar", MediaType: mediaDockerArchive, Size: 1234, SHA256: digest('a')})
			slices.SortFunc(m.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
		}},
		{"combined images", func(m *Manifest) { full := validManifest(); m.Files, m.Images = full.Files, full.Images }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := control
			test.change(&bad)
			if ValidateManifest(bad) == nil || ValidateInstalledManifest(bad) == nil {
				t.Fatal("mixed service and control-plane identities were accepted")
			}
		})
	}
}

func validManifest() Manifest {
	return validManifestForProducts([]Product{ApplicationPaaSProduct("v0.1.0")})
}

func validManifestForProducts(products []Product) Manifest {
	commit := strings.Repeat("a", 40)
	files := []File{{
		Path: "bin/mx", MediaType: mediaExecutable,
		Size: 1024, SHA256: digest('1'), Executable: true,
	}, {
		Path: IAMProductAuthorizationPath, MediaType: IAMProductAuthorizationMediaType,
		Size: 1024, SHA256: digest('9'),
	}}
	required := RequiredImages(products)
	images := make([]Image, 0, len(required))
	fixtureDigest := func(kind, component string) string {
		return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(kind+":"+component)))
	}
	for index, requirement := range required {
		archive := "images/" + requirement.Component + ".tar"
		sourceDigest := fixtureDigest("source", requirement.Component)
		files = append(files, File{
			Path: archive, MediaType: mediaDockerArchive,
			Size: 1024 + uint64(index), SHA256: fixtureDigest("archive", requirement.Component),
		})
		images = append(images, Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID: fixtureDigest("image", requirement.Component), SourceDigest: sourceDigest,
			LocalReference: LocalImageReference(requirement.Component, sourceDigest),
			OS:             "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right File) int {
		return strings.Compare(left.Path, right.Path)
	})
	return Manifest{
		APIVersion: ManifestAPIVersion, Kind: ManifestKind,
		Release: ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0",
			SourceCommit: commit, BuildID: "build-gate-a",
			CreatedAt: time.Date(2026, 8, 25, 12, 0, 0, 123000000, time.UTC),
		},
		Signer: Signer{KeyID: "xiak-release-2026", Algorithm: SignatureAlgorithm},
		Host: HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: "29.0.0",
			MinimumCompose: "2.40.0", CommandContract: "v1",
		},
		MinimumFreeBytes: minimumFreeBytes,
		Database:         CurrentDatabaseProfile(),
		Products:         products,
		TopologyDigest:   digest('f'), Files: files, Images: images,
	}
}

func validLegacyProductlessManifest() Manifest {
	commit := legacyProductlessSourceCommit
	files := []File{{
		Path: "bin/mx", MediaType: mediaExecutable,
		Size: 1024, SHA256: digest('1'), Executable: true,
	}}
	required := legacyProductlessRequiredImages()
	images := make([]Image, 0, len(required))
	fileDigests := "2345678"
	imageDigests := "89abcde"
	sourceDigests := "ef01234"
	for index, requirement := range required {
		archive := "images/" + requirement.Component + ".tar"
		files = append(files, File{
			Path: archive, MediaType: mediaDockerArchive,
			Size: 1024 + uint64(index), SHA256: digest(fileDigests[index]),
		})
		images = append(images, Image{
			Component: requirement.Component, Purpose: requirement.Purpose, ArchivePath: archive,
			ImageID: digest(imageDigests[index]), SourceDigest: digest(sourceDigests[index]),
			OS: "linux", Architecture: "amd64", HealthContract: requirement.HealthContract,
		})
	}
	slices.SortFunc(files, func(left, right File) int {
		return strings.Compare(left.Path, right.Path)
	})
	return Manifest{
		APIVersion: LegacyManifestAPIVersion, Kind: ManifestKind,
		Release: ReleaseIdentity{
			ID: "matrix-v0.1.0-" + commit[:12], Version: "v0.1.0",
			SourceCommit: commit, BuildID: "accepted-productless-release",
			CreatedAt: time.Date(2026, 8, 25, 12, 0, 0, 123000000, time.UTC),
		},
		Signer: Signer{KeyID: "xiak-release-2026", Algorithm: SignatureAlgorithm},
		Host: HostProfile{
			OS: "linux", Architecture: "amd64", MinimumDocker: legacyProductlessDocker,
			MinimumCompose: legacyProductlessCompose, CommandContract: "v1",
		},
		MinimumFreeBytes: legacyProductlessFreeBytes,
		Database:         DatabaseProfile{SchemaVersion: 1, Compatibility: "expand-contract-n-minus-one"},
		Products:         nil,
		TopologyDigest:   "sha256:6f8e3bd951426da4033b3234f2b8fcebd053a9b809d98c8a3476962062a0cf2f",
		Files:            files,
		Images:           images,
	}
}

func encodeLegacyProductlessForTest(t *testing.T, manifest Manifest) []byte {
	t.Helper()
	encoded, err := json.Marshal(legacyProductlessFromManifest(manifest))
	if err != nil {
		t.Fatalf("encode productless predecessor: %v", err)
	}
	return encoded
}

func legacyProductlessFromManifest(manifest Manifest) legacyProductlessManifest {
	return legacyProductlessManifest{
		APIVersion: manifest.APIVersion, Kind: manifest.Kind, Release: manifest.Release,
		Signer: manifest.Signer, Host: manifest.Host,
		MinimumFreeBytes: manifest.MinimumFreeBytes, Database: manifest.Database,
		TopologyDigest: manifest.TopologyDigest, Files: manifest.Files, Images: manifest.Images,
	}
}

func digest(value byte) string {
	return "sha256:" + strings.Repeat(string(value), 64)
}

func TestInstalledProductManifestsRetainSignaturesAndCannotOmitCandidateArtifacts(t *testing.T) {
	for _, count := range []int{4, 5, 6} {
		t.Run(fmt.Sprintf("%d-products", count), func(t *testing.T) {
			previous := validManifest()
			previous.Database = DatabaseProfile{Compatibility: "identical-authority-profile", Authorities: AuthoritySchemas{IAM: 88, Audit: 40, PaaS: 8}, ContractRevision: 40}
			previous.Products[0].RequiredComponents = []string{"elasticsearch", "mysql", "paas", "rabbitmq"}
			if count >= 5 {
				previous.Products[0].RequiredComponents = []string{"elasticsearch", "logstash", "mysql", "paas", "rabbitmq"}
			}
			if count == 6 {
				previous.Database = CurrentDatabaseProfile()
				previous.Products[0].RequiredComponents = []string{"elasticsearch", "kibana", "logstash", "mysql", "paas", "rabbitmq"}
			}
			previous.Images = slices.DeleteFunc(previous.Images, func(image Image) bool {
				return image.Component == "redis" || count < 6 && image.Component == "kibana" || count == 4 && image.Component == "logstash"
			})
			previous.Files = slices.DeleteFunc(previous.Files, func(file File) bool {
				return file.Path == "images/redis.tar" || count < 6 && file.Path == "images/kibana.tar" || count == 4 && file.Path == "images/logstash.tar"
			})
			previous.TopologyDigest = "sha256:1744ab1eed4536c0aaa99a8e8b2b0bb6328b67139bafcf431996f4800883575f"
			if count == 5 {
				previous.TopologyDigest = "sha256:14d8147b81e9a642c798a6a043c56265d770c0b433e9146729a022291aaaf52d"
			}
			if count == 6 {
				previous.TopologyDigest = "sha256:a5e88ed17c95e286c9b028d10a669f459f2c280612bc37314fbcf152ec840c6c"
			}
			if ValidateManifest(previous) == nil {
				t.Fatal("new release omitted required product images")
			}
			if err := ValidateInstalledManifest(previous); err != nil {
				t.Fatal(err)
			}
			content, err := json.Marshal(previous)
			if err != nil {
				t.Fatal(err)
			}
			publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			trust, err := NewTrustRoot(previous.Signer.KeyID, publicKey)
			if err != nil {
				t.Fatal(err)
			}
			trustBytes, err := EncodeTrustRoot(trust)
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(privateKey, content)
			if _, err := VerifyInstalled(content, signature, trustBytes); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(content, signature, trustBytes); err == nil {
				t.Fatal("installed predecessor became a new candidate")
			}
			signature[0] ^= 1
			if _, err := VerifyInstalled(content, signature, trustBytes); err == nil {
				t.Fatal("installed predecessor bypassed signature verification")
			}
			previous.Products[0].RequiredComponents = ApplicationPaaSProduct(previous.Products[0].Version).RequiredComponents
			if ValidateInstalledManifest(previous) == nil {
				t.Fatal("current product declaration with missing image accepted")
			}
		})
	}
}
