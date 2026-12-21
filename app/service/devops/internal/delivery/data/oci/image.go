// Package oci owns the closed Linux/amd64 image format and Distribution
// adapter. It never accepts a Dockerfile, source-selected tags or layer paths.
package oci

import (
	"archive/tar"
	"bytes"
	"debug/elf"
	"encoding/json"
	"errors"
	"time"

	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

const (
	manifestType       = "application/vnd.oci.image.manifest.v1+json"
	configType         = "application/vnd.oci.image.config.v1+json"
	layerType          = "application/vnd.oci.image.layer.v1.tar"
	MaxExecutableBytes = 32 << 20
)

var ErrInvalidImage = errors.New("invalid static Go artifact")

type descriptor struct {
	Type   string `json:"mediaType"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}
type blob struct {
	descriptor
	raw []byte
}

func content(media string, raw []byte) blob {
	return blob{descriptor{media, domain.ContentDigest(raw), len(raw)}, raw}
}

type Image struct {
	command                 string
	manifest, config, layer blob
}

func (i Image) Digest() string { return i.manifest.Digest }

// Build emits one reproducible scratch filesystem. Untrusted build output
// cannot supply tar metadata, a mutable base image, tags or runtime flags.
func Build(input domain.MainlineInput, binary []byte) (Image, error) {
	id, err := input.CommandID()
	if err != nil || len(binary) == 0 || len(binary) > MaxExecutableBytes {
		return Image{}, ErrInvalidImage
	}
	e, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil || e.Machine != elf.EM_X86_64 || e.Class != elf.ELFCLASS64 || e.Type != elf.ET_EXEC || e.Section(".go.buildinfo") == nil {
		return Image{}, ErrInvalidImage
	}
	for _, p := range e.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return Image{}, ErrInvalidImage
		}
	}
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	if writer.WriteHeader(&tar.Header{Name: "app", Typeflag: tar.TypeReg, Mode: 0555, Size: int64(len(binary)), ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatUSTAR}) != nil {
		return Image{}, ErrInvalidImage
	}
	if _, err := writer.Write(binary); err != nil || writer.Close() != nil {
		return Image{}, ErrInvalidImage
	}
	layer := content(layerType, data.Bytes())
	raw, err := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{
		"User": "65532:65532", "Entrypoint": []string{"/app"}, "Labels": map[string]string{"org.opencontainers.image.revision": input.MergeCommit, "com.xiak.matrix.artifact": id}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{layer.Digest}}})
	if err != nil {
		return Image{}, ErrInvalidImage
	}
	config := content(configType, raw)
	raw, err = json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "config": config.descriptor, "layers": []descriptor{layer.descriptor}})
	if err != nil {
		return Image{}, ErrInvalidImage
	}
	return Image{id, content(manifestType, raw), config, layer}, nil
}
