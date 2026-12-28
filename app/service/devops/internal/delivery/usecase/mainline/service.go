// Package mainline coordinates an explicitly approved mainline delivery.
// Source authority, the isolated builder, persistence and the registry are
// separate capabilities. Only the publisher resolves registry credentials.
package mainline

import (
	"context"
	"errors"
	"time"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
)

type Approval struct {
	Destination domain.Destination `json:"destination"`
	RunID       devops.ResourceID  `json:"runId"`
	MergeCommit string             `json:"mergeCommit"`
}

type Service struct {
	Current func(context.Context) (Approval, domain.MainlineSource, error)
	Fetch   func(context.Context, domain.MainlineSource, string) ([]byte, error)
	Build   func(context.Context, []byte) ([]byte, error)
	Package func(domain.MainlineInput, []byte) (string, func(context.Context, bool) error, error)
	Record  func(domain.ArtifactVersion, bool) (bool, error)
}

var (
	ErrSource   = errors.New("mainline source verification failed")
	ErrBuild    = errors.New("isolated mainline build failed")
	ErrPublish  = errors.New("remote artifact not confirmed")
	ErrEvidence = errors.New("artifact evidence conflicts")
)

func (s Service) approved(ctx context.Context) (Approval, domain.MainlineSource, error) {
	a, b, err := s.Current(ctx)
	if err != nil || ctx.Err() != nil || b.Run.ID != a.RunID || domain.AuthorizeMainline(a.Destination, b.Run, b.Pipeline, b.Binding, b.Connection) != nil {
		return Approval{}, domain.MainlineSource{}, domain.ErrPublicationDenied
	}
	return a, b, nil
}

// Prepare verifies the selected source before and after compilation.
// The packaging function computes an OCI digest. No publication journal or
// registry operation is reachable from the delegated build use case.
func (s Service) Prepare(ctx context.Context, pack func(domain.MainlineInput, []byte) (string, error)) (domain.ArtifactVersion, error) {
	var none domain.ArtifactVersion
	a, source, err := s.approved(ctx)
	if err != nil {
		return none, err
	}
	archive, err := s.Fetch(ctx, source, a.MergeCommit)
	if err != nil || len(archive) == 0 {
		return none, ErrSource
	}
	input := domain.MainlineInput{
		Destination: a.Destination, RunID: a.RunID, InputDigest: source.Run.InputDigest,
		BindingDigest: source.Binding.ContentDigest, MergeCommit: a.MergeCommit,
		SourceDigest: domain.ContentDigest(archive), Toolchain: devops.Go126OfflineToolchainImageDigest,
	}
	if t := source.Run.MergeTrial; t != nil && (t.Status != "PREPARED" || t.ArchiveDigest != input.SourceDigest) {
		clear(archive)
		return none, ErrSource
	}
	id, err := input.CommandID()
	if err != nil {
		return none, err
	}
	binary, err := s.Build(ctx, archive)
	clear(archive)
	if err != nil || len(binary) == 0 {
		return none, ErrBuild
	}
	defer clear(binary)
	digest, err := pack(input, binary)
	if err != nil || devops.ValidateDigest("manifest", digest) != nil {
		return none, ErrBuild
	}
	version := domain.ArtifactVersion{ID: id, MainlineInput: input, ManifestDigest: digest}
	// A changed project, revision, instance or default branch invalidates the
	// approval even when the build finished successfully.
	current, observed, err := s.approved(ctx)
	if err != nil || current != a || observed.Run.InputDigest != input.InputDigest || !source.Run.MergeTrial.Equal(observed.Run.MergeTrial) {
		return none, domain.ErrPublicationDenied
	}
	verified, err := s.Fetch(ctx, observed, a.MergeCommit)
	if err != nil || domain.ContentDigest(verified) != input.SourceDigest {
		return none, ErrSource
	}
	clear(verified)
	return version, nil
}

func (s Service) Deliver(ctx context.Context) (domain.ArtifactVersion, error) {
	var none domain.ArtifactVersion
	ctx, cancel := context.WithTimeout(ctx, time.Duration(devops.FixedRunTimeoutSeconds)*time.Second)
	defer cancel()
	var confirm func(context.Context, bool) error
	version, err := s.Prepare(ctx, func(i domain.MainlineInput, raw []byte) (string, error) {
		digest, send, err := s.Package(i, raw)
		if err != nil || send == nil {
			return "", ErrBuild
		}
		confirm = send
		return digest, nil
	})
	if err != nil {
		return none, err
	}
	confirmed, err := s.Record(version, false)
	if err != nil {
		return none, ErrEvidence
	}
	if ctx.Err() != nil || confirm(ctx, !confirmed) != nil || ctx.Err() != nil {
		return none, ErrPublish
	}
	if ok, err := s.Record(version, true); err != nil || !ok {
		return none, ErrEvidence
	}
	return version, nil
}
