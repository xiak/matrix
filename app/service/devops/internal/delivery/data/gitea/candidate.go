package gitea

import (
	"context"
	"errors"
	"io"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/sourcearchive"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/sourceacquisition"
)

// trialAncestor follows parent edges, never commit dates. A shallow boundary is
// safe only below a proved common ancestor. Never choose among competing bases.
func trialAncestor(ctx context.Context, repo *git.Repository, target, head *object.Commit) (*object.Commit, error) {
	unavailable := sourceacquisition.ErrSourceUnavailable
	if head.Hash == target.Hash {
		return nil, unavailable
	}
	objects := map[plumbing.Hash]*object.Commit{target.Hash: target, head.Hash: head}
	seen := make(map[plumbing.Hash]uint8)
	budget := 8192
	for i, tip := range []*object.Commit{head, target} {
		side := uint8(1 << i)
		queue := []plumbing.Hash{tip.Hash}
		for len(queue) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			hash := queue[0]
			queue = queue[1:]
			if seen[hash]&side != 0 {
				continue
			}
			if i == 0 && hash == target.Hash {
				return target, nil
			}
			if i == 1 && hash == head.Hash {
				return nil, unavailable
			}
			seen[hash] |= side
			c, ok := objects[hash]
			if !ok {
				var err error
				c, err = repo.CommitObject(hash)
				if err != nil && !errors.Is(err, plumbing.ErrObjectNotFound) {
					return nil, unavailable
				}
				objects[hash] = c
			}
			if c != nil {
				budget -= len(c.ParentHashes)
				if budget < 0 {
					return nil, unavailable
				}
				queue = append(queue, c.ParentHashes...)
			}
		}
	}
	older := make(map[plumbing.Hash]bool)
	for hash, mark := range seen {
		if c := objects[hash]; mark == 3 && c != nil {
			for _, p := range c.ParentHashes {
				older[p] = true
			}
		}
	}
	var base *object.Commit
	for hash, mark := range seen {
		if older[hash] {
			continue
		}
		if objects[hash] == nil || mark == 3 && base != nil {
			return nil, unavailable
		}
		if mark == 3 {
			base = objects[hash]
		}
	}
	if base == nil {
		return nil, unavailable
	}
	return base, nil
}

func archiveCandidate(ctx context.Context, repo *git.Repository, target, head *object.Commit, out io.Writer) (sourcearchive.Content, error) {
	empty := sourcearchive.Content{}
	base, err := trialAncestor(ctx, repo, target, head)
	if err != nil {
		return empty, err
	}
	if base.Hash == target.Hash {
		content, err := archiveCommit(ctx, repo, head, out)
		if err != nil {
			return empty, err
		}
		content.MergeBase = base.Hash.String()
		return content, nil
	}
	var snapshots [3][]sourcearchive.File
	for i, c := range []*object.Commit{base, target, head} {
		tree, err := c.Tree()
		if err != nil {
			return empty, fetchFailure(ctx, err)
		}
		var state treeWalkState
		if err := collectSourceFiles(ctx, repo, tree, "", 0, &state); err != nil {
			return empty, fetchFailure(ctx, err)
		}
		snapshots[i] = state.files
	}
	files, err := sourcearchive.Merge(snapshots[0], snapshots[1], snapshots[2])
	if err != nil {
		if errors.Is(err, sourcearchive.ErrPathConflict) {
			return empty, sourcearchive.ErrPathConflict
		}
		return empty, fetchFailure(ctx, err)
	}
	content, err := sourcearchive.Write(ctx, out, files)
	if err != nil {
		return empty, fetchFailure(ctx, err)
	}
	content.MergeBase = base.Hash.String()
	return content, nil
}
