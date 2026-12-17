package main

import (
	"context"
	"encoding/json"
	"os"

	"github.com/xiak/matrix/app/service/businessaudit/internal/data/identity"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
)

func newLinks(l postgres.Ledger, bindings []identity.Binding) (usecase.IdentityLinks, func(), error) {
	links := usecase.IdentityLinks{Space: l.Space, Store: l, Trusted: map[string]usecase.Identity{}}
	var providers []*identity.Provider
	closeAll := func() {
		for _, p := range providers {
			p.Close()
		}
	}
	revisions := map[string]bool{}
	for _, b := range bindings {
		if b.Enterprise != l.Space || revisions[b.Revision] {
			closeAll()
			return links, nil, domain.Denied
		}
		p, err := identity.New(b)
		if err != nil {
			closeAll()
			return links, nil, err
		}
		revisions[b.Revision] = true
		providers = append(providers, p)
		links.Trusted[b.ID()] = p
	}
	return links, closeAll, nil
}

func bind(ctx context.Context, links usecase.IdentityLinks, op postgres.Operator, bindings []identity.Binding) error {
	var request struct {
		Space         string `json:"space"`
		Expected      int64  `json:"expectedGeneration"`
		Reference     string `json:"reference"`
		Prior         string `json:"priorRevision"`
		Target        string `json:"targetRevision"`
		PreviousToken string `json:"previousToken"`
		TargetToken   string `json:"targetToken"`
	}
	if err := readCommand("CHANGE_FILE", &request); err != nil {
		return err
	}
	m := domain.Mapping{Space: request.Space, Expected: request.Expected, Reference: request.Reference}
	for _, b := range bindings {
		rev, id := b.Revision, b.ID()
		if rev == request.Prior {
			m.Prior = id
		}
		if rev == request.Target {
			m.Target = id
		}
	}
	next, err := links.Switch(ctx, op, m, request.PreviousToken, request.TargetToken)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(next)
}
