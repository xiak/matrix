package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	redis "github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/quorum"
	"github.com/xiak/matrix/app/service/notification/internal/data/delivery"
	journal "github.com/xiak/matrix/app/service/notification/internal/data/redis"
	"github.com/xiak/matrix/app/service/notification/internal/domain"
)

type protection struct {
	Site      uint64        `json:"site"`
	Group     string        `json:"group"`
	Listen    string        `json:"listen"`
	Contract  string        `json:"contract"`
	Voters    []quorum.Peer `json:"voters"`
	Bootstrap bool          `json:"bootstrap"`
}

// Both serving sites must have the same authorization, channel and
// credential bindings. The witness sees only a digest, never the routes.
func (p protection) open(ctx context.Context, keyFile string, c *redis.Client, routes delivery.Routes) (*journal.Replica, func(context.Context) error, error) {
	hash, e := hex.DecodeString(p.Contract)
	if !domain.ValidKey(p.Group) || e != nil || len(hash) != 32 || p.Listen == "" {
		return nil, nil, domain.Invalid
	}
	if p.Site != 3 {
		source, err := json.Marshal(routes)
		var normalized map[string]any
		if err != nil || json.Unmarshal(source, &normalized) != nil {
			return nil, nil, domain.Invalid
		}
		encoded, err := json.Marshal(normalized)
		if err != nil || !routes.Elastic || routes.OperatorDigest == "" || len(routes.Subscriptions) > 64 || fmt.Sprintf("%x", sha256.Sum256(encoded)) != p.Contract {
			return nil, nil, domain.Invalid
		}
	}
	key, e := processconfig.ReadFile(keyFile, 32768, true)
	if e != nil {
		return nil, nil, e
	}
	defer clear(key)
	b, e := json.Marshal([]any{"matrix.notification.protection.v1", p.Group, p.Contract, p.Voters})
	if e != nil {
		return nil, nil, e
	}
	binding := fmt.Sprintf("%x", sha256.Sum256(b))
	v, e := quorum.New(p.Site, p.Voters, key, binding)
	if e != nil {
		return nil, nil, e
	}
	log, e := journal.OpenVotes(ctx, c, fmt.Sprintf("%s/%d", binding, p.Site), p.Bootstrap)
	if e != nil {
		return nil, nil, e
	}
	// Each handoff needs a claim, a fresh read proof and a committed
	// outcome. Allow the whole inflight window to cross the WAN.
	listen := func(ctx context.Context) error { return v.Listen(ctx, log, p.Listen, 8) }
	if p.Site == 3 {
		return nil, listen, nil
	}
	var names []string
	for k := range routes.Subscriptions {
		names = append(names, k)
	}
	slices.Sort(names)
	replica, e := journal.NewReplica(ctx, log, v, p.Site, names)
	return replica, listen, e
}

func supervise(ctx context.Context, jobs ...func(context.Context) error) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(jobs))
	for _, run := range jobs {
		go func() { results <- run(child) }()
	}
	first := <-results
	cancel()
	for range len(jobs) - 1 {
		<-results
	}
	if ctx.Err() == nil && first == nil {
		return domain.Invalid
	}
	return first
}
