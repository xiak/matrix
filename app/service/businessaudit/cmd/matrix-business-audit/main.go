package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	notification "github.com/xiak/matrix/api/notification/v1"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/identity"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/witness"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "business audit startup or execution failed")
		os.Exit(1)
	}
}

func (c reviewConfig) bindings() []identity.Binding {
	return append([]identity.Binding{c.Identity}, c.Alternates...)
}

type reviewConfig struct {
	Alternates    []identity.Binding `json:"alternates,omitempty"`
	ExportKeyFile string             `json:"exportKeyFile,omitempty"`
	Identity      identity.Binding   `json:"identity"`
	Checkpoints   witness.Directory  `json:"checkpoints"`
	Query         elk.Access         `json:"query"`
}
type workspace struct {
	Notifications *notification.Binding `json:"notifications,omitempty"`
	Relocation    *relocation           `json:"relocation,omitempty"`
	Review        *reviewConfig         `json:"review,omitempty"`
	Projection    *elk.Config           `json:"projection,omitempty"`
	ID            string                `json:"id"`
	DSN           string                `json:"dsn"`
	Plan          domain.Plan           `json:"plan"`
	Approved      []domain.Plan         `json:"approvedPlans,omitempty"`
	Sources       []struct {
		ID         string    `json:"id"`
		Credential string    `json:"credential"`
		Audience   string    `json:"audience"`
		ExpiresAt  time.Time `json:"expiresAt"`
		Actions    []string  `json:"actions"`
	} `json:"sources"`
}

// Each revision has one immutable set of approved values. Changes may
// select only a full reviewed tuple from the operator's protected config.
func (w workspace) permits(plan domain.Plan) bool {
	valid := plan == w.Plan
	revisions := map[string]bool{w.Plan.Revision: true}
	for _, candidate := range w.Approved {
		if !candidate.Valid() || candidate.Tier != w.Plan.Tier || revisions[candidate.Revision] || (candidate.MaxExport > 0 && w.Plan.MaxExport == 0) {
			return false
		}
		revisions[candidate.Revision] = true
		valid = valid || candidate == plan
	}
	return valid && plan.Valid()
}

func env(key string) string { return os.Getenv("MATRIX_BUSINESS_AUDIT_" + key) }

func run(ctx context.Context, args []string) error {
	var cfg struct {
		Workspaces []workspace `json:"workspaces"`
	}
	raw, err := processconfig.ReadFile(env("CONFIG_FILE"), 1<<20, true)
	if err != nil {
		return err
	}
	if len(args) == 1 && (args[0] == "protect" || args[0] == "provision-protection" || args[0] == "protection-route") {
		defer clear(raw)
		return protect(ctx, raw, args[0])
	}
	if len(args) == 1 && args[0] == "receive" {
		defer clear(raw)
		return receive(ctx, raw)
	}
	err = contractjson.DecodeObjectBytes(raw, 1<<20, &cfg)
	clear(raw)
	if err != nil || len(cfg.Workspaces) == 0 {
		return domain.Invalid
	}
	if len(args) == 1 && args[0] == "route" {
		if len(cfg.Workspaces) != 1 || cfg.Workspaces[0].Relocation == nil || cfg.Workspaces[0].Relocation.Link == nil {
			return domain.Denied
		}
		route, err := cfg.Workspaces[0].binding()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, route)
		return err
	}
	seal := len(args) == 3 && args[0] == "checkpoint"
	if !seal && env("CHECKPOINT_SEED_FILE") != "" {
		return domain.Denied
	}
	rebuild := len(args) == 3 && args[0] == "rebuild"
	var setup *pgxpool.Pool
	switching := len(args) == 2 && args[0] == "bind"
	manage := switching || len(args) == 2 && args[0] == "subscription"
	if !manage && (env("CHANGE_FILE") != "" || env("ERASE_KEY_FILE") != "") {
		return domain.Denied
	}
	upgrade := len(args) == 2 && args[0] == "upgrade"
	relocate := len(args) == 1 && args[0] == "relocate"
	if relocate || manage || upgrade || len(args) == 1 && args[0] == "provision" {
		dsn, err := processconfig.ReadText(env("PROVISION_DSN_FILE"), 16384, true)
		if err != nil {
			return err
		}
		setup, err = pgxpool.New(ctx, dsn)
		if err != nil {
			return err
		}
		defer setup.Close()
	} else if (len(args) != 0 && !rebuild && !seal) || env("PROVISION_DSN_FILE") != "" {
		return domain.Denied
	}

	ledgers := map[string]postgres.Ledger{}
	var registrations []nethttp.Registration
	reviewers := map[string]usecase.Reviewer{}
	proofs := map[string]witness.Directory{}
	exporters := map[string]usecase.Exporter{}
	var deliveries []usecase.Delivery
	var moves []*usecase.Relocation
	endpoints := map[string]bool{}
	var sharedPool *elk.Config
	sharedIndexes := map[string]bool{}
	keys := map[string]bool{}
	// The same customer application can introspect sessions for several
	// enterprises. Never share its credential with another client or issuer.
	clients := map[string][5]string{}
	for _, ws := range cfg.Workspaces {
		if ws.Review == nil {
			continue
		}
		for _, binding := range ws.Review.bindings() {
			client := [5]string{binding.Kind, binding.Issuer, binding.Endpoint, binding.Client, binding.Audience}
			if other, ok := clients[binding.Credential]; ok && client != other {
				return domain.Invalid
			}
			clients[binding.Credential] = client
			keys[binding.Credential] = true
		}
	}
	for _, ws := range cfg.Workspaces {
		if _, ok := ledgers[ws.ID]; ok || !domain.ValidID(ws.ID) || !ws.permits(ws.Plan) || len(ws.Sources) == 0 || ws.DSN == "" {
			return domain.Invalid
		}
		pool, err := pgxpool.New(ctx, ws.DSN)
		if err != nil {
			return err
		}
		defer pool.Close()
		l := postgres.Ledger{Pool: pool, Space: ws.ID, Authority: postgres.Authority{Directory: env("POLICY_DIR")}}
		if ws.Projection != nil {
			l.Authority.Index = ws.Projection.Index
		}
		if ws.Review != nil {
			l.Authority.InitialIdentity = ws.Review.Identity.ID()
		}
		l.Authority.Route, err = ws.binding()
		if err != nil {
			return err
		}
		if ws.Relocation != nil && len(cfg.Workspaces) != 1 {
			return domain.Invalid
		}
		if ws.Relocation != nil && ws.Relocation.Link != nil {
			l.Authority.Stream = ws.Sources[0].ID
		}
		if relocate {
			return ws.relocate(ctx, setup, l.Authority)
		}
		ledgers[ws.ID] = l
		if upgrade && args[1] == ws.ID {
			return (postgres.Operator{Admin: setup, Authority: l.Authority}).Upgrade(ctx, ws.ID, pool.Config().ConnConfig.User)
		}
		var projection, replica *elk.Projection
		var moving *usecase.Relocation
		var index usecase.Projection
		if !ws.Plan.PermitsSearch(ws.Projection != nil, ws.Projection != nil && ws.Projection.Shared != nil) {
			return domain.Invalid
		}
		if c := ws.Projection; c != nil {
			shared := c.Shared != nil
			if shared && c.Shared.Space != ws.ID {
				return domain.Invalid
			}
			// One explicitly bound shared pool per process. Every searchable
			// index and client credential is private to a workspace.
			reuse := shared && sharedPool != nil
			if reuse && (sharedPool.Input != c.Input || sharedPool.Search != c.Search || sharedPool.Ingest != c.Ingest || sharedPool.Shared.Transit != c.Shared.Transit || sharedPool.Shared.Transfer != c.Shared.Transfer) {
				return domain.Invalid
			}
			if !reuse {
				if endpoints[c.Input] || endpoints[c.Search] || keys[c.Ingest.Password] {
					return domain.Invalid
				}
				keys[c.Ingest.Password] = true
				if shared {
					if keys[c.Shared.Transfer.Password] {
						return domain.Invalid
					}
					keys[c.Shared.Transfer.Password] = true
					sharedPool = c
				}
			}
			if keys[c.Verify.Password] {
				return domain.Invalid
			}
			keys[c.Verify.Password] = true
			if shared {
				if sharedIndexes[c.Index] {
					return domain.Invalid
				}
				sharedIndexes[c.Index] = true
				for _, k := range []string{c.Shared.Append.Password, c.Shared.Key} {
					if keys[k] {
						return domain.Invalid
					}
					keys[k] = true
				}
			}
			projection, err = elk.New(*c)
			if err != nil {
				return err
			}
			defer projection.Close()
			index = projection
			selected := projection
			var targetQuery *elk.Access
			if alt := ws.Relocation; alt != nil {
				var route usecase.Relocation
				if alt.Link != nil {
					box, e := ws.mailbox()
					if e != nil || keys[alt.Link.Key] {
						return domain.Denied
					}
					keys[alt.Link.Key] = true
					route = usecase.Relocation{Space: ws.ID, Store: l, Origin: projection, Regional: &usecase.Regional{Store: l, Replicate: box.Send}}
				} else {
					replica, err = elk.New(alt.Projection)
					if err != nil {
						return err
					}
					defer replica.Close()
					route, err = ws.relocationWorker(l, projection, replica, keys)
					if err != nil {
						return err
					}
				}
				moving = &route
				moves = append(moves, moving)
				index = moving
				if setup == nil {
					active, e := route.Selected(ctx)
					if e != nil {
						return e
					}
					if active {
						selected = replica
						targetQuery = alt.Query
					}
				}
			}
			if ws.Plan.Tier != "" && setup == nil && selected != nil {
				var query *elk.Access
				if ws.Review != nil {
					query = &ws.Review.Query
				}
				if targetQuery != nil {
					query = targetQuery
				}
				if err := selected.CheckAccess(ctx, query); err != nil {
					return err
				}
			}
			endpoints[c.Input], endpoints[c.Search] = true, true
		}
		if manage && !switching && args[1] == ws.ID {
			var change domain.Change
			if err = readCommand("CHANGE_FILE", &change); err != nil || change.Space != ws.ID {
				return domain.Denied
			}
			if change.Terms != nil && !ws.permits(*change.Terms) {
				return domain.Denied
			}
			var erase func(context.Context, string) error
			if projection != nil && change.Action == "purge" {
				if l.Authority.Stream != "" {
					return domain.Denied
				}
				var credential elk.Access
				if err = readCommand("ERASE_KEY_FILE", &credential); err != nil {
					return err
				}
				var second elk.Access
				if replica != nil {
					if err := readCommand("REPLICA_ERASE_KEY_FILE", &second); err != nil {
						return err
					}
				}
				erase = func(ctx context.Context, index string) error {
					if replica != nil {
						if err := replica.Erase(ctx, index, second); err != nil {
							return err
						}
					}
					return projection.Erase(ctx, index, credential)
				}
			}
			result, err := usecase.ChangeSubscription(ctx, postgres.Operator{Admin: setup, Authority: l.Authority}, change, time.Now, erase)
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		if rc := ws.Review; rc != nil {
			if projection == nil || !rc.Checkpoints.Valid() || keys[rc.Query.Password] {
				return domain.Invalid
			}
			keys[rc.Query.Password] = true
			idp, closeBindings, err := newLinks(l, rc.bindings())
			if err != nil {
				return err
			}
			defer closeBindings()
			if switching && args[1] == ws.ID {
				return bind(ctx, idp, postgres.Operator{Admin: setup, Authority: l.Authority}, rc.bindings())
			}
			search, err := projection.Reader(rc.Query)
			if err != nil {
				return err
			}
			key := make([]byte, 32)
			if _, err = rand.Read(key); err != nil {
				return err
			}
			var sources []string
			for _, s := range ws.Sources {
				sources = append(sources, s.ID)
			}
			var view usecase.IndexView = search
			if moving != nil {
				moving.Primary = search
				view = moving
			}
			reviewers[ws.ID] = usecase.Reviewer{Slots: new(usecase.QuerySlots), Space: ws.ID, Sources: sources, Identity: idp, Store: l, Index: view, Witness: rc.Checkpoints, CursorKey: key}
			proofs[ws.ID] = rc.Checkpoints
			if ws.Plan.MaxExport != 0 || rc.ExportKeyFile != "" {
				if ws.Plan.MaxExport == 0 || rc.ExportKeyFile == "" {
					return domain.Invalid
				}
				if len(args) == 0 {
					raw, err := processconfig.ReadText(rc.ExportKeyFile, 64, true)
					if err != nil || keys[raw] {
						return domain.Invalid
					}
					seed, err := hex.DecodeString(raw)
					if err != nil || len(seed) != ed25519.SeedSize {
						return domain.Invalid
					}
					pk := ed25519.NewKeyFromSeed(seed)
					clear(seed)
					defer clear(pk)
					if hex.EncodeToString(pk.Public().(ed25519.PublicKey)) == rc.Checkpoints.Public {
						return domain.Invalid
					}
					keys[raw] = true
					exporters[ws.ID] = usecase.Exporter{Review: reviewers[ws.ID], Jobs: l, SigningKey: pk, MaxRecords: 4096, Now: time.Now}
				}
			}
		}
		for _, src := range ws.Sources {
			if keys[src.Credential] {
				return domain.Invalid
			}
			keys[src.Credential] = true
			i := usecase.Intake{Store: l, Source: domain.Source{Space: ws.ID, ID: src.ID, Actions: src.Actions}, Now: time.Now}
			if projection != nil {
				deliveries = append(deliveries, usecase.Delivery{Store: l, Source: i.Source, Index: index})
			}
			registrations = append(registrations, nethttp.Registration{Credential: src.Credential, Audience: src.Audience, ExpiresAt: src.ExpiresAt, Intake: i})
		}
	}
	check := func(ctx context.Context) error {
		for _, ws := range cfg.Workspaces {
			if err := ledgers[ws.ID].Check(ctx, ws.Plan); err != nil {
				return err
			}
		}
		return nil
	}
	handler, err := nethttp.New(registrations, check, reviewers, exporters)
	if err != nil {
		return err
	}
	if manage || upgrade {
		return domain.Denied
	}
	if setup != nil {
		for _, ws := range cfg.Workspaces {
			login := ledgers[ws.ID].Pool.Config().ConnConfig.User
			if err := postgres.Provision(ctx, setup, ws.ID, login, ws.Plan, ledgers[ws.ID].Authority); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return err
	}
	if seal {
		reviewer, ok := reviewers[args[1]]
		if !ok {
			return domain.Invalid
		}
		for _, src := range reviewer.Sources {
			if src != args[2] {
				continue
			}
			raw, err := processconfig.ReadText(env("CHECKPOINT_SEED_FILE"), 64, true)
			if err != nil {
				return err
			}
			seed, err := hex.DecodeString(raw)
			if err != nil {
				return domain.Invalid
			}
			defer clear(seed)
			rows, err := reviewer.Store.Records(ctx, src)
			if err != nil {
				return err
			}
			return proofs[args[1]].Seal(args[1], src, rows, seed)
		}
		return domain.Invalid
	}
	if rebuild {
		for _, d := range deliveries {
			if d.Source.Space == args[1] && d.Source.ID == args[2] {
				return ledgers[args[1]].Rebuild(ctx, args[2])
			}
		}
		return domain.Invalid
	}
	for _, ws := range cfg.Workspaces {
		if b := ws.Notifications; b != nil && (!b.Valid() || b.Tenant != ws.ID) {
			return domain.Invalid
		}
	}
	return serveAudit(ctx, handler, func(ctx context.Context) error {
		var workers sync.WaitGroup
		for _, ws := range cfg.Workspaces {
			if b := ws.Notifications; b != nil {
				workers.Go(func() { b.Run(ctx, ledgers[ws.ID]) })
			}
		}
		for _, m := range moves {
			workers.Go(func() { m.Run(ctx) })
		}
		for _, d := range deliveries {
			workers.Go(func() { d.Run(ctx) })
		}
		<-ctx.Done()
		workers.Wait()
		return nil
	})
}
func serveAudit(ctx context.Context, handler http.Handler, background func(context.Context) error) error {
	key, err := processconfig.ReadFile(env("TLS_KEY_FILE"), 32768, true)
	if err != nil {
		return err
	}
	defer clear(key)
	cert, err := processconfig.ReadFile(env("TLS_CERT_FILE"), 65536, false)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return err
	}
	return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), handler, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
	}, background)
}

func readCommand[T any](name string, v *T) error {
	b, err := processconfig.ReadFile(env(name), 16384, true)
	if err != nil {
		return err
	}
	defer clear(b)
	return contractjson.DecodeObjectBytes(b, 16384, v)
}
