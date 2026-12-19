package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/elk"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/exchange"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/postgres"
	"github.com/xiak/matrix/app/service/businessaudit/internal/data/quorum"
	"github.com/xiak/matrix/app/service/businessaudit/internal/domain"
	"github.com/xiak/matrix/app/service/businessaudit/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/businessaudit/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

type protection struct {
	Role       string          `json:"role"`
	DSN        string          `json:"dsn"`
	Credential string          `json:"credential,omitempty"`
	ExpiresAt  time.Time       `json:"expiresAt,omitempty"`
	Projection *elk.Config     `json:"projection,omitempty"`
	Links      []exchange.Link `json:"links"`
	PeerKey    string          `json:"peerKey,omitempty"`
	Contract   struct {
		Voters  []quorum.Peer         `json:"voters,omitempty"`
		Space   string                `json:"space"`
		Source  string                `json:"source"`
		Actions []string              `json:"actions"`
		Index   string                `json:"index"`
		Plan    domain.Plan           `json:"plan"`
		Policy  domain.RecoveryPolicy `json:"policy"`
		Edge    exchange.Site         `json:"edge"`
		Primary exchange.Site         `json:"primary"`
		Standby exchange.Site         `json:"standby"`
	} `json:"contract"`
}

func (p protection) channels() (string, []exchange.Mailbox, error) {
	c := p.Contract
	if c.Plan.Segmented || !c.Policy.Valid() || !c.Plan.Valid() || c.Plan.Tier == "" || !c.Plan.PermitsSearch(true, true) || c.Plan.MaxExport != 0 || !domain.ValidID(c.Space) || !domain.ValidID(c.Source) || len(c.Actions) == 0 ||
		c.Primary.Host == c.Standby.Host || c.Edge.Host == c.Standby.Host || c.Edge.Host == c.Primary.Host || c.Primary.Region == c.Standby.Region {
		return "", nil, domain.Invalid
	}
	for _, v := range c.Actions {
		if !domain.ValidID(v) {
			return "", nil, domain.Invalid
		}
	}
	for _, v := range []exchange.Site{c.Edge, c.Primary, c.Standby} {
		if !domain.ValidID(v.Host) || !domain.ValidID(v.Region) {
			return "", nil, domain.Invalid
		}
	}
	data, _ := json.Marshal(c)
	h := sha256.Sum256(append([]byte("matrix.audit.protection.v1/"), data...))
	route := hex.EncodeToString(h[:])
	peers := []exchange.Site{c.Primary, c.Standby}
	if p.Role == "edge" {
		if p.Projection != nil || len(p.Links) != 2 || p.Links[0].Directory == p.Links[1].Directory || p.Links[0].Key == p.Links[1].Key || p.Credential == "" || p.ExpiresAt.IsZero() {
			return "", nil, domain.Invalid
		}
	} else {
		if p.Role == "primary" {
			peers = peers[:1]
		} else if p.Role == "standby" {
			peers = peers[1:]
		} else {
			return "", nil, domain.Invalid
		}
		if p.Credential != "" || len(p.Links) != 1 || p.Projection == nil || p.Projection.Shared == nil || p.Projection.Shared.Space != c.Space || p.Projection.Index != c.Index {
			return "", nil, domain.Denied
		}
		q := p.Projection
		for _, k := range []string{q.Shared.Key, q.Ingest.Password, q.Verify.Password, q.Shared.Transfer.Password, q.Shared.Append.Password} {
			if p.Links[0].Key == k {
				return "", nil, domain.Denied
			}
		}
	}
	var boxes []exchange.Mailbox
	for i, peer := range peers {
		l := p.Links[i]
		if l.From != c.Edge || l.To != peer || l.Key == p.Credential {
			return "", nil, domain.Denied
		}
		b, e := l.Open(c.Edge.Host, peer.Host, route, c.Space, c.Source, c.Index, c.Plan.Revision, false)
		if e != nil {
			return "", nil, e
		}
		boxes = append(boxes, b.ForRecovery())
	}
	return route, boxes, nil
}

func protect(ctx context.Context, raw []byte, command string) error {
	var p protection
	if contractjson.DecodeObjectBytes(raw, 1<<20, &p) != nil || env("CHANGE_FILE") != "" || env("ERASE_KEY_FILE") != "" {
		return domain.Invalid
	}
	var route string
	var channels []exchange.Mailbox
	var voter *quorum.Voter
	var err error
	if p.Contract.Plan.Segmented {
		route, voter, err = p.voter()
	} else {
		if len(p.Contract.Voters) > 0 || p.PeerKey != "" {
			return domain.Invalid
		}
		route, channels, err = p.channels()
	}
	if err != nil {
		return err
	}
	if command == "protection-route" {
		_, err := fmt.Fprintln(os.Stdout, route)
		return err
	}
	if p.DSN == "" {
		return domain.Denied
	}
	pool, err := pgxpool.New(ctx, p.DSN)
	if err != nil {
		return err
	}
	defer pool.Close()
	c := p.Contract
	tag := sha256.Sum256([]byte(route + "/" + p.Role))
	l := postgres.Ledger{Space: c.Space, Pool: pool, Authority: postgres.Authority{Index: c.Index, Directory: env("POLICY_DIR"), Recovery: hex.EncodeToString(tag[:])}}
	if command == "provision-protection" {
		dsn, e := processconfig.ReadText(env("PROVISION_DSN_FILE"), 16384, true)
		if e != nil {
			return e
		}
		db, e := pgxpool.New(ctx, dsn)
		if e != nil {
			return e
		}
		defer db.Close()
		return postgres.Provision(ctx, db, c.Space, pool.Config().ConnConfig.User, c.Plan, l.Authority)
	}
	if env("PROVISION_DSN_FILE") != "" || command != "protect" {
		return domain.Denied
	}
	if err := l.Check(ctx, c.Plan); err != nil {
		return err
	}
	active, e := l.Active(ctx)
	if e != nil || active.Terms != c.Plan || active.Index != c.Index {
		return domain.Denied
	}
	src := domain.Source{Space: c.Space, ID: c.Source, Actions: c.Actions}
	if voter != nil {
		return p.runVoter(ctx, l, src, voter)
	}
	if p.Role != "edge" {
		if env("LISTEN_ADDRESS") != "" {
			return domain.Denied
		}
		index, e := elk.New(*p.Projection)
		if e != nil {
			return e
		}
		defer index.Close()
		site := usecase.RecoverySite{Source: src, Sink: l, Replica: usecase.Replica{Space: c.Space, Stream: c.Source, Index: index, Search: index, Complete: index.Complete, Check: func(ctx context.Context) error { return index.CheckAccess(ctx, nil) }}}
		return channels[0].Receive(ctx, site.Apply)
	}
	continuity := &usecase.Continuity{Journal: l, Policy: c.Policy, Space: c.Space, Stream: c.Source, Sites: [2]usecase.SiteLink{channels[0].Send, channels[1].Send}}
	intake := usecase.Intake{Source: src, Store: l, Now: time.Now, Continuity: continuity}
	reg := nethttp.Registration{Credential: p.Credential, Audience: "business-audit-ingest", ExpiresAt: p.ExpiresAt, Intake: intake}
	h, err := nethttp.New([]nethttp.Registration{reg}, func(ctx context.Context) error {
		if e := continuity.Ready(); e != nil {
			return e
		}
		return l.Check(ctx, c.Plan)
	}, nil, nil)
	if err != nil {
		return err
	}
	return serveAudit(ctx, h, continuity.Run)
}

func (p protection) voter() (string, *quorum.Voter, error) {
	c := p.Contract
	if !c.Plan.Valid() || !c.Plan.Segmented || c.Policy != (domain.RecoveryPolicy{}) || len(c.Voters) != 3 || len(p.Links) != 0 || !domain.ValidID(c.Space) || !domain.ValidID(c.Source) || !domain.ValidID(c.Index) || len(c.Actions) == 0 {
		return "", nil, domain.Invalid
	}
	for _, a := range c.Actions {
		if !domain.ValidID(a) {
			return "", nil, domain.Invalid
		}
	}
	var id uint64
	hosts := map[string]bool{}
	for i, site := range []exchange.Site{c.Primary, c.Standby, c.Edge} {
		if !domain.ValidID(site.Host) || hosts[site.Host] || site.Region != c.Voters[i].Region {
			return "", nil, domain.Invalid
		}
		hosts[site.Host] = true
		if p.Role == [3]string{"primary", "standby", "edge"}[i] {
			id = uint64(i + 1)
		}
	}
	if id == 0 {
		return "", nil, domain.Invalid
	}
	if id == 3 {
		if p.Credential != "" || p.Projection != nil || !p.ExpiresAt.IsZero() || env("LISTEN_ADDRESS") != "" {
			return "", nil, domain.Denied
		}
	} else {
		if p.Projection == nil || p.Projection.Shared == nil || p.Projection.Shared.Space != c.Space || p.Projection.Index != c.Index || p.Credential == "" || p.ExpiresAt.IsZero() {
			return "", nil, domain.Denied
		}
		q := p.Projection
		for _, key := range []string{q.Shared.Key, q.Ingest.Password, q.Verify.Password, q.Shared.Transfer.Password, q.Shared.Append.Password} {
			if key == p.Credential {
				return "", nil, domain.Denied
			}
		}
	}
	data, _ := json.Marshal(c)
	hash := sha256.Sum256(append([]byte("matrix.audit.quorum.v1/"), data...))
	route := hex.EncodeToString(hash[:])
	v, err := quorum.New(id, c.Voters, []byte(p.PeerKey), route)
	return route, v, err
}

func (p protection) runVoter(ctx context.Context, l postgres.Ledger, src domain.Source, v *quorum.Voter) error {
	journal, err := l.OpenJournal(ctx)
	if err != nil {
		return err
	}
	defer journal.Close()
	var replica *usecase.Replica
	if p.Projection != nil {
		index, e := elk.NewSegmentProjection(*p.Projection)
		if e != nil {
			return e
		}
		defer index.Close()
		replica = &usecase.Replica{Space: src.Space, Stream: src.ID, Index: index, Search: index, Complete: index.Complete, Check: func(ctx context.Context) error { return index.CheckAccess(ctx, nil) }}
		if p.Contract.Plan.EventsPerSegment > domain.SegmentLimit {
			replica.ProjectBatch = index.ProjectBatch
			replica.ReportProgress = v.ReportProgress
		}
	}
	stream := usecase.NewStream(src, l, v, replica, p.Role == "standby", p.Contract.Plan)
	run := func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 2)
		go func() {
			if addr := env("PEER_LISTEN"); addr != "" {
				done <- v.Listen(ctx, journal, addr)
			} else {
				done <- v.Run(ctx, journal)
			}
		}()
		go func() { done <- stream.Run(ctx) }()
		e := <-done
		cancel()
		other := <-done
		if e != nil {
			return e
		}
		return other
	}
	if replica == nil {
		return run(ctx)
	}
	intake := usecase.Intake{Source: src, Store: l, Now: time.Now, Stream: stream}
	reg := nethttp.Registration{Credential: p.Credential, Audience: "business-audit-ingest", ExpiresAt: p.ExpiresAt, Intake: intake}
	h, e := nethttp.New([]nethttp.Registration{reg}, func(ctx context.Context) error {
		if e := stream.Ready(); e != nil {
			return e
		}
		if !time.Now().Before(p.ExpiresAt) {
			return domain.Denied
		}
		return l.Check(ctx, p.Contract.Plan)
	}, nil, nil)
	if e != nil {
		return e
	}
	return serveAudit(ctx, h, run)
}
