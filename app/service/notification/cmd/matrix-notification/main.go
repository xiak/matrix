package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	redis "github.com/redis/go-redis/v9"
	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/internal/processconfig"
	"github.com/xiak/matrix/app/service/internal/processhttp"
	"github.com/xiak/matrix/app/service/notification/internal/data/delivery"
	"github.com/xiak/matrix/app/service/notification/internal/data/rabbit"
	journal "github.com/xiak/matrix/app/service/notification/internal/data/redis"
	"github.com/xiak/matrix/app/service/notification/internal/service/nethttp"
	"github.com/xiak/matrix/app/service/notification/internal/usecase"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx) != nil {
		fmt.Fprintln(os.Stderr, "notification unavailable")
		os.Exit(1)
	}
}
func run(ctx context.Context) error {
	env := func(k string) string { return os.Getenv("MATRIX_NOTIFICATION_" + k) }
	raw, err := processconfig.ReadFile(env("CONFIG_FILE"), 1<<20, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	var cfg struct {
		Protection *protection     `json:"protection,omitempty"`
		Ingress    []string        `json:"ingress,omitempty"`
		Standby    *rabbit.Standby `json:"standby,omitempty"`
		Station    *rabbit.Station `json:"station,omitempty"`
		Redis      string          `json:"redis"`
		Rabbit     string          `json:"rabbit"`
		Routes     delivery.Routes `json:"routes"`
	}
	if err = contractjson.DecodeObjectBytes(raw, 1<<20, &cfg); err != nil {
		return err
	}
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
	if cfg.Ingress != nil {
		if cfg.Protection != nil || cfg.Station != nil || cfg.Standby != nil || cfg.Redis != "" || cfg.Rabbit != "" || cfg.Routes.Registry != "" || cfg.Routes.Credential != "" || len(cfg.Routes.Subscriptions) > 0 {
			return fmt.Errorf("invalid ingress")
		}
		edge, e := nethttp.Ingress(cfg.Ingress)
		if e != nil {
			return e
		}
		return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), edge, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}, func(ctx context.Context) error { <-ctx.Done(); return nil })
	}
	if cfg.Protection != nil && (cfg.Station != nil || cfg.Standby != nil) {
		return fmt.Errorf("conflicting protection modes")
	}
	if cfg.Station != nil {
		if cfg.Standby != nil || cfg.Rabbit == "" || cfg.Redis != "" || cfg.Routes.Registry != "" || cfg.Routes.Credential != "" || len(cfg.Routes.Subscriptions) > 0 {
			return fmt.Errorf("invalid station")
		}
		return cfg.Station.Serve(ctx, env("LISTEN_ADDRESS"), cfg.Rabbit, pair)
	}
	witness := cfg.Protection != nil && cfg.Protection.Site == 3
	if witness && (cfg.Rabbit != "" || cfg.Routes.Credential != "" || cfg.Routes.Registry != "" || len(cfg.Routes.Subscriptions) > 0) {
		return fmt.Errorf("invalid witness")
	}
	if (cfg.Standby == nil && (cfg.Protection == nil || witness)) != (cfg.Routes.OperatorDigest == "") {
		return fmt.Errorf("invalid authority")
	}
	if !witness {
		if err = cfg.Routes.Prepare(); err != nil {
			return err
		}
	}
	opt, err := redis.ParseURL(cfg.Redis)
	if err != nil {
		return err
	}
	client := redis.NewClient(opt)
	defer client.Close()
	store := journal.Journal{Client: client}
	if cfg.Protection == nil {
		if err = store.Check(ctx); err != nil {
			return err
		}
	}
	router := usecase.Router{Store: store, Authority: cfg.Routes, Channel: cfg.Routes, Now: time.Now, Usage: cfg.Routes.Usage()}
	var runVotes func(context.Context) error
	if p := cfg.Protection; p != nil {
		store.Protection, runVotes, err = p.open(ctx, env("VOTER_KEY_FILE"), client, cfg.Routes)
		if err != nil {
			return err
		}
		if witness {
			return runVotes(ctx)
		}
		router.Store = store
		router.Recovery = &usecase.Continuity{Site: p.Site, Log: store.Protection}
	}
	pool := rabbit.Pool{URL: cfg.Rabbit, Release: cfg.Routes.Release, Router: router, Protected: cfg.Protection != nil}
	var dispatcher *usecase.Dispatcher
	check := store.Check
	if cfg.Routes.Elastic {
		dispatcher = &usecase.Dispatcher{Source: cfg.Routes, Store: store, Connect: pool.Connect, Now: time.Now}
		if cfg.Standby != nil {
			for _, id := range cfg.Standby.Bindings {
				if _, ok := cfg.Routes.Subscriptions[id]; !ok {
					return fmt.Errorf("unknown member")
				}
			}
			if err = cfg.Standby.Install(dispatcher, cfg.Routes.Release, pair, router); err != nil {
				return err
			}
		}
		router.Wake = dispatcher.Wake
		check = func(ctx context.Context) error {
			if !dispatcher.Status().Healthy {
				return fmt.Errorf("dispatch unavailable")
			}
			return store.Check(ctx)
		}
	}
	if router.Recovery != nil {
		router.Recovery.Dispatch = dispatcher
		check = router.Recovery.Ready
	}
	h := nethttp.New(router, cfg.Routes.Authenticate, cfg.Routes.Meter, cfg.Routes.PoolMeter, cfg.Routes.Operator, dispatcher, check)
	if router.Recovery != nil {
		h = nethttp.Protected(h, router.Recovery, cfg.Routes.PoolMeter, cfg.Routes.Operator)
	}
	return processhttp.ServeTLSWithBackground(ctx, env("LISTEN_ADDRESS"), h, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}, func(ctx context.Context) error {
		if router.Recovery != nil {
			return supervise(ctx, runVotes, store.Protection.Run, router.Recovery.Monitor, dispatcher.Run)
		}
		if dispatcher != nil {
			return dispatcher.Run(ctx)
		}
		for id := range cfg.Routes.Subscriptions {
			go pool.Run(ctx, id)
		}
		<-ctx.Done()
		return nil
	})
}
