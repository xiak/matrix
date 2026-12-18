package compose

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"
	"time"
)

// CounterTarget is pinned by the local resource owner. The commercial
// service receives only a generation digest and cumulative CPU time.
type CounterTarget struct {
	Container string
	Image     string
	Labels    map[string]string
}

type CPUCounter struct {
	Generation  string
	At          time.Time
	Nanoseconds int64
}

func (t CounterTarget) Read(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) (CPUCounter, error) {
	if dial == nil || !dockerContainerIDPattern.MatchString(t.Container) || t.Image == "" || len(t.Labels) == 0 {
		return CPUCounter{}, ErrRuntimeOutputInvalid
	}
	engine := localEngine(dial)
	defer engine.http.CloseIdleConnections()
	return t.read(ctx, engine)
}

func (t CounterTarget) read(ctx context.Context, engine *dockerEngineClient) (CPUCounter, error) {
	path := "/containers/" + t.Container
	inspect := func() (string, error) {
		var v struct {
			ID    string
			Image string
			State struct {
				Running, Paused, Restarting bool
				StartedAt                   time.Time
				Health                      *struct{ Status string }
			}
			Config struct{ Labels map[string]string }
		}
		if err := engine.getJSON(ctx, path+"/json", maximumDockerInspectBytes, &v); err != nil {
			return "", err
		}
		if v.ID != t.Container || v.Image != t.Image || v.State.StartedAt.IsZero() || !v.State.Running || v.State.Paused || v.State.Restarting || v.State.Health != nil && v.State.Health.Status != "healthy" {
			return "", ErrRuntimeOutputInvalid
		}
		for k, x := range t.Labels {
			if x == "" || v.Config.Labels[k] != x {
				return "", ErrRuntimeOutputInvalid
			}
		}
		h := sha256.Sum256([]byte(v.ID + "\x00" + v.Image + "\x00" + v.State.StartedAt.UTC().Format(time.RFC3339Nano)))
		return hex.EncodeToString(h[:]), nil
	}
	before, err := inspect()
	if err != nil {
		return CPUCounter{}, err
	}
	type reading struct {
		ID   string    `json:"id"`
		Read time.Time `json:"read"`
		CPU  struct {
			Usage struct {
				Total *int64 `json:"total_usage"`
			} `json:"cpu_usage"`
		} `json:"cpu_stats"`
	}
	stats := func() (reading, error) {
		var v reading
		if err := engine.getJSON(ctx, path+"/stats?stream=false&one-shot=true", maximumDockerStatsBytes, &v); err != nil {
			return v, err
		}
		if v.Read.IsZero() || v.CPU.Usage.Total == nil || *v.CPU.Usage.Total < 0 || v.ID != "" && v.ID != t.Container {
			return v, ErrRuntimeOutputInvalid
		}
		return v, nil
	}
	since := time.Now()
	sample, err := stats()
	if err != nil {
		return CPUCounter{}, err
	}
	if sample.ID == "" {
		// Moby 28.0 returns GetContainerStats directly for one-shot reads,
		// without filling in ID. Only the local Linux engine can use this
		// path. Bind both fresh counters to the full-ID URL between two
		// inspections of the same running image, labels and start time.
		var daemon struct{ Version, Os string }
		if !dockerContainerIDPattern.MatchString(t.Container) || sample.Read.Before(since) || sample.Read.After(time.Now()) ||
			engine.getJSON(ctx, "/version", 65536, &daemon) != nil || daemon.Os != "linux" || !strings.HasPrefix(daemon.Version, "28.0.") {
			return CPUCounter{}, ErrRuntimeOutputInvalid
		}
		again, err := stats()
		if err != nil || !again.Read.After(sample.Read) || again.Read.After(time.Now()) || *again.CPU.Usage.Total < *sample.CPU.Usage.Total {
			return CPUCounter{}, ErrRuntimeOutputInvalid
		}
		sample = again
	}
	after, err := inspect()
	if err != nil || before != after {
		return CPUCounter{}, ErrRuntimeOutputInvalid
	}
	return CPUCounter{before, sample.Read.UTC(), *sample.CPU.Usage.Total}, nil
}
