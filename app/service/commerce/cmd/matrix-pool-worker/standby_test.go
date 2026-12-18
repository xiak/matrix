package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

type engineTransport func(*http.Request) (*http.Response, error)

func (rt engineTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

func TestStandbyRequiresEveryPhysicalIdentity(t *testing.T) {
	pins := map[string]enginePin{}
	study := usecase.Study{}
	meters := map[string]cost.Meter{}
	for i, k := range []string{"elasticsearch", "logstash", "kibana"} {
		id := strings.Repeat(string("abc"[i]), 64)
		pins[k] = enginePin{Container: id, Image: "sha256:" + id}
		study.Scope.Resources = append(study.Scope.Resources, cost.ResourceMeters{Service: k, CPU: k})
		meters[k] = cost.Meter{Account: "provider", Resource: "test-" + k}
	}
	p := usecase.Policy{Book: cost.Book{Meters: meters}, Studies: map[string]usecase.Study{"spare": study}}
	d, err := bind(p, "spare", pins)
	if err != nil {
		t.Fatal(err)
	}
	pins["postgres"] = pins["logstash"]
	if _, err = bind(p, "spare", pins); err != usecase.Denied {
		t.Fatal("accepted another service")
	}
	delete(pins, "postgres")
	pins["kibana"] = pins["logstash"]
	if _, err = bind(p, "spare", pins); err != usecase.Denied {
		t.Fatal("duplicate container")
	}
	pins["kibana"] = enginePin{Container: "../../spare", Image: pins["logstash"].Image}
	if _, err = bind(p, "spare", pins); err != usecase.Denied {
		t.Fatal("non-immutable selector")
	}

	bad := ""
	failStart := true
	running, healthy := map[string]bool{}, map[string]bool{}
	writes := 0
	d.client = &http.Client{Transport: engineTransport(func(req *http.Request) (*http.Response, error) {
		parts := strings.Split(req.URL.Path, "/")
		if req.URL.Host != "localhost" || len(parts) != 4 || parts[1] != "containers" {
			t.Fatal("escaped host engine")
		}
		for _, pin := range d.engines {
			if parts[2] != pin.Container {
				continue
			}
			service := pin.labels["com.docker.compose.service"]
			reply := &http.Response{StatusCode: 204, Body: http.NoBody}
			if req.Method == "POST" {
				writes++
				switch parts[3] {
				case "start":
					if service != "elasticsearch" && !healthy["elasticsearch"] {
						t.Fatal("premature client startup")
					}
					if failStart {
						return nil, io.ErrClosedPipe
					}
					running[service] = true
				case "stop":
					if service == "elasticsearch" && (running["logstash"] || running["kibana"]) {
						t.Fatal("clients not drained")
					}
					running[service] = false
				default:
					t.Fatal("destructive operation")
				}
				return reply, nil
			}
			if req.Method != "GET" || parts[3] != "json" {
				t.Fatal("unexpected engine inspection")
			}
			status, health := "exited", "starting"
			if running[service] {
				status = "running"
			}
			if healthy[service] {
				health = "healthy"
			}
			labels := pin.labels
			fault := ""
			if service == "kibana" {
				fault = bad
			}
			switch fault {
			case "owner":
				labels = map[string]string{"com.xiak.matrix.managed": "true"}
			case "id":
				pin.Container = strings.Repeat("0", 64)
			case "image":
				pin.Image = "unexpected"
			}
			raw, e := json.Marshal(map[string]any{
				"Id": pin.Container, "Image": pin.Image, "Config": map[string]any{"Labels": labels},
				"State":      map[string]any{"Status": status, "Paused": fault == "paused", "Health": map[string]string{"Status": health}},
				"HostConfig": map[string]bool{"AutoRemove": fault == "auto-remove"},
			})
			if e != nil {
				t.Fatal(e)
			}
			reply.Body = io.NopCloser(strings.NewReader(string(raw)))
			reply.StatusCode = 200
			return reply, nil
		}
		t.Fatal("foreign container")
		return nil, io.EOF
	})}
	step := func(up, want bool, expected error) {
		t.Helper()
		done, e := d.Step(context.Background(), up)
		if done != want || !errors.Is(e, expected) {
			t.Fatal("convergence", up, done, e)
		}
	}
	for _, fault := range []string{"owner", "id", "image", "paused", "auto-remove"} {
		bad = fault
		step(true, false, usecase.Denied)
	}
	if writes != 0 {
		t.Fatal("partial preflight")
	}
	bad = ""
	step(false, true, nil)
	step(true, false, io.ErrClosedPipe)
	failStart = false
	step(true, false, nil)
	step(true, false, nil)
	if len(running) != 1 {
		t.Fatal("unhealthy engine reported ready")
	}
	healthy["elasticsearch"] = true
	healthy["logstash"] = true
	healthy["kibana"] = true
	step(true, false, nil)
	step(true, false, nil)
	step(true, true, nil)
	for range 3 {
		step(false, false, nil)
	}
	step(false, true, nil)
	step(false, true, nil)
	if writes != 7 {
		t.Fatal("repeated effect after convergence", writes)
	}
}
