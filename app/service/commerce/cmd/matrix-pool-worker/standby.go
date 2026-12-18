package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"

	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

type enginePin struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	labels    map[string]string
}
type standby struct {
	client  *http.Client
	engines []enginePin
}

var fullID = regexp.MustCompile("^[a-f0-9]{64}$")
var imageID = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

// The host provides immutable IDs, never a command, endpoint, label
// selector or customer input. The approved meters determine ownership.
func bind(p usecase.Policy, id string, pins map[string]enginePin) (standby, error) {
	var d standby
	offerings := map[string]string{"elasticsearch": managed.ElasticsearchOfferingID, "logstash": managed.LogstashOfferingID, "kibana": managed.KibanaOfferingID}
	if len(pins) != len(offerings) {
		return d, usecase.Denied
	}
	ids := map[string]bool{}
	for _, service := range []string{"elasticsearch", "logstash", "kibana"} {
		pin := pins[service]
		if !fullID.MatchString(pin.Container) || ids[pin.Container] || !imageID.MatchString(pin.Image) {
			return d, usecase.Denied
		}
		ids[pin.Container] = true
		for _, r := range p.Studies[id].Scope.Resources {
			if r.Service != service {
				continue
			}
			m := p.Book.Meters[r.CPU]
			if m.Resource == "" || m.Account == "" {
				return d, usecase.Denied
			}
			pin.labels = map[string]string{
				"com.docker.compose.project":                  localcontainer.ProjectName(m.Account, m.Resource),
				"com.docker.compose.service":                  service,
				"com.xiak.matrix.managed":                     "true",
				"com.xiak.matrix.managedservice.installation": m.Resource,
				"com.xiak.matrix.managedservice.offering":     offerings[service],
			}
		}
		if pin.labels == nil {
			return d, usecase.Denied
		}
		d.engines = append(d.engines, pin)
	}
	return d, nil
}

type observed struct {
	Status                   string
	Health                   *struct{ Status string }
	Paused, Restarting, Dead bool
}

func (d standby) inspect(ctx context.Context, pin enginePin) (observed, error) {
	var v struct {
		ID, Image  string
		State      observed
		Config     struct{ Labels map[string]string }
		HostConfig struct{ AutoRemove bool }
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost/containers/"+pin.Container+"/json", nil)
	if err != nil {
		return v.State, err
	}
	res, err := d.client.Do(req)
	if err != nil {
		return v.State, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&v) != nil ||
		v.ID != pin.Container || v.Image != pin.Image || v.HostConfig.AutoRemove || v.State.Paused || v.State.Restarting || v.State.Dead ||
		(v.State.Status != "running" && v.State.Status != "exited") {
		return v.State, usecase.Denied
	}
	for k, want := range pin.labels {
		if want == "" || v.Config.Labels[k] != want {
			return v.State, usecase.Denied
		}
	}
	return v.State, nil
}

// Preflight all three before mutating any. At most one bounded operation
// per pass. Elasticsearch must recover before either client starts.
func (d standby) Step(ctx context.Context, online bool) (bool, error) {
	states := make([]observed, len(d.engines))
	for i, pin := range d.engines {
		state, err := d.inspect(ctx, pin)
		if err != nil {
			return false, err
		}
		states[i] = state
	}
	for i := range states {
		action := "/start"
		if online {
			if states[i].Status == "running" {
				if states[i].Health == nil || states[i].Health.Status != "healthy" {
					return false, nil
				}
				continue
			}
		} else {
			i = len(states) - 1 - i
			if states[i].Status == "exited" {
				continue
			}
			action = "/stop?t=25"
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost/containers/"+d.engines[i].Container+action, nil)
		if err != nil {
			return false, err
		}
		res, err := d.client.Do(req)
		if err != nil {
			return false, err
		}
		res.Body.Close()
		if res.StatusCode != 204 && res.StatusCode != 304 {
			return false, io.ErrUnexpectedEOF
		}
		return false, nil
	}
	return true, nil
}
