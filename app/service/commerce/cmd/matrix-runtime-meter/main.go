// The metering host has read access to the local engine. The online
// commercial service and the product workloads never receive that socket.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/adapter/apphosting/compose"
	"github.com/xiak/matrix/app/adapter/managedservice/localcontainer"
	"github.com/xiak/matrix/app/service/commerce/internal/data/postgres"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

type target struct {
	Account    string `json:"account"`
	Resource   string `json:"resource"`
	Container  string `json:"container"`
	Image      string `json:"image"`
	Component  string `json:"component"`
	Generation string `json:"generation,omitempty"`
	Offering   string `json:"offering,omitempty"`
	Database   string `json:"database,omitempty"`
}

func (t target) read(ctx context.Context) (cost.Reading, error) {
	if t.Account == "" || t.Resource == "" || t.Component == "" || (t.Generation == "") == (t.Offering == "") {
		return cost.Reading{}, cost.Invalid
	}
	labels := map[string]string{}
	if t.Generation != "" {
		labels["com.xiak.matrix.tenant-id"] = t.Account
		labels["com.xiak.matrix.deployment-id"] = t.Resource
		labels["com.xiak.matrix.component"] = t.Component
		labels["com.xiak.matrix.generation"] = t.Generation
	} else {
		labels["com.docker.compose.project"] = localcontainer.ProjectName(t.Account, t.Resource)
		labels["com.docker.compose.service"] = t.Component
		labels["com.xiak.matrix.managed"] = "true"
		labels["com.xiak.matrix.managedservice.installation"] = t.Resource
		labels["com.xiak.matrix.managedservice.offering"] = t.Offering
	}
	v, err := (compose.CounterTarget{Container: t.Container, Image: t.Image, Labels: labels}).Read(ctx, engineSocket)
	if err != nil {
		return cost.Reading{}, err
	}
	r := cost.Reading{Resource: t.Resource, Account: t.Account, Identity: v.Generation, At: v.At, CPU: &v.Nanoseconds}
	if t.Database != "" {
		if t.Component != "postgres" || t.Offering == "" {
			return cost.Reading{}, cost.Invalid
		}
		f, err := (postgres.Sample{DSN: t.Database, Resource: t.Resource, Account: t.Account, Meter: "storage", ID: "size"}).Read(ctx)
		if err != nil || f.Until.Sub(r.At) > time.Second || r.At.Sub(f.From) > time.Second {
			return cost.Reading{}, cost.Incomplete
		}
		r.Bytes = &f.Quantity
	}
	return r, nil
}
func sample(ctx context.Context) (cost.Snapshot, error) {
	raw, err := processconfig.ReadFile(os.Getenv("MATRIX_RUNTIME_METER_FILE"), 65536, true)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var input struct {
		Targets []target `json:"targets"`
	}
	if err := contractjson.DecodeObjectBytes(raw, 65536, &input); err != nil || len(input.Targets) < 1 || len(input.Targets) > 32 {
		return nil, cost.Invalid
	}
	results := make(chan cost.Reading, len(input.Targets))
	for _, t := range input.Targets {
		go func() {
			r, err := t.read(ctx)
			if err != nil {
				r = cost.Reading{}
			}
			results <- r
		}()
	}
	readings := cost.Snapshot{}
	for range input.Targets {
		r := <-results
		if r.Identity == "" || readings[r.Resource].Identity != "" {
			return nil, cost.Incomplete
		}
		readings[r.Resource] = r
	}
	return readings, nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := sample(ctx)
	if err != nil || json.NewEncoder(os.Stdout).Encode(v) != nil {
		fmt.Fprintln(os.Stderr, "runtime measurement unavailable")
		os.Exit(1)
	}
}
