// Command matrix-authority admits one pre-provisioned WAL volume before
// handing PID 1 to Patroni. It never formats, repairs, migrates or elects.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const (
	profile = "/infra/patroni.json"
	journal = "/wal/segments/pg_wal"
)

type volumeIdentity struct {
	Scope  string `json:"scope"`
	Member string `json:"member"`
	Volume string `json:"volume"`
}

var volumeID = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

func matches(raw []byte, expected volumeIdentity) bool {
	var marker map[string]string
	return len(raw) <= 1024 && json.Unmarshal(raw, &marker) == nil && len(marker) == 3 &&
		marker["scope"] == expected.Scope && marker["member"] == expected.Member && marker["volume"] == expected.Volume
}

// The installed profile uses the two built-in bootstrap paths. Custom
// methods cannot guarantee that a new replica keeps WAL on the admitted disk.
func accepts(raw []byte, id volumeIdentity) bool {
	var p struct {
		Scope, Name string
		Bootstrap   struct {
			Method json.RawMessage
			Initdb []any
		}
		PostgreSQL struct {
			DataDir    string `json:"data_dir"`
			Basebackup []any
			Methods    json.RawMessage `json:"create_replica_methods"`
		}
	}
	if id.Member == "" || id.Scope == "" || !volumeID.MatchString(id.Volume) || json.Unmarshal(raw, &p) != nil ||
		p.Name != id.Member || p.Scope != id.Scope || p.PostgreSQL.DataDir != "/state/pg" || p.Bootstrap.Method != nil {
		return false
	}
	if raw := p.PostgreSQL.Methods; raw != nil {
		var methods []string
		if json.Unmarshal(raw, &methods) != nil || len(methods) != 1 || methods[0] != "basebackup" {
			return false
		}
	}
	return dedicated(p.Bootstrap.Initdb) && dedicated(p.PostgreSQL.Basebackup)
}

func dedicated(options []any) bool {
	found := false
	for _, o := range options {
		var name string
		switch v := o.(type) {
		case string:
			name = v
		case map[string]any:
			if len(v) != 1 {
				return false
			}
			if val, ok := v["waldir"]; ok {
				if found || val != journal {
					return false
				}
				found = true
				continue
			}
			for k := range v {
				name = k
			}
		default:
			return false
		}
		k := strings.TrimLeft(name, "-")
		if k == "" || strings.ContainsAny(k, " =\t\n") || strings.HasPrefix(k, "X") || strings.HasPrefix(k, "waldir") || strings.HasPrefix(k, "xlogdir") || k == "no-sync" || k == "N" {
			return false
		}
	}
	return found
}

func main() {
	expected := volumeIdentity{os.Getenv("MATRIX_INSTALLATION"), os.Getenv("MATRIX_MEMBER_NAME"), os.Getenv("MATRIX_WAL_VOLUME_ID")}
	data, err := os.ReadFile(profile)
	if err == nil && accepts(data, expected) {
		start(expected)
	}
	fmt.Fprintln(os.Stderr, "WAL admission failed: check profile, devices, volume identity and existing data")
	os.Exit(1)
}
