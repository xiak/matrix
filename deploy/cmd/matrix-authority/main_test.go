package main

import (
	"strings"
	"testing"
)

var trial = volumeIdentity{"alpha", "pg1", "d81d6cdc-d146-4400-8296-d6a24033ce71"}

func TestAuthorityWALAdmission(t *testing.T) {
	const option = `{"waldir":"/wal/segments/pg_wal"}`
	const good = `{"scope":"alpha","name":"pg1","bootstrap":{"initdb":["data-checksums",` + option + `]},"postgresql":{"data_dir":"/state/pg","basebackup":[` + option + `]}}`
	marker := []byte(`{"scope":"alpha","member":"pg1","volume":"` + trial.Volume + `"}`)
	if !accepts([]byte(good), trial) || !matches(marker, trial) {
		t.Fatal("rejected matched installation")
	}
	for _, id := range []volumeIdentity{{"other", "pg1", trial.Volume}, {"alpha", "other", trial.Volume}, {"alpha", "pg1", "invalid"}} {
		if accepts([]byte(good), id) || matches(marker, id) {
			t.Error("accepted foreign registration")
		}
	}
	if matches(marker, volumeIdentity{"alpha", "pg1", "d81d6cdc-d146-4400-8296-d6a24033ce72"}) {
		t.Fatal("adopted foreign disk")
	}
	for _, pair := range [][2]string{
		{`"data-checksums",` + option, `"data-checksums"`},
		{`"basebackup":[` + option + `]`, `"basebackup":[]`},
		{option, option + "," + option}, {option, option + `,"-X/tmp"`},
		{option, option + `,{"--waldir":"/tmp"}`}, {option, option + `,"no-sync"`},
		{`"data_dir"`, `"create_replica_methods":["custom"],"data_dir"`},
		{`"initdb"`, `"method":"custom","initdb"`}, {"/state/pg", "/other"},
	} {
		if accepts([]byte(strings.Replace(good, pair[0], pair[1], 1)), trial) {
			t.Error("accepted", pair[1])
		}
	}
}
