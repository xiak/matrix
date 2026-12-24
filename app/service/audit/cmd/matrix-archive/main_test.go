package main

import (
	"encoding/json"
	"io"
	"testing"
	"time"

	flow "github.com/xiak/matrix/app/service/audit/internal/usecase/archive"
)

// A full diagnostic pipe must not backpressure the journal or publisher.
func TestBlockedTimingsDoNotBlockSigning(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	report := timingSink(writer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1024 {
			report(flow.Timing{Role: "sign"})
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked on diagnostic output")
	}
	// After draining two samples the bounded queue has space for a marker,
	// regardless of whether a write was already in flight.
	seen := make(chan uint64, 1)
	go func() {
		dec := json.NewDecoder(reader)
		for i := 0; i < 1025; i++ {
			var row struct {
				Role    string `json:"role"`
				Dropped uint64 `json:"dropped"`
			}
			if dec.Decode(&row) != nil {
				break
			}
			if row.Role == "publish" {
				seen <- row.Dropped
				return
			}
			if i == 1 {
				report(flow.Timing{Role: "publish"})
			}
		}
		seen <- 0
	}()
	select {
	case skipped := <-seen:
		if skipped == 0 {
			t.Fatal("silent loss of stage timings")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("diagnostic pipe did not recover")
	}
}
