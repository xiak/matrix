package cluster

import (
	"context"
	"slices"
	"time"

	"github.com/xiak/matrix/app/service/internal/processmtls"
)

// TimeHealth is an observation, never authority to adjust a clock or grant a lease.
// A missing measurement must remain distinguishable from a zero offset.
type TimeHealth struct {
	Installation, Node, Reference string
	Revision                      uint64
	ObservedAt                    time.Time
	KernelSynchronized            bool
	Status, Reason                string
	Measurement                   *TimeMeasurement `json:",omitempty"`
}

type TimeMeasurement struct {
	Samples                                                        int
	Stratum                                                        uint8
	OffsetUS, WorstOffsetUS, SpreadUS, MaxRTTUS, MaxRootDistanceUS int64
}

type sample struct {
	offset, rtt, distance time.Duration
	stratum               uint8
}

// Classify independently of the I/O adapter. Positive offset means the local
// clock is ahead. A good median cannot hide a bad sample or a wall-clock step.
func (r *TimeHealth) assess(samples []sample, step time.Duration) {
	r.Measurement = nil
	r.Status, r.Reason = "unhealthy", "incomplete"
	if step.Abs() > 5*time.Millisecond {
		r.Reason = "clock_step"
		return
	}
	if len(samples) != 3 {
		return
	}
	var offsets []time.Duration
	var peak, delay, distance time.Duration
	var level uint8
	for _, s := range samples {
		offsets = append(offsets, s.offset)
		peak = max(peak, s.offset.Abs())
		delay = max(delay, s.rtt)
		distance = max(distance, s.distance)
		level = max(level, s.stratum)
	}
	slices.Sort(offsets)
	spread := offsets[2] - offsets[0]
	r.Measurement = &TimeMeasurement{
		Samples: len(samples), Stratum: level,
		OffsetUS: offsets[1].Microseconds(), WorstOffsetUS: peak.Microseconds(),
		SpreadUS: spread.Microseconds(), MaxRTTUS: delay.Microseconds(),
		MaxRootDistanceUS: distance.Microseconds(),
	}
	const ms = time.Millisecond
	switch {
	case !r.KernelSynchronized:
		r.Reason = "kernel_unsynchronized"
	case distance >= time.Second:
		r.Reason = "reference_uncertain"
	case delay >= 100*ms:
		r.Reason = "slow_reference"
	case peak >= 50*ms:
		r.Reason = "clock_skew"
	case spread >= 20*ms:
		r.Reason = "unstable_clock"
	case peak >= 10*ms || delay >= 10*ms || spread >= 5*ms:
		r.Status, r.Reason = "warning", "outside_target"
	default:
		r.Status, r.Reason = "healthy", "within_target"
	}
}

// CheckTime probes an admitted NTP service from the local member's address.
// Joining and draining nodes can be diagnosed before activation or retirement.
func CheckTime(ctx context.Context, d processmtls.Directory, node, reference string) (TimeHealth, error) {
	return checkTime(ctx, d, node, reference, readClock, kernelSynchronized, time.Second)
}

func checkTime(ctx context.Context, d processmtls.Directory, node, reference string,
	query func(string, string) (sample, string), synced func() bool, interval time.Duration) (TimeHealth, error) {
	local, ok := d.Member(node)
	ref, err := d.Resolve(reference, "ntp")
	server, _ := d.Member(reference)
	if !ok || local.State == "retired" || node == reference || err != nil || server.Services["ntp"] != 123 {
		return TimeHealth{}, processmtls.ErrDirectory
	}
	r := TimeHealth{Installation: d.Installation, Node: node, Reference: reference, Revision: d.Revision, Status: "unhealthy", KernelSynchronized: synced()}
	samples := make([]sample, 0, 3)
	start := time.Now()
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return TimeHealth{}, ctx.Err()
			case <-time.After(interval):
			}
		}
		if ctx.Err() != nil {
			return TimeHealth{}, ctx.Err()
		}
		s, reason := query(local.Address, ref)
		if ctx.Err() != nil {
			return TimeHealth{}, ctx.Err()
		}
		r.ObservedAt = time.Now().UTC()
		if reason != "" {
			r.Reason = reason
			return r, nil
		}
		samples = append(samples, s)
	}
	end := time.Now()
	r.KernelSynchronized = r.KernelSynchronized && synced()
	// UTC strips the monotonic reading. Compare wall time with elapsed time.
	r.assess(samples, end.UTC().Sub(start.UTC())-end.Sub(start))
	return r, nil
}
