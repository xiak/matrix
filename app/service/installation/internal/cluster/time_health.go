package cluster

import (
	"context"
	"slices"
	"sync"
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
	Measurement                   *TimeMeasurement  `json:",omitempty"`
	Sources                       []ReferenceHealth `json:",omitempty"`
	ReferenceSpreadUS             *int64            `json:",omitempty"`
}

// ReferenceHealth describes one path. The recommended reference in TimeHealth
// is a measurement baseline, never an assertion about the OS time daemon.
type ReferenceHealth struct {
	Reference, Domain, Status, Reason string
	Measurement                       *TimeMeasurement `json:",omitempty"`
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

// CheckTime probes the approved private sources from this member. Validate
// the complete set before sending a packet, including on join and drain.
func CheckTime(ctx context.Context, d processmtls.Directory, node string, references ...string) (TimeHealth, error) {
	return checkTime(ctx, d, node, references, readClock, kernelSynchronized, time.Second)
}

func checkTime(ctx context.Context, d processmtls.Directory, node string, references []string,
	query func(string, string) (sample, string), synced func() bool, interval time.Duration) (TimeHealth, error) {
	local, ok := d.Member(node)
	if !ok || local.State == "retired" || len(references) == 0 || len(references) > 4 {
		return TimeHealth{}, processmtls.ErrDirectory
	}
	type path struct {
		endpoint     string
		observations []sample
		result       ReferenceHealth
	}
	paths := make([]path, len(references))
	for i, name := range references {
		endpoint, err := d.Resolve(name, "ntp")
		server, _ := d.Member(name)
		if name == node || err != nil || server.Services["ntp"] != 123 || slices.Contains(references[:i], name) {
			return TimeHealth{}, processmtls.ErrDirectory
		}
		paths[i].endpoint = endpoint
		paths[i].result = ReferenceHealth{Reference: name, Domain: server.Domain}
	}
	if ctx.Err() != nil {
		return TimeHealth{}, ctx.Err()
	}
	r := TimeHealth{Installation: d.Installation, Node: node, Revision: d.Revision, KernelSynchronized: synced()}
	start := time.Now()
	// Independent windows keep a lost server from delaying samples on a survivor.
	var wg sync.WaitGroup
	for i := range paths {
		p := &paths[i]
		wg.Go(func() {
			for n := range 3 {
				if n > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(interval):
					}
				}
				if ctx.Err() != nil {
					return
				}
				v, reason := query(local.Address, p.endpoint)
				if reason != "" {
					p.result.Status, p.result.Reason = "unhealthy", reason
					return
				}
				p.observations = append(p.observations, v)
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return TimeHealth{}, ctx.Err()
	}
	end := time.Now()
	r.ObservedAt = end.UTC()
	r.KernelSynchronized = r.KernelSynchronized && synced()
	// UTC strips the monotonic reading, so a step invalidates the entire set.
	step := end.UTC().Sub(start.UTC()) - end.Sub(start)
	for _, p := range paths {
		src := p.result
		if src.Reason == "" || step.Abs() > 5*time.Millisecond {
			observation := TimeHealth{KernelSynchronized: r.KernelSynchronized}
			observation.assess(p.observations, step)
			src.Status, src.Reason, src.Measurement = observation.Status, observation.Reason, observation.Measurement
		}
		r.Sources = append(r.Sources, src)
	}
	r.selectReference()
	return r, nil
}

// Select in configured order, never by response race. Reachability loss is
// distinguishable from evidence of conflicting time. Never average clocks.
func (r *TimeHealth) selectReference() {
	if len(r.Sources) == 1 {
		s := r.Sources[0]
		r.Status, r.Reason, r.Reference, r.Measurement = s.Status, s.Reason, s.Reference, s.Measurement
		r.Sources = nil
		return
	}
	var lo, hi int64
	var count int
	domains := map[string]bool{}
	missing, invalid := false, false
	for _, s := range r.Sources {
		if s.Measurement != nil {
			us := s.Measurement.OffsetUS
			if count == 0 {
				lo, hi = us, us
			}
			lo, hi = min(lo, us), max(hi, us)
			count++
		}
		if s.Status == "unhealthy" {
			if s.Reason == "reference_unavailable" {
				missing = true
			} else {
				invalid = true
			}
			continue
		}
		domains[s.Domain] = true
		if r.Reference == "" || r.Status == "warning" && s.Status == "healthy" {
			r.Reference, r.Measurement, r.Status, r.Reason = s.Reference, s.Measurement, s.Status, s.Reason
		}
	}
	span := hi - lo
	if count >= 2 {
		r.ReferenceSpreadUS = &span
	}
	switch {
	case r.Sources[0].Reason == "clock_step":
		r.Status, r.Reason = "unhealthy", "clock_step"
	case !r.KernelSynchronized:
		r.Status, r.Reason = "unhealthy", "kernel_unsynchronized"
	case span >= 50_000:
		r.Status, r.Reason = "unhealthy", "references_disagree"
	case invalid:
		r.Status, r.Reason = "unhealthy", "unsafe_reference"
	case r.Reference == "":
		r.Status, r.Reason = "unhealthy", "no_reference"
	case span >= 10_000:
		r.Status, r.Reason = "warning", "references_disagree"
	case missing:
		r.Status, r.Reason = "warning", "redundancy_degraded"
	case len(domains) < 2:
		r.Status, r.Reason = "warning", "shared_reference_domain"
	case slices.ContainsFunc(r.Sources, func(v ReferenceHealth) bool { return v.Status == "warning" }):
		r.Status, r.Reason = "warning", "outside_target"
	}
	if r.Status == "unhealthy" {
		r.Reference = ""
		r.Measurement = nil
	}
}
