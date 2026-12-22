package domain

import "time"

// DispatchWindow requires a continuous quiet period. An unobserved
// interval or a new assignment cannot count towards parking a pool.
type DispatchWindow struct {
	QuietSince time.Time
	Parked     bool
}

func (w DispatchWindow) Observe(now time.Time, grace time.Duration, outstanding int64) DispatchWindow {
	if outstanding < 0 || grace <= 0 || now.IsZero() {
		return DispatchWindow{Parked: w.Parked}
	}
	if outstanding > 0 {
		return DispatchWindow{}
	}
	if w.Parked {
		return w
	}
	if w.QuietSince.IsZero() || now.Before(w.QuietSince) {
		return DispatchWindow{QuietSince: now}
	}
	w.Parked = now.Sub(w.QuietSince) >= grace
	return w
}

// BurstHistory is local to one authorized binding and one assignment.
// Only two similar intervals between three distinct bursts earn a prediction.
// Unobserved time and old receipts cannot count as new demand.
type BurstHistory struct {
	Sample, LastHigh, Edge, Next time.Time
	Period                       time.Duration
	Accepted                     int64
}

func (h BurstHistory) Observe(now time.Time, total, burstPerSecond int64, grace, lead time.Duration) BurstHistory {
	span := now.Sub(h.Sample)
	if h.Sample.IsZero() || span <= 0 || span > 2*time.Second || total < h.Accepted || burstPerSecond <= 0 || lead <= 0 {
		return BurstHistory{Sample: now, Accepted: total}
	}
	// An event-driven wake just after a tick must not turn one arrival
	// into a burst. Fold short intervals into the next rate observation.
	if span < 250*time.Millisecond {
		return h
	}
	high := total-h.Accepted >= (burstPerSecond*int64(span)+int64(time.Second)-1)/int64(time.Second)
	h.Accepted, h.Sample = total, now
	if !h.Next.IsZero() && now.After(h.Next.Add(lead)) {
		// No repeated speculative wakes after a missed prediction.
		h.Next, h.Edge, h.Period = time.Time{}, time.Time{}, 0
	}
	if high {
		if h.LastHigh.IsZero() || now.Sub(h.LastHigh) >= grace {
			interval := now.Sub(h.Edge)
			h.Next = time.Time{}
			if !h.Edge.IsZero() && interval > 2*lead+grace && interval <= 24*time.Hour {
				if h.Period > 0 && interval-h.Period <= lead/2 && h.Period-interval <= lead/2 {
					h.Next = now.Add((interval + h.Period) / 2)
				}
				h.Period = interval
			} else {
				h.Period = 0
			}
			h.Edge = now
		}
		h.LastHigh = now
	}
	return h
}

func (h BurstHistory) Preheat(now time.Time, lead time.Duration) bool {
	return !h.Next.IsZero() && !now.Before(h.Next.Add(-lead)) && !now.After(h.Next.Add(lead))
}

func (h BurstHistory) Busy(now time.Time, grace time.Duration) bool {
	return !h.LastHigh.IsZero() && now.Sub(h.LastHigh) < grace
}

// A spare connection can isolate one busy member of a shared home. Homes
// include all reserved slots, even for tenants with no active consumers.
// Returning to the assigned home always fits the original reservation.
// The caller supplies the stable binding order shared with the cutover.
func SplitBursts(ids []string, homes map[string]int, busy map[string]bool, reserved, limit int) map[string]int {
	owner := map[int]bool{}
	out := map[string]int{}
	for _, id := range ids {
		home := homes[id]
		out[id] = home
		if !owner[home] {
			owner[home] = true
			continue
		}
		if busy[id] && reserved < limit {
			reserved++
			out[id] = reserved
		}
	}
	return out
}
