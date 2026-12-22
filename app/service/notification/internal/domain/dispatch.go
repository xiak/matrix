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
