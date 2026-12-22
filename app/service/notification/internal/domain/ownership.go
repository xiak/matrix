package domain

// Ownership advances only with a committed command. A heartbeat is the
// index of the last proof, never a wall clock supplied by a remote site.
type Ownership struct {
	Owner uint64
	Epoch uint64
	Pulse uint64
}

type Election struct {
	Site      uint64
	Epoch     uint64
	LastPulse uint64
	Return    bool
}

func (o Ownership) Apply(e Election, index uint64) (Ownership, error) {
	if e.Site < 1 || e.Site > 2 || o.Epoch != e.Epoch || index <= o.Pulse {
		return o, Conflict
	}
	if o.Owner == e.Site {
		if e.Return || e.LastPulse != 0 {
			return o, Conflict
		}
	} else {
		// The recovered primary may only take back a healthy service
		// by an explicit operator decision. Either survivor can rescue
		// a second outage, conditional on an unchanged last pulse.
		if e.Return {
			if e.Site != 1 || e.LastPulse != 0 {
				return o, Conflict
			}
		} else if e.LastPulse != o.Pulse {
			return o, Conflict
		}
		o.Owner, o.Epoch = e.Site, index
	}
	o.Pulse = index
	return o, nil
}

func (o Ownership) Allows(site, epoch uint64) bool {
	return site > 0 && site <= 2 && o.Owner == site && o.Epoch != 0 && o.Epoch == epoch
}
