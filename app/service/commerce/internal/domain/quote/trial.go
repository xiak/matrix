package quote

import "time"

type Selection struct {
	Request     Request `json:"request"`
	Fingerprint string  `json:"fingerprint"`
	ID          string  `json:"id"`
}

// A trial is an immutable buyer-facing snapshot. No purchase, resource
// access or recurring charge is implied by acknowledging it.
type Trial struct {
	Buyer    string    `json:"buyer"`
	IssuedBy string    `json:"issuedBy"`
	ID       string    `json:"id"`
	Basis    Offer     `json:"basis"`
	Request  Request   `json:"request"`
	Result   Candidate `json:"result"`
	Formula  string    `json:"formula"`
	Issued   time.Time `json:"issued"`
	Expires  time.Time `json:"expires"`
}

func (o Offer) Issue(s Selection, buyer, actor string, now time.Time) (Trial, error) {
	if !key.MatchString(s.ID) || buyer == "" || actor == "" || s.Fingerprint == "" {
		return Trial{}, Invalid
	}
	candidates, err := o.Evaluate(s.Request, now)
	if err != nil {
		return Trial{}, err
	}
	for _, c := range candidates {
		if c.Fingerprint == s.Fingerprint && c.TotalMinor != nil {
			expiry := now.Add(24 * time.Hour)
			if o.Until.Before(expiry) {
				expiry = o.Until
			}
			return Trial{buyer, actor, s.ID, o, s.Request, c, "monthly-pre-tax-half-up-v1", now, expiry}, nil
		}
	}
	return Trial{}, Stale
}

func (t Trial) Verify(o Offer, buyer, fp string, now time.Time) error {
	if t.Buyer != buyer || t.Result.Fingerprint != fp || now.Before(t.Issued) || !now.Before(t.Expires) {
		return Stale
	}
	next, err := o.Issue(Selection{t.Request, fp, t.ID}, buyer, t.IssuedBy, t.Issued)
	if err != nil || digest(t) != digest(next) {
		return Stale
	}
	return nil
}
