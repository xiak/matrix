package domain

import (
	"math"
	"time"
)

// An odd term selects the preferred site. Only a durable decision at the
// independent ingress may advance the term or publish new receipts.
type Recovery struct {
	Binding string `json:"binding"`
	Term    int64  `json:"term"`
	Through int64  `json:"through"`
	Digest  string `json:"digest"`
}

func (s Recovery) Serving() int { return int((s.Term - 1) % 2) }

func (s Recovery) Covers(rows []Record) bool {
	if s.Term < 1 || s.Through < 0 || s.Through > int64(len(rows)) {
		return false
	}
	if s.Through == 0 {
		return s.Digest == ""
	}
	return rows[s.Through-1].Receipt.Digest == s.Digest
}

// Observation is local liveness evidence, never restored from disk.
type Observation struct {
	At            time.Time
	Term, Through int64
	Consecutive   int
}

type RecoveryPolicy struct {
	SilenceSeconds   int `json:"silenceSeconds"`
	StabilitySeconds int `json:"stabilitySeconds"`
}

func (p RecoveryPolicy) Valid() bool {
	return p.SilenceSeconds >= 3 && p.SilenceSeconds <= 120 && p.StabilitySeconds >= p.SilenceSeconds && p.StabilitySeconds <= 900
}

func (p RecoveryPolicy) Switch(s Recovery, sites [2]Observation, since, now time.Time) bool {
	if !p.Valid() || s.Term < 1 || s.Term == math.MaxInt64 || now.Before(since) {
		return false
	}
	live := s.Serving()
	next := sites[1-live]
	silence := time.Duration(p.SilenceSeconds) * time.Second
	if next.Term != s.Term || next.Through < s.Through || next.Consecutive < 1 || next.At.Before(since) || next.At.After(now) || now.Sub(next.At) >= silence {
		return false
	}
	last := since
	if sites[live].Term == s.Term && sites[live].At.After(last) {
		last = sites[live].At
	}
	if now.Sub(last) >= silence {
		return true
	}
	// A planned return needs two independent fresh proofs, plus a dwell
	// period on the survivor. A second outage can bypass the dwell only.
	return live == 1 && next.Consecutive >= 2 && now.Sub(since) >= time.Duration(p.StabilitySeconds)*time.Second
}
