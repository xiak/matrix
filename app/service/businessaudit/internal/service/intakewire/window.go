// Package intakewire owns the optional bounded HTTP representation shared
// by the producer and the audit ingress. Bodies keep their exact v1 bytes.
package intakewire

import (
	"crypto/sha256"
	"encoding/hex"
)

const (
	MediaType = "application/vnd.matrix.audit-window.v1+json"
	Limit     = 32
	// JSON encodes the original bytes as base64. Cap the outer document
	// independently of the per-event and per-receipt limits.
	MaxRequest = Limit*5500 + 128
	MaxReply   = Limit*11100 + 128
)

type Window struct {
	Events [][]byte `json:"events"`
}

type Result struct {
	Input  string `json:"input"`
	Status int    `json:"status"`
	Body   []byte `json:"body"`
}

type Reply struct {
	Results []Result `json:"results"`
}

// A response in the wrong slot cannot settle another submission, even
// when two concurrent calls reuse a business ID with different content.
func Input(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
