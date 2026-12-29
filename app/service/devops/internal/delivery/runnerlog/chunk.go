package runnerlog

import (
	"bytes"
	"sync"
	"unicode"
	"unicode/utf8"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

// Chunk is sanitized UTF-8 output with a run-wide monotonic sequence.
type Chunk struct {
	Sequence uint64
	Content  string
}

// ValidateBatch proves that chunks exactly account for one cursor advance.
// Content has already been normalized by the sandbox, but this boundary still
// rejects malformed UTF-8 and unsafe controls before publication.
func ValidateBatch(previous, next Progress, chunks []Chunk) error {
	if ValidateAdvance(previous, next) != nil {
		return ErrInvalid
	}
	if len(chunks) == 0 {
		if previous != next {
			return ErrInvalid
		}
		return nil
	}
	if previous == next || uint64(len(chunks)) > next.LastSequence ||
		next.LastSequence-uint64(len(chunks)) != previous.LastSequence {
		return ErrInvalid
	}
	var normalizedBytes int64
	for index, chunk := range chunks {
		if chunk.Sequence != previous.LastSequence+uint64(index)+1 ||
			len(chunk.Content) == 0 ||
			int64(len(chunk.Content)) > devopsv1.FixedMaxLogChunkBytes ||
			!utf8.ValidString(chunk.Content) {
			return ErrInvalid
		}
		for _, character := range chunk.Content {
			if character != '\n' && character != '\t' && unicode.IsControl(character) {
				return ErrInvalid
			}
		}
		normalizedBytes += int64(len(chunk.Content))
	}
	if normalizedBytes != next.NormalizedBytes-previous.NormalizedBytes {
		return ErrInvalid
	}
	return nil
}

// Tail keeps a bounded suffix of normalized, newline-terminated records.
// Nothing on the container reader waits for the network. A sample can be
// dropped without consuming journal progress or a log sequence.
type Tail struct {
	mu      sync.Mutex
	lines   []byte
	through int64
	changed bool
}

func (t *Tail) AppendLine(line []byte) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.through += int64(len(line))
	const limit = devopsv1.FixedMaxLogPreviewBytes
	if len(line) > limit {
		t.lines = nil
		t.changed = false
		return
	}
	if len(t.lines)+len(line) > 2*limit {
		t.lines = bytes.Clone(t.lines[len(t.lines)-limit:])
	}
	t.lines = append(t.lines, line...)
	t.changed = true
}

func (t *Tail) Take() (int64, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.changed {
		return 0, ""
	}
	t.changed = false
	lines := t.lines
	if start := len(lines) - devopsv1.FixedMaxLogPreviewBytes; start > 0 {
		lines = lines[start+bytes.IndexByte(lines[start-1:], '\n'):]
	}
	return t.through, string(lines)
}
