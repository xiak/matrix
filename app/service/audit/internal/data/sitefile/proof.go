package sitefile

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	d "github.com/xiak/matrix/app/service/audit/internal/domain/site"
	s "github.com/xiak/matrix/app/service/audit/internal/usecase/site"
	"os"
	"time"
)

// Proof has no journal, credentials or network access. It can only match
// offered records against the active file and its one retained predecessor.
type Proof struct{ Root *os.Root }

func (j Proof) file(name string) (*os.File, string, error) {
	info, err := j.Root.Lstat(name)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", d.ErrGap
	}
	f, err := j.Root.Open(name)
	if err != nil {
		return nil, "", err
	}
	checked, err := f.Stat()
	if err != nil || !os.SameFile(info, checked) {
		f.Close()
		return nil, "", d.ErrGap
	}
	return f, identity(info), nil
}

func anchor(f *os.File, offset int64) (string, error) {
	n := min(int64(512), offset)
	b := make([]byte, n)
	if _, err := f.ReadAt(b, offset-n); err != nil {
		return "", d.ErrGap
	}
	return d.Hash(b), nil
}

func begin(key string) s.FileCursor {
	var b [16]byte
	rand.Read(b[:])
	return s.FileCursor{Identity: key, Generation: hex.EncodeToString(b[:]), Anchor: d.Hash(nil)}
}

type segment struct {
	file   *os.File
	cursor *s.FileCursor
	size   int64
}

func openSegment(file *os.File, c *s.FileCursor) (segment, error) {
	info, err := file.Stat()
	if err != nil {
		return segment{}, err
	}
	if c.Offset < 0 || c.Offset > info.Size() {
		return segment{}, d.ErrGap
	}
	a, err := anchor(file, c.Offset)
	if err != nil || a != c.Anchor {
		return segment{}, d.ErrGap
	}
	return segment{file, c, info.Size()}, nil
}

func (p Proof) Verify(state *s.Progress, rows []s.Record) error {
	next := *state
	if err := p.verify(&next, rows); err != nil {
		return err
	}
	*state = next
	return nil
}

func (p Proof) verify(state *s.Progress, rows []s.Record) error {
	f, id, err := p.file("access.jsonl")
	if err != nil {
		return err
	}
	defer f.Close()
	if state.Cursor.Identity == "" {
		// Enrolment includes existing material in the retained .1 file.
		state.Cursor = begin(id)
		if old, prev, e := p.file("access.jsonl.1"); e == nil {
			old.Close()
			if prev == id {
				return d.ErrGap
			}
			state.Cursor = begin(prev)
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	active := &state.Cursor
	var files []segment
	rotating := state.Cursor.Identity != id
	if rotating || state.Sealed.Identity != "" {
		old, previous, e := p.file("access.jsonl.1")
		if e == nil {
			defer old.Close()
			prior := &state.Sealed
			if rotating {
				prior = &state.Cursor
			}
			if previous != prior.Identity || previous == id {
				return d.ErrGap
			}
			part, e := openSegment(old, prior)
			if e != nil {
				return e
			}
			if !rotating && part.size != prior.Offset {
				return d.ErrGap
			}
			files = append(files, part)
		} else if rotating || !errors.Is(e, os.ErrNotExist) {
			return d.ErrGap
		}
	}
	if rotating {
		if state.Successor.Identity == "" {
			state.Successor = begin(id)
		}
		active = &state.Successor
	}
	if active.Identity != id || !rotating && state.Successor.Identity != "" {
		return d.ErrGap
	}
	current, err := openSegment(f, active)
	if err != nil {
		return err
	}
	files = append(files, current)

	// The position supplied by an agent is a hint. Match bytes including the
	// framing LF from the original, and reject ambiguous generation matches.
	type position struct {
		file   string
		offset int64
	}
	offered := make(map[position]d.Observation, len(state.Staged))
	for _, o := range state.Staged {
		offered[position{o.File, o.Start}] = o
	}
	for i, r := range rows {
		var found *s.FileCursor
		var raw []byte
		if len(r.Body) == 0 || len(r.Body) >= 4096 || r.Offset < 0 {
			return s.Conflict{Index: i}
		}
		for _, part := range files {
			if r.Offset > part.size-int64(len(r.Body))-1 {
				continue
			}
			prefix := min(r.Offset, int64(1))
			b := make([]byte, len(r.Body)+1+int(prefix))
			if _, err := part.file.ReadAt(b, r.Offset-prefix); err != nil {
				return err
			}
			if prefix != 0 && b[0] != '\n' {
				continue
			}
			line := b[prefix:]
			if line[len(line)-1] != '\n' || !bytes.Equal(line[:len(line)-1], r.Body) {
				continue
			}
			if found != nil {
				return s.Conflict{Index: i}
			}
			found, raw = part.cursor, line
		}
		if found == nil {
			return s.Conflict{Index: i}
		}
		at := *found
		at.Offset = r.Offset
		o, err := parse(raw, at)
		if err != nil {
			return s.Conflict{Index: i}
		}
		if o.End <= found.Offset {
			continue
		}
		key := position{o.File, o.Start}
		if old, exists := offered[key]; o.Start < found.Offset || exists && old.RawDigest != o.RawDigest {
			return s.Conflict{Index: i}
		}
		offered[key] = o
		if len(offered)+len(state.Pending) > d.Capacity {
			return s.ErrBusy
		}
	}
	// Commit the whole batch, including verified out-of-order records. Only
	// a contiguous, rechecked prefix can be sent. Never jump over a missing row.
	state.Coverage = "CATCHING_UP"
	for _, part := range files {
		c := part.cursor
		if c == &state.Sealed {
			continue
		}
		for {
			key := position{c.Generation, c.Offset}
			o, ok := offered[key]
			if !ok {
				break
			}
			b := make([]byte, o.End-o.Start)
			if _, err = part.file.ReadAt(b, o.Start); err != nil || d.Hash(b) != o.RawDigest {
				return d.ErrGap
			}
			state.Pending = append(state.Pending, o)
			c.Offset = o.End
			delete(offered, key)
		}
		c.Anchor, err = anchor(part.file, c.Offset)
		if err != nil {
			return err
		}
		if c.Offset != part.size {
			var end [1]byte
			if _, err = part.file.ReadAt(end[:], part.size-1); err != nil {
				return err
			}
			if end[0] != '\n' {
				if c != active {
					return d.ErrGap
				}
				state.Coverage = "PARTIAL"
			}
			break
		}
		if c == active {
			state.Coverage = "OBSERVING"
		}
	}
	if rotating && state.Cursor.Offset == files[0].size {
		state.Sealed, state.Cursor, state.Successor = state.Cursor, state.Successor, s.FileCursor{}
	}
	// Reserve one full sender batch for the missing prefix. Otherwise a
	// burst from the successor can consume every slot and deadlock recovery.
	if len(offered) > d.Capacity-128 {
		return s.ErrBusy
	}
	state.Staged = nil
	for _, o := range offered {
		state.Staged = append(state.Staged, o)
	}
	if len(state.Staged) > 0 {
		state.Coverage = "CATCHING_UP"
	}
	return nil
}

// APISIX writes a closed JSON line. Unknown keys, a second value, repeated
// keys and embedded newlines are not silently discarded.
func parse(line []byte, c s.FileCursor) (d.Observation, error) {
	var event struct {
		ID     string `json:"id"`
		At     string `json:"at"`
		Method string `json:"method"`
		Status int    `json:"status"`
	}
	if len(line) > 4096 || len(line) < 2 || line[len(line)-1] != '\n' || bytes.ContainsAny(line[:len(line)-1], "\r\n") {
		return d.Observation{}, d.ErrGap
	}
	if json.Unmarshal(line, &event) != nil {
		return d.Observation{}, d.ErrGap
	}
	expected, _ := json.Marshal(event)
	if !bytes.Equal(expected, line[:len(line)-1]) {
		return d.Observation{}, d.ErrGap
	}
	at, err := time.Parse(time.RFC3339, event.At)
	if err != nil {
		return d.Observation{}, d.ErrGap
	}
	o := d.Observation{File: c.Generation, Start: c.Offset, End: c.Offset + int64(len(line)), RawDigest: d.Hash(line), RequestID: event.ID, At: at.UTC(), Method: event.Method, Status: event.Status}
	_, err = (d.Checkpoint{File: c.Generation, Offset: c.Offset}).Append(c.Generation, o)
	return o, err
}
