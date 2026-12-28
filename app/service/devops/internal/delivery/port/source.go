package port

import (
	"errors"
	"reflect"

	devops "github.com/xiak/matrix/api/devops/v1"
)

// A source adapter identifies the wire contract. The connection supplies the
// instance and credential references. Each process registers only its own port.
type SourceAdapter interface {
	ID() devops.ResourceID
}

// SourceAdapters is immutable after wiring. It has no default provider.
type SourceAdapters[T SourceAdapter] struct{ entries map[devops.ResourceID]T }

func RegisterSourceAdapters[T SourceAdapter](items ...T) (SourceAdapters[T], error) {
	var empty SourceAdapters[T]
	if len(items) == 0 {
		return empty, errors.New("no source adapters configured")
	}
	byID := make(map[devops.ResourceID]T, len(items))
	for _, item := range items {
		// An interface may contain a nil provider pointer even when it compares non-nil.
		value := reflect.ValueOf(item)
		if !value.IsValid() || value.Kind() == reflect.Pointer && value.IsNil() {
			return empty, errors.New("missing source adapter")
		}
		id := item.ID()
		if devops.ValidateID("adapterId", string(id)) != nil {
			return empty, errors.New("invalid source adapter identity")
		}
		if _, ok := byID[id]; ok {
			return empty, errors.New("duplicate source adapter identity")
		}
		byID[id] = item
	}
	return SourceAdapters[T]{entries: byID}, nil
}

// Call only after validating the tenant and pinned connection for the work.
func (r SourceAdapters[T]) For(spec devops.SourceConnectionSpec) (T, bool) {
	impl, ok := r.entries[spec.AdapterID]
	return impl, ok
}
