package main

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
)

const (
	maxEvents     = 256
	maxStoreBytes = 8 << 20
	retention     = 15 * time.Minute
	maxQuery      = 128
)

type record struct {
	event   nostr.Event
	size    int
	expires time.Time
}

// A transient reconnect buffer, never a wallet history database. No disk writes.
type buffer struct {
	mu    sync.Mutex
	items map[nostr.ID]record
	bytes int
	now   func() time.Time
}

func newBuffer() *buffer {
	return &buffer{items: make(map[nostr.ID]record), now: time.Now}
}

func (b *buffer) prune() {
	for id, r := range b.items {
		if !b.now().Before(r.expires) {
			delete(b.items, id)
			b.bytes -= r.size
		}
	}
}

func (b *buffer) save(_ context.Context, e nostr.Event) error {
	return b.saveEvent(e, false)
}

func (b *buffer) saveEvent(e nostr.Event, secured bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prune()
	if _, exists := b.items[e.ID]; exists {
		if e.Kind == 13194 {
			return eventstore.ErrDupEvent
		}
		return nil
	}
	encoded, err := json.Marshal(e)
	if err != nil {
		return err
	}
	var replaced *nostr.ID
	oldSize := 0
	if e.Kind == 13194 {
		for id, r := range b.items {
			if r.event.Kind == e.Kind && r.event.PubKey == e.PubKey {
				if e.CreatedAt < r.event.CreatedAt || (e.CreatedAt == r.event.CreatedAt && e.ID.Hex() > id.Hex()) {
					return eventstore.ErrDupEvent
				}
				x := id
				replaced = &x
				oldSize = r.size
				break
			}
		}
	}
	// Clone through JSON: callers cannot mutate retained tags/content.
	var stored nostr.Event
	if err := json.Unmarshal(encoded, &stored); err != nil {
		return err
	}
	// Only the already-authorized runtime may finish a buffered request.
	// Keep its response available to the matching client on reconnection.
	if secured && e.Kind == 23195 {
		if id, size, ok := b.answeredRequest(e); ok {
			replaced, oldSize = &id, size
		}
	}
	count, size := len(b.items)+1, b.bytes+len(encoded)
	if replaced != nil {
		count--
		size -= oldSize
	}
	var victims []nostr.ID
	if secured && (count > maxEvents || size > maxStoreBytes) {
		// First recycle a response belonging to this pair. Preserve every
		// unanswered request and every wallet info event under pressure.
		victims = b.responseVictims(e, count, size)
		for _, id := range victims {
			count--
			size -= b.items[id].size
		}
	}
	if count > maxEvents || size > maxStoreBytes {
		return errors.New("rate-limited: reconnect buffer full")
	}
	if replaced != nil {
		b.remove(*replaced)
	}
	for _, id := range victims {
		b.remove(id)
	}
	b.items[e.ID] = record{stored, len(encoded), b.now().Add(retention)}
	b.bytes += len(encoded)
	return nil
}

func (b *buffer) remove(id nostr.ID) {
	b.bytes -= b.items[id].size
	delete(b.items, id)
}

func (b *buffer) answeredRequest(response nostr.Event) (nostr.ID, int, bool) {
	pair, valid := pairFor(response)
	if valid {
		for _, tag := range response.Tags {
			if len(tag) < 2 || tag[0] != "e" {
				continue
			}
			id, err := nostr.IDFromHex(tag[1])
			if rec, ok := b.items[id]; err == nil && ok && rec.event.Kind == 23194 {
				if original, valid := pairFor(rec.event); valid && original == pair {
					return id, rec.size, true
				}
			}
		}
	}
	return nostr.ID{}, 0, false
}

func (b *buffer) responseVictims(event nostr.Event, count, size int) []nostr.ID {
	pair, paired := pairFor(event)
	var candidates []nostr.ID
	for id, item := range b.items {
		if item.event.Kind == 23195 {
			candidates = append(candidates, id)
		}
	}
	slices.SortFunc(candidates, func(a, c nostr.ID) int {
		first, second := b.items[a], b.items[c]
		pa, _ := pairFor(first.event)
		pc, _ := pairFor(second.event)
		if paired && (pa == pair) != (pc == pair) {
			if pa == pair {
				return -1
			}
			return 1
		}
		if order := first.expires.Compare(second.expires); order != 0 {
			return order
		}
		return slices.Compare(a[:], c[:])
	})
	for i, id := range candidates {
		count--
		size -= b.items[id].size
		if count <= maxEvents && size <= maxStoreBytes {
			return candidates[:i+1]
		}
	}
	return nil
}

func (b *buffer) query(ctx context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
	return b.queryVisible(ctx, f, nil)
}

func (b *buffer) removeUnlisted(access *relayAccess) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, record := range b.items {
		if !access.listed(record.event) {
			delete(b.items, id)
			b.bytes -= record.size
		}
	}
}

func (b *buffer) queryVisible(ctx context.Context, f nostr.Filter, visible func(nostr.Event) bool) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		b.mu.Lock()
		b.prune()
		found := make([]nostr.Event, 0, len(b.items))
		for _, r := range b.items {
			if f.Matches(r.event) {
				found = append(found, r.event)
			}
		}
		b.mu.Unlock()
		slices.SortFunc(found, func(a, c nostr.Event) int {
			if a.CreatedAt > c.CreatedAt {
				return -1
			}
			if a.CreatedAt < c.CreatedAt {
				return 1
			}
			return slices.Compare(a.ID[:], c.ID[:])
		})
		limit := maxQuery
		if f.Limit > 0 && f.Limit < limit {
			limit = f.Limit
		}
		if f.LimitZero {
			return
		}
		for _, e := range found {
			if limit == 0 || ctx.Err() != nil {
				return
			}
			if visible != nil && !visible(e) {
				continue
			}
			if !yield(e) {
				return
			}
			limit--
		}
	}
}
