package main

import (
	"bufio"
	"context"
	"iter"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

const maxReceipts = 48
const receiptLifetime = 7 * 86400
const receiptConnections = 4

type receiptView struct {
	mu      sync.RWMutex
	enabled bool
	events  []nostr.Event
	clients map[net.Conn]struct{}
	relay   *khatru.Relay
	changes chan struct{}
}

func newReceiptView() *receiptView {
	reader := newPrototype()
	view := &receiptView{
		relay: reader.relay, clients: make(map[net.Conn]struct{}), changes: make(chan struct{}, 1),
	}
	view.relay.Info.Name = "BOLT12 Pay Zap Receipts"
	view.relay.Info.Description = "Read-only own NIP-57 receipts"
	view.relay.Info.SupportedNIPs = []any{1, 57}
	view.relay.MaxMessageSize = 8192
	view.relay.WriteWait = time.Second
	view.relay.OnEvent = func(context.Context, nostr.Event) (bool, string) {
		return true, "blocked: this relay is read-only"
	}
	view.relay.StoreEvent = nil
	view.relay.ReplaceEvent = nil
	view.relay.OnEphemeralEvent = nil
	view.relay.OnRequest = func(ctx context.Context, f nostr.Filter) (bool, string) {
		view.mu.RLock()
		active := view.admitted(khatru.GetConnection(ctx))
		view.mu.RUnlock()
		if !active {
			return true, "restricted: receipt reader revoked"
		}
		if len(f.Kinds) != 1 || f.Kinds[0] != 9735 || f.Search != "" || f.Limit < 0 ||
			len(f.IDs) > 32 || len(f.Authors) > 32 || len(f.Tags) > 4 {
			return true, "restricted: bounded receipt filters only"
		}
		for _, values := range f.Tags {
			if len(values) > 32 {
				return true, "restricted: too many tag values"
			}
		}
		return reader.admitSubscription(ctx, f.IDs == nil)
	}
	view.relay.QueryStored = view.query
	view.relay.PreventBroadcast = func(ws *khatru.WebSocket, _ nostr.Filter, event nostr.Event) bool {
		view.mu.RLock()
		defer view.mu.RUnlock()
		return !view.admitted(ws) || event.CreatedAt < nostr.Now()-receiptLifetime ||
			!slices.ContainsFunc(view.events, func(e nostr.Event) bool { return e.ID == event.ID })
	}
	return view
}

// Call under the view lock.
func (v *receiptView) admitted(ws *khatru.WebSocket) bool {
	conn, _ := ws.Request.Context().Value(connectionKey{}).(net.Conn)
	_, tracked := v.clients[conn]
	return v.enabled && tracked
}

type receiptUpgrade struct {
	http.ResponseWriter
	release  func()
	hijacked bool
}

func (w *receiptUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffers, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	return &receiptConn{Conn: conn, release: w.release}, buffers, nil
}

type receiptConn struct {
	net.Conn
	release func()
}

func (c *receiptConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (v *receiptView) http(w http.ResponseWriter, r *http.Request) {
	conn, _ := r.Context().Value(connectionKey{}).(net.Conn)
	if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/nostr+json+rpc") ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || conn == nil {
		http.NotFound(w, r)
		return
	}
	v.mu.Lock()
	if !v.enabled || len(v.clients) >= receiptConnections {
		v.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	v.clients[conn] = struct{}{}
	v.mu.Unlock()
	release := func() {
		v.mu.Lock()
		delete(v.clients, conn)
		v.mu.Unlock()
	}
	upgrade := &receiptUpgrade{ResponseWriter: w, release: release}
	defer func() {
		if !upgrade.hijacked {
			release()
		}
	}()
	w.Header().Set("Cache-Control", "no-store")
	// Khatru returns after launching its WebSocket goroutines. Keep the
	// reservation until the hijacked connection itself closes.
	v.relay.HandleWebsocket(upgrade, r)
}

func (v *receiptView) query(ctx context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		v.mu.RLock()
		events := v.events
		v.mu.RUnlock()
		limit := f.Limit
		if limit == 0 || limit > maxReceipts {
			limit = maxReceipts
		}
		cutoff := nostr.Now() - receiptLifetime
		for _, event := range events {
			if ctx.Err() != nil {
				return
			}
			if event.CreatedAt >= cutoff && f.Matches(event) {
				if !yield(event) || limit == 1 {
					return
				}
				limit--
			}
		}
	}
}

// Only the inherited app pipe can replace this view. The NWC store and
// subscriptions are separate and are never consulted here.
func (v *receiptView) replace(enabled bool, events []nostr.Event) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.enabled = enabled
	if !enabled {
		v.events = nil
		for conn := range v.clients {
			_ = conn.Close()
		}
		clear(v.clients)
		return
	}
	v.events = events
	select {
	case v.changes <- struct{}{}:
	default:
	}
}

func (v *receiptView) broadcastChanges(ctx context.Context) {
	previous := make(map[nostr.ID]struct{})
	for {
		select {
		case <-ctx.Done():
			return
		case <-v.changes:
			v.mu.RLock()
			current := v.events
			v.mu.RUnlock()
			next := make(map[nostr.ID]struct{}, len(current))
			for _, event := range current {
				next[event.ID] = struct{}{}
				if _, sent := previous[event.ID]; !sent {
					v.relay.BroadcastEvent(event)
				}
			}
			previous = next
		}
	}
}
