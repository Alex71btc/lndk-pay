package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

const maxMessage = 1 << 20
const maxConnections = 32
const maxSubscriptions = 16

type clientBudget struct {
	subscriptions, operations int
	window                    time.Time
}
type prototype struct {
	relay         *khatru.Relay
	store         *buffer
	access        *relayAccess
	receipts      *receiptView
	notifications *notificationView
	mu            sync.Mutex
	clients       map[*khatru.WebSocket]*clientBudget
}

func allowed(k nostr.Kind) bool { return k == 13194 || k == 23194 || k == 23195 }

func newPrototype() *prototype {
	p := &prototype{relay: khatru.NewRelay(), store: newBuffer(), clients: make(map[*khatru.WebSocket]*clientBudget)}
	r := p.relay
	r.Log = log.New(io.Discard, "", 0)
	r.Info.Name = "BOLT12 Pay local NWC experiment"
	r.Info.Description = "Loopback-only prototype; no production authorization; transient data"
	r.Info.SupportedNIPs = []any{1, 11, 42}
	r.MaxMessageSize = maxMessage
	r.WriteWait = 5 * time.Second
	r.Negentropy = false
	r.OnConnect = func(ctx context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		ws := khatru.GetConnection(ctx)
		if p.access != nil {
			scope := scopeFor(ws)
			if !p.access.active(scope) {
				if scope.conn != nil {
					_ = scope.conn.Close()
				}
				return
			}
		}
		p.clients[ws] = &clientBudget{window: time.Now()}
	}
	r.OnDisconnect = func(ctx context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.clients, khatru.GetConnection(ctx))
	}
	r.OnEvent = func(ctx context.Context, e nostr.Event) (bool, string) {
		if !allowed(e.Kind) {
			return true, "blocked: only NWC kinds 13194, 23194, 23195"
		}
		if !p.operation(ctx) {
			return true, "rate-limited: operation budget exceeded"
		}
		if len(e.Content) > 768<<10 || len(e.Tags) > 64 {
			return true, "invalid: event too large"
		}
		if e.CreatedAt > nostr.Now()+120 || e.CreatedAt < nostr.Now()-900 {
			return true, "invalid: event outside local retention window"
		}
		if p.access != nil {
			// Ephemeral events bypass Khatru's StoreEvent hook.
			if e.Kind != 13194 {
				if err := p.saveAuthorized(ctx, e); err != nil {
					return true, err.Error()
				}
			}
			return false, ""
		}
		if e.Kind != 13194 {
			validRecipient := false
			for _, tag := range e.Tags {
				if len(tag) >= 2 && tag[0] == "p" {
					_, err := nostr.PubKeyFromHex(tag[1])
					validRecipient = err == nil
					break
				}
			}
			if !validRecipient {
				return true, "invalid: NWC recipient required"
			}
			// Ephemeral events bypass Khatru's StoreEvent hook. Retain briefly for reconnects.
			if err := p.store.save(ctx, e); err != nil {
				return true, err.Error()
			}
		}
		return false, ""
	}
	r.StoreEvent = p.store.save
	r.ReplaceEvent = p.store.save
	// Signal successful handling even when no subscriber is online: OnEvent has
	// already retained the ephemeral message in the bounded reconnect buffer.
	r.OnEphemeralEvent = func(context.Context, nostr.Event) {}
	r.QueryStored = p.store.query
	r.OnRequest = func(ctx context.Context, f nostr.Filter) (bool, string) {
		if len(f.Kinds) == 0 || len(f.Kinds) > 3 {
			return true, "blocked: explicit NWC kinds required"
		}
		for _, k := range f.Kinds {
			if !allowed(k) {
				return true, "blocked: unsupported kind"
			}
		}
		if f.Search != "" || f.Limit < 0 || f.Limit > maxQuery || len(f.IDs) > 32 || len(f.Authors) > 32 || len(f.Tags) > 4 {
			return true, "restricted: filter limits exceeded"
		}
		for _, values := range f.Tags {
			if len(values) > 32 {
				return true, "restricted: too many tag values"
			}
		}
		return p.admitSubscription(ctx, f.IDs == nil)
	}
	r.OnListenerRemoved = func(ws *khatru.WebSocket, _ int, _ string, _ nostr.Filter) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if b := p.clients[ws]; b != nil && b.subscriptions > 0 {
			b.subscriptions--
		}
	}
	r.OnCount = func(context.Context, nostr.Filter) (bool, string) { return true, "blocked: COUNT disabled" }
	return p
}

func newSecuredRelay() *prototype {
	p := newPrototype()
	p.access = &relayAccess{}
	p.receipts = newReceiptView()
	p.notifications = newNotificationView()
	p.relay.Info.Name = "BOLT12 Pay NWC relay"
	p.relay.Info.Description = "Pair-scoped Nostr Wallet Connect relay"
	p.relay.ReplaceEvent = p.saveAuthorized
	p.relay.QueryStored = p.authorizedStored
	p.relay.PreventBroadcast = func(ws *khatru.WebSocket, _ nostr.Filter, event nostr.Event) bool {
		return !p.canRead(ws, event)
	}
	return p
}

func (p *prototype) admitSubscription(ctx context.Context, count bool) (bool, string) {
	if !p.operation(ctx) {
		return true, "rate-limited: operation budget exceeded"
	}
	if count {
		p.mu.Lock()
		defer p.mu.Unlock()
		b := p.clients[khatru.GetConnection(ctx)]
		if b == nil || b.subscriptions >= maxSubscriptions {
			return true, "restricted: subscription limit"
		}
		b.subscriptions++
	}
	return false, ""
}

func (p *prototype) operation(ctx context.Context) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.clients[khatru.GetConnection(ctx)]
	if b == nil {
		return false
	}
	if p.access != nil && !p.access.active(scopeFor(khatru.GetConnection(ctx))) {
		return false
	}
	if time.Since(b.window) >= time.Second {
		b.window = time.Now()
		b.operations = 0
	}
	b.operations++
	return b.operations <= 60
}

func localHost(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	ip := net.ParseIP(name)
	return name == "localhost" || (ip != nil && ip.IsLoopback())
}

func localRequest(r *http.Request) bool {
	// Refuse forwarding and remote browser origins: loopback alone is insufficient.
	if !localHost(r.Host) || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !localHost(u.Host) {
			return false
		}
	}
	return true
}

func (p *prototype) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !localRequest(r) {
		http.Error(w, "local direct access only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/healthz" {
		p.mu.Lock()
		connections := len(p.clients)
		p.mu.Unlock()
		p.store.mu.Lock()
		p.store.prune()
		events := len(p.store.items)
		eventBytes := p.store.bytes
		p.store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		health := map[string]any{
			"status": "local-prototype", "active_connections": connections, "stored_events": events,
			"stored_event_bytes": eventBytes, "max_events": maxEvents, "max_store_bytes": maxStoreBytes,
			"max_connections": maxConnections, "max_subscriptions": maxSubscriptions, "max_message_bytes": maxMessage,
		}
		if p.receipts != nil {
			p.receipts.mu.RLock()
			health["receipt_connections"] = len(p.receipts.clients)
			health["receipt_events"] = len(p.receipts.events)
			p.receipts.mu.RUnlock()
		}
		if p.notifications != nil {
			p.notifications.addHealth(health)
		}
		_ = json.NewEncoder(w).Encode(health)
		return
	}
	if p.access != nil {
		p.scopedHTTP(w, r, true)
		return
	}
	if r.URL.Path != "/" || r.Header.Get("Content-Type") == "application/nostr+json+rpc" {
		http.NotFound(w, r)
		return
	}
	p.relay.ServeHTTP(w, r)
}

// Include pre-upgrade TCP connections in the cap and close hijacked WebSockets on stop.
type localListener struct {
	net.Listener
	mu     sync.Mutex
	conns  map[*localConn]struct{}
	closed bool
	limit  int
}
type localConn struct {
	net.Conn
	owner *localListener
	once  sync.Once
}

func (c *localConn) Write(data []byte) (int, error) {
	// This pinned upstream does not apply WriteWait to every JSON write.
	if err := c.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, err
	}
	return c.Conn.Write(data)
}
func (c *localConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.owner.mu.Lock(); delete(c.owner.conns, c); c.owner.mu.Unlock() })
	return err
}
func listenLocal(port int) (*localListener, error) {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	return newLocalListener(l), nil
}

func newLocalListener(l net.Listener) *localListener {
	return &localListener{Listener: l, conns: make(map[*localConn]struct{}), limit: maxConnections}
}
func (l *localListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.closed || len(l.conns) >= l.limit {
			l.mu.Unlock()
			c.Close()
			continue
		}
		wrapped := &localConn{Conn: c, owner: l}
		l.conns[wrapped] = struct{}{}
		l.mu.Unlock()
		return wrapped, nil
	}
}
func (l *localListener) closeClients() {
	l.mu.Lock()
	l.closed = true
	cs := make([]*localConn, 0, len(l.conns))
	for c := range l.conns {
		cs = append(cs, c)
	}
	l.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}
