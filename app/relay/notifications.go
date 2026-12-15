package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"iter"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

const notificationPath = "/zap-notifications"
const notificationLifetime = 7 * 86400
const maxNotifications = 32
const maxNotificationBytes = 96 << 10
const maxNotificationConnections = 4
const maxNotificationRecipients = 256

// Only the app's inherited private policy pipe supplies this view.
type notificationFrame struct {
	URL        string        `json:"url"`
	Epoch      string        `json:"epoch"`
	Signer     string        `json:"signer"`
	Recipients []string      `json:"recipients"`
	Events     []nostr.Event `json:"events"`
}

type notificationView struct {
	mu         sync.RWMutex
	url, epoch string
	signer     nostr.PubKey
	recipients map[nostr.PubKey]struct{}
	events     []nostr.Event
	eventIDs   map[nostr.ID]nostr.PubKey
	clients    map[net.Conn]*notificationClient
	relay      *khatru.Relay
	changes    chan struct{}
	metrics    notificationMetrics
}

type notificationMetrics struct {
	authOK, recipientAuthOK, authRequired, accepted, companion, filterRejected, limitRejected atomic.Uint64
	historySelected, liveSelected                                                             atomic.Uint64
}

type notificationClient struct {
	keys    map[nostr.PubKey]struct{}
	changed chan struct{}
}

func notificationConn(ws *khatru.WebSocket) net.Conn {
	if ws == nil {
		return nil
	}
	conn, _ := ws.Request.Context().Value(connectionKey{}).(net.Conn)
	return conn
}

func newNotificationView() *notificationView {
	reader := newPrototype()
	v := &notificationView{relay: reader.relay, clients: make(map[net.Conn]*notificationClient), changes: make(chan struct{}, 1)}
	v.relay.Info.Name = "BOLT12 Pay Zap Notifications"
	v.relay.Info.Description = "Recipient-authenticated read-only encrypted Zap notifications"
	v.relay.Info.SupportedNIPs = []any{1, 4, 42}
	v.relay.MaxMessageSize = 8192
	v.relay.OnEvent = func(context.Context, nostr.Event) (bool, string) { return true, "blocked: this relay is read-only" }
	v.relay.StoreEvent = nil
	v.relay.ReplaceEvent = nil
	v.relay.OnEphemeralEvent = nil
	v.relay.OnAuth = func(ctx context.Context, key nostr.PubKey) {
		v.metrics.authOK.Add(1)
		conn := notificationConn(khatru.GetConnection(ctx))
		v.mu.Lock()
		if client := v.clients[conn]; client != nil && len(client.keys) < v.relay.MaxAuthenticatedClients {
			client.keys[key] = struct{}{}
			if _, recipient := v.recipients[key]; recipient {
				v.metrics.recipientAuthOK.Add(1)
			}
			close(client.changed)
			client.changed = make(chan struct{})
		}
		v.mu.Unlock()
	}
	v.relay.OnRequest = func(ctx context.Context, f nostr.Filter) (bool, string) {
		if !notificationKinds(f.Kinds) || f.Search != "" || f.Limit < 0 ||
			len(f.IDs) > 32 || len(f.Authors) > 32 || len(f.Tags) > 1 || len(f.Tags["p"]) > 32 ||
			len(f.Tags["p"])+len(f.Authors) == 0 {
			v.metrics.filterRejected.Add(1)
			return true, "restricted: bounded direct-message filters only"
		}
		if reject, reason := reader.admitSubscription(ctx, false); reject {
			v.metrics.limitRejected.Add(1)
			return reject, reason
		}
		dm := slices.Contains(f.Kinds, 4)
		if dm && !v.authenticated(ctx, notificationConn(khatru.GetConnection(ctx)), f) {
			v.metrics.authRequired.Add(1)
			return true, "auth-required: authenticate the receiving account"
		}
		if reject, reason := reader.admitSubscription(ctx, f.IDs == nil); reject {
			v.metrics.limitRejected.Add(1)
			return reject, reason
		}
		if dm {
			v.metrics.accepted.Add(1)
		} else {
			v.metrics.companion.Add(1)
		}
		return false, ""
	}
	v.relay.QueryStored = v.query
	v.relay.PreventBroadcast = func(ws *khatru.WebSocket, filter nostr.Filter, event nostr.Event) bool {
		if !filter.Matches(event) || !v.canRead(notificationConn(ws), event) {
			return true
		}
		v.metrics.liveSelected.Add(1)
		return false
	}
	return v
}

// Amethyst asks its DM relays for NIP-17 gift wraps too. A bounded gift-wrap
// filter has no matches here. Rejecting it would close a combined Khatru REQ.
func notificationKinds(kinds []nostr.Kind) bool {
	if len(kinds) == 0 || len(kinds) > 3 {
		return false
	}
	for _, kind := range kinds {
		if kind != 4 && kind != 1059 && kind != 21059 {
			return false
		}
	}
	return true
}

func notificationFilterAuthed(client *notificationClient, filter nostr.Filter) bool {
	for _, author := range filter.Authors {
		if _, ok := client.keys[author]; ok {
			return true // Amethyst's own outbox filter names the authenticated author.
		}
	}
	for _, value := range filter.Tags["p"] {
		if key, err := nostr.PubKeyFromHex(value); err == nil {
			if _, ok := client.keys[key]; ok {
				return true
			}
		}
	}
	return false
}

func (v *notificationView) authenticated(ctx context.Context, conn net.Conn, filter nostr.Filter) bool {
	v.mu.RLock()
	client := v.clients[conn]
	if client == nil || notificationFilterAuthed(client, filter) {
		v.mu.RUnlock()
		return client != nil
	}
	changed := client.changed
	v.mu.RUnlock()
	// Khatru sends AUTH's OK immediately before calling OnAuth. An immediate
	// retry can arrive first, and several accounts can answer on this socket.
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		case <-changed:
			v.mu.RLock()
			current := v.clients[conn] == client
			ready := current && notificationFilterAuthed(client, filter)
			changed = client.changed
			v.mu.RUnlock()
			if ready || !current {
				return ready
			}
		}
	}
}

func (v *notificationView) canRead(conn net.Conn, event nostr.Event) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.url == "" || event.CreatedAt < nostr.Now()-notificationLifetime {
		return false
	}
	recipient, retained := v.eventIDs[event.ID]
	if !retained {
		return false
	}
	client := v.clients[conn]
	if client == nil {
		return false
	}
	_, authed := client.keys[recipient]
	return authed
}

func (v *notificationView) query(ctx context.Context, filter nostr.Filter) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		if filter.LimitZero || !slices.Contains(filter.Kinds, 4) {
			return
		}
		conn := notificationConn(khatru.GetConnection(ctx))
		v.mu.RLock()
		events := v.events
		v.mu.RUnlock()
		limit := filter.Limit
		for _, event := range events {
			if ctx.Err() != nil {
				return
			}
			if filter.Matches(event) && v.canRead(conn, event) {
				v.metrics.historySelected.Add(1)
				if !yield(event) || limit == 1 {
					return
				}
				if limit > 0 {
					limit--
				}
			}
		}
	}
}

func (v *notificationView) addHealth(health map[string]any) {
	v.mu.RLock()
	health["notification_connections"] = len(v.clients)
	health["notification_events"] = len(v.events)
	selfAddressed := 0
	for _, recipient := range v.eventIDs {
		if recipient == v.signer {
			selfAddressed++
		}
	}
	v.mu.RUnlock()
	health["notification_self_addressed_events"] = selfAddressed
	health["notification_auth_ok"] = v.metrics.authOK.Load()
	health["notification_recipient_auth_ok"] = v.metrics.recipientAuthOK.Load()
	health["notification_auth_required"] = v.metrics.authRequired.Load()
	health["notification_dm_filters_accepted"] = v.metrics.accepted.Load()
	health["notification_companion_filters_accepted"] = v.metrics.companion.Load()
	health["notification_filters_rejected"] = v.metrics.filterRejected.Load()
	health["notification_limits_rejected"] = v.metrics.limitRejected.Load()
	health["notification_history_selected"] = v.metrics.historySelected.Load()
	health["notification_live_selected"] = v.metrics.liveSelected.Load()
}

func (v *notificationView) http(w http.ResponseWriter, r *http.Request) {
	conn, _ := r.Context().Value(connectionKey{}).(net.Conn)
	if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
		strings.HasPrefix(r.Header.Get("Content-Type"), "application/nostr+json+rpc") || conn == nil {
		http.NotFound(w, r)
		return
	}
	v.mu.Lock()
	endpoint := v.url
	if endpoint != "" && r.Header.Get("Accept") == "application/nostr+json" && r.Header.Get("Upgrade") == "" {
		v.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		v.relay.WithServiceURL("https"+endpoint[3:]).ServeHTTP(w, r)
		return
	}
	if endpoint == "" || len(v.clients) >= maxNotificationConnections || r.Header.Get("Upgrade") != "websocket" {
		v.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	v.clients[conn] = &notificationClient{keys: make(map[nostr.PubKey]struct{}), changed: make(chan struct{})}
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
	// Use the configured external TLS name even when the origin sees HTTP.
	v.relay.WithServiceURL("https"+endpoint[3:]).ServeHTTP(upgrade, r)
}

func notificationAddress(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "wss" && u.Hostname() != "" && u.User == nil &&
		u.EscapedPath() == notificationPath && u.RawQuery == "" && u.Fragment == ""
}

func notificationCiphertext(content string) bool {
	if len(content) > 4096 {
		return false
	}
	ciphertext, iv, ok := strings.Cut(content, "?iv=")
	if !ok {
		return false
	}
	encoded, encErr := base64.StdEncoding.Strict().DecodeString(ciphertext)
	vector, ivErr := base64.StdEncoding.Strict().DecodeString(iv)
	return encErr == nil && ivErr == nil && len(vector) == 16 && len(encoded) != 0 && len(encoded)%16 == 0
}

func (v *notificationView) apply(frame *notificationFrame) {
	var endpoint, epoch string
	var signer nostr.PubKey
	recipients := make(map[nostr.PubKey]struct{})
	ids := make(map[nostr.ID]nostr.PubKey)
	var events []nostr.Event
	if frame != nil && len(frame.Recipients) <= maxNotificationRecipients && len(frame.Events) <= maxNotifications && notificationAddress(frame.URL) {
		key, keyErr := nostr.PubKeyFromHex(frame.Signer)
		if _, epochErr := digestFromHex(frame.Epoch); keyErr == nil && epochErr == nil {
			endpoint, epoch, signer = frame.URL, frame.Epoch, key
			for _, raw := range frame.Recipients {
				if recipient, err := nostr.PubKeyFromHex(raw); err == nil {
					recipients[recipient] = struct{}{}
				}
			}
			bytes, now := 0, nostr.Now()
			for _, event := range frame.Events {
				if event.Kind != 4 || event.PubKey != signer || event.CreatedAt < now-notificationLifetime || event.CreatedAt > now+60 ||
					!notificationCiphertext(event.Content) ||
					len(event.Tags) != 1 || len(event.Tags[0]) != 2 || event.Tags[0][0] != "p" {
					continue
				}
				recipient, err := nostr.PubKeyFromHex(event.Tags[0][1])
				_, allowed := recipients[recipient]
				_, seen := ids[event.ID]
				if err != nil || !allowed || seen || !event.CheckID() || !event.VerifySignature() {
					continue
				}
				encoded, _ := json.Marshal(event)
				if bytes+len(encoded) > maxNotificationBytes {
					break
				}
				bytes += len(encoded)
				ids[event.ID] = recipient
				events = append(events, event)
			}
		}
	}
	v.mu.Lock()
	reset := endpoint == "" || v.url != endpoint || v.epoch != epoch || v.signer != signer
	var revoked []net.Conn
	for conn, client := range v.clients {
		lost := false
		for key := range client.keys {
			_, was := v.recipients[key]
			_, still := recipients[key]
			lost = lost || (was && !still)
		}
		if reset || lost {
			delete(v.clients, conn)
			revoked = append(revoked, conn)
		}
	}
	changed := !slices.EqualFunc(v.events, events, func(a, b nostr.Event) bool { return a.ID == b.ID })
	v.url, v.epoch, v.signer, v.recipients, v.eventIDs, v.events = endpoint, epoch, signer, recipients, ids, events
	v.mu.Unlock()
	for _, conn := range revoked {
		_ = conn.Close()
	}
	if changed {
		select {
		case v.changes <- struct{}{}:
		default:
		}
	}
}

func (v *notificationView) broadcastChanges(ctx context.Context) {
	var previous map[nostr.ID]nostr.PubKey
	for {
		select {
		case <-ctx.Done():
			return
		case <-v.changes:
			v.mu.RLock()
			current, events := v.eventIDs, v.events
			v.mu.RUnlock()
			for _, event := range events {
				if _, sent := previous[event.ID]; !sent {
					v.relay.BroadcastEvent(event)
				}
			}
			previous = current
		}
	}
}
