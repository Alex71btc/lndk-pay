package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"net"
	"net/http"
	"strings"
	"sync"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

type accessPair struct {
	wallet nostr.PubKey
	client nostr.PubKey
}

type accessFrame struct {
	Runtime       string             `json:"runtime"`
	ProbeKey      string             `json:"probe_key"`
	Receipts      *[]nostr.Event     `json:"receipts"`
	Notifications *notificationFrame `json:"notifications"`
	Pairs         []struct {
		Digest string `json:"digest"`
		Wallet string `json:"wallet"`
		Client string `json:"client"`
	} `json:"pairs"`
}

type relayAccess struct {
	mu      sync.RWMutex
	runtime [sha256.Size]byte
	probe   [sha256.Size]byte
	grants  map[[sha256.Size]byte]accessPair
	pairs   map[accessPair]struct{}
	wallets map[nostr.PubKey]struct{}
}

type accessScope struct {
	runtime bool
	digest  [sha256.Size]byte
	conn    net.Conn
}

type scopeKey struct{}
type connectionKey struct{}

func relayConnContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, connectionKey{}, conn)
}

func digestFromHex(text string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if len(text) != hex.EncodedLen(len(digest)) {
		return digest, errors.New("invalid policy digest")
	}
	_, err := hex.Decode(digest[:], []byte(text))
	return digest, err
}

func (p *prototype) applyAccess(line []byte) error {
	var frame accessFrame
	if err := json.Unmarshal(line, &frame); err != nil || len(frame.Pairs) > 32 {
		return errors.New("invalid relay access snapshot")
	}
	runtime, err := digestFromHex(frame.Runtime)
	if err != nil {
		return err
	}
	var probe [sha256.Size]byte
	if frame.ProbeKey != "" {
		probe, err = digestFromHex(frame.ProbeKey)
		if err != nil {
			return err
		}
	}
	grants := make(map[[sha256.Size]byte]accessPair, len(frame.Pairs))
	pairs := make(map[accessPair]struct{}, len(frame.Pairs))
	wallets := make(map[nostr.PubKey]struct{}, len(frame.Pairs))
	for _, item := range frame.Pairs {
		key, keyErr := digestFromHex(item.Digest)
		wallet, walletErr := nostr.PubKeyFromHex(item.Wallet)
		client, clientErr := nostr.PubKeyFromHex(item.Client)
		pair := accessPair{wallet, client}
		if _, duplicate := grants[key]; duplicate || keyErr != nil || walletErr != nil || clientErr != nil || wallet == client {
			return errors.New("invalid relay access grant")
		}
		grants[key] = pair
		pairs[pair] = struct{}{}
		wallets[wallet] = struct{}{}
	}
	a := p.access
	a.mu.Lock()
	a.runtime, a.probe, a.grants, a.pairs, a.wallets = runtime, probe, grants, pairs, wallets
	p.store.removeUnlisted(a)
	a.mu.Unlock()

	p.mu.Lock()
	var revoked []net.Conn
	for ws := range p.clients {
		scope := scopeFor(ws)
		if !a.active(scope) && scope.conn != nil {
			revoked = append(revoked, scope.conn)
		}
	}
	p.mu.Unlock()
	for _, conn := range revoked {
		_ = conn.Close()
	}
	if frame.Receipts == nil || len(*frame.Receipts) > maxReceipts {
		p.receipts.replace(false, nil)
	} else {
		events := make([]nostr.Event, 0, len(*frame.Receipts))
		seen := make(map[nostr.ID]struct{})
		for _, event := range *frame.Receipts {
			if _, duplicate := seen[event.ID]; !duplicate && event.Kind == 9735 &&
				event.Content == "" && event.CheckID() && event.VerifySignature() {
				seen[event.ID] = struct{}{}
				events = append(events, event)
			}
		}
		p.receipts.replace(true, events)
	}
	p.notifications.apply(frame.Notifications)
	return nil
}

func (p *prototype) accessUpdates(input *bufio.Scanner, output io.Writer) error {
	for input.Scan() {
		if err := p.applyAccess(input.Bytes()); err != nil {
			return err
		}
		if _, err := io.WriteString(output, "policy-ok\n"); err != nil {
			return err
		}
	}
	return input.Err()
}

func scopeFor(ws *khatru.WebSocket) accessScope {
	if ws != nil {
		scope, _ := ws.Request.Context().Value(scopeKey{}).(accessScope)
		return scope
	}
	return accessScope{}
}

func (a *relayAccess) active(scope accessScope) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if scope.runtime {
		return subtle.ConstantTimeCompare(scope.digest[:], a.runtime[:]) == 1
	}
	_, ok := a.grants[scope.digest]
	return ok
}

func pairFor(e nostr.Event) (accessPair, bool) {
	var recipient nostr.PubKey
	found := false
	for _, tag := range e.Tags {
		if len(tag) == 0 || tag[0] != "p" {
			continue
		}
		if found || len(tag) < 2 {
			return accessPair{}, false
		}
		var err error
		recipient, err = nostr.PubKeyFromHex(tag[1])
		if err != nil {
			return accessPair{}, false
		}
		found = true
	}
	if e.Kind == 23194 {
		return accessPair{recipient, e.PubKey}, found
	}
	return accessPair{e.PubKey, recipient}, found
}

func (a *relayAccess) listed(event nostr.Event) bool {
	if event.Kind == 13194 {
		_, ok := a.wallets[event.PubKey]
		return ok
	}
	pair, valid := pairFor(event)
	_, ok := a.pairs[pair]
	return valid && ok
}

// Call under the access read lock. A request/response is visible solely to
// its intended role, even when a client supplies a broad subscription filter.
func (a *relayAccess) permits(scope accessScope, event nostr.Event, publish bool) bool {
	if scope.runtime {
		return subtle.ConstantTimeCompare(scope.digest[:], a.runtime[:]) == 1 &&
			(publish == (event.Kind != 23194)) && a.listed(event)
	}
	pair, valid := a.grants[scope.digest]
	if !valid {
		return false
	}
	if !publish && event.Kind == 13194 {
		return event.PubKey == pair.wallet
	}
	actual, hasRecipient := pairFor(event)
	return hasRecipient && actual == pair &&
		(publish && event.Kind == 23194 || !publish && event.Kind == 23195)
}

func (p *prototype) canRead(ws *khatru.WebSocket, event nostr.Event) bool {
	p.access.mu.RLock()
	defer p.access.mu.RUnlock()
	return p.access.permits(scopeFor(ws), event, false)
}

func (p *prototype) authorizedStored(ctx context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
	ws := khatru.GetConnection(ctx)
	return p.store.queryVisible(ctx, f, func(event nostr.Event) bool {
		return p.canRead(ws, event)
	})
}

func (p *prototype) saveAuthorized(ctx context.Context, event nostr.Event) error {
	p.access.mu.RLock()
	defer p.access.mu.RUnlock()
	if !p.access.permits(scopeFor(khatru.GetConnection(ctx)), event, true) {
		return errors.New("restricted: event outside relay grant")
	}
	return p.store.saveEvent(event, true)
}

func (p *prototype) scopedHTTP(w http.ResponseWriter, r *http.Request, runtime bool) {
	if !runtime && strings.HasSuffix(r.URL.EscapedPath(), relayProbePath) {
		p.access.probeHTTP(w, r)
		return
	}
	if !runtime && r.URL.EscapedPath() == notificationPath {
		p.notifications.http(w, r)
		return
	}
	if !runtime && r.URL.EscapedPath() == "/zap-receipts" {
		p.receipts.http(w, r)
		return
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Content-Type") == "application/nostr+json+rpc" {
		http.NotFound(w, r)
		return
	}
	var token string
	if runtime {
		if r.URL.Path != "/" || !localRequest(r) {
			http.NotFound(w, r)
			return
		}
		token, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	} else {
		// A TLS terminator may preserve a configured route prefix or strip it.
		// Authorization depends only on the final, canonical NWC capability.
		path := strings.TrimSuffix(r.URL.EscapedPath(), "/")
		index := strings.LastIndex(path, "/nwc/")
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		token = path[index+len("/nwc/"):]
	}
	if len(token) != 64 || strings.IndexFunc(token, func(r rune) bool {
		return !(r >= 'a' && r <= 'f' || r >= '0' && r <= '9')
	}) >= 0 {
		http.NotFound(w, r)
		return
	}
	conn, _ := r.Context().Value(connectionKey{}).(net.Conn)
	scope := accessScope{runtime: runtime, digest: sha256.Sum256([]byte(token)), conn: conn}
	if !p.access.active(scope) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	p.relay.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), scopeKey{}, scope)))
}
