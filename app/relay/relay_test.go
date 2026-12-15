package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip04"
	"fiatjaf.com/nostr/nip44"
	"github.com/fasthttp/websocket"
)

func startTest(t *testing.T) (string, *prototype) {
	t.Helper()
	var l *localListener
	var err error
	if os.Getenv("NWC_TEST_MEMORY") == "1" {
		base := &pipeListener{pending: make(chan net.Conn), done: make(chan struct{})}
		l = newLocalListener(base)
		memoryTransport = base
		t.Cleanup(func() { memoryTransport = nil })
	} else {
		l, err = listenLocal(0)
	}
	if err != nil {
		t.Fatal(err)
	}
	p := newPrototype()
	s := &http.Server{Handler: p, ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- s.Serve(l) }()
	t.Cleanup(func() { l.closeClients(); s.Close(); <-done })
	return "ws://" + l.Addr().String() + "/", p
}
func dial(t *testing.T, address string) *websocket.Conn {
	t.Helper()
	c, _, err := testDialer().Dial(address, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetReadLimit(2 << 20)
	return c
}
func send(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := c.WriteJSON(v); err != nil {
		t.Fatal(err)
	}
}
func receive(t *testing.T, c *websocket.Conn) []json.RawMessage {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m []json.RawMessage
	_, data, err := c.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
func label(m []json.RawMessage) string { var s string; json.Unmarshal(m[0], &s); return s }
func signed(t *testing.T, sk nostr.SecretKey, kind nostr.Kind, tags nostr.Tags, content string) nostr.Event {
	t.Helper()
	e := nostr.Event{Kind: kind, Tags: tags, Content: content, CreatedAt: nostr.Now()}
	if err := e.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return e
}
func publish(t *testing.T, c *websocket.Conn, e nostr.Event, ok bool) {
	t.Helper()
	send(t, c, []any{"EVENT", e})
	ack(t, c, ok)
}
func ack(t *testing.T, c *websocket.Conn, ok bool) {
	t.Helper()
	m := receive(t, c)
	var got bool
	if len(m) > 2 {
		json.Unmarshal(m[2], &got)
	}
	if label(m) != "OK" || got != ok {
		t.Fatalf("publish expected OK=%v, got %s", ok, m)
	}
}
func forward(t *testing.T, publisher, subscriber *websocket.Conn, e nostr.Event) nostr.Event {
	t.Helper()
	send(t, publisher, []any{"EVENT", e})
	type readResult struct {
		message []json.RawMessage
		err     error
	}
	read := func(c *websocket.Conn, ch chan readResult) {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var m []json.RawMessage
		_, data, err := c.ReadMessage()
		if err == nil {
			err = json.Unmarshal(data, &m)
		}
		ch <- readResult{m, err}
	}
	acks, events := make(chan readResult, 1), make(chan readResult, 1)
	go read(publisher, acks)
	go read(subscriber, events)
	a := <-acks
	if a.err != nil {
		t.Fatal(a.err)
	}
	var ok bool
	if len(a.message) > 2 {
		json.Unmarshal(a.message[2], &ok)
	}
	if label(a.message) != "OK" || !ok {
		t.Fatalf("forward rejected: %s", a.message)
	}
	v := <-events
	if v.err != nil {
		t.Fatal(v.err)
	}
	if label(v.message) != "EVENT" {
		t.Fatalf("forward returned %s", v.message)
	}
	var got nostr.Event
	if err := json.Unmarshal(v.message[2], &got); err != nil {
		t.Fatal(err)
	}
	return got
}
func subscribe(t *testing.T, c *websocket.Conn, id string, f map[string]any) {
	t.Helper()
	send(t, c, []any{"REQ", id, f})
	m := receive(t, c)
	if label(m) != "EOSE" {
		t.Fatalf("expected EOSE, got %s", m)
	}
}
func readEvent(t *testing.T, c *websocket.Conn) nostr.Event {
	t.Helper()
	m := receive(t, c)
	if label(m) != "EVENT" {
		t.Fatalf("expected EVENT, got %s", m)
	}
	var e nostr.Event
	if err := json.Unmarshal(m[2], &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// Every key here is newly generated, synthetic, and has no wallet/backend attached.
func nwcExchange(t *testing.T, address string, large bool) {
	t.Helper()
	wallet, client := nostr.Generate(), nostr.Generate()
	walletReader, clientReader := dial(t, address), dial(t, address)
	wp, cp := dial(t, address), dial(t, address)
	subscribe(t, walletReader, "requests", map[string]any{"kinds": []int{23194}, "#p": []string{wallet.Public().Hex()}, "authors": []string{client.Public().Hex()}})
	subscribe(t, clientReader, "responses", map[string]any{"kinds": []int{23195}, "#p": []string{client.Public().Hex()}, "authors": []string{wallet.Public().Hex()}})
	publish(t, wp, signed(t, wallet, 13194, nostr.Tags{{"encryption", "nip04 nip44_v2"}}, "get_info list_transactions"), true)
	key, err := nip04.ComputeSharedSecret(wallet.Public(), client)
	if err != nil {
		t.Fatal(err)
	}
	request := `{"method":"list_transactions","params":{"limit":1000}}`
	cipher, err := nip04.Encrypt(request, key)
	if err != nil {
		t.Fatal(err)
	}
	req := signed(t, client, 23194, nostr.Tags{{"p", wallet.Public().Hex()}}, cipher)
	t.Log("request round-trip")
	got := forward(t, cp, walletReader, req)
	plain, err := nip04.Decrypt(got.Content, key)
	if err != nil || plain != request {
		t.Fatalf("request did not round-trip: %v", err)
	}
	response := `{"result_type":"list_transactions","result":{"transactions":[]},"error":null}`
	if large {
		entry := `{"type":"incoming","amount":1000,"description":"` + strings.Repeat("x", 380) + `"}`
		response = `{"result_type":"list_transactions","error":null,"result":{"transactions":[` + strings.TrimSuffix(strings.Repeat(entry+",", 1000), ",") + `]}}`
	}
	cipher, err = nip04.Encrypt(response, key)
	if err != nil {
		t.Fatal(err)
	}
	if large && len(cipher) <= 512000 {
		t.Fatal("large fixture must exceed upstream default message size")
	}
	resp := signed(t, wallet, 23195, nostr.Tags{{"p", client.Public().Hex()}, {"e", req.ID.Hex()}}, cipher)
	t.Logf("response round-trip: %d bytes", len(cipher))
	got = forward(t, wp, clientReader, resp)
	plain, err = nip04.Decrypt(got.Content, key)
	if err != nil || plain != response {
		t.Fatalf("response did not round-trip: %v", err)
	}
	if large {
		t.Logf("synthetic history: plaintext=%d encrypted=%d bytes", len(response), len(cipher))
	}
	// An abrupt disconnect must not lose the bounded reconnect buffer.
	clientReader.UnderlyingConn().Close()
	t.Log("reconnect")
	reconnected := dial(t, address)
	send(t, reconnected, []any{"REQ", "reconnect", map[string]any{"kinds": []int{23195}, "#p": []string{client.Public().Hex()}}})
	if e := readEvent(t, reconnected); e.ID != resp.ID {
		t.Fatal("response missing after reconnect")
	}
	if m := receive(t, reconnected); label(m) != "EOSE" {
		t.Fatal("missing EOSE after reconnect")
	}
	// Modern encryption is opaque to the relay as well.
	t.Log("NIP44 round-trip")
	conversation, err := nip44.GenerateConversationKey(wallet.Public(), client)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err = nip44.Encrypt(request, conversation)
	if err != nil {
		t.Fatal(err)
	}
	got = forward(t, cp, walletReader, signed(t, client, 23194, nostr.Tags{{"p", wallet.Public().Hex()}, {"encryption", "nip44_v2"}}, cipher))
	plain, err = nip44.Decrypt(got.Content, conversation)
	if err != nil || plain != request {
		t.Fatalf("NIP44 request did not round-trip: %v", err)
	}
}

func TestNWCAndLargeHistory(t *testing.T) {
	address, _ := startTest(t)
	for i := 0; i < 2; i++ {
		t.Run(fmt.Sprint("connection-", i), func(t *testing.T) { nwcExchange(t, address, i == 1) })
	}
}
func TestSharedWalletMultipleConnections(t *testing.T) {
	address, _ := startTest(t)
	wallet := nostr.Generate()
	wr, wp := dial(t, address), dial(t, address)
	subscribe(t, wr, "requests", map[string]any{"kinds": []int{23194}, "#p": []string{wallet.Public().Hex()}})
	clients := []nostr.SecretKey{nostr.Generate(), nostr.Generate()}
	for i, client := range clients {
		reader, publisher := dial(t, address), dial(t, address)
		subscribe(t, reader, fmt.Sprint(i), map[string]any{"kinds": []int{23195}, "#p": []string{client.Public().Hex()}})
		key, err := nip04.ComputeSharedSecret(wallet.Public(), client)
		if err != nil {
			t.Fatal(err)
		}
		cipher, err := nip04.Encrypt(`{"method":"get_info"}`, key)
		if err != nil {
			t.Fatal(err)
		}
		request := signed(t, client, 23194, nostr.Tags{{"p", wallet.Public().Hex()}}, cipher)
		if got := forward(t, publisher, wr, request); got.PubKey != client.Public() {
			t.Fatal("wrong request author")
		}
		cipher, err = nip04.Encrypt(`{"result_type":"get_info","result":{},"error":null}`, key)
		if err != nil {
			t.Fatal(err)
		}
		response := signed(t, wallet, 23195, nostr.Tags{{"p", client.Public().Hex()}, {"e", request.ID.Hex()}}, cipher)
		if got := forward(t, wp, reader, response); got.ID != response.ID {
			t.Fatal("wrong response routing")
		}
	}
}
func TestNIP42AuthenticationMechanism(t *testing.T) {
	address, p := startTest(t)
	original := p.relay.OnConnect
	p.relay.OnConnect = func(ctx context.Context) { original(ctx); khatru.RequestAuth(ctx) }
	// Configure before any connections; this tests the mechanism, not a read/write ACL.
	c := dial(t, address)
	challenge := receive(t, c)
	if label(challenge) != "AUTH" {
		t.Fatalf("missing challenge: %s", challenge)
	}
	var nonce string
	json.Unmarshal(challenge[1], &nonce)
	for i := 0; i < 2; i++ {
		sk := nostr.Generate()
		bad := signed(t, sk, 22242, nostr.Tags{{"relay", address}, {"challenge", "wrong"}}, "")
		send(t, c, []any{"AUTH", bad})
		ack(t, c, false)
		good := signed(t, sk, 22242, nostr.Tags{{"relay", address}, {"challenge", nonce}}, "")
		send(t, c, []any{"AUTH", good})
		ack(t, c, true)
	}
}
func TestOfflineBufferAndHandlerStop(t *testing.T) {
	address, p := startTest(t)
	writer := dial(t, address)
	sk := nostr.Generate()
	e := signed(t, sk, 23194, nostr.Tags{{"p", sk.Public().Hex()}}, "synthetic encrypted fixture")
	publish(t, writer, e, true)
	reader := dial(t, address)
	send(t, reader, []any{"REQ", "late", map[string]any{"kinds": []int{23194}}})
	if got := readEvent(t, reader); got.ID != e.ID {
		t.Fatal("offline event not buffered")
	}
	if label(receive(t, reader)) != "EOSE" {
		t.Fatal("missing EOSE")
	}
	writer.Close()
	reader.Close()
	deadline := time.Now().Add(time.Second)
	for {
		n, s := p.relay.Stats()
		if n == 0 && s == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("connections/subscriptions leaked")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestRejectKindsSignaturesFiltersAndRemoteAccess(t *testing.T) {
	address, _ := startTest(t)
	c := dial(t, address)
	sk := nostr.Generate()
	for _, kind := range []nostr.Kind{0, 1, 4, 9735, 22242, 23196, 30023} {
		publish(t, c, signed(t, sk, kind, nostr.Tags{}, "irrelevant"), false)
	}
	e := signed(t, sk, 13194, nostr.Tags{}, "get_info")
	e.Sig[0] ^= 1
	publish(t, c, e, false)
	e = signed(t, sk, 13194, nostr.Tags{}, "get_info")
	e.Content = "changed"
	publish(t, c, e, false)
	publish(t, c, signed(t, sk, 23194, nostr.Tags{}, "missing recipient"), false)
	for _, f := range []map[string]any{{}, {"kinds": []int{1}}, {"kinds": []int{13194, 9735}}, {"kinds": []int{13194}, "limit": 129}} {
		send(t, c, []any{"REQ", "denied", f})
		if m := receive(t, c); label(m) != "CLOSED" {
			t.Fatalf("filter not denied: %s", m)
		}
	}
	for _, headers := range []http.Header{{"Origin": []string{"https://remote.example"}}, {"X-Forwarded-For": []string{"127.0.0.1"}}} {
		conn, response, err := testDialer().Dial(address, headers)
		if conn != nil {
			conn.Close()
		}
		if err == nil || response.StatusCode != 403 {
			t.Fatal("remote/forwarded access accepted")
		}
	}
}
func TestSubscriptionAndConnectionLimits(t *testing.T) {
	address, p := startTest(t)
	c := dial(t, address)
	for i := 0; i < maxSubscriptions; i++ {
		subscribe(t, c, fmt.Sprint(i), map[string]any{"kinds": []int{23194}, "limit": 0})
	}
	send(t, c, []any{"REQ", "over", map[string]any{"kinds": []int{23194}, "limit": 0}})
	if m := receive(t, c); label(m) != "CLOSED" {
		t.Fatal("subscription limit not enforced")
	}
	send(t, c, []any{"CLOSE", "0"})
	deadline := time.Now().Add(time.Second)
	for {
		_, n := p.relay.Stats()
		if n == maxSubscriptions-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CLOSE did not release subscription")
		}
		time.Sleep(time.Millisecond)
	}
	subscribe(t, c, "replacement", map[string]any{"kinds": []int{23194}, "limit": 0})
	for i := 1; i < maxConnections; i++ {
		dial(t, address)
	}
	deadline = time.Now().Add(time.Second)
	for {
		n, _ := p.relay.Stats()
		if n == maxConnections {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("connections did not register")
		}
		time.Sleep(time.Millisecond)
	}
	extra, _, err := testDialer().Dial(address, nil)
	if extra != nil {
		extra.Close()
	}
	if err == nil {
		t.Fatal("connection limit not enforced")
	}
	c.UnderlyingConn().Close()
	deadline = time.Now().Add(time.Second)
	for {
		n, _ := p.relay.Stats()
		if n == maxConnections-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("abrupt disconnect did not release connection")
		}
		time.Sleep(time.Millisecond)
	}
	dial(t, address)
}
func TestOversizedMessage(t *testing.T) {
	address, _ := startTest(t)
	c := dial(t, address)
	send(t, c, []any{"EVENT", map[string]any{"content": strings.Repeat("x", maxMessage+1)}})
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err := c.ReadMessage()
	if !websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
		t.Fatalf("expected 1009 close, got %v", err)
	}
}
func TestBufferLimitsExpiryAndReplacement(t *testing.T) {
	b := newBuffer()
	clock := time.Now()
	b.now = func() time.Time { return clock }
	sk := nostr.Generate()
	for i := 0; i < maxEvents; i++ {
		e := signed(t, sk, 23194, nostr.Tags{{"p", sk.Public().Hex()}}, fmt.Sprint(i))
		if err := b.save(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.save(context.Background(), signed(t, sk, 23194, nostr.Tags{}, "overflow")); err == nil {
		t.Fatal("event cap missing")
	}
	clock = clock.Add(retention + time.Second)
	if err := b.save(context.Background(), signed(t, sk, 13194, nostr.Tags{}, "get_info")); err != nil {
		t.Fatal(err)
	}
	if len(b.items) != 1 {
		t.Fatal("expired records not purged")
	}
	e := signed(t, sk, 13194, nostr.Tags{}, "get_info list_transactions")
	e.CreatedAt++
	e.Sign(sk)
	if err := b.save(context.Background(), e); err != nil || len(b.items) != 1 {
		t.Fatal("info not replaced")
	}
	old := signed(t, sk, 13194, nostr.Tags{}, "old info")
	old.CreatedAt = e.CreatedAt - 1
	if err := old.Sign(sk); err != nil {
		t.Fatal(err)
	}
	if err := b.save(context.Background(), old); err != eventstore.ErrDupEvent {
		t.Fatal("stale info must not be rebroadcast")
	}
	big := strings.Repeat("b", 768<<10)
	for i := 0; i < 20; i++ {
		e := signed(t, sk, 23195, nostr.Tags{{"e", fmt.Sprint(i)}}, big)
		if err := b.save(context.Background(), e); err != nil {
			if b.bytes > maxStoreBytes {
				t.Fatal("byte cap exceeded")
			}
			return
		}
	}
	t.Fatal("byte cap never applied")
}
func TestHealthAndNIP11(t *testing.T) {
	p := newPrototype()
	root := "http://127.0.0.1:18475/"
	for _, path := range []string{"healthz", ""} {
		req, _ := http.NewRequest("GET", root+path, nil)
		if path == "" {
			req.Header.Set("Accept", "application/nostr+json")
		}
		recorder := httptest.NewRecorder()
		p.ServeHTTP(recorder, req)
		res := recorder.Result()
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || !json.Valid(body) {
			t.Fatalf("invalid HTTP result %d %s", res.StatusCode, body)
		}
	}
}

func TestHealthCountsLiveConnectionsAndUnexpiredEvents(t *testing.T) {
	p := newPrototype()
	now := time.Now()
	p.store.now = func() time.Time { return now }
	if err := p.store.save(context.Background(), nostr.Event{Kind: 23194}); err != nil {
		t.Fatal(err)
	}
	client := &khatru.WebSocket{}
	p.clients[client] = &clientBudget{}
	check := func(connections, events int) {
		t.Helper()
		out := httptest.NewRecorder()
		p.ServeHTTP(out, httptest.NewRequest("GET", "http://127.0.0.1:18475/healthz", nil))
		var actual struct {
			Connections *int `json:"active_connections"`
			Events      *int `json:"stored_events"`
		}
		if err := json.Unmarshal(out.Body.Bytes(), &actual); err != nil {
			t.Fatal(err)
		}
		if actual.Connections == nil || *actual.Connections != connections ||
			actual.Events == nil || *actual.Events != events {
			t.Fatalf("unexpected health counts: %s", out.Body)
		}
	}
	check(1, 1)
	delete(p.clients, client)
	now = now.Add(retention)
	check(0, 0)
}

// Socket-free fallback is explicit. It exercises the real HTTP/WebSocket handlers
// via net.Pipe, but cannot prove OS binding, process startup, or TCP behavior.
var memoryTransport *pipeListener

type pipeListener struct {
	pending chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pending:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18475} }
func testDialer() *websocket.Dialer {
	d := *websocket.DefaultDialer
	if memoryTransport != nil {
		l := memoryTransport
		d.NetDialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			client, server := net.Pipe()
			select {
			case l.pending <- server:
				return client, nil
			case <-l.done:
				client.Close()
				server.Close()
				return nil, net.ErrClosed
			case <-ctx.Done():
				client.Close()
				server.Close()
				return nil, ctx.Err()
			}
		}
	}
	return &d
}
func TestExternalSmoke(t *testing.T) {
	address := os.Getenv("NWC_TEST_URL")
	if address == "" {
		t.Skip("optional external process measurement")
	}
	nwcExchange(t, address, true)
}
