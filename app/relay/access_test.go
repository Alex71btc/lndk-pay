package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/fasthttp/websocket"
)

func testDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func TestSecuredRelayPairsAndRevocation(t *testing.T) {
	p := newSecuredRelay()
	wallet, alice, bob := nostr.Generate(), nostr.Generate(), nostr.Generate()
	runtimeToken, aliceToken, bobToken := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	grant := func(token string, client nostr.SecretKey) map[string]string {
		return map[string]string{"digest": testDigest(token), "wallet": wallet.Public().Hex(), "client": client.Public().Hex()}
	}
	set := func(pairs ...map[string]string) {
		t.Helper()
		frame, err := json.Marshal(map[string]any{"runtime": testDigest(runtimeToken), "pairs": pairs})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.applyAccess(frame); err != nil {
			t.Fatal(err)
		}
	}
	set(grant(aliceToken, alice), grant(bobToken, bob))

	// Exercise the real protocol without requiring TCP permission in a sandbox.
	base := &pipeListener{pending: make(chan net.Conn), done: make(chan struct{})}
	listener := newLocalListener(base)
	memoryTransport = base
	t.Cleanup(func() { memoryTransport = nil })
	server := &http.Server{ConnContext: relayConnContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			p.ServeHTTP(w, r)
		} else {
			p.scopedHTTP(w, r, false)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { listener.closeClients(); server.Close(); <-done })

	root := "ws://127.0.0.1:18475"
	pairURL := func(token string) string { return root + "/proxy/nwc/" + token }
	dialer := testDialer()
	dialer.HandshakeTimeout = time.Second
	connect := func(url string, headers http.Header) *websocket.Conn {
		t.Helper()
		conn, _, err := dialer.Dial(url, headers)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	denied := func(url string, headers http.Header) {
		t.Helper()
		conn, response, err := dialer.Dial(url, headers)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, websocket.ErrBadHandshake) || response == nil || response.StatusCode != 404 {
			t.Fatal("unauthorized upgrade was not denied")
		}
		response.Body.Close()
	}
	runtimeHeader := http.Header{"Authorization": {"Bearer " + runtimeToken}}
	denied(root+"/", nil)
	denied(root+"/", http.Header{"Authorization": {"Bearer " + aliceToken}})
	denied(pairURL(runtimeToken), nil)
	internal := connect(root+"/", runtimeHeader)
	a := connect(pairURL(aliceToken), nil)
	b := connect(pairURL(bobToken), http.Header{"Origin": {"https://client.example"}})
	walletTag := nostr.Tags{{"p", wallet.Public().Hex()}}
	req := signed(t, alice, 23194, walletTag, "synthetic request")
	publish(t, b, req, false)
	publish(t, internal, req, false)
	publish(t, a, signed(t, alice, 23194, nostr.Tags{{"p", bob.Public().Hex()}}, "synthetic request"), false)
	publish(t, a, signed(t, alice, 23194, nostr.Tags{walletTag[0], {"p", bob.Public().Hex()}}, "synthetic request"), false)
	subscribe(t, internal, "requests", map[string]any{"kinds": []int{23194}})
	if got := forward(t, a, internal, req); got.ID != req.ID {
		t.Fatal("wallet did not receive own request")
	}

	reply := func(client nostr.SecretKey, value string) nostr.Event {
		return signed(t, wallet, 23195, nostr.Tags{{"p", client.Public().Hex()}, {"e", req.ID.Hex()}}, value)
	}
	first, second := reply(alice, "response A"), reply(bob, "response B")
	publish(t, a, first, false)
	subscribe(t, b, "live", map[string]any{"kinds": []int{23195}})
	publish(t, internal, first, true)
	if got := forward(t, internal, b, second); got.ID != second.ID {
		t.Fatal("live subscription delivered the wrong pair")
	}
	send(t, b, []any{"REQ", "cached", map[string]any{"kinds": []int{23195}}})
	if got := readEvent(t, b); got.ID != second.ID || label(receive(t, b)) != "EOSE" {
		t.Fatal("replay did not isolate pairs")
	}

	set(grant(aliceToken, alice))
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := b.ReadMessage(); err == nil {
		t.Fatal("revocation left the previous socket open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("revocation left the previous socket connected until timeout")
	}
	denied(pairURL(bobToken), nil)
	publish(t, internal, second, false)
	set(grant(aliceToken, alice), grant(bobToken, bob))
	reconnected := connect(pairURL(bobToken), nil)
	subscribe(t, reconnected, "empty-after-revoke", map[string]any{"kinds": []int{23195}})
	rss, err := os.ReadFile("/proc/self/statm")
	if err == nil {
		t.Logf("test process statm after active pair exchange (pages): %s", strings.TrimSpace(string(rss)))
	}
}

func TestSecuredClientEndpointDoesNotServeRuntimeHealth(t *testing.T) {
	p := newSecuredRelay()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18476/healthz", nil)
	recorder := httptest.NewRecorder()
	p.scopedHTTP(recorder, request, false)
	if recorder.Code != http.StatusNotFound {
		t.Fatal("client listener served private health")
	}
}

func TestPublicProbeThroughTLSReverseProxy(t *testing.T) {
	p := newSecuredRelay()
	key := strings.Repeat("12", 32)
	if err := p.applyAccess([]byte(fmt.Sprintf(`{"runtime":%q,"probe_key":%q}`, testDigest("runtime"), key))); err != nil {
		t.Fatal(err)
	}
	client := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.scopedHTTP(w, r, false)
	}))
	defer client.Close()
	target, err := url.Parse(client.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer proxy.Close()
	root := "wss" + strings.TrimPrefix(proxy.URL, "https")
	dialer := websocket.Dialer{TLSClientConfig: proxy.Client().Transport.(*http.Transport).TLSClientConfig}
	for _, path := range []string{"/healthz", "/api/admin/relay", "/nwc/" + strings.Repeat("a", 64)} {
		ws, response, err := dialer.Dial(root+path, nil)
		if ws != nil {
			ws.Close()
		}
		if !errors.Is(err, websocket.ErrBadHandshake) || response == nil || response.StatusCode != 404 {
			t.Fatalf("unexpected result for %q: %v", path, err)
		}
		response.Body.Close()
	}
	ws, _, err := dialer.Dial(root+"/prefix"+relayProbePath, http.Header{"Origin": {"https://web.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	challenge := strings.Repeat("c", 64)
	if err := ws.WriteMessage(websocket.TextMessage, []byte(challenge)); err != nil {
		t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(time.Second))
	_, answer, err := ws.ReadMessage()
	secret, _ := hex.DecodeString(key)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(challenge))
	if err != nil || string(answer) != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("incorrect proof: %v", err)
	}
}

func TestSecuredHistoryTrafficReusesBoundedBuffer(t *testing.T) {
	wallet := nostr.Generate()
	clients := []nostr.SecretKey{nostr.Generate(), nostr.Generate(), nostr.Generate()}
	outstanding := signed(t, clients[0], 23194, nostr.Tags{{"p", wallet.Public().Hex()}}, "queued request")
	info := signed(t, wallet, 13194, nostr.Tags{}, "list_transactions get_balance")
	for _, secured := range []bool{false, true} {
		b := newBuffer()
		for _, event := range []nostr.Event{info, outstanding} {
			if err := b.saveEvent(event, secured); err != nil {
				t.Fatal(err)
			}
		}
		completed := 0
		for i := 0; i < 400; i++ {
			client := clients[i%len(clients)]
			request := signed(t, client, 23194, nostr.Tags{{"p", wallet.Public().Hex()}}, fmt.Sprintf("history %d", i))
			if err := b.saveEvent(request, secured); err != nil {
				break
			}
			response := signed(t, wallet, 23195, nostr.Tags{{"p", client.Public().Hex()}, {"e", request.ID.Hex()}}, strings.Repeat("x", 30000))
			if err := b.saveEvent(response, secured); err != nil {
				break
			}
			if secured {
				if _, present := b.items[request.ID]; present {
					t.Fatal("an answered request remains in the reconnect buffer")
				}
			}
			completed++
		}
		if secured {
			if completed != 400 || b.bytes > maxStoreBytes || len(b.items) > maxEvents {
				t.Fatalf("rolling buffer failed: completed=%d events=%d bytes=%d", completed, len(b.items), b.bytes)
			}
			if _, ok := b.items[outstanding.ID]; !ok {
				t.Fatal("unanswered request evicted by history traffic")
			}
			if _, ok := b.items[info.ID]; !ok {
				t.Fatal("wallet info evicted by history traffic")
			}
		} else if completed != (maxEvents-2)/2 {
			t.Fatalf("expected legacy buffer saturation, completed=%d", completed)
		}
		t.Logf("secured=%v completed=%d events=%d bytes=%d", secured, completed, len(b.items), b.bytes)
	}
}
