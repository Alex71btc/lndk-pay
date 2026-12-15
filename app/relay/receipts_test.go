package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/fasthttp/websocket"
)

func TestReceiptViewIsReadOnlyAndSeparate(t *testing.T) {
	p := newSecuredRelay()
	key := nostr.Generate()
	pairKey := nostr.Generate()
	pairToken := strings.Repeat("b", 64)
	recipient := nostr.Generate().Public().Hex()
	own := signed(t, key, 9735, nostr.Tags{{"p", recipient}}, "")
	private := signed(t, key, 4, nostr.Tags{{"p", recipient}}, "synthetic ciphertext")
	nwc := signed(t, key, 23195, nostr.Tags{{"p", recipient}}, "synthetic ciphertext")
	invalid := own
	invalid.Sig[0] ^= 1
	set := func(events *[]nostr.Event) {
		t.Helper()
		frame, err := json.Marshal(map[string]any{
			"runtime":  testDigest(strings.Repeat("a", 64)),
			"receipts": events,
			"pairs": []map[string]string{
				{"digest": testDigest(pairToken), "wallet": key.Public().Hex(), "client": pairKey.Public().Hex()},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.applyAccess(frame); err != nil {
			t.Fatal(err)
		}
	}

	base := &pipeListener{pending: make(chan net.Conn), done: make(chan struct{})}
	listener := newLocalListener(base)
	memoryTransport = base
	t.Cleanup(func() { memoryTransport = nil })
	server := &http.Server{ConnContext: relayConnContext, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.scopedHTTP(w, r, false)
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { listener.closeClients(); server.Close(); <-done })

	root := "ws://127.0.0.1:18475"
	address := root + "/zap-receipts"
	assertUnavailable := func(address string) {
		t.Helper()
		dialer := testDialer()
		conn, response, err := dialer.Dial(address, nil)
		if conn != nil {
			conn.Close()
		}
		if err == nil || response == nil || response.StatusCode != 404 {
			t.Fatalf("expected 404, got %v", err)
		}
		response.Body.Close()
	}

	assertUnavailable(address)
	set(&[]nostr.Event{invalid, own, own, private, nwc})

	// A rejected upgrade must release the slot without a WebSocket close.
	raw, peer := net.Pipe()
	bad := httptest.NewRequest(http.MethodGet, address, nil)
	bad.Header.Set("Upgrade", "websocket")
	bad = bad.WithContext(relayConnContext(bad.Context(), raw))
	rejected := httptest.NewRecorder()
	p.scopedHTTP(rejected, bad, false)
	raw.Close()
	peer.Close()
	if rejected.Code != http.StatusBadRequest {
		t.Fatal("invalid handshake was not rejected")
	}

	conn := dial(t, address)
	defer conn.Close()
	send(t, conn, []any{"REQ", "zaps", map[string]any{"kinds": []int{9735}, "#p": []string{recipient}, "limit": 100}})
	if event := readEvent(t, conn); event.ID != own.ID {
		t.Fatal("wrong receipt")
	}
	if frame := receive(t, conn); label(frame) != "EOSE" {
		t.Fatal("duplicate or unrelated event after the receipt")
	}

	wallet := dial(t, root+"/nwc/"+pairToken)
	send(t, wallet, []any{"REQ", "zaps", map[string]any{"kinds": []int{9735}}})
	if frame := receive(t, wallet); label(frame) != "CLOSED" {
		t.Fatal("NWC path accepted a receipt filter")
	}

	foreign := signed(t, nostr.Generate(), 9735, nostr.Tags{{"p", recipient}}, "")
	publish(t, conn, foreign, false)
	other := dial(t, address)
	send(t, other, []any{"REQ", "private", map[string]any{"kinds": []int{4, 23195}}})
	if frame := receive(t, other); label(frame) != "CLOSED" {
		t.Fatal("private filter accepted")
	}
	third, fourth := dial(t, address), dial(t, address)
	assertUnavailable(address)
	_ = fourth.Close()
	deadline := time.Now().Add(time.Second)
	for {
		p.receipts.mu.RLock()
		count := len(p.receipts.clients)
		p.receipts.mu.RUnlock()
		if count == receiptConnections-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("closed receipt reader did not release its slot")
		}
		time.Sleep(time.Millisecond)
	}
	fourth = dial(t, address)
	assertUnavailable(root + "/nwc/" + pairToken + "/zap-receipts")
	set(nil)
	for _, reader := range []*websocket.Conn{conn, other, third, fourth} {
		_ = reader.SetReadDeadline(time.Now().Add(time.Second))
		var netErr net.Error
		if _, _, err := reader.ReadMessage(); err == nil || errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("receipt reader remained connected after opt-out")
		}
	}
	assertUnavailable(address)

	subscribe(t, wallet, "nwc", map[string]any{"kinds": []int{23195}})
	set(&[]nostr.Event{own})
	reopened := dial(t, address)
	send(t, reopened, []any{"REQ", "zaps", map[string]any{"kinds": []int{9735}}})
	if event := readEvent(t, reopened); event.ID != own.ID {
		t.Fatal("receipt unavailable after opt-in")
	}
}
