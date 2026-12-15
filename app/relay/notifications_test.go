package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/fasthttp/websocket"
)

func TestZapNotificationAuthenticationDeliveryAndRevocation(t *testing.T) {
	p := newSecuredRelay()
	alice, bob, foreign := nostr.Generate(), nostr.Generate(), nostr.Generate()
	signer := alice
	wallet := nostr.Generate()
	const publicURL = "wss://public.example/zap-notifications"
	const ciphertext = "AAAAAAAAAAAAAAAAAAAAAA==?iv=AAAAAAAAAAAAAAAAAAAAAA=="
	root := "ws://127.0.0.1:18475"
	address := root + notificationPath
	makeDM := func(key nostr.SecretKey, recipient nostr.SecretKey) nostr.Event {
		return signed(t, key, 4, nostr.Tags{{"p", recipient.Public().Hex()}}, ciphertext)
	}
	own, other := makeDM(signer, alice), makeDM(signer, bob)
	forged := makeDM(foreign, alice)
	bad := signed(t, signer, 4, nostr.Tags{{"p", alice.Public().Hex()}}, "not encrypted?iv=fake")
	receipt := signed(t, signer, 9735, nostr.Tags{{"p", alice.Public().Hex()}}, "")
	pairToken := strings.Repeat("b", 64)
	policy := &notificationFrame{URL: publicURL, Epoch: strings.Repeat("c", 64), Signer: signer.Public().Hex(),
		Recipients: []string{alice.Public().Hex(), bob.Public().Hex()}, Events: []nostr.Event{own, other, own, forged, bad, receipt}}
	set := func(value *notificationFrame) {
		t.Helper()
		frame, err := json.Marshal(map[string]any{"runtime": testDigest(strings.Repeat("a", 64)), "notifications": value,
			"receipts": []nostr.Event{receipt}, "pairs": []map[string]string{{"digest": testDigest(pairToken),
				"wallet": wallet.Public().Hex(), "client": alice.Public().Hex()}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.applyAccess(frame); err != nil {
			t.Fatal(err)
		}
	}
	set(policy)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.notifications.broadcastChanges(ctx)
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

	filter := func(recipient nostr.SecretKey) map[string]any {
		return map[string]any{"kinds": []int{4}, "#p": []string{recipient.Public().Hex()}}
	}
	giftWraps := map[string]any{"kinds": []int{1059, 21059}, "#p": []string{alice.Public().Hex()}}
	auth := func(conn *websocket.Conn, key nostr.SecretKey) nostr.Event {
		t.Helper()
		send(t, conn, []any{"REQ", "account", giftWraps, filter(key)})
		challenge := receive(t, conn)
		if label(challenge) != "AUTH" {
			t.Fatal("unauthenticated recipient did not get a challenge")
		}
		closed := receive(t, conn)
		var reason string
		if label(closed) != "CLOSED" || len(closed) != 3 || json.Unmarshal(closed[2], &reason) != nil ||
			!strings.HasPrefix(reason, "auth-required:") {
			t.Fatal("combined request did not ask the client to resubscribe after AUTH")
		}
		var value string
		if err := json.Unmarshal(challenge[1], &value); err != nil || value == "" {
			t.Fatal("missing auth challenge")
		}
		proof := signed(t, key, 22242, nostr.Tags{{"relay", publicURL}, {"challenge", value}}, "")
		if key == bob {
			wrongPath := signed(t, key, 22242, nostr.Tags{{"relay", "wss://public.example/zap-receipts"}, {"challenge", value}}, "")
			send(t, conn, []any{"AUTH", wrongPath})
			ack(t, conn, false)
		}
		send(t, conn, []any{"AUTH", proof})
		ack(t, conn, true)
		return proof
	}
	phone := dial(t, address)
	proof := auth(phone, alice)
	second := dial(t, address)
	send(t, second, []any{"AUTH", proof})
	ack(t, second, false)
	auth(second, alice)
	attacker := dial(t, address)
	auth(attacker, foreign)
	send(t, attacker, []any{"REQ", "unauthorized", filter(alice)})
	if label(receive(t, attacker)) != "AUTH" || label(receive(t, attacker)) != "CLOSED" {
		t.Fatal("AUTH for a different account must not satisfy the recipient filter")
	}
	publish(t, attacker, makeDM(foreign, alice), false)
	publish(t, phone, makeDM(signer, alice), false)
	for _, device := range []*websocket.Conn{phone, second} {
		send(t, device, []any{"REQ", "mine", giftWraps, filter(alice)})
		if event := readEvent(t, device); event.ID != own.ID || label(receive(t, device)) != "EOSE" {
			t.Fatal("combined offline replay did not yield exactly the recipient's DM")
		}
	}
	// The same physical socket may authenticate a second account explicitly.
	auth(phone, bob)
	send(t, phone, []any{"REQ", "account", filter(bob)})
	if event := readEvent(t, phone); event.ID != other.ID || label(receive(t, phone)) != "EOSE" {
		t.Fatal("second authorized account could not read its own notification")
	}
	mixed := map[string]any{"kinds": []int{4, 1059, 21059}, "#p": []string{alice.Public().Hex(), bob.Public().Hex()},
		"ids": []string{own.ID.Hex(), other.ID.Hex()}}
	send(t, second, []any{"REQ", "multi-recipient", mixed})
	if event := readEvent(t, second); event.ID != own.ID || label(receive(t, second)) != "EOSE" {
		t.Fatal("multi-recipient filter returned an account without AUTH")
	}
	send(t, phone, []any{"REQ", "multi-recipient", mixed})
	first, next := readEvent(t, phone), readEvent(t, phone)
	if first.ID == next.ID || (first.ID != own.ID && first.ID != other.ID) ||
		(next.ID != own.ID && next.ID != other.ID) || label(receive(t, phone)) != "EOSE" {
		t.Fatal("combined filter did not yield exactly both authenticated recipients")
	}
	public := dial(t, root+"/zap-receipts")
	send(t, public, []any{"REQ", "public", map[string]any{"kinds": []int{9735}}})
	if event := readEvent(t, public); event.ID != receipt.ID || label(receive(t, public)) != "EOSE" {
		t.Fatal("the public view included private notifications")
	}
	nwc := dial(t, root+"/nwc/"+pairToken)
	send(t, nwc, []any{"REQ", "private", filter(alice)})
	if label(receive(t, nwc)) != "CLOSED" {
		t.Fatal("NWC listener accepted a notification filter")
	}
	live := signed(t, signer, 4, nostr.Tags{{"p", alice.Public().Hex()}},
		"BBBBBBBBBBBBBBBBBBBBBA==?iv=AAAAAAAAAAAAAAAAAAAAAA==")
	policy.Events = append(policy.Events, live)
	set(policy)
	liveEvents := make(chan nostr.ID, 2)
	for _, device := range []*websocket.Conn{phone, second} {
		go func() {
			device.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, raw, _ := device.ReadMessage()
			var frame []json.RawMessage
			var received nostr.Event
			if json.Unmarshal(raw, &frame) == nil && len(frame) == 3 && label(frame) == "EVENT" {
				_ = json.Unmarshal(frame[2], &received)
			}
			liveEvents <- received.ID
		}()
	}
	for range 2 {
		if <-liveEvents != live.ID {
			t.Fatal("live notification did not reach both authorized devices")
		}
	}
	health := make(map[string]any)
	p.notifications.addHealth(health)
	for counter, minimum := range map[string]uint64{
		"notification_auth_ok": 4, "notification_recipient_auth_ok": 3, "notification_auth_required": 5,
		"notification_dm_filters_accepted": 4, "notification_companion_filters_accepted": 2,
		"notification_history_selected": 4, "notification_live_selected": 2,
	} {
		if got := health[counter].(uint64); got < minimum {
			t.Errorf("%s = %d, want at least %d", counter, got, minimum)
		}
	}
	if health["notification_self_addressed_events"] != 2 {
		t.Fatal("self-addressed notifications were not counted")
	}
	runtime, _, err := testDialer().Dial(root, http.Header{
		"Authorization": {"Bearer " + strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	subscribe(t, nwc, "history", map[string]any{"kinds": []int{23195}})
	history := signed(t, wallet, 23195, nostr.Tags{{"p", alice.Public().Hex()}}, strings.Repeat("x", 200000))
	if got := forward(t, runtime, nwc, history); got.ID != history.ID {
		t.Fatal("notification activity interfered with the wallet history")
	}
	policy.Recipients = []string{bob.Public().Hex()}
	set(policy)
	for _, device := range []*websocket.Conn{phone, second} {
		device.SetReadDeadline(time.Now().Add(time.Second))
		if _, _, err := device.ReadMessage(); err == nil {
			t.Fatal("revoked recipient socket remained open")
		} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatal("revocation only closed by timeout")
		}
	}
	set(nil)
	if conn, response, err := testDialer().Dial(address, nil); err == nil || response == nil || response.StatusCode != 404 {
		if conn != nil {
			conn.Close()
		}
		t.Fatal("disabled view accepted an upgrade")
	} else {
		response.Body.Close()
	}
	set(policy)
	restored := dial(t, address)
	auth(restored, bob)
	send(t, restored, []any{"REQ", "offline-after-enable", filter(bob)})
	if event := readEvent(t, restored); event.ID != other.ID || label(receive(t, restored)) != "EOSE" {
		t.Fatal("the remaining recipient could not read after re-enable")
	}
}
