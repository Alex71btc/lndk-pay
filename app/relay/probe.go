package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/fasthttp/websocket"
)

const relayProbePath = "/.well-known/bolt12-pay-relay-check"

func (a *relayAccess) probeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	key := a.probe
	a.mu.RUnlock()
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || key == ([sha256.Size]byte{}) || !websocket.IsWebSocketUpgrade(r) {
		http.NotFound(w, r)
		return
	}
	// This public endpoint only signs a random challenge. It cannot reach the
	// event store, pairing grants or runtime state.
	upgrader := websocket.Upgrader{HandshakeTimeout: 3 * time.Second, CheckOrigin: func(*http.Request) bool { return true }}
	ws, err := upgrader.Upgrade(w, r, http.Header{"Cache-Control": {"no-store"}})
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(64)
	_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	messageType, challenge, err := ws.ReadMessage()
	if err != nil || messageType != websocket.TextMessage {
		return
	}
	if _, err := digestFromHex(string(challenge)); err != nil {
		return
	}
	proof := hmac.New(sha256.New, key[:])
	proof.Write(challenge)
	_ = ws.SetWriteDeadline(time.Now().Add(time.Second))
	_ = ws.WriteMessage(websocket.TextMessage, []byte(hex.EncodeToString(proof.Sum(nil))))
}
