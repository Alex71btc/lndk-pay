// Browser challenge only: no backend egress, no new protocol or proof format.
(() => {
  function matchesPending(pending, url, revision, usePublic) {
    return Boolean(pending && url && revision && pending.url === url &&
      pending.revision === revision && usePublic === true);
  }
  async function verify(request, Socket = WebSocket, timeout = 6000, expectedUrl = null) {
    const check = await request("/api/admin/relay/probe", {method:"POST"});
    if (expectedUrl && check.url !== expectedUrl.replace(/\/+$/, "") + "/.well-known/bolt12-pay-relay-check") throw Error("Relay configuration changed");
    const proof = await challengeProof(check, Socket, timeout);
    return request("/api/admin/relay/probe/confirm", {
      method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({proof}),
    });
  }
  function challengeProof(check, Socket, timeout) {
    return new Promise((resolve, reject) => {
      const ws = new Socket(check.url);
      let complete = false;
      const finish = value => {
        if (complete) return;
        complete = true;
        clearTimeout(timer);
        try { ws.close(); } catch {}
        if (typeof value === "string" && /^[0-9a-f]{64}$/.test(value)) resolve(value);
        else reject(new Error("Relay proof failed"));
      };
      const timer = setTimeout(() => finish(), timeout);
      ws.onopen = () => { try { ws.send(check.challenge); } catch { finish(); } };
      ws.onclose = ws.onerror = () => finish();
      ws.onmessage = event => finish(event.data);
    });
  }
  async function verifySaved(request, pending, Socket = WebSocket,
      pause = ms => new Promise(resolve => setTimeout(resolve, ms))) {
    // Wait for the supervised process to become ready; a configuration change
    // invalidates the pending check immediately. Never probe a different URL.
    for (let attempt = 0; attempt < 12; attempt++) {
      const current = await request("/api/admin/relay");
      if (!matchesPending(pending, current.addresses?.public_wss_url,
          current.addresses?.revision, current.addresses?.use_public_address)) throw Error("Relay configuration changed");
      if (current.addresses.public_verified) return {verified: true};
      if (current.state === "ready") return verify(request, Socket, 6000, pending.url);
      if (!current.enabled) throw Error("Relay disabled");
      await pause(500);
    }
    throw Error("Relay not ready");
  }
  globalThis.Bolt12RelayAccess = {matchesPending, verify, verifySaved, challengeProof};
})();
