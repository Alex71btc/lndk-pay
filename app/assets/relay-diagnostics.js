/* One-shot scoped diagnostics. No proof changes, relay settings or NWC secrets. */
(() => {
  const PREFIX = "relay.diag.";
  const statuses = new Set(["not_checkable", "busy", "dns_timeout", "dns_failed", "certificate",
    "tls_failed", "upgrade_rejected", "network_failed", "timeout", "relay_unknown",
    "relay_reachable", "relay_restricted", "private_reachable", "private_unavailable",
    "private_not_checkable", "public_verified", "public_unconfirmed"]);
  const path = /^\/(?:v[0-9]{1,3}|relay|nostr|ws)(?:\/(?:v[0-9]{1,3}|relay|nostr|ws)){0,2}\/?$/;
  function eligibleExternal(url) {
    if (!url || url.length > 300 || /[\s\\%?#@\x00-\x1f\x7f-\uffff]/.test(url)) return false;
    try {
      const parsed = new URL(url);
      return parsed.protocol === "wss:" && !parsed.port && !parsed.username && !parsed.password &&
        url.startsWith("wss://") && (parsed.pathname === "/" || path.test(parsed.pathname));
    } catch { return false; }
  }
  async function request(url, body) {
    const options = {credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10000)};
    if (body !== undefined) {
      options.method = "POST";
      options.headers = {"Content-Type": "application/json"};
      options.body = JSON.stringify(body);
    }
    const response = await fetch(url, options); // Existing csrf-fetch attaches token.
    if (!response.ok) throw Error("diagnostic");
    return response.json();
  }
  async function check(target, ask = request, Socket = WebSocket, page = location) {
    if (target.mode === "external") {
      if (!eligibleExternal(target.url)) return "not_checkable";
      try {
        const result = await ask("/api/admin/relay/diagnose", {url: target.url});
        return statuses.has(result.status) && result.scope === "server" ? result.status : "not_checkable";
      } catch { return "not_checkable"; }
    }
    if (target.mode !== "private" || !target.url) return "private_not_checkable";
    try {
      // Read only: private URL is selected server-side, not supplied by browser.
      const current = await ask("/api/admin/relay/status");
      const url = current.private_probe_url;
      if (!url || current.state !== "ready" || url !== target.url ||
          current.use_public_address) return "private_not_checkable";
      const parsed = new URL(url);
      if (parsed.hostname.replace(/\.$/, "") === page.hostname.replace(/\.$/, "") ||
          (page.protocol === "https:" && parsed.protocol === "ws:")) return "private_not_checkable";
      const pending = await ask("/api/admin/relay/private-probe", {});
      if (pending.url !== url.replace(/\/+$/, "") + "/.well-known/bolt12-pay-relay-check" ||
          !/^[0-9a-f]{64}$/.test(pending.challenge || "")) return "private_not_checkable";
      const proof = await globalThis.Bolt12RelayAccess.challengeProof(pending, Socket, 6000);
      const result = await ask("/api/admin/relay/private-probe/confirm", {proof});
      return result.status === "private_reachable" && result.scope === "browser"
        ? "private_reachable" : "private_not_checkable";
    } catch {
      // Browser policy, network, invalid proof or changed configuration are
      // not distinguishable reliably here. Do not mark the relay offline.
      return "private_not_checkable";
    }
  }

  function mount(container, targets, {inlinePublic = false} = {}) {
    if (!container) return null;
    const select = document.createElement("select"), button = document.createElement("button");
    const result = document.createElement("span"), link = document.createElement("a");
    select.setAttribute("aria-label", window.Bolt12I18n.t(PREFIX + "select", {}, "pay"));
    select.dataset.i18nAriaLabel = PREFIX + "select";
    select.dataset.i18nScope = "pay";
    button.type = "button";
    button.className = "secondary";
    result.className = "relayDiagnosticStatus";
    result.setAttribute("role", "status");
    link.href = "/relay";
    for (const [node, key] of [[button, "check"], [link, "manage"]]) label(node, key);
    container.classList.add("relayDiagnostic");
    container.replaceChildren(select, button, link, result);
    let list = [], signature = "", version = 0, pending = false;
    let selected = 0, outcome = "", completedAt = null;
    function label(node, key) {
      node.dataset.i18n = PREFIX + key;
      node.dataset.i18nScope = "pay";
      node.textContent = window.Bolt12I18n.t(PREFIX + key, {}, "pay");
    }
    function render() {
      const target = list[selected];
      container.hidden = !target;
      select.hidden = list.length < 2;
      select.disabled = pending;
      link.hidden = inlinePublic || target?.mode !== "public";
      button.hidden = !target || target.mode === "public";
      button.disabled = pending;
      result.hidden = !target || (!pending && !outcome && target.mode !== "public");
      result.title = completedAt && !pending ? window.Bolt12I18n.t(PREFIX + "checked_at", {date:completedAt.toLocaleString()}, "pay") : "";
      if (target?.mode === "public") {
        label(result, target.verified ? "public_verified" : "public_unconfirmed");
        result.dataset.tone = target.verified ? "positive" : "neutral";
      } else if (pending) {
        label(result, "checking");
        result.dataset.tone = "neutral";
      } else if (outcome) {
        label(result, outcome);
        result.dataset.tone = ["relay_reachable", "private_reachable"].includes(outcome) ? "positive" :
          ["not_checkable", "private_not_checkable", "busy", "relay_restricted", "relay_unknown"].includes(outcome) ? "neutral" : "warning";
      }
    }
    function refresh() {
      const next = targets().slice(0, 20);
      const key = JSON.stringify(next);
      if (key !== signature) {
        signature = key;
        list = next;
        version++;
        outcome = "";
        completedAt = null;
        selected = 0;
        select.replaceChildren(...list.map((target, index) => {
          const option = document.createElement("option");
          option.value = String(index);
          option.textContent = target.url || "";
          return option;
        }));
        select.value = "0";
      }
      render();
    }
    select.addEventListener("change", () => {
      selected = Number(select.value);
      version++;
      outcome = "";
      completedAt = null;
      render();
    });
    button.addEventListener("click", async () => {
      refresh();
      const target = list[selected], current = version;
      if (pending || !target || target.mode === "public") return;
      pending = true;
      render();
      const status = await check(target);
      pending = false;
      refresh();
      if (version === current) { outcome = status; completedAt = new Date(); }
      render();
    });
    refresh();
    return {refresh};
  }

  function externalTargets(value) {
    return [...new Set(String(value || "").split(/[,\r\n]/).map(s => s.trim()).filter(Boolean))]
      .slice(0, 20).map(url => ({mode:"external", url}));
  }
  globalThis.Bolt12RelayDiagnostics = {mount, check, externalTargets, eligibleExternal};
})();
