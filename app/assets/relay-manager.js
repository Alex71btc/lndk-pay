(() => {
  "use strict";

  const byId = id => document.getElementById(id);
  const t = key => window.Bolt12I18n.t(key);
  const state = byId("relayState");
  const message = byId("relayMessage");
  const enable = byId("relayEnable");
  const disable = byId("relayDisable");
  const restart = byId("relayRestart");
  const refresh = byId("relayRefresh");
  const metrics = byId("relayMetrics");
  const address = byId("relayLocalAddress");
  const copy = byId("relayCopy");
  const copyResult = byId("relayCopyResult");
  const publicAddress = byId("relayPublicAddress");
  const usePublicAddress = byId("relayUsePublicAddress");
  const sharedEnabled = byId("relaySharedEnabled");
  const accessMode = byId("relayAccessMode");
  const ownReceipts = byId("relayOwnReceipts");
  const receiptUrl = byId("relayReceiptUrl");
  const notifications = byId("relayNotifications");
  const notificationUrl = byId("relayNotificationUrl");
  const saveAddress = byId("relaySaveAddress");
  const checkPublic = byId("relayCheckPublic");
  const addressMessage = byId("relayAddressMessage");
  const labels = {
    disabled: "label.disabled", stopped: "label.disabled", starting: "relay.starting",
    ready: "relay.running", restarting: "relay.restarting", stopping: "relay.stopping",
    unavailable: "relay.error",
  };
  const transitioning = new Set(["starting", "restarting", "stopping"]);
  const errors = {
    invalid_configuration: "relay.error_config", external_endpoint: "relay.error_external",
    nwc_metadata: "relay.error_metadata", bind_failed: "relay.error_bind",
    binary_missing: "relay.error_binary", start_failed: "relay.error_start",
  };
  let snapshot;
  let busy = false;
  let savingAddress = false;
  let checkingPublic = false;
  let uptimeSampledAt;
  let uptimeTimer;

  function label(element, key) {
    element.dataset.i18n = key;
    element.textContent = t(key);
  }

  function showMessage(key, isError = false) {
    message.hidden = !key;
    message.dataset.error = isError;
    if (key) label(message, key);
  }

  function formatUptime(seconds) {
    const locale = window.Bolt12I18n.getLanguage();
    const units = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]];
    const values = [];
    for (const [size, unit] of units) {
      const amount = Math.floor(seconds / size);
      seconds %= size;
      if (amount || (unit === "second" && !values.length)) {
        values.push(new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: "short" }).format(amount));
      }
    }
    return values.slice(0, 2).join(" ");
  }

  function relayTooltip(target, id, text) {
    let tooltip = byId(id);
    if (!tooltip) {
      tooltip = document.createElement("span");
      tooltip.id = id;
      tooltip.className = "relayTooltip";
      tooltip.setAttribute("role", "tooltip");
      target.classList.add("relayTooltipTarget");
      target.tabIndex = 0;
      target.setAttribute("aria-describedby", id);
      target.append(tooltip);
      target.addEventListener("click", () => target.focus());
      target.addEventListener("keydown", event => {
        if (event.key === "Escape") target.blur();
      });
    }
    tooltip.textContent = text;
  }

  function renderMetrics(values) {
    clearInterval(uptimeTimer);
    const number = new Intl.NumberFormat(window.Bolt12I18n.getLanguage(), { maximumFractionDigits: 2 });
    const fields = [
      ["uptime_seconds", "relay.uptime", formatUptime],
      ["rss_bytes", "relay.ram", value => `${number.format(value / (1024 * 1024))} MiB`],
      ["active_connections", "relay.active_connections", value => number.format(value)],
      ["stored_events", "relay.nwc_events", value => number.format(value)],
      ["receipt_events", "relay.receipt_events", value => number.format(value)],
      ["notification_events", "relay.notification_events", value => number.format(value)],
    ];
    metrics.replaceChildren();
    for (const [key, title, format] of fields) {
      if (!Number.isFinite(values[key]) || values[key] < 0) continue;
      const item = document.createElement("div");
      const term = document.createElement("dt");
      const value = document.createElement("dd");
      label(term, title);
      if (key === "uptime_seconds") {
        const updateUptime = () => {
          const elapsed = Math.floor((performance.now() - uptimeSampledAt) / 1000);
          value.textContent = format(values[key] + elapsed);
        };
        updateUptime();
        uptimeTimer = setInterval(updateUptime, 1000);
      } else {
        value.textContent = format(values[key]);
      }
      item.append(term, value);
      metrics.append(item);
      if (key === "active_connections") {
        relayTooltip(item, "relayActiveConnectionsHint", t("relay.active_connections_hint"));
      }
    }
    metrics.hidden = !metrics.childElementCount;
  }

  function renderConnections(connections) {
    const rows = byId("relayConnectionRows");
    const hint = byId("relayConnectionHint");
    rows.replaceChildren();
    if (Array.isArray(connections)) {
      for (const connection of connections) {
        const row = rows.insertRow();
        row.insertCell().textContent = connection.name || t("nwc.default_name");
        label(row.insertCell(), connection.backend_id === "lnd-default" ? "backend.name_lnd" : "backend.name_phoenixd");
        label(row.insertCell(), connection.enabled ? "label.enabled" : "label.disabled");
      }
    }
    byId("relayConnections").hidden = !rows.childElementCount;
    hint.hidden = !!rows.childElementCount;
    label(hint, Array.isArray(connections) ? "relay.no_connections" : "relay.error_connections");
  }

  function updateButtons() {
    const pending = busy || savingAddress || checkingPublic;
    const status = snapshot?.state;
    const canEnable = !snapshot?.enabled && (status === "disabled" || status === "stopped");
    const canDisableOrRestart = snapshot?.enabled && ["ready", "unavailable", "stopped"].includes(status);
    enable.disabled = pending || !canEnable;
    disable.disabled = pending || !canDisableOrRestart;
    restart.disabled = pending || !canDisableOrRestart;
    refresh.disabled = pending;
    saveAddress.disabled = pending || !snapshot;
    publicAddress.disabled = saveAddress.disabled;
    usePublicAddress.disabled = saveAddress.disabled;
    ownReceipts.disabled = saveAddress.disabled;
    notifications.disabled = saveAddress.disabled;
    sharedEnabled.disabled = saveAddress.disabled;
    accessMode.disabled = saveAddress.disabled;
    const changed = publicAddress.value.trim() !== (savedPublic || "") || sharedEnabled.checked !== savedShared;
    checkPublic.disabled = checkingPublic || saveAddress.disabled || snapshot?.state !== "ready" || !savedPublic || changed;
    const publicStatus = byId("relayPublicStatus");
    const verified = !checkingPublic && !changed && savedVerified && status === "ready";
    label(publicStatus, checkingPublic ? "relay.public_checking" : changed ? (sharedEnabled.checked ? "relay.shared_unconfirmed" : "relay.public_unconfirmed") :
      verified ? "relay.public_verified" : checkFailed ? "relay.public_check_failed" : "relay.public_unconfirmed");
    publicStatus.dataset.tone = verified ? "positive" : !checkingPublic && !changed && checkFailed ? "warning" : "neutral";
    const mode = sharedEnabled.checked ? "shared" : usePublicAddress.checked ? "custom" : "private";
    accessMode.value = mode;
    accessMode.querySelector('[value="shared"]').disabled = !sharedSupported || !sharedCandidate;
    byId("relaySharedHint").hidden = mode !== "shared";
    byId("relayPrivateHint").hidden = mode !== "private";
    byId("relayHybridHint").hidden = mode !== "shared" || usePublicAddress.checked;
    publicAddress.hidden = byId("relayPublicLabel").hidden = byId("relayPublicHint").hidden = mode !== "custom";
    byId("relaySharedCandidate").hidden = mode !== "shared";
    byId("relaySharedCandidate").textContent = publicAddress.value;
    byId("relayAdoptShared").hidden = mode !== "shared" || !sharedSupported || !sharedCandidate ||
      (publicAddress.value === sharedCandidate && usePublicAddress.checked);
    byId("relayAdoptShared").disabled = pending;
    for (const [prefix, available] of [["relayProxy", snapshot?.addresses?.proxy_target],
      ["relayLan", snapshot?.addresses?.proxy_lan_target], ["relayInterface", snapshot?.addresses?.proxy_interface]]) {
      byId(prefix+"Label").hidden = byId(prefix+"Value").hidden = mode !== "custom" || !available;
    }
    byId("relayPublicStatus").hidden = mode === "private" || !publicAddress.value.trim();
    checkPublic.hidden = mode === "private" || verified;
    privateDiagnostic?.refresh();

  }

  let addressRevision;
  let savedPublic, savedVerified = false, checkFailed = false;
  let modeIntent = false, savedPreference = false, offeredInitialMode = false;
  let savedShared = false, sharedCandidate = "", sharedSupported = false;
  const privateDiagnostic = globalThis.Bolt12RelayDiagnostics?.mount(byId("relayPrivateDiagnostic"), () =>
    snapshot && !usePublicAddress.checked && !modeIntent && snapshot.enabled
      ? [{mode:"private", url:snapshot.addresses?.local_client_url || "", state:snapshot.state, revision:addressRevision}] : []);


  function renderAddresses(addresses) {
    if (snapshot) snapshot.addresses = addresses;
    addressRevision = addresses.revision;
    savedPublic = addresses.public_wss_url;
    savedVerified = addresses.public_verified === true;
    checkFailed = false;
    savedShared = addresses.shared_domain_enabled === true;
    savedPreference = addresses.use_public_address === true;
    modeIntent = false;
    sharedCandidate = addresses.shared_domain_candidate || "";
    sharedSupported = addresses.shared_domain_supported === true;
    sharedEnabled.checked = savedShared;
    byId("relayProxyLabel").hidden = byId("relayProxyValue").hidden = !addresses.proxy_target;
    byId("relayProxyTarget").textContent = addresses.proxy_target ? `http://${addresses.proxy_target}` : "";
    byId("relayLanLabel").hidden = byId("relayLanValue").hidden = !addresses.proxy_lan_target;
    byId("relayLanTarget").textContent = addresses.proxy_lan_target ? `http://${addresses.proxy_lan_target}` : "";
    byId("relayInterfaceLabel").hidden = byId("relayInterfaceValue").hidden = !addresses.proxy_interface;
    for (const id of ["relayProxyCopyResult", "relayLanCopyResult"]) {
      byId(id).textContent = "";
      delete byId(id).dataset.i18n;
    }
    for (const [element, value, fallback] of [
      [address, addresses.local_client_url, "relay.address_unavailable"],
      [byId("relayRuntimeAddress"), addresses.runtime_url, "relay.address_unavailable"],
      [byId("relayClientListener"), addresses.client_port ? `${addresses.client_bind}:${addresses.client_port}` : "", "relay.address_unavailable"],
      [byId("relayEffectiveAddress"), addresses.effective_client_url, "relay.address_unavailable"],
    ]) {
      if (value) {
        delete element.dataset.i18n;
        element.textContent = value;
      } else {
        label(element, fallback);
      }
    }
    copy.hidden = !addresses.local_client_url;
    copyResult.textContent = "";
    delete copyResult.dataset.i18n;
    publicAddress.value = addresses.public_wss_url || "";
    usePublicAddress.checked = addresses.use_public_address === true;
    if (!offeredInitialMode && addresses.relay_first_setup && sharedSupported && sharedCandidate) {
      offeredInitialMode = true;
      publicAddress.value = sharedCandidate;
      sharedEnabled.checked = usePublicAddress.checked = true;
      modeIntent = true;
    }
    ownReceipts.checked = addresses.own_receipts === true;
    receiptUrl.textContent = addresses.receipt_url || "";
    receiptUrl.hidden = !addresses.receipt_url;
    notifications.value = addresses.notifications || "external";
    notificationUrl.textContent = addresses.notification_url || "";
    byId("relayNotificationAddress").hidden = !addresses.notification_url;
    byId("relayNotificationCopyResult").textContent = "";
    delete byId("relayNotificationCopyResult").dataset.i18n;
  }

  function render(data) {
    snapshot = data;
    uptimeSampledAt = performance.now();
    state.dataset.state = data.state;
    label(state, labels[data.state] || "relay.error");
    renderAddresses(data.addresses || {});
    const hash = data.khatru_revision || "";
    const revision = byId("relayRevision");
    const build = byId("relayBuild");
    build.hidden = !hash;
    revision.textContent = hash.slice(0, 12);
    if (hash) relayTooltip(build, "relayRevisionHint", hash);
    renderMetrics(data.state === "ready" ? data.metrics || {} : {});
    renderConnections(data.connections);
    showMessage(data.state === "unavailable" ? errors[data.error] || "relay.error_start" : null, true);
    updateButtons();
  }

  async function request(url, options) {
    const result = await fetch(url, { cache: "no-store", ...options });
    if (result.status === 401) {
      location.assign("/pay-login?next=/relay");
    }
    if (!result.ok) throw new Error(String(result.status));
    return result.json();
  }

  async function update(action) {
    if (busy || savingAddress) return;
    busy = true;
    updateButtons();
    if (action) showMessage("relay.working");
    try {
      if (action === "restart") {
        await request("/api/admin/relay/restart", { method: "POST" });
      } else if (action) {
        await request("/api/admin/relay/settings", {
          method: "PUT", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: action === "enable" }),
        });
      }
      for (let attempt = 0; attempt < 12; attempt++) {
        const data = await request("/api/admin/relay", { signal: AbortSignal.timeout(5000) });
        render(data);
        if (!transitioning.has(data.state)) break;
        if (attempt < 11) await new Promise(resolve => setTimeout(resolve, 750));
      }
    } catch {
      const current = await request("/api/admin/relay", { signal: AbortSignal.timeout(5000) }).catch(() => null);
      if (current) render(current);
      else {
        snapshot = null;
        state.dataset.state = "unavailable";
        label(state, "relay.error");
        renderMetrics({});
      }
      showMessage(action ? "relay.error_action" : "relay.error_status", true);
    } finally {
      busy = false;
      updateButtons();
    }
  }

  enable.addEventListener("click", () => update("enable"));
  disable.addEventListener("click", () => update("disable"));
  restart.addEventListener("click", () => update("restart"));
  refresh.addEventListener("click", () => update());
  async function copyAddress(element, result) {
    try {
      await navigator.clipboard.writeText(element.textContent);
      label(result, "relay.copied");
    } catch {
      const range = document.createRange();
      range.selectNodeContents(element);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      label(result, "relay.copy_manual");
    }
  }
  copy.addEventListener("click", () => copyAddress(address, copyResult));
  for (const prefix of ["relayProxy", "relayLan"]) {
    byId(`${prefix}Copy`).addEventListener("click", () =>
      copyAddress(byId(`${prefix}Target`), byId(`${prefix}CopyResult`)));
  }
  byId("relayNotificationCopy").addEventListener("click", () =>
    copyAddress(notificationUrl, byId("relayNotificationCopyResult")));
  accessMode.addEventListener("change", () => {
    const mode = accessMode.value;
    if (mode === "shared" && (!sharedSupported || !sharedCandidate)) return;
    modeIntent = true;
    sharedEnabled.checked = mode === "shared";
    usePublicAddress.checked = mode !== "private";
    if (mode === "shared") publicAddress.value = sharedCandidate;
    else if (mode === "custom" && publicAddress.value === sharedCandidate) publicAddress.value = "";
    updateButtons();
  });
  byId("relayAdoptShared").addEventListener("click", () => {
    if (!sharedSupported || !sharedCandidate) return;
    modeIntent = true; publicAddress.value = sharedCandidate;
    sharedEnabled.checked = usePublicAddress.checked = true; updateButtons();
  });
  publicAddress.addEventListener("input", updateButtons);
  byId("relayAddressForm").addEventListener("submit", async event => {
    event.preventDefault();
    if (saveAddress.disabled) return;
    const sharedChange = savedShared !== sharedEnabled.checked ||
      (sharedEnabled.checked && publicAddress.value.trim() !== (savedPublic || ""));
    const modeChange = modeIntent || sharedChange || savedPreference !== usePublicAddress.checked ||
      (usePublicAddress.checked && publicAddress.value.trim() !== (savedPublic || ""));
    if (modeChange && !window.confirm(t("relay.confirm_mode_save"))) return;
    savingAddress = true;
    addressMessage.hidden = true;
    updateButtons();
    try {
      const previousPublic = savedPublic;
      const addresses = await request("/api/admin/relay/address", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          public_wss_url: publicAddress.value,
          revision: addressRevision,
          use_public_address: usePublicAddress.checked,
          ...(modeChange && {activate_relay: true, shared_domain_enabled: sharedEnabled.checked, confirm_shared_relay_change: true}),
          ...(ownReceipts.checked !== (snapshot?.addresses?.own_receipts === true) && {own_receipts: ownReceipts.checked}),
          ...(notifications.value !== (snapshot?.addresses?.notifications || "external") && {notifications: notifications.value}),
        }),
      });
      if (modeChange && usePublicAddress.checked) {
        try { sessionStorage.setItem("bolt12-relay-verify", JSON.stringify({url: addresses.public_wss_url, revision: addresses.revision})); } catch {}
        location.reload();
        return;
      }
      if (addresses.public_wss_url !== previousPublic) {
        location.reload(); // Update the page CSP for the newly saved WSS origin.
        return;
      }
      if (modeChange) { location.reload(); return; }
      renderAddresses(addresses);
      label(addressMessage, addresses.relay_refresh_pending ? "relay.shared_refresh_pending" : "relay.address_saved");
      addressMessage.dataset.error = "false";
    } catch (error) {
      label(addressMessage, error.message === "422" ? "relay.address_invalid" : "relay.error_action");
      addressMessage.dataset.error = "true";
    } finally {
      savingAddress = false;
      addressMessage.hidden = false;
      updateButtons();
    }
  });
  async function verifyPublic(automatic = false) {
    if (checkingPublic || busy || savingAddress) return;
    if (automatic) {
      // Only a saved, explicitly selected public configuration, never a draft.
      if (!snapshot?.enabled || savedVerified || modeIntent || !savedPreference ||
          !savedPublic || !addressRevision ||
          !["ready", "starting", "restarting"].includes(snapshot.state) ||
          publicAddress.value.trim() !== savedPublic || sharedEnabled.checked !== savedShared) return;
    } else if (checkPublic.disabled || checkPublic.hidden) return;
    const pending = {url: savedPublic, revision: addressRevision};
    checkingPublic = true;
    checkFailed = false;
    savedVerified = false;
    updateButtons();
    try {
      // Re-read the saved configuration and proof immediately before an
      // automatic probe. A proof obtained elsewhere needs no new challenge.
      const result = automatic
        ? await window.Bolt12RelayAccess.verifySaved(request, pending)
        : await window.Bolt12RelayAccess.verify(request, WebSocket, 6000, pending.url);
      await update();
      if (!result.verified) throw new Error();
    } catch {
      checkFailed = true;
      savedVerified = false;
    } finally {
      checkingPublic = false;
      updateButtons();
    }
  }
  checkPublic.addEventListener("click", () => verifyPublic());
  byId("relayLogout").addEventListener("click", async () => {
    try {
      const result = await fetch("/api/auth/logout", { method: "POST" });
      if (!result.ok) throw new Error(String(result.status));
      location.assign("/");
    } catch {
      showMessage("relay.error_action", true);
    }
  });
  window.addEventListener("i18n:language-changed", () => {
    if (snapshot?.state === "ready") renderMetrics(snapshot.metrics || {});
  });

  (async () => {
    await update();
    // A redirect after saving and a direct visit use the same one-shot
    // path. Storage is only a navigation hint, not proof or consent.
    try { sessionStorage.removeItem("bolt12-relay-verify"); } catch {}
    await verifyPublic(true);
  })();
})();
