/* Address-bound activation in the Lightning Address Manager. */
(() => {
  function renderIdentityBadges(container, state, available, setLabel) {
    if (!state || typeof state !== "object") { container.replaceChildren(); return; }
    const items = [
      ["manager.dot_identity", state.associated ? "manager.status_identity" : "manager.status_identity_off", state.associated ? "positive" : "neutral"],
      ["manager.dot_nip05", state.nip05_configured ? "manager.status_nip05" : "manager.status_nip05_off", state.nip05_configured ? "positive" : "neutral"],
      ["manager.dot_zaps", !available && ["on", "legacy"].includes(state.zap) ? "manager.status_zap_configured" : "zap.activation.state_" + state.zap,
        state.zap === "waiting" ? "warning" : available && ["on", "legacy"].includes(state.zap) ? "positive" : "neutral"]
    ];
    items.push(["manager.dot_nostr",state.nostr_published ? "manager.nostr_yes" : "manager.nostr_unknown",
      state.nostr_published ? "positive" : "neutral"]);
    container.replaceChildren(...items.map(([key, explanation, tone]) => {
      const item = document.createElement("span");
      item.className = "managerStatus";
      if(key==="manager.dot_nostr")item.dataset.nostrStatus="";
      item.dataset.tone = tone;
      setLabel(item, key);
      item.dataset.i18nTitle = explanation;
      item.dataset.i18nAriaLabel = explanation;
      item.title = window.__t(explanation);
      item.setAttribute?.("aria-label", item.title);
      return item;
    }));
  }
  function connect({setLabel, readJsonOrThrow, loadIdentityConfig}) {
    const byId = suffix => document.getElementById("zapActivation" + suffix);
    const dialog = byId("Dialog");
    const choose = byId("Identity");
    const input = byId("Pubkey");
    const zap = byId("ZapOption");
    const nip05 = byId("Nip05Option");
    const activate = byId("Enable");
    const signer = byId("Signer");
    const status = byId("Status");
    const relays = byId("RelayInput");
    const identitySettings = byId("IdentitySettings");
    const relayManager = byId("RelayManager");
    const endpoint = "/api/identity-config/zap";
    const label = (element, key, params) => setLabel(element, "zap.activation." + key, params);
    let data, updateCard;
    let busy = false;
    let confirming = false;
    let settingsScroll = 0;
    const diagnostics = globalThis.Bolt12RelayDiagnostics;
    const relayDiagnostic = diagnostics?.mount(byId("RelayDiagnostic"), () =>
      data && !confirming ? diagnostics.externalTargets(relays.value) : []);

    const relayValues = value => value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const relayText = profile => (profile?.relays || []).join("\n");
    const canEditRelays = () => Boolean(data?.identity?.relays_editable && !data.identity_blocked);

    function relayChanged() {
      return canEditRelays() && JSON.stringify(relayValues(relays.value)) !== JSON.stringify(data.identity.relays);
    }
    function draftChanged() {
      return Boolean(data && (
        (data.new_identity === true ?
          zap.checked !== true || nip05.checked !== Boolean(data.nip05_default) || relayChanged() :
          Object.keys(changedOptions()).length) || (!data.identity && (choose.value || input.value.trim()))));
    }

    function identitySettingsAlias() {
      if (!data || data.identity_blocked) return "";
      // The server identifies the original profile, including shared identities.
      return data.identity?.alias || (!data.identity ? data.address.split("@")[0] : "");
    }

    function render() {
      relayDiagnostic?.refresh();
      const profile = data?.identity || data?.choices?.[choose.value];
      byId("Details").hidden = !data;
      const removal = data?.removal;
      const locked = busy || confirming;
      byId("Choose").hidden = !data || Boolean(data.identity) || data.identity_blocked || !Object.keys(data.choices).length;
      byId("New").hidden = !data || Boolean(profile) || data.identity_blocked;
      byId("Profile").hidden = !profile;
      if (profile) {
        label(byId("IdentitySource"), "recipient", {alias: profile.alias || choose.value});
        byId("Npub").textContent = profile.npub;
        byId("RelayInherited").hidden = !data.identity?.relays_inherited;
        byId("RelayReadonly").hidden = canEditRelays();
        label(byId("RelayReadonly"), data.identity ? "relays_readonly" : "relays_after_save");
      }
      signer.hidden = true;
      byId("SignerHint").hidden = !data || data.signer_ready || !zap.checked || data.identity_blocked;
      activate.hidden = !data;
      relays.disabled = locked;
      relays.readOnly = !canEditRelays();
      byId("RelayEditHint").hidden = !canEditRelays();
      signer.disabled = choose.disabled = input.disabled = locked;
      relayManager.disabled = locked || draftChanged();
      identitySettings.disabled = relayManager.disabled || !identitySettingsAlias();
      byId("Notifications").disabled = relayManager.disabled;
      byId("NotificationHint").hidden = !data || !zap.checked;
      byId("ShortcutHint").hidden = !draftChanged();
      zap.disabled = locked || (data?.identity_blocked && !zap.checked);
      const activeAddress = Boolean(data?.nip05_enabled && nip05.checked && data.nip05_address);
      byId("Nip05").hidden = byId("Nip05Label").hidden = !activeAddress;
      byId("CopyNip05").disabled = locked || !activeAddress;
      byId("Nip05Verification").hidden = !data;
      label(byId("Nip05Verification"), !data?.nip05_address ? "nip05_domain_required" :
        !nip05.checked ? (data.nip05_enabled ? "nip05_disable_draft" : "nip05_disabled") : !data.nip05_enabled ? "nip05_draft" : "nip05_unverified");
      nip05.disabled = locked || ((!data?.nip05_address || data.identity_blocked) && !nip05.checked);
      const changes = data ? changedOptions() : {};
      const enables = changes.zap_enabled === true || changes.nip05_enabled === true;
      activate.disabled = locked || !Object.keys(changes).length
        || (enables && (data.identity_blocked || (!profile && !input.value.trim())));
      const remove = byId("Remove");
      remove.hidden = !removal?.present || confirming;
      // Blocked identities still have an action: it explains the reason.
      remove.disabled = locked || draftChanged() || !removal?.present;
      byId("Settings").hidden = confirming;
      byId("RemoveConfirm").hidden = !confirming;
      dialog.setAttribute("aria-labelledby", confirming ? "zapActivationRemoveTitle" : "zapActivationTitle");
      const allowed = confirming && Boolean(removal?.allowed);
      const blocked = confirming && Boolean(removal?.present) && !allowed;
      byId("RemoveImpact").hidden = !allowed;
      byId("RemoveHint").hidden = !blocked;
      if (blocked) label(byId("RemoveHint"), removal.reason || "remove_unavailable");
      const references = byId("RemoveReferences");
      const names = blocked && removal.reason === "remove_shared" ? removal.references || [] : [];
      references.replaceChildren(...names.map(name => {
        const item = document.createElement("li");
        item.textContent = name;
        return item;
      }));
      references.hidden = !names.length;
      byId("RemoveApply").hidden = !allowed;
      byId("RemoveApply").disabled = !allowed || busy || draftChanged();
      byId("RemoveWorking").hidden = !confirming || !busy;
      byId("RemoveCancel").disabled = busy;
      byId("Close").disabled = busy;
    }

    function changedOptions() {
      const changes = {};
      if (zap.checked !== data.zap_enabled) changes.zap_enabled = zap.checked;
      if (nip05.checked !== data.nip05_enabled) changes.nip05_enabled = nip05.checked;
      if (relayChanged()) changes.relays = relayValues(relays.value);
      return changes;
    }

    function draftFeedback() {
      if (!data) return;
      label(status, data.identity_blocked ? "identity_preserved" :
        Object.keys(changedOptions()).length || draftChanged() ? "draft_pending" : "state_" + data.status);
    }
    function show(result, keepOptions) {
      const selected = choose.value;
      const relayDraft = keepOptions && relayChanged() ? relays.value : null;
      data = result;
      byId("Address").textContent = data.address;
      byId("Wallet").textContent = data.wallet || "—";
      byId("CopyNip05").textContent = data.nip05_address;
      if (!keepOptions) {
        zap.checked = data.zap_enabled || data.new_identity === true;
        nip05.checked = data.nip05_enabled || (data.new_identity === true && data.nip05_default === true);
      }
      const custom = document.createElement("option");
      custom.value = "";
      label(custom, "new_identity");
      choose.replaceChildren(custom, ...Object.keys(data.choices).map(alias => {
        const option = document.createElement("option");
        option.value = option.textContent = alias;
        return option;
      }));
      choose.value = Object.hasOwn(data.choices, selected) ? selected : "";
      relays.value = relayDraft ?? relayText(data.identity || data.choices[choose.value]);
      draftFeedback();
      updateCard(data.identity_status || {associated: Boolean(data.identity), nip05_configured: Boolean(data.nip05_enabled), zap: data.status});
    }

    function prepareRemovalView() {
      confirming = true;
      label(byId("RemoveTitle"), data.removal.allowed ? "remove_title" : "remove");
      byId("RemoveAddress").textContent = data.address;
      label(byId("RemoveScope"), data.removal.scope === "reference" ? "remove_reference" : "remove_profile");
    }

    async function run(task, action) {
      if (busy) return;
      let blockedAfterFailure = false;
      let saved = false;
      const removalAddress = action === "remove" ? data?.address : "";
      busy = true;
      label(status, "working");
      render();
      try {
        show(await task(), action === "initialize_signer");
        if (action === "save" || action === "remove") {
          input.value = "";
          if (action === "remove") choose.value = "";
          label(status, action === "remove" ? "removed" : "saved");
          saved = action === "save";
        }
      } catch (error) {
        if (action === "remove") {
          // A lost response or relay refresh failure can follow a committed
          // removal. Reload before allowing another action; never auto-retry.
          data = null;
          try {
            show(await readJsonOrThrow(await fetch(endpoint + "?address=" + encodeURIComponent(removalAddress), {
              credentials: "same-origin", cache: "no-store"
            })));
          } catch { data = null; }
          const errorKey = error.i18nDetail?.i18nKey;
          // If the server rejected a formerly allowed removal, show its
          // refreshed blocker (including new references), never a second
          // confirmation. Preserve the committed/runtime warning separately.
          blockedAfterFailure = Boolean(data?.removal?.present && !data.removal.allowed &&
            ["conflict", "remove_shared", "remove_pending", "remove_external", "remove_ambiguous"]
              .some(reason => errorKey === "zap.activation." + reason));
        }
        if (action === "remove" && error.i18nDetail?.i18nKey === "zap.activation.remove_shared" && !blockedAfterFailure)
          label(status, "conflict");
        else if (error.i18nDetail?.i18nKey) setLabel(status, error.i18nDetail.i18nKey);
        else label(status, action === "remove" ? "remove_failed" : "failed");
      } finally {
        confirming = false;
        if (blockedAfterFailure) prepareRemovalView();
        busy = false;
        render();
        if (saved) dialog.close();
        if (blockedAfterFailure) {
          dialog.scrollTop = 0;
          byId("RemoveCancel").focus({preventScroll: true});
        } else if (action === "remove") byId("Close").focus();
      }
    }

    async function submit(action) {
      if (!data) return;
      const body = {address: data.address, revision: data.revision, action, confirmed: true};
      if (action === "save") {
        Object.assign(body, changedOptions());
        if (!data.identity && (body.zap_enabled === true || body.nip05_enabled === true)) {
          if (choose.value) body.identity_alias = choose.value;
          else body.nostr_pubkey = input.value.trim();
        }
      }
      await run(async () => readJsonOrThrow(await fetch(endpoint, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
      })), action);
    }

    function bind(button, badge, address, state, onStatus = () => {}, available = true) {
      const display = next => {
        label(button, "title");
        renderIdentityBadges(badge, next, available, setLabel);
        onStatus(next);
      };
      display(state);
      button.onclick = () => {
        if (dialog.open) return;
        updateCard = display;
        data = null;
        confirming = false;
        input.value = "";
        choose.value = "";
        relays.value = "";
        byId("ExternalRelays").open = false;
        byId("NotificationAdvanced").open = false;
        dialog.scrollTop = 0;
        render();
        dialog.showModal();
        void run(async () => readJsonOrThrow(await fetch(endpoint + "?address=" + encodeURIComponent(address), {
          credentials: "same-origin", cache: "no-store"
        })));
      };
    }

    input.oninput = relays.oninput = zap.onchange = nip05.onchange = () => { draftFeedback(); render(); };
    choose.onchange = () => {
      relays.value = relayText(data?.identity || data?.choices[choose.value]);
      draftFeedback();
      render();
    };
    identitySettings.onclick = async () => {
      const alias = identitySettingsAlias();
      if (busy || confirming || draftChanged() || !alias) return;
      const section = document.getElementById("managerNostr");
      if (!section) return;
      busy = true;
      label(status, "working");
      render();
      try {
        if (!await loadIdentityConfig(alias)) {
          label(status, "failed");
          return;
        }
        dialog.close();
        section.open = true;
        section.scrollIntoView({block: "start"});
        section.querySelector("summary")?.focus({preventScroll: true});
      } catch {
        label(status, "failed");
      } finally {
        busy = false;
        render();
      }
    };
    byId("Notifications").onclick = () => {
      if (!busy && !confirming && !draftChanged()) window.location.assign("/pay?view=zap-notifications");
    };
    relayManager.onclick = () => {
      if (!busy && !confirming && !draftChanged()) window.location.assign("/relay");
    };
    byId("Remove").onclick = async () => {
      if (busy || confirming || draftChanged() || !data?.removal?.present) return;
      const address = data.address;
      const revision = data.revision;
      settingsScroll = dialog.scrollTop;
      busy = true;
      label(status, "working");
      render();
      try {
        // Refresh the authenticated preview on demand, including current
        // dependencies and admission state. This is read-only.
        const latest = await readJsonOrThrow(await fetch(endpoint + "?address=" + encodeURIComponent(address), {
          credentials: "same-origin", cache: "no-store"
        }));
        show(latest);
        if (!data.removal?.present) {
          label(status, "remove_unavailable");
          return;
        }
        // If a newly editable profile replaced the one the operator saw,
        // require another intentional click before presenting confirmation.
        if (revision !== data.revision && data.removal.allowed) {
          label(status, "conflict");
          return;
        }
        prepareRemovalView();
      } catch (error) {
        if (error.i18nDetail?.i18nKey) setLabel(status, error.i18nDetail.i18nKey);
        else label(status, "failed");
      } finally {
        busy = false;
        render();
        if (confirming) {
          dialog.scrollTop = 0;
          byId("RemoveCancel").focus({preventScroll: true});
        } else if (data?.removal?.present) {
          byId("Remove").focus({preventScroll: true});
        } else {
          byId("Close").focus();
        }
      }
    };
    byId("RemoveCancel").onclick = () => {
      if (busy) return;
      confirming = false;
      render();
      dialog.scrollTop = settingsScroll;
      byId("Remove").focus({preventScroll: true});
    };
    byId("RemoveApply").onclick = () => {
      if (!confirming || busy || draftChanged() || !data?.removal?.allowed) return;
      return submit("remove");
    };
    activate.onclick = () => { if (!confirming) return submit("save"); };
    signer.onclick = () => { if (!confirming) return submit("initialize_signer"); };
    // Match the QR dialogs: both pointerdown and click must be on the backdrop.
    // Never dismiss while a request is in flight, just like Close and Escape.
    const outside = event => {
      if (event.target !== dialog) return false;
      const rect = dialog.getBoundingClientRect();
      return event.clientX < rect.left || event.clientX >= rect.right
        || event.clientY < rect.top || event.clientY >= rect.bottom;
    };
    let startedOutside = false;
    dialog.addEventListener("pointerdown", event => { startedOutside = !busy && outside(event); });
    dialog.addEventListener("click", event => {
      if (!busy && startedOutside && outside(event)) dialog.close();
      startedOutside = false;
    });
    dialog.addEventListener("close", () => { startedOutside = false; confirming = false; });
    byId("Close").onclick = () => { if (!busy) dialog.close(); };
    dialog.addEventListener("cancel", event => {
      if (busy || confirming) event.preventDefault();
      if (!busy && confirming) byId("RemoveCancel").onclick();
    });
    byId("CopyNip05").onclick = async () => {
      if (busy || byId("CopyNip05").disabled || !data?.nip05_enabled) return;
      try {
        await navigator.clipboard.writeText(data.nip05_address);
        label(status, "nip05_copied");
      } catch {
        label(status, "copy_failed");
      }
    };
    return {bind};
  }
  globalThis.Bolt12ZapActivation = {connect, renderIdentityBadges};
})();
