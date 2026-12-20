/* Address-bound activation in the Lightning Address Manager. */
(() => {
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
    const relayValues = value => value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const relayText = profile => (profile?.relays || []).join("\n");
    const canEditRelays = () => Boolean(data?.identity?.relays_editable && !data.identity_blocked);

    function relayChanged() {
      return canEditRelays() && JSON.stringify(relayValues(relays.value)) !== JSON.stringify(data.identity.relays);
    }
    function draftChanged() {
      return Boolean(data && (Object.keys(changedOptions()).length || (!data.identity && (choose.value || input.value.trim()))));
    }

    function identitySettingsAlias() {
      if (!data || data.identity_blocked) return "";
      // The server identifies the original profile, including shared identities.
      return data.identity?.alias || (!data.identity ? data.address.split("@")[0] : "");
    }

    function render() {
      const profile = data?.identity || data?.choices[choose.value];
      byId("Details").hidden = !data;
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
      signer.hidden = byId("SignerHint").hidden = !data || data.signer_ready || !zap.checked || data.identity_blocked;
      activate.hidden = !data;
      relays.disabled = busy;
      relays.readOnly = !canEditRelays();
      byId("RelayEditHint").hidden = !canEditRelays();
      signer.disabled = choose.disabled = input.disabled = busy;
      relayManager.disabled = busy || draftChanged();
      identitySettings.disabled = relayManager.disabled || !identitySettingsAlias();
      byId("ShortcutHint").hidden = !draftChanged();
      zap.disabled = busy || (data?.identity_blocked && !zap.checked);
      nip05.disabled = busy || ((!data?.nip05_address || data.identity_blocked) && !nip05.checked);
      const changes = data ? changedOptions() : {};
      const enables = changes.zap_enabled === true || changes.nip05_enabled === true;
      activate.disabled = busy || !Object.keys(changes).length
        || (changes.zap_enabled === true && !data.signer_ready)
        || (enables && (data.identity_blocked || (!profile && !input.value.trim())));
      byId("Close").disabled = busy;
    }

    function changedOptions() {
      const changes = {};
      if (zap.checked !== data.zap_enabled) changes.zap_enabled = zap.checked;
      if (nip05.checked !== data.nip05_enabled) changes.nip05_enabled = nip05.checked;
      if (relayChanged()) changes.relays = relayValues(relays.value);
      return changes;
    }

    function show(result, keepOptions) {
      const selected = choose.value;
      const relayDraft = keepOptions && relayChanged() ? relays.value : null;
      data = result;
      byId("Address").textContent = data.address;
      byId("Wallet").textContent = data.wallet || "—";
      byId("Nip05").hidden = byId("Nip05Label").hidden = !data.nip05_address;
      byId("CopyNip05").textContent = data.nip05_address;
      byId("Nip05Verification").hidden = Boolean(data.nip05_address) && !data.nip05_enabled;
      label(byId("Nip05Verification"), data.nip05_address ? "nip05_unverified" : "nip05_domain_required");
      if (!keepOptions) {
        zap.checked = data.zap_enabled;
        nip05.checked = data.nip05_enabled;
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
      label(status, data.identity_blocked ? "identity_preserved" : "state_" + data.status);
      updateCard(data.status);
    }

    async function run(task, action) {
      if (busy) return;
      busy = true;
      label(status, "working");
      render();
      try {
        show(await task(), action === "initialize_signer");
        if (action === "save") {
          input.value = "";
          label(status, "saved");
        }
      } catch (error) {
        if (error.i18nDetail?.i18nKey) setLabel(status, error.i18nDetail.i18nKey);
        else label(status, "failed");
      } finally {
        busy = false;
        render();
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

    function bind(button, badge, address, state, onStatus = () => {}) {
      const display = next => {
        label(button, "title");
        label(badge, "state_" + next);
        onStatus(next);
      };
      display(state);
      button.onclick = () => {
        if (dialog.open) return;
        updateCard = display;
        data = null;
        input.value = "";
        choose.value = "";
        relays.value = "";
        render();
        dialog.showModal();
        void run(async () => readJsonOrThrow(await fetch(endpoint + "?address=" + encodeURIComponent(address), {
          credentials: "same-origin", cache: "no-store"
        })));
      };
    }

    input.oninput = relays.oninput = zap.onchange = nip05.onchange = render;
    choose.onchange = () => {
      relays.value = relayText(data?.identity || data?.choices[choose.value]);
      render();
    };
    identitySettings.onclick = async () => {
      const alias = identitySettingsAlias();
      if (busy || draftChanged() || !alias) return;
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
    relayManager.onclick = () => {
      if (!busy && !draftChanged()) window.location.assign("/relay");
    };
    activate.onclick = () => submit("save");
    signer.onclick = () => submit("initialize_signer");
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
    dialog.addEventListener("close", () => { startedOutside = false; });
    byId("Close").onclick = () => { if (!busy) dialog.close(); };
    dialog.addEventListener("cancel", event => { if (busy) event.preventDefault(); });
    byId("CopyNip05").onclick = async () => {
      try {
        await navigator.clipboard.writeText(data.nip05_address);
        label(status, "nip05_copied");
      } catch {
        label(status, "copy_failed");
      }
    };
    return {bind};
  }
  globalThis.Bolt12ZapActivation = {connect};
})();
