/* Explicit, address-bound NIP-39 publication. No reads on page load. */
(() => {
  "use strict";
  // Application-owned modal: text only, no browser confirmation or HTML injection.
  function confirmAction(message, t) {
    const modal = document.getElementById("nip39ConfirmDialog");
    if (!modal || modal.open) return Promise.resolve(false);
    const accept = document.getElementById("nip39ConfirmAccept");
    const cancel = document.getElementById("nip39ConfirmCancel");
    const previous = document.activeElement;
    document.getElementById("nip39ConfirmTitle").textContent = t("nip39.confirm_title");
    document.getElementById("nip39ConfirmText").textContent = message;
    accept.textContent = t("nip39.confirm_continue");
    cancel.textContent = t("nip39.confirm_cancel");
    return new Promise(resolve => {
      let decision = false;
      modal.oncancel = event => { event.preventDefault(); modal.close(); };
      accept.onclick = () => { decision = true; modal.close(); };
      cancel.onclick = () => modal.close();
      modal.onclose = () => {
        modal.onclose = modal.oncancel = accept.onclick = cancel.onclick = null;
        previous?.focus({preventScroll:true});
        resolve(decision);
      };
      modal.showModal();
      cancel.focus({preventScroll:true});
    });
  }
  function signerDiagnostic(data, t) {
    const d = data.signer_diagnostic;
    if (!d) return "";
    const state = value => t("nip39.signer_" + (value === "invalid" ? "key_invalid" : ["match","other","missing"].includes(value) ? value : "missing"));
    return t("nip39.signer_diagnostic", {app:state(d.app), notification:state(d.notification),
      store:t(d.store_locked ? "nip39.signer_locked" : "nip39.signer_unlocked")});
  }
  function connect({getCookie, connection = null, t = (key, values) => window.__t(key, values, "pay")}) {
    const byId = suffix => document.getElementById("nostrPublish" + suffix);
    const dialog = byId("Dialog");
    const text = (element, key, values = {}) => {
      element.dataset.i18nScope = "pay";
      element.dataset.i18n = key;
      element.dataset.i18nParams = JSON.stringify(values);
      element.textContent = t(key, values);
    };
    const status = (key, values) => text(byId("Status"), key, values);
    const safeErrors = new Set(["invalid","no_identity","private_mode","relay_scope","no_relays",
      "profile_conflict","busy","stale","no_signer","incomplete","conflict","timestamp",
      "address_unavailable","nip05_unconfigured","nip05_mismatch","invalid_proof",
      "proof_unavailable","ambiguous_claim","pending","partial_consent","evidence_failed","remove_unconfirmed",
      "signer_mismatch","signer_invalid","signer_expired","signer_https","signer_declined","signer_unavailable","signer_link_invalid","signer_auth_required","onboard_domain","onboard_domain_shared","onboard_choose_existing"]);
    const relayStates = new Set(["relay_ok","relay_unreachable","relay_eose","relay_invalid",
      "relay_conflict","relay_closed","relay_http_503","relay_handshake"]);
    let selected = null, snapshot = null, generation = 0, publishing = false, confirming = false, signerMode = "";
    let showAlternatives = false, connectionToken = "", connectedPubkey = "";
    const bindings = new WeakMap();

    async function request(action, body) {
      const response = await fetch("/api/admin/nip39/" + (action === "relays" ? action : "address/" + action), {
        method: "POST", cache: "no-store", credentials: "same-origin",
        headers: {"Content-Type": "application/json", "X-CSRF-Token": getCookie("csrf_token") || ""},
        body: JSON.stringify(body)
      });
      const data = await response.json();
      if (!response.ok) {
        const code = data.detail?.code;
        throw new Error(typeof code === "string" && code.startsWith("nip39.") &&
          safeErrors.has(code.slice(6)) ? code : "nip39.failed");
      }
      return data;
    }
    const errorKey = error => typeof error.message === "string" && error.message.startsWith("nip39.") &&
      safeErrors.has(error.message.slice(6)) ? error.message : "nip39.failed";

    function clearCelebration() {
      byId("Celebration").hidden = true;
      byId("Particles").replaceChildren();
    }
    function clearView() {
      byId("Method").hidden=true;
      snapshot = null;
      signerMode = "";
      showAlternatives = false;
      byId("SignerOther").hidden = true;
      byId("SignerExisting").hidden = true;
      byId("SignerExistingPanel").hidden = true;
      byId("SignerLocal").hidden = true;
      byId("SignerChoices").hidden = true;
      byId("SignerConnectPanel").hidden = true;
      byId("SignerKeyPanel").hidden = true;
      byId("SignerRemotePanel").hidden = true;
      byId("SignerNsec").value = "";
      byId("SignerBunker").value = "";
      byId("SignerHint").textContent = "";
      clearCelebration();
      byId("Identity").hidden = true;
      byId("Legacy").hidden = true;
      byId("Details").hidden = true;
      byId("Details").open = false;
      byId("RelayResults").replaceChildren();
      byId("Tag").textContent = "";
      byId("SignerDiagnostic").textContent = "";
      byId("RelayInput").value = "";
      byId("Proof").textContent = "";
      byId("ClaimStatus").textContent = "";
      byId("ClaimStatus").hidden = true;
      byId("Confirm").hidden = true;
      byId("Remove").hidden = true;
      byId("Retry").hidden = true;
    }
    function cardLabel(key) {
      const binding = selected && bindings.get(selected.button);
      if (binding && binding.address === selected.address) {
        binding.label = key;
        const dot=binding.badges?.querySelector("[data-nostr-status]");
        if(dot){
          const confirmed=key==="nip39.address_manage";
          const explanation=confirmed?"manager.nostr_yes":"manager.nostr_unknown";
          dot.dataset.tone=confirmed?"positive":"neutral";
          dot.dataset.i18nTitle=dot.dataset.i18nAriaLabel=explanation;
          dot.title=window.__t(explanation);
          dot.setAttribute("aria-label",dot.title);
        }
        text(selected.button, key);
      }
    }
    const matchingConnection = data => {
      const current = connection?.get();
      return current && (!data?.pubkey || current.pubkey === data.pubkey) ? current : null;
    };
    function render(data) {
      snapshot = data;
      if (data.state === "onboarding") return renderOnboarding(data);
      text(byId("Confirm"), "nip39.address_action");
      byId("Identity").hidden = false;
      byId("Nip05").textContent = data.nip05_address;
      byId("Nip05").hidden = data.nip05_address === data.address;
      byId("Npub").textContent = data.npub;
      byId("Source").textContent = data.source;
      byId("Tag").textContent = JSON.stringify(data.address_tag);
      byId("SignerDiagnostic").textContent = signerDiagnostic(data, t);
      byId("Details").hidden = false;
      byId("RelayInput").value = data.relays.join("\n");
      byId("RelaySave").disabled = !!data.pending;
      byId("Legacy").hidden = !(data.copy_legacy && data.state === "ready");
      const proof = data.proof_status === "verified" ? "verified" :
        data.proof_status === "invalid_proof" ? "invalid_proof" : "proof_unavailable";
      text(byId("Proof"), "nip39." + proof);
      const results = byId("RelayResults");
      results.replaceChildren();
      data.relays.forEach((relay, index) => {
        const row = document.createElement("li");
        const label = document.createElement("span");
        const result = document.createElement("span");
        label.textContent = relay;
        const code = data.relay_results?.[index]?.status;
        text(result, "nip39." + (relayStates.has(code) ? code : "relay_unreachable"));
        row.append(label, result);
        results.append(row);
      });
      byId("Retry").hidden = false;
      const ready = data.state === "ready";
      const existing = ready && data.claim_count > 0;
      byId("ClaimStatus").hidden = !existing;
      if (existing) {
        const complete = data.event_copies === data.relays.length;
        text(byId("ClaimStatus"), complete ? "nip39.address_existing" : "nip39.address_some",
          {accepted: data.event_copies, total: data.relays.length});
        cardLabel("nip39.address_manage");
      } else {
        cardLabel(ready ? "nip39.address_action" : "nip39.address_check");
      }
      signerMode = matchingConnection(data) ? "session" : connectionToken && connectedPubkey === data.pubkey ? "connected" : !connection?.get() && data.can_sign ? "local" : "";
      if (connectionToken && connectedPubkey !== data.pubkey) discardConnection();
      updateActions();
      const key = !ready ? "nip39." + (["conflict","pending"].includes(data.state) ? data.state : "incomplete") :
        data.claim_count > 1 ? "nip39.ambiguous_claim" :
        existing && !data.can_remove ? "nip39.remove_unconfirmed" :
        !existing && proof !== "verified" ? "nip39." + proof :
        !signerMode ? "nip39.choose_signer" :
        existing ? "nip39.address_manage_hint" : "nip39.address_ready";
      status(key);
    }
    function renderOnboarding(data) {
      cardLabel("nip39.address_action");
      text(byId("Confirm"), "nip39.onboard_continue");
      byId("Identity").hidden = false;
      byId("Nip05").textContent = data.nip05_address;
      byId("Nip05").hidden = false;
      byId("Source").textContent = data.pubkey ? data.source : "";
      const list = byId("SignerExistingSelect");
      list.replaceChildren();
      const empty = document.createElement("option");
      empty.value = ""; empty.textContent = t("nip39.onboard_select_identity");
      list.append(empty);
      for (const [alias, item] of Object.entries(data.choices || {})) {
        const option = document.createElement("option");
        option.value = alias; option.textContent = alias + " · " + item.npub.slice(0,16) + "…";
        list.append(option);
      }
      list.value = "";
      signerMode = matchingConnection(data) ? "session" : !connection?.get() && data.pubkey ? (data.can_sign ? "local" : "existing") : "";
      showAlternatives = !data.pubkey;
      byId("Retry").hidden = false;
      status(data.pubkey ? "nip39.onboard_enable" : "nip39.onboard_intro");
      updateActions();
    }
    function cancelRecord(token, address) {
      if (token && address) void request("onboard-cancel",{token,address}).catch(()=>{});
    }
    function discardConnection() {
      const token = connectionToken, address = selected?.address;
      connectionToken = ""; connectedPubkey = "";
      cancelRecord(token,address);
    }
    const https = () => window.location?.protocol === "https:";
    const extension = () => typeof window.nostr?.getPublicKey === "function" &&
      typeof window.nostr?.signEvent === "function";
    function updateActions() {
      const current = snapshot;
      const onboard = current?.state === "onboarding";
      const add = current?.state === "ready" && current.claim_count === 0 && current.proof_status === "verified";
      const remove = current?.state === "ready" && current.claim_count === 1 && current.can_remove;
      const eligible = onboard || add || remove;
      const connected = matchingConnection(current);
      const method=signerMode==="session" ? (connected?.method==="browser"?"browser":connected?.method==="bunker"?"bunker":"remote") :
        ({nsec:"once",connected:"remote",local:"local",bunker:"bunker",browser:"browser"})[signerMode];
      byId("Method").hidden=!eligible || !method;
      if(method) {
        const who=signerMode==="session"?connected?.npub:current?.npub;
        byId("Method").textContent=t("nostr_connect."+method)+(who?" · "+who.slice(0,12)+"…"+who.slice(-6):"");
      }
      if (connection) {
        byId("SignerSession").hidden = !eligible || !connected;
        if (connected) text(byId("SignerSession"),"nostr_connect.use_identity",
          {npub:connected.npub.slice(0,16)+"…"+connected.npub.slice(-6)});
      }
      for (const [suffix, mode] of [["SignerLocal","local"],["SignerExisting","existing"],
        ["SignerConnect","connect"],["SignerBrowser","browser"],["SignerRemote","bunker"],
        ["SignerUseKey","nsec"],["SignerSession","session"]]) {
        if (suffix === "SignerSession" && !connection) continue;
        const el = byId(suffix);
        const chosen = signerMode === mode ||
          (suffix === "SignerConnect" && ["browser","bunker","connected"].includes(signerMode));
        el.dataset.selected = String(chosen);
        el.setAttribute?.("aria-pressed",String(chosen));
      }
      byId("SignerChoices").hidden = !eligible || (signerMode === "local" && !showAlternatives);
      byId("SignerOther").hidden = !eligible || signerMode !== "local" || showAlternatives;
      byId("SignerLocal").hidden = !eligible || !current?.can_sign || (signerMode === "local" && !showAlternatives);
      byId("SignerExisting").hidden = !onboard || !(current.pubkey || Object.keys(current.choices || {}).length);
      byId("SignerExistingPanel").hidden = !onboard || signerMode !== "existing" || !!current.pubkey;
      const available = signerMode === "session" && !!connected || signerMode === "local" && current?.can_sign ||
        signerMode === "browser" && extension() || signerMode === "connected" && !!connectionToken ||
        onboard && signerMode === "existing" && (!!current.pubkey || !!byId("SignerExistingSelect").value) ||
        https() && (signerMode === "nsec" && !!byId("SignerNsec").value.trim() ||
          signerMode === "bunker" && !!byId("SignerBunker").value.trim());
      byId("Confirm").hidden = !(add || onboard) || !signerMode;
      byId("Remove").hidden = !remove || !signerMode;
      byId("Confirm").disabled = !!signerMode && !available;
      byId("Remove").disabled = !!signerMode && !available;
    }
    function chooseSigner(mode) {
      if (!snapshot || publishing || confirming) return;
      discardConnection();
      byId("SignerNsec").value = "";
      byId("SignerBunker").value = "";
      showAlternatives = mode !== "local";
      if (mode === "connect" && connection) {
        signerMode = "";
        updateActions();
        byId("SignerConnect").dataset.selected="true";
        byId("SignerConnect").setAttribute?.("aria-pressed","true");
        connection.open();
        return;
      }
      if (mode === "connect") mode = extension() ? "browser" : "bunker";
      signerMode = mode;
      byId("SignerConnectPanel").hidden = !["browser","bunker"].includes(mode);
      byId("SignerKeyPanel").hidden = mode !== "nsec";
      byId("SignerRemotePanel").hidden = mode !== "bunker";
      byId("SignerBrowser").disabled = !extension();
      byId("SignerNsec").disabled = !https();
      byId("SignerBunker").disabled = !https();
      if ((mode === "nsec" || mode === "bunker") && !https())
        text(byId("SignerHint"), "nip39.signer_https");
      else if (["browser","bunker","nsec"].includes(mode)) text(byId("SignerHint"), mode === "browser" ? "nip39.browser_hint" :
        mode === "bunker" ? "nip39.bunker_hint" : "nip39.nsec_hint");
      else byId("SignerHint").textContent = "";
      updateActions();
    }
    function withTimeout(promise) {
      let timer;
      return Promise.race([Promise.resolve(promise), new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("nip39.signer_expired")), 90_000);
      })]).finally(() => clearTimeout(timer));
    }
    async function externalPublish(body, current, mode, secret) {
      if (mode === "session") {
        const linked=matchingConnection(current);
        if (!linked) throw new Error("nip39.signer_expired");
        const plan=await request("prepare",body);
        if (plan.status!=="prepared") return plan;
        if (connection.get()?.id!==linked.id) throw new Error("nip39.signer_expired");
        const complete={token:plan.token,method:"session",connection:linked.id};
        if(linked.method==="browser") {
          try {
            if (!extension()) throw new Error("nip39.signer_unavailable");
            if (await withTimeout(window.nostr.getPublicKey())!==linked.pubkey)
              throw new Error("nip39.signer_mismatch");
            complete.signed=await withTimeout(window.nostr.signEvent(plan.event));
          } catch(error) {
            if (errorKey(error)!=="nip39.failed") throw error;
            throw new Error("nip39.signer_declined");
          }
        }
        if(connection.get()?.id!==linked.id) throw new Error("nip39.signer_expired");
        return await request("complete",complete);
      }
      if (mode === "browser") {
        if (!extension()) throw new Error("nip39.signer_unavailable");
        let pubkey;
        try { pubkey = await withTimeout(window.nostr.getPublicKey()); }
        catch (_) { throw new Error("nip39.signer_declined"); }
        if (pubkey !== current.pubkey) throw new Error("nip39.signer_mismatch");
        const plan = await request("prepare", body);
        if (plan.status !== "prepared") return plan;
        let signed;
        try { signed = await withTimeout(window.nostr.signEvent(plan.event)); }
        catch (_) { throw new Error("nip39.signer_declined"); }
        return await request("complete", {token:plan.token, method:"browser", signed});
      }
      if (!https()) throw new Error("nip39.signer_https");
      const plan = await request("prepare", body);
      if (plan.status !== "prepared") return plan;
      if (mode === "connected") {
        const connection = connectionToken;
        connectionToken = ""; connectedPubkey = "";
        return await request("complete", {token:plan.token, method:"connected", connection});
      }
      return await request("complete", {token:plan.token, method:mode, [mode]:secret});
    }
    async function onboard() {
      const current = snapshot, target = selected, mode = signerMode, stamp = generation;
      if (!current || current.state !== "onboarding" || !target || publishing || confirming ||
          byId("Confirm").disabled || !mode) return;
      publishing = true;
      byId("Close").disabled = true;
      byId("Confirm").disabled = true;
      byId("Retry").hidden = true;
      byId("SignerChoices").hidden = true;
      byId("SignerOther").hidden = true;
      let secret = mode === "nsec" ? byId("SignerNsec").value.trim() :
        mode === "bunker" ? byId("SignerBunker").value.trim() : "";
      byId("SignerNsec").value = "";
      byId("SignerBunker").value = "";
      let proposal, saved = false, confirmSent = false;
      status("nip39.onboard_connecting");
      try {
        const body = {address:target.address, revision:current.revision,
          method: mode === "local" ? "existing" : mode};
        if (mode === "session") {
          const linked=matchingConnection(current);
          if(!linked) throw new Error("nip39.signer_expired");
          body.connection=linked.id;
        } else if (mode === "browser") {
          if (!extension()) throw new Error("nip39.signer_unavailable");
          try { body.pubkey = await withTimeout(window.nostr.getPublicKey()); }
          catch (_) { throw new Error("nip39.signer_declined"); }
        } else if (mode === "existing" && !current.pubkey) body.identity_alias = byId("SignerExistingSelect").value;
        else if (mode === "nsec" || mode === "bunker") body[mode] = secret;
        proposal = await request("onboard-preview",body);
        if (stamp !== generation || !dialog.open) return;
        const message = t("nip39.onboard_confirm", {address:proposal.nip05_address, npub:proposal.npub}) +
          (proposal.new_domain ? "\n" + t("nip39.onboard_new_domain") : "");
        if (!await confirmAction(message,t)) {
          status("nip39.onboard_cancelled");
          return;
        }
        confirmSent = true;
        const result = await request("onboard-confirm",{address:target.address,token:proposal.token,confirmed:true});
        saved = result.status === "identity_saved";
        if (!saved) throw new Error("nip39.failed");
        connectionToken = result.connection || "";
        connectedPubkey = connectionToken ? result.pubkey : "";
        // This is a new confirmed local configuration, not a Nostr publication.
        // Re-read and verify the actual public endpoint before enabling Publish.
        const data = await request("read",{address:target.address});
        if (stamp !== generation || !dialog.open) return;
        clearView();
        render(data);
        if (data.state === "ready" && data.proof_status === "verified") {
          if (mode === "browser" || mode === "nsec") {
            signerMode = mode;
            showAlternatives = true;
            if (mode === "nsec") {
              byId("SignerKeyPanel").hidden = false;
              byId("SignerNsec").value = secret;
              text(byId("SignerHint"),"nip39.nsec_hint");
            }
          }
          status(data.claim_count ? "nip39.address_manage_hint" : "nip39.onboard_saved");
          updateActions();
        } else {
          status(data.proof_status === "invalid_proof" ? "nip39.onboard_saved_mismatch" :
            data.proof_status === "proof_unavailable" ? "nip39.onboard_saved_verify" :
            data.state === "pending" ? "nip39.pending" : data.state === "conflict" ? "nip39.conflict" : "nip39.incomplete");
        }
      } catch(error) {
        if (stamp === generation && dialog.open) {
          // A lost response after confirmation is not proof of a failed
          // save. Do not retry a write using a stale preview.
          const code = errorKey(error);
          status(saved ? "nip39.onboard_saved_verify" :
            confirmSent && code === "nip39.failed" ? "nip39.onboard_result_unknown" : code);
          if (confirmSent) {
            discardConnection();
            snapshot = null;
            byId("Confirm").hidden = true;
            byId("Remove").hidden = true;
          }
        }
      } finally {
        if (proposal && !saved) cancelRecord(proposal.token,target.address);
        secret = "";
        publishing = false;
        if (stamp === generation && dialog.open) {
          byId("Close").disabled = false;
          byId("Retry").hidden = false;
          updateActions();
        }
      }
    }
    async function refresh() {
      if (!selected || publishing || confirming) return;
      const stamp = ++generation, target = selected;
      clearView();
      text(byId("Close"), "nip39.address_not_now");
      status("nip39.address_loading");
      try {
        const data = await request("read", {address: target.address});
        if (stamp !== generation || !dialog.open) return;
        render(data);
      } catch (error) {
        if (stamp !== generation || !dialog.open) return;
        cardLabel("nip39.address_check");
        status(errorKey(error));
        byId("Retry").hidden = false;
      }
    }
    function celebrate() {
      byId("Celebration").hidden = false;
      const particles = byId("Particles");
      if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;
      const colors = ["#67e8f9","#ffd166","#35d07f","#ff526d","#4895ff","#fff"];
      // Falling confetti across the entire width, with staggered starts and
      // light lateral drift; no sideways cannons or persistent animation.
      for (let n = 0; n < 84; n++) {
        const piece = document.createElement("i");
        piece.style.setProperty("--x", (n * 37 % 100) + "%");
        piece.style.setProperty("--color", colors[n % colors.length]);
        piece.style.setProperty("--size", (6 + n * 7 % 10) + "px");
        piece.style.setProperty("--delay", (n % 17) * 55 + "ms");
        piece.style.setProperty("--dx", ((n % 2 ? 1 : -1) * (12 + n * 7 % 45)) + "px");
        piece.style.setProperty("--duration", (1800 + n * 37 % 850) + "ms");
        piece.style.setProperty("--spin", ((n % 2 ? 1 : -1) * (360 + n * 47 % 720)) + "deg");
        piece.dataset.shape = ["rect","circle","triangle"][n % 3];
        particles.append(piece);
      }
    }
    async function mutate(action) {
      if (action === "add" && snapshot?.state === "onboarding") return onboard();
      if (publishing || confirming || !snapshot || !selected || snapshot.state !== "ready" ||
          !signerMode || (action === "add" && (snapshot.claim_count || snapshot.proof_status !== "verified")) ||
          (action === "remove" && (snapshot.claim_count !== 1 || !snapshot.can_remove))) return;
      const stamp = generation, current = snapshot, target = selected, mode = signerMode;
      if (mode === "session" && !matchingConnection(current) || mode === "local" && !current.can_sign || mode === "browser" && !extension() ||
          mode === "nsec" && (!https() || !byId("SignerNsec").value.trim()) ||
          mode === "bunker" && (!https() || !byId("SignerBunker").value.trim()) ||
          mode === "connected" && (!https() || !connectionToken) ||
          mode === "session" && !matchingConnection(snapshot)) return;
      const initialConsent = action === "add" && (current.partial_first || current.has_event === false && !current.copy_legacy);
      confirming = true;
      let approved = false;
      try {
        if (action === "remove" && !await confirmAction(t("nip39.address_remove_confirm", {address: current.nip05_address}), t)) return;
        if (initialConsent && !await confirmAction(t("nip39.first_publish_confirm"), t)) return;
        if (action === "add" && current.copy_legacy && !await confirmAction(t("nip39.legacy_publish_confirm"), t)) return;
        approved = true;
      } finally {
        confirming = false;
        if (!approved) {
          byId("SignerNsec").value = "";
          byId("SignerBunker").value = "";
          updateActions();
        }
      }
      if (stamp !== generation || !dialog.open || snapshot !== current || selected !== target) return;
      let secret = mode === "nsec" ? byId("SignerNsec").value.trim() :
        mode === "bunker" ? byId("SignerBunker").value.trim() : "";
      byId("SignerNsec").value = "";
      byId("SignerBunker").value = "";
      publishing = true;
      byId("SignerChoices").hidden = true;
      byId("SignerOther").hidden = true;
      byId("RelaySave").disabled = true;
      snapshot = null;
      byId("Confirm").hidden = true;
      byId("Remove").hidden = true;
      byId("Retry").hidden = true;
      byId("Close").disabled = true;
      status("nip39.address_sending");
      try {
        const body = {address: target.address, revision: current.revision, action, confirmed: true,
          ...(initialConsent ? {partial_confirmed:true} : {})};
        const data = mode === "local" ? await request("publish", body) :
          await externalPublish(body, current, mode, secret);
        if (stamp !== generation || !dialog.open) return;
        if (Array.isArray(data.relay_results) && data.relay_results.length === current.relays.length) {
          const results = byId("RelayResults");
          results.replaceChildren();
          current.relays.forEach((relay, index) => {
            const row = document.createElement("li"), label = document.createElement("span");
            const result = document.createElement("span");
            label.textContent = relay;
            text(result, data.relay_results[index]?.status === "relay_ack" ? "nip39.relay_ack" : "nip39.relay_no_ack");
            row.append(label,result);
            results.append(row);
          });
        }
        // Only correlated positive ACKs count, never signing or a lost response.
        if (data.status === "published" && data.total === current.relays.length &&
            data.total > 0 && data.accepted > 0 && data.accepted <= data.total) {
          const complete = data.accepted === data.total;
          status(complete ? (action === "add" ? "nip39.address_success" : "nip39.address_removed") :
            (action === "remove" ? "nip39.removed_partial" : "nip39.address_success_partial"), {accepted:data.accepted, total: data.total});
          cardLabel(action === "add" ? "nip39.address_manage" : complete ? "nip39.address_action" : "nip39.address_check");
          byId("ClaimStatus").hidden = true; // ACKs are not a fresh read-back.
          if (action === "add") celebrate();
        } else if (data.status === "unchanged") {
          status("nip39.address_already");
          cardLabel("nip39.address_check");
        } else {
          status("nip39.unconfirmed", {accepted: data.accepted, total: data.total});
          cardLabel("nip39.address_check");
        }
      } catch (error) {
        if (stamp === generation && dialog.open) {
          status(errorKey(error));
          cardLabel("nip39.address_check");
        }
      } finally {
        secret = "";
        publishing = false;
        if (stamp === generation && dialog.open) {
          byId("Close").disabled = false;
          text(byId("Close"), "nip39.address_done");
          byId("Retry").hidden = false;
          byId("Close").focus();
        }
      }
    }
    function bind(button, address, badges) {
      const old = bindings.get(button);
      if (old?.address === address) return;
      bindings.set(button, {address, badges, label: "nip39.address_action"});
      button.classList.add("nostrPublicationAction");
      text(button, "nip39.address_action");
      button.onclick = () => {
        if (dialog.open || publishing) return;
        selected = {button, address};
        byId("Address").textContent = address;
        clearView();
        byId("Close").disabled = false;
        dialog.showModal();
        byId("Close").focus({preventScroll:true});
        dialog.scrollTop = 0;
        void refresh();
      };
    }
    byId("RelaySave").addEventListener("click", async () => {
      if (publishing || confirming || !snapshot || !selected || snapshot.pending) return;
      const current = snapshot, stamp = generation;
      const relays = byId("RelayInput").value.split(/\s+/).filter(Boolean);
      confirming = true;
      try {
        if (!await confirmAction(t("nip39.relay_scope_confirm"), t)) return;
      } finally { confirming = false; }
      if (stamp !== generation || !dialog.open || snapshot !== current) return;
      publishing = true;
      byId("RelaySave").disabled = true;
      byId("Close").disabled = true;
      byId("Confirm").hidden = true;
      byId("Remove").hidden = true;
      let saved = false;
      try {
        await request("relays", {alias:current.alias, previous:current.relays, relays, confirmed:true});
        saved = true;
      } catch (error) {
        if (stamp === generation && dialog.open) status(errorKey(error));
      } finally {
        publishing = false;
        if (stamp === generation && dialog.open) {
          byId("Close").disabled = false;
          if (saved) await refresh();
          else { snapshot = null; byId("Retry").hidden = false; }
        }
      }
    });
    if (connection) {
      byId("SignerSession").addEventListener("click",()=>chooseSigner("session"));
      connection.subscribe(linked=>{
        if (!dialog.open || !snapshot || publishing || confirming) return;
        if (linked && matchingConnection(snapshot)) {
          chooseSigner("session");
          status("nostr_connect.connected");
        } else if (linked) {
          signerMode="";
          status("nip39.signer_mismatch");
          updateActions();
        } else if (signerMode==="session") {
          signerMode="";
          updateActions();
        }
      });
    }
    byId("SignerOther").addEventListener("click", () => {showAlternatives = true; updateActions();});
    byId("SignerLocal").addEventListener("click", () => chooseSigner("local"));
    byId("SignerExisting").addEventListener("click", () => chooseSigner("existing"));
    byId("SignerExistingSelect").addEventListener("change", updateActions);
    byId("SignerConnect").addEventListener("click", () => chooseSigner("connect"));
    byId("SignerUseKey").addEventListener("click", () => chooseSigner("nsec"));
    byId("SignerBrowser").addEventListener("click", () => chooseSigner("browser"));
    byId("SignerRemote").addEventListener("click", () => chooseSigner("bunker"));
    byId("SignerNsec").addEventListener("input", updateActions);
    byId("SignerBunker").addEventListener("input", updateActions);
    byId("Confirm").addEventListener("click", () => mutate("add"));
    byId("Remove").addEventListener("click", () => mutate("remove"));
    byId("Retry").addEventListener("click", refresh);
    byId("Close").addEventListener("click", () => { if (!publishing && !confirming) dialog.close(); });
    dialog.addEventListener("cancel", event => { if (publishing || confirming) event.preventDefault(); });
    dialog.addEventListener("close", () => {
      generation++;
      discardConnection();
      clearView();
      const button = selected?.button;
      selected = null;
      button?.focus();
    });
    return {bind};
  }
  globalThis.Bolt12NostrPublication = {connect, confirmAction, signerDiagnostic};
})();
