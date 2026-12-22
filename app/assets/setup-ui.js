/* The existing Setup pane owns one editable draft and one server revision. */
(() => {
  const model = globalThis.Bolt12SetupDraft;
  const byId = id => document.getElementById(id);
  const labelKeys = {
    base_domain: "setup.label.base_domain",
    bip353_base_domain: "setup.label.bip353_base_domain",
    lnurl_base_domain: "setup.label.lnurl_base_domain",
    lnurl_base_url: "setup.label.lnurl_base_url",
    nip05_domain: "setup.label.nip05_domain",
    cloudflare_zone_name: "setup.label.cf_zone_name",
    cloudflare_zone_id: "setup.label.cf_zone_id",
    public_bolt12_address: "setup.label.bolt12_address",
    public_lnurl_address: "setup.label.lnurl_address",
    dns_mode: "setup.label.dns_mode",
    payment_mode: "setup.paymentModeTitle",
    public_wss_url: "setup.label.wss", shared_domain_enabled: "relay.shared_enable", relay_use_public_address: "relay.use_public_address"
  };
  const labels = key => labelKeys[key] || "privacy." + ({
    show_standard_receiving_qr: "show_standard_qr", lnurl_wildcard: "wildcard"
  }[key] || key);
  const groups = {
    domains: [...model.domains, ...Object.keys(model.addresses), "base_domain"],
    dns: ["dns_mode", "cloudflare_zone_name", "cloudflare_zone_id"],
    receive: [...model.privacy],
    mode: ["payment_mode"],
    relay: ["public_wss_url", "shared_domain_enabled", "relay_use_public_address"]
  };

  function rememberPaymentModeSection(section, storage) {
    const key = "bolt12pay.setup.payment-mode.open";
    try {
      const saved = storage().getItem(key);
      if (saved === "0" || saved === "1") section.open = saved === "1";
    } catch { /* Storage may be blocked; use the HTML default. */ }
    section.addEventListener("toggle", () => {
      try { storage().setItem(key, section.open ? "1" : "0"); } catch { /* UI stays usable. */ }
    });
  }

  // Snapshots only: enabling a process does not establish readiness, and
  // a draft URL never inherits proof from a previously saved endpoint.
  function relayPresentation(data, initial, draft, {checking = false, failed = false, dirty = false} = {}) {
    const mode = model.relayMode(draft);
    const state = data.relay_state;
    const runtime = state === "ready" && data.relay_enabled
      ? ["relay.setup_ready", "positive"]
      : ["starting", "restarting", "stopping"].includes(state)
        ? ["relay." + state, "neutral"]
        : state === "unavailable" && data.relay_enabled
          ? ["relay.setup_unavailable", "warning"]
          : state === "disabled" || state === "stopped" || !data.relay_enabled
            ? ["relay.setup_stopped", "neutral"] : ["relay.setup_unknown", "neutral"];
    const sameEndpoint = initial.public_wss_url === draft.public_wss_url &&
      initial.shared_domain_enabled === draft.shared_domain_enabled &&
      initial.relay_use_public_address === draft.relay_use_public_address;
    let publicStatus = null;
    if (mode !== "private") {
      publicStatus = !sameEndpoint ? ["relay.setup_public_draft", "neutral"]
        : checking ? ["relay.public_checking", "neutral"]
        : failed && !dirty ? ["relay.public_check_failed", "warning"]
        : data.relay_public_verified && runtime[1] === "positive"
          ? ["relay.setup_public_verified", "positive"] : ["relay.shared_unconfirmed", "neutral"];
    } else publicStatus = ["relay.mode_private", "neutral"];
    return {runtime, publicStatus,
      retry: mode !== "private" && data.relay_use_public_address === true && !dirty && !checking &&
        data.relay_enabled === true && !(data.relay_public_verified && runtime[1] === "positive")};
  }

  function autoRelayCheckKey(data, dirty, attempted) {
    if (!data?.authenticated_setup || dirty || !data.relay_enabled ||
        data.relay_public_verified || !data.relay_use_public_address ||
        !data.public_wss_url || !data.revision ||
        !["ready", "starting", "restarting"].includes(data.relay_state)) return null;
    const key = JSON.stringify([data.revision, data.public_wss_url]);
    return attempted.has(key) ? null : key;
  }

  function connect({setLabel, getCookie, onSaved, onDns, onDirectOffer, confirmDelete}) {
    const editor = byId("setupConfigEditor");
    rememberPaymentModeSection(byId("setupPaymentModeGroup"), () => globalThis.localStorage);
    const save = byId("saveSetupBtn");
    const discard = byId("discardSetupBtn");
    const conflict = byId("setupConflict");
    const backdrop = byId("setupPasswordGroup");
    const status = byId("setupStatus");
    const errorList = byId("setupErrors");
    const securityCheckbox = byId("setupAllowUnsignedBip353");
    const token = byId("cfApiToken");
    // Keep configuration secrets masked without making them login fields.
    if (!globalThis.CSS?.supports("-webkit-text-security", "disc")) token.type = "password";
    token.disabled = false;
    const dnsZoneName = byId("setupDnsZoneName");
    const dnsZoneSource = byId("setupDnsZoneSource");
    const select = selector => [...editor.querySelectorAll(selector)];
    const fields = Object.fromEntries(select("[data-field]").map(input => [input.dataset.field, input]));
    const sources = Object.fromEntries(select("[data-domain-source]").map(input => [input.dataset.domainSource, input]));
    const addresses = Object.fromEntries(Object.keys(model.addresses).map(key => [key, {
      custom: editor.querySelector('[data-address-custom="' + key + '"]'),
      full: editor.querySelector('[data-address-full="' + key + '"]'),
      local: editor.querySelector('[data-address-local="' + key + '"]'),
      row: editor.querySelector('[data-address-local-row="' + key + '"]')
    }]));
    const privacy = Object.fromEntries(model.privacy.map(key => [key, editor.querySelector('[name="' + key + '"]')]));
    const modes = select('[name="paymentMode"]');
    let data, initial, draft, latest, publication;
    const privateDiagnostic = globalThis.Bolt12RelayDiagnostics?.mount(byId("setupPrivateDiagnostic"), () =>
      data && draft && draft.relay_use_public_address !== true && !dirty() && data.relay_enabled
        ? [{mode: "private", url: data.relay_private_address || "", state:data.relay_state, revision:data.revision}] : []);

    let busy = false;
    let checkingPublic = false, publicCheckFailed = false;
    const autoRelayAttempts = new Set();
    let feedback = null;

    const tokenDirty = () => draft?.dns_mode === "cloudflare" && Boolean(token.value.trim());
    let relayIntent = false, relayDefault = false, receiptsTouched = false, discardDefaults = false;
    const dirty = () => draft && (model.changed(initial, draft).length > 0 || tokenDirty() || relayIntent);
    const say = (key, params = {}) => {
      feedback = key && [key, params];
      if (key) setLabel(status, key, params);
      else {
        delete status.dataset.i18n;
        delete status.dataset.i18nParams;
        status.textContent = "";
      }
    };
    const updateStatus = () => {
      const current = busy ? ["ui.saving"] : feedback || (dirty() ? ["setup.draft.unsaved"] : null);
      if (current) setLabel(status, ...current);
      else say(null);
    };

    function syncFields() {
      for (const [key, input] of Object.entries(fields)) {
        if (input.type === "checkbox") input.checked = draft[key] === true;
        else input.value = draft[key]?.value ?? draft[key];
      }
      for (const key of model.domains) sources[key].value = draft[key].source;
      for (const [key, {custom, full, local}] of Object.entries(addresses)) {
        custom.checked = draft[key].full;
        full.value = draft[key].custom ?? "";
        local.value = draft[key].local;
      }
      for (const key of model.privacy) privacy[key].checked = draft[key];
      modes.forEach(input => { input.checked = draft.payment_mode === input.value; });
    }

    function renderDomainImpact(values) {
      const current = model.effective(data, initial);
      const comparison = byId("setupDomainImpact");
      const list = byId("setupDomainImpactValues");
      list.replaceChildren();
      for (const key of groups.domains) {
        if (!current[key] || current[key] === values[key]) continue;
        const title = document.createElement("dt");
        setLabel(title, labels(key));
        const valuesRow = document.createElement("dd");
        setLabel(valuesRow, "setup.domains.impact_values", {before: current[key], after: values[key] || "—"});
        list.append(title, valuesRow);
      }
      for (const item of model.nip05Impact(data, initial, draft)) {
        const title = document.createElement("dt");
        setLabel(title, item.enabled ? "setup.domains.nip05_enabled_alias" : "setup.domains.nip05_disabled_alias", {alias: item.alias});
        const row = document.createElement("dd");
        setLabel(row, "setup.domains.impact_values",
          {before: item.before, after: item.after});
        list.append(title, row);
      }
      byId("setupZoneChangeImpact").hidden = !data.cloudflare?.zone_id ||
        values.cloudflare_zone_name === (data.effective_domains.cloudflare_zone_name || "");
      comparison.hidden = !list.childElementCount;
    }

    function render() {
      if (!draft) return;
      const sharedCandidate = model.sharedRelayCandidate(data, draft);
      if (relayDefault) {
        if (sharedCandidate && data.shared_domain_supported && draft.payment_mode !== "privacy") {
          model.adoptSharedRelay(data, draft);
          relayIntent = true;
          if (!receiptsTouched) draft.relay_own_receipts = true;
        } else {
          for (const key of groups.relay) draft[key] = initial[key];
          relayIntent = false;
          if (!receiptsTouched) draft.relay_own_receipts = initial.relay_own_receipts;
        }
        syncFields();
      } else if (relayIntent && draft.shared_domain_enabled && sharedCandidate) {
        draft.public_wss_url = sharedCandidate;
        fields.public_wss_url.value = sharedCandidate;
      }
      const values = model.effective(data, draft);
      const edits = model.changed(initial, draft);
      editor.inert = busy;
      for (const key of model.domains) {
        if (key === "cloudflare_zone_name") continue;
        const input = fields[key];
        const source = sources[key];
        const automatic = draft[key].source === "inherited";
        input.hidden = automatic;
        input.disabled = automatic;
        const inherit = source.querySelector('[value="inherited"]');
        if (inherit) inherit.disabled = !draft.base_domain.trim();
      }
      const zone = draft.cloudflare_zone_name;
      const zoneValue = zone.source === "custom" ? zone.value : values.cloudflare_zone_name;
      if (dnsZoneName.value !== zoneValue) dnsZoneName.value = zoneValue;
      dnsZoneSource.value = zone.source;
      dnsZoneSource.querySelector('[value="inherited"]').disabled = !draft.base_domain.trim();
      dnsZoneName.readOnly = zone.source === "inherited";
      const zoneOptions = byId("setupZoneCandidates");
      const candidateHost = values.public_bolt12_address.split("@")[1] || "";
      if (zoneOptions.dataset.host !== candidateHost) {
        zoneOptions.dataset.host = candidateHost;
        zoneOptions.replaceChildren(...model.zoneCandidates(candidateHost).map(name => {
          const option = document.createElement("option");
          option.value = name;
          return option;
        }));
      }
      if (fields.cloudflare_zone_id.value !== values.cloudflare_zone_id) fields.cloudflare_zone_id.value = values.cloudflare_zone_id;
      byId("setupZoneChangeHint").hidden = !data.cloudflare?.zone_id ||
        values.cloudflare_zone_name === (data.effective_domains.cloudflare_zone_name || "");
      for (const [key, {full, row}] of Object.entries(addresses)) {
        full.hidden = !draft[key].full;
        row.hidden = draft[key].full;
      }
      for (const output of select("[data-effective]")) {
        const key = output.dataset.effective;
        const value = values[key];
        output.textContent = value || "—";
        if (output.closest("[data-domain-row]")) {
          output.hidden = !fields[key].hidden && fields[key].value === value;
        }
      }
      const guided = model.normalizeDomain(draft.base_domain);
      const candidates = model.suggestions(data, initial);
      const proposed = candidates.length === 1 ? candidates[0] : "";
      fields.base_domain.placeholder = proposed || "example.com";
      const suggestions = byId("setupBaseSuggestions");
      suggestions.hidden = !candidates.length || Boolean(draft.base_domain);
      if (!suggestions.hidden) {
        setLabel(suggestions, proposed ? "setup.domains.suggest_one" : "setup.domains.suggest_several",
          {domains: candidates.join(", ")});
      }
      const startosDomain = model.startosSuggestion(data, draft);
      const startos = byId("setupStartosDomain");
      startos.hidden = !startosDomain;
      if (startosDomain) setLabel(byId("setupStartosDomainHint"), "setup.domains.startos_hint",
        {domain: startosDomain});
      byId("adoptStartosDomainBtn").disabled = Boolean(latest) || busy;
      const adopting = structuredClone(draft);
      model.adoptAll(data, adopting, proposed);
      byId("adoptSetupDomainsBtn").disabled = byId("adoptSetupDomainsBtn").hidden = !model.changed(draft, adopting).length;
      const restoring = structuredClone(draft);
      model.restoreDomains(initial, restoring);
      byId("restoreSetupDomainsBtn").disabled = byId("restoreSetupDomainsBtn").hidden = data.relay_first_setup || JSON.stringify(draft) === JSON.stringify(restoring);
      const mode = model.relayMode(draft);
      const modeSelect = byId("setupRelayMode");
      modeSelect.value = mode;
      modeSelect.querySelector('[value="shared"]').disabled = !data.shared_domain_supported || !sharedCandidate;
      fields.public_wss_url.hidden = mode !== "custom";
      byId("setupWssLabel").hidden = byId("setupWssHint").hidden = mode !== "custom";
      byId("setupSharedCandidate").hidden = mode !== "shared";
      byId("setupSharedCandidate").textContent = draft.public_wss_url;
      byId("setupAdoptSharedRelay").hidden = mode !== "shared" || !sharedCandidate || !data.shared_domain_supported ||
        (draft.public_wss_url === sharedCandidate && draft.relay_use_public_address);
      byId("setupHybridHint").hidden = mode !== "shared" || draft.relay_use_public_address;
      byId("setupPrivateHint").hidden = mode !== "private";
      const presentation = relayPresentation(data, initial, draft,
        {checking: checkingPublic, failed: publicCheckFailed, dirty: Boolean(dirty())});
      const runtimeStatus = byId("setupRelayRuntimeStatus");
      const publicStatus = byId("setupSharedStatus");
      setLabel(runtimeStatus, presentation.runtime[0]);
      runtimeStatus.dataset.tone = presentation.runtime[1];
      publicStatus.hidden = false;
      setLabel(publicStatus, presentation.publicStatus[0]);
      publicStatus.dataset.tone = presentation.publicStatus[1];
      // The visible consent hint is needed only for a pending public mode;
      // technical details and receipt publication information remain expandable.
      byId("setupSharedHint").hidden = mode !== "shared" || (initial.shared_domain_enabled &&
        initial.public_wss_url === draft.public_wss_url && initial.relay_use_public_address === draft.relay_use_public_address);
      byId("setupRelayReceipts").hidden = mode === "private" || draft.payment_mode === "privacy";
      byId("setupVerifyRelay").hidden = !presentation.retry;
      byId("setupVerifyRelay").disabled = checkingPublic || busy || !data.relay_enabled;
      privateDiagnostic?.refresh();
      renderDomainImpact(values);
      byId("manualDnsHint").hidden = draft.dns_mode !== "manual";
      byId("cloudflareFields").hidden = draft.dns_mode !== "cloudflare";
      const [name = "bolt12", host = "example.com"] = (values.public_bolt12_address || "bolt12@example.com").split("@");
      byId("manualDnsExampleName").textContent = name + ".user._bitcoin-payment." + host;
      for (const mark of select("[data-setup-dirty]")) {
        const group = mark.dataset.setupDirty;
        const pending = groups[group] ? groups[group].some(key => edits.includes(key)) : edits.length > 0;
        mark.hidden = !(pending || ((group === "all" || group === "dns") && tokenDirty()));
      }
      save.disabled = busy || (!edits.length && !relayIntent && !tokenDirty()) || Boolean(latest);
      discard.hidden = !dirty() && !latest;
      conflict.hidden = !latest;
      updateStatus();
    }

    function dnsStatus(result) {
      publication = result;
      let key = "setup.dns.unchecked";
      if (result?.status === "present") key = "setup.dns.present";
      else if (result?.status === "missing") key = "setup.dns.missing";
      else if (result?.status === "invalid") key = "setup.repair_record.invalid";
      else if (result?.status === "error" || result?.status === "configuration_error") key = "setup.dns.provider_error";
      else if (data?.dns_mode === "manual") key = "setup.dns.manual_status";
      else if (data?.dns_mode === "none") key = "setup.dns.off_status";
      setLabel(byId("setupDnsStatus"), key, {address: result?.address || data?.public_bolt12_address || "", detail: result?.detail || "—"});
      byId("setupProviderDnsBtn").hidden = data?.dns_mode !== "cloudflare";
      byId("setupPublishDnsBtn").hidden = result?.status !== "missing";
    }

    function configure(config, {keepPasswordOpen = false, remainingDraft} = {}) {
      if (data?.revision !== config.revision) {
        publicCheckFailed = false;
        byId("setupPublicDnsStatus").hidden = true;
      }
      data = config;
      setLabel(byId("setupPill"), config.authenticated_setup ? "nav.setup" : "setup.pill");
      document.querySelectorAll("[data-setup-authenticated]").forEach(element => {
        element.hidden = !config.authenticated_setup;
      });
      editor.hidden = !config.authenticated_setup;
      byId("setupBackendGroup").hidden = !config.authenticated_setup;
      byId("setupPasswordFirst").hidden = config.authenticated_setup;
      byId("setupCurrentPasswordRow").hidden = !config.authenticated_setup;
      if (!config.authenticated_setup || keepPasswordOpen) backdrop.open = true;
      if (!config.revision || !config.authenticated_setup) {
        initial = draft = latest = null;
        return;
      }
      initial = model.readServer(config);
      draft = remainingDraft || structuredClone(initial);
      relayIntent = false;
      receiptsTouched = false;
      relayDefault = !discardDefaults && config.relay_first_setup === true && !config.setup_backend_required && !remainingDraft;
      if (!discardDefaults && !config.setup_backend_required && !remainingDraft) {
        if (config.startos_domain_prefill) model.applyStartosDomain(data, initial, draft);
        else model.applyBrowserDomain(data, initial, draft, window.location.href);
      }
      const candidates = byId("setupBaseDomainOptions");
      candidates.replaceChildren(...model.suggestions(config, initial).map(domain => {
        const option = document.createElement("option");
        option.value = domain;
        return option;
      }));
      byId("setupExistingDomainsHint").hidden = !(!config.guided_defaults && !config.startos_domain_prefill && !initial.base_domain);
      latest = null;
      say(null);
      showErrors({});
      securityCheckbox.checked = config.allow_unsigned_bip353 === true;
      byId("setupPrivacyForm").hidden = !config.address_privacy;
      byId("setupPaymentModeGroup").hidden = !config.address_privacy;
      byId("reassignSetupReceivingBtn").hidden = config.public_receiving_backend_id !== "unassigned";
      byId("deletePreviousSetupDnsBtn").hidden = !config.previous_bip353_address;
      byId("removeSetupTokenBtn").hidden = !config.cloudflare?.api_token_set;
      token.dataset.i18nPlaceholder = config.cloudflare?.api_token_set
        ? "setup.ph.cf_api_token_saved" : "setup.ph.cf_api_token";
      token.placeholder = window.__t(token.dataset.i18nPlaceholder);
      onDirectOffer(config.public_standard_offer || {});
      syncFields();
      dnsStatus(null);
      byId("setupPublicDnsStatus").hidden = true;
      render();
      void resumeRelayCheck();
      if (!byId("setupCard").hidden) autoVerifyRelay();
    }

    function showErrors(errors) {
      for (const item of editor.querySelectorAll("[aria-invalid]")) item.removeAttribute("aria-invalid");
      errorList.replaceChildren();
      for (const [key, reason] of Object.entries(errors)) {
        const field = key === "cloudflare_zone_name" && draft.dns_mode === "cloudflare" ? dnsZoneName :
          fields[key] || (addresses[key] && (draft[key].full ? addresses[key].full : addresses[key].local));
        const target = field?.hidden ? sources[key] : field;
        const item = document.createElement("li");
        if (target) {
          target.setAttribute("aria-invalid", "true");
          for (let parent = target.closest("details"); parent; parent = parent.parentElement.closest("details")) parent.open = true;
          const link = document.createElement("a");
          link.href = "#" + target.id;
          setLabel(link, labels(key));
          link.addEventListener("click", event => { event.preventDefault(); target.focus(); });
          item.append(link, " · ");
        }
        const reasonText = document.createElement("span");
        const messageKey = reason.key || "setup.validation." + reason;
        setLabel(reasonText, messageKey);
        item.append(reasonText);
        errorList.append(item);
      }
      errorList.hidden = !errorList.childElementCount;
    }

    function update(input) {
      if (!draft || busy) return;
      const field = input === dnsZoneName ? "cloudflare_zone_name" : input.dataset.field;
      if (input.dataset.addressCustom) {
        const key = input.dataset.addressCustom;
        model.toggleAddress(data, draft, key, input.checked);
        syncFields();
      } else if (input.dataset.addressLocal || input.dataset.addressFull) {
        const key = input.dataset.addressLocal || input.dataset.addressFull;
        model.editAddress(draft, key, Boolean(input.dataset.addressFull), input.value);
      } else if (input.dataset.domainSource || input === dnsZoneSource) {
        const key = input === dnsZoneSource ? "cloudflare_zone_name" : input.dataset.domainSource;
        model.selectDomainSource(initial, draft, key, input.value, data);
        sources[key].value = draft[key].source;
        fields[key].value = draft[key].value;
      } else if (field === "base_domain") {
        if (draft.base_domain && !input.value.trim()) {
          const values = model.effective(data, draft);
          for (const key of model.domains) {
            if (draft[key].source === "inherited") {
              draft[key] = initial.base_domain ? {source: "custom", value: values[key]} : {...initial[key]};
            }
          }
        }
        const normalized = model.normalizeBaseInput(input.value);
        draft.base_domain = normalized && /^https:\/\//i.test(input.value.trim()) ? normalized : input.value;
        for (const key of model.domains) {
          fields[key].value = draft[key].value;
          sources[key].value = draft[key].source;
        }
      } else if (field) {
        if (field === "relay_own_receipts") receiptsTouched = true;
        if (model.domains.includes(field)) {
          draft[field] = {source: "custom", value: input.value};
          sources[field].value = "custom";
          if (input === dnsZoneName) fields[field].value = input.value;
        } else if (field === "cloudflare_zone_id") model.editZoneId(data, draft, input.value);
        else draft[field] = input.type === "checkbox" ? input.checked : input.value;
      } else if (input.name === "paymentMode") {
        draft.payment_mode = input.value;
      } else if (model.privacy.includes(input.name)) {
        draft[input.name] = input.checked;
      } else if (input !== token) return;
      say(null);
      showErrors({});
      if (groups.domains.includes(field) || input.dataset.addressLocal || input.dataset.addressFull ||
          input.dataset.domainSource || input === dnsZoneSource || input.dataset.addressCustom) window.Bolt12DnssecNotice?.clearSetup();
      render();
    }

    async function request(path, method = "GET", body) {
      const response = await fetch(path, {
        method, cache: "no-store", credentials: "same-origin",
        ...(body && {headers: {"Content-Type": "application/json", "X-CSRF-Token": getCookie("csrf_token") || ""},
          body: JSON.stringify(body)})
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        const error = new Error("HTTP " + response.status);
        error.detail = result.detail;
        error.status = response.status;
        throw error;
      }
      return result;
    }

    const revisionConflict = error => error.detail?.code === "setup.revision_conflict" ||
      error.detail === "Configuration changed. Reload Setup before saving.";

    function renderConflict(config) {
      latest = config;
      const list = byId("setupConflictValues");
      list.replaceChildren();
      const saved = model.readServer(config);
      const rebased = model.rebase(initial, draft, saved);
      const savedPreview = model.effective(config, saved);
      const draftPreview = model.effective(config, rebased);
      const groups = model.changed(initial, draft);
      for (const key of [...new Set([...groups, ...Object.keys(draftPreview).filter(
        field => draftPreview[field] !== savedPreview[field]
      )])]) {
        const title = document.createElement("dt");
        setLabel(title, labels(key));
        const row = document.createElement("dd");
        const value = (state, preview) => {
          if (model.domains.includes(key)) {
            return (preview[key] || "—") + " (" + window.__t(key === "cloudflare_zone_name" && state[key].source === "inherited"
                ? "setup.cloudflare.automatic_zone" : "setup.source." + state[key].source) + ")";
          }
          if (typeof state[key] === "boolean") return window.__t(state[key] ? "setup.conflict.on" : "setup.conflict.off");
          if (key === "dns_mode") return window.__t("dns." + state[key]);
          if (key === "payment_mode") return window.__t("setup.paymentMode." + state[key] + ".title");
          return preview[key] || (typeof state[key] === "string" ? state[key] : "") || "—";
        };
        setLabel(row, "setup.conflict.values", {server: value(saved, savedPreview), draft: value(rebased, draftPreview)});
        list.append(title, row);
      }
      render();
      byId("rebaseSetupBtn").focus();
    }

    async function compare() {
      try {
        renderConflict(await request("/api/setup/config"));
        say("setup.conflict.detected");
      } catch {
        say("setup.conflict.load_failed");
      }
    }

    async function report(error) {
      if (revisionConflict(error)) return compare();
      const field = error.detail?.field;
      const code = error.detail?.code;
      if (field) {
        const fieldKeys = {
          base_domain: "invalid_domain", bip353_base_domain: "invalid_domain", lnurl_base_domain: "invalid_domain",
          nip05_domain: "invalid_domain", lnurl_base_url: "invalid_https", cloudflare_zone_name: "zone_mismatch",
          public_wss_url: "wss_rejected", public_bolt12_address: "invalid_address", public_lnurl_address: "invalid_address",
          cloudflare_zone_id: "invalid_zone_id"
        };
        showErrors({[field]: code === "receive.alias_conflict" ? {key: code} : fieldKeys[field] || "rejected"});
      }
      if (code === "privacy_pending") say("backend.privacy_pending");
      else if (code && window.__t(code) !== code) say(code);
      else if (field) say("setup.validation.review");
      else say("setup.validation.failed", {status: error.status || "—"});
    }

    async function saveDraft() {
      if (!dirty() || busy || latest) return;
      say(null);
      const errors = model.issues(data, initial, draft);
      showErrors(errors);
      if (Object.keys(errors).length) {
        say("setup.validation.review");
        errorList.querySelector("a")?.focus();
        return;
      }
      const payload = model.payload(data, initial, draft);
      if (tokenDirty() && draft.dns_mode === "cloudflare") payload.cloudflare_api_token = token.value.trim();

      const relayChanged = relayIntent || model.changed(initial, draft).some(key => groups.relay.includes(key));
      if (relayChanged) {
        payload.public_wss_url = draft.public_wss_url.trim() || null;
        payload.shared_domain_enabled = draft.shared_domain_enabled;
        payload.relay_use_public_address = draft.relay_use_public_address;
        payload.activate_relay = true;
        if (!(data.relay_first_setup && !data.setup_backend_required && draft.shared_domain_enabled) &&
            !window.confirm(window.__t("relay.confirm_mode_save"))) return;
        payload.confirm_shared_relay_change = true;
      }
      if (payload.relay_own_receipts === true && !relayChanged) {
        if (!window.confirm(window.__t("relay.confirm_mode_save"))) return;
        payload.confirm_shared_relay_change = true;
      }
      if (Object.keys(payload).length === 1) {
        say("setup.draft.no_changes");
        return;
      }
      busy = true;
      render();
      try {
        let result;
        try {
          result = await request("/api/setup/config", "PATCH", payload);
        } catch (error) {
          if (error.detail?.code !== "setup.confirm_public_address_change") throw error;
          if (!window.confirm(window.__t("setup.confirm_public_address_change"))) return;
          result = await request("/api/setup/config", "PATCH", {...payload, confirm_public_address_change: true});
        }
        const verify = relayChanged && draft.relay_use_public_address;
        token.value = "";
        configure({...data, ...result});
        if (verify) {
          try { sessionStorage.setItem("bolt12-relay-verify", JSON.stringify({url: result.public_wss_url, revision: result.revision})); } catch {}
          window.location.assign("/app?setup=1");
          return;
        }
        say(result.relay_refresh_pending ? "setup.relay.refresh_pending" : "toast.setup_saved");
        onSaved(data);
      } catch (error) {
        await report(error);
      } finally {
        busy = false;
        render();
        if (latest) byId("rebaseSetupBtn").focus();
        else if (!errorList.hidden) errorList.querySelector("a")?.focus();
      }
    }

    async function verifySavedRelay(pending) {
      if (checkingPublic || dirty() || !data?.relay_enabled ||
          (data.relay_public_verified && data.relay_state === "ready")) return;
      const snapshot = {url: data.public_wss_url, revision: data.revision};
      if (!window.Bolt12RelayAccess.matchesPending(pending || snapshot, snapshot.url,
          snapshot.revision, data.relay_use_public_address)) return;
      autoRelayAttempts.add(JSON.stringify([snapshot.revision, snapshot.url]));
      checkingPublic = true;
      publicCheckFailed = false;
      render();
      try {
        const result = await window.Bolt12RelayAccess.verifySaved(
          async (path, options = {}) => {
            const response = await request(path, options.method || "GET",
              options.method === "POST" ? JSON.parse(options.body || "{}") : undefined);
            if (path === "/api/admin/relay" && data.revision === snapshot.revision &&
                response.addresses?.revision === snapshot.revision &&
                response.addresses?.public_wss_url === snapshot.url) {
              data.relay_state = response.state;
              data.relay_enabled = response.enabled;
              data.relay_public_verified = response.addresses.public_verified === true;
            }
            return response;
          }, snapshot);
        if (!result.verified) throw Error();
        if (data.revision === snapshot.revision) {
          data.relay_public_verified = true;
        }
      } catch {
        if (data.revision === snapshot.revision) {
          publicCheckFailed = true;
          data.relay_public_verified = false;
        }
      } finally {
        checkingPublic = false;
        render();
      }
    }

    function autoVerifyRelay() {
      if (busy || checkingPublic || latest) return;
      const key = autoRelayCheckKey(data, Boolean(dirty()), autoRelayAttempts);
      if (!key) return;
      autoRelayAttempts.add(key);
      void verifySavedRelay();
    }

    async function resumeRelayCheck() {
      if (checkingPublic) return;
      let pending;
      try {
        pending = JSON.parse(sessionStorage.getItem("bolt12-relay-verify") || "null");
      } catch { return; }
      if (!pending) return;
      try { sessionStorage.removeItem("bolt12-relay-verify"); } catch {}
      await verifySavedRelay(pending);
    }

    function guard() {
      if (busy || dirty() || latest) {
        say("setup.draft.action_blocked");
        render();
        (latest ? byId("rebaseSetupBtn") : save).focus();
        return false;
      }
      return true;
    }

    async function refresh() {
      try {
        const server = await request("/api/setup/config");
        if (dirty()) renderConflict(server);
        else configure(server);
      } catch (error) { await report(error); }
      render();
    }

    async function action(path, input) {
      return request(path, "POST", {...input, revision: data.revision});
    }

    async function settingsAction(button, path, input, successKey, update = () => {}) {
      if (!guard()) return;
      button.disabled = true;
      busy = true;
      render();
      try {
        const result = await action(path, input);
        if (result.revision) configure({...data, ...result});
        await update(result);
        say(successKey);
      } catch (error) { await report(error); }
      finally { busy = false; button.disabled = false; render(); }
    }

    editor.addEventListener("input", event => update(event.target));
    fields.base_domain.addEventListener("change", () => {
      const value = model.normalizeBaseInput(fields.base_domain.value);
      if (value) fields.base_domain.value = draft.base_domain = value;
      render();
    });
    editor.addEventListener("submit", event => { event.preventDefault(); void saveDraft(); });
    function domainAction(apply) {
      if (!draft || busy) return;
      apply();
      say(null);
      showErrors({});
      window.Bolt12DnssecNotice?.clearSetup();
      syncFields();
      render();
    }
    byId("setupAdoptSharedRelay").onclick = () => {
      if (!latest) domainAction(() => { relayDefault = false; relayIntent = model.adoptSharedRelay(data, draft); });
    };
    byId("setupRelayMode").onchange = () => {
      if (!latest) domainAction(() => {
        relayDefault = false;
        relayIntent = model.selectRelayMode(data, draft, byId("setupRelayMode").value);
        if (data.relay_first_setup && !receiptsTouched) draft.relay_own_receipts = draft.shared_domain_enabled && draft.payment_mode !== "privacy";

      });
    };
    byId("adoptStartosDomainBtn").onclick = () => {
      if (!latest) domainAction(() => model.applyStartosDomain(data, initial, draft));
    };
    byId("adoptSetupDomainsBtn").onclick = () => domainAction(() => {
      const candidates = model.suggestions(data, initial);
      model.adoptAll(data, draft, candidates.length === 1 ? candidates[0] : "");
    });
    byId("restoreSetupDomainsBtn").onclick = () => domainAction(() => model.restoreDomains(initial, draft));
    save.onclick = saveDraft;
    discard.onclick = () => {
      relayIntent = relayDefault = false;
      discardDefaults = true;
      token.value = "";
      configure(latest || data);
    };
    byId("rebaseSetupBtn").onclick = () => {
      const server = latest;
      const rebased = model.rebase(initial, draft, model.readServer(server));
      configure(server);
      draft = rebased;
      say("setup.conflict.rebased");
      syncFields();
      render();
    };
    let dnsRequest = 0;
    async function checkDns(open = false) {
      const generation = ++dnsRequest;
      const revision = data?.revision;
      try {
        const result = await request("/api/setup/public-bip353-status");
        if (generation !== dnsRequest || revision !== data?.revision) return;
        dnsStatus(result);
        if (open && guard() && result.status === "missing") onDns(result);
      } catch (error) { await report(error); render(); }
    }
    byId("setupProviderDnsBtn").onclick = () => checkDns();
    byId("setupCheckDnsBtn").onclick = async () => {
      if (!guard()) return;
      const button = byId("setupCheckDnsBtn"), output = byId("setupPublicDnsStatus");
      const revision = data?.revision;
      button.disabled = true;
      output.hidden = false;
      setLabel(output, "bip353.verify.checking");
      try {
        const result = await request("/api/bip353/verify-published?scope=standard&source=public");
        if (revision !== data?.revision) return;
        const item = result.items?.[0];
        const key = item?.status === "present" && !item.expected_known ? "bip353.public.unknown_owner" :
          item ? "bip353.public." + item.status : "bip353.public.no_address";
        setLabel(output, key, {detail: item?.detail || "—"});
      } catch {
        if (revision === data?.revision) setLabel(output, "bip353.public.error", {detail: "unavailable"});
      } finally { button.disabled = false; }
    };
    byId("setupPublishDnsBtn").onclick = () => { if (guard()) void checkDns(true); };
    byId("deletePreviousSetupDnsBtn").onclick = async event => {
      const button = event.currentTarget;
      const address = data.previous_bip353_address;
      if (!guard() || !address || !await confirmDelete(address)) return;
      await settingsAction(button, "/api/setup/previous-bip353-record/delete", {address}, "setup.dns.deleted",
        () => { button.hidden = true; });
    };
    byId("saveSetupDnssecBtn").onclick = event => {
      const enabled = securityCheckbox.checked;
      if (enabled === data.allow_unsigned_bip353 || !guard()) return;
      if (enabled && !window.confirm(window.__t("setup.security.confirm_unsigned"))) return;
      void settingsAction(event.currentTarget, "/api/setup/config", {allow_unsigned_bip353: enabled}, "toast.setup_saved");
    };
    byId("reassignSetupReceivingBtn").onclick = event => {
      if (guard() && window.confirm(window.__t("backend.privacy_reassign_confirm"))) {
        void settingsAction(event.currentTarget, "/api/setup/config", {reassign_public_receiving: true}, "toast.setup_saved");
      }
    };
    byId("setupVerifyRelay").onclick = () => verifySavedRelay();
    byId("removeSetupTokenBtn").onclick = event => {
      if (guard() && window.confirm(window.__t("setup.security.confirm_remove_token"))) {
        void settingsAction(event.currentTarget, "/api/setup/cloudflare-token", {api_token: null}, "toast.setup_saved",
          () => { token.value = ""; });
      }
    };
    byId("saveSetupPasswordBtn").onclick = async event => {
      if (!guard() || !data?.revision) return;
      const button = event.currentTarget;
      const password = byId("setupPassword").value.trim();
      const passwordStatus = byId("setupPasswordStatus");
      if (!password || password !== byId("setupPasswordConfirm").value.trim()) {
        setLabel(passwordStatus, "error.password_mismatch");
        return;
      }
      button.disabled = true;
      busy = true;
      render();
      try {
        await action("/api/setup/password", {password, current_password: byId("setupCurrentPassword").value});
        window.location.href = "/pay-login?next=%2Fapp%3Fsetup%3D1";
      } catch (error) {
        setLabel(passwordStatus, error.status === 403 ? "setup.security.password_rejected" :
          revisionConflict(error) ? "setup.conflict.detected" : "setup.security.password_failed");
      } finally { busy = false; button.disabled = false; render(); }
    };
    window.addEventListener("i18n:language-changed", () => {
      if (latest) renderConflict(latest);
      render();
    });
    window.addEventListener("beforeunload", event => {
      if (dirty()) {
        event.preventDefault();
        event.returnValue = "";
      }
    });
    return {configure, guard, refresh, checkDns, dnsStatus, autoVerifyRelay, revision: () => data?.revision};
  }
  globalThis.Bolt12SetupUi = {connect, rememberPaymentModeSection, relayPresentation, autoRelayCheckKey};
})();
