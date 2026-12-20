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
    public_wss_url: "setup.label.wss"
  };
  const labels = key => labelKeys[key] || "privacy." + ({
    show_standard_receiving_qr: "show_standard_qr", lnurl_wildcard: "wildcard"
  }[key] || key);
  const groups = {
    domains: [...model.domains, ...Object.keys(model.addresses), "base_domain"],
    dns: ["dns_mode", "cloudflare_zone_name", "cloudflare_zone_id"],
    receive: [...model.privacy],
    mode: ["payment_mode"],
    relay: ["public_wss_url"]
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
    const saveCloudflare = byId("saveSetupCloudflareBtn");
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
    let busy = false;
    let startosPrefillHandled = false;
    let feedback = null;

    const tokenDirty = () => Boolean(token.value.trim());
    const dirty = () => draft && (model.changed(initial, draft).length > 0 || tokenDirty());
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
      for (const [key, input] of Object.entries(fields)) input.value = draft[key]?.value ?? draft[key];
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
      const values = model.effective(data, draft);
      const edits = model.changed(initial, draft);
      editor.inert = busy;
      for (const key of model.domains) {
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
      byId("adoptSetupDomainsBtn").disabled = !model.changed(draft, adopting).length;
      const restoring = structuredClone(draft);
      model.restoreDomains(initial, restoring);
      byId("restoreSetupDomainsBtn").disabled = JSON.stringify(draft) === JSON.stringify(restoring);
      fields.public_wss_url.placeholder = guided ? "wss://relay." + guided + "/" : "wss://relay.example.com/";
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
      save.disabled = busy || !edits.length || Boolean(latest);
      saveCloudflare.disabled = busy || Boolean(latest) || !(groups.dns.some(key => edits.includes(key)) || tokenDirty());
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
      else if (result?.status === "error" || result?.status === "configuration_error") key = "setup.repair_record.check_error";
      else if (data?.dns_mode === "manual") key = "setup.dns.manual_status";
      else if (data?.dns_mode === "none") key = "setup.dns.off_status";
      setLabel(byId("setupDnsStatus"), key, {address: result?.address || data?.public_bolt12_address || ""});
      byId("setupPublishDnsBtn").hidden = result?.status !== "missing";
    }

    function configure(config, {keepPasswordOpen = false, remainingDraft} = {}) {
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
      if (config.startos_primary_domain && !startosPrefillHandled) {
        startosPrefillHandled = true;
        if (config.startos_domain_prefill && !remainingDraft) model.applyStartosDomain(data, initial, draft);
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
      render();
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
        draft.base_domain = input.value;
        for (const key of model.domains) {
          fields[key].value = draft[key].value;
          sources[key].value = draft[key].source;
        }
      } else if (field) {
        if (model.domains.includes(field)) {
          draft[field] = {source: "custom", value: input.value};
          sources[field].value = "custom";
          if (input === dnsZoneName) fields[field].value = input.value;
        } else if (field === "cloudflare_zone_id") model.editZoneId(data, draft, input.value);
        else draft[field] = input.value;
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
        configure({...data, ...result});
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

    async function saveCloudflareDraft() {
      if (!draft || busy || latest || draft.dns_mode !== "cloudflare") return;
      const section = {...initial, ...Object.fromEntries(groups.dns.map(key => [key, draft[key]])),
        cloudflare_zone_id_zone: draft.cloudflare_zone_id_zone};
      if (model.effective(data, section).cloudflare_zone_name !== model.effective(data, draft).cloudflare_zone_name) {
        say("setup.cloudflare.save_domains_first");
        return;
      }
      const errors = model.issues(data, initial, section);
      showErrors(errors);
      if (Object.keys(errors).length) {
        say("setup.validation.review");
        errorList.querySelector("a")?.focus();
        return;
      }
      const payload = model.payload(data, initial, section);
      if (tokenDirty()) payload.cloudflare_api_token = token.value.trim();
      if (Object.keys(payload).length === 1) return;
      busy = true;
      render();
      try {
        const result = await request("/api/setup/config", "PATCH", payload);
        const config = {...data, ...result};
        const remainingDraft = model.rebase(section, draft, model.readServer(config));
        token.value = "";
        configure(config, {remainingDraft});
        say("setup.cloudflare.saved");
        onSaved(data, {checkDns: false});
      } catch (error) {
        await report(error);
      } finally {
        busy = false;
        render();
        if (latest) byId("rebaseSetupBtn").focus();
        else if (!errorList.hidden) errorList.querySelector("a")?.focus();
      }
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
    byId("setupCheckDnsBtn").onclick = () => checkDns();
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
    saveCloudflare.onclick = saveCloudflareDraft;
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
    return {configure, guard, refresh, checkDns, dnsStatus, revision: () => data?.revision};
  }
  globalThis.Bolt12SetupUi = {connect, rememberPaymentModeSection};
})();
