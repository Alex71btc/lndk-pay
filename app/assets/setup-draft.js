/* State and PATCH payload for the Lightning Address Manager setup dialog. */
(() => {
  const domains = [
    "bip353_base_domain", "lnurl_base_domain", "lnurl_base_url", "nip05_domain", "cloudflare_zone_name"
  ];
  const addresses = {
    public_bolt12_address: {domain: "bip353_base_domain", name: "bolt12"},
    public_lnurl_address: {domain: "lnurl_base_domain", name: "lnurl"}
  };
  const privacy = [
    "public_listing", "lnurl_wildcard", "show_standard_receiving_qr",
    "show_standard_offer", "show_standard_bip353", "show_standard_lnurl"
  ];
  const scalars = ["base_domain", "dns_mode", "payment_mode", "cloudflare_zone_id", "public_wss_url", "shared_domain_enabled", "relay_use_public_address", "relay_own_receipts"];
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const cleanDomain = value => value.trim().toLowerCase().replace(/\.$/, "");
  const normalizeDomain = value => {
    const host = cleanDomain(value);
    if (!host || /[\s\/@:#?%\\\[\]]/.test(host)) return "";
    try {
      const normalized = new URL("https://" + host).hostname;
      return normalized.includes(".") && normalized.split(".").every(
        label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
      ) ? normalized : "";
    } catch { return ""; }
  };

  const suffixRules = new Set(globalThis.Bolt12CloudflareSuffixRules || []);
  function zoneCandidates(domain) {
    const labels = normalizeDomain(domain).split(".");
    if (labels.length < 2) return [];
    let length = 0;
    for (let i = 0; i < labels.length; i++) {
      const suffix = labels.slice(i).join(".");
      if (suffixRules.has("!" + suffix)) {
        length = labels.length - i - 1;
        break;
      }
      if (suffixRules.has(suffix)) length = Math.max(length, labels.length - i);
      if (i && suffixRules.has("*." + suffix)) length = Math.max(length, labels.length - i + 1);
    }
    if (!length || length >= labels.length) return [];
    return Array.from({length: labels.length - length}, (_, i) =>
      labels.slice(labels.length - length - 1 - i).join("."));
  }
  const containsDomain = (zone, host) => Boolean(zone && (host === zone || host.endsWith("." + zone)));

  function readServer(data) {
    const draft = {
      base_domain: data.base_domain || "",
      dns_mode: data.dns_mode || "none",
      payment_mode: data.payment_mode || "compatibility",
      cloudflare_zone_id: data.cloudflare?.zone_id || "",
      cloudflare_zone_id_zone: data.cloudflare?.zone_name || data.effective_domains.cloudflare_zone_name || "",
      public_wss_url: data.public_wss_url || "",
      shared_domain_enabled: data.shared_domain_enabled === true,
      relay_use_public_address: data.relay_use_public_address === true,
      relay_own_receipts: data.relay_own_receipts === true
    };
    for (const key of domains) {
      draft[key] = {
        source: data.guided_defaults ? "inherited" : data.domain_sources[key] || "legacy",
        value: data.domain_overrides[key] || ""
      };
    }
    for (const [key, spec] of Object.entries(addresses)) {
      const full = data.effective_addresses?.[key] || data[key] || "";
      const [name, host] = full.split("@");
      const domain = data.effective_domains[spec.domain];
      const placeholder = full === spec.name + "@pay.local" && data.dns_mode === "none" &&
        !data.base_domain && !data.domain_overrides[spec.domain] && (!domain || domain === "pay.local");
      // A configured domain with a different full address is an override, even
      // when the full address happens to match a factory placeholder.
      const individual = Boolean(full && !placeholder && host !== domain);
      draft[key] = {
        full: individual,
        local: name || (data.guided_defaults ? spec.name : ""),
        custom: individual ? full : null
      };
    }
    for (const key of privacy) draft[key] = data.address_privacy?.[key] === true;
    return draft;
  }

  function effective(data, draft) {
    const result = {};
    for (const key of domains) {
      const {source, value} = draft[key];
      const inherited = draft.base_domain && source === "inherited" && key !== "cloudflare_zone_name";
      if (inherited) {
        result[key] = key === "lnurl_base_url"
          ? (result.lnurl_base_domain && "https://" + result.lnurl_base_domain)
          : normalizeDomain(draft.base_domain);
      } else if (value && value === data.domain_overrides[key]) {
        result[key] = data.effective_domains[key] || value;
      } else if (value) {
        result[key] = key === "lnurl_base_url" ? value.trim().replace(/\/+$/, "") : normalizeDomain(value);
      } else {
        const previous = data.domain_overrides[key];
        result[key] = previous ? (data.domain_fallbacks?.[key] || "") : data.effective_domains[key] || "";
        if (!data.base_domain && !previous && result[key] === "pay.local" &&
            data.public_bolt12_address === "bolt12@pay.local" && data.dns_mode === "none") result[key] = "";
      }
    }
    for (const [key, {domain}] of Object.entries(addresses)) {
      const address = draft[key];
      const name = address.local.trim().toLowerCase();
      result[key] = address.full ? (address.custom || "").trim() :
        (name && result[domain] ? name + "@" + result[domain] : "");
    }
    const savedZone = data.effective_domains.cloudflare_zone_name || "";
    const host = normalizeDomain((result.public_bolt12_address.split("@")[1] || ""));
    if (draft.cloudflare_zone_name.source === "inherited") {
      const oldHost = normalizeDomain((data.effective_addresses?.public_bolt12_address ||
        data.public_bolt12_address || "").split("@")[1] || "");
      const resolve = draft.dns_mode === "cloudflare" &&
        (data.dns_mode !== "cloudflare" || host !== oldHost ||
          data.domain_sources.cloudflare_zone_name !== "inherited");
      result.cloudflare_zone_name = resolve
        ? (containsDomain(savedZone, host) ? savedZone : zoneCandidates(host)[0] || "")
        : savedZone;
    }
    result.cloudflare_zone_id = draft.cloudflare_zone_id_zone === result.cloudflare_zone_name
      ? draft.cloudflare_zone_id : (result.cloudflare_zone_name === savedZone ? data.cloudflare?.zone_id || "" : "");
    return result;
  }

  function editZoneId(data, draft, value) {
    draft.cloudflare_zone_id_zone = effective(data, draft).cloudflare_zone_name;
    draft.cloudflare_zone_id = value;
  }

  function nip05Impact(data, initial, draft) {
    const before = effective(data, initial).nip05_domain;
    const after = effective(data, draft).nip05_domain;
    if (before === after) return [];
    return (data.nip05_associations || []).map(item => {
      const address = domain => domain ? item.alias + "@" + domain : "—";
      return {alias: item.alias, before: address(before), after: address(after),
        enabled: item.enabled};
    });
  }

  function suggestions(data, initial) {
    if (initial.base_domain || data.guided_defaults || data.startos_domain_prefill) return [];
    const unique = values => [...new Set(values.map(value => normalizeDomain(value || ""))
      .filter(value => value && value !== "pay.local"))];
    const {bip353_base_domain, lnurl_base_domain, nip05_domain, lnurl_base_url} =
      data.effective_domains;
    const receiving = unique([bip353_base_domain, lnurl_base_domain]);
    if (receiving.length) return receiving;
    let httpsHost = "";
    try {
      const url = new URL(lnurl_base_url);
      if (url.protocol === "https:") httpsHost = url.hostname;
    } catch { /* No usable HTTPS target. */ }
    return unique([nip05_domain, httpsHost]);
  }

  function toggleAddress(data, draft, key, full) {
    const address = draft[key];
    if (full === address.full) return;
    if (full && address.custom === null) address.custom = effective(data, draft)[key] || null;
    address.full = full;
  }

  function editAddress(draft, key, full, value) {
    const address = draft[key];
    if (!full) {
      address.local = value;
      return;
    }
    const previousName = (address.custom || "").trim().split("@")[0];
    const name = value.trim().split("@")[0];
    if (name !== previousName && /^[a-z0-9._-]{1,64}$/i.test(name)) address.local = name;
    address.custom = value;
  }

  function adoptAll(data, draft, suggestion = "") {
    if (!normalizeDomain(draft.base_domain || suggestion)) return;
    if (!draft.base_domain) draft.base_domain = suggestion;
    for (const key of domains) {
      if (key !== "cloudflare_zone_name" || !effective(data, draft).cloudflare_zone_name) {
        draft[key].source = "inherited";
      }
    }
    for (const key of Object.keys(addresses)) toggleAddress(data, draft, key, false);
  }

  function startosSuggestion(data, draft) {
    const domain = normalizeDomain(data.startos_primary_domain || "");
    return domain && domain !== normalizeDomain(data.base_domain || "") &&
      domain !== normalizeDomain(draft.base_domain || "") ? domain : "";
  }

  function applyStartosDomain(data, initial, draft) {
    const domain = startosSuggestion(data, draft);
    if (!domain) return;
    // Only the untouched first-domain draft can take guided defaults. Existing
    // configurations (and edits already made by the operator) retain their sources.
    const domainEdits = changed(initial, draft).some(key =>
      key === "base_domain" || domains.includes(key) || key in addresses);
    if (data.startos_domain_prefill && !domainEdits && !initial.base_domain) {
      draft.base_domain = domain;
      for (const key of domains) draft[key].source = "inherited";
      for (const [key, spec] of Object.entries(addresses)) {
        draft[key].full = false;
        draft[key].local = spec.name;
      }
    } else {
      draft.base_domain = domain;
    }
  }

  function restoreDomains(initial, draft) {
    for (const key of ["base_domain", ...domains, ...Object.keys(addresses)]) {
      draft[key] = structuredClone(initial[key]);
    }
  }

  function selectDomainSource(initial, draft, key, source, data) {
    if (key === "cloudflare_zone_name" && source === "custom" && draft[key].source === "inherited" && data) {
      draft[key].value = effective(data, draft)[key];
    }
    if (source === "legacy") draft[key] = {...initial[key], source};
    else draft[key].source = source;
  }

  function publicHttpsHost(value) {
    try {
      const url = new URL(value);
      if (url.protocol !== "https:" || url.port || url.username || url.password) return "";
      const host = normalizeDomain(url.hostname);
      if (!host || ["local", "localhost", "internal", "lan", "home", "onion", "test",
          "invalid", "example", "localdomain", "alt", "arpa"].includes(host.split(".").pop()) ||
          !zoneCandidates(host).length) return "";
      return host;
    } catch { return ""; }
  }

  function normalizeBaseInput(value) {
    return /^https:\/\//i.test(value.trim()) ? publicHttpsHost(value.trim()) : normalizeDomain(value);
  }

  function applyBrowserDomain(data, initial, draft, locationHref) {
    if (!(data.domain_first_setup ?? data.relay_first_setup) || !data.guided_defaults || data.setup_backend_required ||
        initial.base_domain || data.startos_primary_domain || draft.base_domain) return false;
    const host = publicHttpsHost(locationHref);
    if (!host) return false;
    adoptAll(data, draft, host);
    return true;
  }

  function sharedRelayCandidate(data, draft) {
    try {
      const value = effective(data, draft).lnurl_base_url;
      const url = new URL(value);
      if (url.protocol !== "https:" || url.port || url.username || url.password ||
          url.pathname !== "/" || url.search || url.hash || /[?#]/.test(value)) return "";
      const host = publicHttpsHost(value);
      return host ? "wss://" + host + "/relay/ws" : "";
    } catch { return ""; }
  }

  function adoptSharedRelay(data, draft) {
    const candidate = sharedRelayCandidate(data, draft);
    if (!candidate || !data.shared_domain_supported) return false;
    draft.public_wss_url = candidate;
    draft.shared_domain_enabled = true;
    draft.relay_use_public_address = true;
    return true;
  }

  function relayMode(draft) {
    return draft.shared_domain_enabled ? "shared" : draft.relay_use_public_address ? "custom" : "private";
  }

  function selectRelayMode(data, draft, mode) {
    if (mode === "shared") return adoptSharedRelay(data, draft);
    if (!["custom", "private"].includes(mode)) return false;
    if (mode === "custom" && draft.public_wss_url === sharedRelayCandidate(data, draft)) draft.public_wss_url = "";
    draft.shared_domain_enabled = false;
    draft.relay_use_public_address = mode === "custom";
    return true; // Keep stored URL for legacy links and delivery settings.
  }

  function changed(initial, draft) {
    return Object.keys(initial).filter(key => {
      const before = initial[key], after = draft[key];
      if (key === "cloudflare_zone_id_zone") return false;
      if (key === "cloudflare_zone_id") return before !== after ||
        initial.cloudflare_zone_id_zone !== draft.cloudflare_zone_id_zone;
      if (key in addresses) {
        return before.full !== after.full || (after.full ? before.custom !== after.custom : before.local !== after.local);
      }
      if (domains.includes(key) && before.source === "custom" && after.source === "legacy") {
        return before.value !== after.value;
      }
      return !equal(before, after);
    });
  }

  function payload(data, initial, draft) {
    const patch = {revision: data.revision};
    const values = effective(data, draft);
    const original = effective(data, initial);
    const edits = changed(initial, draft);
    const cf = {};
    const privacyPatch = {};
    const policy = {};
    for (const key of edits) {
      if (domains.includes(key)) {
        const source = draft[key].source;
        if (source !== "legacy" && (source !== initial[key].source || draft.base_domain !== initial.base_domain)) {
          policy[key] = source;
        } else if (source === "legacy" && initial[key].source === "inherited") {
          // The API persists inherited or custom. Holding an originally
          // inherited value while changing the base is an explicit override.
          policy[key] = "custom";
        }
        if (draft[key].source !== "inherited" && draft[key].value !== initial[key].value) {
          if (key === "cloudflare_zone_name") cf.zone_name = draft[key].value.trim();
          else patch[key] = draft[key].value.trim();
        }
      } else if (privacy.includes(key)) {
        privacyPatch[key] = draft[key];
      } else if (key === "cloudflare_zone_id") {
        // An ID entered for a different draft zone must never be resubmitted.
        if (draft.cloudflare_zone_id_zone === values.cloudflare_zone_name) cf.zone_id = values[key].trim();
      } else if (scalars.includes(key)) {
        patch[key] = typeof draft[key] === "string" ? draft[key].trim() : draft[key];
        if (key === "base_domain" || key === "public_wss_url") patch[key] ||= null;
      }
    }
    if (draft.shared_domain_enabled && edits.includes("public_wss_url")) patch.shared_domain_enabled = true;
    // Send full addresses when their visible value changes; an untouched
    // placeholder or legacy address is never sent as an empty replacement.
    for (const key of Object.keys(addresses)) {
      if (values[key] !== original[key] ||
          (data.startos_domain_prefill && edits.includes("base_domain") &&
            draft.base_domain && draft[addresses[key].domain].source === "inherited" && !draft[key].full)) {
        patch[key] = values[key];
      }
    }
    if (Object.keys(cf).length) patch.cloudflare = cf;
    if (Object.keys(privacyPatch).length) patch.address_privacy = privacyPatch;
    if (Object.keys(policy).length) patch.domain_sources = policy;
    return patch;
  }

  function issues(data, initial, draft) {
    const errors = {};
    const edits = changed(initial, draft);
    const values = effective(data, draft);
    const original = effective(data, initial);
    const patch = payload(data, initial, draft);
    if (draft.base_domain.trim() && !normalizeDomain(draft.base_domain)) errors.base_domain = "invalid_domain";
    for (const key of domains) {
      if (!edits.includes(key) || draft[key].source === "inherited" || !draft[key].value.trim()) continue;
      if (key === "lnurl_base_url") {
        try {
          const url = new URL(draft[key].value.trim());
          if (url.protocol !== "https:" || url.username || url.password || /[?\#\\\s]/.test(draft[key].value.trim())) throw Error();
        } catch { errors[key] = "invalid_https"; }
      } else if (!normalizeDomain(draft[key].value)) errors[key] = "invalid_domain";
    }
    for (const [key, spec] of Object.entries(addresses)) {
      if (!(key in patch) && !edits.includes(key) && values[spec.domain] === original[spec.domain]) continue;
      const {full, local, custom} = draft[key];
      const value = full ? custom || "" : local;
      if (!full && value && !/^[a-z0-9._-]{1,64}$/i.test(value.trim())) errors[key] = "invalid_name";
      else if (full && value && !/^[a-z0-9._-]{1,64}@[^@\s]+$/i.test(value.trim())) errors[key] = "invalid_address";
      else if (full && value && !normalizeDomain(value.split("@")[1])) errors[key] = "invalid_address";
      else if (value && !values[key]) errors[key] = "address_domain_required";
      else if (key === "public_bolt12_address" && full && value && values[spec.domain] &&
          normalizeDomain(value.split("@")[1]) !== values[spec.domain]) errors[key] = "address_domain_mismatch";
    }
    if (draft.dns_mode !== "none" && !values.public_bolt12_address &&
        (patch.dns_mode || "public_bolt12_address" in patch)) errors.public_bolt12_address = "address_domain_required";
    if (draft.dns_mode === "cloudflare" && !errors.public_bolt12_address &&
        (patch.dns_mode || patch.cloudflare?.zone_name !== undefined || patch.base_domain !== undefined ||
          patch.public_bolt12_address || patch.domain_sources?.cloudflare_zone_name ||
          values.cloudflare_zone_name !== original.cloudflare_zone_name)) {
      const zone = values.cloudflare_zone_name;
      const domain = values.public_bolt12_address.split("@")[1];
      if (!zone || (domain && domain !== zone && !domain.endsWith("." + zone))) errors.cloudflare_zone_name = "zone_mismatch";
    }
    if (edits.includes("cloudflare_zone_id") && draft.cloudflare_zone_id_zone === values.cloudflare_zone_name &&
        values.cloudflare_zone_id.trim() && (!/^[a-z0-9_-]+$/i.test(values.cloudflare_zone_id.trim()) ||
          (values.cloudflare_zone_name !== original.cloudflare_zone_name &&
            values.cloudflare_zone_id.trim().toLowerCase() === original.cloudflare_zone_id.trim().toLowerCase()))) {
      errors.cloudflare_zone_id = "invalid_zone_id";
    }
    if (draft.relay_use_public_address && !draft.public_wss_url.trim() && (edits.includes("relay_use_public_address") || edits.includes("public_wss_url"))) errors.public_wss_url = "invalid_wss";
    if (edits.includes("public_wss_url") && draft.public_wss_url.trim()) {
      try {
        const value = draft.public_wss_url.trim();
        const url = new URL(/^[^/:]+\.[^/:]+\/?$/.test(value) ? `wss://${value}` : value);
        if (url.protocol !== "wss:" || url.username || url.password || /[?#\\\s]/.test(value)) throw Error();
      } catch { errors.public_wss_url = "invalid_wss"; }
    }
    if (draft.shared_domain_enabled && (edits.includes("shared_domain_enabled") || edits.includes("public_wss_url")) &&
        (!data.shared_domain_supported || draft.public_wss_url.trim() !== sharedRelayCandidate(data, draft))) {
      errors.public_wss_url = "wss_rejected";
    }
    return errors;
  }

  function rebase(initial, draft, latest) {
    const edits = changed(initial, draft);
    const rebased = {...latest, ...Object.fromEntries(edits.map(key => [key, draft[key]]))};
    if (edits.includes("cloudflare_zone_id")) rebased.cloudflare_zone_id_zone = draft.cloudflare_zone_id_zone;
    for (const key of Object.keys(addresses)) {
      if (draft[key].full !== rebased[key].full) continue;
      const inactive = draft[key].full ? "local" : "custom";
      if (draft[key][inactive] !== initial[key][inactive]) {
        rebased[key] = {...rebased[key], [inactive]: draft[key][inactive]};
      }
    }
    return rebased;
  }

  globalThis.Bolt12SetupDraft = {domains, addresses, privacy, readServer, effective, suggestions, toggleAddress, editAddress, adoptAll, restoreDomains,
    selectDomainSource, changed, payload, issues, rebase, normalizeDomain, nip05Impact, zoneCandidates, editZoneId, startosSuggestion, applyStartosDomain, sharedRelayCandidate, adoptSharedRelay, relayMode, selectRelayMode, normalizeBaseInput, applyBrowserDomain};
})();
