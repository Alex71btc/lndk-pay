const assert = require("node:assert/strict");
require("../assets/cloudflare-zone-rules.js");
require("../assets/setup-draft.js");
const model = globalThis.Bolt12SetupDraft;
const fresh = {
  revision: "a".repeat(64), guided_defaults: true, base_domain: null, dns_mode: "none",
  public_bolt12_address: "bolt12@pay.local", public_lnurl_address: "lnurl@pay.local",
  domain_sources: Object.fromEntries(model.domains.map(key => [key, "legacy"])),
  domain_overrides: Object.fromEntries(model.domains.map(key => [key, ""])),
  effective_domains: {bip353_base_domain: "pay.local"},
  address_privacy: {show_standard_receiving_qr: true}
};
const start = model.readServer(fresh);
assert.deepEqual(model.payload(fresh, start, start), {revision: fresh.revision});
const draft = structuredClone(start);
draft.base_domain = " Example.COM. ";
model.editAddress(draft, "public_lnurl_address", false, "sats");
draft.dns_mode = "cloudflare";
draft.lnurl_wildcard = true;
assert.equal(model.effective(fresh, draft).public_lnurl_address, "sats@example.com");
assert.equal(model.effective(fresh, draft).lnurl_base_url, "https://example.com");
assert.equal(model.effective(fresh, draft).cloudflare_zone_name, "example.com");
assert.equal(model.effective(fresh, draft).nip05_domain, "example.com");
assert.deepEqual(model.issues(fresh, start, draft), {});
assert.deepEqual(model.payload(fresh, start, draft), {
  revision: fresh.revision, base_domain: "Example.COM.", dns_mode: "cloudflare",
  public_bolt12_address: "bolt12@example.com", public_lnurl_address: "sats@example.com",
  address_privacy: {lnurl_wildcard: true}
});
draft.public_wss_url = "https://relay.example.com";
assert.equal(model.issues(fresh, start, draft).public_wss_url, "invalid_wss");
draft.public_wss_url = "wss://relay.example.com/";
assert.equal(model.payload(fresh, start, draft).public_wss_url, draft.public_wss_url);
const legacy = {
  ...fresh, guided_defaults: false, public_bolt12_address: "merchant@example.com",
  public_lnurl_address: "tips@custom.example.net",
  effective_domains: {
    bip353_base_domain: "example.com", lnurl_base_domain: "legacy.example.com",
    lnurl_base_url: "https://service.example.net/ln", cloudflare_zone_name: "example.com"
  },
  domain_overrides: {
    bip353_base_domain: "example.com", lnurl_base_domain: "legacy.example.com",
    lnurl_base_url: "https://service.example.net/ln", cloudflare_zone_name: "example.com"
  }
};
const previous = model.readServer(legacy);
const migrated = structuredClone(previous);
assert.deepEqual(model.suggestions(legacy, previous), ["example.com", "legacy.example.com"]);
assert.deepEqual(model.payload(legacy, previous, migrated), {revision: legacy.revision});
model.adoptAll(legacy, migrated);
assert.deepEqual(migrated, previous, "Conflicting domains require an explicit choice");
migrated.base_domain = "example.com";
assert.deepEqual(model.payload(legacy, previous, migrated), {revision: legacy.revision, base_domain: "example.com"});
model.adoptAll(legacy, migrated);
assert.ok(model.domains.filter(key => key !== "cloudflare_zone_name").every(key => migrated[key].source === "inherited"));
assert.deepEqual(model.payload(legacy, previous, migrated).domain_sources,
  Object.fromEntries(model.domains.filter(key => key !== "cloudflare_zone_name").map(key => [key, "inherited"])));
assert.equal(model.effective(legacy, migrated).public_lnurl_address, "tips@example.com");
assert.equal(migrated.public_lnurl_address.custom, legacy.public_lnurl_address);
assert.equal(model.effective(legacy, migrated).lnurl_base_url, "https://example.com");
assert.equal(model.effective(legacy, migrated).cloudflare_zone_name, "example.com");
migrated.dns_mode = "cloudflare";
migrated.base_domain = "shared.other.example";
assert.equal(model.effective(legacy, migrated).cloudflare_zone_name, "example.com");
assert.equal(model.effective(legacy, migrated).public_bolt12_address, "merchant@shared.other.example");
migrated.lnurl_base_domain = {source: "custom", value: "wallet.example.com"};
assert.equal(model.effective(legacy, migrated).lnurl_base_url, "https://wallet.example.com");
model.selectDomainSource(previous, migrated, "lnurl_base_domain", "legacy");
assert.equal(model.effective(legacy, migrated).lnurl_base_domain, "legacy.example.com");
assert.equal(model.effective(legacy, migrated).lnurl_base_url, "https://legacy.example.com");
model.toggleAddress(legacy, migrated, "public_bolt12_address", true);
model.editAddress(migrated, "public_bolt12_address", true, "merchant@foreign.example.com");
assert.equal(model.issues(legacy, previous, migrated).public_bolt12_address, "address_domain_mismatch");
const latest = {...previous, public_wss_url: "wss://changed.example.com/"};
const rebased = model.rebase(previous, migrated, latest);
assert.equal(rebased.public_wss_url, "wss://changed.example.com/");
assert.equal(rebased.base_domain, "shared.other.example");
model.restoreDomains(previous, migrated);
assert.deepEqual(model.changed(previous, migrated), ["dns_mode"], "Restore leaves ordinary unrelated changes");
assert.deepEqual(model.payload(legacy, previous, migrated), {revision: legacy.revision, dns_mode: "cloudflare"});

const matching = {
  ...legacy, effective_domains: {...legacy.effective_domains, lnurl_base_domain: "example.com"},
  domain_overrides: {...legacy.domain_overrides, lnurl_base_domain: "example.com"},
  public_lnurl_address: "lnurl@pay.local"
};
const matchingInitial = model.readServer(matching);
const matchingDraft = structuredClone(matchingInitial);
assert.deepEqual(model.suggestions(matching, matchingInitial), ["example.com"]);
assert.deepEqual(model.payload(matching, matchingInitial, matchingDraft), {revision: matching.revision});
model.adoptAll(matching, matchingDraft, "example.com");
assert.equal(matchingDraft.base_domain, "example.com");
assert.equal(model.effective(matching, matchingDraft).public_lnurl_address, "lnurl@example.com");
assert.equal(model.effective(matching, matchingDraft).lnurl_base_url, "https://example.com");
model.toggleAddress(matching, matchingDraft, "public_lnurl_address", true);
assert.equal(model.effective(matching, matchingDraft).public_lnurl_address, "lnurl@pay.local");

for (const [key, oldAddress, host] of [
  ["public_lnurl_address", "lnurl@pay.local", "test.alex71btc.com"],
  ["public_bolt12_address", "seller@old.example.com", "test.alex71btc.com"]
]) {
  const domain = model.addresses[key].domain;
  const config = {
    ...legacy,
    [key]: oldAddress,
    effective_domains: {...legacy.effective_domains, [domain]: host},
    domain_overrides: {...legacy.domain_overrides, [domain]: host}
  };
  const initial = model.readServer(config);
  const draft = structuredClone(initial);
  const name = oldAddress.split("@")[0];
  assert.equal(model.effective(config, draft)[key], oldAddress);
  for (let count = 0; count < 3; count++) {
    model.toggleAddress(config, draft, key, false);
    assert.equal(model.effective(config, draft)[key], name + "@" + host);
    model.toggleAddress(config, draft, key, true);
    assert.equal(model.effective(config, draft)[key], oldAddress);
    assert.deepEqual(model.payload(config, initial, draft), {revision: config.revision});
  }
  draft.base_domain = "another.example.net";
  model.adoptAll(config, draft);
  model.editAddress(draft, key, false, "donate");
  assert.equal(model.effective(config, draft)[key], "donate@another.example.net");
  model.toggleAddress(config, draft, key, true);
  assert.equal(model.effective(config, draft)[key], oldAddress);
  model.toggleAddress(config, draft, key, false);
  assert.equal(model.effective(config, draft)[key], "donate@another.example.net");
  model.restoreDomains(initial, draft);
  assert.deepEqual(draft, initial);
  assert.deepEqual(model.payload(config, initial, draft), {revision: config.revision});
}

const inherited = {
  ...matching, base_domain: "example.com", domain_sources: Object.fromEntries(model.domains.map(key => [key, "inherited"]))
};
const inheritedInitial = model.readServer(inherited);
const inheritedDraft = structuredClone(inheritedInitial);
inheritedDraft.base_domain = "another.example.com";
model.selectDomainSource(inheritedInitial, inheritedDraft, "bip353_base_domain", "legacy");
assert.equal(model.effective(inherited, inheritedDraft).bip353_base_domain, "example.com");
assert.equal(model.payload(inherited, inheritedInitial, inheritedDraft).domain_sources.bip353_base_domain, "custom");


const automatic = model.readServer({...matching, public_lnurl_address: "lnurl@example.com"});
const alternate = structuredClone(automatic);
model.toggleAddress(matching, alternate, "public_lnurl_address", true);
model.editAddress(alternate, "public_lnurl_address", true, "lnurl@alternate.example.net");
model.toggleAddress(matching, alternate, "public_lnurl_address", false);
assert.deepEqual(model.changed(automatic, alternate), []);
const afterConflict = model.rebase(automatic, alternate, {...automatic, public_wss_url: "wss://changed.example.net/"});
model.toggleAddress(matching, afterConflict, "public_lnurl_address", true);
assert.equal(model.effective(matching, afterConflict).public_lnurl_address, "lnurl@alternate.example.net");

// A compatible saved zone remains, even with an inherited marker.
const zones = {...inherited, dns_mode: "cloudflare", cloudflare: {zone_name: "example.com", zone_id: "zone-id"},
  effective_domains: {...inherited.effective_domains, nip05_domain: "example.com"},
  domain_overrides: {...inherited.domain_overrides, nip05_domain: "example.com"},
  nip05_associations: [
    {alias: "alice", domain: "example.com", enabled: true},
    {alias: "bob", domain: "example.com", enabled: false}
  ]};
const zoneInitial = model.readServer(zones), zoneDraft = structuredClone(zoneInitial);
assert.equal(zoneDraft.cloudflare_zone_name.source, "inherited");
zoneDraft.base_domain = "test.example.com";
model.adoptAll(zones, zoneDraft);
assert.equal(model.effective(zones, zoneDraft).cloudflare_zone_name, "example.com");
assert.equal(zoneDraft.cloudflare_zone_id, "zone-id");
assert.equal(model.payload(zones, zoneInitial, zoneDraft).cloudflare, undefined);
assert.deepEqual(model.nip05Impact(zones, zoneInitial, zoneDraft), [
  {alias: "alice", before: "alice@example.com", after: "alice@test.example.com", enabled: true},
  {alias: "bob", before: "bob@example.com", after: "bob@test.example.com", enabled: false}
]);

// Explicit global NIP-05 domain stays unchanged on a base move.
const globalCustom = structuredClone(zoneDraft);
globalCustom.nip05_domain = {source: "custom", value: "example.com"};
assert.deepEqual(model.nip05Impact(zones, zoneInitial, globalCustom), []);
globalCustom.nip05_domain.value = "nostr.example.net";
assert.deepEqual(model.nip05Impact(zones, zoneInitial, globalCustom), [
  {alias: "alice", before: "alice@example.com", after: "alice@nostr.example.net", enabled: true},
  {alias: "bob", before: "bob@example.com", after: "bob@nostr.example.net", enabled: false}
]);

// Offline suggestions respect multi-label, private, wildcard and exception suffixes.
for (const [host, expected] of [
  ["zap.alex71btc.com", ["alex71btc.com", "zap.alex71btc.com"]],
  ["pay.shop.example.co.uk", ["example.co.uk", "shop.example.co.uk", "pay.shop.example.co.uk"]],
  ["pay.example.github.io", ["example.github.io", "pay.example.github.io"]],
  ["pay.www.ck", ["www.ck", "pay.www.ck"]],
  ["pay.a.b.ck", ["a.b.ck", "pay.a.b.ck"]],
  ["pay.example.invalid", []], ["co.uk", []]
]) assert.deepEqual(model.zoneCandidates(host), expected);
const moved = structuredClone(zoneInitial);
moved.base_domain = "pay.example.net";
assert.equal(model.effective(zones, moved).cloudflare_zone_name, "example.net");
assert.equal(model.effective(zones, moved).cloudflare_zone_id, "");
assert.equal(model.payload(zones, zoneInitial, moved).cloudflare, undefined);
model.editZoneId(zones, moved, "ZONE-ID");
assert.equal(model.issues(zones, zoneInitial, moved).cloudflare_zone_id, "invalid_zone_id");
model.editZoneId(zones, moved, "new-zone-id");
assert.equal(model.payload(zones, zoneInitial, moved).cloudflare.zone_id, "new-zone-id");
moved.base_domain = "pay.example.org";
assert.equal(model.effective(zones, moved).cloudflare_zone_id, "");
assert.equal(model.payload(zones, zoneInitial, moved).cloudflare, undefined);
moved.base_domain = "pay.example.com";
assert.equal(model.effective(zones, moved).cloudflare_zone_id, "zone-id");
const custom = structuredClone(zoneInitial);
model.selectDomainSource(zoneInitial, custom, "cloudflare_zone_name", "custom", zones);
custom.base_domain = "pay.example.net";
model.adoptAll(zones, custom);
assert.equal(custom.cloudflare_zone_name.source, "custom");
assert.equal(model.effective(zones, custom).cloudflare_zone_name, "example.com");
assert.equal(model.issues(zones, zoneInitial, custom).cloudflare_zone_name, "zone_mismatch");
const delegated = {...zones, cloudflare: {zone_name: "shop.example.com", zone_id: "delegated-id"},
  effective_domains: {...zones.effective_domains, cloudflare_zone_name: "shop.example.com"},
  domain_overrides: {...zones.domain_overrides, cloudflare_zone_name: "shop.example.com"},
  base_domain: "pay.shop.example.com"};
const delegateInitial = model.readServer(delegated);
const delegateDraft = structuredClone(delegateInitial);
delegateDraft.base_domain = "zap.shop.example.com";
assert.equal(model.effective(delegated, delegateDraft).cloudflare_zone_name, "shop.example.com");
assert.equal(model.effective(delegated, delegateDraft).cloudflare_zone_id, "delegated-id");

// An out-of-sync historical automatic zone is not repaired on unrelated saves.
const inconsistent = {...zones, cloudflare: {zone_name: "unrelated.example.net", zone_id: "old-id"},
  effective_domains: {...zones.effective_domains, cloudflare_zone_name: "unrelated.example.net"},
  domain_overrides: {...zones.domain_overrides, cloudflare_zone_name: "unrelated.example.net"}};
const inconsistentInitial = model.readServer(inconsistent);
const unrelated = structuredClone(inconsistentInitial);
unrelated.payment_mode = "privacy";
assert.equal(model.effective(inconsistent, unrelated).cloudflare_zone_name, "unrelated.example.net");
assert.equal(model.effective(inconsistent, unrelated).cloudflare_zone_id, "old-id");
assert.deepEqual(model.payload(inconsistent, inconsistentInitial, unrelated),
  {revision: inconsistent.revision, payment_mode: "privacy"});

// StartOS reproduces the actual legacy fallback shape on a new installation:
// the default LNURL address masks ENV while the effective LNURL domain uses ENV.
const startosFresh = {
  ...fresh, guided_defaults: false, startos_primary_domain: "zap.example.com", startos_domain_prefill: true,
  effective_domains: {bip353_base_domain: "pay.local", lnurl_base_domain: "zap.example.com",
    lnurl_base_url: "https://zap.example.com", nip05_domain: "", cloudflare_zone_name: ""},
  effective_addresses: {public_bolt12_address: "bolt12@pay.local", public_lnurl_address: "lnurl@pay.local"}
};
const startosInitial = model.readServer(startosFresh);
const startosDraft = structuredClone(startosInitial);
assert.deepEqual(model.payload(startosFresh, startosInitial, startosDraft), {revision: fresh.revision});
assert.equal(model.startosSuggestion(startosFresh, startosDraft), "zap.example.com");
model.applyStartosDomain(startosFresh, startosInitial, startosDraft);
assert.equal(startosInitial.base_domain, "");
assert.equal(startosDraft.base_domain, "zap.example.com");
assert.equal(model.startosSuggestion(startosFresh, startosDraft), "");
assert.ok(model.domains.every(key => startosDraft[key].source === "inherited"));
assert.deepEqual(model.issues(startosFresh, startosInitial, startosDraft), {});
assert.equal(model.effective(startosFresh, startosDraft).public_lnurl_address, "lnurl@zap.example.com");
assert.equal(model.effective(startosFresh, startosDraft).nip05_domain, "zap.example.com");
assert.deepEqual(model.payload(startosFresh, startosInitial, startosDraft), {
  revision: fresh.revision, base_domain: "zap.example.com",
  domain_sources: Object.fromEntries(model.domains.map(k => [k, "inherited"])),
  public_bolt12_address: "bolt12@zap.example.com", public_lnurl_address: "lnurl@zap.example.com"
});
const changedHint = {...startosFresh, startos_primary_domain: "next.example.net"};
const rebasedStartos = model.rebase(startosInitial, startosDraft, model.readServer(changedHint));
assert.equal(rebasedStartos.base_domain, "zap.example.com", "A new Primary URL cannot rebind the draft");
model.restoreDomains(startosInitial, startosDraft);
assert.deepEqual(model.payload(startosFresh, startosInitial, startosDraft), {revision: fresh.revision});

// Even when the effective address came directly from ENV, materialize it on save.
const envOnly = {...startosFresh, public_lnurl_address: "",
  effective_addresses: {...startosFresh.effective_addresses, public_lnurl_address: "lnurl@zap.example.com"}};
const envInitial = model.readServer(envOnly), envDraft = structuredClone(envInitial);
model.applyStartosDomain(envOnly, envInitial, envDraft);
assert.equal(model.payload(envOnly, envInitial, envDraft).public_lnurl_address, "lnurl@zap.example.com");

// The adoption action never behaves like blanket adoptAll on existing settings.
const existingStartos = {...legacy, base_domain: "old.example.com",
  startos_primary_domain: "new.example.com", startos_domain_prefill: false,
  domain_sources: {...legacy.domain_sources, nip05_domain: "custom", cloudflare_zone_name: "custom"}};
const existingInitial = model.readServer(existingStartos), existingDraft = structuredClone(existingInitial);
model.applyStartosDomain(existingStartos, existingInitial, existingDraft);
assert.equal(existingDraft.base_domain, "new.example.com");
assert.deepEqual(model.payload(existingStartos, existingInitial, existingDraft),
  {revision: fresh.revision, base_domain: "new.example.com"});
assert.deepEqual({...existingDraft, base_domain: existingInitial.base_domain}, existingInitial);
assert.equal(model.startosSuggestion({...existingStartos, startos_primary_domain: "old.example.com"}, existingDraft), "");
assert.equal(model.startosSuggestion({...existingStartos, startos_primary_domain: null}, existingDraft), "");
const edited = structuredClone(startosInitial);
edited.nip05_domain = {source: "custom", value: "id.example.net"};
model.applyStartosDomain(startosFresh, startosInitial, edited);
assert.deepEqual(edited.nip05_domain, {source: "custom", value: "id.example.net"});

// WP1e.1b: the candidate is not a setting until explicitly adopted.
const sharedServer = {...fresh, shared_domain_supported: true,
  public_wss_url: "wss://separate.example.com/", relay_use_public_address: false};
const sharedInitial = model.readServer(sharedServer);
const sharedDraft = structuredClone(sharedInitial);
sharedDraft.base_domain = "pay.example.com";
assert.equal(model.sharedRelayCandidate(sharedServer, sharedDraft), "wss://pay.example.com/relay/ws");
assert.equal(sharedDraft.public_wss_url, "wss://separate.example.com/");
assert.equal(model.payload(sharedServer, sharedInitial, sharedDraft).shared_domain_enabled, undefined);
assert.equal(model.adoptSharedRelay(sharedServer, sharedDraft), true);
assert.equal(model.payload(sharedServer, sharedInitial, sharedDraft).shared_domain_enabled, true);
assert.equal(model.payload(sharedServer, sharedInitial, sharedDraft).relay_use_public_address, true);
assert.equal(model.payload(sharedServer, sharedInitial, sharedDraft).public_wss_url, "wss://pay.example.com/relay/ws");
const savedShared = structuredClone(sharedDraft);
sharedDraft.base_domain = "other.example.com";
assert.equal(model.sharedRelayCandidate(sharedServer, sharedDraft), "wss://other.example.com/relay/ws");
assert.equal(sharedDraft.public_wss_url, savedShared.public_wss_url);
assert.equal(model.payload(sharedServer, savedShared, sharedDraft).public_wss_url, undefined);
assert.equal(model.sharedRelayCandidate(sharedServer, {...sharedDraft, base_domain:"host.local"}), "");
const modeDraft = structuredClone(sharedInitial);
assert.equal(model.relayMode(modeDraft), "private");
modeDraft.base_domain = "pay.example.com";
assert(model.selectRelayMode(sharedServer, modeDraft, "shared"));
assert.equal(model.relayMode(modeDraft), "shared");
assert(model.selectRelayMode(sharedServer, modeDraft, "private"));
assert.equal(modeDraft.public_wss_url,"wss://pay.example.com/relay/ws");
assert(!modeDraft.shared_domain_enabled && !modeDraft.relay_use_public_address);
assert(model.selectRelayMode(sharedServer,modeDraft,"custom"));
assert.equal(modeDraft.public_wss_url,"");
assert.equal(model.relayMode(modeDraft),"custom");

// WP1e.1d: a fresh browser origin is only a draft suggestion, after backend setup.
const firstDomain = {...fresh, relay_first_setup:true, setup_backend_required:true, shared_domain_supported:true};
const beforeBackend = model.readServer(firstDomain);
const afterBackend = structuredClone(beforeBackend);
assert(!model.applyBrowserDomain(firstDomain, beforeBackend, afterBackend, "https://fresh.example.com/app?setup=1"));
firstDomain.setup_backend_required = false;
assert(model.applyBrowserDomain(firstDomain, beforeBackend, afterBackend, "https://fresh.example.com/app?setup=1"));
assert.equal(afterBackend.base_domain, "fresh.example.com");
assert.equal(model.effective(firstDomain, afterBackend).nip05_domain, "fresh.example.com");
assert(model.adoptSharedRelay(firstDomain, afterBackend));
assert.equal(afterBackend.public_wss_url, "wss://fresh.example.com/relay/ws");
assert.equal(model.normalizeBaseInput("https://Fresh.Example.com/app?setup=1"), "fresh.example.com");
for (const address of ["http://fresh.example.com", "https://127.0.0.1:18051", "https://foo.local", "https://foo.onion", "https://u:p@fresh.example.com"]) {
  const local = structuredClone(beforeBackend);
  assert(!model.applyBrowserDomain(firstDomain, beforeBackend, local, address));
}
assert(!model.applyBrowserDomain({...firstDomain,startos_primary_domain:"start.example.com"}, beforeBackend,
  structuredClone(beforeBackend), "https://fresh.example.com"));
assert(!model.applyBrowserDomain({...firstDomain,relay_first_setup:false}, beforeBackend,
  structuredClone(beforeBackend), "https://fresh.example.com"));

// Runtime and public proof are independent; draft values never inherit proof.
require("../assets/setup-ui.js");
const present = globalThis.Bolt12SetupUi.relayPresentation;
const sharedSaved = {...afterBackend};
const ready = {relay_state:"ready",relay_enabled:true,relay_use_public_address:true,relay_public_verified:true};
assert.equal(present(ready,sharedSaved,sharedSaved).runtime[1],"positive");
assert.equal(present(ready,sharedSaved,sharedSaved).publicStatus[0],"relay.setup_public_verified");
assert.equal(present({...ready,relay_state:"restarting"},sharedSaved,sharedSaved).publicStatus[1],"neutral");
assert.equal(present(ready,sharedSaved,{...sharedSaved,public_wss_url:"wss://other.example.com/relay/ws"}).publicStatus[0],"relay.setup_public_draft");
const failed = present({...ready,relay_public_verified:false},sharedSaved,sharedSaved,{failed:true});
assert.equal(failed.publicStatus[1],"warning");
assert.equal(failed.retry,true);
const privateSaved = {...sharedSaved,shared_domain_enabled:false,relay_use_public_address:false};
assert.equal(present(ready,privateSaved,privateSaved).publicStatus[1],"neutral");
assert.equal(present(ready,privateSaved,privateSaved).retry,false);
assert.equal(present({...ready,relay_state:"unavailable"},sharedSaved,sharedSaved).runtime[1],"warning");

// On opening Setup, exactly one automatic attempt per saved endpoint/revision.
const autoKey = globalThis.Bolt12SetupUi.autoRelayCheckKey;
const autoState = {...ready, authenticated_setup:true, relay_public_verified:false,
  revision:"revision", public_wss_url:"wss://pay.example.com/relay/ws"};
const attempted = new Set();
const firstKey = autoKey(autoState,false,attempted);
assert.ok(firstKey);
attempted.add(firstKey);
assert.equal(autoKey(autoState,false,attempted),null);
assert.ok(autoKey({...autoState,revision:"new revision"},false,attempted));
assert.equal(autoKey({...autoState,relay_public_verified:true},false,new Set()),null);
assert.equal(autoKey({...autoState,relay_use_public_address:false},false,new Set()),null);
assert.equal(autoKey({...autoState,relay_state:"unavailable"},false,new Set()),null);
assert.equal(autoKey(autoState,true,new Set()),null);
