const assert = require("node:assert/strict");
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
assert.ok(model.domains.every(key => migrated[key].source === "inherited"));
assert.deepEqual(model.payload(legacy, previous, migrated).domain_sources,
  Object.fromEntries(model.domains.map(key => [key, "inherited"])));
assert.equal(model.effective(legacy, migrated).public_lnurl_address, "tips@example.com");
assert.equal(migrated.public_lnurl_address.custom, legacy.public_lnurl_address);
assert.equal(model.effective(legacy, migrated).lnurl_base_url, "https://example.com");
assert.equal(model.effective(legacy, migrated).cloudflare_zone_name, "example.com");
migrated.dns_mode = "cloudflare";
migrated.base_domain = "shared.other.example";
assert.equal(model.effective(legacy, migrated).cloudflare_zone_name, "shared.other.example");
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
