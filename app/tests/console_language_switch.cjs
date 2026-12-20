// The page receives its real scripts in HTML order. Only the browser boundaries,
// QR drawing and fetch are faked. An unresolved request simulates a slow server.
const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const vm = require("node:vm");
const {tags, scripts} = JSON.parse(readFileSync(0, "utf8"));
const requests = [];
const ready = [];
const dataKey = name => name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
function element(attrs = {}) {
  const dataset = {};
  for (const [name, value] of Object.entries(attrs)) {
    if (name.startsWith("data-")) dataset[dataKey(name)] = value;
  }
  return {
    attrs, dataset, value: attrs.value || "", textContent: "", handlers: {}, children: [],
    showModal() { this.open = true; },
    close() { this.open = false; },
    classList: { toggle() {}, remove() {} }, style: {},
    getAttribute(name) {
      return name.startsWith("data-") ? dataset[dataKey(name)] : attrs[name];
    },
    setAttribute(name, value) { attrs[name] = value; },
    addEventListener(event, callback) { this.handlers[event] = callback; },
    replaceChildren(...children) { this.children = children; },
    appendChild(child) { this.children.push(child); },
    querySelectorAll(selector) { return doc.querySelectorAll(selector); },
    querySelector(selector) { return doc.querySelectorAll(selector)[0]; },
    focus() {}, select() {}, setSelectionRange() {}, remove() {},
  };
}
const elements = tags.map(element);
const byId = id => elements.find(el => el.attrs.id === id);
const doc = {
  readyState: "loading", documentElement: {}, createElement: () => element(),
  execCommand() { return false; },
  getElementById: byId,
  querySelector() { return null; },
  querySelectorAll(selector) {
    const match = selector.match(/^\[([\w-]+)(?:="([^"]*)")?\]$/);
    return match ? elements.filter(el => {
      const value = match[1].startsWith("data-") ? el.dataset[dataKey(match[1])] : el.attrs[match[1]];
      return match[2] === undefined ? value !== undefined : value === match[2];
    }) : [];
  },
  addEventListener(event, fn) { if (event === "DOMContentLoaded") ready.push(fn); },
};
const store = new Map();
const windowEvents = {};
const clipboard = [];
const tab = vm.createContext({
  document: doc, navigator: {languages: ["de-DE"], clipboard: {
    async writeText(value) { clipboard.push(value); },
  }}, URLSearchParams, isSecureContext: true,
  location: {search: "", origin: "http://localhost"}, console,
  addEventListener(name, callback) { (windowEvents[name] ||= []).push(callback); },
  dispatchEvent(event) { for (const callback of windowEvents[event.type] || []) callback(event); },
  CustomEvent: class { constructor(type) { this.type = type; } },
  localStorage: {getItem: k => store.get(k), setItem: (k, v) => store.set(k, v)},
  fetch(url, options) { requests.push({url, options}); return new Promise(() => {}); },
  setTimeout: () => 1, clearTimeout() {},
});
tab.window = tab;
for (const code of scripts) vm.runInContext(code, tab);
for (const fn of ready) fn();

assert.deepEqual(requests.map(r => r.url), ["/api/setup/status"]);
const selects = doc.querySelectorAll("[data-i18n-language]");
assert.equal(selects.length, 2);
assert.equal(selects[0].children.length, 5);
const address = "merchant@example.test";
const offer = "lno1fixture";
byId("setupBolt12Address").value = address;
byId("setupBip353Domain").value = 'example.test';
byId("setupPassword").value = "editing in progress";
byId("zapActivationPubkey").value = "npub1fixture";
byId("zapActivationRelayInput").value = "wss://draft.example";
tab.renderQrForValue(offer, "offer");
tab.setStatus("alias.created", "ok", true, {name: "<example>"});
byId("verifyAliasDnsBtn").handlers.click(); // Button remains disabled while the request is pending.
const pending = requests.length;
assert.equal(pending, 2);
for (const [code, label] of Object.entries({
  en: "Save setup", de: "Setup speichern", es: "Guardar configuración",
  fr: "Enregistrer la configuration", pl: "Zapisz konfigurację",
})) {
  selects[0].value = code;
  selects[0].handlers.change();
  assert.equal(byId("saveSetupBtn").textContent, label);
  assert.equal(byId("managerPrivacySettings").textContent, tab.__t("manager.privacy_settings"));
  const modeTitle = doc.querySelectorAll('[data-i18n="setup.paymentModeTitle"]');
  assert.equal(modeTitle.length, 1);
  assert.equal(modeTitle[0].textContent, tab.__t("setup.paymentModeTitle"));
  assert.equal(selects[1].value, code);
  assert.equal(doc.documentElement.lang, code);
  assert.equal(byId("addressBox").getAttribute("title"), tab.__t("manager.click_to_copy"));
  assert.equal(byId("fallbackAddressBox").getAttribute("title"), tab.__t("manager.click_to_copy"));
  assert.equal(byId("qrModeBadge").textContent, tab.__t("qr.offer"));
  assert.equal(byId("qrValueText").textContent, offer);
    assert.equal(byId("managerQrImage").src, "/api/qr/" + offer);
  assert.equal(byId("verifyAliasDnsBtn").disabled, true);
  assert.equal(byId("verifyAliasDnsBtn").textContent, tab.__t("bip353.verify.checking"));
  assert.equal(byId("statusBar").textContent, tab.__t("alias.created", {name: "<example>"}));
  assert.equal(byId("setupBolt12Address").value, address);
  assert.equal(byId("setupBip353Domain").value, 'example.test');
  assert.equal(byId("setupPassword").value, "editing in progress");
  const automaticZoneLabels = doc.querySelectorAll('[data-i18n="setup.cloudflare.automatic_zone"]');
  assert.equal(automaticZoneLabels.length, 2);
  for (const option of automaticZoneLabels) {
    assert.equal(option.textContent, tab.__t("setup.cloudflare.automatic_zone"));
    assert.notEqual(option.textContent, "setup.cloudflare.automatic_zone");
  }
  assert.equal(byId("setupZoneChangeHint").textContent, tab.__t("setup.cloudflare.zone_change"));
  assert.equal(byId("setupZoneChangeImpact").textContent, tab.__t("setup.cloudflare.zone_change"));
  assert.notEqual(tab.__t("setup.cloudflare.save_domains_first"), "setup.cloudflare.save_domains_first");
  assert.equal(byId("zapActivationPubkey").value, "npub1fixture");
  assert.equal(byId("zapActivationRelayInput").value, "wss://draft.example");
  assert.equal(byId("zapActivationIdentitySettings").textContent, tab.__t("zap.activation.identity_settings"));
  assert.equal(byId("zapActivationEnable").textContent, tab.__t("zap.activation.save"));
  assert.equal(byId("zapActivationRemove").textContent, tab.__t("zap.activation.remove"));
  assert.equal(byId("zapActivationRemoveApply").textContent, tab.__t("zap.activation.remove"));
  assert.equal(byId("zapActivationRemoveCancel").textContent, tab.__t("zap.activation.remove_cancel"));
  assert.equal(byId("zapActivationRemoveTitle").textContent, tab.__t("zap.activation.remove_title"));
  assert.ok(tab.__t("zap.activation.remove_shared") !== "zap.activation.remove_shared");
  assert.ok(!tab.__t("zap.activation.remove_shared").includes("{count}"));
  for (const key of ["zap.activation.nip05_disabled", "zap.activation.nip05_draft",
    "setup.domains.nip05_enabled_alias", "setup.domains.nip05_disabled_alias"]) {
    assert.notEqual(tab.__t(key), key);
  }
}

const nestedDetail = tab.Bolt12I18n.ref("error.response_not_json", {status: 404});
tab.setStatus("error.initialize_detail", "error", true, {detail: nestedDetail});
for (const code of ["en", "de", "es", "fr", "pl"]) {
  selects[0].value = code;
  selects[0].handlers.change();
  assert.equal(
    byId("statusBar").textContent,
    tab.__t("error.initialize_detail", {detail: nestedDetail}),
  );
}
assert.equal(requests.length, pending, "Switching language must never issue an API request");
assert.equal(byId("managerQrImage").src, "/api/qr/" + offer);
byId("qrBox").handlers.click();
assert.equal(byId("managerQrDialog").open, true);
assert.equal(byId("managerQrLargeImage").src, "/api/qr/" + offer);
byId("managerQrCloseBtn").handlers.click();
assert.equal(byId("managerQrDialog").open, false);

const lnurlAddress = "tip@fallback.example.test";
tab.showAliasAddressQr("tip", lnurlAddress);
assert.equal(tab.getActiveQrValue(), lnurlAddress);
assert.equal(byId("qrModeBadge").textContent, tab.__t("list.lightning_qr"));
assert.equal(byId("qrValueText").dataset.paymentType, "payment_address");
const bip353Address = "tip@example.test";
tab.showAliasAddressQr("tip", bip353Address, "bip353_address");
assert.equal(tab.getActiveQrValue(), bip353Address);
assert.equal(byId("qrModeBadge").textContent, tab.__t("list.bip353_qr"));
assert.equal(byId("managerQrLargeImage").src, "/api/qr/" + encodeURIComponent(bip353Address));

(async () => {
  // An unrelated async update can change the preview while the dialog is open.
  tab.renderQrForValue("lno1later", "offer");
  await byId("managerQrCopyImage").handlers.click();
  assert.deepEqual(clipboard, [bip353Address]);
  assert.equal(byId("managerQrStatus").className, "statusBar show ok");
  assert.equal(byId("managerQrStatus").textContent, tab.__t("toast.copied_address", {address: bip353Address}));
  tab.navigator.clipboard.writeText = async () => { throw new Error("Permission denied"); };
  await byId("managerQrCopyBtn").handlers.click();
  assert.equal(byId("managerQrStatus").className, "statusBar show error");
  assert.equal(byId("managerQrStatus").textContent, tab.__t("toast.copy_failed"));
})().catch(error => { console.error(error); process.exitCode = 1; });
