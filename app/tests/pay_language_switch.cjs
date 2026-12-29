// Execute the shipped /pay inline scripts and catalogs. Keep setup/config pending
// to exercise language changes without connecting to any backend or wallet.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { tags, scripts } = JSON.parse(fs.readFileSync(0, "utf8"));
const elements = [];
const events = new Map();
const requests = [];
const stored = new Map();
const keyFor = (attr) => attr.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
function element(attrs = {}) {
  const dataset = {};
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith("data-")) dataset[keyFor(key)] = value;
  }
  const el = {
    attrs, dataset, children: [], value: attrs.value || "", textContent: "", innerHTML: "",
    classList: {toggle() {}, contains() { return false; }, add() {}, remove() {}},
    style: {setProperty() {}}, handlers: new Map(),
    addEventListener(type, callback) { this.handlers.set(type, callback); },
    getAttribute(key) { return key.startsWith("data-") ? dataset[keyFor(key)] : attrs[key]; },
    setAttribute(key, value) { attrs[key] = value; },
    replaceChildren(...children) { this.children = children; },
    appendChild(child) { this.children.push(child); },
    querySelector(selector) {
      if (selector === '[data-i18n]' && ['installBtn','androidCompanionBtn','headerNavInstall','headerNavCompanion'].includes(attrs.id)) {
        return this.label ||= element({'data-i18n': attrs.id.toLowerCase().includes('companion') ? 'nav.android_companion' : 'nav.install'});
      }
      return null;
    }, querySelectorAll() { return []; },
    matches() { return false; },
  };
  elements.push(el);
  return el;
}
tags.forEach(element);
const byId = id => elements.find(el => el.attrs.id === id);
const ready = [];
const document = {
  cookie:"", documentElement: element(), readyState: "loading", getElementById: byId,
  querySelector() { return null; },
  querySelectorAll(selector) {
    const attr = selector.match(/^\[(data-[\w-]+)\]$/);
    return attr ? elements.filter(el => Object.hasOwn(el.dataset, keyFor(attr[1]))) : [];
  },
  createElement() { return element(); },
  addEventListener(type, callback) { if (type === "DOMContentLoaded") ready.push(callback); },
};
const tab = vm.createContext({
  document, navigator: {languages: ["de-DE"]}, URLSearchParams, URL, console,
  LightningBackend: {id: "lnd-default"},
  localStorage: {getItem: k => stored.get(k), setItem: (k,v) => stored.set(k,v)},
  setTimeout() { return 1; }, clearTimeout() {}, setInterval() { return 1; }, clearInterval() {},
  requestAnimationFrame() { return 1; }, cancelAnimationFrame() {},
  location: {search: "", origin: "http://localhost", hash: ""},
  MutationObserver: class { observe() {} },
  CustomEvent: class { constructor(type, options) { this.type = type; this.detail = options.detail; }},
  addEventListener(type, callback) {
    if (!events.has(type)) events.set(type, []);
    events.get(type).push(callback);
  },
  dispatchEvent(event) { for (const callback of events.get(event.type) || []) callback(event); },
  fetch(url) { requests.push(url); return new Promise(() => {}); },
});
tab.window = tab;
for (const js of scripts) vm.runInContext(js, tab);
ready[0](); // Apply static translations through the shared DOMContentLoaded listener.
assert.deepEqual(requests, ["/api/setup/config","/api/admin/nip39/connection/status?offer=1"]);
const target = "alice@example.test";
byId("payOfferInput").value = target;
byId("payAmountInput").value = "123";
byId("payerNoteInput").value = "keep <private> & exact";
tab.setCurrentOffer("lno1activefixture");
tab.showErrorDetail("HTTP 503");
const selector = document.querySelectorAll("[data-i18n-language]")[0];
assert.equal(selector.children.length, 5);
for (const code of ["en", "de", "es", "fr", "pl"]) {
  selector.value = code;
  selector.handlers.get("change")();
  assert.equal(document.documentElement.lang, code);
  assert.equal(byId("qrModeBadge").textContent, tab.__t("badge.qr_offer"));
  assert.equal(byId("statusBar").textContent, tab.__t("error.detail", {message: "HTTP 503"}));
  assert.equal(byId("offerPreviewBox").textContent, "lno1activefixture");
  assert.equal(byId("payOfferInput").value, target);
  assert.equal(byId("payAmountInput").value, "123");
  assert.equal(byId("payerNoteInput").value, "keep <private> & exact");
  assert.equal(byId("txHistoryList").children.at(-1).textContent, tab.__t("history.no_transactions"));
  assert.deepEqual(requests, ["/api/setup/config","/api/admin/nip39/connection/status?offer=1"], "Language selection performed a network request");
  const amountError = tab.errorToMessage({detail: 'ERROR (INVALID_AMOUNT): Invalid amount: 21000 is less than offer amount 23000'});
  assert.equal(amountError, tab.__t('payment_error.offer_amount_too_low', {
    amount: tab.formatSats(21), minimum: tab.formatSats(23),
  }));
  assert.ok(!amountError.includes('21000') && !amountError.includes('23000'));
  assert.equal(tab.errorToMessage('Unrelated error 21000'), 'Unrelated error 21000');
}

// Suggestions come from the selected protocol's metadata, not from user input.
const amountInput = byId('payAmountInput');
const fiatUpdates=[];
tab.Bolt12Wallet={renderPayFiatPreview(){fiatUpdates.push([amountInput.value, !!amountInput.disabled]);}};
amountInput.value = '';
tab.suggestPayAmount({kind:'bolt12', minimum_amount_msat:23000, suggested_amount_sat:23});
assert.equal(amountInput.value, '23');
assert.deepEqual(fiatUpdates.at(-1), ['23', false]);
tab.suggestPayAmount({kind:'bolt12', suggested_amount_sat:21});
assert.equal(amountInput.value, '23', 'A preview never overwrites an existing amount');
amountInput.value = '';
tab.suggestPayAmount({kind:'lightning_address', show_bolt12_badge:true, min_sat:21, max_sat:21, suggested_amount_sat:23});
assert.equal(amountInput.value, '', 'Different protocol amounts require user selection');
tab.suggestPayAmount({kind:'lightning_address', show_bolt12_badge:true, min_sat:21, max_sat:21});
assert.equal(amountInput.value, '', 'LNURL fixed amount is not a BOLT12 minimum');
tab.suggestPayAmount({kind:'lnurl', min_sat:21, max_sat:21});
assert.equal(amountInput.value, '21');
amountInput.value = '';
tab.renderLoadedPayPreview({kind:'lightning_address', show_bolt12_badge:true,
  minimum_amount_msat:21000, suggested_amount_sat:21, min_sat:21, max_sat:21});
assert.equal(amountInput.value, '21');
assert.ok(byId('payPreviewMeta').textContent.includes(tab.__t('preview.bolt12_minimum', {amount:tab.formatSats(21)})));
assert.ok(byId('payPreviewMeta').textContent.includes(tab.__t('preview.lnurl_fixed', {amount:tab.formatSats(21)})));
amountInput.value = '123';
byId('payOfferInput').value = 'lnbc1fixture';
tab.updatePayUiForInput();
assert.deepEqual(fiatUpdates.at(-1), ['', true]);
byId('payOfferInput').value = target;
tab.updatePayUiForInput();
assert.deepEqual(fiatUpdates.at(-1), ['', false]);
amountInput.value = '123';
delete tab.Bolt12Wallet;

(async () => {
  const decodeDetails = byId("offerDecodeDetails");
  const decodeInput = byId("decodeInput");
  const activity = byId("txHistorySection");
  const resultSection = byId("paymentResultSection");
  const scanner = byId("scannerModal");
  const scannerClasses = new Set();
  const scans = [];

  scanner.classList.add = name => scannerClasses.add(name);
  scanner.classList.remove = name => scannerClasses.delete(name);
  scanner.classList.contains = name => scannerClasses.has(name);

  decodeInput.scrollIntoView = () => {};

  tab.openScanner = mode => {
    scans.push(mode);
    scanner.classList.add("show");
    tab.updateScannerMode(mode);
  };

  assert.equal(byId("qrActionsDialog"), undefined);
  assert.equal(Object.hasOwn(decodeDetails.attrs, "open"), false);

  await byId("qrActionsBtn").handlers.get("click")();

  assert.deepEqual(scans, ["pay"]);
  assert.equal(scanner.classList.contains("show"), true);
  assert.equal(byId("scannerDecodeBtn").hidden, false);
  assert.equal(byId("scannerTitle").dataset.i18n, "scanner.subtitle.pay");

  byId("scannerDecodeBtn").handlers.get("click")();

  assert.equal(decodeDetails.open, true);
  assert.equal(scanner.classList.contains("show"), true);
  assert.equal(byId("scannerDecodeBtn").hidden, true);
  assert.equal(byId("scannerTitle").dataset.i18n, "scanner.subtitle.decode");
  assert.deepEqual(scans, ["pay"], "Mode change restarted the camera");
  assert.equal(byId("payOfferInput").value, target);

  await byId("qrActionsBtn").handlers.get("click")();
  assert.equal(byId("scannerDecodeBtn").hidden, false);

  await byId("scanToPayBtn").handlers.get("click")();
  await byId("scanToDecodeBtn").handlers.get("click")();

  assert.deepEqual(scans, ["pay", "pay", "pay", "decode"]);

  tab.updateScannerMode("onchain");
  assert.equal(byId("scannerDecodeBtn").hidden, true);
  tab.updateScannerMode("lnurl");
  assert.equal(byId("scannerDecodeBtn").hidden, true);
  tab.updateScannerMode("decode");

  const decodeRequests = [];
  let finishDecode;
  document.cookie = "csrf_token=fixture";
  vm.runInContext(`offerTools = window.Bolt12OfferTools.connect({
    setStatus, readJsonOrThrow, errorToMessage, showErrorDetail, getCookie, copyText,
  });`, tab);
  tab.fetch = (url, options) => {
    assert.equal(url, "/api/decode-offer");
    assert.equal(options.method, "POST");
    assert.equal(options.headers["X-CSRF-Token"], "fixture");
    decodeRequests.push(JSON.parse(options.body).offer);
    return new Promise(resolve => {
      finishDecode = raw_output => resolve({
        ok: true,
        text: async () => JSON.stringify({ raw_output }),
      });
    });
  };

  scanner.classList.add("show");
  tab.applyScanResult("lightning:lno1scanned");
  tab.applyScanResult("lightning:lno1scanned");
  assert.equal(scanner.classList.contains("show"), false);
  assert.equal(decodeInput.value, "lno1scanned");
  assert.deepEqual(decodeRequests, ["lno1scanned"]);
  finishDecode("Scanned offer details");
  await new Promise(setImmediate);
  assert.equal(byId("decodeOutput").value, "Scanned offer details");

  decodeInput.value = "lno1manual";
  assert.deepEqual(decodeRequests, ["lno1scanned"]);
  const manualDecode = byId("decodeBtn").handlers.get("click")({preventDefault() {}});
  assert.deepEqual(decodeRequests, ["lno1scanned", "lno1manual"]);
  finishDecode("Manual offer details");
  await manualDecode;
  assert.equal(byId("decodeOutput").value, "Manual offer details");

  let resultScrolled = false;
  resultSection.scrollIntoView = ({ block }) => {
    assert.equal(block, "start");
    assert.equal(activity.open, true);
    assert.match(byId("paymentResultOutput").value, /Payment sent\n123 sats/);
    resultScrolled = true;
  };
  let historySynced = false;
  tab.syncTxHistory = () => { historySynced = true; };
  tab.renderSuccessOutput("Payment sent", ["123 sats"]);
  assert.equal(resultScrolled, true);
  assert.equal(historySynced, true);
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
