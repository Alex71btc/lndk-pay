// Test the real NIP-39 controller in a small DOM/HTTP harness; no real claims.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../assets/shared-tools.js"), "utf8");
const start = source.indexOf("    const nip39 = (() => {");
const end = source.indexOf("    async function loadIdentityConfig", start);
assert(start > 0 && end > start);

class Element {
  constructor(tag = "") {
    this.tag = tag; this.children = []; this.handlers = {}; this.dataset = {}; this.style = {};
    this.value = ""; this.hidden = false; this.disabled = false; this.textContent = "";
  }
  set innerHTML(_) { throw Error("untrusted data must not be HTML"); }
  addEventListener(type, fn) { this.handlers[type] = fn; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  querySelectorAll(tag) { return this.children.flatMap(child =>
    [...(child.tag === tag ? [child] : []), ...child.querySelectorAll(tag)]); }
  focus() {}
  async fire(type = "click") { return this.handlers[type]?.(); }
}
const elements = new Map();
const el = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
const document = {getElementById: el, createElement: tag => new Element(tag)};
const alias = el("identityAliasInput"); alias.value = "shared";
el("nip39Platform").value = "github";
const t = (key, values) => key + (values ? " " + JSON.stringify(values) : "");
const setUiText = (element, key, values) => { element.dataset.i18n = key; element.textContent = t(key, values); };
let allow = true, confirmation = "", copied = "", responses = [], calls = [], pending;
globalThis.Bolt12NostrPublication = {confirmAction: async text => { confirmation = text; return allow; }, signerDiagnostic: () => ""};
const getCookie = () => "synthetic-csrf";
const copyText = value => { copied = value; };
const fetch = async (url, options) => {
  calls.push({url, options, body: JSON.parse(options.body)});
  assert.equal(options.credentials, "same-origin");
  assert.equal(options.cache, "no-store");
  assert.equal(options.headers["X-CSRF-Token"], "synthetic-csrf");
  if (pending) return await pending;
  assert(responses.length, "unexpected fetch");
  const [ok, data] = responses.shift();
  return {ok, json: async () => data};
};
const controller = new Function("document", "identityAliasInput", "identityPubkeyInput", "identityRelaysInput",
  "t", "setUiText", "getCookie", "copyText", "fetch",
  source.slice(start, end) + "\nreturn nip39;"
)(document, alias, el("identityPubkeyInput"), el("identityRelaysInput"),
  t, setUiText, getCookie, copyText, fetch);
const unknown = ["i", "future:<img src=x onerror=alert(1)>", "<script>bad</script>"];
const known = ["i", "github:alice", "abcdef"];
const snapshot = {
  source: "alice", alias: "shared", npub: "npub1synthetic", revision: "fixture",
  relays: ["wss://one.invalid"], state: "ready", has_event: true, copy_legacy: false, can_sign: true, can_edit:true, can_remove:true, full_read:true,
  claims: [{index: 0, tag: unknown, editable: false}, {index: 1, tag: known, editable: true}],
  legacy: [["i", "twitter:alice", "123"]],
};
const drop = () => { calls = []; responses = []; };
const load = async (data = snapshot) => { responses.push([true, data]); await el("nip39Load").fire(); };
const fields = () => { el("nip39Platform").value = "github"; el("nip39Identity").value = "bob"; el("nip39Proof").value = "1234"; };
(async () => {
  assert.equal(calls.length, 0, "no automatic reads or publishing");
  await load();
  assert.equal(calls[0].body.alias, "shared");
  assert.equal(el("nip39Editor").hidden, false);
  assert(el("nip39Profile").textContent.includes("npub1synthetic"));
  assert.equal(el("nip39Claims").children[0].querySelectorAll("button").length, 0);
  assert(el("nip39Claims").children[0].children[1].children[1].textContent.includes("<img"));
  assert.equal(el("nip39Claims").children[0].children[0].textContent, "nip39.other_claim");
  assert(!el("nip39Legacy").hidden);
  await el("nip39Copy").fire();
  assert.equal(copied, "Verifying that I control the following Nostr public key: npub1synthetic");

  drop(); fields(); allow = false;
  await el("nip39Publish").fire();
  assert.equal(calls.length, 0, "cancel prevents all writes");
  assert.equal(el("nip39Identity").value, "bob");
  assert(confirmation.includes("npub1synthetic") && confirmation.includes("wss://one.invalid"));
  allow = true;
  responses.push([true, {status:"published", accepted:1, total:1}], [true,snapshot]);
  await el("nip39Publish").fire();
  assert.deepEqual(calls.map(call => call.url), ["/api/admin/nip39/publish", "/api/admin/nip39/read"]);
  assert.deepEqual(calls[0].body, {alias:"shared", revision:"fixture", action:"add",
    confirmed:true, platform:"github", identity:"bob", proof:"1234"});
  assert(el("nip39Result").textContent.startsWith("nip39.published"));

  drop();
  const buttons = el("nip39Claims").children[1].querySelectorAll("button");
  await buttons[0].fire();
  assert.equal(el("nip39Identity").value,"alice");
  assert.equal(el("nip39Proof").value,"abcdef");
  el("nip39Proof").value = "abc123";
  responses.push([true,{status:"unconfirmed", accepted:0, total:1}]);
  await el("nip39Publish").fire();
  assert.equal(calls.length,1,"partial acknowledgement is not retried");
  assert.equal(calls[0].body.action,"edit");
  assert.equal(calls[0].body.index,1);
  assert(el("nip39View").hidden);
  assert(el("nip39Result").textContent.startsWith("nip39.unconfirmed"));

  await load();
  drop();
  const remove = el("nip39Claims").children[1].querySelectorAll("button")[1];
  responses.push([false,{detail:{code:"nip39.stale"}}]);
  await remove.fire();
  assert.equal(calls[0].body.action,"remove");
  assert.equal(calls[0].body.index,1);
  assert.equal(calls[0].body.proof,undefined);
  assert(el("nip39View").hidden);
  assert(el("nip39Result").textContent.startsWith("nip39.stale"));

  await load({...snapshot, claims: [{index: 0, tag: ["i", "nip05:example.com", "alice", "extra"], editable: true, nip05: true}]});
  assert.equal(el("nip39Claims").children[0].children[0].textContent, "alice@example.com");
  assert.equal(el("nip39Claims").querySelectorAll("button").length, 1, "NIP-05 claim can only be removed here");
  drop();
  responses.push([true,{status:"unconfirmed", accepted:0, total:1}]);
  await el("nip39Claims").querySelectorAll("button")[0].fire();
  assert.equal(calls[0].body.action,"remove");
  assert(confirmation.includes("alice@example.com"));

  await load({...snapshot, can_edit:false, can_remove:true, full_read:false});
  assert.equal(el("nip39Claims").querySelectorAll("button").length,1);
  drop();
  responses.push([true,{status:"published",accepted:1,total:1}], [true,snapshot]);
  await el("nip39Claims").querySelectorAll("button")[0].fire();
  assert.equal(calls[0].body.action,"remove");
  assert(el("nip39Result").textContent.startsWith("nip39.address_removed"));
  await load({...snapshot, can_edit:false, can_remove:false, full_read:false});
  assert.equal(el("nip39Claims").querySelectorAll("button").length,0);
  await load({...snapshot, can_sign:false});
  assert(el("nip39Editor").hidden);
  assert.equal(el("nip39Claims").querySelectorAll("button").length,0);
  await load({...snapshot, state:"conflict"});
  assert(el("nip39Editor").hidden);
  assert.equal(el("nip39Claims").querySelectorAll("button").length,0);

  await load();
  drop(); fields();
  let resolve;
  pending = new Promise(r => { resolve = r; });
  const underway = el("nip39Publish").fire();
  await el("nip39Publish").fire();
  assert.equal(calls.length,1,"double-click must not duplicate publication");
  alias.value = "other";
  await alias.fire("input");
  resolve({ok:true,json:async()=>({status:"published",accepted:1,total:1})});
  pending = null;
  await underway;
  assert(el("nip39View").hidden,"a late response cannot restore old profile");
  assert.equal(calls.length,1,"no reload of previous identity");
  controller.invalidate();
  assert.equal(el("nip39ProofText").value,"");
  console.log("NIP-39 UI: 8 scenario groups passed (load, cancel, add, edit, remove, read-only, double-click/stale response).");
})().catch(error=>{console.error(error);process.exitCode=1;});
