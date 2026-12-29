// Execute the actual address-publication controller with synthetic HTTP and DOM.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const root = path.join(__dirname, "..");
const code = fs.readFileSync(path.join(root, "assets/nostr-publication.js"), "utf8");
const html = fs.readFileSync(path.join(root, "frontend/public/index.html"), "utf8");
class Element {
  constructor() {
    this.dataset = {}; this.children = []; this.handlers = {};
    this.classList = {add() {}};
    this.style = {setProperty(name,value) { this[name] = value; }};
    this.hidden = false; this.disabled = false; this.open = false; this.textContent = ""; this.value = "";
  }
  set innerHTML(_) { throw Error("untrusted data must not be HTML"); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(type, fn) { this.handlers[type] = fn; }
  focus() { this.focused = true; }
  showModal() {
    this.open = true;
    if (this === get("nip39ConfirmDialog") && autoConfirm)
      queueMicrotask(() => get(allow ? "nip39ConfirmAccept" : "nip39ConfirmCancel").onclick());
  }
  close() { this.open = false; this.handlers.close?.(); this.onclose?.(); }
  async fire(type = "click", arg) { return this.handlers[type]?.(arg); }
}
const elements = new Map();
const get = id => {
  assert(html.includes('id="' + id + '"'), "missing dialog DOM " + id);
  if (!elements.has(id)) elements.set(id, new Element());
  return elements.get(id);
};
const el = suffix => get("nostrPublish" + suffix);
const document = {getElementById: get, createElement: () => new Element()};
let responses = [], calls = [], allow = true, pending = null, autoConfirm = true, reduced = false;
const fetch = async (url, opts) => {
  assert.equal(opts.credentials, "same-origin");
  assert.equal(opts.cache, "no-store");
  assert.equal(opts.headers["X-CSRF-Token"], "test-csrf");
  calls.push({url, body: JSON.parse(opts.body)});
  if (pending) return pending;
  assert(responses.length, "unexpected fetch");
  const [ok, data] = responses.shift();
  return {ok, json: async () => data};
};
const window = {__t:key=>key,location:{protocol:"https:"},matchMedia: () => ({matches:reduced}), confirm: () => {throw Error("native confirmation");}};
const controller = new Function("document","window","fetch",code + "\nreturn Bolt12NostrPublication;")(document,window,fetch)
  .connect({getCookie:()=>"test-csrf",t:(key, params)=>key+JSON.stringify(params)});
const alice = new Element(), bob = new Element();
const ADDRESS = "alice@pay.example.com", BOB = "bob@pay.example.com";
const base = {
  address: ADDRESS, nip05_address:"alice@profile.example.net", source:"alice", npub:"npub1fixture",
  address_tag:["i","nip05:profile.example.net","alice"], claim_count:0, state:"ready",
  proof_status:"verified", has_event:true, pubkey:"synthetic-pubkey", can_sign:true, can_edit:true, can_remove:true, full_read:true, revision:"fixture", event_copies:0, relays:["wss://a.example","wss://b.example"],
  relay_results:[{status:"relay_ok"},{status:"relay_ok"}]
};
function pause() { return new Promise(resolve=>setImmediate(resolve)); }
const open = async (data=base,button=alice) => {responses.push([true,data]);button.onclick();await pause();};
const close = async () => {await el("Close").fire();};
const clear = ()=>{calls=[];responses=[];};
(async()=>{
  const dot={dataset:{},setAttribute(){}}; controller.bind(alice,ADDRESS,{querySelector:()=>dot}); controller.bind(bob,BOB);
  assert.equal(calls.length,0,"no network on page load");
  assert(!el("Dialog").open);
  assert(html.includes("nostrPublication.bind(publishButton, standardLnurlAddress, document.getElementById"));
  assert(html.includes("nostrPublication.bind(publishButton, lightningAddress, identityStates)"));
  assert(html.includes("prefers-reduced-motion:reduce"));
  await open();
  assert.equal(calls.length,1); assert.equal(calls[0].body.address,ADDRESS);
  assert.equal(el("Address").textContent,ADDRESS);
  assert.equal(el("Nip05").textContent,"alice@profile.example.net");
  assert.equal(el("Npub").textContent,base.npub);
  assert(!el("Confirm").hidden);
  assert(el("Celebration").hidden);
  await close(); assert(!el("Dialog").open); assert(alice.focused);
  assert.equal(calls.length,1,"not now does not publish");
  clear(); await open();
  let resolve;
  pending = new Promise(r=>{resolve=r;});
  const sending = el("Confirm").fire();
  await el("Confirm").fire();
  assert.equal(calls.length,2,"one publication despite double click");
  assert.deepEqual(calls[1].body,{address:ADDRESS,revision:"fixture",action:"add",confirmed:true});
  assert(el("Celebration").hidden,"not yet acknowledged");
  let prevented=false;
  await el("Dialog").fire("cancel",{preventDefault(){prevented=true;}});
  assert(prevented); await close(); assert(el("Dialog").open);
  resolve({ok:true,json:async()=>({status:"published",accepted:2,total:2})}); pending=null;
  await sending;
  assert(!el("Celebration").hidden); assert.equal(el("Particles").children.length,84);
  assert.equal(new Set(el("Particles").children.map(p=>p.style["--color"])).size,6);
  assert.equal(new Set(el("Particles").children.map(p=>p.style["--x"])).size,84);
  assert.equal(new Set(el("Particles").children.map(p=>p.dataset.shape)).size,3);
  assert(alice.textContent.startsWith("nip39.address_manage"));
  assert.equal(dot.dataset.tone,"positive");
  await close(); assert(el("Celebration").hidden);

  clear(); await open({...base,claim_count:1,event_copies:2});
  assert(el("Confirm").hidden); assert(!el("Remove").hidden); assert(el("Celebration").hidden);
  allow=false; await el("Remove").fire(); assert.equal(calls.length,1);
  allow=true; responses.push([true,{status:"published",accepted:2,total:2}]); await el("Remove").fire();
  assert.equal(calls[1].body.action,"remove"); assert(el("Celebration").hidden);
  assert(alice.textContent.startsWith("nip39.address_action")); await close();

  for (const data of [{...base,proof_status:"invalid_proof"},{...base,can_sign:false},
      {...base,state:"incomplete",relay_results:[{status:"relay_ok"},{status:"relay_eose"}]},
      {...base,state:"conflict"},{...base,claim_count:2,event_copies:2}]) {
    clear(); await open(data); assert(el("Confirm").hidden);
    await el("Confirm").fire(); assert.equal(calls.length,1); assert(el("Celebration").hidden); await close();
  }
  clear(); await open();
  responses.push([true,{status:"published",accepted:1,total:2,
    relay_results:[{status:"relay_ack"},{status:"relay_no_ack"}]}]);
  await el("Confirm").fire();
  assert(!el("Celebration").hidden); assert(el("Status").textContent.startsWith("nip39.address_success_partial"));
  assert(el("RelayResults").children[0].children[1].textContent.startsWith("nip39.relay_ack"));
  assert(el("RelayResults").children[1].children[1].textContent.startsWith("nip39.relay_no_ack"));
  assert(!el("Retry").hidden); await el("Confirm").fire(); assert.equal(calls.length,2);
  responses.push([true,{...base,claim_count:1,event_copies:1}]); await el("Retry").fire();
  assert(el("Confirm").hidden); assert(el("ClaimStatus").textContent.startsWith("nip39.address_some")); await close();

  clear(); await open();
  responses.push([false,{detail:{code:"nip39.stale"}}]); await el("Confirm").fire();
  assert(el("Celebration").hidden); assert(el("Status").textContent.startsWith("nip39.stale"));
  assert(!el("Retry").hidden); await close();

  clear();
  pending = new Promise(r=>{resolve=r;}); alice.onclick(); await pause(); await close();
  pending=null;
  await open({...base,address:BOB,nip05_address:"bob@profile.example.net",revision:"bob-revision"},bob);
  resolve({ok:true,json:async()=>base}); await pause();
  assert.equal(el("Address").textContent,BOB);
  assert.equal(el("Nip05").textContent,"bob@profile.example.net");
  assert(el("Celebration").hidden); await close();
  clear(); await open({...base,alias:"alice",partial_first:true,full_read:false,can_edit:false});
  allow=false; await el("Confirm").fire(); assert.equal(calls.length,1,"explicit partial first consent");
  allow=true;
  responses.push([true,{status:"unconfirmed",accepted:0,total:2}]); await el("Confirm").fire();
  assert.equal(dot.dataset.tone,"neutral");
  assert.equal(calls[1].body.partial_confirmed,true);
  assert(el("Celebration").hidden); await close();
  clear(); await open({...base,alias:"alice"});
  el("RelayInput").value="wss://c.example\nwss://d.example";
  responses.push([true,{relays:["wss://c.example","wss://d.example"]}],
    [true,{...base,relays:["wss://c.example","wss://d.example"]}]);
  await el("RelaySave").fire();
  assert.equal(calls[1].url,"/api/admin/nip39/relays");
  assert.deepEqual(calls[1].body.relays,["wss://c.example","wss://d.example"]);
  assert.equal(calls[2].url,"/api/admin/nip39/address/read");
  assert(el("Celebration").hidden); await close();
  clear(); await open({...base,claim_count:1,event_copies:2,can_edit:false,can_remove:true,full_read:false});
  assert(!el("Remove").hidden);
  autoConfirm=false;
  const waiting=el("Remove").fire();
  await pause(); assert(get("nip39ConfirmDialog").open);
  await el("Remove").fire(); assert.equal(calls.length,1);
  get("nip39ConfirmDialog").oncancel({preventDefault(){}});
  await waiting; assert.equal(calls.length,1);
  autoConfirm=true;
  responses.push([true,{status:"published",accepted:1,total:2}]); await el("Remove").fire();
  assert(el("Status").textContent.startsWith("nip39.removed_partial"));
  assert.equal(dot.dataset.tone,"neutral");
  assert(el("Celebration").hidden); await close();
  clear(); await open({...base,claim_count:1,event_copies:1,can_edit:false,can_remove:false,full_read:false});
  assert(el("Remove").hidden); assert(el("Status").textContent.startsWith("nip39.remove_unconfirmed"));
  await close();
  clear(); reduced=true; await open();
  responses.push([true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire(); assert(!el("Celebration").hidden); assert.equal(el("Particles").children.length,0);
  await close();
  reduced=false; clear();
  const unsigned={pubkey:base.pubkey,kind:10011,created_at:123,tags:[],content:""};
  let signedRequests=0;
  window.nostr={getPublicKey:async()=>base.pubkey,signEvent:async event=>{
    signedRequests++; assert.deepEqual(event,unsigned); return {...event,id:"synthetic"};
  }};
  await open({...base,can_sign:false});
  assert(!el("SignerChoices").hidden);
  await el("SignerConnect").fire();
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],
    [true,{status:"published",accepted:1,total:2}]);
  await el("Confirm").fire();
  assert.equal(signedRequests,1);
  assert.deepEqual(calls.map(c=>c.url),["/api/admin/nip39/address/read","/api/admin/nip39/address/prepare","/api/admin/nip39/address/complete"]);
  assert.equal(calls[2].body.method,"browser");
  assert(!el("Celebration").hidden);
  await close();

  clear(); await open({...base,can_sign:false});
  window.nostr.getPublicKey=async()=>"wrong";
  await el("SignerConnect").fire(); await el("Confirm").fire();
  assert.equal(calls.length,1); assert(el("Status").textContent.startsWith("nip39.signer_mismatch"));
  assert(el("Celebration").hidden); await close();

  clear(); await open({...base,can_sign:false});
  window.nostr.getPublicKey=async()=>base.pubkey;
  window.nostr.signEvent=async()=>{throw Error("declined");};
  await el("SignerConnect").fire();
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}]);
  await el("Confirm").fire();
  assert.equal(calls.length,2); assert(el("Celebration").hidden);
  assert(el("Status").textContent.startsWith("nip39.signer_declined"));
  await close();

  clear(); delete window.nostr; await open({...base,can_sign:false});
  await el("SignerConnect").fire();
  el("SignerBunker").value="bunker://synthetic";
  await el("SignerBunker").fire("input");
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],
    [true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.equal(calls[2].body.method,"bunker");
  assert.equal(el("SignerBunker").value,"");
  await close();
  clear(); await open({...base,can_sign:false});
  await el("SignerUseKey").fire();
  el("SignerNsec").value="nsec1synthetic";
  await el("SignerNsec").fire("input");
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],
    [true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.equal(calls[2].body.method,"nsec");
  assert.equal(el("SignerNsec").value,"");
  await close();

  clear(); window.location.protocol="http:"; await open({...base,can_sign:false});
  await el("SignerUseKey").fire();
  assert(el("SignerNsec").disabled);
  await el("Confirm").fire(); assert.equal(calls.length,1);
  await close(); window.location.protocol="https:";
  // Full new-address browser onboarding: preview -> explicit local save ->
  // public verification -> publication. No navigation or secret store write.
  const onboardBase = {state:"onboarding",address:ADDRESS,nip05_address:base.nip05_address,
    pubkey:"",source:"alice",can_sign:false,revision:"onboard-rev",choices:{},relays:base.relays};
  const proposal = {status:"onboard_preview",token:"onboard-token",npub:base.npub,pubkey:base.pubkey,nip05_address:base.nip05_address};
  const saved = {status:"identity_saved",pubkey:base.pubkey,connection:""};
  clear(); window.nostr={getPublicKey:async()=>base.pubkey,signEvent:async event=>({...event,id:"synthetic"})};
  await open(onboardBase);
  assert(!el("SignerChoices").hidden && el("Confirm").hidden);
  await el("SignerConnect").fire();
  responses.push([true,proposal],[true,saved],[true,{...base,can_sign:false}]);
  await el("Confirm").fire();
  assert.deepEqual(calls.map(c=>c.url.split("/").pop()),["read","onboard-preview","onboard-confirm","read"]);
  assert.equal(calls[1].body.pubkey,base.pubkey);
  assert.equal(calls[2].body.confirmed,true);
  assert(!el("Confirm").hidden && !el("Confirm").disabled);
  assert(el("Celebration").hidden,"local identity setup is not publication");
  responses.push([true,{status:"prepared",token:"event-plan",event:unsigned}],[true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.equal(calls[5].body.method,"browser");
  assert(!el("Celebration").hidden);
  await close();

  // Existing local signer remains convenient, but does not hide other methods.
  clear(); await open(base);
  assert(!el("SignerOther").hidden);
  await el("SignerOther").fire();
  await el("SignerConnect").fire();
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],[true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.equal(calls[2].body.method,"browser");
  await close();

  // Amber link is submitted only during preview, not again during publication.
  clear(); delete window.nostr; await open(onboardBase);
  await el("SignerConnect").fire();
  el("SignerBunker").value="bunker://synthetic-one-use";
  await el("SignerBunker").fire("input");
  responses.push([true,proposal],[true,{...saved,connection:"connected-token"}],[true,{...base,can_sign:false}]);
  await el("Confirm").fire();
  assert.equal(calls[1].body.bunker,"bunker://synthetic-one-use");
  assert.equal(el("SignerBunker").value,"");
  assert(!el("Confirm").disabled);
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],[true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.deepEqual(calls[5].body,{token:"plan",method:"connected",connection:"connected-token"});
  assert(!el("Celebration").hidden);
  await close();

  // Existing identity selection is in the same modal.
  clear(); await open({...onboardBase,choices:{alice:{npub:base.npub}}});
  await el("SignerExisting").fire();
  el("SignerExistingSelect").value="alice";
  await el("SignerExistingSelect").fire("change");
  responses.push([true,proposal],[true,saved],[true,base]);
  await el("Confirm").fire();
  assert.equal(calls[1].body.identity_alias,"alice");
  assert.equal(calls[1].body.method,"existing");
  assert(!el("Confirm").hidden);
  await close();

  // Cancel before commit, including a one-use remote capability.
  clear(); await open(onboardBase);
  await el("SignerUseKey").fire();
  el("SignerNsec").value="nsec1synthetic";
  await el("SignerNsec").fire("input");
  allow=false;
  responses.push([true,proposal],[true,{status:"cancelled"}]);
  await el("Confirm").fire();
  assert.deepEqual(calls.map(c=>c.url.split("/").pop()),["read","onboard-preview","onboard-cancel"]);
  assert.equal(el("SignerNsec").value,"");
  assert(el("Celebration").hidden);
  allow=true; await close();

  // Local setup may be saved but a failed public read must not enable Publish.
  clear(); await open({...onboardBase,pubkey:base.pubkey,can_sign:true});
  responses.push([true,proposal],[true,saved],[true,{...base,proof_status:"proof_unavailable"}]);
  await el("Confirm").fire();
  assert(el("Confirm").hidden);
  assert(el("Status").textContent.startsWith("nip39.onboard_saved_verify"));
  assert(!el("Retry").hidden && el("Celebration").hidden);
  await close();
  // If the confirmation reply is lost, the browser must not assume a
  // rollback or send another write. Require a new read of the actual state.
  clear(); await open({...onboardBase,pubkey:base.pubkey,can_sign:true});
  responses.push([true,proposal],[false,{}],[true,{status:"cancelled"}]);
  await el("Confirm").fire();
  assert(el("Status").textContent.startsWith("nip39.onboard_result_unknown"));
  assert(el("Confirm").hidden && !el("Retry").hidden && el("Celebration").hidden);
  await el("Confirm").fire();
  assert.equal(calls.filter(c=>c.url.endsWith("/onboard-confirm")).length,1);
  responses.push([true,base]);
  await el("Retry").fire();
  assert(!el("Confirm").hidden);
  await close();

  // A confirmed save followed by a failed read is not a failed save.
  clear(); await open({...onboardBase,pubkey:base.pubkey,can_sign:true});
  responses.push([true,proposal],[true,saved],[false,{}]);
  await el("Confirm").fire();
  assert(el("Status").textContent.startsWith("nip39.onboard_saved_verify"));
  assert(el("Confirm").hidden && !el("Retry").hidden && el("Celebration").hidden);
  await close();
  // The actual publication controller offers the central identity directly
  // on a fresh alias, and reuses it on a second action without reconnecting.
  let linked={id:"central-token",pubkey:base.pubkey,npub:base.npub,method:"qr"};
  let listener, opened=0;
  const central={get:()=>linked,open:()=>opened++,subscribe:fn=>listener=fn};
  const second = new Function("document","window","fetch",code + "\nreturn Bolt12NostrPublication;")(document,window,fetch)
    .connect({getCookie:()=>"test-csrf",connection:central,t:(key, params)=>key+JSON.stringify(params)});
  const newButton=new Element();
  second.bind(newButton,ADDRESS);
  clear(); await open(onboardBase,newButton);
  assert(!el("SignerSession").hidden && el("SignerSession").dataset.selected==="true");
  responses.push([true,proposal],[true,saved],[true,{...base,can_sign:false}]);
  await el("Confirm").fire();
  assert.equal(calls[1].body.method,"session");
  assert.equal(calls[1].body.connection,linked.id);
  responses.push([true,{status:"prepared",token:"plan",event:unsigned}],[true,{status:"published",accepted:2,total:2}]);
  await el("Confirm").fire();
  assert.deepEqual(calls.at(-1).body,{token:"plan",method:"session",connection:linked.id});
  assert.equal(opened,0); assert(!el("Celebration").hidden);
  await close();
  clear(); await open({...base,claim_count:1},newButton);
  assert(el("Method").textContent.includes("nostr_connect.remote"));
  responses.push([true,{status:"prepared",token:"remove-plan",event:unsigned}],[true,{status:"published",accepted:2,total:2}]);
  await el("Remove").fire();
  assert.deepEqual(calls.at(-1).body,{token:"remove-plan",method:"session",connection:linked.id});
  assert(el("Celebration").hidden);await close();
  clear(); await open(base,newButton);
  linked=null;listener(null);
  assert(el("Confirm").hidden);
  await el("SignerConnect").fire();assert.equal(opened,1);
  assert(el("SignerConnect").dataset.selected==="true");
  await close();
  linked={id:"different",pubkey:"9".repeat(64),npub:"npub1other",method:"browser"};
  clear();await open({...base,can_sign:true},newButton);
  assert(el("Confirm").hidden && !el("SignerLocal").hidden);
  await el("SignerLocal").fire();
  assert(el("Method").textContent.includes("nostr_connect.local"));
  await close();
  assert(html.includes("max-height:calc(100dvh - 24px)"));
  assert(html.includes("overscroll-behavior:contain"));
  assert(html.includes("color-scheme:dark; background:#0c1826"));
  assert(!html.includes("#nostrPublishDialog .managerQrDialogControls { position:sticky"));
  console.log("Nostr publication UI: 31 scenario groups passed (explicit preview/cancel, single write, full ACK, existing/remove, blocked states, partial ACK/recheck, stale, late response).");
})().catch(err=>{console.error(err);process.exitCode=1;});
