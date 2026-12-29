// Exercise the real session controller with synthetic HTTP, DOM and timers.
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const root=path.join(__dirname,"..");
const html=fs.readFileSync(path.join(root,"frontend/public/index.html"),"utf8");
const code=fs.readFileSync(path.join(root,"assets/nostr-connection.js"),"utf8");
class Element {
  constructor(){this.style={};this.dataset={};this.handlers={};this.attributes={};this.hidden=false;this.open=false;this.value="";this.disabled=false;}
  append(){} replaceChildren(){}
  setAttribute(k,v){this.attributes[k]=v;}
  removeAttribute(k){delete this[k];delete this.attributes[k];}
  addEventListener(k,fn){this.handlers[k]=fn;}
  showModal(){this.open=true;}
  close(){this.open=false;this.handlers.close?.();}
  async fire(k="click"){return this.handlers[k]?.();}
}
const nodes=new Map();
const el=name=>{
  const id="nostrConnect"+name;
  assert(html.includes('id="'+id+'"'),id);
  if(!nodes.has(id)) nodes.set(id,new Element());
  return nodes.get(id);
};
const context=new Element(), caption=new Element();
context.querySelector=()=>caption;
const document={querySelectorAll:()=>[context],addEventListener(){},createElement:()=>new Element(),getElementById:id=>el(id.slice("nostrConnect".length))};
let calls=[], responses=[], timers=new Map(), nextTimer=0, changes=[];
const setTimeout=(fn,ms)=>{const id=++nextTimer;timers.set(id,{fn:()=>{timers.delete(id);fn();},ms});return id;};
const clearTimeout=id=>timers.delete(id);
const fetch=async(url,opts)=>{
  assert.equal(opts.cache,"no-store"); assert.equal(opts.credentials,"same-origin");
  assert.equal(opts.headers["X-CSRF-Token"],"csrf");
  calls.push({action:url.split("?")[0].split("/").pop(),body:JSON.parse(opts.body)});
  assert(responses.length,"unexpected request "+url);
  const [ok,data]=responses.shift();return {ok,json:async()=>data};
};
const browser={location:{protocol:"https:"},nostr:{getPublicKey:async()=>"pub1",signEvent:async()=>({})}};
const navigator={clipboard:{writeText:async()=>{}}};
const api=new Function("document","window","fetch","setTimeout","clearTimeout","navigator",code+"\nreturn Bolt12NostrConnection;")
  (document,browser,fetch,setTimeout,clearTimeout,navigator);
const pause=()=>new Promise(resolve=>setImmediate(resolve));
const state=(id="one",method="browser",pubkey="pub1")=>({state:"connected",connection:id,method,pubkey,npub:"npub1fixture"+pubkey,remaining:1800});
const pending={state:"pairing",connection:"pair",method:"qr",remaining:1800,phase:"ready",pair_remaining:299,uri:"nostrconnect://"+"a".repeat(64)+"?secret=fixture",qr:"data:image/svg+xml;base64,YQ=="};
(async()=>{
  responses.push([true,{state:"disconnected"}]);
  const c=api.connect({getCookie:()=>"csrf",t:(k,v)=>k+JSON.stringify(v)});
  c.subscribe(x=>changes.push(x));
  await pause(); assert.equal(c.get(),null);
  assert.deepEqual(calls.map(x=>x.action),["status"]);
  await context.fire(); assert(el("Dialog").open);
  responses.push([true,state()]);
  await el("Browser").fire();await pause();
  assert.equal(context.dataset.connected,"true");
  assert(caption.textContent.includes("nostr_connect.browser"));
  assert.equal(el("Dialog").dataset.stage,"success");
  [...timers.values()].find(x=>x.ms===650).fn();
  assert.equal(c.get().id,"one");assert(!el("Dialog").open);
  assert.equal(el("Browser").dataset.selected,"true");
  assert.equal(el("Identity").textContent,"npub1fixturepub1");
  assert.deepEqual(calls[1].body,{method:"browser",pubkey:"pub1"});
  // Switch directly to QR, receive the data image and deep link.
  c.open(); el("Relay").value="wss://relay.nsec.app";
  responses.push([true,{...pending,phase:"connecting",uri:"",qr:""}]);
  await el("QrMethod").fire();await pause();
  assert.equal(el("QrMethod").attributes["aria-pressed"],"true");
  assert.equal(el("Qr").src,undefined);
  assert(el("Pairing").hidden);
  responses.push([true,pending]);
  [...timers.values()].find(x=>x.ms===650).fn();await pause();
  assert.equal(el("Time").textContent,"04:59");
  assert.equal(el("Qr").src,pending.qr);
  assert.equal(el("Link").href,pending.uri);
  assert.equal(el("PrimalLink").href,pending.uri.replace(/^nostrconnect:/,"primalconnect:"));
  assert(!el("Pairing").hidden);assert.equal(c.get(),null);
  assert.equal(calls.at(-2).action,"start");
  const poll=[...timers.values()].find(x=>x.ms===1500);
  responses.push([false,{}]);
  poll.fn();await pause();
  assert.equal(el("Status").textContent,"nostr_connect.retry{}");assert(el("Dialog").open);
  responses.push([true,state("pair","qr","pub2")]);
  [...timers.values()].filter(x=>x.ms===1000).at(-1).fn();await pause();
  [...timers.values()].find(x=>x.ms===650).fn();
  assert.equal(c.get().pubkey,"pub2");assert(!el("Dialog").open);
  assert.equal(el("Qr").src,undefined);assert.equal(el("Link").href,undefined);assert.equal(el("PrimalLink").href,undefined);
  // A lost disconnect response must not be presented as confirmed.
  responses.push([false,{}]);
  await el("Disconnect").fire();
  assert.equal(c.get().id,"pair"); assert(el("Dialog").open);
  assert.equal(el("Status").textContent,"nostr_connect.disconnect_failed{}");
  await el("Close").fire();
  // Disconnect only the exact identity.
  responses.push([true,{state:"disconnected"}]);
  await el("Disconnect").fire();
  assert.equal(c.get(),null);assert.deepEqual(calls.at(-1).body,{connection:"pair"});
  // Cancel pending, including clearing the capability-bearing QR.
  c.open();responses.push([true,pending]);await el("QrMethod").fire();await pause();
  responses.push([true,{state:"disconnected"}]);
  await el("Close").fire();await pause();
  assert.equal(calls.at(-1).action,"end");assert.equal(el("Qr").src,undefined);
  // Bunker alternative submits link only in POST body, never a URL.
  c.open();await el("BunkerMethod").fire();
  assert.equal(el("BunkerMethod").attributes["aria-pressed"],"true");
  el("BunkerInput").value="bunker://fixture";
  responses.push([true,{...pending,method:"bunker",phase:"subscribed",uri:"",qr:""}]);
  await el("BunkerSubmit").fire();await pause();
  assert.equal(calls.at(-1).body.bunker,"bunker://fixture");
  assert.equal(el("BunkerInput").value,"");
  responses.push([true,{state:"failed",connection:"pair",error:"signer_expired"}]);
  [...timers.values()].find(x=>x.ms===650).fn();await pause();
  assert.equal(el("Status").textContent,"nostr_connect.expired{}");
  assert.equal(c.get(),null);
  await el("Close").fire();
  assert(html.includes("nostrConnection = Bolt12NostrConnection.connect"));
  assert(html.includes('button[data-selected="true"]::before'));
  console.log("Central Nostr UI: 5 scenario groups passed (browser, QR/deep link, switch/disconnect, cancellation, bunker/refusal).");
})().catch(err=>{console.error(err);process.exitCode=1;});
