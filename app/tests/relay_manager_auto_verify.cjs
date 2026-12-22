const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../assets/relay-manager.js"), "utf8");
const access = fs.readFileSync(path.join(__dirname, "../assets/relay-access.js"), "utf8");
const html = fs.readFileSync(path.join(__dirname, "../frontend/admin/relay.html"), "utf8");
const css = fs.readFileSync(path.join(__dirname, "../assets/relay-manager.css"), "utf8");
assert.match(html, /id="relayPublicStatus"[^>]+class="relayPublicStatus"/);
assert.match(css, /\.relayPublicStatus\s*\{[^}]*border:0/);
assert.match(css, /\.relayPublicStatus\[data-tone="positive"\]::before\s*\{\s*background:var\(--ok\)/);

async function scenario(opts = {}) {
  const elements = new Map(), calls = [];
  function node() {
    return {dataset:{}, hidden:false, disabled:false, checked:false, value:"", textContent:"",
      childElementCount:0, classList:{add(){}}, addEventListener(name,fn){this[name]=fn;},
      querySelector(){return node();}, replaceChildren(){}, append(){}, setAttribute(){}};
  }
  const get = id => { if (!elements.has(id)) elements.set(id,node()); return elements.get(id); };
  const url = "wss://relay.example/relay/ws";
  let verified = Boolean(opts.verified), polls=0, sockets=0, removed=0;
  let finishProof;
  const response = () => ({
    state:opts.disabled?"disabled":"ready", enabled:!opts.disabled,
    addresses:{public_wss_url:url, revision:"r1", public_verified:verified,
      use_public_address:!opts.private, shared_domain_enabled:!opts.private,
      shared_domain_candidate:url, shared_domain_supported:true},
    connections:[],metrics:{}
  });
  const context = {
    console, Intl, JSON, Set, Map, AbortSignal, performance,
    setTimeout, clearTimeout, setInterval, clearInterval,
    document:{getElementById:get, createElement:node},
    location:{assign(){},reload(){}},
    sessionStorage:{removeItem(){removed++;if(opts.noStorage)throw Error("unavailable");}},
    fetch:async (urlPath,options) => {
      calls.push([urlPath,options.method || "GET"]);
      let data;
      if(urlPath==="/api/admin/relay") {
        polls++;
        if(opts.verifiedElsewhere && polls===2)verified=true;
        data=response();
        if(opts.changed && polls===2)data.addresses.revision="r2";
        if(opts.initialDraft && polls===1) {
          data.addresses.relay_first_setup=true;
          data.addresses.public_wss_url="";
          data.addresses.use_public_address=false;
          data.addresses.shared_domain_enabled=false;
        }
      } else if(urlPath.endsWith("/confirm")) {
        verified=true;data={verified:true};
      } else if(urlPath.endsWith("/probe")) {
        data={url:url+"/.well-known/bolt12-pay-relay-check",challenge:"c"};
      } else throw Error("Unexpected request "+urlPath);
      return {ok:true,json:async()=>data};
    },
    WebSocket:class {
      constructor(endpoint) { assert.equal(endpoint,url+"/.well-known/bolt12-pay-relay-check");sockets++;queueMicrotask(()=>this.onopen()); }
      send() {
        finishProof=()=>this.onmessage({data:opts.failed?"invalid":"a".repeat(64)});
        if (!opts.defer) queueMicrotask(finishProof);
      }
      close(){}
    },
    Bolt12I18n:{t:k=>k,getLanguage:()=>"en"},
    addEventListener(){}
  };
  context.window=context;
  vm.createContext(context);
  vm.runInContext(access,context);
  // Capture the existing startup IIFE promise without changing production code.
  const start = source.lastIndexOf("  (async () => {");
  assert(start>=0);
  vm.runInContext(source.slice(0,start)+source.slice(start).replace("  (async () => {","  globalThis.startup = (async () => {"),context);
  if(opts.defer) {
    for(let i=0;i<20&&!finishProof;i++)await new Promise(r=>setImmediate(r));
    assert(finishProof);
    assert.equal(get("relayCheckPublic").disabled,true);
    await get("relayCheckPublic").click(); // running probe cannot be duplicated
    finishProof();
  }
  await context.startup;
  assert.equal(removed,1);
  return {calls,sockets,status:get("relayPublicStatus"),check:get("relayCheckPublic")};
}
(async()=>{
  for(const opts of [{},{noStorage:true},{defer:true}]) {
    const {calls,sockets,status,check}=await scenario(opts);
    assert.equal(sockets,1);
    assert.equal(calls.filter(([p])=>p.endsWith("/probe")).length,1);
    assert.equal(calls.filter(([p])=>p.endsWith("/confirm")).length,1);
    assert.equal(status.dataset.tone,"positive");assert.equal(check.hidden,true);
  }
  for(const opts of [{verified:true},{verifiedElsewhere:true},{private:true},{disabled:true},{initialDraft:true},{changed:true}]) {
    const {calls,sockets,status}=await scenario(opts);
    assert.equal(sockets,0);
    assert(calls.every(([,method])=>method==="GET"));
    assert.equal(status.dataset.tone,opts.verified||opts.verifiedElsewhere?"positive":opts.changed?"warning":"neutral");
  }
  const failed=await scenario({failed:true});
  assert.equal(failed.sockets,1);
  assert.equal(failed.status.dataset.tone,"warning");
  assert.equal(failed.check.disabled,false);
  assert.equal(failed.check.hidden,false);
})().catch(err=>{console.error(err);process.exitCode=1;});
