const assert = require("node:assert/strict");
require("../assets/relay-access.js");
require("../assets/relay-diagnostics.js");
const d = globalThis.Bolt12RelayDiagnostics;
const url = "ws://100.64.1.2:18476/";
const page = {hostname:"wallet.example",protocol:"http:"};
let calls = [], sockets = 0, closed = 0, currentUrl = url;
const ask = async (path, body) => {
  calls.push([path,body]);
  if (path.endsWith("/status")) return {private_probe_url:currentUrl,state:"ready",use_public_address:false};
  if (path.endsWith("/private-probe")) return {url:url.slice(0,-1)+"/.well-known/bolt12-pay-relay-check",challenge:"a".repeat(64)};
  if (path.endsWith("/confirm")) return {status:"private_reachable",scope:"browser"};
  return {status:"relay_reachable",scope:"server",nwc_compatibility:"unknown"};
};
class Socket {
  constructor(target) { sockets++; assert(target.startsWith(url)); queueMicrotask(()=>this.onopen()); }
  send(challenge) { assert.equal(challenge,"a".repeat(64)); queueMicrotask(()=>this.onmessage({data:"b".repeat(64)})); }
  close() { closed++; }
}
(async () => {
  assert.equal(await d.check({mode:"external",url:"wss://relay.example/v1"},ask,Socket,page),"relay_reachable");
  assert.deepEqual(calls.splice(0),[["/api/admin/relay/diagnose",{url:"wss://relay.example/v1"}]]);
  assert.equal(sockets,0);
  for (const bad of ["ws://192.168.1.2","wss://relay.example:444","wss://relay.example/?secret=1","nostr+walletconnect://key","wss://relay.example/nwc/"+"a".repeat(64)])
    assert.equal(await d.check({mode:"external",url:bad},ask,Socket,page),"not_checkable");
  assert.equal(calls.length,0);
  assert.equal(await d.check({mode:"private",url},ask,Socket,page),"private_reachable");
  assert.equal(sockets,1); assert.equal(closed,1);
  assert.deepEqual(calls.map(x=>x[0]),["/api/admin/relay/status","/api/admin/relay/private-probe","/api/admin/relay/private-probe/confirm"]);
  assert.deepEqual(calls[2][1],{proof:"b".repeat(64)});
  for (const origin of [{hostname:"100.64.1.2",protocol:"http:"},{hostname:"wallet.example",protocol:"https:"}]) {
    calls=[];
    assert.equal(await d.check({mode:"private",url},ask,Socket,origin),"private_not_checkable");
    assert.equal(calls.length,1); assert.equal(sockets,1);
  }
  currentUrl="ws://192.168.0.2:18476/";
  assert.equal(await d.check({mode:"private",url},ask,Socket,page),"private_not_checkable");
  assert.equal(sockets,1);
  assert.deepEqual(d.externalTargets("wss://a.example, wss://b.example\nwss://a.example").map(x=>x.url),["wss://a.example","wss://b.example"]);
  // Selected target change while an asynchronous request is in flight.
  const node=()=>({dataset:{},children:[],classList:{add(){}},setAttribute(){},
    replaceChildren(...children){this.children=children;},addEventListener(key,fn){this[key]=fn;}});
  global.document={createElement:node};
  global.window={Bolt12I18n:{t:k=>k}};
  global.location=page;global.WebSocket=Socket;
  let pending;
  global.fetch=async()=>new Promise(resolve=>{pending=()=>resolve({ok:true,json:async()=>({scope:"server",status:"relay_reachable"})});});
  let chosen="wss://a.example", container=node();
  const control=d.mount(container,()=>[{mode:"external",url:chosen}]);
  const [,button,,result]=container.children;
  const task=button.click();
  chosen="wss://b.example";control.refresh();
  pending();await task;
  assert.equal(result.hidden,true,"stale diagnosis must not paint another address");
  assert.equal(button.disabled,false);
  // The editor provides its own inline public proof button; other screens
  // retain their existing Relay Manager link and proof status.
  const editContainer=node(), otherContainer=node();
  d.mount(editContainer,()=>[{mode:"public",verified:false}],{inlinePublic:true});
  d.mount(otherContainer,()=>[{mode:"public",verified:false}]);
  assert.equal(editContainer.children[2].hidden,true);
  assert.equal(otherContainer.children[2].hidden,false);
  assert.equal(editContainer.children[3].dataset.i18n,"relay.diag.public_unconfirmed");
})().catch(err=>{console.error(err);process.exitCode=1;});
