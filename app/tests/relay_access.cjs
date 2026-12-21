const assert = require("node:assert/strict");
require("../assets/relay-access.js");
const {matchesPending, verify, verifySaved} = globalThis.Bolt12RelayAccess;
const url="wss://pay.example.com/relay/ws";
assert(matchesPending({url,revision:"r"},url,"r",true));
assert(!matchesPending({url,revision:"old"},url,"r",true));
assert(!matchesPending({url,revision:"r"},url,"r",false));
assert(!matchesPending(null,url,"r",true));
let calls=[], closed=0, behavior="ok";
const request = async (path, opts) => {
  calls.push([path,opts]);
  return path.endsWith("confirm") ? {verified:true} : {url:url+"/.well-known/bolt12-pay-relay-check",challenge:"challenge"};
};
class Socket {
  constructor(address) { assert(address.startsWith(url)); queueMicrotask(()=>this.onopen()); }
  send(challenge) { assert.equal(challenge,"challenge");
    if (behavior==="ok") queueMicrotask(()=>this.onmessage({data:"a".repeat(64)}));
    if (behavior==="bad") queueMicrotask(()=>this.onmessage({data:"bad"}));
    if (behavior==="closed") queueMicrotask(()=>this.onclose());
  }
  close() { closed++; this.onclose?.(); }
}
(async()=>{
  assert.equal((await verify(request,Socket,30)).verified,true);
  assert.equal(calls.length,2);
  assert.equal(JSON.parse(calls[1][1].body).proof,"a".repeat(64));
  for (behavior of ["bad","closed","timeout"]) {
    calls=[];
    await assert.rejects(verify(request,Socket,20));
    assert.equal(calls.length,1,"no confirm without a proof");
  }
  assert.equal(closed,4);
  behavior="ok";
  let polls=0;
  const snapshot = {url, revision:"r"};
  const overview = async (path, opts) => path === "/api/admin/relay" ?
    {enabled:true, state:++polls === 1 ? "starting" : "ready",
     addresses:{public_wss_url:url, revision:"r", use_public_address:true}} : request(path,opts);
  assert((await verifySaved(overview,snapshot,Socket,async()=>{})).verified);
  assert.equal(polls,2);
  await assert.rejects(verifySaved(overview,{url,revision:"stale"},Socket,async()=>{}));

})().catch(err=>{console.error(err);process.exitCode=1;});
