/* Real shared backend state machine with fake transport and clock. */
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
function events() { return {listeners:{}, addEventListener(type,fn){(this.listeners[type]??=[]).push(fn);},
  emit(type){for(const fn of this.listeners[type]||[])fn();}}; }
const changes=[],requests=[],timers=new Map();let clock=0,timerId=0;
const document=Object.assign(events(),{hidden:false,querySelectorAll:()=>[],getElementById:()=>null,
  createElement:()=>({}),head:{append(){}}});
const window=Object.assign(events(),{dispatchEvent:event=>changes.push(event)});
class CustomEvent {constructor(type,{detail}){this.type=type;this.detail=detail;}}
const FakeDate={now:()=>clock};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../assets/lightning-backend.js'),'utf8'),{
  document,window,CustomEvent,Date:FakeDate,
  fetch(url){return new Promise(resolve=>requests.push({url,resolve}));},
  setTimeout(fn){const id=++timerId;timers.set(id,fn);return id;},clearTimeout(id){timers.delete(id);},
});
const api=window.LightningBackend;
const state={active:'lnd-default',lnd_configured:true,lnd:{enabled:true,removed:false,revision:'lnd-1'},
  phoenixd:{id:'phoenixd-test',revision:'phoenix-1'}};
function reply(index,body){requests[index].resolve({ok:true,json:async()=>structuredClone(body)});}
const flush=()=>new Promise(setImmediate);
const samples=()=>changes.filter(e=>e.type==='lightning:reachability-changed');
(async()=>{
  const first=api.refreshState();reply(0,state);await first;
  const old=api.observe('lnd-default'),newer=api.observe('lnd-default');
  assert.equal(api.report(newer,true),true);
  assert.equal(api.report(old,false),false,'late failures cannot overwrite newer completed success');
  assert.equal(api.reachable('lnd-default'),true);
  const outage=api.observe('lnd-default');api.report(outage,false);
  assert.equal(api.reachable('lnd-default'),false);
  assert.equal(api.id,'lnd-default','an outage never deactivates or changes the selected wallet');
  const phoenix=api.observe('phoenixd-test');api.report(phoenix,true);
  assert.equal(api.reachable('lnd-default'),false,'Phoenixd success cannot heal LND');
  const recovery=api.observe('lnd-default');api.report(recovery,true);
  assert.equal(api.reachable('lnd-default'),true,'native display success heals the header without probes');
  assert.equal(requests.length,1);
  assert.equal(samples().at(-1).detail.reachable,true);

  // Idle offline backends use only the already installed lifecycle timer.
  api.report(api.observe('lnd-default'),false);clock=60001;
  const retry=api.refreshState();reply(1,state);await flush();
  assert.equal(requests[2].url,'/api/lightning-backend?probe_backend=lnd-default');
  api.report(api.observe('lnd-default'),true);
  reply(2,{...state,lnd_reachable:false});await retry;
  assert.equal(api.reachable('lnd-default'),true,'an old native probe cannot restore a stale Unreachable label');
  assert.equal(timers.size,1);

  const obsolete=api.observe('lnd-default');
  let pending=api.refreshState();reply(3,{...state,active:'phoenixd-test',lnd:{...state.lnd,enabled:false,revision:'lnd-2'}});await pending;
  assert.equal(api.report(obsolete,true),false);
  assert.equal(api.reachable('lnd-default'),null);
  assert.equal(api.id,'phoenixd-test');
  pending=api.refreshState();reply(4,{...state,active:'phoenixd-test',lnd:{...state.lnd,revision:'lnd-3'}});await pending;
  assert.equal(api.report(obsolete,false),false,'pre-pause observations stay invalid after resume');
  api.report(api.observe('lnd-default'),true);
  assert.equal(api.reachable('lnd-default'),true);
  assert.equal(api.id,'phoenixd-test');
  document.hidden=true;document.emit('visibilitychange');window.emit('focus');
  assert.equal(timers.size,0);
  assert.equal(requests.length,5,'hidden tabs and deactivated wallets perform no extra probes');
  console.log('Backend reachability: native recovery, scoped retries, stale probes and lifecycle passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});

// The actual collapse gate: only a successful initial selection, and all
// requested backends must be configured; a failed connection keeps it open.
const source = fs.readFileSync(path.join(__dirname,'../assets/lightning-backend.js'),'utf8');
const readyFn = vm.runInNewContext('(' + source.slice(source.indexOf('function initialBackendReady'),source.indexOf('  const choosingMode')) .trim() + ')');
assert.equal(readyFn('lnd',state),true);
assert.equal(readyFn('phoenixd',state),true);
assert.equal(readyFn('dual',state),true);
assert.equal(readyFn('dual',{...state,phoenixd:null}),false);
assert.equal(readyFn('dual',{...state,lnd_reachable:false}),false);
assert.equal(readyFn('phoenixd',{...state,phoenixd_reachable:false}),false);
assert.equal(readyFn('',state),false);
assert.equal(readyFn('lnd',{...state,active:null}),false);
assert.ok(source.includes("if (backendGroup) backendGroup.open = true"));
assert.ok(source.includes("backendGroup.open = false"));
