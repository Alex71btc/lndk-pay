// Execute the actual shared-tools controller in a deterministic DOM/API harness.
// All URIs and data are synthetic; no network, wallet or payment operations.
const assert = require("node:assert/strict");
const fs = require("node:fs");
require("../assets/relay-access.js");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../assets/shared-tools.js"), "utf8");
const html = fs.readFileSync(path.join(__dirname, "../frontend/admin/index.html"), "utf8");
const slice = (a,b) => {
  const start = source.indexOf(a), end = source.indexOf(b,start+1);
  assert(start >= 0 && end > start, a);
  return source.slice(start,end);
};
const controller = [
  slice("    let nwcQrGeneration", "    function setNwcUnlockedState"),
  slice("    function setNwcUnlockedState", "    function openNwcUnlockModal"),
  slice("    function relaySource", "    function buildNwcConnectionItemHtml"),
  slice("    async function loadNwcConnections", "    function syncNwcBackendFields"),
  slice("    function closeNwcEditor", "    function focusNwcEditAction"),
].join("\n");
const harness = new Function("assert", `
const el = () => ({value:"", hidden:false, disabled:false, textContent:"", dataset:{}, innerHTML:"",
  classList:{add(){},remove(){}},style:{setProperty(){}},
  focus(){}, replaceChildren(node){this.child=node;this.innerHTML=node?.fixtureUri||"";},
  querySelector(){return this.child||{}; }});
const editRelay = Object.fromEntries(["Panel","Current","Source","External","Url","Address","Hint","Notice",
 "Activation","Countdown","Verify","VerifyStatus","Refresh","Recover","Copy","Qr"].map(k=>[k,el()]));
const nwcEditPanel=el(), nwcEditSave=el(), nwcEditCancel=el(), nwcEditError=el(), nwcUriOutput=el(), nwcQrBox=el(),
 nwcLockedBox=el(), nwcUnlockedArea=el(), nwcBackendSelect=el(), nwcConnectionsList=el(), uriState=el(), createButton=el();
const fieldNames=["name","max_payment_sat","budget_period","budget_amount_sat","allow_get_info","allow_get_balance","allow_pay_invoice"];
const fields=Object.fromEntries(fieldNames.map(k=>[k,el()]));
const nwcEditForm={elements:{namedItem:k=>fields[k]},reset(){for(const f of Object.values(fields)){f.value="";f.checked=false;}}};
const nwcSection={open:true}, document={getElementById:id=>({nwcQr:nwcQrBox,nwcUriState:uriState,createNwcConnectionBtn:createButton}[id]||null)};
let nwcEditPublicCheck=null,nwcEditPublicCheckFailed="",nwcRelayStatusRequest;
let nwcRelayMutation=null,nwcReplayTimer,nwcEditConflict=false,nwcDraftConflict=false,nwcSettingsBusy=false,
 nwcRelayNotice="",nwcServerClock=null,nwcSettingsAttempt=null,nwcEditItem,nwcStateVersion=0,nwcUnlocked=true,nwcBackendInitialized=false,
 nwcUnlockDeadline=Date.now()+600000,nwcUnlockTimer,nwcQrDialog,nwcLeaseRevision=0,nwcTimeoutMinutes=15,nwcLastActivitySent=-Infinity,nwcActivityRequest,nwcAutoLockSaving=false,nwcLeaseCheck,nwcLeasePoll,renderedNwcQrValue="",nwcPairingSelection=null;
const nwcAutoLockSelect=el(), nwcAutoLockWarning=el();
const nwcRelayUncertain=new Map(),nwcRelayNeedsRead=new Set();
let nwcConnectionsCache=[], nwcRelayStatus={nwc_client_url:"wss://integrated.example/relay/ws",use_public_address:true,public_verified:true,nwc_available:true};
let elapsed=0, timerId=0; const timers=new Map(), timeouts=new Map(), performance={now:()=>elapsed};
const setInterval=fn=>{timers.set(++timerId,fn);return timerId;},clearInterval=id=>timers.delete(id),clearTimeout=id=>timeouts.delete(id),setTimeout=fn=>{timeouts.set(++timerId,fn);return timerId;};
const t=(key,values)=>values?key+":"+values.time:key;
const setUiText=(node,key,values)=>{node.textContent=t(key,values);node.dataset.i18n=key;};
const requests=[], copies=[], statuses=[];let diagRefresh=0, lastDialog, refreshData, response, patchError, patchPause, confirmAnswer=true, persistPatch=false, proofApi=null, proofStatus=null;
const proofCalls=[];
const editRelayDiagnostic={refresh(){diagRefresh++;}}, nwcDiagnostic={refresh(){}};
const confirm=()=>confirmAnswer, copyText=async value=>copies.push(value);
const QrDialog={open(options){lastDialog={...options,closed:false,classList:{add(){}},style:{setProperty(){}},close(){this.closed=true;}};return lastDialog;}};
async function loadQrLibrary(){return {};}
function drawNwcQr(_encoder,raw){return {fixtureUri:raw,dataset:{nwcQrModules:"29"}};}
const renderNwcConnections=()=>{},refreshNwcRelayStatus=async()=>{if(proofStatus)nwcRelayStatus={...proofStatus};return true;},setStatus=key=>statuses.push(key),focusNwcEditAction=()=>{};
const readJsonOrThrow=res=>res.json(),
 syncNwcBackendFields=()=>{},closeNwcUnlockModal=()=>{};
async function checkNwcSession(){}
async function sendNwcRequest(url,opts){
 if(url.startsWith("/api/admin/relay")){proofCalls.push({url,method:opts.method,body:opts.body});return proofApi(url,opts);}
 const body=JSON.parse(opts.body);requests.push({url,method:opts.method,body});
 if(patchPause)await patchPause;if(patchError)throw patchError;
 if(persistPatch){
  const current=refreshData[0];assert.equal(body.revision,current.settings_revision);
  refreshData=[{...current,name:body.name,settings_revision:body.revision+1,
    limits:{max_payment_sat:body.max_payment_sat,budget_period:body.budget_period,budget_amount_sat:body.budget_amount_sat},
    permissions:{get_info:body.allow_get_info,get_balance:body.allow_get_balance,pay_invoice:body.allow_pay_invoice}}];
 }
 return {ok:true};
}
class FormData{get(k){return fields[k].value;}has(k){return !!fields[k].checked;}}
const date="Tue, 22 Dec 2026 10:00:00 GMT", now=Date.parse(date)/1000;
const fetch=async (url,opts)=>{if(!opts.method) return result(200,{connections:refreshData,expires_in:600,timeout_minutes:15,session_revision:1});
 requests.push({url,method:opts.method,body:JSON.parse(opts.body)});return typeof response==="function"?await response():response;};
const result=(status, data)=>({status,ok:status===200,headers:{get:()=>date},json:async()=>data});
${controller}
const initial=(source="external",url="wss://old.example",gen=0)=>({id:"pair-a",name:"saved",relay_source:source,relay_url:url,
 settings_revision:8,relay_generation:gen,relay_accept_after:gen?now+30:0,uri:"synthetic-old",enabled:false,relay_activation_status:"disabled",
 backend_id:"fixture",limits:{max_payment_sat:10,budget_amount_sat:20,budget_period:"day"},permissions:{get_info:true}});
function reset(item=initial()){
 closeNwcEditor();nwcRelayUncertain.clear();nwcRelayNeedsRead.clear();
 nwcUnlocked=true;nwcUnlockDeadline=Date.now()+600000;nwcServerClock=null;elapsed=0;nwcPairingSelection=null;
 patchError=null;patchPause=null;persistPatch=false;proofApi=null;proofStatus=null;proofCalls.length=0;refreshData=[item];nwcConnectionsCache=[item,{...initial(),id:"pair-b",uri:"other-uri"}];requests.length=0;copies.length=0;
 nwcRelayStatus={nwc_client_url:"wss://integrated.example/relay/ws",use_public_address:true,public_verified:true,nwc_available:true};
 openNwcEditor(item.id);return item;
}
const outcome=(status, relaySource, url, gen=1, revision=9, cutoff=now+60, state="target")=>
 result(["changed","unchanged"].includes(status)?200:503,{ok:["changed","unchanged"].includes(status),status,stored_state:state,
 connection:{id:"pair-a",relay_source:relaySource,relay_url:url,relay_generation:gen,relay_accept_after:cutoff,revision,uri:"synthetic-new",enabled:false,
 relay_activation_status:status==="store_unconfirmed"?"recovery_required":status==="runtime_pending"?"pending":"disabled"}});
const save=()=>saveNwcEdit({preventDefault(){}});
async function direction(before, targetSource, target){
 reset(before);editRelay.Source.value=targetSource;editRelay.Url.value=target;
 response=outcome("changed",targetSource,target);
 await save();
 assert.deepEqual(requests[0],{url:"/api/admin/nwc/connections/pair-a/relay",method:"POST",
 body:{relay_source:targetSource,relay_url:target,revision:8}});
 assert.equal(nwcEditItem.settings_revision,9);assert.equal(nwcEditItem.backend_id,"fixture");
 assert.equal(nwcEditItem.enabled,false);assert.equal(fields.name.value,"saved");
 assert.equal(nwcUriOutput.value,"synthetic-new");assert.equal(nwcQrBox.innerHTML,"synthetic-new");
 assert.equal(editRelay.Notice.dataset.i18n,"nwc.relay_changed");assert.equal(timers.size,1);
 assert.equal(editRelay.Countdown.textContent,"nwc.relay_wait_disabled");
 assert.equal(nwcConnectionsCache[1].uri,"other-uri");assert.equal(pairingAvailable(nwcConnectionsCache[1]),true);
 await copyOrShowEditedRelay(true);assert.equal(lastDialog.value,"synthetic-new");
 await lastDialog.copy(lastDialog.value);assert.deepEqual(copies,["synthetic-new"]);
 elapsed=62000;for(const fn of [...timers.values()])fn();
 assert.equal(timers.size,0);assert.equal(editRelay.Countdown.dataset.i18n,"nwc.relay_wait_done");
 closeNwcEditor();assert.equal(timers.size,0);
 openNwcEditor("pair-a");assert.equal(editRelay.Countdown.dataset.i18n,"nwc.relay_wait_done");
}
return async ()=>{
 const integrated="wss://integrated.example/relay/ws",external="wss://new.example";
 await direction(initial(),"integrated",integrated);
 await direction(initial("integrated","wss://old-integrated.example"),"external",external);
 await direction(initial(),"external",external);
 await direction(initial("integrated","wss://old-integrated.example"),"integrated",integrated);
 // Confirmed active pairing is usable during protection. The message has
 // no ticking text; the timer only changes it at expiration.
 reset({...initial("external",external,1),enabled:true,relay_activation_status:"configured",relay_accept_after:Math.floor(Date.now()/1000)+30});
 assert.equal(editRelay.Countdown.textContent,"nwc.relay_wait");
 assert.equal(editRelay.Copy.hidden,false);assert(pairingAvailable(nwcEditItem));
 nwcServerClock={serverTime:(nwcEditItem.relay_accept_after-30)*1000,received:0};
 for(const fn of [...timers.values()])fn();
 elapsed=1000;for(const fn of [...timers.values()])fn();
 assert.equal(editRelay.Countdown.textContent,"nwc.relay_wait");
 elapsed=31000;for(const fn of [...timers.values()])fn();
 assert.equal(editRelay.Countdown.textContent,"nwc.relay_wait_done");
 // A subsequent authoritative pending snapshot cannot imply early reads.
 reset({...initial("external",external,1),enabled:true,relay_activation_status:"pending",uri:"",relay_accept_after:Math.floor(Date.now()/1000)+30});
 assert.equal(editRelay.Countdown.textContent,"nwc.relay_wait_pending");
 assert(editRelay.Copy.hidden);assert(!pairingAvailable(nwcEditItem));
 closeNwcEditor();assert.equal(timers.size,0);
 // No-op and general-only saves never submit a relay mutation.
 reset();await save();assert.equal(requests.length,0);assert.equal(timers.size,0);
 reset();fields.name.value="draft";await save();
 assert.equal(requests[0].method,"PATCH");assert.equal(requests[0].body.revision,8);
 assert(!("relay_url" in requests[0].body));
 // Opening an integrated connection with a different configured client URL
 // does not implicitly opt into reassignment.
 reset(initial("integrated","wss://old-integrated.example"));fields.name.value="draft";await save();
 assert.equal(requests.length,1);assert.equal(requests[0].method,"PATCH");
 // A combined save is one POST carrying the original CAS and full policy.
 function commitCombined(activation="disabled", status="changed"){
   const {body}=requests.at(-1);
   assert.equal(body.revision,8);assert(body.settings);
   const v=body.settings;
   assert(!("revision" in v));assert(!("enabled" in v));
   const next={...refreshData[0],name:v.name,relay_url:body.relay_url,relay_source:body.relay_source,
     settings_revision:9,relay_generation:1,relay_accept_after:now+60,uri:"synthetic-new",relay_activation_status:activation,
     limits:{max_payment_sat:v.max_payment_sat,budget_period:v.budget_period,budget_amount_sat:v.budget_amount_sat},
     permissions:{get_info:v.allow_get_info,get_balance:v.allow_get_balance,pay_invoice:v.allow_pay_invoice}};
   refreshData=[next];
   return result(status==="changed"?200:503,{ok:status==="changed",status,stored_state:"target",
     connection:{...next,revision:9}});
 }
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=()=>commitCombined();
 await save();assert.deepEqual(requests.map(r=>r.method),["POST"]);
 assert.equal(nwcEditItem.settings_revision,9);assert.equal(nwcUriOutput.value,"synthetic-new");
 assert.equal(fields.name.value,"draft");assert.equal(refreshData[0].name,"draft");
 // Lost response: never retry automatically. Explicit GET finds complete new state.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=()=>{commitCombined();throw Error("transport");};
 await save();assert.equal(requests.length,1);assert(nwcEditSave.disabled);assert(editRelay.Copy.hidden);
 await refreshStoredNwcRelay();assert.equal(nwcEditError.dataset.i18n,"nwc.settings_read_confirmed");
 await save();assert.equal(requests.length,1);
 // Lost response before any write: explicit GET preserves the complete target draft.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=()=>{throw Error("transport");};
 await save();assert(nwcEditSave.disabled);
 await refreshStoredNwcRelay();assert(!nwcEditSave.disabled);
 assert.equal(fields.name.value,"draft");assert.equal(editRelay.Url.value,external);
 response=()=>commitCombined();await save();assert.deepEqual(requests.map(r=>r.method),["POST","POST"]);
 // A mixed/unexpected response must not be accepted as the combined save.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=outcome("changed","external",external);
 await save();assert(nwcEditSave.disabled);assert(editRelay.Copy.hidden);assert.equal(requests.length,1);
 refreshData=[{...initial("external",external,1),settings_revision:9}];
 await refreshStoredNwcRelay();assert(nwcEditConflict);assert(nwcEditSave.disabled);
 // Concurrent save/lock cannot issue a second request.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 let finishCombined;response=()=>new Promise(r=>finishCombined=()=>r(commitCombined()));
 const bothPending=save();
 assert.equal(requests.length,1);assert(nwcEditSave.disabled);assert(fields.name.disabled);
 await save();assert.equal(requests.length,1);
 finishCombined();await bothPending;assert(!fields.name.disabled);assert(!nwcEditSave.disabled);
 // Known pre-write failure leaves both drafts intact. Retry is explicit.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=result(503,{status:"store_failed",stored_state:"previous",connection:{...initial(),revision:8}});
 await save();assert.equal(requests.length,1);assert(!nwcEditSave.disabled);
 assert.equal(fields.name.value,"draft");assert.equal(editRelay.Url.value,external);
 response=()=>commitCombined();await save();assert.deepEqual(requests.map(r=>r.method),["POST","POST"]);
 // A renamed but unconfirmed combined record must not expose the new URI.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=()=>commitCombined("recovery_required","store_unconfirmed");
 await save();assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);assert.equal(requests.length,1);
 assert.equal(nwcEditItem.name,"draft");
 response=outcome("unchanged","external",external,1,9,now+60);
 await changeNwcRelay(true);assert.equal(requests.length,2);
 assert(!("settings" in requests[1].body));assert.equal(nwcEditItem.name,"draft");
 assert(!editRelay.Copy.hidden);
 // The ordinary PATCH still supports explicit read/retry on lost responses.
 reset();fields.name.value="draft";patchError=Error("transport");
 await save();assert(nwcEditSave.disabled);assert.equal(requests[0].method,"PATCH");
 refreshData=[{...initial(),name:"draft",settings_revision:9}];
 await refreshStoredNwcRelay();assert.equal(nwcEditError.dataset.i18n,"nwc.settings_read_confirmed");
 await save();assert.equal(requests.length,1);
 // Conflict: no stale URI and no automatic retry; conflicting settings keep draft.
 reset();fields.name.value="draft";editRelay.Url.value=external;response=result(409,{detail:"NWC settings changed. Reload the connection before editing."});
 await save();assert(editRelay.Copy.hidden);assert(nwcEditSave.disabled);
 refreshData=[{...initial(),name:"other editor",settings_revision:9}];await refreshStoredNwcRelay();
 assert.equal(fields.name.value,"draft");assert(nwcEditConflict);assert(editRelay.Refresh.disabled);
 await refreshStoredNwcRelay();assert(nwcEditConflict);assert.equal(requests.length,1);
 // Known previous state vs known uncertain target.
 reset();editRelay.Url.value=external;response=outcome("store_failed","external","wss://old.example",0,8,0,"previous");
 await save();assert(!editRelay.Copy.hidden);assert.equal(editRelay.Notice.dataset.i18n,"nwc.relay_store_failed");
 for(const status of ["store_unconfirmed","runtime_pending"]){
   reset();editRelay.Url.value=external;response=outcome(status,"external",external);
   await save();assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);assert(nwcEditSave.disabled);
   assert.equal(nwcUriOutput.value,"");assert.equal(renderedNwcQrValue,"");
   response=outcome("unchanged","external",external,1,9,now+60);
   await changeNwcRelay(true);assert.equal(requests[1].body.revision,9);assert.equal(nwcUriOutput.value,"synthetic-new");
 }
 // Unknown result: explicit read first, followed by explicit same-target recovery.
 reset();editRelay.Url.value=external;response=result(503,{status:"store_unknown",stored_state:"unknown"});await save();
 assert(editRelay.Copy.hidden);assert(!editRelay.Refresh.hidden);
 refreshData=[{...initial(),relay_url:external,settings_revision:9,relay_generation:1,relay_accept_after:now+60,uri:"synthetic-new",relay_activation_status:"recovery_required"}];
 await refreshStoredNwcRelay();assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);assert.equal(requests.length,1);
 response=outcome("unchanged","external",external,1,9,now+60);await changeNwcRelay(true);assert(!editRelay.Copy.hidden);
 // Invalid/unavailable target does not replace the old pairing.
 for(const status of [422,409,403]){
   reset();editRelay.Url.value=external;
   response=result(status,{detail:"Invalid or unavailable target"});await save();
   assert.equal(nwcEditItem.relay_url,"wss://old.example");
   assert.equal(editRelay.Notice.dataset.i18n,"nwc.relay_target_failed");
   assert(!editRelay.Copy.hidden);assert.equal(requests.length,1);
 }
 // Authentication expiry removes sensitive contents and prevents retry.
 reset();editRelay.Url.value=external;response=result(401,{});await save();
 assert(!nwcUnlocked);assert.equal(nwcUriOutput.value,"");assert.equal(nwcEditItem,null);
 // Failed network response and cancellation do not retry.
 reset();editRelay.Url.value=external;response=()=>{throw Error("transport");};await save();assert(editRelay.Copy.hidden);assert.equal(requests.length,1);
 reset();fields.name.value="draft";editRelay.Url.value=external;confirmAnswer=false;await save();confirmAnswer=true;assert.equal(requests.length,0);assert.equal(fields.name.value,"draft");assert.equal(editRelay.Url.value,external);
 // Public target gated by existing verification; private address supported.
 editRelay.Source.value="integrated";nwcRelayStatus.public_verified=false;syncNwcEditRelayFields();assert(nwcEditSave.disabled);
 nwcRelayStatus.use_public_address=false;nwcRelayStatus.nwc_client_url="ws://lan.example:8787";syncNwcEditRelayFields();assert(!nwcEditSave.disabled);
 // Double click and actual auto-lock while response is in flight.
 reset();editRelay.Url.value=external;let resolve;response=()=>new Promise(r=>resolve=r);const pending=save();
 await save();assert.equal(requests.length,1);const beforeStatus=statuses.length;startNwcAutoLock(Date.now()+1);assert.equal(statuses.length,beforeStatus);assert.equal(timers.size,0);assert.equal(timeouts.size,1);for(const fn of [...timeouts.values()])fn();assert.equal(statuses.at(-1),"toast.nwc_locked");
 resolve(outcome("changed","external","wss://old.example"));await pending;
 assert.equal(nwcUriOutput.value,"");assert.equal(renderedNwcQrValue,"");assert.equal(nwcEditItem,null);assert.equal(timers.size,0);
 // Expiration clears an already visible pairing and replay timer as well.
 reset();editRelay.Url.value=external;response=outcome("changed","external",external);
 await save();assert.equal(nwcUriOutput.value,"synthetic-new");assert.equal(timers.size,1);
 await copyOrShowEditedRelay(true);assert(lastDialog&&!lastDialog.closed);
 startNwcAutoLock(Date.now()+1);assert.equal(timers.size,1); // only replay
 for(const fn of [...timeouts.values()])fn();
 assert(!nwcUnlocked);assert(lastDialog.closed);assert.equal(nwcUriOutput.value,"");
 assert.equal(renderedNwcQrValue,"");assert.equal(nwcEditItem,null);assert.equal(timers.size,0);
 // Reload: persisted cutoff and server-projected disabled state.
 reset({...initial("external",external,1),relay_accept_after:now+30});
 updateNwcServerClock({headers:{get:()=>date}});startNwcReplayCountdown();assert.equal(timers.size,1);
 assert.equal(editRelay.Activation.dataset.i18n,"nwc.relay_activation_disabled");
 closeNwcEditor();assert.equal(timers.size,0);
 // A successful POST's local state must not override a newer GET.
 reset();editRelay.Url.value=external;response=outcome("changed","external",external,1,9,0);
 await save();fields.name.value="unsaved draft";
 refreshData=[{...initial("external",external,1),settings_revision:9,uri:"synthetic-new",relay_activation_status:"recovery_required"},{...initial(),id:"pair-b",uri:"other-uri"}];
 await loadNwcConnections();
 assert.equal(nwcEditItem.relay_generation,1);assert.equal(fields.name.value,"unsaved draft");
 assert.equal(editRelay.Activation.dataset.i18n,"nwc.relay_activation_recovery_required");
 assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);assert(!nwcUriOutput.value);
 assert.equal(renderedNwcQrValue,"");assert(pairingAvailable(nwcConnectionsCache[1]));assert.equal(requests.length,1);
 // Unlock/reload re-reads status even with no local history or generation change.
 setNwcUnlockedState(false);nwcRelayUncertain.clear();nwcRelayNeedsRead.clear();
 await loadNwcConnections();openNwcEditor("pair-a");
 assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);
 assert.equal(editRelay.Activation.dataset.i18n,"nwc.relay_activation_recovery_required");
 response=outcome("unchanged","external",external,1,9,0);
 await changeNwcRelay(true);assert(!editRelay.Copy.hidden);assert.equal(requests.length,2);
 // Stateful combined persistence, including pending activation. Neither an
 // additional click nor a second write is required for the general fields.
 for(const finalActivation of ["configured","pending"]){
  reset();fields.name.value="draft";fields.max_payment_sat.value=42;fields.budget_amount_sat.value=99;
  fields.budget_period.value="week";fields.allow_get_balance.checked=true;fields.allow_pay_invoice.checked=true;
  editRelay.Url.value=external;
  response=()=>{assert.equal(fields.name.value,"draft");assert(fields.name.disabled);return commitCombined(finalActivation);};
  const statusCount=statuses.length;
  await save();
  assert.deepEqual(requests.map(r=>r.method),["POST"]);
  assert.equal(requests[0].body.revision,8);assert.equal(refreshData[0].settings_revision,9);
  assert.equal(refreshData[0].name,"draft");assert.equal(refreshData[0].limits.max_payment_sat,42);
  assert.equal(refreshData[0].limits.budget_amount_sat,99);assert.equal(refreshData[0].limits.budget_period,"week");
  assert(refreshData[0].permissions.get_balance);assert(refreshData[0].permissions.pay_invoice);
  assert.equal(nwcEditItem.settings_revision,9);assert.equal(fields.name.value,"draft");
  assert.equal(fields.max_payment_sat.value,42);assert.equal(fields.budget_amount_sat.value,99);
  assert.equal(editRelay.Copy.hidden,finalActivation==="pending");
  if(finalActivation==="pending"){
   assert(!editRelay.Recover.hidden);assert.equal(editRelay.Countdown.dataset.i18n,"nwc.relay_wait_pending");
   assert.equal(editRelay.Notice.dataset.i18n,"nwc.settings_saved_relay_pending");
   assert.equal(statuses.length,statusCount);
  }else assert.equal(statuses.at(-1),"nwc.updated");
 }
 // Fully persisted but 503 runtime_pending: no retry, no pairing, no success.
 reset();fields.name.value="draft";editRelay.Url.value=external;
 response=()=>commitCombined("pending","runtime_pending");
 const beforePending=statuses.length;await save();
 assert.equal(requests.length,1);assert.equal(nwcEditItem.name,"draft");
 assert(editRelay.Copy.hidden);assert(!editRelay.Recover.hidden);
 assert.equal(editRelay.Notice.dataset.i18n,"nwc.settings_saved_relay_pending");assert.equal(statuses.length,beforePending);
 // Inline public browser proof uses the real shared RelayAccess helper.
 let socket, holdSocket=false;
 globalThis.WebSocket=class {
  constructor(url){assert.equal(url,integrated+"/.well-known/bolt12-pay-relay-check");socket=this;queueMicrotask(()=>this.onopen());}
  send(challenge){assert.equal(challenge,"a".repeat(64));if(!holdSocket)queueMicrotask(()=>this.onmessage({data:"b".repeat(64)}));}
  close(){this.closed=true;}
 };
 function setupProof(success=true, retained=null){
  reset(retained?initial("integrated",retained):initial());fields.name.value="unsaved draft";fields.budget_amount_sat.value=77;editRelay.Source.value=retained?"keep":"integrated";
  nwcRelayStatus={state:"ready",use_public_address:true,public_verified:false,nwc_client_url:null};
  proofApi=async (url,opts)=>{
   if(url==="/api/admin/relay")return {state:"ready",addresses:{use_public_address:true,public_wss_url:integrated,revision:"r1",public_verified:false}};
   if(url.endsWith("/probe"))return {url:integrated+"/.well-known/bolt12-pay-relay-check",challenge:"a".repeat(64)};
   assert(url.endsWith("/probe/confirm"));assert.deepEqual(JSON.parse(opts.body),{proof:"b".repeat(64)});
   if(success)proofStatus={state:"ready",use_public_address:true,public_verified:true,nwc_client_url:integrated,nwc_available:true};
   return {verified:success};
  };
  syncNwcEditRelayFields();assert(!editRelay.Verify.hidden);assert(!editRelay.Verify.disabled);assert.equal(nwcEditSave.disabled,!retained);
 }
 setupProof();await verifyNwcEditPublic();
 assert.equal(proofCalls.length,4);assert(socket.closed);assert.equal(requests.length,0);
 assert.equal(fields.name.value,"unsaved draft");assert.equal(fields.budget_amount_sat.value,77);
 assert.equal(editRelay.Source.value,"integrated");assert(!nwcEditSave.disabled);assert(editRelay.Verify.hidden);
 assert(!nwcEditPanel.hidden);assert(editRelay.VerifyStatus.hidden);
 setupProof(false);await verifyNwcEditPublic();
 assert.equal(proofCalls.length,4);assert.equal(requests.length,0);assert(!editRelay.Verify.hidden);
 assert.equal(editRelay.VerifyStatus.dataset.i18n,"relay.public_check_failed");assert(nwcEditSave.disabled);
 assert.equal(fields.name.value,"unsaved draft");
 // The retained current public relay can also be verified without changing its assignment.
 setupProof(true,integrated);await verifyNwcEditPublic();
 assert.equal(proofCalls.length,4);assert.equal(requests.length,0);assert.equal(editRelay.Source.value,"keep");
 assert(editRelay.Verify.hidden);assert.equal(fields.name.value,"unsaved draft");
 // A retained older endpoint cannot accidentally verify a different target.
 setupProof(true,"wss://old-integrated.example");await verifyNwcEditPublic();
 assert.equal(proofCalls.length,1);assert.equal(requests.length,0);
 assert.equal(editRelay.VerifyStatus.dataset.i18n,"nwc.relay_verify_select_integrated");
 assert.equal(editRelay.Source.value,"keep");assert.equal(fields.name.value,"unsaved draft");
 // Auto-lock during challenge: no confirm request, no draft/URI resurrection.
 setupProof();holdSocket=true;socket=null;const verifying=verifyNwcEditPublic();
 for(let i=0;i<30&&!socket;i++)await Promise.resolve();
 assert(socket);assert(nwcEditSave.disabled);assert(editRelay.Verify.disabled);
 startNwcAutoLock(Date.now()+1);for(const fn of [...timeouts.values()])fn();
 assert(!nwcUnlocked);assert.equal(nwcEditItem,null);assert(nwcEditPanel.hidden);
 socket.onmessage({data:"b".repeat(64)});await verifying;holdSocket=false;
 assert.equal(proofCalls.length,3);assert.equal(requests.length,0);assert(socket.closed);
 assert.equal(fields.name.value,"");assert.equal(nwcUriOutput.value,"");assert(editRelay.VerifyStatus.hidden);
 // A missing contract field is not a confirmation.
 reset({...initial(),relay_activation_status:undefined});assert(editRelay.Copy.hidden);
 // GET can clear a previous local uncertain response without retrying POST.
 reset();editRelay.Url.value=external;response=()=>{throw Error("transport");};await save();
 refreshData=[initial()];await refreshStoredNwcRelay();
 assert(!editRelay.Copy.hidden);assert.equal(requests.length,1);
 closeNwcEditor();assert.equal(timers.size,0);assert(diagRefresh>0);
};`);
assert(html.includes('id="nwcEditRelayPanel"'));
assert(html.indexOf('id="nwcEditRelayPanel"') < html.indexOf("</form>", html.indexOf('id="nwcEditForm"')));
assert(!html.includes('id="nwcEditRelayChange"'));
assert(!source.includes("nwcUnlockCountdownTimer"));
assert(source.includes('diagnostics?.mount(document.getElementById("nwcEditRelayDiagnostic")'));
assert(source.includes('clearNwcReplayTimer(); }'));
harness(assert)().then(()=>console.log("NWC reassignment UI scenarios passed")).catch(error=>{console.error(error);process.exitCode=1;});
