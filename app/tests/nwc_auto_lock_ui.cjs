// Controlled-time harness running the actual NWC UI lease and activity code.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../assets/shared-tools.js"), "utf8");
const slice = (a,b) => {
  const x = source.indexOf(a), y = source.indexOf(b,x+1);
  assert(x >= 0 && y > x, a);
  return source.slice(x,y);
};
const controller = [
  slice("    function setNwcUnlockedState", "    function openNwcUnlockModal"),
  slice("    async function lockNwc()", "    // ------------------------------------------------------------------\n    // NWC rendering"),
  slice("    function initNwcUi()", "    async function checkNwcSession"),
  slice("    async function sendNwcRequest", "    async function createNwcConnection"),
].join("\n");
const run = new Function("assert", `
let now=100000, next=0, nwcUnlocked=false,nwcStateVersion=0,nwcUnlockDeadline=0,nwcUnlockTimer,
 nwcLeaseRevision=0,nwcTimeoutMinutes=15,nwcLastActivitySent=-Infinity,nwcActivityRequest,nwcAutoLockSaving=false,
 nwcSessionSignal,nwcLeaseCheck,nwcLeasePoll,nwcLocking=false,nwcQrDialog,nwcBackendInitialized=false,
 nwcConnectionsCache=[],nwcPairingSelection=null,nwcServerClock=null,nwcRelayChosen=false;
const Date={now:()=>now}, timeouts=new Map(), intervals=new Map(), statuses=[], requests=[], signals=[];
const setTimeout=(fn,ms)=>{timeouts.set(++next,{fn,at:now+ms});return next;},clearTimeout=id=>timeouts.delete(id),
 setInterval=(fn,ms)=>{intervals.set(++next,{fn,ms});return next;},clearInterval=id=>intervals.delete(id);
const el=()=>({hidden:false,value:"",disabled:false,events:{},addEventListener(k,f){this.events[k]=f;},replaceChildren(){this.cleared=true;}});
const nwcAutoLockSelect=el(),nwcAutoLockWarning=el(),nwcLockedBox=el(),nwcUnlockedArea=el(),nwcBackendSelect=el(),
 nwcConnectionsList=el(),nwcUriOutput=el(),unlockNwcBtn=el(),lockNwcBtn=el(),confirmNwcUnlockBtn=el(),
 cancelNwcUnlockBtn=el(),nwcUnlockPassword=el(),nwcUnlockModal=el(),nwcRelaySource=el();
const target={},qrTarget={},outside={},logout=el(),nwcSection={open:true,contains:t=>t===target};
const document={hidden:false,visibilityState:"visible",events:{},addEventListener(k,f){this.events[k]=f;},getElementById:()=>logout};
const window={events:{},addEventListener(k,f){this.events[k]=f;}};
class BroadcastChannel { postMessage(value){signals.push(value);} }
const nwcDiagnostic={refresh(){}},editRelayDiagnostic={refresh(){}};
let editorClosed=0,qrCleared=false,qrClosed=false, serverRevision=1, serverTimeout=15, serverExpiry=now+900000,
 deny=false, fail=false, pending=null;
const closeNwcEditor=()=>editorClosed++,showNwcPairingState=()=>{},renderNwcQr=()=>{qrCleared=true;},
 closeNwcUnlockModal=()=>{},unlockNwc=()=>{},checkNwcSession=()=>{},syncNwcBackendFields=()=>{},
 syncNwcRelayFields=()=>{},refreshNwcRelayStatus=()=>{},t=k=>k,setStatus=k=>statuses.push(k);
const readJsonOrThrow=r=>r.json();
const lease=()=>({expires_in:(serverExpiry-now)/1000,session_revision:serverRevision,timeout_minutes:serverTimeout});
const fetch=async (url,options)=>{
 const method=options.method||"GET"; requests.push({url,method});
 if(pending) await pending;
 if(fail) throw Error("offline");
 if(deny)return {ok:false,status:401,json:async()=>({detail:"locked"})};
 if(url.endsWith("/activity")&&serverTimeout){serverExpiry=now+serverTimeout*60000;serverRevision++;}
 if(url.endsWith("/auto-lock")){serverTimeout=JSON.parse(options.body).minutes;serverExpiry=now+(serverTimeout||30)*60000;serverRevision++;}
 return {ok:true,status:200,json:async()=>lease()};
};
${controller}
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
const act=async (type,tgt=target,trusted=true)=>{document.events[type]({isTrusted:trusted,target:tgt});await settle();};
const apply=()=>{assert.equal(applyNwcLease(lease(),now),true);setNwcUnlockedState(true);};
const shift=ms=>{now+=ms;};
return (async()=>{
 initNwcUi();apply();
 assert.equal(nwcAutoLockSelect.value,"15");assert.equal(nwcAutoLockWarning.hidden,true);
 assert.equal(intervals.size,1);assert.equal([...intervals.values()][0].ms,30000);
 // Background status, focus, visibility and programmatic synthetic events cannot renew.
 const deadline=nwcUnlockDeadline;
 await act("input",target,false);await act("pointerdown",outside);
 window.events.focus();await settle();
 [...intervals.values()][0].fn();await settle();
 assert.equal(requests.filter(r=>r.method==="POST").length,0);assert.equal(nwcUnlockDeadline,deadline);
 // Real input renews and coalesces repeated clicks.
 shift(10000);await act("input");const after=nwcUnlockDeadline;
 assert.equal(after,now+900000);assert.equal(requests.filter(r=>r.url.endsWith("/activity")).length,1);
 await act("keydown");await act("click");assert.equal(requests.filter(r=>r.url.endsWith("/activity")).length,1);
 shift(5000);await act("change");assert.equal(requests.filter(r=>r.url.endsWith("/activity")).length,2);
 // NWC-specific QR dialog lives outside the manager section.
 nwcQrDialog={contains:t=>t===qrTarget,close(){qrClosed=true;}};
 shift(5000);await act("pointerdown",qrTarget);assert.equal(requests.filter(r=>r.url.endsWith("/activity")).length,3);
 // Hidden page neither renews nor polls. Foreground read only.
 document.hidden=true;document.visibilityState="hidden";document.events.visibilitychange();
 assert.equal(intervals.size,0);shift(6000);await act("keydown");assert.equal(requests.filter(r=>r.url.endsWith("/activity")).length,3);
 document.hidden=false;document.visibilityState="visible";document.events.visibilitychange();await settle();
 assert.equal(intervals.size,1);assert.equal(requests.at(-1).method,"GET");
 // Never is confirmed by server; no locally invented infinite lease.
 nwcAutoLockSelect.value="0";await saveNwcAutoLock();
 assert.equal(nwcAutoLockWarning.hidden,false);assert.equal(nwcUnlockDeadline,now+1800000);assert.equal(signals.at(-1),"refresh");
 // Older answers cannot restore a previous timeout or extend the lease.
 const old=nwcLeaseRevision-1;
 applyNwcLease({session_revision:old,timeout_minutes:60,expires_in:3600},now);
 assert.equal(nwcTimeoutMinutes,0);assert.equal(nwcUnlockDeadline,now+1800000);
 // A different tab shortens timeout; refresh is GET and preserves the edit.
 const before=editorClosed;serverTimeout=1;serverRevision++;serverExpiry=now+60000;
 nwcSessionSignal.onmessage({data:"refresh"});await settle();
 assert.equal(nwcAutoLockSelect.value,"1");assert.equal(editorClosed,before);assert.equal(requests.at(-1).method,"GET");
 // An activity response arriving after a cross-tab lock cannot re-open NWC.
 let release;pending=new Promise(resolve=>release=resolve);shift(5000);
 nwcUriOutput.value="synthetic-uri";nwcConnectionsCache=[{uri:"synthetic-uri"}];qrCleared=false;
 document.events.input({isTrusted:true,target});await settle();
 nwcSessionSignal.onmessage({data:"lock"});release();pending=null;await settle();
 assert.equal(nwcUnlocked,false);assert.equal(nwcUriOutput.value,"");assert.equal(nwcConnectionsCache.length,0);
 assert.equal(qrClosed,true);assert.equal(qrCleared,true);assert.equal(intervals.size,0);assert.equal(timeouts.size,0);
 // Reload/re-open obtains the server lease through the normal list path.
 serverRevision++;serverExpiry=now+60000;apply();
 deny=true;await refreshNwcLease();assert.equal(nwcUnlocked,false);
 deny=false;serverRevision++;serverExpiry=now+60000;apply();
 fail=true;await refreshNwcLease();assert.equal(nwcUnlockDeadline,serverExpiry);fail=false;
 // Deadline triggers local secret cleanup without a background activity POST.
 shift(60000);const task=[...timeouts.values()][0];task.fn();assert.equal(nwcUnlocked,false);
 serverRevision++;serverExpiry=now+60000;apply();await lockNwc();
 assert.equal(nwcUnlocked,false);assert.equal(requests.at(-1).url,"/api/admin/nwc/lock");assert.equal(signals.at(-1),"lock");
 console.log("NWC auto-lock UI scenarios passed");
})() `);
run(assert).catch(error=>{console.error(error);process.exitCode=1;});
