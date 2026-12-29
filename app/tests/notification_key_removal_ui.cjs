// Test the actual removal handler, including the confirmation and subsequent
// status refresh. No real credentials or secret-store calls.
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const source=fs.readFileSync(path.join(__dirname,"../assets/shared-tools.js"),"utf8");
const html=fs.readFileSync(path.join(__dirname,"../frontend/admin/index.html"),"utf8");
const start=source.indexOf("    async function removeNostrNotifyKey()");
const end=source.indexOf("    async function regenerateNostrServerSigner()",start);
assert(start>0&&end>start);
assert(html.includes('id="removeNostrNotifyKeyBtn"'));
let calls=[], allow=true, answer, reloadCount=0, shown="", pending;
const data={notify_key_removal:"available",notify_pubkey_hex:"a".repeat(64),notify_key_configured:true,server_key_configured:true};
const removed={...data,notify_key_removal:"missing",notify_key_configured:false,notify_pubkey_hex:""};
globalThis.Bolt12NostrPublication={confirmAction:async()=>allow};
const removeBtn={}, saveBtn={}, input={value:"unsaved"};
const fetch=async(url,opts)=>{
 calls.push({url,opts,body:JSON.parse(opts.body)});
 if(pending)return pending;
 return answer;
};
const handler=new Function("fetch","t","getCookie","removeNostrNotifyKeyBtn","saveNostrNotifyKeyBtn","nostrNotifyNsecInput","loadNostrStatus","setStatus","initial",`
let nostrNotifyChanging=false,nostrStatusCache=initial;
const document=new EventTarget();
function renderNostrStatus(){removeNostrNotifyKeyBtn.hidden=nostrStatusCache.notify_key_removal!=="available"; removeNostrNotifyKeyBtn.disabled=nostrNotifyChanging;}
${source.slice(start,end)}
return {removeNostrNotifyKey,setData:data=>nostrStatusCache=data};
`)(fetch,k=>k,()=>"csrf",removeBtn,saveBtn,input,async()=>{reloadCount++;},s=>{shown=s;},data);
const res=(ok,body)=>({ok,json:async()=>body});
(async()=>{
 allow=false;
 await handler.removeNostrNotifyKey();
 assert.equal(calls.length,0); assert.equal(input.value,"unsaved");
 allow=true;
 let finish;
 pending=new Promise(r=>finish=r);
 const first=handler.removeNostrNotifyKey();
 await new Promise(r=>setImmediate(r));
 await handler.removeNostrNotifyKey();
 assert.equal(calls.length,1);
 assert.equal(calls[0].url,"/api/admin/nostr-notify-key/remove");
 assert.equal(calls[0].opts.headers["X-CSRF-Token"],"csrf");
 assert.deepEqual(calls[0].body,{confirmed:true,pubkey:data.notify_pubkey_hex});
 finish(res(true,{ok:true,access_refreshed:true,status:removed}));pending=null;
 await first;
 assert.equal(input.value,"");
 assert.equal(shown,"notification_key.removed");assert(removeBtn.hidden);
 handler.setData({...data,notify_key_removal:"environment"});
 await handler.removeNostrNotifyKey();assert.equal(calls.length,1);
 handler.setData(data);
 answer=res(false,{detail:{code:"notification_key.changed"}});
 await handler.removeNostrNotifyKey();assert.equal(reloadCount,1);assert.equal(shown,"notification_key.changed");
 handler.setData(data);
 answer=res(true,{ok:true,access_refreshed:false,status:removed});
 await handler.removeNostrNotifyKey();assert.equal(shown,"notification_key.refresh_pending");
 console.log("Notification key removal UI: 5 scenario groups passed (cancel, confirmed single request, environment, stale, committed with pending relay refresh).");
})().catch(err=>{console.error(err);process.exitCode=1;});
