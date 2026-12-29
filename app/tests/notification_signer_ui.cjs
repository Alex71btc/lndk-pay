const fs=require("node:fs"), path=require("node:path"), assert=require("node:assert/strict");
const read=file=>fs.readFileSync(path.resolve(__dirname,"..",file),"utf8");
const admin=read("frontend/admin/index.html"), manager=read("frontend/public/index.html");
const nodes={}, requests=[], results=[];
const by=id=>{
  assert(admin.includes('id="'+id+'"')||manager.includes('id="'+id+'"'),id);
  return nodes[id]??={dataset:{},value:"",open:false,addEventListener(k,f){this[k]=f;},
    removeAttribute(k){delete this[k]},hasAttribute(k){return !!this[k]},dispatchEvent(){}};
};
const section=by("zapNotificationsSection");
const dm=id=>by("dmSigner"+id);
const document={getElementById:by,addEventListener(){}};
const window={addEventListener(){},Bolt12I18n:{t:k=>k}};
const connected={state:"connected",method:"browser",pubkey:"b",npub:"npub-browser",connection:"central"};
const user={...connected,method:"qr",pubkey:"r",npub:"npub-remote",connection:"temporary"};
const saved={mode:"personal",pubkey:"p",npub:"npub-local",options:{personal:"p",app:"a"},revision:"legacy"};
const fetch=async(url,opt)=>{
 assert.equal(opt.headers["X-CSRF-Token"],"csrf");
 assert.equal(opt.cache,"no-store");
 requests.push([url,JSON.parse(opt.body)]);
 assert(results.length,url);
 return {ok:true,json:async()=>results.shift()};
};
let approved=false, poll;
new Function("document","window","fetch","getCookie","Bolt12NostrPublication","setTimeout","clearTimeout",
 read("assets/notification-signer.js"))(document,window,fetch,()=>"csrf",{confirmAction:async()=>approved},fn=>poll=fn,()=>{});
(async()=>{
 section.open=true;
 results.push(saved,connected);
 section.toggle();await new Promise(r=>setImmediate(r));
 assert.equal(dm("Mode").value,"personal");
 assert.equal(dm("Personal").hidden,false);
 by("nostrNotifyNsecInput").value="discarded";
 assert.equal((admin.match(/id="removeNostrNotifyKeyBtn"/g)||[]).length,1);
 assert(admin.indexOf('id="removeNostrNotifyKeyBtn"')<admin.indexOf('data-i18n="dm_signer.store"'));
 for(const html of [admin,manager]){
   assert(html.includes('id="nostrConnectOpen"') && html.includes('id="nostrConnectDialog"'));
   assert.equal((html.match(/Bolt12NostrConnection.connect\(/g)||[]).length,1);
 }
 assert.equal((admin.match(/data-nostr-context/g)||[]).length,1);
 const sectionMarkup=name=>admin.split("<!-- wallet-tool:"+name+" -->")[1].split("<!-- /wallet-tool:"+name+" -->")[0];
 const identity=sectionMarkup("identity"), zap=sectionMarkup("zap");
 assert.match(identity,/data-nostr-context>\s*<svg/);
 assert(identity.includes("icons/nostr.svg"));
 assert(!zap.includes("data-nostr-context") && !zap.includes("dm_signer.scope"));
 for(const id of ["Start","Relay","Qr","Link","Primal","Bunker","Apply","Test","Disconnect"])
   assert(zap.includes('id="dmSigner'+id+'"'));
 assert(zap.includes("dm_signer.notice") && zap.includes("removeNostrNotifyKeyBtn"));
 assert.equal(dm("Selected").textContent,"p");
 results.push(connected,connected);
 await by("useAddressSessionPubkey").onclick();
 assert.equal(by("zapActivationPubkey").value,"npub-browser");
 by("identityPubkeyInput").value="existing";await by("useSessionPubkey").onclick();
 assert.equal(by("identityPubkeyInput").value,"existing");
 dm("Mode").value="remote";dm("Mode").onchange();
 assert(dm("Personal").hidden && !dm("Remote").hidden);
 assert.equal(by("nostrNotifyNsecInput").value,"");
 dm("Relay").value="wss://relay.nsec.app";
 results.push({...user,state:"pairing",phase:"ready",qr:"data:image/svg+xml;base64,YQ==",uri:"nostrconnect://"+"a".repeat(64)+"?synthetic"});
 await dm("Start").onclick();
 assert(requests.at(-1)[0].endsWith("start?scope=notification"));
 assert(!dm("Offer").hidden && dm("Apply").disabled);
 results.push(user);await poll();
 assert(dm("Offer").hidden && !dm("Qr").src && !dm("Link").href);
 const initial=requests.length;
 await dm("Apply").onclick();assert.equal(requests.length,initial);
 approved=true;
 results.push({...saved,mode:"remote",pubkey:"r",revision:"new"},{state:"disconnected"});
 await dm("Apply").onclick();
 assert.deepEqual(requests[initial][1],{mode:"remote",connection:"temporary",confirmed:true,pubkey:"r",revision:"legacy"});
 assert(!dm("Disconnect").hidden);
 assert(dm("Setup").hidden && !dm("Replace").hidden);
 results.push({...saved,mode:"off",pubkey:"",revision:"revoked"});
 await dm("Disconnect").onclick();
 assert.equal(requests.at(-1)[1].mode,"off");
 assert(!requests.some(([url])=>url.includes("publish")));
 console.log("Notification UI: scope, identity isolation, pairing, consent, activation and disconnect OK");
})().catch(err=>{console.error(err);process.exitCode=1;});
