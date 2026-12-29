// The administration cookie authorizes settings. Interactive Nostr identity
// supplies a public suggestion only. Pairing always creates a separate client.
(() => {
  "use strict";
  const el=id=>document.getElementById(id);
  const t=(key,values)=>window.Bolt12I18n.t(key,values,"pay");
  const pair="/api/admin/nip39/connection/", signer="/api/admin/notification-signer/";
  async function post(url,body={}) {
    const response=await fetch(url,{method:"POST",credentials:"same-origin",cache:"no-store",
      signal:AbortSignal.timeout(url.endsWith("/select")?90000:12000),
      headers:{"Content-Type":"application/json","X-CSRF-Token":getCookie("csrf_token")||""},
      body:JSON.stringify(body)});
    const result=await response.json();
    if(!response.ok) throw new Error(result.detail?.code||"dm_signer.failed");
    return result;
  }
  const method=m=>t("nostr_connect."+(m==="qr"?"remote":m));
  function bindIdentity(field,use,hint){
    if(field && use) use.onclick=async()=>{
      use.disabled=true;
      const previous=field.value;
      try {
        const current=await post(pair+"status");
        if(current.state!=="connected"){hint.textContent=t("dm_signer.connect_first");return;}
        if(field.value!==previous)return;
        if(!field.disabled && !field.value.trim()){
          field.value=current.npub;
          field.dispatchEvent(new Event("input",{bubbles:true}));
          field.dispatchEvent(new Event("change",{bubbles:true}));
        }
        hint.textContent=method(current.method)+" · "+current.npub;
      } catch {hint.textContent=t("nostr_connect.unavailable");}
      finally {use.disabled=false;}
    };
  }
  bindIdentity(el("identityPubkeyInput"),el("useSessionPubkey"),el("sessionPubkeyHint"));
  bindIdentity(el("zapActivationPubkey"),el("useAddressSessionPubkey"),el("addressSessionPubkeyHint"));
  const section=el("zapNotificationsSection");
  if(!section) return;
  const n=s=>el("dmSigner"+s), mode=n("Mode"), state=n("State"), scope="?scope=notification";
  let replacing=false, saved, candidate, generation=0, timer, active="", busy=false;
  const status=key=>{state.textContent=key?t(key):"";};
  function failure(error){
    status(["nip39.signer_declined","nip39.stale","nip39.signer_mismatch","nip39.signer_https",
      "nip39.private_mode","nip39.signer_link_invalid","nip39.signer_expired","nip39.busy"].includes(error.message)
      ?error.message:"dm_signer.failed");
  }
  function clear(){
    clearTimeout(timer);
    n("Qr").removeAttribute("src");
    n("Link").removeAttribute("href");
    n("Primal").removeAttribute("href");
    n("Offer").hidden=true;
    n("Input").value="";
  }
  function stop(){
    generation++;
    const old=active;
    active="";candidate=null;clear();
    if(old) void post(pair+"end"+scope,{connection:old}).catch(()=>{});
  }
  function display(){
    const remote=mode.value==="remote";
    n("Personal").hidden=mode.value!=="personal";
    if(n("Personal").hidden) el("nostrNotifyNsecInput").value="";
    n("Remote").hidden=!remote;
    n("Setup").hidden=saved?.mode==="remote" && !replacing;
    n("Replace").hidden=!n("Setup").hidden;
    n("Replace").disabled=busy;
    n("Apply").hidden=remote ? !candidate : !saved || saved.mode===mode.value || !saved.options[mode.value];
    n("Test").hidden=!remote || saved?.mode!=="remote";
    n("Test").disabled=busy;
    n("Disconnect").hidden=!saved || saved.mode==="off" || !!active;
    n("Disconnect").dataset.i18n=saved?.mode==="remote"?"dm_signer.disconnect":"dm_signer.stop";
    n("Disconnect").textContent=t(n("Disconnect").dataset.i18n);
    n("Disconnect").disabled=busy;
    const pub=remote?candidate?.pubkey:saved?.options[mode.value];
    n("Selected").textContent=remote?candidate?.npub||(saved?.mode==="remote"?t("dm_signer.check"):""):pub||"";
    n("Selected").hidden=!remote && mode.value===saved?.mode;
    n("Apply").disabled=busy || !pub || !saved;
    n("Apply").dataset.i18n=remote?"dm_signer.authorize":"dm_signer.apply";
    n("Apply").textContent=t(n("Apply").dataset.i18n);
    n("Cancel").hidden=!active && !busy;
    mode.disabled=busy || !saved;
    for(const id of ["Start","Bunker","Relay","Input"]) n(id).disabled=busy || !saved;
  }
  function render(data){
    replacing=false;
    saved=data;
    mode.value=data.mode==="off"?(data.options.personal?"personal":"remote"):data.mode;
    n("Current").textContent=t("dm_signer.current")+" · "+t("dm_signer."+data.mode)+" "+data.npub;
    display();
  }
  const session=typeof nostrConnection==="undefined"?null:nostrConnection;
  function suggest(user){
    n("Suggestion").textContent=section.open && user
      ? t("dm_signer.suggest")+" "+method(user.method)+" · "+user.npub : "";
  }
  session?.subscribe(suggest);
  async function load(){
    if(!section.open || busy || active) return;
    status("");
    const stamp=generation;
    try{
      const data=await post(signer+"status");
      if(stamp!==generation || busy) return;
      render(data);
      if(session) suggest(session.get());
      else {
        const user=await post(pair+"status");
        if(stamp===generation)suggest(user.state==="connected"?user:null);
      }
    }catch(error){if(stamp===generation) failure(error);}
  }
  async function start(kind){
    if(busy || !saved) return;
    const body=kind==="qr"?{method:kind,relay:n("Relay").value}:{method:kind,bunker:n("Input").value.trim()};
    stop();busy=true;display();status("nostr_connect.connecting");
    const stamp=generation;
    let failures=0;
    async function update(data){
      if(stamp!==generation){
        if(data.connection) void post(pair+"end"+scope,{connection:data.connection}).catch(()=>{});
        return;
      }
      if(!data.connection || (active && active!==data.connection)) throw new Error("nip39.stale");
      active=data.connection;
      if(data.state==="connected"){
        candidate=data;busy=false;clear();display();status("dm_signer.review");return;
      }
      if(data.state!=="pairing") throw new Error("nip39."+data.error);
      display();
      if(data.phase==="ready" && data.uri){
        if(!/^nostrconnect:\/\/[0-9a-f]{64}\?/.test(data.uri) || !/^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/.test(data.qr)) throw new Error();
        n("Qr").src=data.qr;n("Link").href=data.uri;n("Primal").href=data.uri.replace(/^nostrconnect:/,"primalconnect:");
      }
      n("Offer").hidden=data.phase!=="ready";
      status(data.phase==="confirming"?"nostr_connect.confirming":"nostr_connect.waiting");
      timer=setTimeout(poll,1200);
    }
    function fail(error){if(stamp===generation){stop();busy=false;display();failure(error);}}
    async function poll(){
      try{
        const data=await post(pair+"status"+scope+(n("Qr").hasAttribute("src")?"":"&offer=1"));
        failures=0;
        await update(data);
      }catch(error){
        if(stamp!==generation)return;
        if(error instanceof TypeError && ++failures<4) timer=setTimeout(poll,2000);
        else fail(error);
      }
    }
    try{await update(await post(pair+"start"+scope,body));}catch(error){fail(error);}
  }
  async function select(action){
    if(!saved || busy)return;
    const pubkey=action==="test"?saved.pubkey:action==="remote"?candidate?.pubkey:saved.options[action]||"";
    const payload={mode:action,pubkey,revision:saved.revision,confirmed:true,
      connection:action==="remote"?candidate.connection:""};
    busy=true;display();n("Cancel").hidden=true;
    const stamp=generation;
    try{
      const label=action==="test"||action==="remote"?"probe":action==="off"?"warning":"apply";
      if(!await Bolt12NostrPublication.confirmAction(t("dm_signer."+label)+"\n"+pubkey,t) || stamp!==generation)return;
      status("nostr_connect.confirming");
      const data=await post(signer+"select",payload);
      if(stamp!==generation)return;
      stop();render(data);
      status(data.access_refreshed===false?"dm_signer.refresh":"dm_signer.done");
    }catch(error){if(stamp===generation)failure(error);}
    finally{busy=false;display();}
  }
  n("Replace").onclick=()=>{replacing=true;display();n("Start").focus();};
  mode.onchange=()=>{replacing=false;stop();display();status("");};
  n("Start").onclick=()=>start("qr");
  n("Bunker").onclick=()=>start("bunker");
  n("Test").onclick=()=>select("test");
  n("Apply").onclick=()=>select(mode.value);
  n("Disconnect").onclick=()=>select("off");
  function cancel(){
    replacing=false;stop();busy=false;
    if(!section.open){el("nostrNotifyNsecInput").value="";saved=null;n("Suggestion").textContent="";n("Current").textContent="";}
    display();status(section.open?"nostr_connect.cancelled":"");
  }
  n("Cancel").onclick=cancel;
  section.addEventListener("toggle",()=>{if(section.open)void load();else cancel();});
  window.addEventListener("pagehide",cancel);
  document.addEventListener("notification-key-updated",()=>{if(!active)void load();});
  display();void load();
})();
