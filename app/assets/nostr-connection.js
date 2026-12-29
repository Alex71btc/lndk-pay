/* Volatile Nostr signer selection; never an administrative login. */
(() => {
  "use strict";
  function connect({getCookie, t = (key, values) => window.__t(key, values, "pay")}) {
    const byId = suffix => document.getElementById("nostrConnect" + suffix);
    const dialog = byId("Dialog");
    const text = (node,key,values={}) => {
      node.dataset.i18nScope="pay"; node.dataset.i18n=key;
      node.dataset.i18nParams=JSON.stringify(values); node.textContent=t(key,values);
    };
    const subscribers = new Set();
    let current = null, pending = "", generation = 0, timer, expiryTimer, busy = false;
    let deadline=0, clock, successTimer, failures=0;
    const label=mode=>"nostr_connect."+(mode==="browser"?"browser":mode==="bunker"?"bunker":"remote");
    function menu(on) {
      byId("Menu").hidden=!on;
      byId("Open").setAttribute("aria-expanded",String(on));
    }
    function trace(phase, elapsed=0){
      if(window.dispatchEvent && typeof CustomEvent==="function")
        window.dispatchEvent(new CustomEvent("bolt12-pair-phase",{detail:{phase,elapsed}}));
    }
    const safeErrors = new Set(["signer_expired","signer_unavailable","signer_declined","signer_invalid",
      "signer_https","signer_link_invalid","signer_mismatch","signer_auth_required","private_mode","busy"]);
    function errorKey(error) {
      const code=String(error?.message||"");
      const mapped={signer_expired:"expired",signer_rejected:"rejected",signer_identity:"identity",signer_unavailable:"unavailable",wrong:"wrong",extension:"extension"}[code.slice(6)];
      if(mapped) return "nostr_connect."+mapped;
      return code.startsWith("nip39.") && safeErrors.has(code.slice(6)) ? code : "nip39.failed";
    }
    const status = (key,values) => text(byId("Status"),key,values);
    const extension = () => typeof window.nostr?.getPublicKey === "function" &&
      typeof window.nostr?.signEvent === "function";
    async function request(action, body={}, offer=false) {
      trace(action);
      const response = await fetch("/api/admin/nip39/connection/"+action+(offer?"?offer=1":""),{
        signal:globalThis.AbortSignal?.timeout?.(10000), method:"POST", credentials:"same-origin", cache:"no-store",
        headers:{"Content-Type":"application/json","X-CSRF-Token":getCookie("csrf_token")||""},
        body:JSON.stringify(body)
      });
      if(response.status===401 || response.status===403) throw new Error("nip39.signer_expired");
      if(action==="status" && !response.ok) throw new Error("transport");
      const data=await response.json();
      for(const [elapsed,phase] of data.diagnosis?.phases||[]) trace(phase,elapsed);
      if(data.state) trace(data.state);
      if(data.error) trace(data.error);
      if (!response.ok) throw new Error(data.detail?.code || "nip39.failed");
      return data;
    }
    function setCurrent(data) {
      const next = data?.state === "connected" ? {id:data.connection, method:data.method,
        pubkey:data.pubkey, npub:data.npub, until:Date.now()+data.remaining*1000} : null;
      const changed = current?.id !== next?.id || current?.pubkey !== next?.pubkey;
      current=next;
      clearTimeout(expiryTimer);
      if (current) expiryTimer=setTimeout(()=>setCurrent(null),Math.max(1,current.until-Date.now()));
      byId("Identity").hidden=!current;
      byId("Identity").textContent=current?.npub || "";
      byId("Identity").title=current?.npub || "";
      byId("Disconnect").hidden=!current;
      menu(false);
      byId("Avatar").hidden=byId("Method").hidden=!current;
      byId("Icon").hidden=!!current;
      const name=byId("Name");
      if(current){
        name.removeAttribute("data-i18n");
        name.textContent=current.npub.slice(0,10)+"…"+current.npub.slice(-5);
        text(byId("Method"),label(current.method));
        const avatar=byId("Avatar");
        avatar.replaceChildren();
        for(let i=0;i<25;i++){
          const cell=document.createElement("i");
          const n=parseInt(current.pubkey[Math.floor(i/5)*3+Math.min(i%5,4-i%5)],16);
          cell.style.background=["#1c5162","#66e3ff","#dcfbff","#29bdac"][n%4];
          avatar.append(cell);
        }
      } else text(name,"nostr_connect.sign_in");
      for(const button of document.querySelectorAll?.("[data-nostr-context]") || []){
        const caption=button.querySelector("span");
        button.dataset.connected=String(!!current);
        if(current){
          caption.removeAttribute("data-i18n");
          caption.textContent=name.textContent+" · "+byId("Method").textContent;
          button.title=current.npub;
        }else{
          text(caption,"nostr_connect.sign_in");
          button.removeAttribute("title");
        }
      }
      if (changed) for (const fn of subscribers) fn(current);
    }
    function get() {
      if (current && current.until<=Date.now()) {
        // Expiration is authoritative on the server as well.
        return null;
      }
      return current;
    }
    function clearPairing() {
      clearTimeout(clock); clearTimeout(successTimer); clearTimeout(timer);
      byId("Pairing").hidden=true;
      byId("Qr").removeAttribute("src");
      byId("Link").removeAttribute("href");
      byId("PrimalLink").removeAttribute("href");
      byId("Copy").onclick=null;
      byId("BunkerInput").value="";
    }
    function choose(mode) {
      for (const [name,value] of [["Browser","browser"],["QrMethod","qr"],["BunkerMethod","bunker"]]) {
        byId(name).dataset.selected=String(mode===value);
        byId(name).setAttribute("aria-pressed",String(mode===value));
      }
      byId("BunkerPanel").hidden=mode!=="bunker";
      byId("RelayPanel").hidden=!!mode && mode!=="qr";
      byId("QrStart").hidden=mode!=="qr";
    }
    function controls(disabled) {
      busy=disabled;
      for (const name of ["Browser","QrMethod","BunkerMethod","BunkerSubmit","QrStart","Relay"]) byId(name).disabled=disabled;
    }
    function cancel(id) {
      if (id) return request("end",{connection:id}).catch(()=>null);
      return Promise.resolve(null);
    }
    function tick(){
      clearTimeout(clock);
      const left=Math.max(0,Math.ceil((deadline-Date.now())/1000));
      byId("Time").textContent=String(Math.floor(left/60)).padStart(2,"0")+":"+String(left%60).padStart(2,"0");
      byId("Progress").value=left;
      if(left && pending) clock=setTimeout(tick,1000);
      if(!left) byId("Pairing").hidden=true;
    }
    function success(data){
      pending=""; clearPairing(); setCurrent(data);
      dialog.dataset.stage="success";
      status("nostr_connect.connected");
      successTimer=setTimeout(()=>{if(dialog.open) dialog.close();},650);
    }
    function showPending(data,stamp){
      pending=data.connection;
      deadline=Date.now()+1000*(data.pair_remaining??300);
      tick();
      const ready=data.phase==="ready";
      dialog.dataset.stage="active";
      const haveOffer=!!byId("Qr").getAttribute?.("src");
      byId("Pairing").hidden=!ready || (!data.uri && !haveOffer);
      if(ready && !data.uri && !haveOffer) trace("missing_offer");
      if(ready && data.uri){
        if(!/^nostrconnect:\/\/[0-9a-f]{64}\?/.test(data.uri) ||
          !/^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/.test(data.qr)) throw new Error("nip39.signer_invalid");
        byId("Qr").onload=()=>trace("rendered");
        byId("Qr").onerror=()=>{trace("image_error");status("nostr_connect.unavailable");};
        byId("Qr").src=data.qr;
        byId("Link").href=data.uri;
        byId("PrimalLink").href=data.uri.replace(/^nostrconnect:/,"primalconnect:");
        byId("Copy").onclick=async()=>{
          try {await navigator.clipboard.writeText(data.uri);status("nostr_connect.copied");}
          catch (_) {status("nostr_connect.copy_failed");}
        };
      }
      status("nostr_connect."+(ready && !byId("Pairing").hidden || data.method==="bunker" && data.phase==="subscribed" ? "waiting":
        data.phase==="reconnecting"?"retry":data.phase==="confirming"?"confirming":"connecting"));
      timer=setTimeout(()=>void poll(stamp,data.connection),ready?1500:650);
    }
    async function poll(stamp,id){
      if(stamp!==generation || !dialog.open) return;
      try {
        const data=await request("status",{},!byId("Qr").getAttribute?.("src"));
        if(stamp!==generation || !dialog.open) return;
        failures=0;
        if(data.connection!==id || data.state==="disconnected"){
          setCurrent(data);
          throw new Error("nip39.signer_expired");
        }
        if(data.state==="connected") return success(data);
        if(data.state==="failed") throw new Error("nip39."+data.error);
        showPending(data,stamp);
      } catch(error) {
        if(stamp!==generation || !dialog.open) return;
        if(!String(error?.message).startsWith("nip39.") && Date.now()<deadline && ++failures<=5){
          trace("poll_retry");status("nostr_connect.retry");
          timer=setTimeout(()=>void poll(stamp,id),Math.min(5000,1000*failures));
          return;
        }
        pending=""; clearPairing(); controls(false); dialog.dataset.stage="error"; status(errorKey(error));
        if(!String(error?.message).startsWith("nip39.")) void cancel(id);
      }
    }
    function timeout(promise) {
      let handle;
      return Promise.race([Promise.resolve(promise),new Promise((_,reject)=>{
        handle=setTimeout(()=>reject(new Error("nip39.signer_expired")),90_000);
      })]).finally(()=>clearTimeout(handle));
    }
    async function start(mode) {
      if (busy) return;
      choose(mode); controls(true); failures=0; dialog.dataset.stage="choosing";
      clearPairingExceptInput();
      const stamp=++generation;
      const body={method:mode};
      if (mode==="bunker") {
        body.bunker=byId("BunkerInput").value.trim();
        byId("BunkerInput").value="";
        if (/^(nostrconnect|primalconnect):/i.test(body.bunker)) {
          controls(false); status("nostr_connect.wrong"); return;
        }
        if (!body.bunker) {controls(false); status("nip39.signer_link_invalid"); return;}
      }
      if (mode==="qr") body.relay=byId("Relay").value;
      status("nostr_connect.connecting");
      try {
        if (mode==="browser") {
          if (!extension()) throw new Error("nip39.extension");
          try {body.pubkey=await timeout(window.nostr.getPublicKey());}
          catch (error) {throw new Error(error?.message==="nip39.signer_expired"?"nip39.signer_expired":"nip39.signer_declined");}
        } else if (window.location.protocol!=="https:") throw new Error("nip39.signer_https");
        if (stamp!==generation || !dialog.open) return;
        const data=await request("start",body);
        if (stamp!==generation || !dialog.open) {
          if (data.connection) void cancel(data.connection);
          return;
        }
        if (data.state==="connected") return success(data);
        if (data.state!=="pairing") throw new Error("nip39.signer_unavailable");
        setCurrent(null);
        showPending(data,stamp);
      } catch(error) {
        if (stamp!==generation || !dialog.open) return;
        if (pending) {void cancel(pending); pending="";}
        clearPairing(); controls(false); dialog.dataset.stage="error"; status(errorKey(error));
        // A lost start reply may have replaced the old connection. Re-read,
        // never reuse a stale local capability or automatically start again.
        try {const actual=await request("status",{},true); if(stamp===generation && dialog.open) {
          setCurrent(actual);
          if(actual.state==="pairing" && actual.method===mode){
            controls(true); showPending(actual,stamp);
          }
        }} catch (_) {setCurrent(null);}
      } finally {body.bunker="";}
    }
    function clearPairingExceptInput() {
      clearTimeout(timer); byId("Pairing").hidden=true;
      byId("Qr").removeAttribute("src"); byId("Link").removeAttribute("href"); byId("PrimalLink").removeAttribute("href"); byId("Copy").onclick=null;
    }
    function open() {
      if (dialog.open) return;
      menu(false); controls(false); choose(""); clearPairing(); dialog.dataset.stage="choosing";
      status(get() ? "nostr_connect.change_hint" : "nostr_connect.choose");
      dialog.showModal();
    }
    byId("Open").addEventListener("click",()=>get()?menu(byId("Menu").hidden):open());
    for(const button of document.querySelectorAll?.("[data-nostr-context]") || [])
      button.addEventListener("click",open);
    byId("Change").addEventListener("click",open);
    document.addEventListener("click",e=>{if(!byId("Bar").contains(e.target)) menu(false);});
    document.addEventListener("keydown",e=>{if(e.key==="Escape") menu(false);});
    dialog.addEventListener("click",e=>{
      if(e.target!==dialog) return;
      const b=dialog.getBoundingClientRect();
      if(e.clientX<b.left || e.clientX>b.right || e.clientY<b.top || e.clientY>b.bottom) dialog.close();
    });
    byId("Browser").addEventListener("click",()=>void start("browser"));
    byId("QrMethod").addEventListener("click",()=>void start("qr"));
    byId("QrStart").addEventListener("click",()=>void start("qr"));
    byId("BunkerMethod").addEventListener("click",()=>{choose("bunker");status("nostr_connect.bunker_hint");});
    byId("BunkerSubmit").addEventListener("click",()=>void start("bunker"));
    byId("Close").addEventListener("click",()=>dialog.close());
    dialog.addEventListener("close",()=>{
      generation++; const id=pending; pending=""; clearPairing(); controls(false);
      if (id) {trace("cancelled");status("nostr_connect.cancelled");void cancel(id);}
    });
    byId("Disconnect").addEventListener("click",async()=>{
      const record=get();
      if (!record) {setCurrent(null);return;}
      if (byId("Disconnect").disabled) return;
      byId("Disconnect").disabled=true;
      const stamp=++generation;
      try {const data=await request("end",{connection:record.id}); if(stamp===generation) setCurrent(data);}
      catch (_) {
        // A lost response is not a confirmed disconnect. Retain the identity
        // for an explicit retry and show the uncertainty, not success.
        if(stamp===generation) {open();status("nostr_connect.disconnect_failed");}
      } finally {byId("Disconnect").disabled=false;}
    });
    async function refresh(attempt=0) {
      const stamp=generation;
      try {
        const data=await request("status",{},true);
        if(stamp!==generation || pending || busy) return;
        setCurrent(data);
        if(data.state==="pairing" && !dialog.open){
          open(); controls(true); choose(data.method); showPending(data,stamp);
        }
      }
      catch (error) {
        if(stamp!==generation || busy) return;
        if(attempt<2 && error?.message!=="nip39.signer_expired"){
          setTimeout(()=>{if(stamp===generation && !busy) void refresh(attempt+1);},1000*(attempt+1));
        } else setCurrent(null);
      }
    }
    // Page loads only read the current authenticated session, no relay or
    // signer contact. Do not retain capability tokens in browser storage.
    window.addEventListener?.("pageshow",e=>{if(e.persisted && !busy) void refresh();});
    window.addEventListener?.("focus",()=>{if(!busy && !dialog.open) void refresh();});
    void refresh();
    return {get,open,subscribe:fn=>subscribers.add(fn),refresh};
  }
  globalThis.Bolt12NostrConnection={connect};
})();
