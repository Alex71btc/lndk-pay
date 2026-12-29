const assert=require("node:assert/strict"), fs=require("node:fs"),path=require("node:path");
const read=f=>fs.readFileSync(path.resolve(__dirname,"..",f),"utf8");
const html=read("frontend/public/index.html");
for(const page of [html,read("frontend/admin/index.html")]){
 const group=page.split('class="ncHeaderActions"')[1].split("<nav")[0];
 assert.match(group,/id="nostrConnectBar"[\s\S]*class="ncOstrich"[\s\S]*class="langSwitch">\s*<button[^>]+id="(?:header|console)NavToggle"/);
 assert(page.includes("nostr-connection.css?rev=2"));
}
for(const [file,ids] of [["frontend/public/index.html",["setupNavPanel","consoleNavPanel"]],
 ["frontend/admin/index.html",["headerNavPanel"]],["frontend/admin/relay.html",["relayNavPanel"]],["backend/app.py",["landingNavPanel"]]]){
 const s=read(file);assert(s.includes("header-nav.js?v=2"));
 for(const id of ids)assert(s.includes('aria-controls="'+id+'"') && s.includes('id="'+id+'"'));
}
assert(html.indexOf('aria-controls="nostrConnectMenu"')<html.indexOf('aria-controls="consoleNavPanel"'));
for (const connected of [false,true]){
 const node=ctrl=>({hidden:true,getAttribute:()=>ctrl, setAttribute(k,v){this[k]=v;},
   addEventListener(k,fn){this[k]=fn;},querySelectorAll:()=>[],contains(x){return this===x;}});
 const panel=node(),toggle=node("consoleNavPanel"),profile=node("nostrConnectMenu"),logout=node(),lang=node();
 panel.id="consoleNavPanel";
 const root={querySelector:q=>q===".headerNavPanel"?panel:q==="[aria-controls]"?profile:null,querySelectorAll:()=>[profile,toggle]};
 const doc={querySelectorAll:()=>[root],addEventListener(k,f){this[k]=f;}};
 let action="";
 profile.click=()=>action=connected?"profile":"login";logout.click=()=>action="logout";lang.click=()=>action="language";
 new Function("document",read("assets/header-nav.js"))(doc);
 for(const [target,expected] of [[profile,connected?"profile":"login"],[logout,"logout"],[lang,"language"]]){
   toggle.click();assert.equal(panel.hidden,false);assert.equal(toggle["aria-expanded"],"true");
   target.click();doc.click({target});assert.equal(action,expected);assert(panel.hidden);
 }
}
console.log("Shared navigation: all five bindings, menu, profile, login, logout and language OK");
