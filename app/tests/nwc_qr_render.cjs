// Real, SRI-verified QRCodeJS matrix + production NWC raster painter in a
// small pixel-recording DOM harness. Only synthetic wallet-connect URIs.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const vm = require("node:vm");
const [libraryPath, outputDir] = process.argv.slice(2);
assert(libraryPath && outputDir, "Usage: node nwc_qr_render.cjs QRCodeJS-path output-dir");
const asset = fs.readFileSync(path.join(__dirname, "../assets/shared-tools.js"), "utf8");
const qrDialogSource = fs.readFileSync(path.join(__dirname, "../assets/qr-dialog.js"), "utf8");
const styles = fs.readFileSync(path.join(__dirname, "../assets/shared-tool-cards.css"), "utf8");
const ready = styles.split(".sharedTool .qrBox.nwcQrReady {")[1].split("}")[0];
for (const rule of ["min-width: 0", "padding: 0", "background: #fff", "border-radius: 0", "overflow: visible"]) {
  assert(ready.includes(rule), "inline QR CSS missing " + rule);
}
const zoom = styles.split(".paymentQrDialog.nwcQrDialog .paymentQrPicture {")[1].split("}")[0];
for (const rule of ["width: min(100%, 620px)", "background: #fff", "padding: 0", "border-radius: 0", "overflow: visible"]) {
  assert(zoom.includes(rule), "enlarged QR CSS missing " + rule);
}
const raster = styles.split(".paymentQrDialog.nwcQrDialog .paymentQrPicture img {")[1].split("}")[0];
for (const rule of ["round(down", "height: auto", "border-radius: 0", "image-rendering: pixelated"]) {
  assert(raster.includes(rule), "raster CSS missing " + rule);
}
assert(asset.includes("openNwcQrDialog(item.uri, editRelay.Qr"));
assert(asset.includes("openNwcQrDialog(renderedNwcQrValue, nwcQrBox"));
const library = fs.readFileSync(libraryPath);
const integrity = "sha384-" + crypto.createHash("sha384").update(library).digest("base64");
assert(asset.includes(integrity), "Test encoder must match the application's pinned SRI");
const slice = (a,b) => {
  const x = asset.indexOf(a), y = asset.indexOf(b,x+1);
  assert(x >= 0 && y > x, a);
  return asset.slice(x,y);
};
class Element {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.dataset = {};
    this.style = {setProperty(k,v){this[k]=v;}};
    this.classes = new Set();
    this.classList = {add:c=>this.classes.add(c), remove:c=>this.classes.delete(c), contains:c=>this.classes.has(c)};
    this.childNodes = [];
    this.attrs = {};
  }
  set innerHTML(value) {
    this._innerHTML = value;
    // QRCodeJS's off-DOM table fallback queries its dimensions after drawing.
    this.childNodes = value.startsWith("<table") ? [{offsetWidth:256,offsetHeight:256,style:{}}] : [];
  }
  get innerHTML(){return this._innerHTML || "";}
  append(...nodes){this.childNodes.push(...nodes);}
  replaceChildren(...nodes){this.childNodes=nodes;this._innerHTML="";}
  querySelector(name){return this.childNodes.find(node=>node.tagName===name.toUpperCase()) || null;}
  addEventListener(){}
  getAttribute(k){return this.attrs[k] || "";}
  setAttribute(k,v){this.attrs[k]=v;}
  showModal(){this.open=true;}
}
class Canvas extends Element {
  constructor(){super("canvas");this.width=0;this.height=0;}
  getContext(type,options) {
    assert.equal(type,"2d");assert.equal(options.alpha,false);
    assert(Number.isInteger(this.width)&&Number.isInteger(this.height));
    this.pixels=Buffer.alloc(this.width*this.height);
    // The context records rectangles into an opaque grayscale pixel buffer.
    return this.context();
  }
  context(){
    const canvas=this;
    return {
      fillStyle:"",
      fillRect(x,y,w,h){
        for(const n of [x,y,w,h]) assert(Number.isInteger(n) && n>=0);
        assert(x+w<=canvas.width && y+h<=canvas.height);
        assert(["#ffffff","#000000"].includes(this.fillStyle));
        if(this.fillStyle==="#000000"){
          assert.equal(w,8);assert.equal(h,8);assert.equal(x%8,0);assert.equal(y%8,0);
        }
        const value=this.fillStyle==="#ffffff"?255:0;
        for(let row=y;row<y+h;row++) canvas.pixels.fill(value,row*canvas.width+x,row*canvas.width+x+w);
      },
    };
  }
  pgm(){return Buffer.concat([Buffer.from(`P5\n${this.width} ${this.height}\n255\n`),this.pixels]);}
  // The dialog treats canvas.toDataURL() as opaque; in this harness transfer
  // the exact painted PGM bytes (the browser itself serializes a PNG).
  toDataURL(){return "data:image/x-portable-graymap;base64,"+this.pgm().toString("base64");}
}
const box = new Element("div");
const document = {
  documentElement:{tagName:"HTML"},
  body:new Element("body"),
  createElement:tag=>tag==="canvas"?new Canvas():new Element(tag),
  getElementById:id=>id==="nwcQr"?box:null,
};
const window={};
const context=vm.createContext({document,window,navigator:{userAgent:"NWC QR test"},assert});
vm.runInContext(library.toString("utf8"),context);
vm.runInContext(qrDialogSource,context);
const functions=[
  slice("    function drawNwcQr(", "    let nwcQrGeneration"),
  slice("    let nwcQrGeneration", "    function setNwcUnlockedState"),
  slice("    function openNwcQrDialog(", "    async function copyOrShowEditedRelay"),
].join("\n");
vm.runInContext(`
const t=k=>k, nwcQrBox=document.getElementById("nwcQr"), QrDialog=window.QrDialog;
let renderedNwcQrValue="", deferredEncoder=null;
function loadQrLibrary(){return deferredEncoder || Promise.resolve(QRCode);}
${functions}
globalThis.render=renderNwcQr;
globalThis.openQr=openNwcQrDialog;
globalThis.value=()=>renderedNwcQrValue;
globalThis.defer=p=>{deferredEncoder=p;};
`,context);
function syntheticHex(label){return crypto.createHash("sha256").update("SYNTHETIC-"+label).digest("hex");}
function uri(relay){return "nostr+walletconnect://"+syntheticHex("wallet")+"?relay="+encodeURIComponent(relay)+"&secret="+syntheticHex("client");}
function token(length){let out="";for(let i=0;out.length<length;i++)out+=syntheticHex("path-"+i);return out.slice(0,length);}
const cases=[
  ["external",uri("wss://relay.example.invalid/v1")],
  ["private",uri("ws://192.0.2.42:8787")],
  ["shared",uri("wss://pay.example.invalid/relay/ws/nwc/"+syntheticHex("capability"))],
  ["long",uri("wss://relay.example.invalid/private/"+token(850)+"?client=synthetic%20name&path=%2Frelay")],
  ["very-long",uri("wss://relay.example.invalid/"+token(1800)+"?encoded=%2Ftest%3F")],
];
(async()=>{
  const results=[];
  for(const [name,value] of cases){
    await context.render(value);
    assert.equal(context.value(),value);
    assert(box.classList.contains("nwcQrReady"));
    const canvas=box.querySelector("canvas");
    assert(canvas && canvas.width===canvas.height);
    const modules=Number(canvas.dataset.nwcQrModules);
    assert.equal(canvas.width,modules*8);
    assert.equal(canvas.style["--nwc-qr-modules"],String(modules));
    // Four whole modules on all four sides are white, not just CSS padding.
    for(let y=0;y<canvas.height;y++)for(let x=0;x<canvas.width;x++){
      const pixel=canvas.pixels[y*canvas.width+x];
      assert(pixel===0||pixel===255);
      if(x<32||y<32||x>=canvas.width-32||y>=canvas.height-32)assert.equal(pixel,255);
      else assert.equal(pixel,canvas.pixels[(y-y%8)*canvas.width+x-x%8]);
    }
    assert.equal(canvas.pixels[32*canvas.width+32],0,"finder pattern starts at exactly four modules");
    fs.writeFileSync(path.join(outputDir,name+".pgm"),canvas.pgm());
    const trigger=new Element("button");
    const dialog=context.openQr(value,trigger,()=>{});
    assert(dialog.open&&dialog.classList.contains("nwcQrDialog"));
    assert.equal(dialog.style["--nwc-qr-modules"],String(modules));
    const picture=dialog.childNodes[0].childNodes[0];
    const enlarged=Buffer.from(picture.src.split(",")[1],"base64");
    assert(enlarged.equals(canvas.pgm()),"enlargement lost or changed raster");
    assert.equal(dialog.childNodes[1].textContent,value);
    results.push({name,value,modules,bytes:Buffer.byteLength(value)});
  }
  // If the URI exceeds QRCodeJS's capacity, preserve the pre-existing failure
  // hint instead of truncating the URI or leaving the previous pairing visible.
  await context.render(uri("wss://relay.example.invalid/"+token(2500)));
  assert.equal(context.value(),"");
  assert.equal(box.querySelector("canvas"),null);
  assert(box.innerHTML.includes("hint.qr_render_failed"));
  // Existing asynchronous generation guard must leave the display empty
  // when the user locks/clears it before QRCodeJS becomes available.
  let release;
  context.defer(new Promise(resolve=>release=resolve));
  const pending=context.render(cases[0][1]);
  await context.render("");
  release(context.QRCode);await pending;
  assert.equal(context.value(),"");
  assert.equal(box.querySelector("canvas"),null);
  assert(!box.classList.contains("nwcQrReady"));
  fs.writeFileSync(path.join(outputDir,"manifest.json"),JSON.stringify(results));
  console.log("Pinned QRCodeJS, opaque raster, four-module border, enlarged dialog and clearing verified.");
})().catch(err=>{console.error(err);process.exitCode=1;});
