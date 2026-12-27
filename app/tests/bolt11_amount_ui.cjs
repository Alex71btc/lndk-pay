/* Production dialog functions with controlled preview and payment responses. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(__dirname, "../frontend/admin/index.html"), "utf8");
const extract = (start,end) => {
  const a=html.indexOf(start), b=html.indexOf(end,a);
  assert(a>=0 && b>a); return html.slice(a,b);
};
const code = [
  extract("      function currentBolt11Preview()", "      function normalizePaymentInput"),
  extract("      function selectedAddressPaymentMethod()", "      function getLnurlSuccessActionText"),
  extract("      async function payBolt11Flow()", '      payForm?.addEventListener("submit"'),
].join("\n");
const labels = ["ordinary-fixed","ordinary-variable","amp-fixed","amp-variable"];
const targets = labels.map(x=>"lnbc-"+x+"-synthetic-signed-preview");
const previews = Object.fromEntries(targets.map((target,i)=>[target,{
  kind:"bolt11", amp:i>=2, amountless:i%2===1, amount_sat:i%2===1?0:21,
  titleKey:i>=2?"history.amp_invoice":"history.bolt11_invoice",
}]));
const elem=()=>({value:"",disabled:false,style:{},dataset:{},focus(){}});
const input=elem(), amount=elem(), note=elem(), button=elem();
let calls=[], statuses=[], results=[], confirms=[], errors=[], approved=true, pendingPreview=null;
const ctx={
  window:{LightningBackend:{id:"lnd-default"},__t:(k,args)=>k+(args?JSON.stringify(args):""),
    confirm:(msg)=>{confirms.push(msg);return approved;}},
  payOfferInput:input,payAmountInput:amount,payerNoteInput:note,payOfferBtn:button,
  payLivePreview:elem(),payPreviewTitle:elem(),payPreviewDesc:elem(),
  payPreviewBolt12Availability:elem(),payPreviewMeta:elem(),payPreviewImage:elem(),
  payPreviewRequestId:0,payPreviewTimer:null, clearTimeout,
  detectPaymentType:x=>x.trim().startsWith("lnbc")?"bolt11":"empty",
  normalizePaymentInput:x=>x.trim(),setPlaceholder:(el,key)=>el.placeholder=key,
  formatSats:String,setUiText:()=>{},setStatus:x=>statuses.push(x),getCookie:()=>"csrf",
  readJsonOrThrow:async x=>x,safeJsonParse:JSON.parse,
  renderSuccessOutput:(title,lines)=>results.push([title,Array.from(lines)]),
  errorToMessage:e=>e.message,showErrorDetail:e=>errors.push(e),
  fetch:async (url,opts)=>{
    const body=JSON.parse(opts.body);
    calls.push([url,body]);
    if(url==="/api/preview-pay-target") {
      if(pendingPreview && body.target===pendingPreview.target) return pendingPreview.promise;
      return previews[body.target];
    }
    assert.equal(opts.headers["X-CSRF-Token"],"csrf");
    if(url==="/api/pay-amp/prepare") return {
      amp_confirmation:"token",amount_msat:String((body.amount_sat??21)*1000),fee_limit_sat:5,
    };
    assert.equal(url,"/api/pay-bolt11");
    return {raw_output:JSON.stringify({mode:previews[body.invoice].amp?"amp":"bolt11"})};
  }
};
vm.createContext(ctx);
vm.runInContext(code,ctx);
const run=x=>vm.runInContext(x,ctx);
const submissions=()=>calls.filter(x=>x[0]==="/api/pay-bolt11");
async function select(i) {
  input.value=targets[i]; run("updatePayUiForInput()");
  assert.equal(amount.disabled,true,"lock fields until exact invoice preview");
  await run("loadPayPreview()");
  assert.equal(amount.disabled,i%2===0);
  assert.equal(amount.value,i%2===0?"21":"");
  assert.equal(ctx.payPreviewTitle.textContent,i>=2?"history.amp_invoice":"history.bolt11_invoice");
}
(async()=>{
  for (const i of [0,1,2,3,0,3,1]) {
    await select(i);
    if(i%2===1) {
      // Invalid amounts must not reach either AMP prepare or payment submit.
      for(const invalid of ["","0","-1","1.5","1e3","2100000000000001","9007199254740992"]) {
        amount.value=invalid;
        const before=calls.length;
        await run("startSmartPayment()");
        assert.equal(calls.length,before);
      }
      amount.value="37";
      run("updatePayUiForInput()");
      assert.equal(amount.value,"37");
      await run("loadPayPreview()");
      assert.equal(amount.value,"37","same-invoice refresh retains user input");
    }
    const before=submissions().length;
    await run("startSmartPayment()");
    assert.equal(submissions().length,before+1);
    const body=submissions().at(-1)[1];
    assert.equal(body.invoice,targets[i]);
    assert.equal(body.amount_sat,i%2===1?37:null);
    assert.equal(results.at(-1)[0],i>=2?"pay.summary.amp_invoice_paid":"pay.summary.invoice_paid");
    assert.equal(results.at(-1)[1][1],i%2===1?"pay.summary.invoice_amount_entered":"pay.summary.invoice_amount_from_invoice");
    assert.equal(statuses.at(-1),i>=2?"toast.amp_invoice_paid":"toast.invoice_paid");
    assert.equal(!!body.amp_confirmation,i>=2);
  }
  // Old preview must not override a newly selected invoice.
  let finish;
  pendingPreview={target:targets[2],promise:new Promise(resolve=>finish=resolve)};
  input.value=targets[2];run("updatePayUiForInput()");
  const old=run("loadPayPreview()");
  await select(1);
  amount.value="99";
  finish(previews[targets[2]]);await old;
  assert.equal(amount.value,"99");assert.equal(amount.disabled,false);
  // A fresh input with missing or pending preview cannot bypass amount validation.
  input.value=targets[3];run("updatePayUiForInput()");
  const before=submissions().length;
  await run("startSmartPayment()");
  assert.equal(amount.disabled,false);assert.equal(submissions().length,before);
  amount.value="37";approved=false;
  await run("startSmartPayment()");
  assert.equal(submissions().length,before);
  assert.match(confirms.at(-1),/pay\.amp\.confirm.*37.*37000/);
  assert.equal(errors.length,0);
  console.log("BOLT11 UI: four invoice variants, seven transitions, invalid amounts, stale preview and AMP cancellation passed");
})().catch(err=>{console.error(err);process.exitCode=1;});
