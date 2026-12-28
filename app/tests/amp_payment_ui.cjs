/* Directly execute the production payment function with controlled responses. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(__dirname, "../frontend/admin/index.html"), "utf8");
const start = html.indexOf("      async function payBolt11Flow()");
const end = html.indexOf("      let paymentInProgress", start);
assert(start > 0 && end > start);
const code = html.slice(start, end);
const prepared = {amp_confirmation:"synthetic", amp_previous_attempt:"previous",
  amount_msat:"21001", fee_limit_sat:5000, previously_paid:true};
const success = {raw_output:'{"mode":"amp"}'};

async function run({preview=true, confirm=true, responses=[], switched=false, backend="lnd-default"}={}) {
  const calls = [], messages = [], errors = [], statuses = [];
  const input = {value:"lnbc-fixture"}, amount={value:""}, button={disabled:false};
  const ctx = {
    window:{LightningBackend:{id:backend}, __t:(key,args)=> key + (args ? JSON.stringify(args) : ""),
      confirm:(msg)=>{messages.push(msg); return confirm;}},
    currentBolt11Preview:()=>preview ? {amp:true,amountless:false}:null,
    payOfferInput:input,payAmountInput:amount,payOfferBtn:button,
    normalizePaymentInput:(x)=>x, setUiText:()=>{}, setStatus:(x)=>statuses.push(x),
    getCookie:()=>"csrf", readJsonOrThrow:async (x)=>x, safeJsonParse:JSON.parse,
    renderSuccessOutput:()=>{}, errorToMessage:(e)=>e.message, showErrorDetail:(e)=>errors.push(e),
    fetch:async (url, opts)=>{
      calls.push([url,JSON.parse(opts.body)]);
      assert.equal(opts.headers["X-CSRF-Token"], "csrf");
      const data=responses.shift();
      if(switched && url.endsWith("/prepare")) input.value="changed";
      if(data instanceof Error) throw data;
      assert(data);
      return data;
    },
  };
  vm.createContext(ctx);
  await vm.runInContext(code+"\npayBolt11Flow()",ctx);
  assert(!button.disabled);
  return {calls,messages,errors,statuses};
}

(async()=>{
  // Exercise the real typed-error translator before its use in the flow.
  const readStart=html.indexOf("      async function readJsonOrThrow(response)");
  const readEnd=html.indexOf("      function safeJsonParse", readStart);
  assert(readStart > 0 && readEnd > readStart);
  const reader=vm.runInNewContext(html.slice(readStart,readEnd)+"\nreadJsonOrThrow",
    {window:{__t:key=>key}});
  await assert.rejects(reader({ok:false,status:400,text:async()=>JSON.stringify({
    detail:{code:"amp_expired",message:"This AMP invoice has expired."}
  })}), error=>error.code==="amp_expired" && error.message==="payment_error.amp_expired");
  let r=await run({responses:[prepared,success]});
  assert.deepEqual(r.calls.map(x=>x[0]),["/api/pay-amp/prepare","/api/pay-bolt11"]);
  assert.equal(r.calls[1][1].amp_confirmation,"synthetic");
  assert.equal(r.calls[1][1].amp_previous_attempt,"previous");
  assert.match(r.messages[0],/confirm_again.*21\.001.*21001/);
  assert.equal(r.errors.length,0);
  r=await run({responses:[prepared],confirm:false});
  assert.equal(r.calls.length,1);
  r=await run({responses:[prepared],switched:true});
  assert.equal(r.calls.length,1);
  assert.equal(r.messages.length,0);
  r=await run({responses:[prepared,new Error("lost response")]});
  assert.equal(r.calls.length,2);
  assert.deepEqual(r.errors,["payment_error.amp_unresolved"]);
  const expired=Object.assign(new Error("payment_error.amp_expired"),{code:"amp_expired"});
  r=await run({responses:[expired]});
  assert.equal(r.calls.length,1);
  assert.equal(r.messages.length,0);
  assert.deepEqual(r.errors,["payment_error.amp_expired"]);
  r=await run({responses:[prepared,expired]});
  assert.equal(r.calls.length,2);
  assert.deepEqual(r.errors,["payment_error.amp_expired"]);
  const need=Object.assign(new Error("not sent"),{code:"amp_confirmation_required"});
  r=await run({preview:false,responses:[need,prepared,success]});
  assert.deepEqual(r.calls.map(x=>x[0]),["/api/pay-bolt11","/api/pay-amp/prepare","/api/pay-bolt11"]);
  r=await run({preview:false,responses:[new Error("lost response")]});
  assert.equal(r.calls.length,1);
  r=await run({preview:false,responses:[success]});
  assert.equal(r.calls.length,1);
  assert.equal(r.messages.length,0);
  r=await run({backend:"phoenixd-test"});
  assert.equal(r.calls.length,0);
  assert.deepEqual(r.errors,["payment_error.amp_incompatible"]);
  console.log("AMP UI: 10 scenarios passed");
})().catch(err=>{console.error(err);process.exitCode=1;});
