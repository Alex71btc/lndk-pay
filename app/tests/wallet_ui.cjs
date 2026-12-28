/* Execute the shipped wallet controller with an isolated DOM and API fixture. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const crypto = require('node:crypto');
let completed=false;
process.on('beforeExit',()=>{if(!completed){console.error('Wallet UI scenario did not complete');process.exitCode=1;}});
const nodes = new Map(), windowEvents = new Map(), documentEvents = new Map();
let lang = 'en', nextBalance = null, nextPrice = null, confirmResolve, walletNetwork='mainnet', blockExplorerStorage=false, feeFail=false, nextFees=null, feeAge=0, fallbackCopySuccess=true;
const fixtureQr = 'data:image/png;base64,aW1hZ2U=';
let receiveQr = fixtureQr;
const requests = [], locals = new Map(), sessions = new Map(), copied = [];
const privacyScenario=process.argv[3]==='privacy';
if(privacyScenario) {locals.set('bolt12pay.wallet.privacy.hidden','1');locals.set('bolt12pay.wallet.privacy.collapsed','1');locals.set('bolt12pay.wallet.explorer_url.mainnet','http://mempool.local:3006/mempool/');}
const store = map => ({getItem:key=>map.get(key)??null,setItem:(key,value)=>{if(map===locals&&blockExplorerStorage&&key.startsWith('bolt12pay.wallet.explorer_url.'))throw new Error('Storage unavailable');map.set(key,String(value));},removeItem:key=>map.delete(key)});
class Element {
  constructor(tag='div') {this.tagName=tag;this.children=[];this.dataset={};this.style={};this.attributes={};this.events=new Map();this.value='';this.hidden=false;this.disabled=false;this.checked=false;this.isConnected=false;this.open=false;this._text='';}
  set id(id) {this._id=id;nodes.set(id,this);} get id(){return this._id;}
  set textContent(value){this._text=String(value);this.children=[];} get textContent(){return this._text+this.children.map(el=>el.textContent).join('');}
  set innerHTML(value){this.html=value;this.children=[];const stack=[this];const re=/<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>/g;let match;
    while((match=re.exec(value))) {const [,close,tag,raw]=match;if(close){if(stack.length>1)stack.pop();continue;}
      const el=new Element(tag);for(const [,name,value] of raw.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) {if(name==='id')el.id=value;else if(name==='value')el.value=value;else if(name==='type')el.type=value;else if(name==='hidden')el.hidden=true;else if(name.startsWith('data-'))el.dataset[name.slice(5).replace(/-([a-z])/g,(_,c)=>c.toUpperCase())]=value;}
      stack.at(-1).appendChild(el);if(!['input','img','br'].includes(tag))stack.push(el);
    }
  }
  setAttribute(name,value){this.attributes[name]=value;}
  removeAttribute(name){delete this.attributes[name];}
  appendChild(child){if(child.parent)child.parent.children=child.parent.children.filter(c=>c!==child);this.children.push(child);child.parent=this;child.connect(this.isConnected);return child;}
  get parentElement(){return this.parent;}
  get firstElementChild(){return this.children[0]||null;}
  append(...children){children.forEach(child=>this.appendChild(child));}
  replaceChildren(...children){this._text='';this.children=[];this.append(...children);}
  connect(value){this.isConnected=value;this.children.forEach(child=>child.connect(value));}
  remove(){this.connect(false);for(const el of [this,...this.all()])if(el.id&&nodes.get(el.id)===el)nodes.delete(el.id);if(this.parent)this.parent.children=this.parent.children.filter(c=>c!==this);}
  all(){return this.children.flatMap(child=>[child,...child.all()]);}
  querySelectorAll(selector){return this.all().filter(el=>selector==='input:checked'?el.tagName==='input'&&el.checked:selector==='input'?el.tagName==='input':selector==='[data-wallet-current]'?el.dataset.walletCurrent!==undefined:selector==='[data-wallet-historical]'?el.dataset.walletHistorical!==undefined:selector==='details[data-wallet-txid]'?el.tagName==='details'&&el.dataset.walletTxid!==undefined:selector==='details[data-wallet-txid][open]'?el.tagName==='details'&&el.dataset.walletTxid!==undefined&&el.open:selector==='details[data-wallet-outputs][open]'?el.tagName==='details'&&el.dataset.walletOutputs!==undefined&&el.open:false);}
  addEventListener(event,handler){if(!this.events.has(event))this.events.set(event,[]);this.events.get(event).push(handler);}
  dispatchEvent(event){for(const handler of this.events.get(event.type)||[])handler(event);}
  click(){
    if(this.download) downloads.push(this.download);
    else {this.onclick?.();for(const handler of this.events.get('click')||[])handler();}
  }
  showModal(){this.open=true;this.modalShows=(this.modalShows||0)+1;}
  close(){if(!this.open)return;this.open=false;setImmediate(()=>(this.events.get('close')||[]).forEach(fn=>fn()));}
  getBoundingClientRect(){return {left:100,right:700,top:100,bottom:700};}
  scrollIntoView(){this.scrolled=true;}
  focus(){document.activeElement=this;}
  select(){this.selected=true;}
  setSelectionRange(start,end){this.selection=[start,end];}
  get options(){return this.children;}
}
const body=new Element('body');body.connect(true);
for(const id of ['receivePaymentBtn','payOfferInput','payAmountInput','payFiatPreview','walletSign','walletOverview','walletToggle','walletContents','walletPreferences','walletPrivacyToggle','walletBackendName','walletBackendIcon','walletNodeIdentity','walletNodeColor','walletNodeAlias','walletLightning','walletOnchain','walletOnchainToggle','walletOnchainActions','walletOnchainLabel','walletBreakdown','walletRateInfo','walletRateFallback','walletProvider','walletDetails','walletPendingReceipts','walletExplorerForm','walletExplorerUrl','walletExplorerSave','walletExplorerEnabled','walletExplorerNetwork','walletExplorerHelp','walletExplorerMessage','walletExplorerCaNotice','walletExplorerCaNoticeTitle','walletExplorerCaNoticeText','walletExplorerCaNoticeAction','walletActivityCertificateNotice','walletActivityCertificateAction','walletExplorerTrust','walletExplorerCaScope','walletExplorerCaStatus','walletExplorerCaFile','walletExplorerCaImport','walletExplorerCaRemove','walletExplorerCaMessage','walletMessage','walletRefresh','walletReceive','walletSend','walletActivity','walletUnit','walletCurrency','onchainActivitySection','walletActivityHint','walletPendingDeposit','walletDepositWatch','walletWatchSource','walletWatchStatus','walletWatchAddresses','walletWatchImport','walletWatchAddress','walletWatchAdd','walletActivityList','walletActivityBackendPicker',
      'walletActivityLnd','walletActivityPhoenix',
      'walletActivityActiveTools','walletActivityOtherHint',
      'walletActivityExportForm','walletActivityExportFrom',
      'walletActivityExportTo','walletActivityExportDownload',
      'walletActivityExportStatus','txHistoryList','walletLightningTransfers','txHistoryWallet','txHistorySearchInput','txHistorySection']){const el=new Element();el.id=id;body.appendChild(el);}
for(const value of ['eur','usd']){const el=new Element('option');el.value=value;nodes.get('walletCurrency').appendChild(el);}
const document={body,documentElement:new Element('html'),hidden:false,cookie:'csrf_token=fixture',getElementById:id=>body.all().find(el=>el.id===id&&el.isConnected)||null,createElement:tag=>new Element(tag),
  querySelector:selector=>selector.includes("QrDialog[open]") || selector.includes("receiveQrZoom[open]")
    ? body.all().find(n=>n.open && ["paymentQrDialog","walletDialog receiveQrZoom"].includes(n.className)) || null : null,
  querySelectorAll:selector=>body.querySelectorAll(selector),addEventListener:(name,fn)=>documentEvents.set(name,fn),
  execCommand:command=>{
    assert.equal(command,'copy');const selected=document.activeElement;
    assert.equal(selected.tagName,'textarea');assert.equal(selected.selected,true);
    const modal=document.getElementById('walletDialog');
    assert.equal(selected.parent,modal || body,'copy fallback remains inside the active modal');
    if(fallbackCopySuccess)copied.push(selected.value);return fallbackCopySuccess;
  }};
const window={__t:(key,values={})=>`${lang}:${key}`+Object.values(values).join(' '),getLang:()=>lang,LightningBackend:{id:null},
  addEventListener:(name,fn)=>{if(!windowEvents.has(name))windowEvents.set(name,[]);windowEvents.get(name).push(fn);},
  dispatchEvent:event=>{for(const fn of windowEvents.get(event.type)||[])fn(event);},applyTranslations:()=>{}};
let prepared={token:'fixture-token-1234567890',backend_id:'phoenixd-ui',status:'prepared',network:'mainnet',address:'1BoatSLRHtKNngkdXEeobR76b53LETtpyT',amount_sat:10000,fee_rate:2,fee_sat:null,fee_estimate_available:false,inputs:null};
let activeIntent=null,nextIntent=null,quoteNumber=0,intentConfirmationStatus='pending',intentConfirmations=0,pendingIntents=[];
let fiatHistory={items:[]};
let onchainFiat={value:'0.4',currency:'EUR',day:'2026-01-01',source:'Kraken',rate:'40000',basis:'daily_open'};
let parseTargetResult=null,receiveOptionsResult=null,invoiceResult=null,offerResult=null,aliasResult=null;
let publishedStandard=null;
let activityFeed={items:[],incoming_detail_available:false};
let focusedActivity=null;
let activityFeeds=null,nextBump=null;
const downloads=[];
let nativeSwapin=null;
let bumpQuote=null,bumpResultStatus="submitted";
let bumpCurrentRate=0,feeRates=null,bumpScope='output',nextSignature=null,notificationBackend='phoenixd-other',notificationNetwork='signet';
let watched={enabled:false,source:null,checked_at:null,error:null,partial:false,addresses:[]};
let nextWatch=null,nextActivity=null,spliceEvents=[];
const explorerPreferences=new Map();let explorerRevision=0;
function explorerPreference(network) {
  if(explorerPreferences.has(network))return explorerPreferences.get(network);
  if(!explorerPreferences.size && watched.source)return {configured:false,legacy:true,revision:null,source:watched.source,enabled:watched.enabled};
  const path={mainnet:'',testnet:'testnet/',testnet4:'testnet4/',signet:'signet/'}[network];
  return {configured:false,revision:null,source:path===undefined?null:'https://mempool.space/'+path,enabled:path!==undefined};
}

const spliceToasts=[],withdrawalToasts=[],copyToasts=[];window.addEventListener('lightning:toast',event=>{
  const message=event.detail.message;
  if(message.includes('wallet.address_copied') || message.includes('wallet.node_id_copied')) copyToasts.push(event.detail);
  if(message.includes('wallet.splice_toast') || message.includes('wallet.splice_many_toast')) spliceToasts.push(message);
  if(message.includes('wallet.withdrawal_')) withdrawalToasts.push(message);
});
async function fetch(url,options={}){
  const payload=options.body?JSON.parse(options.body):null;requests.push({url,payload,options});let value;
  if(url.includes('/overview?')){
    const id=new URL(url,'http://fixture').searchParams.get('backend_id');
    if(nextBalance){const pending=nextBalance;nextBalance=null;return pending;}
    value={backend_id:id,network:walletNetwork,explorer:explorerPreference(walletNetwork),version:'0.9.1',lightning_sat:id==='lnd-default'?1000:2222,onchain_sat:300,fee_credit_sat:50,splice_events:spliceEvents,swapin:id==='lnd-default'?null:nativeSwapin,
      node_alias:id==='lnd-default'?'Fixture LND ⚡':null,node_color:id==='lnd-default'?'#a84fb0':null,node_id:id==='lnd-default'?'02'+'42'.repeat(32):'03'+'11'.repeat(32)};
  }else if(url.includes('/rate?')){
    if(nextPrice){const pending=nextPrice;nextPrice=null;return pending;}
    const provider=new URL(url,'http://fixture').searchParams.get('provider');
    value={quote:{rate:provider==='coinbase'?'60000':'50000',source:provider==='coinbase'?'Coinbase':'Kraken',fetched_at:Math.floor(Date.now()/1000)}};
  }
  else if(url.endsWith('/currencies'))value={currencies:['eur','usd','pln']};
  else if(url.includes('/activity/fiat-history?')) {
    const params=new URL(url,'http://fixture').searchParams;
    const rows=[...(activityFeeds?.[params.get('backend_id')]?.items || []),...activityFeed.items];
    value={backend_id:params.get('backend_id'),network:walletNetwork,items:rows.filter(row=>row.txid===params.get('txid')).map(row=>({...row,fiat:onchainFiat}))};
  }
  else if(url.includes('/fiat-history?'))value=fiatHistory;
  else if(url.endsWith('/parse-target')) {
    if(parseTargetResult) return await parseTargetResult;
    const uri=new URL(payload.target.startsWith('bitcoin:')?payload.target:'bitcoin:'+payload.target);
    const amount=uri.searchParams.get('amount');
    value={backend_id:payload.backend_id,network:walletNetwork,address:uri.pathname,
      amount_sat:amount===null?payload.amount_sat:Number(amount)*100000000,lightning:uri.searchParams.get('lightning')};
  }
  else if(url.includes('/receive-options?')) {
    if(receiveOptionsResult) return await receiveOptionsResult;
    const selected=new URL(url,'http://fixture').searchParams.get('backend_id');
    value={backend_id:selected,amp_available:process.argv[3]==='receive-amp' && selected==='lnd-default',standard:{offer:'lno1standard',address:'bolt12@example.com',backend_id:selected,available:true},
      standard_assignment:{required:false,address:'',backends:[],can_republish:false},
      bip353_aliases:[],bip353_alias_creation_available:false,
      lnurl:{address:'lnurl@example.com',backend_id:selected,available:true},
      aliases:[{name:'existing',lnurl_address:'existing@example.com',backend_id:selected},{name:'foreign',lnurl_address:'foreign@example.com',backend_id:'phoenixd-old'}],alias_creation_available:true};
    if(publishedStandard) value.standard=selected===publishedStandard.backend_id
      ? publishedStandard : {backend_id:selected,available:false};
  }
  else if(url==='/api/create-invoice') {if(invoiceResult?.then)return await invoiceResult;value=invoiceResult || {payment_request:'lnbc10n1fixture',payment_hash:'a'.repeat(64)};}
  else if(url==='/api/create-offer') {if(offerResult?.then)return await offerResult;value=offerResult || {offer:'lno1receiveoffer',raw_output:''};}
  else if(url==='/api/alias') {
    if(aliasResult?.then)return await aliasResult;
    value=aliasResult || {backend_id:payload.backend_id,name:payload.name,lnurl_address:payload.name+'@example.com',
      published:payload.publish_dns,bip353_address:payload.publish_dns?payload.name+'@example.com':null,
      last_offer:payload.publish_dns?'lno1newaliasoffer':null};
  }
  else if(url==='/api/receive/standard/republish') {
    publishedStandard={offer:'lno1assigned',address:payload.address,backend_id:payload.backend_id,available:true};
    value={ok:true,backend_id:payload.backend_id,standard:publishedStandard};
    receiveOptionsResult=null;
  }
  else if(url.includes('/intents?'))value={items:pendingIntents};
  else if(url.endsWith('/receive')) {
    if(payload.backend_id!=='lnd-default'&&!watched.addresses.some(a=>a.address===prepared.address))watched.addresses.push({address:prepared.address,origin:'phoenixd'});
    value={backend_id:payload.backend_id,network:walletNetwork,address:prepared.address,uri:'bitcoin:'+prepared.address,kind:payload.backend_id==='lnd-default'?'receive':'swapin',qr_data:receiveQr};
  }
  else if(url.includes('/receive-addresses?'))value={backend_id:'phoenixd-ui',network:walletNetwork,watch:watched};
  else if(url.endsWith('/receive-addresses/live'))value={backend_id:payload.backend_id,network:walletNetwork,watch:{...watched,live_address:payload.address},qr_data:receiveQr};
  else if(url.endsWith('/receive-addresses/remove')) {watched={...watched,addresses:watched.addresses.filter(a=>a.address!==payload.address)};value={network:walletNetwork,watch:watched};}
  else if(url.endsWith('/receive-addresses')) {watched={...watched,addresses:[...watched.addresses,{address:payload.address,origin:'manual'}]};value={network:walletNetwork,watch:watched};}
  else if(url.endsWith('/explorer')) {
    if(nextWatch){const pending=nextWatch;nextWatch=null;return pending;}
    const previous=explorerPreference(walletNetwork);
    let preference=previous;
    if(!payload.initialize || !previous.configured) {
      const preserve=payload.initialize && previous.legacy;
      const source=preserve?previous.source:payload.explorer_url || ({mainnet:'https://mempool.space/',testnet:'https://mempool.space/testnet/',testnet4:'https://mempool.space/testnet4/',signet:'https://mempool.space/signet/'}[walletNetwork] || null);
      preference={configured:true,revision:String(++explorerRevision),source,enabled:preserve?previous.enabled:payload.enabled,ca_fingerprint:source===previous.source?previous.ca_fingerprint:null};
      explorerPreferences.set(walletNetwork,preference);
    }
    if(watched.source!==preference.source)watched={...watched,checked_at:null,error:null,live_error:null};
    watched={...watched,enabled:preference.enabled,source:preference.source};
    value={backend_id:payload.backend_id,network:walletNetwork,explorer:preference,watch:payload.backend_id==='lnd-default'?null:watched};
  }
  else if(url.endsWith('/explorer-certificate')) {
    const previous=explorerPreference(walletNetwork);
    const preference={...previous,revision:String(++explorerRevision),ca_fingerprint:payload.certificate?'f'.repeat(64):null};
    explorerPreferences.set(walletNetwork,preference);
    watched={...watched,error:null,live_error:null};
    value={backend_id:payload.backend_id,network:walletNetwork,explorer:preference,watch:payload.backend_id==='lnd-default'?null:watched};
  }
  else if(url.endsWith('/fees')) {
    if(nextFees) {const pending=nextFees;nextFees=null;return pending;}
    if(feeFail) return response({detail:{code:'wallet.fee_suggestions_unavailable'}},false);
    value={backend_id:payload.backend_id,network:walletNetwork,source:new URL('api/v1/fees/recommended',explorerPreference(walletNetwork).source||payload.explorer_url||'https://mempool.space/').href,fetched_at:Math.floor(Date.now()/1000)-feeAge,
      rates:feeRates || {fast:{rate:'5.2',fee_rate:6},medium:{rate:'3',fee_rate:3},slow:{rate:'1.2',fee_rate:2},economy:{rate:'0.4',fee_rate:1}},minimum_rate:'0.1'};
  }
  else if(url.includes('/utxos?'))value={items:[{outpoint:'a'.repeat(64)+':0',amount_sat:20000,confirmations:3},{outpoint:'b'.repeat(64)+':1',amount_sat:30000,confirmations:0}]};
  else if(url.includes('/acceleration/options?')) {
    const params=new URL(url,'http://fixture').searchParams;
    const phoenix=params.get('backend_id')!=='lnd-default';
    value={backend_id:phoenix?'phoenixd-ui':'lnd-default',network:'mainnet',parent_txid:params.get('txid'),scope:phoenix?'channel':bumpScope,budget_supported:!phoenix,original_rate:1,original_fee_sat:143,
      outputs:phoenix||bumpScope==='transaction'?[]:[{outpoint:'d'.repeat(64)+':1',amount_sat:812818,method:'cpfp',current_rate:bumpCurrentRate}]};
  }
  else if(url.endsWith('/acceleration/prepare')) {
    bumpQuote={backend_id:payload.backend_id,parent_txid:payload.txid,network:'mainnet',token:'acceleration-fixture-token',status:'prepared',scope:payload.backend_id==='lnd-default'?bumpScope:'channel',method:bumpScope==='transaction'?'rbf':'cpfp',fee_rate:payload.fee_rate,budget_sat:payload.budget_sat,original_fee_sat:143};
    if(bumpScope==='transaction')Object.assign(bumpQuote,{fee_sat:1000,additional_fee_sat:857,recipient_amount_sat:9847,added_inputs:['a'.repeat(64)+':1'],change_sat:29143});value=bumpQuote;
    if(nextBump){const pending=nextBump;nextBump=null;return pending;}
  }
  else if(url.endsWith('/acceleration/confirm')) {bumpQuote={...bumpQuote,status:bumpResultStatus};value=bumpQuote;}
  else if(url.endsWith('/acceleration/cancel'))value={...bumpQuote,status:'cancelled'};
  else if(url.includes('/acceleration/')) {bumpQuote={...bumpQuote,status:bumpResultStatus};value=bumpQuote;}
  else if(url.endsWith('/prepare')) {
    const subtract=payload.subtract_fee===true,fee=payload.backend_id==='lnd-default'?250:null,entered=payload.amount_sat||10000;
    activeIntent={...prepared,token:prepared.token+'-'+(++quoteNumber),backend_id:payload.backend_id,inputs:payload.utxos,subtract_fee:subtract,requested_amount_sat:entered,
      amount_sat:entered-(subtract?fee:0),fee_sat:fee,total_sat:fee===null?null:entered+(subtract?0:fee),fee_estimate_available:fee!==null};
    value=activeIntent;
  }
  else if(url.endsWith('/confirm'))return new Promise(resolve=>{confirmResolve=()=>resolve(response({...activeIntent,status:'broadcast',txid:'c'.repeat(64)}));});
  else if(url.includes('/intent/')){
    if(nextIntent){const pending=nextIntent;nextIntent=null;return pending;}
    value={...(activeIntent||prepared),status:'broadcast',txid:'c'.repeat(64),confirmation_status:intentConfirmationStatus,confirmations:intentConfirmations};
  }
  else if(url.includes('/cancel'))value={...prepared,status:'cancelled'};
  else if(url.endsWith('/sign-message')) {
    if(nextSignature){const pending=nextSignature;nextSignature=null;return pending;}
    value={backend_id:payload.backend_id,network:'mainnet',node_id:'02'+'42'.repeat(32),message:payload.message,signature:'y'.repeat(104)};
  }
  else if(url.includes('/notifications/')) value={backend_id:notificationBackend,network:notificationNetwork,items:[{txid:'f'.repeat(64),direction:'outgoing',amount_sat:1424,recipient_amount_sat:1000,fee_sat:424,status:'confirmed',confirmations:2,kind:'splice_out',outputs:[]}]};
  else if(url.includes('/activity/export.csv?')) {
    return {
      ok:true,
      headers:{get:name=>({
        'content-type':'text/csv',
        'x-wallet-history-partial':'0',
        'x-wallet-history-unknown-dates':'0',
      })[name.toLowerCase()] || null},
      blob:async()=>new Blob(['txid,amount_sat\\nfixture,1000']),
    };
  }
  else if(url.includes('/activity?')) {
    if(nextActivity){const pending=nextActivity;nextActivity=null;return pending;}
    const parsed=new URL(url,'http://fixture');
    const backend=parsed.searchParams.get('backend_id');
    const feed=parsed.searchParams.get('focus_txid') && focusedActivity
      ? focusedActivity : activityFeeds?.[backend] || activityFeed;
    value={...feed,items:feed.items.map(item=>bumpQuote && item.txid===bumpQuote.parent_txid?{...item,acceleration:bumpQuote}:item),
      backend_id:backend,watch:backend==='lnd-default'?null:watched,
      explorer:explorerPreference(feed.network || walletNetwork)};
  }
  else throw new Error(url);
  return response(value);
}
const response=(value,ok=true)=>({ok,status:ok?200:502,json:async()=>value});
const timers=[],intervals=[];
const context={window,document,fetch,crypto,localStorage:store(locals),sessionStorage:store(sessions),
  URLSearchParams,URL,Blob,Intl,Date,Map,Promise,QRCode:function(){},navigator:{clipboard:{writeText:async value=>{copied.push(value);}}},
  CustomEvent:class{constructor(type,{detail}={}){this.type=type;this.detail=detail;}},Event:class{constructor(type){this.type=type;}},
  MutationObserver:class{observe(){}},setInterval:fn=>intervals.push(fn),
  setTimeout:(fn,delay)=>{fn.delay=delay;timers.push(fn);return fn;},
  clearTimeout:fn=>{const index=timers.indexOf(fn);if(index>=0)timers.splice(index,1);}};
if(process.argv[3]==='status-recovery') {
  const shared=fs.readFileSync(path.join(path.dirname(process.argv[2]),'lightning-backend.js'),'utf8');
  const helpers=shared.slice(shared.indexOf('  let observationSequence = 0;'),shared.indexOf('  const expectedState ='));
  vm.runInNewContext(`
    const current={lnd_configured:true,lnd:{enabled:true,revision:'lnd-1'},phoenixd:{id:'phoenixd-ui',revision:'phoenix-1'}};
    function render() {}
    ${helpers}
    Object.assign(window.LightningBackend,{observe,report,connectionKey,
      isCurrentObservation:sample=>sample.binding===connectionKey(sample.backend_id),
      reachable:id=>current[id==='lnd-default'?'lnd_reachable':'phoenixd_reachable']??null,
      testRevision:()=>{current.lnd.revision='lnd-2';current.phoenixd.revision='phoenix-2';},
    });
  `,context);
}
const html=fs.readFileSync(path.resolve(path.dirname(process.argv[2]),'../frontend/admin/index.html'),'utf8');
const boot=html.match(/<script id="walletPrivacyBoot">([\s\S]*?)<\/script>/)[1];
vm.runInNewContext(boot,context);
if(privacyScenario) {
  assert.equal(document.documentElement.dataset.walletHidden,'1','mask flag must be applied before wallet script');
  assert.equal(document.documentElement.dataset.walletCollapsed,'1','collapse flag must be applied before first paint');
}
vm.runInNewContext(fs.readFileSync(path.join(path.dirname(process.argv[2]),'qr-dialog.js'),'utf8'),context);
context.QrDialog=window.QrDialog;
vm.runInNewContext(fs.readFileSync(process.argv[2],'utf8'),context);
const el=id=>nodes.get(id),flush=()=>new Promise(resolve=>setImmediate(resolve));
async function tick(){await flush();await flush();}
function switchBackend(id){window.LightningBackend.id=id;window.dispatchEvent({type:'lightning:backend-changed',detail:{backend_id:id}});}
(async()=>{
  el('walletOnchainActions').hidden=true;
  await documentEvents.get('DOMContentLoaded')();
  if(process.argv[3]==='historical-retry-budget') {
    const key=window.Bolt12Wallet.identity({backend_id:'lnd-default',direction:'incoming',payment_hash:'pending-fixture'});
    const historic=new Element();historic.dataset.walletHistorical=key;historic.dataset.paymentStatus='settled';el('txHistoryList').appendChild(historic);
    fiatHistory={items:[{backend_id:'lnd-default',direction:'incoming',payment_hash:'pending-fixture',fiat:{currency:'EUR',value:null,pending:true}}]};
    const before=requests.filter(r=>r.url.includes('/fiat-history?')).length;
    window.Bolt12Wallet.loadHistoryFiat(new URLSearchParams({limit:'47'}),[{}]);await tick();
    for(const delay of [2000,4000]) {
      const timer=timers.find(fn=>fn.delay===delay);
      assert.ok(timer,`missing retry after ${delay} ms`);
      timers.splice(timers.indexOf(timer),1);timer();await tick();
    }
    assert.equal(requests.filter(r=>r.url.includes('/fiat-history?')).length-before,3);
    assert.ok(!timers.some(fn=>[2000,4000,6000].includes(fn.delay)),'retry budget is finite');
    assert.ok(historic.textContent.includes('historical_pending'),historic.textContent);
    completed=true;return;
  }
  if(process.argv[3]==='historical-intraday') {
    const key=window.Bolt12Wallet.identity({backend_id:'lnd-default',direction:'incoming',payment_hash:'time-fixture'});
    const historic=new Element();historic.dataset.walletHistorical=key;historic.dataset.paymentStatus='settled';el('txHistoryList').appendChild(historic);
    const quote={currency:'EUR',day:'2026-12-10',value:'9.61',source:'Kraken',rate:'45761.90',basis:'minute_close',reference_at:1796903760,interval_seconds:60,time_basis:'settled',upgraded_from:{rate:'43540.30',basis:'daily_open'}};
    fiatHistory={items:[{backend_id:'lnd-default',direction:'incoming',payment_hash:'time-fixture',fiat:quote}]};
    window.Bolt12Wallet.loadHistoryFiat(new URLSearchParams({limit:'50'}),[{}]);await tick();
    assert.ok(historic.textContent.includes('€9.61'),historic.textContent);
    assert.ok(historic.textContent.includes('minute_close'));
    assert.ok(historic.textContent.includes('UTC'));
    assert.ok(!historic.textContent.includes('reference_upgrade'));
    assert.ok(!historic.textContent.includes('43,540.30'),'Previous daily rate is retained in data, not presented as a second payment rate');
    assert.equal(quote.upgraded_from.rate,'43540.30','Display does not delete prior provenance');
    const rateDetails=historic.children.find(node=>node.tagName==='details');
    assert.ok(rateDetails);assert.equal(rateDetails.open,false);
    assert.ok(rateDetails.textContent.includes('minute_close'));
    assert.ok(!historic.children.filter(node=>node.tagName!=='details').some(node=>node.textContent.includes('minute_close')),'Technical basis is collapsed behind rate details');
    delete quote.upgraded_from;
    quote.basis='cached_spot';quote.interval_seconds=300;
    window.Bolt12Wallet.loadHistoryFiat(new URLSearchParams({limit:'49'}),[{}]);await tick();
    assert.ok(historic.textContent.includes('cached_spot'));
    assert.ok(!historic.textContent.includes('daily_open'));
    assert.equal(window.Bolt12Wallet.fiatSelection().currency,'eur');
    el('walletCurrency').value='usd';el('walletCurrency').onchange();await tick();
    assert.equal(window.Bolt12Wallet.fiatSelection().currency,'usd');
    completed=true;return;
  }
  if(process.argv[3]==='pay-fiat-preview') {
    const input=el('payAmountInput'), preview=el('payFiatPreview');
    const enter=value=>{input.value=value;input.dispatchEvent({type:'input'});};
    assert.equal(preview.hidden,true);
    enter('1000');assert.equal(preview.hidden,true,'no quote yet');
    switchBackend('lnd-default');await tick();
    assert.equal(preview.textContent,'≈ €0.50');
    const count=requests.length;
    enter('2000');assert.equal(preview.textContent,'≈ €1.00');
    for(const value of ['', '0','-1','1.5','1e3','9007199254740992']) {
      enter(value);assert.equal(preview.hidden,true);assert.equal(preview.textContent,'');
    }
    enter('1');assert.equal(preview.textContent,'≈ <€0.01');
    enter('1000');assert.equal(input.value,'1000');
    input.disabled=true;window.Bolt12Wallet.renderPayFiatPreview();assert.equal(preview.hidden,true);
    input.disabled=false;input.value='2000';window.Bolt12Wallet.renderPayFiatPreview();assert.equal(preview.textContent,'≈ €1.00');
    lang='de';window.dispatchEvent({type:'i18n:language-changed'});
    assert.equal(preview.textContent,'≈ '+new Intl.NumberFormat('de',{style:'currency',currency:'EUR'}).format(1));
    lang='en';window.dispatchEvent({type:'i18n:language-changed'});
    for(const unit of ['btc','fiat','sats']) {el('walletUnit').value=unit;el('walletUnit').onchange();assert.equal(preview.textContent,'≈ €1.00');}
    assert.equal(requests.length,count,'typing, programmatic input, language and display unit never trigger network requests');
    let complete;nextPrice=new Promise(resolve=>{complete=resolve;});
    el('walletCurrency').value='usd';el('walletCurrency').onchange();await tick();
    assert.equal(preview.hidden,true,'old currency hidden immediately');
    complete(response({quote:{rate:'50000',currency:'usd',fetched_at:Date.now()/1000}}));await tick();
    assert.equal(preview.textContent,'≈ $1.00');
    el('walletProvider').value='coinbase';el('walletProvider').onchange();await tick();
    assert.equal(preview.textContent,'≈ $1.20');
    for(const quote of [null,{rate:'50000',fetched_at:Date.now()/1000-301},{rate:'50000',fetched_at:Date.now()/1000+61},{rate:'NaN',fetched_at:Date.now()/1000},{rate:'50000',currency:'eur',fetched_at:Date.now()/1000}]) {
      nextPrice=Promise.resolve(response({quote}));await el('walletRefresh').onclick();await tick();assert.equal(preview.hidden,true);assert.equal(preview.textContent,'');
    }
    switchBackend('phoenixd-ui');await tick();assert.equal(preview.textContent,'≈ $1.20');
    assert.equal(input.value,'2000','preview never changes payment amount');
    completed=true;return;
  }
  if(process.argv[3]==='fiat-consistency') {
    switchBackend('lnd-default');await tick();
    el('walletUnit').value='fiat';el('walletUnit').onchange();
    assert.equal(window.Bolt12Wallet.amount(100000),'€50.00');
    for (const quote of [null,{rate:'50000',fetched_at:Date.now()/1000-301},{rate:'NaN',fetched_at:Date.now()/1000}]) {
      nextPrice=Promise.resolve(response({quote}));await el('walletRefresh').onclick();await tick();
      assert.equal(window.Bolt12Wallet.amount(100000),'100,000 sats');
      assert.ok(!el('walletLightning').textContent.includes('€'));
      assert.ok(!el('walletOnchain').textContent.includes('€'));
    }
    let complete;nextPrice=new Promise(resolve=>{complete=resolve;});
    el('walletCurrency').value='usd';el('walletCurrency').onchange();await tick();
    assert.equal(window.Bolt12Wallet.amount(100000),'100,000 sats');
    complete(response({quote:{rate:'50000',currency:'eur',fetched_at:Date.now()/1000}}));await tick();
    assert.equal(window.Bolt12Wallet.amount(100000),'100,000 sats','wrong-currency quote cannot be relabelled');
    await el('walletRefresh').onclick();await tick();assert.equal(window.Bolt12Wallet.amount(100000),'$50.00');
    switchBackend('phoenixd-ui');await tick();assert.equal(window.Bolt12Wallet.amount(100000),'$50.00');
    el('walletUnit').value='btc';el('walletUnit').onchange();assert.equal(window.Bolt12Wallet.amount(-1),'-0.00000001 BTC');
    completed=true;return;
  }
  if(process.argv[3]==='status-recovery') {
    const health=window.LightningBackend;
    for(const id of ['lnd-default','phoenixd-ui']) {
      switchBackend(id);await tick();
      assert.equal(health.reachable(id),true);
      assert.notEqual(el('walletLightning').textContent,'—');
      const count=requests.length;
      health.report(health.observe(id),false);
      assert.equal(el('walletLightning').textContent,'—','known old balance is cleared when another native read confirms an outage');
      assert.equal(requests.length,count,'failure does not start another timer or probe');
      intervals[0]();await tick();
      assert.equal(health.reachable(id),true,'wallet recovery repairs the shared header status');
      let finishOld;nextBalance=new Promise(resolve=>{finishOld=resolve;});
      intervals[0]();await tick();
      health.report(health.observe(id),false);
      finishOld(response({backend_id:id,network:'mainnet',lightning_sat:999999,onchain_sat:999999}));await tick();
      assert.equal(el('walletLightning').textContent,'—','a pre-outage response is not a current confirmation');
      intervals[0]();await tick();
      assert.equal(health.reachable(id),true);
      assert.notEqual(el('walletLightning').textContent,'999,999 sats');
      health.testRevision();switchBackend(id);await tick();
      assert.equal(health.reachable(id),true,'the same selected ID reads fresh data after a connection revision');
    }
    assert.equal(intervals.length,2);
    completed=true;console.log('Native status: stale balances, native recovery and connection revisions passed.');
    return;
  }
  if(process.argv[3]==='balance-recovery') {
    const snapshot=(id,sats)=>({backend_id:id,network:'mainnet',lightning_sat:sats,onchain_sat:300});
    for(const id of ['lnd-default','phoenixd-ui']) {
      switchBackend(id);await tick();
      const readCount=()=>requests.filter(r=>r.url.includes('/overview?')).length;
      const timerCount=intervals.length;
      // Outages are unknown, never actual zero balances.
      nextBalance=Promise.resolve({ok:false,status:502,json:async()=>({detail:{code:'wallet.unavailable'}})});
      await el('walletRefresh').onclick();await tick();
      assert.equal(el('walletLightning').textContent,'—');
      assert.ok(el('walletMessage').textContent.includes('wallet.unavailable'));
      let finishSlowPrice;
      nextPrice=new Promise(resolve=>{finishSlowPrice=resolve;});
      nextBalance=Promise.resolve({ok:false,status:502,json:async()=>({detail:{code:'wallet.unavailable'}})});
      intervals[0]();await tick();
      const failedReads=readCount();
      nextBalance=Promise.resolve(response(snapshot(id,24254236)));
      intervals[0]();await tick();
      assert.equal(readCount(),failedReads+1,'normal polling can recover while an older price lookup is pending');
      assert.equal(el('walletLightning').textContent,'24,254,236 sats');
      finishSlowPrice(response({quote:{rate:'1',source:'obsolete',fetched_at:Math.floor(Date.now()/1000)}}));await tick();
      // A recovered backend response paints while its fiat provider is slow.
      let finishPrice;nextPrice=new Promise(resolve=>{finishPrice=resolve;});
      nextBalance=Promise.resolve(response(snapshot(id,24255236)));
      const recovered=el('walletRefresh').onclick();await tick();
      assert.equal(el('walletLightning').textContent,'24,255,236 sats');
      finishPrice(response({quote:{rate:'50000',source:'Kraken',fetched_at:Math.floor(Date.now()/1000)}}));
      await recovered;
      // A manual Refresh must issue a new read rather than adopt a pre-outage response.
      let finishOld;nextBalance=new Promise(resolve=>{finishOld=resolve;});
      intervals[0]();await tick();const count=readCount();
      nextBalance=Promise.resolve(response(snapshot(id,24256236)));
      await el('walletRefresh').onclick();await tick();
      assert.equal(readCount(),count+1);
      assert.equal(el('walletLightning').textContent,'24,256,236 sats');
      finishOld(response(snapshot(id,100)));await tick();
      assert.equal(el('walletLightning').textContent,'24,256,236 sats','late pre-recovery response is discarded');
      switchBackend(null);await tick();
      assert.equal(el('walletLightning').textContent,'—');
      nextBalance=Promise.resolve(response(snapshot(id,24257236)));
      switchBackend(id);await tick();
      assert.equal(el('walletLightning').textContent,'24,257,236 sats','resume starts a fresh read');
      assert.equal(intervals.length,timerCount,'recovery does not install another timer');
    }
    assert.ok(!requests.some(r=>r.options.method==='POST' && !r.url.endsWith('/explorer')));
    completed=true;console.log('Balance recovery: LND/Phoenixd, errors, slow prices, fresh manual reads and late replies passed.');
    return;
  }
  if(process.argv[3]==='receive-copy') {
    switchBackend('phoenixd-ui');await tick();
    const notices=[];window.addEventListener('lightning:toast',event=>notices.push(event.detail.message));
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    const standard=el('receiveStandardValues');
    assert.equal(el('receiveStandardPanel').hidden,false);
    assert.equal(standard.hidden,false);
    assert.deepEqual(standard.children.filter(n=>n.tagName==='h3').map(n=>n.dataset.i18n),
      ['receive.bip353','receive.standard_offer']);
    assert.deepEqual(standard.children.filter(n=>n.tagName==='button' && n.dataset.i18n).map(n=>n.dataset.i18n),
      ['btn.copy_address','receive.copy_offer']);
    assert.ok(!standard.all().some(n=>n.tagName==='details'));
    const values=standard.all().filter(n=>n.className==='receiveValue');
    const qrs=standard.all().filter(n=>n.className==='receiveQr');
    assert.deepEqual(qrs.map(n=>n.width),[192,320]);
    await values[1].onclick();assert.equal(copied.at(-1),'lno1standard');assert.ok(notices.at(-1).includes('toast.offer_copied'));
    qrs[0].parent.click();await el('receiveQrCopyImage').onclick();el('receiveOfferQrZoom').close();assert.equal(copied.at(-1),'bolt12@example.com');assert.ok(notices.at(-1).includes('toast.address_copied'));
    assert.equal(values[1].attributes.role,'button');assert.equal(qrs[0].parent.attributes['aria-haspopup'],'dialog');
    assert.ok(values[1].attributes['aria-label'].includes('receive.copy_offer'));
    assert.equal(el('receiveBackend').hidden,true);
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveWallet').length,1);
    el('receiveBolt11').onclick();el('receiveInvoiceAmount').value='123';
    await el('receiveInvoiceForm').onsubmit({preventDefault(){}});
    const invoice=el('receiveInvoiceResult').all().find(n=>n.className==='receiveValue');
    invoice.onkeydown({key:'Enter',preventDefault(){}});await tick();
    assert.equal(copied.at(-1),'lnbc10n1fixture');assert.ok(notices.at(-1).includes('receive.invoice_copied'));
    assert.ok(invoice.attributes['aria-label'].includes('receive.copy_invoice'));
    assert.equal(el('receiveBackend').hidden,false);
    completed=true;return;
  }
  if(process.argv[3]==='receive-amp') {
    switchBackend('lnd-default');await tick();
    el('receivePaymentBtn').click();await tick();
    assert.equal(el('receiveAmpOption').hidden,false);
    assert.equal(el('receiveAmp').checked,false);
    assert.equal(el('receiveAmpExpiryOption').hidden,true);
    const submit=()=>el('receiveInvoiceForm').onsubmit({preventDefault(){}});
    const sends=()=>requests.filter(r=>r.url==='/api/create-invoice');
    el('receiveInvoiceAmount').value='21';el('receiveInvoiceDescription').value='AMP fixture';
    await submit();
    assert.deepEqual(sends().at(-1).payload,{backend_id:'lnd-default',amount_sat:21,memo:'AMP fixture'});
    el('receiveAmp').checked=true;el('receiveAmp').onchange();
    assert.equal(el('receiveAmpExpiryOption').hidden,false);
    assert.equal(el('receiveAmpExpiry').value,'2592000');
    assert.equal(el('receiveCreateInvoice').dataset.i18n,'receive.amp_create');
    invoiceResult={payment_request:'lnbc10n1ampfixture',is_amp:true};
    await submit();
    assert.deepEqual(sends().at(-1).payload,{backend_id:'lnd-default',amount_sat:21,memo:'AMP fixture',is_amp:true,expiry:2592000});
    assert.ok(el('receiveInvoiceResult').all().some(n=>n.dataset.i18n==='receive.amp_invoice'));
    const output=el('receiveInvoiceResult').all().find(n=>n.className==='receiveValue');
    await output.onclick();assert.equal(copied.at(-1),'lnbc10n1ampfixture');
    const qr=el('receiveInvoiceResult').all().find(n=>n.className==='receiveQr');
    qr.parent.click();assert.equal(el('receiveOfferQrZoom').open,true);
    await el('receiveQrCopyImage').onclick();assert.equal(copied.at(-1),'lnbc10n1ampfixture');
    el('receiveOfferQrZoom').close();await tick();
    el('receiveVariableAmount').checked=true;el('receiveVariableAmount').onchange();
    assert.equal(el('receiveInvoiceAmount').disabled,true);
    assert.equal(el('receiveInvoiceAmountField').hidden,true);
    assert.equal(el('receiveAmountlessHint').hidden,false);
    el('receiveAmpExpiry').value='31536000';
    let finish;
    invoiceResult=new Promise(resolve=>{finish=resolve;});
    const pending=submit();await tick();const count=sends().length;
    await submit();assert.equal(sends().length,count);
    assert.equal(el('receiveAmp').disabled,true);
    assert.deepEqual(sends().at(-1).payload,{backend_id:'lnd-default',amount_sat:null,memo:'AMP fixture',is_amp:true,expiry:31536000});
    finish(response({payment_request:'lnbc1ampvariable',is_amp:true}));await pending;
    assert.equal(el('receiveInvoiceAmount').disabled,true);
    assert.equal(el('receiveAmp').disabled,false);
    assert.ok(el('receiveInvoiceResult').textContent.includes('lnbc1ampvariable'));
    invoiceResult={payment_request:'lnbc1ordinaryunexpected',is_amp:false};
    await submit();
    assert.ok(el('walletDialogMessage').textContent.includes('receive.amp_invalid_response'));
    assert.ok(!el('receiveInvoiceResult').textContent.includes('lnbc1ordinaryunexpected'));
    el('receiveAmp').checked=false;el('receiveAmp').onchange();
    assert.equal(el('receiveVariableAmount').checked,true);
    assert.equal(el('receiveInvoiceAmountField').hidden,true);
    invoiceResult={payment_request:'lnbc1ordinaryvariable',is_amp:false};
    await submit();assert.equal(sends().at(-1).payload.amount_sat,null);
    el('receiveVariableAmount').checked=false;el('receiveVariableAmount').onchange();
    assert.equal(el('receiveInvoiceAmount').disabled,false);
    assert.equal(el('receiveInvoiceAmountField').hidden,false);
    for(const mode of [false,true]) {
      el('receiveAmp').checked=mode;el('receiveAmp').onchange();
      invoiceResult={payment_request:'lnbc1fixture',is_amp:mode};
      for(const value of ['','0','21']) {
        el('receiveInvoiceAmount').value=value;el('receiveInvoiceAmount').oninput();
        assert.equal(el('receiveAmountlessHint').hidden,value==='21');
        const before=sends().length;await submit();
        assert.equal(sends().length,before+1);
        assert.equal(sends().at(-1).payload.amount_sat,value==='21'?21:null);
        assert.equal(Boolean(sends().at(-1).payload.is_amp),mode);
      }
      for(const value of ['abc','-1','1.5','1e3','Infinity','2100000000000001','0.0','+0']) {
        el('receiveInvoiceAmount').value=value;el('receiveInvoiceAmount').oninput();
        assert.equal(el('receiveAmountlessHint').hidden,true);
        const before=sends().length;await submit();assert.equal(sends().length,before);
        assert.ok(el('walletDialogMessage').textContent.includes('receive.invalid_amount'));
      }
    }
    switchBackend('phoenixd-ui');await tick();
    el('receivePaymentBtn').click();await tick();
    assert.equal(el('receiveAmpOption').hidden,true);
    assert.equal(el('receiveVariableOption').hidden,false);
    assert.equal(el('receiveVariableAmount').checked,false);
    invoiceResult={payment_request:'lnbc1phoenix',is_amp:false};
    for(const value of ['','0','21']) {
      el('receiveInvoiceAmount').value=value;el('receiveInvoiceAmount').oninput();
      await submit();
      assert.equal(sends().at(-1).payload.backend_id,'phoenixd-ui');
      assert.equal(sends().at(-1).payload.amount_sat,value==='21'?21:null);
      assert.equal(sends().at(-1).payload.is_amp,undefined);
    }
    el('receiveVariableAmount').checked=true;el('receiveVariableAmount').onchange();
    assert.equal(el('receiveInvoiceAmountField').hidden,true);
    await submit();assert.equal(sends().at(-1).payload.amount_sat,null);
    completed=true;console.log('Native AMP receive UI: fixed, variable, ordinary, copy/QR, duplicate submit, expiry and backend isolation passed');return;
  }
  if(process.argv[3]==='receive-offer-qr') {
    switchBackend('lnd-default');await tick();
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    const zoom=el('receiveOfferQrZoom'),zoomImage=el('receiveOfferQrZoomImage');
    const checkOffer=(container,value)=>{
      const trigger=el(container).all().find(n=>n.className==='receiveOfferQr');
      const qr=trigger.firstElementChild;
      assert.equal(trigger.tagName,'button');
      assert.equal(trigger.type,'button');
      assert.equal(trigger.attributes['aria-haspopup'],'dialog');
      assert.equal(trigger.attributes['aria-label'],'en:receive.enlarge_qr');
      assert.equal(qr.width,320);
      assert.equal(qr.height,320);
      assert.equal(qr.src,'/api/qr/'+encodeURIComponent(value));
      trigger.click();
      assert.equal(zoom.open,true);
      assert.equal(zoomImage.src,qr.src);
      return trigger;
    };
    const standard=checkOffer('receiveStandardValues','lno1standard');
    assert.equal(copied.length,0);
    el('receiveOfferQrZoomClose').click();await tick();
    assert.equal(zoom.open,false);
    assert.equal(document.activeElement,standard);
    const address=el('receiveStandardValues').all().find(n=>n.className==='receiveQr' && n.width===192);
    assert.equal(address.height,192);
    assert.equal(address.src,'/api/qr/bolt12%40example.com');
    address.parent.click();
    assert.equal(zoom.open,true);
    await el('receiveQrCopyValue').onclick();
    zoom.close();
    assert.equal(copied.at(-1),'bolt12@example.com');
    assert.equal(zoom.open,false);

    await el('receiveOfferForm').onsubmit({preventDefault(){}});
    const created=checkOffer('receiveNewOfferResult','lno1receiveoffer');
    // Close via the native dialog path (also used by Escape).
    zoom.close();await tick();
    assert.equal(document.activeElement,created);
    const copy=el('receiveNewOfferResult').all().find(n=>n.dataset.i18n==='receive.copy_offer');
    await copy.onclick();
    assert.equal(copied.at(-1),'lno1receiveoffer');
    created.click();
    switchBackend('phoenixd-ui');await tick();
    assert.equal(zoom.open,false);
    assert.equal(document.getElementById('receiveOfferQrZoom'),null);
    completed=true;return;
  }
  if(process.argv[3]==='receive-offer') {
    switchBackend('phoenixd-ui');await tick();el('receivePaymentBtn').click();await tick();
    let rendered=0;window.renderHistory=async()=>{rendered++;};
    el('receiveBolt12').onclick();el('receiveOfferAmount').value='1000';el('receiveOfferDescription').value='Offer <safe>';
    await el('receiveOfferForm').onsubmit({preventDefault(){}});
    assert.deepEqual(requests.find(r=>r.url==='/api/create-offer').payload,{backend_id:'phoenixd-ui',amount:1000,description:'Offer <safe>',save_history:true});
    assert.ok(el('receiveNewOfferResult').textContent.includes('lno1receiveoffer'));
    assert.ok(el('receiveNewOfferResult').textContent.includes('receive.walletPhoenixd'));
    assert.equal(rendered,1);
    assert.ok(el('receiveStandardValues').textContent.includes('bolt12@example.com'));
    assert.equal(requests.filter(r=>/publish|setup/.test(r.url)).length,0);
    el('receiveOfferAmount').value='';el('receiveOfferDescription').value='';
    await el('receiveOfferForm').onsubmit({preventDefault(){}});
    assert.equal(requests.filter(r=>r.url==='/api/create-offer').at(-1).payload.amount,null);
    completed=true;return;
  }
  if(process.argv[3]==='receive-alias') {
    switchBackend('phoenixd-ui');await tick();el('receivePaymentBtn').click();await tick();el('receiveLnurl').onclick();
    assert.equal(el('receiveAliasCreate').hidden,false);
    assert.equal(el('receiveAliasSelect').children.length,2,'only exact active-wallet aliases are offered');
    el('receiveAliasSelect').value='existing';el('receiveAliasSelect').onchange();
    assert.ok(el('receiveAliasResult').textContent.includes('existing@example.com'));
    assert.ok(el('receiveLnurlDefault').textContent.includes('receive.walletPhoenixd'));
    el('receiveAliasName').value='New';el('receiveAliasDescription').value='Address';el('receiveAliasAmount').value='';
    await el('receiveAliasForm').onsubmit({preventDefault(){}});
    assert.deepEqual(requests.find(r=>r.url==='/api/alias').payload,{backend_id:'phoenixd-ui',kind:'lnurl',name:'new',description:'Address',amount_sat:null,publish_dns:false});
    assert.ok(el('receiveAliasResult').textContent.includes('new@example.com'));
    assert.ok(el('receiveLnurlDefault').textContent.includes('lnurl@example.com'));
    assert.equal(requests.filter(r=>/publish|repair|setup/.test(r.url)).length,0);
    completed=true;return;
  }
  if(process.argv[3]==='receive-creation-stale') {
    for(const kind of ['offer','alias','invoice']) {
      switchBackend('lnd-default');await tick();el('receivePaymentBtn').click();await tick();
      let resolveRequest;const pending=new Promise(resolve=>{resolveRequest=resolve;});
      if(kind==='offer')offerResult=pending;if(kind==='alias')aliasResult=pending;if(kind==='invoice')invoiceResult=pending;
      el('receiveOfferAmount').value='';el('receiveAliasAmount').value='';el('receiveAliasName').value='slow';el('receiveInvoiceAmount').value='123';
      const form=el({offer:'receiveOfferForm',alias:'receiveAliasForm',invoice:'receiveInvoiceForm'}[kind]);
      const before=requests.length;const work=form.onsubmit({preventDefault(){}});
      await form.onsubmit({preventDefault(){}});
      assert.equal(requests.length,before+1,'double submit makes one creation request');
      switchBackend('phoenixd-ui');await tick();
      resolveRequest(response({offer:'lno1late',backend_id:'lnd-default',name:'slow',lnurl_address:'slow@example.com',payment_request:'lnbc10n1late'}));
      await work;assert.equal(document.getElementById('walletDialog'),null,'late creation result cannot reopen a changed wallet');
      offerResult=null;aliasResult=null;invoiceResult=null;
    }
    completed=true;return;
  }
  if(process.argv[3]==='receive-methods') {
    switchBackend('phoenixd-ui');await tick();
    el('receivePaymentBtn').click();await tick();
    assert.ok(el('receiveBackend').textContent.includes('receive.walletPhoenixd'));
    assert.ok(el('receiveBolt11')&&el('receiveBolt12')&&el('receiveLnurl')&&el('receiveOnchain'));
    el('receiveBolt12').onclick();
    assert.equal(el('receiveInvoicePanel').hidden,true);
    assert.equal(el('receiveStandardPanel').hidden,false);
    assert.ok(el('receiveStandardPanel').textContent.includes('receive.walletPhoenixd'));
    assert.ok(!el('receiveStandardPanel').textContent.includes('receive.other_wallet'));
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,2);
    assert.equal(el('receiveBackend').hidden,true);
    const standardCopy=el('receiveStandardValues').all().find(n=>n.dataset.i18n==='receive.copy_offer');
    await standardCopy.onclick();assert.equal(copied.at(-1),'lno1standard');
    el('receiveLnurl').onclick();assert.equal(el('receiveLnurlPanel').hidden,false);
    assert.ok(el('receiveLnurlPanel').textContent.includes('lnurl@example.com'));
    el('receiveBolt11').onclick();
    el('receiveInvoiceAmount').value='1234';el('receiveInvoiceDescription').value='Invoice ä <test>';
    await el('receiveInvoiceForm').onsubmit({preventDefault(){}});
    assert.deepEqual(requests.find(r=>r.url==='/api/create-invoice').payload,{backend_id:'phoenixd-ui',amount_sat:1234,memo:'Invoice ä <test>'});
    assert.ok(el('receiveInvoiceResult').textContent.includes('lnbc10n1fixture'));
    const invoiceCopy=el('receiveInvoiceResult').all().find(n=>n.dataset.i18n==='receive.copy_invoice');
    await invoiceCopy.onclick();assert.equal(copied.at(-1),'lnbc10n1fixture');
    for(lang of ['de','es','fr','pl','en']) {
      window.dispatchEvent({type:'i18n:language-changed'});
      assert.equal(el('receiveInvoiceAmount').value,'1234');
      assert.equal(el('receiveInvoiceDescription').value,'Invoice ä <test>');
      assert.ok(el('walletDialogTitle').textContent.startsWith(lang+':'));
    }
    el('receiveOnchain').onclick();await tick();
    assert.ok(el('walletReceiveAddress'));
    assert.equal(requests.filter(r=>r.url.endsWith('/receive')).at(-1).payload.backend_id,'phoenixd-ui');
    assert.equal(requests.filter(r=>/\/(prepare|confirm|pay-invoice|pay-offer)$/.test(r.url)).length,0);
    completed=true;return;
  }
  if(process.argv[3]==='receive-bip353-alias') {
    switchBackend('phoenixd-ui');await tick();
    receiveOptionsResult=Promise.resolve(response({
      backend_id:'phoenixd-ui',standard:{backend_id:'phoenixd-ui',available:false},
      standard_assignment:{required:false,address:'',backends:[],can_republish:false},
      bip353_aliases:[{name:'existing-bip353',address:'existing-bip353@example.com',offer:'lno1existingalias',backend_id:'phoenixd-ui'},
        {name:'other',address:'other@example.com',offer:'lno1otheralias',backend_id:'phoenixd-old'}],
      bip353_alias_creation_available:true,lnurl:{backend_id:'phoenixd-ui',available:false},
      aliases:[],alias_creation_available:false
    }));
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    assert.equal(el('receiveBip353Aliases').hidden,false);
    const aliasValues=el('receiveBip353AliasValues');
    const checkPair=(index,address,offer)=>{
      const pair=aliasValues.children[index];
      assert.equal(pair.tagName,'section');
      assert.deepEqual(pair.children.filter(n=>n.tagName==='h3').map(n=>n.dataset.i18n),
        ['receive.alternative_bip353','history.bolt12_offer']);
      assert.deepEqual(pair.all().filter(n=>n.className==='receiveValue').map(n=>n.textContent),[address,offer]);
      const qrs=pair.all().filter(n=>n.className==='receiveQr');
      assert.deepEqual(qrs.map(n=>n.width),[192,320]);
      assert.deepEqual(qrs.map(n=>n.src),[address,offer].map(value=>'/api/qr/'+encodeURIComponent(value)));
      const copies=pair.children.filter(n=>n.tagName==='button' && n.dataset.i18n);
      assert.deepEqual(copies.map(n=>n.dataset.i18n),['btn.copy_address','receive.copy_offer']);
      assert.ok(!pair.all().some(n=>n.tagName==='details'));
      return {copies,zoom:pair.children.find(n=>n.className==='receiveOfferQr')};
    };
    const existing=checkPair(0,'existing-bip353@example.com','lno1existingalias');
    assert.equal(aliasValues.children.length,1);
    await existing.copies[0].onclick();assert.equal(copied.at(-1),'existing-bip353@example.com');
    await existing.copies[1].onclick();assert.equal(copied.at(-1),'lno1existingalias');
    existing.zoom.click();
    assert.equal(el('receiveOfferQrZoom').open,true);
    assert.equal(el('receiveOfferQrZoomImage').src,'/api/qr/lno1existingalias');
    el('receiveOfferQrZoomClose').click();await tick();
    assert.equal(el('receiveBip353Create').hidden,false);
    el('receiveBip353Name').value='phoenix-name';el('receiveBip353Description').value='Phoenix address';el('receiveBip353Amount').value='';
    await el('receiveBip353Form').onsubmit({preventDefault(){}});
    assert.deepEqual(requests.find(r=>r.url==='/api/alias').payload,{backend_id:'phoenixd-ui',name:'phoenix-name',description:'Phoenix address',amount_sat:null,publish_dns:true});
    assert.equal(aliasValues.children.length,2);
    checkPair(0,'existing-bip353@example.com','lno1existingalias');
    checkPair(1,'phoenix-name@example.com','lno1newaliasoffer');
    assert.ok(el('walletDialogMessage').textContent.includes('receive.bip353_created'));
    completed=true;return;
  }
  if(process.argv[3]==='receive-standard-assignment') {
    switchBackend('phoenixd-ui');await tick();
    const unassigned=backend_id=>response({
      backend_id,standard:{backend_id,available:false},
      standard_assignment:{required:true,address:'legacy@example.com',can_republish:true,
        backends:[{id:'lnd-default',name:'LND'},{id:'phoenixd-ui',name:'Phoenixd'}]},
      bip353_aliases:[{address:'phoenix-alias@example.com',offer:'lno1phoenixalias',backend_id:'phoenixd-ui'}],
      bip353_alias_creation_available:true,
      lnurl:{backend_id,available:false},aliases:[],alias_creation_available:false
    });
    receiveOptionsResult=Promise.resolve(unassigned('phoenixd-ui'));
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    assert.equal(el('receiveStandardAssignment').hidden,false);
    assert.equal(el('receiveStandardValues').hidden,true);
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,0);
    el('receiveAssignmentBackend').value='lnd-default';
    await el('receiveAssignmentForm').onsubmit({preventDefault(){}});
    assert.deepEqual(requests.find(r=>r.url==='/api/receive/standard/republish').payload,{
      backend_id:'lnd-default',expected_backend_id:'phoenixd-ui',address:'legacy@example.com'});
    assert.equal(el('receiveStandardAssignment').hidden,true);
    assert.equal(el('receiveStandardValues').hidden,false);
    assert.ok(el('walletDialogMessage').textContent.includes('receive.standard_republished'));
    assert.ok(el('receiveStandardValues').textContent.includes('receive.walletPhoenixd'));
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,0);
    assert.ok(el('receiveBip353AliasValues').textContent.includes('phoenix-alias@example.com'));
    assert.equal(el('receiveBip353Create').hidden,false);
    el('receiveOfferDescription').value='After assignment';
    await el('receiveOfferForm').onsubmit({preventDefault(){}});
    assert.equal(requests.filter(r=>r.url==='/api/create-offer').at(-1).payload.backend_id,'phoenixd-ui');
    assert.equal(window.LightningBackend.id,'phoenixd-ui');
    switchBackend('lnd-default');await tick();
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    assert.equal(el('receiveStandardAssignment').hidden,true);
    assert.ok(el('receiveStandardValues').textContent.includes('lno1assigned'));
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,2);

    el('walletDialog').dismiss();await tick();
    receiveOptionsResult=Promise.resolve(unassigned('lnd-default'));
    el('receivePaymentBtn').click();await tick();el('receiveBolt12').onclick();
    await el('receiveAssignmentForm').onsubmit({preventDefault(){}});
    assert.equal(el('receiveStandardAssignment').hidden,true);
    assert.ok(el('receiveStandardValues').textContent.includes('lno1assigned'));
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,2);
    assert.ok(el('walletDialogMessage').textContent.includes('receive.standard_republished'));
    assert.equal(window.LightningBackend.id,'lnd-default');
    completed=true;return;
  }
  if(process.argv[3]==='receive-stale') {
    switchBackend('lnd-default');await tick();
    let resolveOptions;
    receiveOptionsResult=new Promise(resolve=>{resolveOptions=resolve;});
    el('receivePaymentBtn').click();
    switchBackend('phoenixd-ui');await tick();
    resolveOptions(response({backend_id:'lnd-default',standard:{},lnurl:{}}));await tick();
    assert.equal(document.getElementById('walletDialog'),null,'wallet switch closes a receiving request');
    receiveOptionsResult=Promise.resolve(response({backend_id:'phoenixd-ui',standard:{available:false},lnurl:{available:false}}));
    el('receivePaymentBtn').click();await tick();
    assert.ok(el('receiveStandardPanel').textContent.includes('receive.no_standard'));
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr'||n.tagName==='button').length,0);
    el('receiveInvoiceAmount').value='-1';await el('receiveInvoiceForm').onsubmit({preventDefault(){}});
    assert.equal(requests.filter(r=>r.url==='/api/create-invoice').length,0);
    // An unknown legacy target is never exposed as an active receiving QR.
    el('walletDialog').dismiss();await tick();
    receiveOptionsResult=Promise.resolve(response({
      backend_id:'phoenixd-ui',
      standard:{backend_id:'phoenixd-ui',available:false},
      standard_assignment:{required:true,address:'legacy@example.com',can_republish:true,
        backends:[{id:'lnd-default',name:'LND'},{id:'phoenixd-ui',name:'Phoenixd'}]},
      lnurl:{available:false}
    }));
    el('receivePaymentBtn').click();await tick();
    el('receiveBolt12').onclick();

    const legacyPanel=el('receiveStandardValues');
    assert.equal(legacyPanel.hidden,true);
    assert.equal(legacyPanel.all().filter(n=>n.className==='receiveQr').length,0);
    assert.equal(el('receiveStandardAssignment').hidden,false);
    assert.ok(el('receiveStandardAssignment').all().some(n=>n.dataset.i18n==='receive.choose_standard_backend'));
    assert.ok(el('receiveStandardAssignment').textContent.includes('legacy@example.com'));
    assert.equal(el('receiveAssignmentBackend').children.length,2);
    assert.equal(requests.filter(r=>r.url==='/api/receive/standard/republish').length,0);

    // Conflicting provenance must not expose receiving QR codes.
    el('walletDialog').dismiss();await tick();
    receiveOptionsResult=Promise.resolve(response({
      backend_id:'phoenixd-ui',
      standard:{backend_id:'phoenixd-ui',available:false},
      standard_assignment:{required:false,address:'',backends:[],can_republish:false},
      lnurl:{available:false}
    }));
    el('receivePaymentBtn').click();await tick();
    el('receiveBolt12').onclick();
    assert.equal(el('receiveStandardValues').all().filter(n=>n.className==='receiveQr').length,0);
    assert.ok(el('receiveStandardValues').textContent.includes('receive.no_standard'));
    assert.equal(requests.filter(r=>r.url==='/api/create-offer').length,0);
    completed=true;return;
  }
  if(process.argv[3]==='combined-lightning') {
    switchBackend('lnd-default');await tick();
    await window.Bolt12Wallet.openTarget('bitcoin:'+prepared.address+'?amount=0.00001234&lightning=lnbc1fixture');
    assert.ok(el('chooseLightningPath'));
    for(lang of ['de','es','fr','pl','en']) {
      window.dispatchEvent({type:'i18n:language-changed'});
      assert.ok(el('paymentPathAmount').textContent.includes(lang+':receive.onchain_amount'));
      assert.ok(el('paymentPathAmount').textContent.includes(lang+':receive.lightning_amount'));
      assert.ok(!el('paymentPathAmount').textContent.includes('wallet.onchain'));
      assert.equal(el('chooseOnchainPath').dataset.i18n,'receive.onchain_route');
      assert.equal(el('chooseLightningPath').dataset.i18n,'receive.lightning_route');
    }
    el('chooseLightningPath').onclick();
    assert.equal(el('payOfferInput').value,'lnbc1fixture');
    assert.equal(window.LightningBackend.id,'lnd-default');
    assert.equal(document.getElementById('walletDialog'),null);
    assert.equal(requests.filter(r=>/\/(prepare|confirm|pay-invoice|pay-offer)$/.test(r.url)).length,0);
    let resolveTarget;
    parseTargetResult=new Promise(resolve=>{resolveTarget=resolve;});
    const waiting=window.Bolt12Wallet.openTarget(prepared.address,'2000');
    switchBackend('phoenixd-ui');await tick();
    resolveTarget(response({backend_id:'lnd-default',network:'mainnet',address:prepared.address,amount_sat:2000}));await waiting;
    assert.equal(document.getElementById('walletDialog'),null,'a late parse response cannot open a different wallet');
    completed=true;return;
  }
  if(process.argv[3]==='onchain-fiat') {
    const tx={txid:'f'.repeat(64),timestamp:1767225600,amount_sat:1000,status:'confirmed',direction:'outgoing',kind:'onchain',confirmations:2};
    activityFeed={backend_id:'lnd-default',network:'mainnet',items:[tx]};
    switchBackend('lnd-default');await tick();el('walletActivity').onclick();await tick();
    const details=()=>el('walletActivityList').all().find(n=>n.dataset.walletTxid===tx.txid);
    details().open=true;for(const toggle of details().events.get('toggle')||[])toggle();await tick();
    let comparison=details().all().find(n=>n.className==='walletHistoricalComparison');
    assert.ok(comparison.textContent.includes('€0.40'),comparison.textContent);
    assert.ok(comparison.textContent.includes('€0.50'));
    assert.ok(comparison.textContent.includes('+25%'));
    assert.ok(comparison.textContent.includes('daily_open'));
    assert.ok(comparison.textContent.includes('Kraken'));
    onchainFiat={value:null,currency:'EUR'};
    el('walletProvider').value='coinbase';el('walletProvider').onchange();await tick();
    comparison=details().all().find(n=>n.className==='walletHistoricalComparison');
    assert.ok(comparison.textContent.includes('historical_missing'),comparison.textContent);
    assert.ok(comparison.textContent.includes('€0.60'));
    assert.ok(!comparison.textContent.includes('value_difference_percent'));
    const params=new URL(requests.filter(r=>r.url.includes('/activity/fiat-history?')).at(-1).url,'http://fixture').searchParams;
    assert.equal(params.get('backend_id'),'lnd-default');assert.equal(params.get('provider'),'coinbase');
    completed=true;return;
  }
  if(process.argv[3]==='onchain-collapse') {
    assert.equal(el('walletOnchainActions').hidden,true);
    const before=requests.length;
    el('walletOnchainToggle').onclick();
    assert.equal(el('walletOnchainActions').hidden,false);
    assert.equal(el('walletOnchainToggle').attributes['aria-expanded'],'true');
    el('walletOnchainToggle').onclick();
    assert.equal(el('walletOnchainActions').hidden,true);
    assert.equal(el('walletOnchainToggle').attributes['aria-expanded'],'false');
    assert.equal(requests.length,before);
    completed=true;return;
  }
  if(process.argv[3]==='view-activity') {
    for(const backend of ['lnd-default','phoenixd-ui']) {
      switchBackend(backend);await tick();
      const txid=backend==='lnd-default'?'d'.repeat(64):'c'.repeat(64);
      activityFeed={network:'mainnet',incoming_detail_available:true,items:[{txid,direction:'outgoing',amount_sat:10250,fee_sat:250,status:'pending',confirmations:0,kind:'onchain',outputs:[]}]};
      el('walletSend').onclick();await tick();
      el('walletTarget').value=prepared.address;el('walletAmount').value='10000';el('walletFeeRate').value='2';
      await el('walletSendForm').onsubmit({preventDefault(){}});
      assert.equal(el('walletViewActivity').hidden,true,'an unsigned review has no history action');
      const sending=el('walletConfirm').onclick();confirmResolve();await sending;await tick();
      if(backend==='lnd-default') {
        nextIntent=Promise.resolve(response({...activeIntent,status:'broadcast',txid,confirmation_status:'pending',confirmations:0}));
        await el('walletStatus').onclick();
      }
      assert.equal(el('walletViewActivity').hidden,false);
      const before=requests.length;
      await el('walletViewActivity').onclick();await tick();
      assert.equal(el('walletDialog'),undefined);assert.equal(el('onchainActivitySection').open,true);
      const selected=el('walletActivityList').querySelectorAll('details[data-wallet-txid]').find(row=>row.dataset.walletTxid===txid);
      assert.equal(selected.open,true,'the latest TXID is expanded, including a replacement');
      assert.equal(selected.scrolled,true);assert.equal(document.activeElement,selected);
      assert.equal(window.LightningBackend.id,backend);
      assert.ok(requests.slice(before).some(r=>r.url.includes('/activity?')&&r.url.includes('refresh=true')));
      assert.ok(requests.slice(before).every(r=>r.options.method!=='POST'),'viewing activity never prepares or sends a payment');
      assert.ok(sessions.has('bolt12pay.wallet.intent.'+backend),'viewing history retains the submitted payment');
      activityFeed={network:'mainnet',incoming_detail_available:true,items:[]};
      el('walletSend').onclick();await tick();
      let finishHistory;nextActivity=new Promise(resolve=>{finishHistory=resolve;});
      const viewing=el('walletViewActivity').onclick();
      if(backend==='lnd-default') {
        finishHistory(response({...activityFeed,backend_id:backend}));await viewing;
        assert.ok(el('walletActivityHint').textContent.includes('wallet.activity_not_yet_visible'));
      }else {
        switchBackend('lnd-default');await tick();const focused=document.activeElement;
        finishHistory(response({...activityFeed,backend_id:backend}));await viewing;
        assert.equal(document.activeElement,focused,'a late history response cannot focus a different wallet');
      }
      sessions.delete('bolt12pay.wallet.intent.'+backend);sessions.delete('bolt12pay.wallet.request.'+backend);
    }
    completed=true;return;
  }
  if(process.argv[3]==='modal-dismiss') {
    const toast=new Element();toast.id='toastWrap';body.appendChild(toast);
    context.toastWrap=toast;context.statusBar=new Element();context.statusTimer=null;context.updateToastViewportPosition=()=>{};
    const statusFunction=html.slice(html.indexOf('      function setStatus('),html.indexOf("      window.addEventListener('lightning:toast'"));
    vm.runInNewContext(statusFunction,context);
    window.addEventListener('lightning:toast',event=>context.setStatus(event.detail.message,event.detail.type));
    const fire=(node,type,event)=>{for(const fn of node.events.get(type)||[])fn(event);};
    const point=(node,x,y)=>({target:node,clientX:x,clientY:y});
    const clickOutside=node=>{fire(node,'pointerdown',point(node,40,40));fire(node,'click',point(node,40,40));};
    for(const backend of ['lnd-default','phoenixd-ui']) {
      switchBackend(backend);await tick();
      el('walletReceive').onclick();await tick();let modal=el('walletDialog');
      await el('walletCopyAddress').onclick();
      assert.equal(toast.parentElement,modal,'copy toast shares the native modal layer');
      assert.equal(context.statusBar.className,'statusBar show ok');
      fire(modal,'pointerdown',point(modal,150,150));fire(modal,'click',point(modal,150,150));
      assert.equal(modal.open,true,'dialog padding remains inside the dialog');
      fire(modal,'pointerdown',point(modal,150,150));fire(modal,'click',point(modal,40,40));
      assert.equal(modal.open,true,'dragging out of the form must not dismiss it');
      clickOutside(modal);await tick();assert.equal(modal.isConnected,false);
      assert.equal(toast.parentElement,body,'closing restores the shared toast to the page');
      el('walletSend').onclick();await tick();
      el('walletTarget').value=prepared.address;el('walletAmount').value='10000';el('walletFeeRate').value='2';
      await el('walletSendForm').onsubmit({preventDefault(){}});modal=el('walletDialog');
      const token=modal.walletIntent.token,cancelCount=requests.filter(r=>r.url.endsWith('/cancel')).length;
      clickOutside(modal);await tick();
      const cancellations=requests.filter(r=>r.url.endsWith('/cancel'));
      assert.equal(cancellations.length,cancelCount+1,'backdrop dismissal cancels a prepared payment exactly once');
      assert.equal(cancellations.at(-1).payload.token,token);assert.equal(modal.isConnected,false);
      el('walletSend').onclick();await tick();
      el('walletTarget').value=prepared.address;el('walletAmount').value='10000';el('walletFeeRate').value='2';
      await el('walletSendForm').onsubmit({preventDefault(){}});modal=el('walletDialog');
      const sending=el('walletConfirm').onclick();clickOutside(modal);
      assert.equal(modal.open,true,'backdrop cannot interrupt an in-flight send');
      confirmResolve();await sending;await tick();
      clickOutside(modal);await tick();assert.equal(modal.isConnected,false);
      context.setStatus('still available','ok');assert.equal(toast.parentElement,body);
    }
    completed=true;return;
  }
  if(process.argv[3]==='node-identity') {
    for(const backend of ['lnd-default','phoenixd-ui']) {
      switchBackend(backend);await tick();
      const key=backend==='lnd-default'?'02'+'42'.repeat(32):'03'+'11'.repeat(32);
      const copy=el('walletBreakdown').all().find(n=>n.className==='secondary walletNodeCopy');
      assert.ok(copy,'both backends offer a node ID copy action in details');
      await copy.onclick();assert.equal(copied.at(-1),key);assert.equal(copyToasts.at(-1).type,'ok');
      assert.ok(el('walletBackendIcon').src.includes(backend==='lnd-default'?'/lnd.svg':'/phoenixd.svg'));
      el('walletPrivacyToggle').onclick();
      assert.ok(!el('walletBreakdown').textContent.includes(key));
      assert.equal(el('walletBreakdown').all().some(n=>n.className==='secondary walletNodeCopy'),false,'privacy removes the ID and its copy action');
      el('walletPrivacyToggle').onclick();
    }
    context.navigator.clipboard.writeText=async()=>{throw Error('denied');};fallbackCopySuccess=false;
    const before=copyToasts.length;
    await el('walletBreakdown').all().find(n=>n.className==='secondary walletNodeCopy').onclick();
    assert.equal(copyToasts.length,before,'failed copies have no success toast');
    assert.ok(el('walletMessage').textContent.includes('wallet.copy_node_id_failed'));
    completed=true;return;
  }
  if(process.argv[3]==='notification-lnd') {
    notificationBackend='lnd-default';notificationNetwork='mainnet';
    switchBackend('phoenixd-ui');await tick();
    const before=requests.length;
    await window.Bolt12Wallet.openNotification('e'.repeat(64));
    assert.ok(el('walletNotificationDetails').textContent.includes('LND · mainnet'));
    assert.ok(el('walletNotificationDetails').textContent.includes('f'.repeat(64)));
    assert.ok(el('walletNotificationDetails').textContent.includes('wallet.status_confirmed'));
    assert.equal(window.LightningBackend.id,'phoenixd-ui','LND notification details keep Phoenixd selected');
    assert.ok(requests.slice(before).every(request=>request.options.method!=='POST'),'opening a notification only reads its transaction');
    intervals[0]();await tick();
    assert.ok(el('walletDialog').isConnected);assert.ok(el('walletNotificationDetails').textContent.includes('LND · mainnet'));
    completed=true;return;
  }
  if(process.argv[3]==='sign-message') {
    switchBackend('lnd-default');await tick();assert.equal(el('walletSign').hidden,false);
    const before=requests.length;el('walletSign').onclick();await tick();
    assert.equal(requests.length,before,'opening the message dialog does not sign');
    el('walletSignMessage').value='  challenge ä\nnext line  ';
    await Promise.all([el('walletSignForm').onsubmit({preventDefault(){}}),el('walletSignForm').onsubmit({preventDefault(){}})]);
    const signed=requests.filter(r=>r.url.endsWith('/sign-message'));
    assert.equal(signed.length,1,'a double click signs only once');
    assert.equal(signed[0].payload.message,'  challenge ä\nnext line  ','message bytes are preserved');
    assert.equal(el('walletSignResult').hidden,false);
    assert.equal(el('walletSignature').value,'y'.repeat(104));
    await el('walletSignatureCopy').onclick();assert.equal(copied.at(-1),'y'.repeat(104));
    el('walletSignMessage').value='another challenge';el('walletSignMessage').oninput();
    assert.equal(el('walletSignResult').hidden,true,'editing invalidates the displayed signature');
    let release;nextSignature=new Promise(resolve=>{release=resolve;});
    const pending=el('walletSignForm').onsubmit({preventDefault(){}});await tick();
    switchBackend('phoenixd-ui');await tick();
    release(response({signature:'x'.repeat(104),node_id:'02'+'42'.repeat(32)}));await pending;
    assert.equal(document.getElementById('walletDialog'),null,'wallet change dismisses the signing dialog');
    assert.equal(el('walletSign').hidden,true,'Phoenixd does not silently use the LND key');
    assert.equal(window.LightningBackend.id,'phoenixd-ui');
    assert.ok(!requests.slice(before).some(r=>r.url.endsWith('/confirm')),'signing never creates a payment');
    completed=true;return;
  }
  if(process.argv[3]==='independent-activity') {
    const lnd='lnd-default',phoenix='phoenixd-ui';
    window.LightningBackend.activityWallets=[lnd,phoenix];

    const txid='d'.repeat(64),phoenixTxid='e'.repeat(64);
    const row=(id,kind)=>({
      txid:id,kind,direction:'outgoing',amount_sat:1143,
      fee_sat:143,status:'pending',confirmations:0,outputs:[]
    });

    activityFeeds={
      [lnd]:{network:'mainnet',incoming_detail_available:true,
        items:[row(txid,'onchain')]},
      [phoenix]:{network:'mainnet',incoming_detail_available:false,
        items:[row(phoenixTxid,'splice_out')]},
    };

    switchBackend(phoenix);await tick();
    el('walletActivity').onclick();
    await el('walletRefresh').onclick();await tick();

    const balance=el('walletLightning').textContent;
    assert.equal(el('walletActivityBackendPicker').hidden,false);
    assert.ok(el('walletActivityList').textContent.includes(phoenixTxid));

    const before=requests.length;
    await el('walletActivityLnd').onclick();await tick();

    assert.equal(window.LightningBackend.id,phoenix);
    assert.equal(el('walletLightning').textContent,balance);
    assert.equal(el('walletActivityLnd').attributes['aria-pressed'],'true');
    assert.equal(el('walletActivityPhoenix').attributes['aria-pressed'],'false');
    assert.equal(el('walletActivityActiveTools').hidden,true);
    assert.ok(el('walletActivityList').textContent.includes(txid));
    assert.ok(!el('walletActivityList').textContent.includes(phoenixTxid));
    assert.ok(requests.slice(before).every(r=>r.options.method!=='POST'));

    // Refreshing the payment wallet cannot overwrite viewed history.
    await el('walletRefresh').onclick();await tick();
    assert.ok(el('walletActivityList').textContent.includes(txid));
    assert.ok(!el('walletActivityList').textContent.includes(phoenixTxid));

    assert.ok(el('walletActivityList').all().some(
      node=>node.href==='https://mempool.space/tx/'+txid
    ));

    // Export exactly the selected wallet, with the optional date filter.
    el('walletActivityExportFrom').value='2026-11-01';
    el('walletActivityExportTo').value='2026-11-28';
    await el('walletActivityExportForm').onsubmit({preventDefault(){}});

    const exported=requests.filter(
      r=>r.url.includes('/activity/export.csv?')
    ).at(-1);

    const params=new URL(exported.url,'http://fixture').searchParams;
    assert.equal(params.get('backend_id'),lnd);
    assert.ok(Number(params.get('since'))<Number(params.get('before')));
    assert.deepEqual(downloads,['bolt12-pay-onchain-lnd.csv']);
    assert.equal(window.LightningBackend.id,phoenix);

    // The other wallet's fee review uses its own backend.
    const open=async()=>{
      el('walletActivityList').all().find(
        n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title')
      ).onclick();
      await tick();
    };

    await open();
    assert.ok(el('walletBumpWallet').textContent.includes('LND'));
    assert.equal(requests.filter(
      r=>r.url.endsWith('/acceleration/fees')
    ).at(-1).payload.backend_id,lnd);

    el('walletBumpRate').value='5';
    el('walletBumpBudget').value='1000';
    await el('walletBumpForm').onsubmit({preventDefault(){}});

    assert.equal(requests.filter(
      r=>r.url.endsWith('/acceleration/prepare')
    ).at(-1).payload.backend_id,lnd);

    assert.ok(!requests.some(
      r=>r.url.endsWith('/acceleration/confirm')
    ));

    await el('walletBumpConfirm').onclick();await tick();

    assert.equal(requests.filter(
      r=>r.url.endsWith('/acceleration/confirm')
    ).at(-1).payload.backend_id,lnd);
    assert.equal(window.LightningBackend.id,phoenix);

    el('walletClose').onclick();await tick();

    // A delayed prepare response is cancelled when its dialog closes.
    bumpQuote=null;bumpScope='transaction';
    await el('walletActivityLnd').onclick();await tick();
    await open();

    let release;
    nextBump=new Promise(resolve=>{release=resolve;});
    el('walletBumpRate').value='5';
    el('walletBumpBudget').value='2000';

    const preparing=el('walletBumpForm').onsubmit({preventDefault(){}});
    el('walletClose').onclick();
    release(response(bumpQuote));
    await preparing;await tick();

    assert.equal(requests.filter(
      r=>r.url.endsWith('/acceleration/cancel')
    ).at(-1).payload.backend_id,lnd);

    assert.equal(requests.filter(
      r=>r.url.endsWith('/acceleration/confirm')
    ).length,1);

    // Old history responses cannot replace a newly selected wallet.
    let finishHistory;
    await el('walletActivityPhoenix').onclick();await tick();
    nextActivity=new Promise(resolve=>{finishHistory=resolve;});

    const delayed=el('walletActivityLnd').onclick();

    assert.ok(
      el('walletActivityList').textContent.includes(txid),
      'cached history must appear before the network response'
    );
    assert.ok(
      !el('walletActivityList').textContent.includes(phoenixTxid),
      'cached history must belong to the selected wallet'
    );
    assert.ok(
      !el('walletActivityList').all().some(
        n=>n.tagName==='button' &&
          n.textContent.includes('wallet.bump_title')
      ),
      'stale cached history must not offer fee acceleration'
    );

    await el('walletActivityPhoenix').onclick();await tick();

    finishHistory(response({...activityFeeds[lnd],backend_id:lnd}));
    await delayed;await tick();

    assert.ok(el('walletActivityList').textContent.includes(phoenixTxid));
    assert.ok(!el('walletActivityList').textContent.includes(txid));
    assert.equal(window.LightningBackend.id,phoenix);

    // A Phoenix-only installation must not display a wallet selector.
    window.LightningBackend.activityWallets=[phoenix];
    switchBackend(phoenix);await tick();
    assert.equal(el('walletActivityBackendPicker').hidden,true);

    completed=true;
    console.log('Independent activity, export, acceleration and stale responses passed.');
    return;
  }

  if(process.argv[3]==='acceleration-rbf') {
    bumpScope='transaction';
    activityFeed={network:'mainnet',incoming_detail_available:true,items:[{txid:'d'.repeat(64),kind:'onchain',direction:'outgoing',amount_sat:9990,fee_sat:143,status:'pending',confirmations:0,outputs:[]}]};
    switchBackend('lnd-default');await tick();el('walletActivity').onclick();await el('walletRefresh').onclick();await tick();
    el('walletActivityList').children[0].all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title')).onclick();await tick();
    assert.equal(el('walletBumpOutputGroup').hidden,true,'no own output is required for direct replacement');
    assert.equal(el('walletBumpFeeHint').hidden,true,'direct replacement is not described as a child rate');
    assert.ok(el('walletBumpScope').textContent.includes('wallet.bump_scope_transaction'));
    assert.ok(el('walletBumpCost').textContent.includes('wallet.bump_replacement_hint'));
    el('walletBumpBudget').value='2000';await el('walletBumpForm').onsubmit({preventDefault(){}});
    const payload=requests.find(r=>r.url.endsWith('/acceleration/prepare')).payload;
    assert.equal(payload.outpoint,null);assert.equal(payload.budget_sat,2000);
    assert.ok(el('walletBumpFacts').textContent.includes('9847 sats'));
    assert.ok(el('walletBumpFacts').textContent.includes('1000 sats'));
    assert.ok(el('walletBumpFacts').textContent.includes('857 sats'));
    assert.ok(!requests.some(r=>r.url.endsWith('/acceleration/confirm')),'reviewing fees does not publish');
    await el('walletBumpConfirm').onclick();assert.equal(requests.filter(r=>r.url.endsWith('/acceleration/confirm')).length,1);
    completed=true;return;
  }
  if(process.argv[3]==='acceleration-fees') {
    activityFeed={network:'mainnet',incoming_detail_available:true,items:[{txid:'d'.repeat(64),kind:'onchain',direction:'outgoing',amount_sat:1143,fee_sat:143,status:'pending',confirmations:0,outputs:[]}]};
    switchBackend('lnd-default');await tick();el('walletActivity').onclick();await el('walletRefresh').onclick();await tick();
    const open=async()=>{el('walletActivityList').children[0].all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title')).onclick();await tick();};
    await open();
    const priorities=()=>el('walletBumpFeeOptions').children;
    assert.equal(priorities().length,4,'all current priorities are visible together');
    assert.ok(priorities()[0].textContent.includes('5.2 sat/vB'));
    assert.ok(priorities()[1].textContent.includes('3 sat/vB'));
    assert.equal(el('walletBumpRate').value,'6','initial fastest recommendation is rounded up');
    assert.equal(el('walletBumpFeeRounding').hidden,false);
    assert.equal(el('walletBumpFeeHint').hidden,false,'LND explains the difference between child and package rates');
    assert.ok(el('walletBumpFeeInfo').textContent.includes('mempool.space'));
    assert.equal(requests.filter(r=>r.url.endsWith('/fees')).at(-1).payload.refresh,true,'opening the dialog fetches current fees');
    priorities()[1].onclick();assert.equal(el('walletBumpRate').value,'3');
    priorities()[3].onclick();assert.equal(el('walletBumpRate').value,'2','a low recommendation is raised to the valid replacement minimum');
    el('walletBumpRate').value='12';el('walletBumpRate').oninput();
    feeRates={fast:{rate:'9',fee_rate:9},medium:{rate:'5',fee_rate:5},slow:{rate:'3',fee_rate:3},economy:{rate:'2',fee_rate:2}};
    await el('walletBumpFeeRefresh').onclick();await tick();
    assert.ok(priorities()[0].textContent.includes('9 sat/vB'),'refresh exposes changing network fees');
    assert.equal(el('walletBumpRate').value,'12','refresh preserves a manually entered rate');
    assert.ok(priorities().every(button=>button.attributes['aria-pressed']==='false'));
    priorities()[0].onclick();assert.equal(el('walletBumpRate').value,'9');
    feeRates.fast={rate:'11',fee_rate:11};await el('walletBumpFeeRefresh').onclick();
    assert.equal(el('walletBumpRate').value,'11','an actively selected preset follows refreshed fees');
    lang='de';window.dispatchEvent({type:'i18n:language-changed'});assert.ok(priorities()[0].textContent.startsWith('de:'));
    feeFail=true;await el('walletBumpFeeRefresh').onclick();
    assert.ok(el('walletBumpFeeInfo').textContent.includes('fee_suggestions_unavailable'));
    assert.ok(priorities().every(button=>button.disabled),'unavailable recommendations are not presented as current');
    assert.equal(el('walletBumpRate').value,'11','failure keeps the chosen manual rate');
    el('walletClose').onclick();await tick();feeFail=false;bumpCurrentRate=7;
    await open();assert.equal(el('walletBumpRate').min,'8');
    priorities()[1].onclick();assert.equal(el('walletBumpRate').value,'8','existing sweep requires a strictly higher starting rate');
    assert.ok(el('walletBumpRateMinimum').textContent.includes('8'));
    assert.equal(requests.filter(r=>r.url.includes('/acceleration/prepare')||r.url.includes('/acceleration/confirm')).length,0,'selecting and refreshing never submits a fee increase');
    completed=true;return;
  }
  if(process.argv[3]==='notification-refresh') {
    const txid='a'.repeat(64),otherTxid='b'.repeat(64);
    const row=(status='pending')=>({txid,kind:'onchain',direction:'outgoing',amount_sat:2153,fee_sat:153,status,confirmations:status==='confirmed'?1:0,outputs:[]});
    activityFeed={network:'mainnet',incoming_detail_available:true,items:[row()]};
    switchBackend('lnd-default');await tick();
    el('onchainActivitySection').open=true;el('onchainActivitySection').events.get('toggle')[0]();await tick();
    el('onchainActivitySection').open=false;
    const notice=(id,extra={})=>window.dispatchEvent({type:'wallet:onchain-notification',detail:{id:String(id).padStart(64,'0'),backend_id:'lnd-default',network:'mainnet',txid,stage:'sent_confirmed',...extra}});
    const activityCount=()=>requests.filter(r=>r.url.includes('/activity?')).length;
    const retryTimers=()=>timers.filter(fn=>fn.delay===2000);
    const retry=async()=>{const fn=retryTimers()[0];assert.ok(fn,'short retry is scheduled');timers.splice(timers.indexOf(fn),1);fn();await tick();};
    let before=requests.length;
    notice(1,{backend_id:'phoenixd-other'});notice(2,{network:'signet'});notice(3,{txid:'invalid'});notice(4,{stage:'invalid'});await tick();
    assert.equal(requests.length,before,'other wallets, networks and invalid events do not trigger reads');
    activityFeed.items=[row('confirmed')];
    notice(5);notice(6,{stage:'sent'});await tick();
    const reads=requests.slice(before);
    assert.equal(reads.filter(r=>r.url.includes('/activity?')&&r.url.includes('refresh=true')).length,1,'one event burst immediately refreshes native history');
    assert.equal(reads.filter(r=>r.url.includes('/overview?')).length,1,'balance refresh is coalesced');
    assert.ok(reads.every(r=>!r.url.includes('/rate?')&&r.options.method!=='POST'),'notification refresh only reads wallet data');
    assert.ok(el('walletActivityList').textContent.includes('wallet.status_confirmed'),'history reflects confirmation without waiting for the normal interval');
    assert.equal(el('onchainActivitySection').open,false,'event does not open a collapsed history');
    assert.equal(window.LightningBackend.id,'lnd-default','event does not switch the payment wallet');
    assert.equal(retryTimers().length,0,'no rapid polling once notified status is reflected');

    // A request started before the event must not absorb the update.
    let releaseOld;
    nextActivity=new Promise(resolve=>{releaseOld=resolve;});
    el('onchainActivitySection').open=true;intervals[0]();await tick();
    const during=activityCount();notice(7);await tick();
    assert.equal(activityCount(),during,'wait for the in-flight history request');
    releaseOld(response({...activityFeed,backend_id:'lnd-default',items:[row()]}));await tick();
    assert.equal(activityCount(),during+1,'a fresh history request follows the stale response');
    assert.ok(el('walletActivityList').textContent.includes('wallet.status_confirmed'));

    // Brief daemon lag enables a bounded burst, and stops as soon as ready.
    activityFeed.items=[row()];notice(8);await tick();
    assert.equal(retryTimers().length,1);
    activityFeed.items=[row('confirmed')];await retry();
    assert.equal(retryTimers().length,0,'retry stops immediately after catching up');
    assert.ok(el('walletActivityList').textContent.includes('wallet.status_confirmed'));
    before=activityCount();notice(9,{txid:otherTxid});await tick();
    for(let i=0;i<3;i++) await retry();
    assert.equal(activityCount()-before,4,'lag cannot enable continuous fast polling');
    assert.equal(retryTimers().length,0);

    notice(10,{txid:otherTxid});await tick();assert.equal(retryTimers().length,1);
    document.hidden=true;documentEvents.get('visibilitychange')();await tick();
    assert.equal(retryTimers().length,0,'hiding the page cancels the short burst');
    before=requests.length;notice(11);await tick();assert.equal(requests.length,before,'hidden pages do not react to events');
    document.hidden=false;documentEvents.get('visibilitychange')();await tick();
    notice(12,{txid:otherTxid});await tick();assert.equal(retryTimers().length,1);
    switchBackend('phoenixd-ui');await tick();assert.equal(retryTimers().length,0,'switching wallets cancels old-wallet retries');

    activityFeed={network:'mainnet',incoming_detail_available:false,items:[{...row('confirmed'),kind:'swapin_deposit',direction:'incoming',splice:{stage:'partial'}}]};
    notice(13,{backend_id:'phoenixd-ui',stage:'lightning_available'});await tick();
    assert.equal(retryTimers().length,1,'Lightning-available waits for the splice stage');
    activityFeed.items[0].splice={stage:'confirmed'};await retry();
    assert.equal(retryTimers().length,0,'Phoenixd completion ends the event burst');
    completed=true;return;
  }
  if(process.argv[3]==='acceleration-phoenix') {
    activityFeed={network:'mainnet',incoming_detail_available:false,items:[{txid:'d'.repeat(64),kind:'splice_out',direction:'outgoing',amount_sat:1143,fee_sat:143,status:'pending',confirmations:0,outputs:[]}]};
    switchBackend('phoenixd-ui');await tick();el('walletActivity').onclick();await el('walletRefresh').onclick();await tick();
    el('walletActivityList').children[0].all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title')).onclick();await tick();
    assert.equal(el('walletBumpBudgetGroup').hidden,true);assert.equal(el('walletBumpBudget').required,false);
    assert.ok(el('walletBumpScope').textContent.includes('wallet.bump_scope_channel'));
    el('walletBumpRate').value='5';await el('walletBumpForm').onsubmit({preventDefault(){}});
    assert.equal(el('walletBumpAcceptGroup').hidden,false);assert.ok(el('walletBumpCost').textContent.includes('wallet.bump_unknown_fee'));
    el('walletBumpAccept').checked=true;await el('walletBumpConfirm').onclick();
    assert.equal(requests.find(r=>r.url.endsWith('/acceleration/confirm')).payload.accept_unknown_fee,true);
    completed=true;return;
  }
  if(process.argv[3]==='acceleration') {
    activityFeed={network:'mainnet',incoming_detail_available:true,items:[
      {txid:'c'.repeat(64),direction:'outgoing',amount_sat:1000,fee_sat:670,status:'confirmed',confirmations:2,kind:'onchain',outputs:[]},
      {txid:'d'.repeat(64),direction:'outgoing',amount_sat:1143,fee_sat:143,status:'pending',confirmations:0,kind:'onchain',outputs:[]}]};
    switchBackend('lnd-default');await tick();el('walletActivity').onclick();await el('walletRefresh').onclick();await tick();
    const rows=el('walletActivityList').children;
    assert.ok(!rows[0].all().some(n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title')),'confirmed transactions have no fee-increase action');
    const action=rows[1].all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.bump_title'));assert.ok(action,'pending history row offers acceleration');
    action.onclick();await tick();
    assert.equal(el('walletBumpOutput').value,'d'.repeat(64)+':1');
    assert.equal(requests.filter(r=>r.url.endsWith('/acceleration/confirm')).length,0);
    el('walletBumpBudget').value='1000';el('walletBumpRate').value='5';
    await el('walletBumpForm').onsubmit({preventDefault(){}});
    assert.equal(el('walletBumpFields').hidden,true);assert.ok(el('walletBumpFacts').textContent.includes('1000 sats'));
    const quoteRequest=requests.find(r=>r.url.endsWith('/acceleration/prepare'));
    assert.equal(quoteRequest.payload.txid,'d'.repeat(64));assert.equal(quoteRequest.payload.budget_sat,1000);
    bumpResultStatus='unknown';
    await Promise.all([el('walletBumpConfirm').onclick(),el('walletBumpConfirm').onclick()]);await tick();
    assert.equal(requests.filter(r=>r.url.endsWith('/acceleration/confirm')).length,1,'double click submits once');
    assert.equal(el('walletBumpConfirm').hidden,true);assert.equal(el('walletBumpAgain').hidden,true,'uncertain requests cannot create a second attempt');
    assert.ok(el('walletBumpState').textContent.includes('wallet.bump_uncertain'));
    bumpResultStatus='submitted';await el('walletBumpStatus').onclick();await tick();
    assert.equal(el('walletBumpAgain').hidden,false);
    assert.equal(requests.filter(r=>r.url.endsWith('/acceleration/confirm')).length,1,'status is read only');
    el('walletClose').onclick();await tick();
    const resumed=el('walletActivityList').children[1].all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.check_status'));
    assert.ok(resumed,'accepted requests remain reachable from history');resumed.onclick();await tick();
    assert.ok(el('walletBumpState').textContent.includes('wallet.bump_submitted'));
    switchBackend('phoenixd-ui');await tick();assert.equal(document.getElementById('walletDialog'),null,'wallet change dismisses a fee-increase dialog');
    completed=true;return;
  }
  if(process.argv[3]==='notification-detail') {
    switchBackend('lnd-default');await tick();
    const before=requests.length;
    await window.Bolt12Wallet.openNotification('e'.repeat(64));
    assert.ok(el('walletNotificationDetails').textContent.includes('Phoenixd · signet'));
    assert.ok(el('walletNotificationDetails').textContent.includes('f'.repeat(64)));
    assert.equal(window.LightningBackend.id,'lnd-default','opening notification details never changes the payment wallet');
    assert.equal(requests.slice(before).filter(r=>r.options.method==='POST').length,0,'notification details are read only');
    lang='de';window.dispatchEvent({type:'i18n:language-changed'});
    assert.ok(el('walletNotificationDetails').textContent.includes('de:wallet.withdraw'));
    switchBackend('phoenixd-ui');await tick();
    assert.ok(el('walletDialog').isConnected,'a normal wallet refresh does not dismiss notification details');
    assert.ok(el('walletNotificationDetails').textContent.includes('Phoenixd · signet'));
    el('walletClose').onclick();await tick();
    completed=true;return;
  }
  if(process.argv[3]==='splice-detail') {
    const oldTxid='f'.repeat(64);
    const recent=Array.from({length:50},(_,number)=>({
      txid:String(number + 1).padStart(64,'0'),direction:'outgoing',
      amount_sat:1000 + number,fee_sat:1,status:'confirmed',
      confirmations:2,kind:'splice_out',timestamp:1800000000-number,
      outputs:[],
    }));
    const old={txid:oldTxid,direction:'outgoing',amount_sat:900,
      fee_sat:1,status:'confirmed',confirmations:3,kind:'splice_out',
      timestamp:1700000000,outputs:[]};
    activityFeed={network:'mainnet',incoming_detail_available:false,items:recent};
    focusedActivity={network:'mainnet',incoming_detail_available:false,items:[...recent,old]};
    switchBackend('phoenixd-ui');await tick();
    const row=window.Bolt12Wallet.renderLightningTransfer({
      type:'transfer',backend_id:'phoenixd-ui',network:'mainnet',
      onchain_txid:oldTxid,onchain:old,
    });
    const action=row.all().find(node=>node.tagName==='button');
    await action.onclick();await tick();
    const focusedRequest=requests.find(request=>new URL(request.url,'http://fixture').searchParams.get('focus_txid')===oldTxid);
    assert.ok(focusedRequest,'older splice detail uses a focused wallet request');
    const details=el('walletActivityList').querySelectorAll('details[data-wallet-txid]')
      .find(node=>node.dataset.walletTxid===oldTxid);
    assert.ok(details);assert.equal(details.open,true);
    await el('walletRefresh').onclick();await tick();
    const afterRefresh=el('walletActivityList').querySelectorAll('details[data-wallet-txid]')
      .find(node=>node.dataset.walletTxid===oldTxid);
    assert.equal(afterRefresh?.open,true,'a periodic wallet refresh keeps the selected older splice open');
    completed=true;return;
  }
  if(process.argv[3]==='clipboard') {
    delete context.QRCode; // The offline preview deliberately omits CDN scripts.
    switchBackend('lnd-default');await tick();
    el('walletReceive').onclick();await tick();
    const qr=el('walletReceiveQr');
    assert.equal(qr.hidden,true,'an unloaded QR never covers the address');
    assert.equal(qr.firstElementChild.src,fixtureQr);
    qr.firstElementChild.onload();assert.equal(qr.hidden,false);
    await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),prepared.address,'Copy keeps the bare address');
    assert.equal(copyToasts.at(-1).message,'en:wallet.address_copied');assert.equal(copyToasts.at(-1).type,'ok');
    await el('walletReceiveAddress').onclick();assert.equal(copied.at(-1),prepared.address);
    assert.equal(el('walletReceiveQr').attributes.role,'button');
    let prevented=false;el('walletReceiveAddress').onkeydown({key:'Enter',preventDefault(){prevented=true;}});await tick();
    assert.equal(prevented,true);assert.equal(copied.at(-1),prepared.address);
    const beforeFailure=copyToasts.length;
    context.navigator.clipboard.writeText=async()=>{throw Error('denied');};fallbackCopySuccess=false;
    await el('walletCopyAddress').onclick();assert.equal(copyToasts.length,beforeFailure);
    assert.ok(el('walletDialogMessage').textContent.includes('wallet.copy_failed'));
    context.navigator.clipboard.writeText=async value=>copied.push(value);fallbackCopySuccess=true;
    el('walletClose').onclick();await tick();
    receiveQr=null;
    el('walletReceive').onclick();await tick();
    assert.equal(el('walletReceiveQr').hidden,true);
    assert.equal(el('walletCopyAddress').disabled,false,'QR data is optional for copying');
    await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),prepared.address);
    assert.equal(el('walletDialogMessage').textContent,'en:wallet.copied');
    el('walletClose').onclick();await tick();
    el('walletSend').onclick();await tick();
    const uri='bitcoin:'+prepared.address+'?amount=0.00000001&label=Test';
    context.navigator.clipboard.readText=async()=>uri;
    const before=requests.length;
    await el('walletPaste').onclick();
    assert.equal(el('walletTarget').value,uri);assert.equal(el('walletAmount').value,'1');
    assert.equal(el('walletSubtractFee').disabled,true);
    assert.equal(requests.length,before,'pasting does not prepare or send a payment');
    context.navigator.clipboard.readText=async()=>'';await el('walletPaste').onclick();
    assert.ok(el('walletDialogMessage').textContent.includes('wallet.paste_empty'));assert.equal(el('walletTarget').value,uri);
    context.navigator.clipboard.readText=async()=>{throw Error('denied')};await el('walletPaste').onclick();
    assert.ok(el('walletDialogMessage').textContent.includes('wallet.paste_failed'));assert.equal(document.activeElement,el('walletTarget'));
    let resolvePaste;context.navigator.clipboard.readText=()=>new Promise(resolve=>{resolvePaste=resolve;});
    const pending=el('walletPaste').onclick();
    el('walletSendFields').hidden=true;
    resolvePaste(prepared.address);await pending;
    assert.equal(el('walletTarget').value,uri,'late paste cannot change an already prepared payment');
    el('walletClose').onclick();await tick();
    completed=true;return;
  }
  if(process.argv[3]==='onchain-routing') {
    switchBackend('phoenixd-ui');await tick();
    sessions.set('bolt12pay.wallet.intent.phoenixd-ui','previous-accepted-token');
    sessions.set('bolt12pay.wallet.request.phoenixd-ui','previous-accepted-request');
    const uri='bitcoin:'+prepared.address+'?amount=0.00001234&label=Test&lightning=lnbcIgnored';
    window.dispatchEvent({type:'wallet:open-onchain',detail:{value:uri}});await tick();
    assert.ok(el('walletDialog').isConnected);
    assert.ok(el('chooseOnchainPath'),'combined requests require a route choice');
    el('chooseOnchainPath').onclick();await tick();
    assert.equal(el('walletTarget').value,uri);
    assert.equal(el('walletAmount').value,'1234','QR amounts are converted to exact integer sats');
    assert.equal(sessions.has('bolt12pay.wallet.request.phoenixd-ui'),false,'a new scanned payment cannot reuse the request id of an earlier accepted payment');
    assert.equal(el('walletSendFields').hidden,false);
    assert.equal(el('walletSubtractFee').disabled,true,'BIP21 fixes the recipient amount');
    window.dispatchEvent({type:'wallet:scanned',detail:{value:'bitcoin:'+prepared.address+'?amount=0.00000001'}});
    assert.equal(el('walletAmount').value,'1');
    window.dispatchEvent({type:'wallet:scanned',detail:{value:'bitcoin:'+prepared.address+'?amount=1e-8'}});
    assert.equal(el('walletAmount').value,'','unsupported amounts remain invalid for server validation');
    window.dispatchEvent({type:'wallet:open-onchain',detail:{value:prepared.address}});
    assert.equal(el('walletTarget').value,prepared.address);
    assert.equal(body.all().filter(n=>n.id==='walletDialog').length,1);
    el('walletClose').onclick();await tick();
    pendingIntents=[{...prepared,status:'unknown'}];
    nextIntent=Promise.resolve(response({...prepared,status:'unknown',txid:null,confirmation_status:'unknown'}));
    window.dispatchEvent({type:'wallet:open-onchain',detail:{value:uri}});await tick();
    el('chooseOnchainPath').onclick();await tick();
    assert.equal(el('walletSendFields').hidden,true,'a scan cannot replace an uncertain payment');
    assert.ok(el('walletDialogMessage').textContent.includes('wallet.scan_pending'));
    assert.equal(requests.filter(r=>r.url.endsWith('/prepare')||r.url.endsWith('/confirm')).length,0,'scanning never prepares, signs or sends a payment');
    completed=true;console.log('On-chain routing: exact BIP21 amount, existing form, pending intent and no automatic payment passed.');return;
  }
  if(process.argv[3]==='withdrawals') {
    activityFeed={incoming_detail_available:false,items:[{txid:'d'.repeat(64),direction:'outgoing',amount_sat:10000,
      recipient_amount_sat:10000,amount_basis:'recipient',fee_sat:null,kind:'splice_out',status:'broadcast',
      timestamp:1700000000,outputs:[{address:prepared.address,amount_sat:10000,is_destination:true,is_ours:null}]},
      {txid:'e'.repeat(64),direction:'incoming',amount_sat:2500,kind:'swapin_deposit',status:'confirmed',
        timestamp:1700000001,splice:{stage:'confirmed'},outputs:[]}]};
    switchBackend('phoenixd-ui');await tick();
    assert.equal(el('walletLightningTransfers').hidden,false,'accepted splice-outs are visible in Lightning activity too');
    assert.ok(el('walletLightningTransfers').textContent.includes('wallet.splice_out_transfer'));
    assert.ok(el('walletLightningTransfers').textContent.includes('wallet.splice_in_transfer'));
    assert.ok(el('walletLightningTransfers').textContent.includes('wallet.recipient_fee_unknown'));
    const icons=el('walletLightningTransfers').all().filter(node=>node.className==='walletTransferIcon');
    assert.equal(icons.length,2);
    assert.match(icons[0].html,/walletTransferLightning.*walletTransferOnchain/);
    assert.match(icons[1].html,/walletTransferOnchain.*walletTransferLightning/);
    assert.ok(el('walletActivityList').textContent.includes('wallet.destination_address'));
    assert.equal(el('walletActivityList').textContent.includes('wallet.fee0 sats'),false,'missing fee is never presented as zero');
    el('txHistoryWallet').value='lnd';el('txHistoryWallet').events.get('change')[0]();
    assert.equal(el('walletLightningTransfers').hidden,true);
    el('txHistoryWallet').value='phoenixd';el('txHistoryWallet').events.get('change')[0]();
    el('txHistorySearchInput').value='missing';el('txHistorySearchInput').events.get('input')[0]();
    assert.equal(el('walletLightningTransfers').hidden,true);
    el('txHistorySearchInput').value='d'.repeat(64);el('txHistorySearchInput').events.get('input')[0]();
    assert.equal(el('walletLightningTransfers').hidden,false);
    switchBackend('lnd-default');await tick();
    assert.equal(el('walletLightningTransfers').hidden,true,'unavailable wallets must not leave stale transfers visible');

    window.LightningBackend.activityWallets=['lnd-default','phoenixd-ui'];
    el('txHistoryWallet').value='';
    el('txHistorySearchInput').value='';
    el('txHistorySection').open=true;
    el('txHistorySection').events.get('toggle')[0]();
    await tick();

    assert.equal(window.LightningBackend.id,'lnd-default');
    assert.equal(el('walletLightningTransfers').hidden,false,
      'Phoenixd transfers remain visible while LND is active');
    assert.ok(el('walletLightningTransfers').textContent.includes('wallet.splice_in_transfer'));
    assert.ok(el('walletLightningTransfers').textContent.includes('wallet.splice_out_transfer'));

    el('txHistoryWallet').value='lnd';
    el('txHistoryWallet').events.get('change')[0]();
    assert.equal(el('walletLightningTransfers').hidden,true);

    el('txHistoryWallet').value='phoenixd';
    el('txHistoryWallet').events.get('change')[0]();
    await tick();
    assert.equal(el('walletLightningTransfers').hidden,false);
    assert.equal(window.LightningBackend.id,'lnd-default');
    assert.equal(requests.filter(r=>r.url.endsWith('/confirm')).length,0);
    completed=true;console.log('Withdrawals: both views, destination, unknown fees, filters and backend identity passed.');return;
  }
  if(process.argv[3]==='certificate-guidance') {
    explorerPreferences.set('mainnet',{configured:true,revision:'https',source:'https://192.168.1.8:63832/',enabled:true});
    switchBackend('phoenixd-ui');await tick();
    assert.equal(el('walletExplorerCaNotice').hidden,false,'a local HTTPS explorer advertises the certificate setup before an error');
    assert.ok(el('walletExplorerCaNoticeTitle').textContent.includes('ca_startos_title'));
    assert.equal(el('walletExplorerCaNotice').dataset.state,'setup');
    el('walletExplorerCaNoticeAction').onclick();
    assert.equal(el('walletDetails').open,true);assert.equal(el('walletExplorerTrust').open,true);
    assert.equal(document.activeElement,el('walletExplorerCaFile'));
    el('walletExplorerTrust').open=false;
    el('onchainActivitySection').open=true;el('onchainActivitySection').events.get('toggle')[0]();await tick();
    watched={...watched,enabled:true,source:'https://192.168.1.8:63832/',error:'certificate'};
    await el('walletRefresh').onclick();await tick();
    assert.equal(el('walletActivityCertificateNotice').hidden,false,'certificate errors are visible outside the collapsed deposit settings');
    assert.equal(el('walletExplorerTrust').open,true,'the import section opens on the first certificate error');
    el('walletExplorerTrust').open=false;
    await el('walletRefresh').onclick();await tick();
    assert.equal(el('walletExplorerTrust').open,false,'background updates preserve a deliberate fold');
    el('walletPrivacyToggle').onclick();el('walletToggle').onclick();
    el('walletActivityCertificateAction').onclick();
    assert.equal(el('walletContents').hidden,false);
    assert.equal(el('walletLightning').textContent,'••••••','certificate setup retains the balance privacy setting');
    assert.equal(document.activeElement,el('walletExplorerCaFile'));
    el('walletExplorerCaFile').files=[{size:23,text:async()=>'public-ca-fixture'}];
    await el('walletExplorerCaImport').onclick();await tick();
    assert.equal(el('walletActivityCertificateNotice').hidden,true);
    assert.equal(el('walletExplorerCaNotice').dataset.state,'ready');
    assert.ok(el('walletExplorerCaNoticeTitle').textContent.includes('ca_ready'));
    el('walletExplorerTrust').open=false;
    el('walletExplorerCaNoticeAction').onclick();assert.equal(el('walletExplorerTrust').open,true,'saved certificates remain directly manageable');
    const save=async source=>{el('walletExplorerUrl').value=source;await el('walletExplorerForm').onsubmit({preventDefault(){}});await tick();};
    await save('https://mempool.space/');assert.equal(el('walletExplorerCaNotice').hidden,true,'the public default does not get a StartOS warning');
    await save('https://192.168.example.com/');assert.equal(el('walletExplorerCaNotice').hidden,true,'a numeric hostname prefix is not a private IP address');
    await save('https://explorer.example.com/');assert.equal(el('walletExplorerCaNotice').hidden,true,'a public HTTPS site is not assumed to need a private CA');
    watched={...watched,error:'certificate'};
    await el('walletRefresh').onclick();await tick();
    assert.equal(el('walletExplorerCaNotice').dataset.state,'error','actual certificate errors are surfaced for any HTTPS hostname');
    watched={...watched,source:'https://old.local/'};
    await el('walletRefresh').onclick();await tick();
    assert.equal(el('walletActivityCertificateNotice').hidden,true,'a different source’s error cannot prompt an import here');
    await save('http://private.local/');assert.equal(el('walletExplorerCaNotice').hidden,true);
    assert.equal(el('walletExplorerTrust').hidden,true);
    assert.equal(requests.filter(r=>r.url.endsWith('/confirm')||r.url.endsWith('/prepare')).length,0);
    completed=true;console.log('Certificate guidance: local HTTPS, error action, privacy, saved state and public-source exclusions passed.');
    return;
  }
  if(process.argv[3]==='certificate') {
    explorerPreferences.set('mainnet',{configured:true,revision:'https',source:'https://node.local:63832/',enabled:false});
    switchBackend('phoenixd-ui');await tick();
    assert.equal(el('walletExplorerTrust').hidden,false);
    assert.ok(el('walletExplorerCaScope').textContent.includes('https://node.local:63832/'));
    assert.equal(el('walletExplorerCaRemove').hidden,true);
    el('walletExplorerCaFile').files=[{size:23,text:async()=>'public-ca-fixture'}];
    el('walletExplorerCaFile').onchange();assert.equal(el('walletExplorerCaImport').disabled,false);
    await el('walletExplorerCaImport').onclick();await tick();
    const mutation=requests.filter(r=>r.url.endsWith('/explorer-certificate')).at(-1);
    assert.equal(mutation.payload.certificate,'public-ca-fixture');
    assert.equal(mutation.payload.source,'https://node.local:63832/');
    assert.equal(mutation.options.headers['X-CSRF-Token'],'fixture');
    assert.ok(el('walletExplorerCaStatus').textContent.includes('f'.repeat(64)));
    assert.equal(el('walletExplorerCaRemove').hidden,false);
    assert.equal(el('walletExplorerEnabled').checked,false,'CA import preserves the opt-out');
    assert.ok(!Array.from(locals.values()).some(value=>value.includes('public-ca-fixture')),'CA contents are not stored in browser preferences');
    const before=requests.filter(r=>r.url.endsWith('/explorer-certificate')).length;
    el('walletExplorerCaFile').files=[{size:32769,text:async()=>{throw new Error('Do not read an oversized file');}}];
    await el('walletExplorerCaImport').onclick();await tick();
    assert.equal(requests.filter(r=>r.url.endsWith('/explorer-certificate')).length,before);
    assert.ok(el('walletExplorerCaMessage').textContent.includes('ca_invalid'));
    let releaseFile;
    el('walletExplorerCaFile').files=[{size:30,text:()=>new Promise(resolve=>{releaseFile=resolve;})}];
    const pending=el('walletExplorerCaImport').onclick();await tick();
    switchBackend('lnd-default');await tick();releaseFile('obsolete-file');await pending;await tick();
    assert.equal(requests.filter(r=>r.url.endsWith('/explorer-certificate')).length,before,'a delayed file read cannot trust a CA in another backend view');
    await el('walletExplorerCaRemove').onclick();await tick();
    assert.equal(requests.filter(r=>r.url.endsWith('/explorer-certificate')).at(-1).payload.certificate,null);
    assert.equal(el('walletExplorerCaRemove').hidden,true);
    assert.equal(el('walletExplorerEnabled').checked,false);
    assert.equal(requests.filter(r=>r.url.endsWith('/confirm')||r.url.endsWith('/prepare')).length,0);
    completed=true;console.log('Explorer CA: scoped upload, fingerprint, removal, opt-out and stale file read passed.');
    return;
  }
  if(process.argv[3]==='explorer') {
    explorerPreferences.set('mainnet',{configured:true,revision:'server',source:'http://private.local/',enabled:false});
    locals.set('bolt12pay.wallet.explorer_url.mainnet','https://mempool.space/');
    switchBackend('phoenixd-ui');await tick();
    assert.equal(el('walletExplorerUrl').value,'http://private.local/','server choice wins over an old browser');
    assert.equal(el('walletExplorerEnabled').checked,false);
    assert.equal(requests.filter(r=>r.url.endsWith('/explorer')).length,0,'configured settings need no initialization POST');
    el('walletSend').onclick();await tick();
    const feeCount=()=>requests.filter(r=>r.url.endsWith('/fees')).length;
    assert.equal(feeCount(),0);assert.equal(el('walletFeePriority').value,'manual');
    assert.equal(el('walletFeeRefresh').disabled,true);
    assert.ok(el('walletFeeInfo').textContent.includes('explorer_disabled'));
    el('walletClose').onclick();await tick();
    el('walletExplorerUrl').value='http://new-private.local/';await el('walletExplorerForm').onsubmit({preventDefault(){}});await tick();
    assert.equal(watched.enabled,false,'changing source preserves the opt-out');
    assert.equal(watched.source,'http://new-private.local/');
    switchBackend('lnd-default');await tick();
    assert.equal(el('walletExplorerEnabled').checked,false);
    assert.equal(el('walletExplorerUrl').value,'http://new-private.local/');
    el('walletExplorerEnabled').checked=true;await el('walletExplorerEnabled').onchange();await tick();
    assert.equal(watched.enabled,true,'the top switch is the only activation needed');
    let finishFee;
    nextFees=new Promise(resolve=>{finishFee=()=>resolve(response({backend_id:'lnd-default',network:'mainnet',source:'http://new-private.local/api/v1/fees/recommended',fetched_at:Date.now()/1000,rates:{medium:{rate:'88',fee_rate:88}}}));});
    el('walletSend').onclick();await tick();
    el('walletFeeRate').value='4';el('walletFeeRate').oninput();
    el('walletExplorerEnabled').checked=false;await el('walletExplorerEnabled').onchange();await tick();
    finishFee();await tick();
    assert.equal(el('walletFeeRate').value,'4','a pre-opt-out fee response cannot overwrite manual input');
    assert.equal(el('walletFeePriority').value,'manual');
    assert.ok(el('walletFeeInfo').textContent.includes('explorer_disabled'));
    const stopped=feeCount();intervals[0]();await tick();assert.equal(feeCount(),stopped,'automatic fee refresh stays off');
    el('walletClose').onclick();await tick();
    // A second browser changes the server setting while this tab is open.
    explorerPreferences.set('mainnet',{configured:true,revision:'other-browser',source:'http://other-private.local/',enabled:true});
    intervals[0]();await tick();
    assert.equal(el('walletExplorerUrl').value,'http://other-private.local/');
    assert.equal(el('walletExplorerEnabled').checked,true);
    assert.equal(requests.filter(r=>r.url.endsWith('/confirm')||r.url.endsWith('/prepare')).length,0);
    completed=true;console.log('Explorer settings: server persistence, one-step tracking, opt-out and stale fee response passed.');
    return;
  }
  if(process.argv[3]==='deposits') {
    watched={...watched,enabled:true,source:'http://own-mempool.local:3006/',poll_interval:120};
    switchBackend('phoenixd-ui');await tick();
    assert.equal(el('onchainActivitySection').open,false,'history starts collapsed');
    assert.equal(el('walletPendingDeposit').hidden,true);
    nativeSwapin={unconfirmed_sat:10000,confirming_sat:0,ready_sat:0};
    const received=requests.filter(r=>r.url.includes('/activity?')).length;
    intervals[0]();await tick();
    assert.ok(requests.filter(r=>r.url.includes('/activity?')).length>received,'new Phoenixd balance loads history even while collapsed');
    assert.equal(el('walletPendingDeposit').hidden,false);
    assert.ok(el('walletPendingDeposit').textContent.includes('10,000 sats'));
    assert.ok(el('walletPendingDeposit').textContent.includes('wallet.pending_deposit_reported'));
    el('walletPrivacyToggle').onclick();assert.equal(el('walletPendingDeposit').hidden,true,'pending total respects balance privacy');
    el('walletPrivacyToggle').onclick();assert.equal(el('walletPendingDeposit').hidden,false);
    assert.equal(el('walletActivityList').all().filter(n=>n.className==='walletActivityItem').length,0,'aggregate balance does not fabricate a transaction');
    activityFeed={network:'mainnet',incoming_detail_available:false,items:[{txid:'b'.repeat(64),kind:'swapin_deposit',source:'explorer',direction:'incoming',amount_sat:10000,
      status:'pending',confirmations:0,splice:{stage:'waiting'},outputs:[{address:prepared.address,amount_sat:10000,is_ours:true}]}]};
    watched.poll_interval=15;
    const rates=requests.filter(r=>r.url.includes('/rate?')).length;
    intervals[1]();await tick();
    assert.ok(el('walletActivityList').textContent.includes('b'.repeat(64)),'fast follow-up displays the actual zero-confirmation transaction');
    assert.equal(el('walletPendingDeposit').hidden,true,'actual details replace the interim balance notice');
    assert.equal(requests.filter(r=>r.url.includes('/rate?')).length,rates,'fast follow-up does not fetch exchange rates');
    nativeSwapin={unconfirmed_sat:0,confirming_sat:0,ready_sat:0};
    activityFeed=JSON.parse(JSON.stringify(activityFeed));
    activityFeed.items[0].status='confirmed';activityFeed.items[0].confirmations=3;activityFeed.items[0].splice.stage='pending';
    intervals[1]();await tick();
    assert.ok(el('walletActivityList').textContent.includes('wallet.splice_pending'));
    activityFeed=JSON.parse(JSON.stringify(activityFeed));
    activityFeed.items[0].splice.stage='confirmed';
    activityFeed.splice_events=[{id:'7'.repeat(64),status:'confirmed',completed_at:Date.now()/1000}];
    watched={...watched,poll_interval:120};
    intervals[1]();await tick();
    assert.ok(el('walletActivityList').textContent.includes('wallet.splice_confirmed'),'tracking continues beyond three deposit confirmations until the splice is confirmed');
    assert.equal(spliceToasts.length,1,'history response can announce completion immediately');
    const completedRequests=requests.length;
    intervals[1]();await tick();assert.equal(requests.length,completedRequests,'fast requests stop after completion');
    assert.equal(spliceToasts.length,1);
    document.hidden=true;intervals[0]();intervals[1]();await tick();assert.equal(requests.length,completedRequests,'hidden browser tabs do not poll');
    document.hidden=false;documentEvents.get('visibilitychange')();await tick();
    assert.ok(requests.length>completedRequests,'returning to the app refreshes the balance');
    el('walletExplorerUrl').value='';await el('walletExplorerForm').onsubmit({preventDefault(){}});await tick();
    assert.equal(watched.source,'https://mempool.space/','saving the default source automatically updates tracking');
    assert.equal(watched.enabled,true);
    assert.equal(el('walletWatchUseExplorer'),undefined,'no second activation button');
    completed=true;console.log('Deposit follow-up: zero confirmations, collapsed history, final splice and idle state.');
    return;
  }
  if(privacyScenario) {
    assert.equal(el('walletContents').hidden,true);assert.equal(el('walletPreferences').hidden,true);
    assert.equal(el('walletToggle').attributes['aria-expanded'],'false');
    switchBackend('lnd-default');await tick();
    assert.equal(el('walletExplorerUrl').value,'http://mempool.local:3006/mempool/','saved explorer preference is restored');
    for(const id of ['walletLightning','walletOnchain']) {assert.equal(el(id).textContent,'••••••');assert.equal(el(id).title,'');}
    assert.ok(!el('walletBreakdown').textContent.includes('1000'));
    assert.equal(el('walletNodeIdentity').hidden,true);assert.equal(el('walletNodeAlias').textContent,'');assert.equal(el('walletNodeAlias').title,'');
    assert.ok(!el('walletBreakdown').textContent.includes('02'+'42'.repeat(32)),'hidden wallet removes node identity as well');
    el('walletToggle').onclick();assert.equal(el('walletContents').hidden,false);assert.equal(el('walletPreferences').hidden,false);
    assert.equal(el('walletLightning').textContent,'••••••','expansion keeps eye setting');
    el('walletUnit').value='fiat';el('walletUnit').onchange();assert.equal(el('walletLightning').textContent,'••••••');
    el('walletPrivacyToggle').onclick();assert.equal(el('walletLightning').textContent,'€0.50');assert.equal(el('walletLightning').title,'1000 sats');
    assert.equal(el('walletNodeAlias').textContent,'Fixture LND ⚡');assert.equal(el('walletNodeIdentity').hidden,false);
    assert.ok(el('walletBreakdown').textContent.includes('02'+'42'.repeat(32)));
    activityFeed={network:'mainnet',incoming_detail_available:true,items:[{txid:'d'.repeat(64),direction:'incoming',amount_sat:10000,status:'pending',outputs:[{address:prepared.address,amount_sat:10000,is_ours:true}]}]};
    el('walletDetails').open=true;el('walletDetails').events.get('toggle')[0]();await tick();
    assert.ok(el('walletPendingReceipts').textContent.includes(prepared.address));
    assert.equal(el('walletPendingReceipts').all().find(n=>n.tagName==='a').href,'http://mempool.local:3006/mempool/tx/'+'d'.repeat(64));
    el('walletToggle').onclick();assert.equal(el('walletContents').hidden,true);
    assert.equal(el('walletLightning').textContent,'••••••');assert.equal(el('walletLightning').title,'','collapse alone removes exact balance hints');
    assert.equal(el('walletNodeAlias').title,'');assert.equal(el('walletNodeColor').style.backgroundColor,'');
    assert.ok(!el('walletBreakdown').textContent.includes('02'+'42'.repeat(32)));
    assert.equal(el('walletPendingReceipts').textContent,'','collapse clears pending addresses and amounts');
    assert.equal(locals.get('bolt12pay.wallet.privacy.hidden'),'0','collapse does not change eye preference');
    el('walletToggle').onclick();assert.equal(el('walletLightning').textContent,'€0.50','expansion restores the separate eye preference');
    el('walletPrivacyToggle').onclick();assert.equal(el('walletLightning').title,'');
    assert.equal(el('walletPendingReceipts').textContent,'','eye hides pending address metadata too');
    switchBackend('phoenixd-ui');await tick();assert.equal(el('walletLightning').textContent,'••••••');
    assert.equal(el('walletPrivacyToggle').attributes['aria-pressed'],'true');
    lang='de';window.dispatchEvent({type:'i18n:language-changed'});assert.equal(el('walletOnchain').textContent,'••••••');
    el('walletToggle').onclick();assert.equal(el('walletContents').hidden,true);
    assert.equal(locals.get('bolt12pay.wallet.privacy.hidden'),'1');assert.equal(locals.get('bolt12pay.wallet.privacy.collapsed'),'1');
    assert.equal(document.documentElement.dataset.walletCollapsed,'1');
    completed=true;console.log('Wallet privacy: saved settings apply before paint and survive refresh, backend, unit and language changes.');
    return;
  }
  assert.equal(el('walletUnit').value,'sats','sats stay the default view');
  assert.equal(el('walletProvider').value,'kraken');
  let staleResolve;nextBalance=new Promise(resolve=>{staleResolve=()=>resolve(response({lightning_sat:999999,onchain_sat:999999}));});
  switchBackend('lnd-default');switchBackend('phoenixd-ui');await tick();
  assert.ok(el('walletLightning').textContent.includes('2,222'));
  staleResolve();await tick();assert.ok(el('walletLightning').textContent.includes('2,222'),'old backend response cannot overwrite new wallet');
  el('walletUnit').value='btc';el('walletUnit').onchange();assert.equal(el('walletLightning').textContent,'0.00002222 BTC');
  assert.equal(locals.get('bolt12pay.wallet.unit'),'btc');
  assert.equal(window.Bolt12Wallet.amount(-1),'-0.00000001 BTC');
  assert.equal(window.Bolt12Wallet.amount(-100000001),'-1.00000001 BTC');
  el('walletUnit').value='fiat';el('walletUnit').onchange();assert.ok(el('walletLightning').textContent.includes('1.11'));
  assert.equal(window.Bolt12Wallet.amount(170718),'€85.36','wallet fiat rounds to cents');
  assert.equal(window.Bolt12Wallet.amount(1),'<€0.01','sub-cent values remain distinguishable from zero');
  const key=window.Bolt12Wallet.identity({backend_id:'lnd-default',direction:'incoming',payment_hash:'same'});
  assert.notEqual(key,window.Bolt12Wallet.identity({backend_id:'phoenixd-ui',direction:'incoming',payment_hash:'same'}));
  const fiatNode=new Element();fiatNode.dataset.walletCurrent='';fiatNode.dataset.amountSat='38914';el('txHistoryList').appendChild(fiatNode);
  const historicNode=new Element();historicNode.dataset.walletHistorical=key;historicNode.dataset.paymentStatus='settled';el('txHistoryList').appendChild(historicNode);
  fiatHistory={items:[{backend_id:'lnd-default',direction:'incoming',payment_hash:'same',fiat:{currency:'EUR',day:'2024-01-01',value:'13.6199',source:'Kraken',rate:'35000',basis:'daily_open'}}]};
  window.Bolt12Wallet.loadHistoryFiat(new URLSearchParams({limit:'50'}),[{}]);await tick();
  assert.equal(fiatNode.textContent,'€19.46','current value appears alone alongside sats');
  assert.ok(historicNode.textContent.includes('€13.62'),'historical value is independently rounded in details');
  assert.ok(historicNode.textContent.includes('2024-01-01'));
  assert.ok(!fiatNode.textContent.includes('2024-01-01'));
  el('walletDetails').open=true;
  el('walletProvider').value='coinbase';el('walletProvider').onchange();await tick();
  assert.equal(locals.get('bolt12pay.wallet.provider'),'coinbase');assert.equal(fiatNode.textContent,'€23.35');
  assert.equal(el('walletDetails').open,true,'refresh keeps details expansion');
  assert.ok(requests.some(r=>r.url.includes('/fiat-history?')&&r.url.includes('provider=coinbase')));
  el('walletProvider').value='kraken';el('walletProvider').onchange();await tick();
  fiatHistory={items:[{backend_id:'lnd-default',direction:'incoming',payment_hash:'same',fiat:{currency:'EUR',day:'2024-01-01',value:null}}]};
  window.Bolt12Wallet.loadHistoryFiat(new URLSearchParams({limit:'50'}),[{}]);await tick();
  assert.ok(historicNode.textContent.includes('historical_missing'));assert.equal(fiatNode.textContent,'€19.46','missing history cannot replace current value');
  switchBackend('lnd-default');await tick();prepared.backend_id='lnd-default';prepared.fee_sat=250;prepared.fee_estimate_available=true;
  assert.equal(el('walletNodeIdentity').hidden,false);assert.equal(el('walletNodeAlias').textContent,'Fixture LND ⚡');
  assert.equal(el('walletNodeColor').style.backgroundColor,'#a84fb0');
  assert.ok(el('walletBreakdown').textContent.includes('02'+'42'.repeat(32)));
  el('walletReceive').onclick();await tick();
  assert.equal(el('walletReceiveExplorer').children[0].href,'https://mempool.space/address/'+prepared.address);
  await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),prepared.address);el('walletClose').onclick();
  locals.set('bolt12pay.wallet.explorer_url.mainnet','javascript:alert(1)');
  el('walletReceive').onclick();await tick();assert.equal(el('walletReceiveExplorer').children[0].href,'https://mempool.space/address/'+prepared.address,'persisted server selection overrides corrupt browser data');el('walletClose').onclick();
  locals.delete('bolt12pay.wallet.explorer_url.mainnet');
  el('walletSend').onclick();await tick();
  assert.equal(el('walletFeeRate').value,'3','opening send loads a current medium-priority rate');
  assert.equal(el('walletFeePriority').value,'medium');assert.equal(requests.find(r=>r.url.endsWith('/fees')).payload.explorer_url,'https://mempool.space/');
  el('walletFeePriority').value='fast';el('walletFeePriority').onchange();assert.equal(el('walletFeeRate').value,'6');
  assert.equal(el('walletFeeRounding').hidden,false,'fractional suggestions explain whole-sat rounding');
  el('walletFeeRate').value='7';el('walletFeeRate').oninput();assert.equal(el('walletFeePriority').value,'manual');
  await el('walletFeeRefresh').onclick();assert.equal(el('walletFeeRate').value,'7','refresh preserves a manual rate');
  assert.equal(requests.filter(r=>r.url.endsWith('/fees')).at(-1).payload.refresh,true);
  feeAge=120;await el('walletFeeRefresh').onclick();feeAge=0;
  const beforeAutoFees=requests.filter(r=>r.url.endsWith('/fees')).length;intervals[0]();await tick();
  assert.equal(requests.filter(r=>r.url.endsWith('/fees')).length,beforeAutoFees+1,'open send dialog automatically refreshes old suggestions');
  assert.equal(el('walletFeeRate').value,'7','automatic refresh preserves manual fees');
  el('walletExplorerUrl').value='http://umbrel.local:3006/de/';await el('walletExplorerForm').onsubmit({preventDefault(){}});
  await el('walletFeeRefresh').onclick();assert.equal(requests.filter(r=>r.url.endsWith('/fees')).at(-1).payload.explorer_url,'http://umbrel.local:3006/de/');
  assert.ok(el('walletFeeInfo').textContent.includes('umbrel.local:3006'));
  el('walletExplorerUrl').value='';await el('walletExplorerForm').onsubmit({preventDefault(){}});
  el('walletFeePriority').value='slow';el('walletFeePriority').onchange();assert.equal(el('walletFeeRate').value,'2');
  el('walletTarget').value=prepared.address;el('walletAmount').value='10000';
  feeFail=true;await el('walletFeeRefresh').onclick();assert.equal(el('walletFeePriority').value,'manual');
  assert.ok(el('walletFeeInfo').textContent.includes('fee_suggestions_unavailable'));
  assert.equal(el('walletTarget').value,prepared.address);assert.equal(el('walletAmount').value,'10000');
  assert.equal(el('walletFeeRate').value,'2','failed quote keeps existing manual input available');
  feeFail=false;
  let feeResolve;nextFees=new Promise(resolve=>{feeResolve=()=>resolve(response({backend_id:'lnd-default',network:'mainnet',source:'https://mempool.space/api/v1/fees/recommended',fetched_at:Date.now()/1000,rates:{medium:{rate:'9',fee_rate:9}}}));});
  const delayedFee=el('walletFeeRefresh').onclick();await tick();el('walletFeeRate').value='4';el('walletFeeRate').oninput();feeResolve();await delayedFee;
  assert.equal(el('walletFeeRate').value,'4','late suggestions cannot overwrite a rate edited while loading');
  await el('walletFeeRefresh').onclick();el('walletFeePriority').value='medium';el('walletFeePriority').onchange();assert.equal(el('walletFeeRate').value,'3');
  el('walletFeeRate').value='2';el('walletFeeRate').oninput();
  el('walletCoins').value='manual';await el('walletCoins').onchange();
  el('walletUtxos').querySelectorAll('input')[1].checked=true;
  const dialog=el('walletDialog');el('walletScan').onclick();assert.equal(dialog.open,false,'scanner must not be blocked by modal dialog');
  window.dispatchEvent({type:'wallet:scanner-closed'});window.dispatchEvent({type:'wallet:scanned',detail:{value:'bitcoin:'+prepared.address}});
  assert.equal(dialog.open,true);assert.equal(el('walletAmount').value,'10000');
  await el('walletSendForm').onsubmit({preventDefault(){}});
  const preview=requests.find(r=>r.url.endsWith('/prepare'));
  assert.deepEqual(preview.payload.utxos,['b'.repeat(64)+':1']);assert.equal(preview.payload.amount_sat,10000);
  assert.equal(preview.payload.subtract_fee,false,'fees are additional by default');
  assert.ok(el('walletConfirmation').textContent.includes('10250 sats'));
  assert.ok(el('walletSendFields').hidden);assert.equal(el('walletConfirm').hidden,false);
  el('walletClose').onclick();await tick();
  el('walletSend').onclick();await tick();
  assert.equal(el('walletSubtractFee').checked,false,'every new payment starts with additional fees');
  assert.equal(el('walletFeeModeHint').hidden,true,'the default does not add explanatory text to the form');
  el('walletSubtractFee').checked=true;el('walletSubtractFee').onchange();
  assert.equal(el('walletAmountLabel').dataset.i18n,'wallet.total_budget_sats');
  el('walletTarget').value='bitcoin:'+prepared.address+'?amount=0.00005';el('walletTarget').oninput();
  assert.equal(el('walletSubtractFee').disabled,true);assert.equal(el('walletSubtractFee').checked,false,'fixed BIP21 amounts cannot be reduced');
  assert.ok(el('walletFeeModeHint').textContent.includes('fee_subtraction_bip21'));
  window.dispatchEvent({type:'wallet:scanned',detail:{value:prepared.address}});
  assert.equal(el('walletSubtractFee').disabled,false);
  el('walletSubtractFee').checked=true;el('walletSubtractFee').onchange();
  lang='de';window.dispatchEvent({type:'i18n:language-changed'});
  assert.equal(el('walletSubtractFee').checked,true,'language switch preserves the explicit fee choice');
  assert.ok(el('walletAmountLabel').textContent.startsWith('de:'));
  lang='en';window.dispatchEvent({type:'i18n:language-changed'});
  el('walletAmount').value='5000';el('walletFeeRate').value='2';
  el('walletCoins').value='manual';await el('walletCoins').onchange();
  el('walletUtxos').querySelectorAll('input')[1].checked=true;
  await el('walletSendForm').onsubmit({preventDefault(){}});
  const budgetRequest=requests.filter(r=>r.url.endsWith('/prepare')).at(-1);
  assert.equal(budgetRequest.payload.subtract_fee,true);assert.equal(budgetRequest.payload.amount_sat,5000);
  assert.deepEqual(budgetRequest.payload.utxos,['b'.repeat(64)+':1']);
  assert.ok(el('walletConfirmation').textContent.includes('wallet.recipient_amount4750 sats'));
  assert.ok(el('walletConfirmation').textContent.includes('wallet.total5000 sats'));
  assert.equal(requests.filter(r=>r.url.endsWith('/confirm')).length,0,'both fee previews remain unsigned');
  const first=el('walletConfirm').onclick();await tick();await el('walletConfirm').onclick();
  assert.equal(requests.filter(r=>r.url.endsWith('/confirm')).length,1,'double click submits only once');
  const confirmed=requests.find(r=>r.url.endsWith('/confirm')).payload;
  assert.deepEqual(Object.keys(confirmed).sort(),['backend_id','token']);assert.equal(confirmed.backend_id,'lnd-default');
  confirmResolve();await first;await tick();assert.equal(el('walletConfirm').hidden,true);
  assert.ok(el('walletConfirmation').all().some(n=>n.tagName==='a'&&n.href==='https://mempool.space/tx/'+'c'.repeat(64)));
  lang='de';window.dispatchEvent({type:'i18n:language-changed'});assert.ok(el('walletDialogTitle').textContent.startsWith('de:'));
  const beforeRequests=requests.length;window.dispatchEvent({type:'i18n:language-changed'});assert.equal(requests.length,beforeRequests,'language switch never sends or refreshes');
  intentConfirmationStatus='confirmed';intentConfirmations=1;
  await el('walletStatus').onclick();
  assert.ok(el('walletSendResult').textContent.includes('wallet.status_confirmed'));
  assert.ok(el('walletSendResult').textContent.includes('wallet.status_confirmed · 1'),'existing transactions can be refreshed without another send');
  const previousDialog=el('walletDialog'),previousIntent={...activeIntent};
  let resolveOldStatus;
  nextIntent=new Promise(resolve=>{resolveOldStatus=()=>resolve(response({...previousIntent,status:'broadcast',txid:'c'.repeat(64),confirmation_status:'pending',confirmations:0}));});
  const oldStatus=el('walletStatus').onclick();
  assert.equal(el('walletStatus').disabled,true,'a status query immediately shows a busy state');
  assert.ok(el('walletStatus').textContent.includes('wallet.checking_status'));
  const statusRequests=requests.filter(r=>r.url.includes('/intent/')).length;
  await el('walletStatus').onclick();
  assert.equal(requests.filter(r=>r.url.includes('/intent/')).length,statusRequests,'double clicks coalesce status queries without resending');
  el('walletNew').onclick();
  const newDialog=el('walletDialog');
  assert.notEqual(newDialog,previousDialog);assert.equal(previousDialog.isConnected,false);
  assert.equal(body.all().filter(n=>n.id==='walletDialog').length,1,'only one wallet dialog may own the shared IDs');
  assert.ok(el('walletDialogTitle').textContent.includes('wallet.send'),'new-payment title is bound to the new dialog');
  assert.equal(typeof el('walletClose').onclick,'function','the new close button must have its own handler');
  await tick();
  assert.equal(el('walletSubtractFee').checked,false);
  el('walletTarget').value=prepared.address;el('walletAmount').value='7000';el('walletFeeRate').value='2';
  await el('walletSendForm').onsubmit({preventDefault(){}});
  const newToken=sessions.get('bolt12pay.wallet.intent.lnd-default');
  assert.notEqual(newToken,previousIntent.token);
  resolveOldStatus();await oldStatus;await tick();
  assert.equal(sessions.get('bolt12pay.wallet.intent.lnd-default'),newToken,'late old status cannot replace a new quote');
  assert.ok(el('walletConfirmation').textContent.includes('7000 sats'));
  const beforeCancel=requests.filter(r=>r.url.endsWith('/cancel')).length;
  el('walletClose').onclick();assert.equal(el('walletDialog'),undefined,'new-payment form closes immediately');
  await tick();
  const cancelled=requests.filter(r=>r.url.endsWith('/cancel')).slice(beforeCancel);
  assert.equal(cancelled.length,1,'queued close events cancel the new quote only once');
  assert.equal(cancelled[0].payload.token,newToken);
  assert.equal(requests.filter(r=>r.url.endsWith('/confirm')).length,1,'opening, refreshing and closing never submit another transaction');
  el('walletSend').onclick();await tick();
  const escapeDialog=el('walletDialog');escapeDialog.close();await tick();
  assert.equal(el('walletDialog'),undefined,'native close events still clean up the dialog');
  el('walletSend').onclick();await tick();el('walletScan').onclick();
  assert.equal(el('walletDialog').open,false);
  switchBackend('phoenixd-ui');await tick();assert.equal(el('walletDialog'),undefined,'backend switch discards old confirmation and UTXOs');
  window.dispatchEvent({type:'wallet:scanner-closed'});await tick();
  assert.equal(el('walletDialog'),undefined,'closing an old scanner cannot revive a discarded backend dialog');
  assert.equal(el('walletNodeIdentity').hidden,true);assert.equal(el('walletNodeAlias').textContent,'');assert.equal(el('walletNodeAlias').title,'');
  assert.equal(el('walletNodeColor').style.backgroundColor,'');assert.ok(!el('walletBreakdown').textContent.includes('02'+'42'.repeat(32)));
  switchBackend('lnd-default');await tick();el('walletUnit').value='sats';el('walletUnit').onchange();
  activityFeed={network:'mainnet',incoming_detail_available:true,items:[
    {txid:'d'.repeat(64),direction:'incoming',amount_sat:38914,fee_sat:0,status:'pending',confirmations:0,timestamp:1700000000,kind:'onchain',outputs:[{address:'1BitcoinEaterAddressDontSendf59kuE',amount_sat:5000,is_ours:false},{address:prepared.address,amount_sat:38914,is_ours:true}]},
    {txid:'e'.repeat(64),direction:'outgoing',amount_sat:22369,fee_sat:144,status:'confirmed',confirmations:43,timestamp:1700000100,kind:'onchain',outputs:[{address:prepared.address,amount_sat:2000,is_ours:true},{address:'1BitcoinEaterAddressDontSendf59kuE',amount_sat:22225,is_ours:false}]},
    {txid:'f'.repeat(64),direction:'incoming',amount_sat:5000,fee_sat:0,status:'confirmed',confirmations:4,timestamp:1700000200,kind:'channel_close',outputs:[{address:'1BitcoinEaterAddressDontSendf59kuE',amount_sat:3000,is_ours:false},{address:prepared.address,amount_sat:null,is_ours:null}]},
    {txid:'a'.repeat(64),direction:'outgoing',amount_sat:1000,fee_sat:20,status:'conflicted',confirmations:-1,timestamp:1700000300,kind:'onchain',outputs:[{address:prepared.address,amount_sat:null,is_ours:null}]}]};
  el('walletActivity').onclick();el('onchainActivitySection').events.get('toggle')[0]();await tick();
  assert.equal(el('walletActivityList').children.length,4);
  let chainTx=el('walletActivityList').children[0].children[0];
  assert.equal(chainTx.tagName,'details');assert.equal(chainTx.open,false);
  assert.ok(!chainTx.children[0].textContent.includes('d'.repeat(64)),'summary keeps full TXID in details');
  assert.equal(chainTx.all().find(n=>n.className==='walletTxId').textContent,'d'.repeat(64));
  assert.deepEqual(el('walletActivityList').all().filter(n=>n.className==='walletTxStatus').map(n=>n.dataset.status),['pending','confirmed','confirmed','conflicted']);
  assert.ok(el('walletActivityList').children[1].textContent.includes('144 sats'));
  assert.ok(el('walletActivityList').children[2].textContent.includes('wallet.channel_close'));
  const txLinks=()=>el('walletActivityList').all().filter(n=>n.tagName==='a');
  const saveExplorer=async value=>{el('walletExplorerUrl').value=value;await el('walletExplorerForm').onsubmit({preventDefault(){}});await tick();};
  assert.ok(txLinks().some(n=>n.href==='https://mempool.space/tx/'+'d'.repeat(64)));
  assert.ok(txLinks().some(n=>n.href==='https://mempool.space/address/'+prepared.address));
  assert.ok(chainTx.textContent.includes('wallet.receiving_address'));
  assert.ok(!chainTx.textContent.includes('wallet.destination_address'),'incoming external outputs are not labelled as our payment destination');
  const primaryOutputs=tx=>tx.children[1].children.filter(n=>n.className==='walletTxOutput');
  const moreOutputs=tx=>tx.all().find(n=>n.className==='walletMoreOutputs');
  assert.equal(primaryOutputs(chainTx).length,1);
  assert.ok(primaryOutputs(chainTx)[0].textContent.includes(prepared.address),'own receipt is primary even when the external output comes first in LND');
  assert.equal(moreOutputs(chainTx),undefined,'incoming transactions never display other wallets’ outputs, even in a foldout');
  assert.ok(!chainTx.textContent.includes('1BitcoinEaterAddressDontSendf59kuE'));
  assert.ok(!chainTx.all().some(n=>n.href?.includes('1BitcoinEaterAddressDontSendf59kuE')),'foreign output links are absent from incoming transactions');
  let outgoingTx=el('walletActivityList').children[1].children[0];
  assert.equal(primaryOutputs(outgoingTx).length,1);assert.ok(primaryOutputs(outgoingTx)[0].textContent.includes('wallet.destination_address'));
  assert.ok(primaryOutputs(outgoingTx)[0].textContent.includes('1BitcoinEaterAddressDontSendf59kuE'));
  assert.equal(moreOutputs(outgoingTx).open,false);assert.ok(moreOutputs(outgoingTx).textContent.includes('wallet.own_address'));
  const unknownTx=el('walletActivityList').children[3].children[0];
  assert.equal(primaryOutputs(unknownTx).length,0);assert.equal(moreOutputs(unknownTx).open,false);
  assert.ok(moreOutputs(unknownTx).textContent.includes('wallet.output_address'),'unattributed outputs are not guessed to be destinations or change');
  const noOwnAddressTx=el('walletActivityList').children[2].children[0];
  assert.ok(noOwnAddressTx.textContent.includes('wallet.receiving_address_unavailable'));
  assert.equal(moreOutputs(noOwnAddressTx),undefined);
  assert.ok(!noOwnAddressTx.textContent.includes(prepared.address),'unknown ownership cannot be shown as our receiving address');
  assert.ok(!noOwnAddressTx.textContent.includes('1BitcoinEaterAddressDontSendf59kuE'));
  assert.ok(el('walletPendingReceipts').textContent.includes(prepared.address));
  assert.ok(!el('walletPendingReceipts').textContent.includes('1BitcoinEaterAddressDontSendf59kuE'),'external outputs are never presented as own pending deposits');
  const beforeExplorerRequests=requests.length;
  await saveExplorer('http://umbrel.local:3006/mempool');
  assert.equal(locals.get('bolt12pay.wallet.explorer_url.mainnet'),'http://umbrel.local:3006/mempool/');
  assert.ok(txLinks().every(n=>n.href.startsWith('http://umbrel.local:3006/mempool/')));
  assert.ok(txLinks().every(n=>n.target==='_blank'&&n.rel==='noopener noreferrer'&&n.referrerPolicy==='no-referrer'));
  let stopped=false;txLinks()[0].onclick({stopPropagation(){stopped=true;}});assert.equal(stopped,true,'explorer clicks do not toggle the transaction');
  await saveExplorer('https://startos.local/explorer/');
  assert.ok(txLinks().every(n=>n.href.startsWith('https://startos.local/explorer/')));
  blockExplorerStorage=true;await saveExplorer('http://private.local/');
  assert.ok(el('walletExplorerMessage').textContent.includes('explorer_saved'),'server persistence does not depend on browser storage');
  assert.ok(txLinks().every(n=>n.href.startsWith('http://private.local/')),'private override still applies when browser storage is unavailable');
  blockExplorerStorage=false;await saveExplorer('https://startos.local/explorer/');
  for(const invalid of ['javascript:alert(1)','//example.com','https://user:secret@example.com/','https://example.com/?tx=one','https://example.com/#fragment']) {
    await saveExplorer(invalid);assert.ok(el('walletExplorerMessage').textContent.includes('explorer_invalid'));
    assert.equal(locals.get('bolt12pay.wallet.explorer_url.mainnet'),'https://startos.local/explorer/');
    assert.ok(txLinks().every(n=>n.href.startsWith('https://startos.local/explorer/')));
  }
  assert.ok(requests.slice(beforeExplorerRequests).every(r=>r.url.startsWith('/api/wallet/')),'settings never query third-party URLs from the browser');
  assert.ok(requests.slice(beforeExplorerRequests).some(r=>r.url.endsWith('/explorer')),'saving persists the unified explorer preference');
  await saveExplorer('');assert.ok(txLinks().some(n=>n.href==='https://mempool.space/tx/'+'d'.repeat(64)));
  chainTx=el('walletActivityList').children[0].children[0];chainTx.open=true;
  outgoingTx=el('walletActivityList').children[1].children[0];outgoingTx.open=true;moreOutputs(outgoingTx).open=true;
  el('walletRefresh').onclick();await tick();
  chainTx=el('walletActivityList').children[0].children[0];assert.equal(chainTx.open,true,'refresh preserves expanded transaction');
  outgoingTx=el('walletActivityList').children[1].children[0];assert.equal(outgoingTx.open,true);
  assert.equal(moreOutputs(outgoingTx).open,true,'refresh preserves separately expanded extra outputs on outgoing transactions');
  el('walletUnit').value='btc';el('walletUnit').onchange();
  chainTx=el('walletActivityList').children[0].children[0];assert.equal(chainTx.open,true,'unit changes preserve expansion');
  outgoingTx=el('walletActivityList').children[1].children[0];assert.equal(moreOutputs(outgoingTx).open,true,'unit changes preserve extra output expansion');
  lang='fr';window.dispatchEvent({type:'i18n:language-changed'});
  chainTx=el('walletActivityList').children[0].children[0];assert.equal(chainTx.open,true);
  outgoingTx=el('walletActivityList').children[1].children[0];assert.equal(moreOutputs(outgoingTx).open,true,'language changes preserve extra output expansion');
  window.copyText=async value=>{copied.push(value);};
  await chainTx.all().find(n=>n.tagName==='button').onclick();assert.equal(copied.at(-1),'d'.repeat(64),'copy uses complete exact TXID');
  walletNetwork='testnet';activityFeed.network='testnet';el('walletRefresh').onclick();await tick();
  assert.ok(txLinks().some(n=>n.href==='https://mempool.space/testnet/tx/'+'d'.repeat(64)));
  await saveExplorer('http://testnet.local/');
  walletNetwork='mainnet';activityFeed.network='mainnet';el('walletRefresh').onclick();await tick();
  assert.equal(el('walletExplorerUrl').value,'');assert.ok(txLinks().every(n=>n.href.startsWith('https://mempool.space/')));
  walletNetwork='testnet4';activityFeed.network='testnet4';el('walletRefresh').onclick();await tick();
  assert.ok(txLinks().some(n=>n.href==='https://mempool.space/testnet4/tx/'+'d'.repeat(64)));
  walletNetwork='signet';activityFeed.network='signet';el('walletRefresh').onclick();await tick();
  assert.ok(txLinks().some(n=>n.href==='https://mempool.space/signet/tx/'+'d'.repeat(64)));
  walletNetwork='regtest';activityFeed.network='regtest';el('walletRefresh').onclick();await tick();
  assert.equal(txLinks().length,0,'regtest has no public mempool.space fallback');await saveExplorer('http://regtest.local/');
  assert.ok(txLinks().every(n=>n.href.startsWith('http://regtest.local/')));
  walletNetwork='mainnet';activityFeed={network:'mainnet',items:[],incoming_detail_available:false};switchBackend('phoenixd-ui');await tick();
  assert.equal(el('walletPendingReceipts').textContent,'','backend switch clears old LND receipt addresses');
  assert.ok(!el('walletActivityList').textContent.includes(prepared.address));
  assert.equal(el('walletDepositWatch').hidden,false);
  assert.equal(el('walletWatchToggle'),undefined,'tracking has no redundant activation button');
  await saveExplorer('http://own-mempool.local:3006/');
  assert.equal(watched.enabled,true);
  assert.equal(requests.filter(r=>r.url.endsWith('/explorer')).at(-1).payload.explorer_url,'http://own-mempool.local:3006/');
  const oldAddress='1BitcoinEaterAddressDontSendf59kuE';
  activityFeed={network:'mainnet',incoming_detail_available:false,items:[{txid:'b'.repeat(64),direction:'incoming',amount_sat:10000,
    fee_sat:null,sender_fee_sat:330,status:'confirmed',confirmations:1,timestamp:1700001000,kind:'swapin_deposit',source:'explorer',
    outputs:[{address:oldAddress,amount_sat:10000,is_ours:null,is_watched:true}]}]};
  el('walletWatchAddress').value=oldAddress;
  await el('walletWatchImport').onsubmit({preventDefault(){}});await tick();
  assert.ok(el('walletWatchAddresses').textContent.includes(oldAddress));
  assert.ok(el('walletWatchAddresses').textContent.includes('watch_manual'));
  const watchedTx=el('walletActivityList').children[0].children[0];
  assert.ok(watchedTx.textContent.includes(oldAddress));
  assert.ok(watchedTx.textContent.includes('watch_address'));
  assert.ok(watchedTx.textContent.includes('watch_deposit_hint'));
  assert.ok(watchedTx.textContent.includes('watch_sender_fee'));
  assert.ok(!watchedTx.textContent.includes('wallet.fee0 sats'));
  assert.ok(watchedTx.all().some(n=>n.href==='http://own-mempool.local:3006/tx/'+'b'.repeat(64)));
  await saveExplorer('');
  assert.ok(txLinks().every(n=>n.href.startsWith('https://mempool.space/')),'saving an empty URL explicitly restores the default source for tracking and links');
  await saveExplorer('http://own-mempool.local:3006/');
  el('walletReceive').onclick();await tick();
  assert.equal(el('walletReceivePrevious').hidden,false);
  const oldRow=el('walletReceiveSaved').children.find(row=>row.textContent.includes(oldAddress));
  await oldRow.all().find(n=>n.tagName==='button').onclick();
  assert.equal(el('walletReceiveAddress').textContent,oldAddress);
  assert.equal(requests.filter(r=>r.url.endsWith('/receive-addresses/live')).at(-1).payload.address,oldAddress,'saved QR selection also updates the one-address live subscription');
  await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),oldAddress,'Copy follows the selected old address');
  await el('walletReceiveAddress').onclick();assert.equal(copied.at(-1),oldAddress);
  const clipboard=context.navigator.clipboard;
  context.navigator.clipboard={writeText:async()=>{throw new Error('Permission denied');}};
  await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),oldAddress,'denied modern clipboard uses a selectable modal fallback');
  assert.ok(el('walletDialogMessage').textContent.includes('wallet.copied'));
  assert.ok(!el('walletDialog').all().some(n=>n.tagName==='textarea'),'temporary copy input is removed');
  context.navigator.clipboard=undefined;
  await el('walletCopyAddress').onclick();assert.equal(copied.at(-1),oldAddress,'HTTP without Clipboard API can copy');
  const copies=copied.length;fallbackCopySuccess=false;
  await el('walletCopyAddress').onclick();assert.equal(copied.length,copies);
  assert.ok(el('walletDialogMessage').textContent.includes('wallet.copy_failed'),'a rejected fallback never reports success');
  assert.equal(el('walletCopyAddress').disabled,false);
  fallbackCopySuccess=true;context.navigator.clipboard=clipboard;
  const savedCopies=el('walletWatchAddresses').children.find(row=>row.textContent.includes(oldAddress));
  await savedCopies.all().find(n=>n.tagName==='button'&&n.textContent.includes('wallet.copy')).onclick();
  assert.equal(copied.at(-1),oldAddress,'saved receiving addresses remain copyable without a new daemon address');
  el('walletClose').onclick();await tick();
  let releaseActivity;
  nextActivity=new Promise(resolve=>{releaseActivity=resolve;});
  const beforeRefresh=requests.filter(r=>r.url.includes('/activity?')).length;
  const manualRefresh=el('walletRefresh').onclick();
  assert.equal(el('walletRefresh').disabled,true,'refresh visibly remains busy while history is being checked');
  await tick();intervals[0]();await tick();
  assert.equal(requests.filter(r=>r.url.includes('/activity?')).length,beforeRefresh+1,'background polling reuses the running history request');
  assert.ok(requests.filter(r=>r.url.includes('/activity?')).at(-1).url.includes('refresh=true'),'manual refresh requests a fresh explorer check');
  releaseActivity(response({...activityFeed,backend_id:'phoenixd-ui',watch:watched}));
  await manualRefresh;await tick();
  assert.equal(el('walletRefresh').disabled,false);
  assert.ok(el('walletActivityList').textContent.includes('b'.repeat(64)),'the completed history request is displayed rather than displaced');
  activityFeed.items[0].splice={stage:'waiting',transactions:[],checked_at:Date.now()/1000};
  el('walletRefresh').onclick();await tick();
  assert.ok(el('walletActivityList').textContent.includes('splice_waiting_confirmations'));
  activityFeed.items[0].confirmations=3;
  el('walletRefresh').onclick();await tick();
  assert.ok(el('walletActivityList').textContent.includes('splice_waiting_channel'));
  activityFeed.items[0].splice={stage:'pending',transactions:[{txid:'7'.repeat(64),network_fee_sat:170,confirmations:0}],checked_at:Date.now()/1000};
  el('walletRefresh').onclick();await tick();
  assert.ok(el('walletActivityList').textContent.includes('splice_pending'));
  assert.ok(el('walletActivityList').textContent.includes('splice_confirmation_count: 0'),'splice confirmations are independent of the three deposit confirmations');
  assert.equal(spliceToasts.length,0,'Unconfirmed channel funding does not notify completion');
  activityFeed.items[0].splice.stage='confirmed';
  spliceEvents=[{id:'6'.repeat(64),status:'confirmed',completed_at:Date.now()/1000}];
  el('walletRefresh').onclick();await tick();
  assert.ok(el('walletActivityList').textContent.includes('splice_confirmed'));
  assert.ok(el('walletActivityList').textContent.includes('splice_verified_hint'));
  assert.ok(el('walletActivityList').all().some(n=>n.href==='http://own-mempool.local:3006/tx/'+'7'.repeat(64)));
  assert.equal(spliceToasts.length,1);
  el('walletRefresh').onclick();await tick();assert.equal(spliceToasts.length,1,'Repeated polling never repeats a completed splice toast');
  const noticeKey='bolt12pay.splice-in.notices.v1';
  locals.set(noticeKey,JSON.stringify([...JSON.parse(locals.get(noticeKey)),'8'.repeat(64)]));
  spliceEvents=[{id:'8'.repeat(64),status:'confirmed',completed_at:Date.now()/1000}];
  el('walletRefresh').onclick();await tick();assert.equal(spliceToasts.length,1,'Another view’s saved claim prevents a replay');
  document.hidden=true;spliceEvents=[{id:'4'.repeat(64),status:'confirmed',completed_at:Date.now()/1000}];
  el('walletRefresh').onclick();await tick();assert.equal(spliceToasts.length,1);
  assert.ok(!JSON.parse(locals.get(noticeKey)).includes('4'.repeat(64)),'Hidden tabs do not consume the notification');
  document.hidden=false;el('walletRefresh').onclick();await tick();assert.equal(spliceToasts.length,2);
  spliceEvents=[{id:'5'.repeat(64),status:'confirmed',completed_at:Date.now()/1000-3600}];
  el('walletRefresh').onclick();await tick();assert.equal(spliceToasts.length,2,'Old imported completion events are not replayed');
  let claimNotice;
  context.navigator.locks={request:async(_,callback)=>new Promise(resolve=>{claimNotice=()=>{callback();resolve();};})};
  spliceEvents=[{id:'3'.repeat(64),status:'confirmed',completed_at:Date.now()/1000}];
  el('walletRefresh').onclick();await tick();
  switchBackend('lnd-default');await tick();claimNotice();await tick();
  assert.equal(spliceToasts.length,2,'A queued old-wallet notification cannot appear after backend switch');
  delete context.navigator.locks;spliceEvents=[];
  switchBackend('phoenixd-ui');await tick();
  let obsoleteActivity;
  nextActivity=new Promise(resolve=>{obsoleteActivity=()=>resolve(response({...activityFeed,backend_id:'phoenixd-ui',watch:{...watched,enabled:true}}));});
  el('walletRefresh').onclick();await tick();
  el('walletExplorerEnabled').checked=false;const disabledExplorer=el('walletExplorerEnabled').onchange();await tick();
  assert.equal(watched.enabled,false);
  obsoleteActivity();await disabledExplorer;await tick();
  assert.equal(el('walletExplorerEnabled').checked,false,'late activity cannot restore disabled tracking');
  let obsoleteWatch;
  nextWatch=new Promise(resolve=>{obsoleteWatch=()=>resolve(response({network:'mainnet',explorer:{configured:true,enabled:true,source:'http://obsolete.local/',revision:'obsolete'},watch:{...watched,enabled:true,source:'http://obsolete.local/'}}));});
  el('walletExplorerEnabled').checked=true;const pendingWatch=el('walletExplorerEnabled').onchange();await tick();
  switchBackend('lnd-default');await tick();obsoleteWatch();await pendingWatch;await tick();
  assert.equal(el('walletDepositWatch').hidden,true,'a stale Phoenixd settings response cannot alter LND');
  switchBackend('phoenixd-ui');await tick();
  assert.equal(el('walletExplorerEnabled').checked,false,'server opt-out survives backend changes and ignores stale responses');
  el('walletExplorerEnabled').checked=true;await el('walletExplorerEnabled').onchange();await tick();
  let obsoleteFees;nextFees=new Promise(resolve=>{obsoleteFees=()=>resolve(response({backend_id:'phoenixd-ui',network:'mainnet',source:'https://mempool.space/api/v1/fees/recommended',fetched_at:Date.now()/1000,rates:{medium:{rate:'88',fee_rate:88}}}));});
  el('walletSend').onclick();await tick();
  assert.equal(el('walletFeeTreatment').hidden,true,'Phoenixd cannot promise an exact total including fees');
  assert.equal(el('walletSubtractFee').checked,false);assert.equal(el('walletSubtractFee').disabled,true);
  switchBackend('lnd-default');await tick();obsoleteFees();await tick();
  assert.equal(el('walletDialog'),undefined,'old fee request cannot restore a dialog after backend switch');
  assert.equal(requests.filter(r=>r.url.endsWith('/confirm')).length,1,'view and copy actions cannot send another payment');
  assert.ok(!locals.has('balance'),'balances are never persisted in local storage');
  completed=true;console.log('Wallet UI: stale backend, units, history, scanner, exact selection, confirmation, duplicate click and i18n passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
