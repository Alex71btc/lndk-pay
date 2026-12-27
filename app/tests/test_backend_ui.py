"""Execute selection and activity merging logic in Node without a live wallet."""
import re
import json
import subprocess
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1]


def run(script):
    result = subprocess.run(['node', '-'], input=script, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise AssertionError(result.stderr)


class BackendUiTests(unittest.TestCase):
    def test_nwc_relay_reassignment_controller(self):
        result = subprocess.run(
            ["node", str(APP / "tests" / "nwc_reassignment_ui.cjs")],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_nwc_auto_lock_controller(self):
        result = subprocess.run(
            ["node", str(APP / "tests" / "nwc_auto_lock_ui.cjs")],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_reads_recover_reachability_and_retire_old_status_responses(self):
        result = subprocess.run(['node', str(APP / 'tests/backend_recovery.cjs')],
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_nwc_backend_picker_and_submission_are_independent(self):
        source = (APP / 'assets/shared-tools.js').read_text()
        start = source.index('    function syncNwcBackendFields()')
        sync = source[start:source.index('    function initNwcUi()', start)]
        start = source.index('    async function createNwcConnection()')
        create = source[start:source.index('    function closeNwcEditor()', start)]
        run('''
const assert = require("node:assert/strict");
const LND="lnd-default", PHOENIX="phoenixd-example";
const wallet={id:LND,activityWallets:[LND,PHOENIX]};
const window={LightningBackend:wallet};
let nwcUnlocked=true,nwcBackendInitialized=false;
const nwcBackendFields={hidden:true};
const nwcBackendSelect={value:"",options:[],replaceChildren(...nodes){this.options=nodes;}};
const button={disabled:false};
const document={createElement:()=>({dataset:{}}),getElementById:()=>button};
const setUiText=(node,key)=>{node.dataset.i18n=key;node.textContent=key;};
const t=key=>key;
const messages=[],requests=[];
const setStatus=(...args)=>messages.push(args);
const nwcNameInput={value:"Fixture"},nwcRelaySource={value:"external"},nwcRelayInput={value:"wss://relay.fixture/"};
const nwcAllowGetInfoInput={checked:true},nwcAllowGetBalanceInput={checked:false},nwcAllowPayInvoiceInput={checked:true};
const nwcMaxPaymentInput={value:"500"},nwcBudgetPeriod={value:"day"},nwcBudgetAmount={value:"1000"};
const nwcUriOutput={value:""},nwcRelayStatus=null,nwcConnectionsCache=[];
const nwcStateVersion=1,isNwcUiUnlocked=()=>true;
const renderNwcQr=()=>{},loadNwcConnections=async()=>{},loadNostrStatus=async()=>{},refreshNwcRelayStatus=async()=>{};
async function sendNwcRequest(url,options){requests.push(JSON.parse(options.body));return {connection:{uri:"fixture"}};}
''' + sync + create + '''
(async()=>{
  syncNwcBackendFields();
  assert.equal(nwcBackendSelect.value,LND);
  assert.equal(nwcBackendFields.hidden,false);
  assert.deepEqual(nwcBackendSelect.options.map(o=>o.value),["",LND,PHOENIX]);
  nwcBackendSelect.value=PHOENIX;syncNwcBackendFields();
  await createNwcConnection();
  assert.equal(requests[0].backend_id,PHOENIX);
  assert.equal(requests[0].relay_url,"wss://relay.fixture/");
  assert.equal(requests[0].budget_amount_sat,1000);
  assert.equal(requests[0].allow_get_balance,false);
  wallet.id=PHOENIX;
  nwcBackendInitialized=false;syncNwcBackendFields();
  assert.equal(nwcBackendSelect.value,PHOENIX);
  nwcBackendSelect.value=LND;syncNwcBackendFields();
  await createNwcConnection();
  assert.equal(requests[1].backend_id,LND);
  wallet.id=LND;syncNwcBackendFields();
  assert.equal(nwcBackendSelect.value,LND);
  wallet.activityWallets=[PHOENIX];wallet.id=PHOENIX;syncNwcBackendFields();
  assert.equal(nwcBackendSelect.value,"","never silently substitute an unavailable selected wallet");
  assert.equal(nwcBackendFields.hidden,false);
  await createNwcConnection();
  assert.equal(requests.length,2);
  assert.equal(messages.at(-1)[0],"nwc.backend_unavailable");
  nwcBackendSelect.value=PHOENIX;syncNwcBackendFields();
  assert.equal(nwcBackendFields.hidden,true);
  for(const id of [LND,PHOENIX]){
    nwcBackendInitialized=false;wallet.id=id;wallet.activityWallets=[id];syncNwcBackendFields();
    assert.equal(nwcBackendSelect.value,id);
    assert.equal(nwcBackendFields.hidden,true);
    await createNwcConnection();
    assert.equal(requests.at(-1).backend_id,id);
  }
  wallet.activityWallets=[];wallet.id=null;syncNwcBackendFields();
  await createNwcConnection();assert.equal(requests.length,4);
})().catch(err=>{console.error(err);process.exitCode=1;});
''')

    def test_wallet_keeps_both_more_tools_shortcuts(self):
        html = (APP / 'frontend/admin/index.html').read_text()
        shortcuts = list(re.finditer(r'<a class="[^"]*walletToolsShortcut[^"]*" href="#walletToolsTitle">[\s\S]*?</a>', html))
        self.assertEqual(len(shortcuts), 2)
        for shortcut in shortcuts:
            self.assertIn('<span class="lightningToolsIcon" aria-hidden="true"><img src="/assets/icons/lightning-tools.svg?v=2" alt=""></span>', shortcut.group())
            self.assertNotIn('<svg', shortcut.group())
            self.assertIn('<span data-i18n="nav.more_tools"></span>', shortcut.group())
        self.assertLess(html.index('data-i18n="title.app_wallet"', html.index('<body>')), shortcuts[0].start())
        self.assertLess(shortcuts[0].start(), html.index('id="walletOverview"'))
        self.assertGreater(shortcuts[1].start(), html.index('id="payForm"'))

    def test_setup_token_hydration_ignores_even_legacy_secret_responses(self):
        source = (APP / 'assets/setup-ui.js').read_text()
        start = source.index('    function configure(config,')
        hydrate = source[start:source.index('    function showErrors(', start)]
        run('''
const assert=require('node:assert/strict');
const window={__t:key=>key};
const token={value:'',dataset:{}}, editor={}, backdrop={}, securityCheckbox={};
const elements={};
const byId=id=>elements[id]??={replaceChildren(){}};
const document={querySelectorAll:()=>[]};
const model={readServer:cfg=>({cloudflare_zone_id:cfg.cloudflare.zone_id}),suggestions:()=>[]};
let data,initial,draft,latest;
const setLabel=()=>{},say=()=>{},showErrors=()=>{},onDirectOffer=()=>{},syncFields=()=>{},dnsStatus=()=>{},render=()=>{};
''' + hydrate + '''
const base={revision:'test-revision',authenticated_setup:true};
configure({...base,cloudflare:{zone_id:'ab'.repeat(16),api_token:'synthetic-legacy-secret',api_token_set:true}});
assert.equal(token.value,'');
assert.equal(byId('removeSetupTokenBtn').hidden,false);
assert.equal(token.placeholder,'setup.ph.cf_api_token_saved');
configure({...base,cloudflare:{api_token_set:false}});
assert.equal(token.value,'');
assert.equal(byId('removeSetupTokenBtn').hidden,true);
assert.equal(token.placeholder,'setup.ph.cf_api_token');
''')

    def test_lifecycle_watcher_coalesces_config_reads_and_keeps_offline_distinct(self):
        run(r'''
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(''' + json.dumps(str(APP / 'assets/lightning-backend.js')) + r''', 'utf8');
function events() { return {listeners:{},
 addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); },
 emit(type) { for(const fn of this.listeners[type] || []) fn(); },
}; }
const document = Object.assign(events(), {hidden:false,querySelectorAll:()=>[],getElementById:()=>null});
const changes=[], requests=[], timers=new Map();let timerId=0;
const window = Object.assign(events(), {dispatchEvent:event=>changes.push(event)});
class CustomEvent { constructor(type, options) {this.type=type;this.detail=options.detail;} }
vm.runInNewContext(source,{window,document,CustomEvent,
 fetch(url) {assert.equal(url,'/api/lightning-backend?probe=false');
   return new Promise(resolve=>requests.push({resolve}));},
 setTimeout(fn) {const id=++timerId;timers.set(id,fn);return id;},
 clearTimeout(id) {timers.delete(id);},
});
const state={active:'lnd-default',lnd_configured:true,lnd:{enabled:true,removed:false,revision:'one'},
 phoenixd:{id:'phoenixd-test',revision:'phoenix-one'}};
function reply(index,body=state,status=200) {requests[index].resolve({ok:status===200,json:async()=>body});}
const flush=()=>new Promise(setImmediate);
function tick() {assert.equal(timers.size,1);const [id,fn]=timers.entries().next().value;timers.delete(id);fn();}
(async()=>{
 assert.equal(window.LightningBackend.lndEnabled,false);
 const first=window.LightningBackend.refreshState();
 window.emit('focus');window.emit('focus');
 assert.equal(requests.length,1,'focus events coalesce with an existing config read');
 reply(0);await first;
 assert.equal(window.LightningBackend.lndEnabled,true);
 assert.equal(window.LightningBackend.id,'lnd-default');
 assert.equal(timers.size,1);
 tick();reply(1);await flush();
 assert.equal(changes.length,1,'unchanged status does not restart wallet/notification views');
 tick();reply(2,{detail:'offline'},503);await flush();
 assert.equal(window.LightningBackend.lndEnabled,true,'app outage is not backend deactivation');
 assert.equal(changes.length,1);
 document.hidden=true;document.emit('visibilitychange');window.emit('focus');
 assert.equal(timers.size,0);
 assert.equal(requests.length,3,'hidden tabs do no repeated state reads');
 document.hidden=false;document.emit('visibilitychange');window.emit('focus');
 assert.equal(requests.length,4);
 reply(3,{...state,active:'phoenixd-test'});await flush();
 assert.equal(window.LightningBackend.id,'phoenixd-test');
 assert.equal(window.LightningBackend.lndEnabled,true,'active selector is independent of LND enablement');
 tick();reply(4,{...state,active:'phoenixd-test',lnd:{enabled:false,removed:false,revision:'two'}});await flush();
 assert.equal(window.LightningBackend.lndEnabled,false);
 assert.equal(window.LightningBackend.lndRevision,'two');
 tick();reply(5,{...state,active:'phoenixd-test',lnd:{enabled:true,removed:true,revision:'three'}});await flush();
 assert.equal(window.LightningBackend.lndEnabled,false,'removed wallets cannot be enabled by a stale flag');
 tick();reply(6,{...state,active:'phoenixd-test',lnd:{enabled:true,removed:false,revision:'four'}});await flush();
 assert.equal(window.LightningBackend.lndEnabled,true);
 assert.equal(window.LightningBackend.id,'phoenixd-test');
 assert.equal(timers.size,1,'repeated lifecycle changes never duplicate timers');
})().catch(error=>{console.error(error);process.exitCode=1;});
''')

    def test_create_and_decode_use_shared_handlers_and_backend(self):
        source = (APP / 'assets/shared-offer-tools.js').read_text()
        run(r'''
const assert = require('node:assert/strict');
const ids = ['createOfferBtn','amountInput','messageInput','historyCreateOfferForm',
  'historyCreateOfferBtn','historyOfferAmount','historyOfferDescription','historyDecodeOfferForm',
  'historyDecodeBtn','historyDecodeInput','historyDecodeOutput','decodeBtn','decodeInput','decodeOutput','historyList'];
function element() {
  return {value:'', disabled:false, dataset:{}, events:{},
    matches(selector){assert.equal(selector,':disabled');return this.disabled;},
    addEventListener(type, cb){assert.equal(this.events[type],undefined);this.events[type]=cb;},
    reportValidity(){return true;}, appendChild(){}};
}
const nodes = Object.fromEntries(ids.map(id => [id, element()]));
const document = {getElementById: id => nodes[id] || null, createElement: element};
const window = {Bolt12I18n:{t: key => key}, LightningBackend:{id:'phoenixd-test'}, addEventListener(){}};
const requests=[], current=[], copied=[];
let completeCreate;
async function fetch(url, options) {
  requests.push([url,options?.body ? JSON.parse(options.body) : null]);
  if (options?.method==='POST') assert.equal(options.headers['X-CSRF-Token'],'fixture');
  if (url==='/api/create-offer') return new Promise(resolve => {
    completeCreate=()=>resolve({offer:'lno1fixture'});
  });
  if (url==='/api/history') return {items:[]};
  if (url==='/api/decode-offer') return {raw_output:'{"description":"fixture"}'};
  throw new Error('Unexpected request: '+url);
}
''' + source + r'''
(async()=>{
  const component = window.Bolt12OfferTools.connect({
    setStatus(){}, readJsonOrThrow: response => response, errorToMessage: error => error.message,
    showErrorDetail: assert.fail, getCookie: ()=>'fixture', copyText: value=>copied.push(value),
    onPrimaryOfferCreated: value=>current.push(value),
  });
  const event={preventDefault(){}};
  nodes.historyOfferDescription.value=' Shared ';
  const first = nodes.historyCreateOfferForm.events.submit(event);
  assert.equal(nodes.createOfferBtn.disabled,true);
  await nodes.createOfferBtn.events.click(event);
  assert.deepEqual(requests,[['/api/create-offer',
    {backend_id:'phoenixd-test', amount:null, description:'Shared', save_history:true}]]);
  completeCreate();
  await first;
  assert.deepEqual(requests.at(-1),['/api/history',null]);
  assert.deepEqual(current,[]);
  assert.equal(nodes.createOfferBtn.disabled,false);
  window.LightningBackend.id='lnd-default';
  nodes.amountInput.value='25';
  const second=nodes.createOfferBtn.events.click(event);
  assert.deepEqual(requests.at(-1),['/api/create-offer',
    {backend_id:'lnd-default',amount:25,description:'BOLT12 Pay',save_history:true}]);
  completeCreate();
  await second;
  assert.deepEqual(current,['lno1fixture']);
  nodes.historyDecodeInput.value='lightning:lno1fixture';
  nodes.historyDecodeOfferForm.events.submit(event);
  await new Promise(setImmediate);
  assert.deepEqual(requests.at(-1),['/api/decode-offer',{backend_id:'lnd-default',offer:'lno1fixture'}]);
  await nodes.historyDecodeOutput.events.click();
  assert.deepEqual(copied,['{"description":"fixture"}']);
  nodes.decodeInput.value='https://fixture.test/?lno=lno1fixture';
  await component.decodePrimary();
  assert.deepEqual(requests.at(-1),['/api/decode-offer',{backend_id:'lnd-default',offer:'lno1fixture'}]);
  assert.equal(nodes.decodeOutput.value,'{"description":"fixture"}');
})().catch(error=>{console.error(error);process.exitCode=1;});
''')

    def test_offer_origins_survive_backend_switch_and_all_five_languages(self):
        html = (APP/'assets/shared-offer-tools.js').read_text()
        render = re.search(r'^    function renderOfferHistoryItems\(.*?^    }', html, re.MULTILINE | re.DOTALL).group()
        catalogs = {language:json.loads((APP/'i18n/pay'/f'{language}.json').read_text())
                    for language in ('en','de','es','fr','pl')}
        run(r'''
const assert=require('node:assert/strict');
const catalogs=''' + json.dumps(catalogs) + r''';
let language='en';
const node=()=>({children:[],dataset:{},style:{},appendChild(child){this.children.push(child);},
  append(...children){this.children.push(...children);},prepend(child){this.children.unshift(child);},addEventListener(){},
  set innerHTML(value){this.children=[];}});
const historyList=node();
const document={createElement:node};
const window={LightningBackend:{id:'lnd-default'},__t:(key,params={})=>
  (catalogs[language][key]||key).replace(/\{(\w+)\}/g,(_,name)=>params[name])};
const formatHistoryDate=value=>value;
const t=window.__t, onUsePay=()=>{}, onQr=()=>{};
''' + render + r'''
const items=[{id:'legacy',offer:'lno1old'}, {id:'phoenix',offer:'lno1phoenix',backend_id:'phoenixd-original'}, {id:'lnd',offer:'lno1lnd',backend_id:'lnd-default'}];
for(language of Object.keys(catalogs)) {
  for(const active of ['lnd-default','phoenixd-different']) {
    window.LightningBackend.id=active;
    renderOfferHistoryItems(items);
    assert.ok(historyList.children[0].children[0].textContent.endsWith(window.__t('history.original_backend',{backend:'LND'})));
    assert.ok(historyList.children[1].children[0].textContent.endsWith(window.__t('history.original_backend',{backend:'Phoenixd'})));
    for (const [index, backend] of ['LND','Phoenixd','LND'].entries()) {
      const marker=window.__t('history.original_backend',{backend});
      const meta=historyList.children[index].children[0];
      assert.equal(meta.textContent.split(marker).length-1,1);
      assert.equal(meta.children.length,1);
      const icon=meta.children[0];
      assert.equal(icon.src,`/assets/backend-icons/${backend==='Phoenixd'?'phoenixd':'lnd'}.svg?v=5`);
      assert.equal(icon.alt,'');
      assert.equal(icon.height,16);
      icon.onerror();
      assert.equal(icon.hidden,true);
      assert.ok(meta.textContent.endsWith(marker));
    }
  }
}
''')

    def test_lifecycle_confirmation_cancel_race_and_visible_payment_error(self):
        source = (APP/'assets/lightning-backend.js').read_text()
        api = source[source.index('  const api ='):source.index('  window.LightningBackend =')]
        logic = source[source.index("      const result = panel.querySelector('#backendResult');"):
                       source.index('    const payButton')]
        run(r'''
const assert = require('node:assert/strict');
const t = key => key === 'lnd_error_payments' ? 'Localized pending payments' : key;
const calls = [];
let failure;
async function fetch(path, config) {
  calls.push([path, config]);
  if (config.method === 'POST') {
    return {ok:false, json:async () => failure};
  }
  if (path.endsWith('/phoenixd')) return {ok:true,json:async()=>({backend_id:'phoenixd-test',revision:'phoenix',
    bindings:{offers:1,aliases:[],addresses:[],nwc:[]}})};
  return {ok:true, json:async () => ({offers:1, aliases:['<alias>'], addresses:[], nwc:['Wallet']})};
}
const cookie = () => 'test';
class Element {
  constructor() {this.dataset = {}; this.children = []; this.open = false; this.events = {};}
  append(...nodes) {this.children.push(...nodes);}
  replaceChildren() {this.children = [];}
  toggleAttribute(key, set) {this[key] = set;}
  addEventListener(name, callback) {this.events[name] = callback;}
  showModal() {this.open = true;}
  close(value) {this.returnValue = value; this.open = false; this.events.close();}
}
const nodes = new Map();
const panel = {querySelector: selector => {
  if (!nodes.has(selector)) nodes.set(selector, new Element());
  return nodes.get(selector);
}, querySelectorAll: () => []};
const document = {createElement: () => new Element(), createTextNode: text => ({text})};
const window = {addEventListener() {}};
let current = {active:'phoenixd-test', lnd:{enabled:true, revision:'lnd'},
  phoenixd:{id:'phoenixd-test', revision:'phoenix'}};
const phoenixEnabled = () => true;
const expectedState = () => ({});
const updateSelection = () => {};
let refresh = async () => {};
''' + api + 'if (true) {\n' + logic + r'''
(async () => {
  const call = id => panel.querySelector(id);
  const open = async () => call('#toggleLnd').onclick({currentTarget: call('#toggleLnd')});
  const options = call('#phoenixdOptions');
  await open();
  assert.equal(options.open, true);
  assert.equal(call('#backendBindings').children[1].children[1].text, ' · <alias>');
  options.close('cancel');
  assert.equal(calls.filter(([, config]) => config.method).length, 0);

  await open();
  current = {...current};
  options.close('confirm');
  assert.equal(calls.filter(([, config]) => config.method).length, 0);
  assert.equal(call('#backendResult').textContent, 'lnd_error_stale');

  await open();
  call('#hideLndAliases').checked = false;
  failure = {detail:{code:'lnd_error_payments',message:'pending payment'}};
  options.close('confirm');
  await new Promise(resolve => setImmediate(resolve));
  const sent = JSON.parse(calls.at(-1)[1].body);
  assert.equal(sent.hide_alias_pages, false);
  assert.equal(sent.revision, 'lnd');
  assert.deepEqual(sent.bindings.aliases, ['<alias>']);
  assert.equal(call('#backendResult').textContent, 'Localized pending payments');
  assert.equal(call('#backendActivityLink').hidden, false);

  failure = {detail:{code:'future_error',message:'Specific explanation from the server'}};
  await assert.rejects(api('/unused', {}), /Specific explanation from the server/);

  await call('#removePhoenixdBtn').onclick({currentTarget:call('#removePhoenixdBtn')});
  assert.equal(options.open,true);
  assert.equal(call('#backendRemovePrivacyHint').hidden,false);
  assert.equal(call('#phoenixdOptionsMessage').textContent,'confirm_remove');
  options.close('confirm');
  await new Promise(resolve=>setImmediate(resolve));
  const removal=JSON.parse(calls.at(-1)[1].body);
  assert.equal(removal.action,'remove');
  assert.equal('delete_history' in removal,false);
  assert.equal('delete_publications' in removal,false);
})().catch(error => {console.error(error); process.exitCode = 1;});
''')

    def test_wallet_identity_is_inline_between_title_and_controls(self):
        source = (APP/'frontend/admin/index.html').read_text()
        header = source.split('<div class="walletToolbar">', 1)[1].split('<div id="walletContents">', 1)[0]
        ids = ['walletTitle', 'walletBackendIcon', 'walletBackendSwitch', 'walletPrivacyToggle', 'walletRefresh']
        positions = [header.index(f'id="{name}"') for name in ids]
        self.assertEqual(positions, sorted(positions))
        for name in ids:
            self.assertEqual(source.count(f'id="{name}"'), 1)
        self.assertNotIn('id="walletNodeAlias"', header)
        details = source.split('<details class="walletDetails" id="walletDetails">', 1)[1].split('</details>', 1)[0]
        self.assertIn('id="walletNodeAlias"', details)
        self.assertEqual(source.count('id="walletNodeAlias"'), 1)
        self.assertLess(details.index('id="walletNodeAlias"'), details.index('id="walletBreakdown"'))
        css = (APP/'assets/wallet.css').read_text()
        self.assertIn('html[data-wallet-collapsed="1"] .walletHeaderIdentity', css)

    def test_wallet_header_uses_the_shared_backend_switch(self):
        source=(APP/'assets/lightning-backend.js').read_text()
        shared=source[source.index('  let current = null;'):source.index('  function render()')]
        header=source[source.index("    const walletSwitch=document.getElementById('walletBackendSwitch');"):source.index("    document.querySelectorAll('[data-phoenix-tools]')")]
        refresh=source[source.index('  async function refresh('):source.index('  async function init()')]
        self.assertIn('switchButton.onclick = () => switchBackend(switchButton',source)
        run('''
const assert=require('node:assert/strict');
const calls=[],events=[],headerButton={setAttribute(k,v){this[k]=v;}},paymentButton={},message={},identity={};
const document={getElementById:id=>id==='walletBackendSwitch'?headerButton:id==='walletBackendIdentity'?identity:message,
 querySelectorAll:()=>[headerButton,paymentButton]};
const window={LightningBackend:{id:null},dispatchEvent:event=>events.push(event)};
class CustomEvent{constructor(type,{detail}){this.type=type;this.detail=detail;}}
const t=key=>key;
let saved={active:'lnd-default',lnd_configured:true,phoenixd:{id:'phoenixd-ui'}},fail=false;
async function api(url,payload){calls.push({url,payload});if(fail)throw new Error('offline');
 if(payload){assert.equal(payload.expected_backend_id,saved.active);saved={...saved,active:payload.active==='phoenixd'?'phoenixd-ui':'lnd-default'};}
 return saved;}
''' + shared + '''
function render(){const phoenix=current?.active!=='lnd-default';
''' + header + '''
}
''' + refresh + '''
(async()=>{
 await refresh();assert.equal(identity.hidden,false);assert.equal(headerButton.hidden,false);assert.equal(headerButton.title,'switch_phoenix');
 await Promise.all([headerButton.onclick(),headerButton.onclick()]);
 assert.equal(calls.filter(call=>call.payload).length,1,'double clicks switch once');
 assert.equal(window.LightningBackend.id,'phoenixd-ui');assert.equal(headerButton.title,'switch_lnd');
 await headerButton.onclick();assert.equal(window.LightningBackend.id,'lnd-default');
 for(const call of calls.filter(call=>call.payload)) {
   assert.deepEqual(Object.keys(call.payload).sort(),['active','expected_backend_id','expected_lnd_revision','expected_phoenixd_revision']);
 }
 assert.equal(events.filter(event=>event.type==='lightning:backend-changed').length,3);
 fail=true;await headerButton.onclick();assert.equal(message.textContent,'offline');
 assert.equal(window.LightningBackend.id,'lnd-default');assert.equal(headerButton.disabled,false);
 current={active:'lnd-default',lnd_configured:true,phoenixd:{paused:true}};render();assert.equal(headerButton.hidden,true);
 current={active:'phoenixd-ui',lnd_configured:false,phoenixd:{}};render();assert.equal(headerButton.hidden,true);assert.equal(identity.hidden,true);
})().catch(error=>{console.error(error);process.exitCode=1;});
''')

    def test_pay_configure_link_and_offline_recovery_follow_connected_wallet_count(self):
        source = (APP/'assets/lightning-backend.js').read_text()
        logic = source[source.index('  let current = null;'):source.index('  function updateSelection()')]
        run('''
const assert = require('node:assert/strict');
function element() {
  return { children: [], dataset: {}, style: {}, closest: () => null, setAttribute() {},
    append(...nodes) { this.children.push(...nodes); },
    set textContent(value) { this.text = value; this.children = []; },
    get textContent() { return this.text; } };
}
const label=element(),aliasLabel=element();aliasLabel.dataset.backendSwitchOnly='';
const document={getElementById:()=>null, createElement:()=>element(), createTextNode:text=>({text}),
  querySelectorAll:selector=>selector==='[data-lightning-backend-label]'?[label,aliasLabel]:[]};
const t=key=>key;
const updateSelection=()=>{};
''' + logic + '''
function links(node) { return [node.href?node:null,...(node.children||[]).flatMap(links)].filter(Boolean); }
current={active:'phoenixd-test',lnd_configured:true,lnd:{enabled:false},
  phoenixd:{id:'phoenixd-test'},phoenixd_reachable:true};
render();
assert.deepEqual(links(label),[]);assert.equal(aliasLabel.hidden,true);
current.phoenixd_reachable=false;
render();
assert.equal(links(label)[0].textContent,'recovery');
assert.equal(links(label)[0].href,'/app?setup=1#lightningBackendPanel');
current={...current,lnd:{enabled:true},lnd_reachable:true,phoenixd_reachable:true};
render();
assert.equal(links(label)[0].textContent,'configure');
assert.equal(aliasLabel.hidden,false);
assert.equal(aliasLabel.children.filter(node=>node.dataset?.lightningBackendSwitch!==undefined).length,1);
current.phoenixd.paused=true;render();assert.equal(aliasLabel.hidden,true);
''')

    def test_address_preview_adds_only_available_bolt12_without_delaying_lnurl(self):
        source=(APP/'frontend/admin/index.html').read_text()
        functions=source[source.index('      function selectedAddressPaymentMethod()'):source.index('      function getLnurlSuccessActionText(')]
        run("""
const assert=require('node:assert/strict');
const element=()=>({style:{},textContent:'',src:''});
const payLivePreview=element(),payPreviewTitle=element(),payPreviewDesc=element(),
  payPreviewBolt12Availability=element(),payPreviewMeta=element(),payPreviewImage=element();
const payOfferInput={value:'alex71btc@strike.me',dataset:{}},payAmountInput={value:'21'},payerNoteInput={value:''};
let payPreviewRequestId=0;
const window={__t:key=>key};
const detectPaymentType=()=> 'ambiguous_address';
const normalizePaymentInput=raw=>raw;
const setPlaceholder=()=>{};const formatSats=String;const readJsonOrThrow=async r=>r;
const flush=()=>new Promise(setImmediate);
let pending=[],requests=[];
let fetch=async(path,options)=>{
 requests.push([path,JSON.parse(options.body)]);
 if(path==='/api/resolve-pay-address')return new Promise(resolve=>pending.push(resolve));
 return {kind:'lightning_address',description:'test',comment_allowed:200};
};
"""+functions+"""
(async()=>{
 for(const address of ['alex71btc@strike.me','alex71btc@getalby.com','sats@lawallet.alex71btc.com','sats@la.alex71btc.com']) {
  payOfferInput.value=address;await loadPayPreview();
  assert.equal(payPreviewData.kind,'lightning_address','LNURL renders while DNS is unresolved');
  assert.equal(payPreviewData.address_target,address);
  assert.equal(payPreviewData.discovery_pending,true);
  assert.equal(payPreviewBolt12Availability.style.display,'none');
  assert.equal(requests.at(-2)[1].payment_method,'bolt12');
  assert.equal(requests.at(-1)[0],'/api/preview-pay-target');
  pending.shift()({bolt12:{available:false,error_code:'bip353_bogus'}});await flush();
  assert.equal(payPreviewData.discovery_pending,false);
  assert.equal(payPreviewBolt12Availability.style.display,'none');
  assert.doesNotMatch(payPreviewMeta.textContent,/dnssec|bip353|lnurl_unavailable/);
 }
 await loadPayPreview();
 pending.shift()({bolt12:{available:true,resolved_offer:'lno1test',suggested_amount_sat:23}});await flush();
 assert.equal(payPreviewBolt12Availability.style.display,'flex');
 assert.equal(payPreviewData.address_discovery.bolt12.available,true);
 assert.equal(payPreviewData.description,'test','LNURL metadata is retained');
 await loadPayPreview();const old=pending.shift();
 payOfferInput.value='new@example.test';await loadPayPreview();
 old({bolt12:{available:true,resolved_offer:'lno1old'}});await flush();
 assert.equal(payPreviewData.address_target,'new@example.test');
 assert.equal(payPreviewBolt12Availability.style.display,'none','Old DNS response cannot advertise a route for new target');
 pending.shift()({bolt12:{available:false,error_code:'bip353_unavailable'}});await flush();
 // The opposite response order must also retain both the LNURL details and BOLT12 badge.
 let lnurlFinish;payAmountInput.value='';
 fetch=async(path)=>path==='/api/resolve-pay-address'
  ? {bolt12:{available:true,resolved_offer:'lno1test',suggested_amount_sat:23}}
  : new Promise(resolve=>{lnurlFinish=resolve;});
 const loading=loadPayPreview();await flush();
 assert.equal(payPreviewData.kind,'bolt12');
 assert.equal(payAmountInput.value,'','Do not guess an amount while the other route is unresolved');
 lnurlFinish({kind:'lightning_address',description:'late LNURL',min_sat:21,max_sat:21});await loading;
 assert.equal(payPreviewData.description,'late LNURL');
 assert.equal(payPreviewBolt12Availability.style.display,'flex');
 assert.equal(payAmountInput.value,'','Different fixed LNURL and BOLT12 amounts require user input');
 fetch=async(path)=>path==='/api/resolve-pay-address'
  ? {bolt12:{available:true,resolved_offer:'lno1test',suggested_amount_sat:23}} : Promise.reject(new Error('LNURL absent'));
 await loadPayPreview();await flush();
 assert.equal(payPreviewData.kind,'bolt12');assert.equal(payAmountInput.value,'23');
})().catch(error=>{console.error(error);process.exitCode=1;});
""")

    def test_lnurl_needs_no_extra_confirmation_and_modal_requires_real_bolt12_route(self):
        source=(APP/'frontend/admin/index.html').read_text()
        function=source[source.index('      async function resolveAddressPaymentMethod('):source.index('      chooseBolt12MethodBtn?.addEventListener(')]
        run("""
const assert=require('node:assert/strict');
const window={__t:key=>key,confirm:()=>assert.fail('No extra LNURL confirmation')};
let requests=[],choices=[],choice='lnurl';
let current={bolt12:{available:true,resolved_offer:'lno1current'}};
const fetch=async(path,options)=>{requests.push([path,JSON.parse(options.body)]);return current;};
const readJsonOrThrow=async r=>r;
const choosePaymentMethod=async target=>{choices.push(target);return choice;};
"""+function+"""
(async()=>{
 const address='alex71btc@strike.me',context={amount_sat:21};
 for(const error_code of ['bip353_missing','bip353_unavailable','bip353_insecure_unclassified','bip353_bogus']) {
  const preview={kind:'lightning_address',address_target:address,address_discovery:{bolt12:{available:false,error_code}}};
  assert.equal(await resolveAddressPaymentMethod(address,context,preview),'lnurl');
 }
 assert.equal(await resolveAddressPaymentMethod(address,context,null),'lnurl','Do not wait for pending optional DNS discovery');
 assert.deepEqual(requests,[]);assert.deepEqual(choices,[]);
 const dual={kind:'lightning_address',address_target:address,address_discovery:{bolt12:{available:true,resolved_offer:'lno1test'}}};
 assert.equal(await resolveAddressPaymentMethod(address,context,dual),'lnurl');
 assert.deepEqual(choices,[address]);assert.deepEqual(requests,[]);
 choice='';assert.equal(await resolveAddressPaymentMethod(address,context,dual),'');
 assert.deepEqual(requests,[],'Cancel never requests an invoice');
 choice='bolt12';assert.equal(await resolveAddressPaymentMethod(address,context,dual),'bolt12');
 assert.equal(requests.at(-1)[1].payment_method,'bolt12','Chosen BOLT12 is freshly validated');
 current={bolt12:{available:false,error_code:'bip353_bogus'}};
 await assert.rejects(resolveAddressPaymentMethod(address,context,dual),/bip353_bogus/);
 const count=requests.length;
 assert.equal(await resolveAddressPaymentMethod('different@example.test',context,dual),'lnurl');
 assert.equal(requests.length,count,'Stale preview does not open a dialog or choose BOLT12');
})().catch(error=>{console.error(error);process.exitCode=1;});
""")

    def test_unsigned_bip353_requires_explicit_confirmation_for_exact_offer(self):
        source = (APP/'frontend/admin/index.html').read_text()
        function = source[source.index('      async function resolveAddressPaymentMethod('):
                          source.index('      chooseBolt12MethodBtn?.addEventListener(')]
        run("""
const assert = require('node:assert/strict');
const context = {backend_id:'lnd-default',amount_sat:21,payer_note:'test'};
const token = 'a'.repeat(43), offer = 'lno1qqqq';
let response = {available_methods:['bolt12'],bolt12:{available:true,resolved_offer:offer,requires_unsigned_confirmation:true,unsigned_confirmation:token}};
let confirmed = false, warnings = [], requests = [], choice='bolt12';
const window = {__t:(key, params)=>({key,params}),confirm: warning=>{warnings.push(warning);return confirmed;}};
const fetch = async (path, params) => {requests.push(JSON.parse(params.body));return response;};
const readJsonOrThrow = async r=>r;
const setStatus = ()=>{};
const choosePaymentMethod = async ()=>choice;
""" + function + """
(async()=>{
  assert.equal(await resolveAddressPaymentMethod('alice@example.com',context,null,'bolt12'),'');
  assert.deepEqual(warnings[0],{key:'pay.method.unsigned_confirm',params:{address:'alice@example.com',amount:21,wallet:'lnd-default',offer}});
  assert.deepEqual(requests[0],{target:'alice@example.com',...context,payment_method:'bolt12'});
  confirmed=true;
  assert.deepEqual(await resolveAddressPaymentMethod('alice@example.com',context,null,'bolt12'),{method:'bolt12',unsigned_confirmation:token});
  delete response.bolt12.unsigned_confirmation;
  await assert.rejects(resolveAddressPaymentMethod('alice@example.com',context,null,'bolt12'));
  response.bolt12.unsigned_confirmation=token;
  response.available_methods=['bolt12','lnurl'];choice='lnurl';
  assert.equal(await resolveAddressPaymentMethod('alice@example.com',context,null,'lnurl'),'lnurl');
  assert.equal(warnings.length,2);
  response.bolt12.requires_unsigned_confirmation=false;choice='bolt12';
  assert.equal(await resolveAddressPaymentMethod('alice@example.com',context,null,'bolt12'),'bolt12');
  assert.equal(warnings.length,2);
  response.bolt12={available:false,error_code:'bip353_bogus'};
  await assert.rejects(resolveAddressPaymentMethod('alice@example.com',context,null,'bolt12'));
})().catch(error=>{console.error(error);process.exitCode=1;});
""")

    def test_address_flow_does_not_post_with_missing_or_changed_backend(self):
        source = (APP/'frontend/admin/index.html').read_text()
        function = source[source.index('      async function payAddressFlow()'):
                          source.index('      async function decodeOffer()')]
        run('''
const assert = require('node:assert/strict');
const window = {LightningBackend:{id:null}, __t:key => key};
const payOfferInput = {value:'alice@example.test'}, payAmountInput = {value:'21'};
const payerNoteInput = {value:''}, payOfferBtn = {};
const normalizePaymentInput = x => x;
const selectedAddressPaymentMethod = () => 'lnurl';
const setUiText = () => {};
const messages = [];
const setStatus = key => messages.push(key);
const getCookie = () => 'test';
let resolveMethod;
let lookups = 0;
let payPreviewData = {address_target:'alice@example.test',lnurl_only_unavailable:true};
let capturedPreview;
const resolveAddressPaymentMethod = (target, context, preview) => {
  capturedPreview = preview;
  lookups += 1;
  return new Promise(resolve => {resolveMethod=resolve;});
};
const posts = [];
const fetch = async (path, params) => {
  posts.push(JSON.parse(params.body));
  return {};
};
const readJsonOrThrow = async () => ({});
const safeJsonParse = () => null;
const getLnurlSuccessActionText = () => '';
const renderSuccessOutput = () => {};
const formatSats = value => value;
''' + function + '''
(async () => {
  await payAddressFlow();
  assert.deepEqual(messages, ['backend.unavailable']);
  assert.equal(lookups, 0);
  window.LightningBackend.id = 'lnd-default';
  const stale = payAddressFlow();
  window.LightningBackend.id = null;
  resolveMethod('lnurl');
  await stale;
  assert.equal(posts.length, 0);
  assert.equal(messages.at(-1), 'backend.lnd_error_stale');
  window.LightningBackend.id = 'phoenixd-test';
  const shown = payPreviewData;
  const payment = payAddressFlow();
  payPreviewData = null;
  assert.equal(capturedPreview, shown);
  resolveMethod('bolt12');
  await payment;
  assert.equal(posts[0].backend_id, 'phoenixd-test');
  assert.equal(posts[0].amount_sat, 21);
  const unsigned=payAddressFlow();
  resolveMethod({method:'bolt12',unsigned_confirmation:'a'.repeat(43)});
  await unsigned;
  assert.equal(posts[1].unsigned_confirmation,'a'.repeat(43));
  assert.equal(posts[1].payment_method,'bolt12');
  for(const field of [payOfferInput,payAmountInput,payerNoteInput]) {
    const before=field.value, count=posts.length;
    const changing=payAddressFlow();field.value=before+'changed';
    resolveMethod('bolt12');await changing;
    assert.equal(posts.length,count,'Changing target, amount or comment during selection prevents handoff');
    field.value=before;
  }
})().catch(error => {console.error(error); process.exitCode=1;});
''')

    def test_setup_starts_with_backend_and_keeps_version_footer_last(self):
        setup = (APP / 'frontend/public/index.html').read_text()
        script = (APP / 'assets/lightning-backend.js').read_text()
        # Backend panel belongs after the setup heading, before the general settings.
        self.assertIn("setup.querySelector(':scope > section.section')", script)
        self.assertIn('setup.insertBefore(panel, generalSetup)', script)
        self.assertIn('if (generalSetup)', script)
        self.assertIn("panel.id = 'lightningBackendPanel'", script)
        self.assertIn('id="saveBackendBtn"', script)
        self.assertIn('id="saveSetupBtn"', setup)
        setup_body = setup.split('<main class="card" id="setupCard"', 1)[1].split('</main>', 1)[0]
        self.assertLess(setup_body.index('id="saveSetupBtn"'), setup_body.index('id="setupAppVersion"'))
        self.assertIn('<section class="section">', setup_body)

    def test_nwc_activity_preserves_actual_backend_after_method_override(self):
        source = (APP/'frontend/admin/index.html').read_text()
        start = source.index('          const method = item.method;')
        stop = source.index('          const typeText = {', start)
        run('''
const assert = require('node:assert/strict');
const window = {__t: key => key};
const esc = value => String(value ?? '');
function labels(item) {
''' + source[start:stop] + '''
  return {methodLabel, originLabel};
}
// Connection names and the active spending selection must not determine history ownership.
for (const identity of [{method:'nwc'}, {method:'bolt11',origin:'nwc'}]) {
  const phoenix = labels({...identity, backend_id:'phoenixd-test',counterparty:'LND named connection'});
  assert.ok(phoenix.methodLabel.includes('history.nwc'));
  assert.ok(phoenix.methodLabel.endsWith(' · Phoenixd'));
  assert.equal(phoenix.originLabel, '');
  const lnd = labels({...identity, backend_id:'lnd-default',counterparty:'Phoenix named connection'});
  assert.ok(lnd.methodLabel.endsWith(' · LND'));
  assert.ok(labels(identity).methodLabel.endsWith(' · LND'), 'Legacy history stays LND');
}
assert.ok(labels({method:'bolt12',backend_id:'phoenixd-test'}).methodLabel.endsWith(' · Phoenixd'));
''')

    def test_selection_hides_credentials_without_changing_saved_backend(self):
        source = (APP/'assets/lightning-backend.js').read_text()
        functions = source[source.index('  let current = null;'):source.index('  function render()')]
        selection = source[source.index('  function updateSelection()'):source.index('  async function init()')]
        run('''
const assert = require('node:assert/strict');
const t = key => key;
const inputs = [{value:'http://phoenixd:9740'},{value:'saved-draft'}];
const phoenixOption = {};
const lndOption = {};
const modeOptions = {'lnd':{}, 'dual':{}};
const elements = {
 lightningBackendSelect:{value:'lnd-default', querySelector:k=>k.includes('lnd-default')?lndOption:phoenixOption},
 lightningInstallMode:{value:'',querySelector:k=>modeOptions[k.split('"')[1]]},
 lightningModeField:{}, lightningSelectionField:{},
 phoenixdFields:{querySelectorAll:()=>inputs}, lndBackendHint:{}, backendUnsaved:{},
 phoenixdManagement:{}, pausePhoenixdBtn:{dataset:{}}, removePhoenixdBtn:{}, phoenixdPaused:{}, phoenixdOffline:{},
 lndManagement:{}, lndStatus:{}, toggleLnd:{}, removeLnd:{}, saveBackendBtn:{},
 phoenixdUrl:inputs[0], phoenixdPassword:inputs[1],
};
const document = {getElementById:id=>elements[id]};
const window={LightningBackend:{},dispatchEvent(){}};
class CustomEvent {}
let next;
const api=async()=>next;
const render=()=>updateSelection();
''' + functions + selection + '''
(async()=>{
current = {lifecycle_version:1,active:null,lnd_configured:true,lnd:{enabled:false,removed:true}};
updateSelection();
assert.equal(elements.lightningModeField.hidden,false);
assert.equal(elements.lightningSelectionField.hidden,true);
assert.equal(elements.lndManagement.hidden,true);
assert.equal(elements.saveBackendBtn.disabled,true);
assert.equal(elements.phoenixdFields.hidden,true);
elements.lightningInstallMode.value='phoenixd';
updateSelection();
assert.equal(elements.phoenixdFields.hidden,false);
assert.equal(elements.saveBackendBtn.disabled,false);
current.lnd_configured=false;
elements.lightningInstallMode.value='dual';
updateSelection();
assert.equal(modeOptions.dual.disabled,true);
assert.equal(elements.saveBackendBtn.disabled,true);
current = {active:'lnd-default',lnd_configured:true};
updateSelection();
assert.equal(elements.phoenixdFields.hidden,true);
assert.equal(inputs[0].disabled,true);
assert.equal(elements.backendUnsaved.textContent,'');
elements.lightningBackendSelect.value='phoenixd'; updateSelection();
assert.equal(elements.phoenixdFields.hidden,false);
assert.equal(inputs[0].disabled,false);
assert.equal(inputs[0].value,'http://phoenixd:9740');
assert.equal(current.active,'lnd-default');
assert.equal(elements.backendUnsaved.textContent,'unsaved');
current.active='phoenixd-test'; current.phoenixd={id:'phoenixd-test'}; updateSelection();
assert.equal(elements.backendUnsaved.textContent,'');
current = {active:'lnd-default', phoenixd:{id:'phoenixd-test', paused:true}};
elements.lightningBackendSelect.value='lnd-default'; updateSelection();
assert.equal(phoenixOption.disabled,true);
assert.equal(elements.phoenixdManagement.hidden,false);
assert.equal(elements.pausePhoenixdBtn.textContent,'resume_phoenixd');
assert.equal(elements.phoenixdPaused.hidden,false);
next={active:'lnd-default',lnd_configured:false,lnd_installed:false};
await refresh();
assert.equal(elements.lightningBackendSelect.value,'phoenixd');
assert.equal(lndOption.disabled,true);
assert.match(lndOption.textContent,/lnd_missing/);
assert.equal(connectedCount(),0);
urlDirty=true; selectionDirty=true;
inputs[0].value='http://draft:9740';
next={active:'phoenixd-test',lnd_configured:true,lnd_installed:true,lnd:{enabled:false},
   phoenixd:{id:'phoenixd-test',url:'http://saved:9740'},phoenixd_reachable:true};
await refresh();
assert.equal(connectedCount(),1);
assert.match(lndOption.textContent,/lnd_disabled/);
assert.equal(elements.toggleLnd.textContent,'resume_lnd');
assert.equal(inputs[0].value,'http://draft:9740');
assert.equal(inputs[1].value,'saved-draft');
current.phoenixd_reachable=false;
assert.equal(connectedCount(),0);
})().catch(error=>{console.error(error);process.exitCode=1;});
''')

    def test_activity_keeps_both_backend_rows_when_loading_and_refreshing(self):
        source=(APP/'frontend/admin/index.html').read_text()
        functions=source[source.index('      function txHistoryIdentity'):source.index('      async function syncTxHistory()')]
        run('''
const assert=require('node:assert/strict');
const hash='a'.repeat(64);
const lnd={backend_id:'lnd-default',direction:'incoming',payment_hash:hash};
const phoenix={backend_id:'phoenixd-test',direction:'outgoing',payment_hash:hash};
let txHistoryItems=[lnd],txHistoryHasMore=true,txHistoryScope=0;
let txHistoryTransferRevision=null;
let txHistoryMutationRequest=null;
let txHistoryTransfersPartial=false,txHistoryTransfersUnavailable=false;
const TX_HISTORY_PAGE_SIZE=50;
let next={items:[phoenix],has_more:false};
let fetchTxHistoryPage=async()=>next;
''' + functions + '''
(async()=>{
 await loadMoreTxHistory();
 assert.equal(txHistoryItems.length,2);
 next={items:[{...phoenix,status:'settled'}],has_more:false};
 await loadTxHistory();
 assert.equal(txHistoryItems.length,2);
 assert.equal(txHistoryItems[0].status,'settled');
 assert.equal(txHistoryItems[1].backend_id,'lnd-default');
 await loadMoreTxHistory(); assert.equal(txHistoryItems.length,2);
 let finishOldRequest;
 fetchTxHistoryPage=()=>new Promise(resolve=>{finishOldRequest=resolve});
 const oldRequest=loadMoreTxHistory();
 txHistoryScope++;
 txHistoryItems=[phoenix];
 finishOldRequest({items:[lnd],has_more:false});
 assert.equal(await oldRequest,null);
 assert.deepEqual(txHistoryItems,[phoenix]);

 // A changed transfer revision must restart pagination.
 const splice={
   backend_id:'phoenixd-test',
   type:'transfer',
   direction:'incoming',
   payment_hash:null,
   onchain_txid:'b'.repeat(64)
 };

 txHistoryTransferRevision='old';
 txHistoryItems=[phoenix];
 txHistoryHasMore=true;

 const offsets=[];
 fetchTxHistoryPage=async(offset)=>{
   offsets.push(offset);
   return {
     items:[splice,lnd],
     has_more:false,
     transfer_revision:'new'
   };
 };

 await loadMoreTxHistory();
 assert.deepEqual(offsets,[1,0]);
 assert.deepEqual(txHistoryItems,[splice,lnd]);
 assert.equal(txHistoryTransferRevision,'new');
 assert.equal(txHistoryHasMore,false);

 // Refresh must not duplicate transfers without payment hashes.
 await loadTxHistory();
 assert.deepEqual(txHistoryItems,[splice,lnd]);

 // A five-second refresh and Load more must update the shared list in order.
 txHistoryItems=[phoenix];
 txHistoryTransferRevision='stable';
 txHistoryHasMore=true;
 const concurrentOffsets=[];
 let finishRefresh;
 fetchTxHistoryPage=offset=>{
   concurrentOffsets.push(offset);
   if(offset===0) return new Promise(resolve=>{finishRefresh=resolve});
   return Promise.resolve({items:[lnd],has_more:false,transfer_revision:'stable'});
 };
 const refreshRequest=loadTxHistory();
 const moreRequest=loadMoreTxHistory();
 finishRefresh({items:[phoenix],has_more:true,transfer_revision:'stable'});
 await Promise.all([refreshRequest,moreRequest]);
 assert.deepEqual(concurrentOffsets,[0,1]);
 assert.deepEqual(txHistoryItems,[phoenix,lnd]);

 // Repeated Load more actions while one request is in flight are coalesced.
 txHistoryItems=[phoenix];txHistoryHasMore=true;
 let finishMore;
 fetchTxHistoryPage=()=>new Promise(resolve=>{finishMore=resolve});
 const firstMore=loadMoreTxHistory();
 const secondMore=loadMoreTxHistory();
 assert.equal(firstMore,secondMore);
 finishMore({items:[lnd],has_more:false,transfer_revision:'stable'});
 await firstMore;
 assert.deepEqual(txHistoryItems,[phoenix,lnd]);

})().catch(e=>{console.error(e);process.exitCode=1});
''')

    def test_activity_export_uses_wallet_and_local_calendar_day(self):
        source = (APP / 'frontend/admin/index.html').read_text()
        handler = source[source.index('      const txHistoryExportForm ='):source.index('      const txHistorySection =')]
        run('''
const assert = require('node:assert/strict');
process.env.TZ = 'Europe/Berlin';
let submit, requested, filename, exportStatus='partial';
let txHistoryScope=0;
let txHistoryTransfersPartial=false;
let txHistoryTransfersUnavailable=false;
const button = {disabled:false};
const fields = {
 txHistoryExportForm:{addEventListener:(name,fn)=>{submit=fn},querySelector:()=>button},
 txHistoryExportFrom:{value:'2026-03-29'},
 txHistoryExportTo:{value:'2026-03-29'},
 txHistoryExportStatus:{hidden:true},
};
const txHistoryWallet = {value:'phoenixd'};
const document = {
 getElementById:id=>fields[id],
 createElement:()=>({click(){filename=this.download}}),
};
const window = {__t:key=>key};
const fetch = async (path) => {
 requested = new URL(path,'http://localhost');
 return new Response('wallet\\r\\nPhoenixd\\r\\n',{headers:{
  'content-type':'text/csv',
  'X-Activity-Transfers-Partial':String(exportStatus==='partial'),
  'X-Activity-Transfers-Unavailable':String(exportStatus==='unavailable'),
 }});
};
''' + handler + '''
(async()=>{
 await submit({preventDefault(){},submitter:button});
 const params=requested.searchParams;
 assert.equal(params.get('wallet'),'phoenixd');
 assert.equal(params.get('since'),String(Date.parse('2026-03-28T23:00:00Z')/1000));
 assert.equal(params.get('before'),String(Date.parse('2026-03-29T22:00:00Z')/1000));
 assert.equal(filename,'bolt12-pay-activity.csv');
 assert.equal(button.disabled,false);
 assert.equal(fields.txHistoryExportStatus.textContent,'history.export_phoenix_partial');
 assert.equal(fields.txHistoryExportStatus.hidden,false);

 // Identical activity and export warnings must not be duplicated.
 txHistoryTransfersPartial=true;
 await submit({preventDefault(){},submitter:button});
 assert.equal(fields.txHistoryExportStatus.hidden,true);
 assert.equal(fields.txHistoryExportStatus.textContent,'');

 // A stronger export warning must still be visible.
 exportStatus='unavailable';
 await submit({preventDefault(){},submitter:button});
 assert.equal(fields.txHistoryExportStatus.textContent,'history.export_phoenix_unavailable');
 assert.equal(fields.txHistoryExportStatus.hidden,false);

 // An already visible unavailable warning needs no repetition.
 txHistoryTransfersUnavailable=true;
 await submit({preventDefault(){},submitter:button});
 assert.equal(fields.txHistoryExportStatus.hidden,true);

 fields.txHistoryExportFrom.value='2026-03-30';
 await submit({preventDefault(){},submitter:button});
 assert.equal(fields.txHistoryExportStatus.textContent,'history.export_invalid_dates');
 assert.equal(fields.txHistoryExportStatus.hidden,false);
})().catch(error=>{console.error(error);process.exitCode=1});
''')

    def test_invoice_strings_are_technical_but_addresses_remain_visible(self):
        source=(APP/'frontend/admin/index.html').read_text()
        function=re.search(r'          function isTechnicalIdentifier\(value\) \{.*?^          \}',source,re.S|re.M).group()
        run("const assert=require('node:assert/strict');\n"+function+'''
for(const invoice of ['lnbc210n1abc','lntb1abc','lnbcrt1abc','LIGHTNING:LNBC1ABC']) {
 assert.equal(isTechnicalIdentifier(invoice),true);
}
assert.equal(isTechnicalIdentifier('alice@example.com'),false);
assert.equal(isTechnicalIdentifier('Coffee donation'),false);
''')

    def test_merged_scanner_keeps_lnurl_and_automatic_decode(self):
        source=(APP/'frontend/admin/index.html').read_text()
        function=source[source.index('      function applyScanResult('):source.index("      window.addEventListener('lightning:scan-lnurl'")]
        run('''
const assert=require('node:assert/strict');
let scanTarget='lnurl',closed=0,decoded=0,events=[];
const field={value:'',focus(){}};
const scannerModal={classList:{contains:()=>true}};
const normalizeScannedText=x=>x.trim();
const setStatus=()=>{};
const window={__t:x=>x,dispatchEvent:e=>events.push(e.type)};
const document={getElementById:()=>field};
const payOfferInput={value:'',dispatchEvent(){}};
const decodeInput={value:''};
const closeScanner=()=>{closed++};
const decodeOffer=()=>{assert.ok(closed>0);decoded++};
''' + function + '''
applyScanResult(' lnurl1auth ');
assert.equal(field.value,'lnurl1auth');
assert.deepEqual(events,['lightning:lnurl-scanned']);
assert.equal(decoded,0);
scanTarget='decode';applyScanResult(' lno1offer ');
assert.equal(decodeInput.value,'lno1offer');assert.equal(decoded,1);
scanTarget='pay';applyScanResult(' lnbc1invoice ');
assert.equal(payOfferInput.value,'lnbc1invoice');assert.equal(decoded,1);
assert.equal(closed,3);
''')

    def test_backend_navigation_has_labels_with_old_or_missing_catalog(self):
        source=(APP/'assets/lightning-backend.js').read_text()
        function=source[source.index('  const navigationFallback'):source.index('  const cookie')]
        run('''
const assert=require('node:assert/strict');
const window={__t:()=>''};
''' + function + '''
assert.equal(t('switch'),'Switch');
assert.equal(t('configure'),'Configure');
window.__t=key=>key;
assert.equal(t('switch'),'Switch');
window.__t=()=> 'Wechseln';
assert.equal(t('switch'),'Wechseln');
''')
