"""The manager keeps standalone LNURL and combined BIP353 actions distinct."""
import json
import subprocess
import unittest
from pathlib import Path


class ConsoleAliasAddressTests(unittest.TestCase):
    def test_standalone_and_combined_addresses_render_their_own_actions_safely(self):
        html = (Path(__file__).resolve().parents[1] / 'frontend/public/index.html').read_text()
        function = html[html.index('function renderAliasList('):html.index('    async function loadAliases()')]
        script = r'''
const assert = require('node:assert/strict');
const node = () => ({children:[],dataset:{},style:{},classList:{add(){}},nodes:{},
  querySelector(key){if (!this.nodes[key]) {this.nodes[key] = node(); if (key.includes('dnsResult') || key.includes('dnsVerifiedAt')) this.nodes[key].hidden = true;} return this.nodes[key];},
  querySelectorAll(){return [];},
  get lastElementChild(){return this.nodes.label ||= node();},
  appendChild(child){this.children.push(child);}, append(child){this.appendChild(child);},
  prepend(child){this.children.unshift(child);},
  replaceChildren(...children){this.children=children;},
  addEventListener(name, callback){this[name]=callback;}});
global.document={createElement:node,getElementById:node};
require('./assets/zap-activation.js');
const window=global.window={__t:key=>key,applyTranslations(){}};
const aliasList=node(), copied=[], qr=[];
const setLabel=(element,key,params)=>{element.key=key;element.params=params;};
const setValueOrLabel=(element,value)=>{element.textContent=value;};
const shortenMiddle=x=>x;
const getCookie=()=> 'csrf-fixture';
const nostrPublication={bind(button,address,badges){assert(badges);button.boundAddress=address;}};
const aliasPublicUrl=name=>'https://startos.example.com/alias/'+name;
const copyAliasAddress=address=>copied.push(address);
const showAliasAddressQr=(name,address,protocol='lnurl_address')=>qr.push([address,protocol]);
const renderWalletBadge=(element,wallet)=>{element.wallet=wallet;};
'''+function+r'''
renderAliasList([{name:'alice',address:'alice@startos.example.com',
  bip353_address:'alice@example.com',lnurl_address:'alice@startos.example.com',
  backend_id:'lnd-default',
  identity_status:{associated:true,nip05_configured:true,nostr_published:true,zap:'off'},published:true,publication_state:'published',dns_mode:'cloudflare',dns_name:'alice.user._bitcoin-payment.example.com',description:'Combined'},
 {name:'bob',address:'bob@startos.example.com',bip353_address:null,
  lnurl_address:'bob@startos.example.com',backend_id:'phoenixd-example',identity_status:{associated:true,nip05_configured:false,zap:'on'},published:false,description:'<img src=x onerror=alert(1)>'},
 {name:'shared',bip353_address:'shared@example.com',lnurl_address:'shared@example.com',published:true,publication_state:'prepared',dns_mode:'none',last_offer:'lno1abc',expected_dns_name:'shared.user._bitcoin-payment.example.com',dns_txt_name:'shared.user._bitcoin-payment.example.com',dns_txt_content:'bitcoin:?lno=lno1abc'},
 {name:'paused',bip353_address:'paused@example.com',lnurl_address:'paused@example.com',lnurl_available:false,published:true,publication_state:'published'},
 {name:'draft'}]);
const [combined, standalone, shared, paused, draft]=aliasList.children;
assert.equal(combined.querySelector('[data-field="primary"]').textContent,'alice@startos.example.com');
assert.equal(combined.querySelector('[data-field="bip353"]').textContent,'alice@example.com');
assert.equal(combined.querySelector('[data-row="bip353"]').hidden,false);
assert.equal(standalone.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(standalone.querySelector('[data-field="description"]').textContent,'<img src=x onerror=alert(1)>');
assert.equal(combined.querySelector('.aliasWallet').wallet,'LND');
assert.equal(standalone.querySelector('.aliasWallet').wallet,'Phoenixd');
assert.equal(shared.querySelector('[data-field="primary"]').textContent,'shared@example.com');
assert.equal(shared.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(shared.querySelector('.aliasStatus').key,'list.bip353_prepared');
assert.equal(shared.querySelector('.aliasStatus').dataset.tone,'warning');
assert.equal(shared.querySelector('.aliasLnurlStatus').key,'manager.dot_lnurl');
assert.equal(shared.querySelector('.aliasLnurlStatus').dataset.tone,'positive');
assert.deepEqual(combined.querySelector('.aliasIdentityStates').children.map(x=>x.dataset.i18nTitle), ['manager.status_identity','manager.status_nip05','zap.activation.state_off','manager.nostr_yes']);
assert.deepEqual(standalone.querySelector('.aliasIdentityStates').children.map(x=>x.dataset.i18nTitle), ['manager.status_identity','manager.status_nip05_off','zap.activation.state_on','manager.nostr_unknown']);
assert.equal(combined.querySelector('.aliasIdentityStates').children[1].dataset.tone, 'positive');
assert.equal(paused.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(paused.querySelector('.aliasStatus').key,'list.bip353_published');
assert.equal(paused.querySelector('.aliasLnurlStatus').dataset.tone,'neutral');
const evidence = {source:'alias',name:'shared',address:'shared@example.com',dns_name:'shared.user._bitcoin-payment.example.com',expected_offer:'lno1abc',status:'present',public_dns_verification:{status:'present',checked_at:1700000000000,last_verified_at:1700000000000}};
applyAliasDnsEvidence({source:'public',items:[{...evidence,expected_offer:'lno1stale'}]});
assert.equal(shared.querySelector('.aliasStatus').dataset.tone,'warning');
applyAliasDnsEvidence({source:'public',items:[evidence]});
assert.equal(shared.querySelector('.aliasStatus').dataset.tone,'positive');
applyAliasDnsEvidence({source:'public',items:[{...evidence,status:'mismatch',public_dns_verification:{...evidence.public_dns_verification,status:'mismatch'}}]});
assert.equal(shared.querySelector('.aliasStatus').dataset.tone,'warning');
assert.equal(shared.querySelector('[data-field="txt"]').textContent,'bitcoin:?lno=lno1abc');
assert.equal(draft.querySelector('[data-field="primary"]').hidden,true);
assert.equal(draft.querySelector('[data-field="name"]').textContent,'draft');
combined.querySelector('[data-field="primary"]').click();
combined.querySelector('[data-field="bip353"]').click();
shared.querySelector('[data-field="primary"]').click();
const combinedActions=combined.querySelector('.aliasPrimaryActions').children;
const actionKey = action => action.key || action.lastElementChild.key;
combinedActions.find(action=>actionKey(action)==='list.copy_lightning').click();
combinedActions.find(action=>actionKey(action)==='list.lightning_qr').click();
combinedActions.find(action=>actionKey(action)==='list.copy_bip353').click();
combinedActions.find(action=>actionKey(action)==='list.bip353_qr').click();
const standaloneActions=standalone.querySelector('.aliasPrimaryActions').children;
standaloneActions.find(action=>actionKey(action)==='list.copy_lightning').click();
standaloneActions.find(action=>actionKey(action)==='list.lightning_qr').click();
assert.equal(standaloneActions.some(action=>actionKey(action)==='list.copy_bip353'),false);
assert.equal(standaloneActions.some(action=>action.key==='list.delete'),false);
assert.ok(standalone.querySelector('.aliasDestructiveActions').children.some(action=>action.key==='list.delete'));
assert.ok(combined.querySelector('.aliasDestructiveActions').children.some(action=>action.key==='list.delete_dns'));
for (const key of ['list.copy_lightning','list.copy_bip353','list.lightning_qr','list.bip353_qr']) {
  shared.querySelector('.aliasPrimaryActions').children.find(action=>actionKey(action)===key).click();
}
assert.deepEqual(copied,['alice@startos.example.com','alice@example.com','shared@example.com',
  'alice@startos.example.com','alice@example.com','bob@startos.example.com','shared@example.com','shared@example.com']);
assert.deepEqual(qr,[['alice@startos.example.com','lnurl_address'],['alice@example.com','bip353_address'],
  ['bob@startos.example.com','lnurl_address'],['shared@example.com','lnurl_address'],['shared@example.com','bip353_address']]);

// Both controls use a scoped, CSRF-protected evidence request; no DNS write.
(async () => {
  const state=renderAliasList.dnsNodes.get('shared');
  const top=state.primaryCheck, more=state.moreCheck, calls=[];
  assert.equal(top.key,'bip353.public.check');
  assert.equal(top.hidden,false);
  assert.equal(more.hidden,false);
  assert.equal(renderAliasList.dnsNodes.get('bob').primaryCheck,undefined);
  assert.equal(renderAliasList.dnsNodes.get('draft').primaryCheck,undefined);
  assert.equal(shared.querySelector('[data-field="dnsResult"]').key,'bip353.public.mismatch');
  shared.querySelector('[data-field="dns"]').click();
  shared.querySelector('[data-field="txt"]').click();
  assert.deepEqual(copied.slice(-2),['shared.user._bitcoin-payment.example.com','bitcoin:?lno=lno1abc']);
  let pending;
  global.fetch=(url,options)=>{calls.push([url,options]);return new Promise(resolve=>{pending=resolve;});};
  global.readJsonOrThrow=async response=>response.data;
  const reply=(status, detail='')=>({ok:true,data:{source:'public',items:[{...evidence,status,detail,public_dns_verification:{...evidence.public_dns_verification,status,detail}}]}});
  const olderBatch=captureAliasDnsChecks();
  const first=top.click();
  assert.equal(top.disabled,true);
  assert.equal(more.disabled,true);
  await more.click();
  assert.equal(calls.length,1);
  assert.equal(calls[0][0],'/api/bip353/verify-published?scope=aliases&source=public&alias=shared');
  assert.equal(calls[0][1].method,'POST');
  assert.equal(calls[0][1].headers['X-CSRF-Token'],'csrf-fixture');
  assert.equal(calls[0][1].cache,'no-store');
  assert.equal(state.outputs[0].key,'bip353.verify.checking');
  pending(reply('present'));
  await first;
  assert.equal(top.hidden,true);
  assert.equal(more.hidden,false);
  assert.equal(state.status.dataset.tone,'positive');
  assert.equal(state.outputs[0].key,'bip353.public.present');
  assert.equal(state.outputs[1].key,'bip353.public.present');
  // A central response begun before the individual check cannot overwrite it.
  applyAliasDnsEvidence({source:'public',items:[{...evidence,status:'error',detail:'busy'}]},null,olderBatch);
  assert.equal(state.status.dataset.tone,'positive');
  assert.equal(top.disabled,false);
  const retry=more.click();
  pending(reply('mismatch')); await retry;
  assert.equal(top.hidden,false);
  assert.equal(state.status.dataset.tone,'warning');
  assert.equal(state.outputs[0].key,'bip353.public.mismatch');
  const unavailable=top.click();
  pending(reply('error','bogus')); await unavailable;
  assert.equal(state.outputs[1].key,'bip353.public.error');
  assert.equal(state.outputs[1].params.detail,'bogus');
  const stale=more.click();
  renderAliasList([{name:'shared',bip353_address:'shared@example.com',publication_state:'prepared',
    last_offer:'lno1new',expected_dns_name:evidence.dns_name,dns_txt_name:evidence.dns_name,dns_txt_content:'new'}]);
  const replacement=renderAliasList.dnsNodes.get('shared');
  pending(reply('present')); await stale;
  assert.equal(replacement.status.dataset.tone,'warning');
  assert.equal(replacement.outputs[0].hidden,true);
  const failed=replacement.primaryCheck.click();
  pending({ok:false,data:{detail:'unavailable'}}); await failed;
  assert.equal(replacement.outputs[0].key,'bip353.verify.failed');
  assert.equal(replacement.primaryCheck.disabled,false);
  const loaded={name:'shared',bip353_address:'shared@example.com',publication_state:'published',
    last_offer:evidence.expected_offer,expected_dns_name:evidence.dns_name,dns_txt_name:evidence.dns_name,
    dns_txt_content:'bitcoin:?lno=lno1abc',public_dns_verification:evidence.public_dns_verification};
  renderAliasList([loaded]);
  const restored=renderAliasList.dnsNodes.get('shared');
  assert.equal(restored.status.dataset.tone,'positive');
  assert.equal(restored.primaryCheck.hidden,true);
  assert.equal(restored.moreCheck.hidden,false);
  assert.equal(restored.verifiedAt.hidden,false);
  assert.equal(restored.verifiedAt.key,'bip353.public.last_verified');
  assert.equal(restored.outputs[0].hidden,true);
  renderAliasList([{...loaded,publication_state:'prepared',
    public_dns_verification:{...evidence.public_dns_verification,status:'missing'}}]);
  const missing=renderAliasList.dnsNodes.get('shared');
  assert.equal(missing.status.dataset.tone,'warning');
  assert.equal(missing.outputs[0].key,'bip353.public.missing');
  applyAliasDnsEvidence({source:'provider',items:[evidence]});
  assert.equal(missing.status.dataset.tone,'warning');
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-'], input=script, text=True, capture_output=True, timeout=10, cwd=Path(__file__).resolve().parents[1])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_setup_status_dots_and_distinct_standard_dns_label(self):
        app = Path(__file__).resolve().parents[1]
        html = (app / 'frontend/public/index.html').read_text()
        self.assertIn(':is(.aliasItem, .standardReceiveRow, .setupRelayCard) .managerStatus {', html)
        self.assertRegex(html, r'\.setupRelayCard\) \.managerStatus \{\s*border:0;')
        self.assertIn('id="setupCheckDnsBtn" data-i18n="bip353.public.check_standard"', html)
        self.assertIn('id="verifyAliasDnsBtn" type="button" data-i18n="bip353.public.check"', html)
        self.assertIn('scope=standard&source=public', (app / 'assets/setup-ui.js').read_text())
        for lang in ('en', 'de', 'es', 'fr', 'pl'):
            catalog = json.loads((app / 'i18n/console' / f'{lang}.json').read_text())
            self.assertTrue(catalog['bip353.public.check_standard'])
            self.assertIn('{date}', catalog['bip353.public.last_verified'])
            self.assertNotEqual(catalog['bip353.public.check_standard'], catalog['bip353.public.check'])

    def test_all_manager_writes_send_the_csrf_header(self):
        html = (Path(__file__).resolve().parents[1] / 'frontend/public/index.html').read_text()
        manager = html[html.index('async function createAlias(kind)'):
                       html.index('async function payInvoiceWithWebln()')]
        for marker in (
            "fetch('/api/alias',", "/publish`, {", "/refresh-offer`, {",
            "method: 'DELETE'", "method: 'PATCH'",
        ):
            with self.subTest(marker=marker):
                start = manager.index(marker)
                self.assertIn("'X-CSRF-Token'", manager[start:start + 420])
        privacy = html[html.index('function saveAddressPrivacy('):html.index('async function loadAliases()')]
        self.assertIn("method: 'PATCH'", privacy)
        self.assertRegex(privacy, r"'X-CSRF-Token'\s*:\s*getCookie\('csrf_token'\)")
