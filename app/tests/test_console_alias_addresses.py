"""The manager keeps standalone LNURL and combined BIP353 actions distinct."""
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
  querySelector(key){return this.nodes[key] ||= node();},
  querySelectorAll(){return [];},
  get lastElementChild(){return this.nodes.label ||= node();},
  appendChild(child){this.children.push(child);}, append(child){this.appendChild(child);},
  prepend(child){this.children.unshift(child);},
  replaceChildren(...children){this.children=children;},
  addEventListener(name, callback){this[name]=callback;}});
const document={createElement:node,getElementById:node};
const window={__t:key=>key,applyTranslations(){}};
const aliasList=node(), copied=[], qr=[];
const setLabel=(element,key)=>{element.key=key;};
const setValueOrLabel=(element,value)=>{element.textContent=value;};
const shortenMiddle=x=>x;
const aliasPublicUrl=name=>'https://startos.example.com/alias/'+name;
const copyAliasAddress=address=>copied.push(address);
const showAliasAddressQr=(name,address,protocol='lnurl_address')=>qr.push([address,protocol]);
const renderWalletBadge=(element,wallet)=>{element.wallet=wallet;};
'''+function+r'''
renderAliasList([{name:'alice',address:'alice@startos.example.com',
  bip353_address:'alice@example.com',lnurl_address:'alice@startos.example.com',
  backend_id:'lnd-default',
  published:true,dns_name:'alice.user._bitcoin-payment.example.com',description:'Combined'},
 {name:'bob',address:'bob@startos.example.com',bip353_address:null,
  lnurl_address:'bob@startos.example.com',backend_id:'phoenixd-example',published:false,description:'<img src=x onerror=alert(1)>'},
 {name:'shared',bip353_address:'shared@example.com',lnurl_address:'shared@example.com',published:true},
 {name:'paused',bip353_address:'paused@example.com',lnurl_address:'paused@example.com',lnurl_available:false,published:true},
 {name:'draft'}]);
const [combined, standalone, shared, paused, draft]=aliasList.children;
assert.equal(combined.querySelector('[data-field="primary"]').textContent,'alice@startos.example.com');
assert.equal(combined.querySelector('[data-field="bip353"]').textContent,'alice@example.com');
assert.equal(combined.querySelector('[data-row="bip353"]').hidden,false);
assert.equal(standalone.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(standalone.querySelector('[data-field="description"]').textContent,'<img src=x onerror=alert(1)>');
assert.equal(combined.querySelector('.aliasWallet').wallet,'LND');
assert.equal(standalone.querySelector('.aliasWallet').wallet,'Phoenixd');
assert.equal(standalone.querySelector('.aliasProtocol').key,'manager.lnurl_label');
assert.equal(shared.querySelector('[data-field="primary"]').textContent,'shared@example.com');
assert.equal(shared.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(shared.querySelector('.aliasProtocol').hidden,true);
assert.equal(shared.querySelector('.aliasStatus').key,'list.published');
assert.equal(paused.querySelector('[data-row="bip353"]').hidden,true);
assert.equal(paused.querySelector('.aliasProtocol').key,'list.bip353_address');
assert.equal(paused.querySelector('.aliasStatus').key,'list.bip353_published');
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
'''
        result = subprocess.run(['node', '-'], input=script, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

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
