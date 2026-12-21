// Exercise the real activation controller with simulated DOM events and HTTP.
const assert = require('node:assert/strict');
const elements = new Map();
function element() {
  return {value: '', checked: false, hidden: false, handlers: {}, attrs: {}, dataset: {}, scrollTop: 0,
    setAttribute(name, value) { this.attrs[name] = value; },
    addEventListener(name, fn) { this.handlers[name] = fn; },
    replaceChildren(...children) { this.children = children; },
    showModal() { this.open = true; },
    close() { this.open = false; this.handlers.close?.(); },
    scrollIntoView() { this.scrolled = true; },
    focus() { this.focused = true; }, querySelector() { return this; },
    getBoundingClientRect() { return {left: 100, top: 100, right: 400, bottom: 500}; }
  };
}
const sharedIds = new Set(['managerNostr', 'zapNotificationsSection',
  'identityAliasInput', 'identityPubkeyInput', 'identityRelaysInput',
  'identityNip05EnabledInput', 'identityZapEnabledInput', 'identityResultOutput',
  'loadIdentityBtn', 'saveIdentityBtn']);
global.document = {getElementById(id) {
  if (!id.startsWith('zapActivation') && !sharedIds.has(id)) return null;
  if (!elements.has(id)) elements.set(id, element());
  return elements.get(id);
}, createElement: element};
const byId = suffix => document.getElementById('zapActivation' + suffix);
const fixture = {address: 'tip@example.invalid', wallet: 'Phoenixd', revision: 'r1',
  nip05_address: 'tip@example.invalid', identity: {alias: 'tip', npub: 'fixture', relays: ['wss://old.example'], relays_editable: true},
  choices: {}, signer_ready: true, identity_blocked: false, zap_enabled: true, nip05_enabled: true, status: 'on'};
const requests = [];
let resolveRequest;
let destination;
global.window = {location: {assign(url) { destination = url; }},
  __t: key => key, addEventListener() {}, Bolt12I18n: {t: key => key}};
global.QrDialog = {bindTrigger() {}};
global.fetch = (url, options) => {
  requests.push({url, options});
  return new Promise(resolve => { resolveRequest = resolve; });
};
require('../assets/shared-tools.js');
require('../assets/zap-activation.js');
const readJsonOrThrow = async r => { if (r instanceof Error) throw r; return r; };
const shared = window.Bolt12SharedTools.connect({
  setStatus() {}, readJsonOrThrow, errorToMessage: e => e.message, showErrorDetail() {},
});
const controller = Bolt12ZapActivation.connect({
  setLabel(el, key) { el.textContent = key; }, readJsonOrThrow,
  loadIdentityConfig: alias => shared.loadIdentityConfig(alias),
});
const trigger = element(), badge = element(), dialog = byId('Dialog');
controller.bind(trigger, badge, fixture.address, 'on');
const settle = () => new Promise(resolve => setImmediate(resolve));
const outside = {target: dialog, clientX: 2, clientY: 2};
const inside = {target: dialog, clientX: 200, clientY: 200};
const child = {target: byId('ZapOption'), clientX: 2, clientY: 2};
const click = (down, up = down) => {dialog.handlers.pointerdown(down); dialog.handlers.click(up);};
async function open(result = fixture) {
  trigger.onclick();
  assert.equal(dialog.open, true);
  assert.equal(byId('Close').disabled, true);
  click(outside);
  assert.equal(dialog.open, true, 'loading cannot be dismissed');
  resolveRequest({...result});
  await settle();
  assert.equal(byId('Close').disabled, false);
  assert.equal(byId('ZapOption').checked, result.zap_enabled || result.new_identity === true);
  assert.equal(byId('Nip05Option').checked, result.nip05_enabled || (result.new_identity === true && result.nip05_default === true));
}
(async () => {
  await open();
  click(inside); click(child); click(inside, outside); click(outside, inside);
  assert.equal(dialog.open, true, 'interior, children and drags do not dismiss');
  byId('ZapOption').checked = false; byId('ZapOption').onchange();
  click(outside);
  assert.equal(dialog.open, false);
  assert.equal(requests.length, 1, 'dismiss does not save');
  await open();
  byId('Nip05Option').checked = false; byId('Nip05Option').onchange();
  byId('Close').onclick();
  assert.equal(dialog.open, false);
  assert.equal(requests.length, 2, 'Close does not save');
  await open();
  byId('ZapOption').checked = false; byId('ZapOption').onchange();
  const saving = byId('Enable').onclick();
  assert.equal(requests.length, 4);
  assert.deepEqual(JSON.parse(requests[3].options.body), {
    address: fixture.address, revision: 'r1', action: 'save', confirmed: true, zap_enabled: false
  });
  click(outside); byId('Close').onclick();
  let prevented = false;
  dialog.handlers.cancel({preventDefault() { prevented = true; }});
  assert.equal(prevented, true);
  assert.equal(dialog.open, true, 'save in progress cannot be dismissed');
  resolveRequest({...fixture, zap_enabled: false, status: 'off'});
  await saving;
  assert.equal(dialog.open, false, 'successful save closes immediately');
  assert.equal(badge.children[2].dataset.i18nTitle, 'zap.activation.state_off');
  click(outside);
  assert.equal(dialog.open, false);
  assert.equal(requests.length, 4);
  await open();
  const relays = byId('RelayInput'), identityShortcut = byId('IdentitySettings'), relayShortcut = byId('RelayManager');
  assert.equal(relays.value, 'wss://old.example');
  assert.equal(relays.readOnly, false);
  assert.equal(byId('Enable').disabled, true, 'unchanged relays are not saved');
  relays.value = 'wss://new.example\nws://private.example:8080';
  relays.oninput();
  assert.equal(byId('Enable').disabled, false);
  assert.equal(identityShortcut.disabled, true);
  assert.equal(relayShortcut.disabled, true);
  identityShortcut.onclick(); relayShortcut.onclick(); byId("Notifications").onclick();
  assert.equal(byId("Notifications").disabled, true);
  assert.equal(dialog.open, true);
  assert.equal(destination, undefined);
  const savingRelays = byId('Enable').onclick();
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {
    address: fixture.address, revision: 'r1', action: 'save', confirmed: true,
    relays: ['wss://new.example', 'ws://private.example:8080']
  });
  assert.equal(relays.disabled, true);
  resolveRequest({...fixture, identity: {...fixture.identity, relays: ['wss://new.example', 'ws://private.example:8080']}});
  await savingRelays;
  assert.equal(dialog.open, false);
  await open({...fixture, identity: {...fixture.identity, relays: ['wss://new.example', 'ws://private.example:8080']}});
  assert.equal(byId('Enable').disabled, true);
  assert.equal(identityShortcut.disabled, false);
  const section = document.getElementById('managerNostr');
  const notifySection = document.getElementById('zapNotificationsSection');
  const field = name => document.getElementById(name);
  field('identityAliasInput').value = 'unrelated';
  const stored = {alias: 'tip', nostr_pubkey: 'stored-key', relays: ['wss://saved.example'],
    nip05_enabled: false, zap_enabled: true};
  let loading = identityShortcut.onclick();
  assert.equal(requests.at(-1).url, '/api/identity-config?alias=tip');
  assert.equal(requests.at(-1).options.method, 'GET');
  assert.equal(requests.at(-1).options.cache, 'no-store');
  assert.equal(identityShortcut.disabled, true);
  assert.equal(dialog.open, true);
  click(outside);
  assert.equal(dialog.open, true);
  resolveRequest(stored);
  await loading;
  assert.equal(dialog.open, false);
  assert.equal(section.open, true);
  assert.equal(section.scrolled, true);
  assert.equal(section.focused, true);
  assert.notEqual(notifySection.open, true);
  assert.equal(field('identityAliasInput').value, 'tip');
  assert.equal(field('identityPubkeyInput').value, 'stored-key');
  assert.equal(field('identityRelaysInput').value, 'wss://saved.example');
  assert.equal(field('identityNip05EnabledInput').checked, false);
  assert.equal(field('identityZapEnabledInput').checked, true);

  // The receiving alias is tip, but the original identity is owned by profile.
  await open({...fixture, identity: {...fixture.identity, alias: 'profile'}});
  const before = requests.length;
  loading = identityShortcut.onclick();
  assert.equal(requests.length, before + 1);
  assert.equal(requests.at(-1).url, '/api/identity-config?alias=profile');
  assert.equal(requests.at(-1).options.method, 'GET');
  resolveRequest({...stored, alias: 'profile', nostr_pubkey: 'original-key', relays: ['wss://original.example'], nip05_enabled: true, zap_enabled: false});
  await loading;
  assert.equal(field('identityAliasInput').value, 'profile');
  assert.equal(field('identityPubkeyInput').value, 'original-key');
  assert.equal(field('identityRelaysInput').value, 'wss://original.example');
  assert.equal(field('identityNip05EnabledInput').checked, true);
  assert.equal(field('identityZapEnabledInput').checked, false);

  // A failed GET must not navigate to or relabel stale fields.
  section.open = false;
  await open();
  loading = identityShortcut.onclick();
  resolveRequest(new Error('offline'));
  await loading;
  assert.equal(dialog.open, true);
  assert.equal(section.open, false);
  assert.equal(field('identityAliasInput').value, 'profile');
  assert.equal(byId('Status').textContent, 'zap.activation.failed');
  byId('Close').onclick();

  await open({...fixture, identity: null, identity_blocked: true});
  assert.equal(identityShortcut.disabled, true);
  const blockedCount = requests.length;
  await identityShortcut.onclick();
  assert.equal(requests.length, blockedCount);
  byId('Close').onclick();

  await open({...fixture, identity: null});
  loading = identityShortcut.onclick();
  assert.equal(requests.at(-1).url, '/api/identity-config?alias=tip');
  resolveRequest({...stored, nostr_pubkey: '', exists: false});
  await loading;
  assert.equal(field('identityAliasInput').value, 'tip');
  assert.equal(field('identityPubkeyInput').value, '');

  // Manual load still goes through exactly the same GET path.
  field('identityAliasInput').value = 'manual';
  loading = field('loadIdentityBtn').handlers.click();
  assert.equal(requests.at(-1).url, '/api/identity-config?alias=manual');
  resolveRequest({...stored, alias: 'manual'});
  await loading;
  assert.equal(field('identityAliasInput').value, 'manual');

  await open();
  relayShortcut.onclick();
  assert.equal(destination, '/relay');
  byId('Notifications').onclick();
  assert.equal(destination, '/pay?view=zap-notifications');
  assert.equal(requests.filter(r => r.options.method === 'POST').length, 2,
    'only the two explicit dialog saves may write; shortcut loads never POST');
  byId('Close').onclick();
  await open();
  byId('Nip05Option').checked = false; byId('Nip05Option').onchange();
  assert.equal(byId('Status').textContent, 'zap.activation.draft_pending');
  const failing = byId('Enable').onclick();
  resolveRequest(new Error('invalid')); await failing;
  assert.equal(dialog.open, true);
  assert.equal(byId('Nip05Option').checked, false);
  assert.equal(byId('Status').textContent, 'zap.activation.failed');
  byId('Close').onclick();
  await open({...fixture, identity:null, zap_enabled:false, nip05_enabled:false,
    new_identity:true, nip05_default:true, status:'off',
    identity_status:{associated:false,nip05_configured:false,zap:'off'}});
  assert.equal(byId('Status').textContent, 'zap.activation.draft_pending');
  assert.equal(badge.children[0].dataset.i18nTitle, 'manager.status_identity_off');
  assert.equal(badge.children[1].dataset.i18nTitle, 'manager.status_nip05_off');
  assert.equal(badge.children[2].dataset.i18nTitle, 'zap.activation.state_off');
  byId('Close').onclick();
  const removable = {...fixture, removal: {present: true, allowed: true, scope: 'reference', dependents: 0, references: []}};
  const removed = {...fixture, revision: 'r2', identity: null, zap_enabled: false, nip05_enabled: false,
    status: 'off', removal: {present: false, allowed: false, reason: '', references: []}};
  const remove = byId('Remove'), confirm = byId('RemoveConfirm'), apply = byId('RemoveApply');
  const settings = byId('Settings'), references = byId('RemoveReferences'), hint = byId('RemoveHint');
  const sharedProfile = {...removable, revision: 'r3', removal: {present: true, allowed: false, reason: 'remove_shared',
    dependents: 2, references: ['other@example.invalid', '<standalone>']}};
  async function beginRemoval(latest = removable) {
    const loading = remove.onclick();
    assert.equal(requests.at(-1).options.method, undefined, 'on-demand preview is read only');
    assert.equal(requests.at(-1).url, '/api/identity-config/zap?address=' + encodeURIComponent(fixture.address));
    assert.equal(remove.disabled, true);
    resolveRequest(latest);
    await loading;
  }
  await open(removable);
  assert.equal(remove.hidden, false);
  assert.equal(remove.disabled, false);
  assert.equal(hint.hidden, true);
  assert.equal(confirm.hidden, true);
  assert.equal(settings.hidden, false);
  byId('ZapOption').checked = false; byId('ZapOption').onchange();
  assert.equal(remove.disabled, true);
  const dirtyRequests = requests.length;
  await remove.onclick();
  assert.equal(requests.length, dirtyRequests, 'dirty draft must not fetch a removal preview');
  assert.equal(confirm.hidden, true, 'dirty draft must not open confirmation');
  byId('ZapOption').checked = true; byId('ZapOption').onchange();
  const beforeRemoval = requests.filter(r => r.options.method === 'POST').length;
  dialog.scrollTop = 123;
  await beginRemoval();
  assert.equal(confirm.hidden, false);
  assert.equal(settings.hidden, true, 'confirmation replaces the settings view');
  assert.equal(dialog.scrollTop, 0);
  assert.equal(dialog.attrs['aria-labelledby'], 'zapActivationRemoveTitle');
  assert.equal(byId('RemoveAddress').textContent, fixture.address);
  assert.equal(byId('RemoveImpact').hidden, false);
  assert.equal(byId('RemoveScope').textContent, 'zap.activation.remove_reference');
  assert.equal(byId('RemoveCancel').focused, true);
  assert.equal(identityShortcut.disabled, true);
  assert.equal(relays.disabled, true);
  assert.equal(apply.hidden, false);
  byId('RemoveCancel').onclick();
  assert.equal(confirm.hidden, true);
  assert.equal(settings.hidden, false);
  assert.equal(dialog.attrs['aria-labelledby'], 'zapActivationTitle');
  assert.equal(dialog.scrollTop, 123);
  assert.equal(relays.value, fixture.identity.relays.join('\n'));
  assert.equal(byId('ZapOption').checked, fixture.zap_enabled);
  assert.equal(byId('Nip05Option').checked, fixture.nip05_enabled);
  assert.equal(requests.filter(r => r.options.method === 'POST').length, beforeRemoval, 'cancel does not write');
  await beginRemoval({...removable, removal: {...removable.removal, scope: 'profile'}});
  assert.equal(byId('RemoveScope').textContent, 'zap.activation.remove_profile');
  const removing = apply.onclick();
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {
    address: fixture.address, revision: 'r1', action: 'remove', confirmed: true
  });
  assert.equal(apply.disabled, true);
  click(outside);
  assert.equal(dialog.open, true);
  resolveRequest(removed);
  await removing;
  assert.equal(badge.children[2].dataset.i18nTitle, 'zap.activation.state_off');
  assert.equal(byId('Status').textContent, 'zap.activation.removed');
  assert.equal(remove.hidden, true);
  assert.equal(confirm.hidden, true);
  assert.equal(settings.hidden, false);
  assert.equal(byId('ZapOption').checked, false);
  assert.equal(byId('Nip05Option').checked, false);
  byId('Close').onclick();

  for (const reason of ['remove_shared', 'remove_pending', 'remove_external', 'remove_ambiguous']) {
    const blocked = reason === 'remove_shared' ? sharedProfile :
      {...removable, removal: {present: true, allowed: false, reason, references: []}};
    await open(blocked);
    assert.equal(remove.disabled, false, 'blocked action can explain why');
    assert.equal(hint.hidden, true, 'no unsolicited blocker');
    assert.equal(references.hidden, true);
    await beginRemoval(blocked);
    assert.equal(confirm.hidden, false);
    assert.equal(settings.hidden, true);
    assert.equal(hint.textContent, 'zap.activation.' + reason);
    assert.equal(hint.hidden, false);
    assert.equal(byId('RemoveImpact').hidden, true);
    assert.equal(apply.hidden, true);
    assert.equal(apply.disabled, true);
    assert.equal(references.hidden, reason !== 'remove_shared');
    if (reason === 'remove_shared') {
      assert.deepEqual(references.children.map(li => li.textContent), blocked.removal.references,
        'render alias strings as text, including angle brackets');
    }
    const blockedPosts = requests.filter(r => r.options.method === 'POST').length;
    await apply.onclick();
    assert.equal(requests.filter(r => r.options.method === 'POST').length, blockedPosts);
    byId('RemoveCancel').onclick();
    assert.equal(settings.hidden, false);
    assert.equal(hint.hidden, true);
    assert.equal(references.hidden, true);
    assert.equal(references.children.length, 0);
    byId('Close').onclick();
  }
  // Dependencies may change between opening the settings and clicking Remove.
  await open(removable);
  await beginRemoval(sharedProfile);
  assert.equal(hint.textContent, 'zap.activation.remove_shared');
  assert.equal(apply.hidden, true);
  byId('RemoveCancel').onclick();
  byId('Close').onclick();

  // A new allowed revision needs a second deliberate click.
  await open(removable);
  await beginRemoval({...removable, revision: 'r4'});
  assert.equal(confirm.hidden, true);
  assert.equal(byId('Status').textContent, 'zap.activation.conflict');
  await beginRemoval({...removable, revision: 'r4'});
  assert.equal(confirm.hidden, false);
  byId('RemoveCancel').onclick();
  byId('Close').onclick();

  // A concurrent server-side rejection reloads and shows the blocker,
  // not a second confirmation or an automatic retry.
  await open(removable);
  await beginRemoval();
  const rejected = apply.onclick();
  const conflict = new Error('conflict');
  conflict.i18nDetail = {i18nKey: 'zap.activation.conflict'};
  resolveRequest(conflict);
  await settle();
  resolveRequest(sharedProfile);
  await rejected;
  assert.equal(confirm.hidden, false);
  assert.equal(apply.hidden, true);
  assert.deepEqual(references.children.map(li => li.textContent), sharedProfile.removal.references);
  byId('RemoveCancel').onclick();
  byId('Close').onclick();

  await open(removable);
  await beginRemoval();
  const failed = apply.onclick();
  const error = new Error('refresh failed');
  error.i18nDetail = {i18nKey: 'zap.activation.remove_refresh_failed'};
  resolveRequest(error);
  await settle();
  assert.equal(requests.at(-1).options.method, undefined, 'failed removal reloads state but never repeats POST');
  resolveRequest(removed);
  await failed;
  assert.equal(badge.children[2].dataset.i18nTitle, 'zap.activation.state_off');
  assert.equal(byId('Status').textContent, 'zap.activation.remove_refresh_failed');
  assert.equal(remove.hidden, true);
  assert.equal(confirm.hidden, true);
  assert.equal(settings.hidden, false);
  // The dialog uses the configured global address read-only.
  byId('Close').onclick();
  await open(fixture);
  assert.equal(byId('Nip05').hidden, false);
  assert.equal(byId('CopyNip05').textContent, fixture.nip05_address);
  byId('Close').onclick();
  await open({...fixture, nip05_enabled: false});
  assert.equal(byId('Nip05').hidden, true);
  assert.equal(byId('CopyNip05').disabled, true);
  assert.equal(byId('Nip05Verification').textContent, 'zap.activation.nip05_disabled');
  byId('Nip05Option').checked = true; byId('Nip05Option').onchange();
  assert.equal(byId('Nip05').hidden, true, 'unsaved enable is not an active address');
  assert.equal(byId('Nip05Verification').textContent, 'zap.activation.nip05_draft');
  const enable = byId('Enable').onclick();
  assert.deepEqual(JSON.parse(requests.at(-1).options.body), {
    address: fixture.address, revision: 'r1', action: 'save', confirmed: true, nip05_enabled: true
  });
  resolveRequest(fixture); await enable;
  assert.equal(byId('Nip05').hidden, false);
  byId('Close').onclick();
  await open({...fixture, nip05_enabled: false, nip05_address: ''});
  assert.equal(byId('Nip05Option').disabled, true);
  assert.equal(byId('Nip05Verification').textContent, 'zap.activation.nip05_domain_required');
  byId('Close').onclick();
  console.log('PASS dialog: identity shortcuts, draft and busy protection, remove confirmation/cancel, blocked reasons, retry reload and refresh failure');
})().catch(error => { console.error(error); process.exitCode = 1; });
