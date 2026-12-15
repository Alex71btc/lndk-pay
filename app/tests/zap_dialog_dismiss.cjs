// Exercise the real activation controller with simulated DOM events and HTTP.
const assert = require('node:assert/strict');
const elements = new Map();
function element() {
  return {value: '', checked: false, hidden: false, handlers: {},
    addEventListener(name, fn) { this.handlers[name] = fn; },
    replaceChildren(...children) { this.children = children; },
    showModal() { this.open = true; },
    close() { this.open = false; this.handlers.close?.(); },
    getBoundingClientRect() { return {left: 100, top: 100, right: 400, bottom: 500}; }
  };
}
global.document = {getElementById(id) {
  if (!elements.has(id)) elements.set(id, element());
  return elements.get(id);
}, createElement: element};
const byId = suffix => document.getElementById('zapActivation' + suffix);
const fixture = {address: 'tip@example.invalid', wallet: 'Phoenixd', revision: 'r1',
  nip05_address: 'tip@example.invalid', identity: {alias: 'tip', npub: 'fixture', relays: []},
  choices: {}, signer_ready: true, identity_blocked: false, zap_enabled: true, nip05_enabled: true, status: 'on'};
const requests = [];
let resolveRequest;
global.fetch = (url, options) => {
  requests.push({url, options});
  return new Promise(resolve => { resolveRequest = resolve; });
};
require('../assets/zap-activation.js');
const controller = Bolt12ZapActivation.connect({setLabel(el, key) { el.textContent = key; }, readJsonOrThrow: async r => r});
const trigger = element(), badge = element(), dialog = byId('Dialog');
controller.bind(trigger, badge, fixture.address, 'on');
const settle = () => new Promise(resolve => setImmediate(resolve));
const outside = {target: dialog, clientX: 2, clientY: 2};
const inside = {target: dialog, clientX: 200, clientY: 200};
const child = {target: byId('ZapOption'), clientX: 2, clientY: 2};
const click = (down, up = down) => {dialog.handlers.pointerdown(down); dialog.handlers.click(up);};
async function open() {
  trigger.onclick();
  assert.equal(dialog.open, true);
  assert.equal(byId('Close').disabled, true);
  click(outside);
  assert.equal(dialog.open, true, 'loading cannot be dismissed');
  resolveRequest({...fixture});
  await settle();
  assert.equal(byId('Close').disabled, false);
  assert.equal(byId('ZapOption').checked, true);
  assert.equal(byId('Nip05Option').checked, true);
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
  resolveRequest({...fixture, zap_enabled: false});
  await saving;
  click(outside);
  assert.equal(dialog.open, false);
  assert.equal(requests.length, 4);
  console.log('PASS dialog: backdrop, inside/drag, Close, draft reset and busy guard');
})().catch(error => { console.error(error); process.exitCode = 1; });
