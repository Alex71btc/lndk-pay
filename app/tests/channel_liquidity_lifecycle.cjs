/* Real controller, fake browser/network/clock. No wallet access. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../assets/channel-liquidity.js'), 'utf8');
function node() {
  return {children: [], hidden: false, open: false, style: {}, events: {}, textContent: '',
    addEventListener(type, fn) { (this.events[type] ??= []).push(fn); },
    emit(type) { for (const fn of this.events[type] || []) fn(); },
    appendChild(child) { this.children.push(child); },
    replaceChildren(...children) { this.children = children; this.textContent = ''; },
    setAttribute() {},
  };
}
const document = Object.assign(node(), {hidden: false, createElement: node});
let language = 'en';
const window = Object.assign(node(), {getLang: () => language, __t: key => language + ':' + key,
  LightningBackend: {id: null, lndEnabled: false, lndRevision: null, refreshState() { stateChecks++; }}});
const timers = new Map(), calls = [];
let timerId = 0, stateChecks = 0;
vm.runInNewContext(source, {window, document, AbortController, Intl,
  setTimeout(fn) { const id = ++timerId; timers.set(id, fn); return id; },
  clearTimeout(id) { timers.delete(id); },
  fetch(url, options) {
    assert.equal(url, '/api/liquidity');
    assert.equal(options.cache, 'no-store');
    return new Promise(resolve => calls.push({options, resolve}));
  },
});
const section = node(), content = node();
const flush = () => new Promise(setImmediate);
function backend(enabled, revision, id = 'lnd-default') {
  Object.assign(window.LightningBackend, {lndEnabled: enabled, lndRevision: revision, id});
  window.emit('lightning:backend-changed');
}
function open(value) { section.open = value; section.emit('toggle'); }
function reply(index, status = 200, data = {channels: []}) {
  // Deliberately allow an aborted response to finish to exercise stale results.
  calls[index].resolve({status, ok: status === 200, json: async () => data});
}
function tick() {
  assert.equal(timers.size, 1, 'exactly one visible-card timer');
  const [id, fn] = timers.entries().next().value;
  timers.delete(id); fn();
}
(async () => {
  window.Bolt12ChannelLiquidity.init(section, content);
  window.Bolt12ChannelLiquidity.init(section, content);
  assert.equal(section.events.toggle.length, 1, 'one handler after repeated initialization');
  assert.equal(window.events['lightning:backend-changed'].length, 1);
  assert.equal(section.hidden, true, 'unknown/phoenix-only state is hidden from the first paint');
  open(true);
  backend(false, null, 'phoenixd-test');
  window.emit('i18n:language-changed');
  assert.equal(calls.length, 0);
  assert.equal(timers.size, 0);

  backend(true, 'lnd-1');
  assert.equal(section.hidden, false);
  assert.equal(calls.length, 1, 'reactivation loads the already open card');
  open(true); window.emit('i18n:language-changed');
  backend(true, 'lnd-1', 'phoenixd-test');
  assert.equal(calls.length, 1, 'selector switches and duplicate events coalesce');
  reply(0); await flush();
  assert.equal(content.children.length, 1);
  assert.equal(timers.size, 1);
  for (language of ['de', 'es', 'fr', 'pl', 'en']) {
    window.emit('i18n:language-changed');
    assert.equal(content.children[0].children[0].textContent, language + ':liquidity.active_channels');
  }
  assert.equal(calls.length, 1, 'language changes reuse the current snapshot');

  tick(); assert.equal(calls.length, 2);
  backend(false, 'paused', 'phoenixd-test');
  assert.equal(section.hidden, true);
  assert.equal(calls[1].options.signal.aborted, true);
  assert.equal(timers.size, 0);
  assert.equal(content.children.length, 0);
  backend(true, 'resumed', 'phoenixd-test');
  assert.equal(calls.length, 3);
  reply(1); await flush();
  assert.equal(content.children.length, 0, 'old response cannot overwrite the resumed view');
  reply(2); await flush();
  assert.equal(timers.size, 1);
  open(false);
  assert.equal(timers.size, 0, 'closed card does no polling');
  window.emit('i18n:language-changed');
  assert.equal(calls.length, 3);
  open(true); assert.equal(calls.length, 4);
  document.hidden = true; document.emit('visibilitychange');
  assert.equal(calls[3].options.signal.aborted, true);
  assert.equal(timers.size, 0);
  reply(3); await flush();
  document.hidden = false; document.emit('visibilitychange');
  assert.equal(calls.length, 5);
  reply(4, 503, {detail: {code: 'lnd_unavailable'}}); await flush();
  assert.equal(section.hidden, false, 'temporary node failure never means deactivated');
  assert.equal(content.textContent, 'en:liquidity.unavailable');
  tick(); reply(5); await flush();
  assert.equal(content.children.length, 1, 'temporary failure recovers without a browser restart');

  tick(); reply(6, 409, {detail: {code: 'lnd_disabled'}}); await flush();
  assert.equal(section.hidden, true);
  assert.equal(timers.size, 0);
  assert.equal(stateChecks, 1, 'a cross-tab pause refreshes persisted lifecycle state');
  backend(false, 'removed', null);
  document.emit('visibilitychange'); window.emit('i18n:language-changed');
  assert.equal(calls.length, 7, 'removed LND stays idle');
  backend(true, 'reattached');
  reply(7, 401); await flush();
  assert.equal(content.textContent, 'en:liquidity.session_expired');
  assert.equal(timers.size, 0, 'an expired session does not repeat unauthorized requests');
})().catch(error => { console.error(error); process.exitCode = 1; });
