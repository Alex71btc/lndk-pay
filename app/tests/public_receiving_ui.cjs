// Run the actual rendered landing script against a minimal, deterministic DOM.
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const fixture = JSON.parse(fs.readFileSync(0, 'utf8'));

async function exercise(mode) {
  let active, clipboard = [], attached = [], timer, calls = 0;
  const handlers = {};
  const makeNode = attrs => ({
    dataset: Object.fromEntries(Object.entries(attrs).filter(([k]) => k.startsWith('data-'))
      .map(([k, v]) => [k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase()), v])),
    attrs: {...attrs}, style: {}, className: '', textContent: '', src: attrs.src,
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(k, fn) { this[k] = fn; },
    focus() { active = this; }, select() { assert.equal(this.attrs.readonly, ''); },
  });
  const nodes = Object.fromEntries(Object.entries(fixture.nodes).map(([id, attrs]) => [id, makeNode(attrs)]));
  const choices = fixture.choices.map(makeNode);
  const qr = nodes.landingReceiveCopyQr, text = nodes.landingReceiveAddress;
  const card = nodes.landingReceiveCard, expand = nodes.landingReceiveExpand;
  const document = {
    get activeElement() { return active; },
    getElementById(id) { return nodes[id] || null; },
    querySelectorAll(selector) {
      if (selector === '[data-receive-protocol]') return choices;
      assert.equal(selector, '[data-copy-address]'); return [qr, text];
    },
    createElement(tag) { assert.equal(tag, 'textarea'); return makeNode({}); },
    body: {
      appendChild(node) { attached.push(node); },
      removeChild(node) { attached = attached.filter(item => item !== node); },
    },
    execCommand(command) {
      assert.equal(command, 'copy'); calls++;
      if (mode === 'fallback-throw') throw Error('synthetic clipboard rejection');
      if (mode === 'fallback-false') return false;
      clipboard.push(active.value); return true;
    },
  };
  const window = {
    __t: key => key, isSecureContext: mode.startsWith('secure'),
    addEventListener: (key, fn) => { handlers[key] = fn; },
  };
  const navigator = {clipboard: {async writeText(value) {
    assert.ok(window.isSecureContext); calls++;
    if (mode === 'secure-fail') throw Error('synthetic clipboard rejection');
    clipboard.push(value);
  }}};
  vm.runInNewContext(fixture.script, {window, document, navigator,
    setTimeout(fn, ms) { assert.equal(ms, 1800); timer = fn; return 1; },
    clearTimeout() {}, alert() { throw Error('unexpected alert'); },
  });
  handlers.load();
  if (!choices.length) {
    assert.equal(card.dataset.offer, 'true');
    const original = qr.dataset.copyAddress;
    const originalQr = nodes.landingReceiveQr.src;
    expand.click();
    assert.equal(card.dataset.expanded, 'true');
    assert.equal(expand.attrs['aria-pressed'], 'true');
    assert.equal(nodes.landingReceiveQr.src, originalQr);
    assert.equal(text.dataset.copyAddress, original);
    assert.equal(nodes.landingReceiveWallet.attrs.href, 'lightning:' + original);
    expand.click();
    assert.equal(card.dataset.expanded, 'false');
    return;
  }
  assert.equal(qr.dataset.copyAddress, choices[0].dataset.receiveAddress);
  assert.equal(nodes.landingReceiveWallet.attrs.href, 'lightning:' + choices[0].dataset.receiveAddress);
  for (const choice of [choices[1], choices[0], choices[1]]) {
    choice.focus();choice.click();
    const address = choice.dataset.receiveAddress;
    const displayed = /^lno1/i.test(address) && address.length > 40 ? address.slice(0,30) + "..." : address;
    assert.equal(text.textContent, displayed);
    const isOffer = /^lno1/i.test(address);
    assert.equal(card.dataset.offer, String(isOffer));
    assert.equal(expand.hidden, !isOffer);
    assert.equal(card.dataset.expanded, 'false');
    if (isOffer) {
      expand.click();
      assert.equal(card.dataset.expanded, 'true');
      assert.equal(expand.attrs['aria-pressed'], 'true');
      assert.equal(expand.textContent, 'receive.reduce_qr');
      assert.equal(nodes.landingReceiveQr.src, choice.dataset.receiveQr);
      expand.click();
      assert.equal(card.dataset.expanded, 'false');
      assert.equal(expand.textContent, 'receive.enlarge_qr');
      expand.click(); // Next protocol change resets the enlargement.
    }
    assert.equal(text.dataset.copyAddress, address);
    assert.equal(qr.dataset.copyAddress, address);
    assert.equal(nodes.landingReceiveQr.src, choice.dataset.receiveQr);
    assert.equal(nodes.landingReceiveWallet.attrs.href, 'lightning:' + address);
    for (const button of choices) assert.equal(button.attrs['aria-pressed'], String(button === choice));
    for (const target of [qr, text]) {
      target.focus();target.onclick();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(attached.length, 0);
      assert.equal(active, target); // Keyboard focus survives the clipboard fallback.
      const failed = /fail|throw|false/.test(mode);
      const toast = nodes.landingToast;
      assert.equal(toast.textContent, failed ? 'error.copy' : 'toast.address_copied');
      assert.equal(toast.className, 'landingToast show ' + (failed ? 'error' : 'ok'));
      if (!failed) assert.equal(clipboard.at(-1), address);
      timer();
      assert.equal(toast.textContent, '');assert.equal(toast.style.display, 'none');
    }
  }
  assert.equal(calls, 6);
  if (/fail|throw|false/.test(mode)) assert.equal(clipboard.length, 0);
}

(async () => {
  for (const mode of ['secure', 'secure-fail', 'fallback', 'fallback-false', 'fallback-throw']) await exercise(mode);
})().catch(error => { console.error(error); process.exitCode = 1; });
