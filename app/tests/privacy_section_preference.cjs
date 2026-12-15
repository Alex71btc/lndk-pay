const assert = require('node:assert/strict');
require("../assets/setup-draft.js");
require('../assets/setup-ui.js');
const remember = globalThis.Bolt12SetupUi.rememberPaymentModeSection;
const values = new Map();
const storage = () => ({ getItem: key => values.get(key), setItem: (key, value) => values.set(key, value) });
function section() {
  return {open: true, handlers: {}, addEventListener(name, fn) { this.handlers[name] = fn; },
    toggle(open) { this.open = open; this.handlers.toggle(); }};
}
let first = section();
remember(first, storage);
assert.equal(first.open, true);
first.toggle(false);
let reloaded = section();
remember(reloaded, storage);
assert.equal(reloaded.open, false);
reloaded.toggle(true);
let restarted = section();
remember(restarted, storage);
assert.equal(restarted.open, true);
let unavailable = section();
remember(unavailable, () => { throw Error('storage blocked'); });
assert.equal(unavailable.open, true);
unavailable.toggle(false);
assert.equal(unavailable.open, false);
console.log('PASS default, persistence across reloads, reopening, blocked storage');
