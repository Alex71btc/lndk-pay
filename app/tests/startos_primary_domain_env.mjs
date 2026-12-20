// Run against the applied wrapper source with Node's native TS stripping.
// Example: node --experimental-strip-types app/tests/startos_primary_domain_env.mjs /path/to/packaging-candidate
import assert from "node:assert/strict";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
const root = process.argv[2];
assert.ok(root, "Pass the checked-out wrapper with the package patch applied");
const {startosPrimaryDomainEnv} = await import(pathToFileURL(resolve(root, "startos/primaryDomainEnv.ts")));
const origin = "https://zap.example.com";
const wanted = {BOLT12_PAY_STARTOS_PRIMARY_URL: origin};
assert.deepEqual(startosPrimaryDomainEnv(origin, origin), wanted);
assert.deepEqual(startosPrimaryDomainEnv("HTTPS://Zap.Example.COM.:443/", origin), wanted);
assert.deepEqual(startosPrimaryDomainEnv(origin, "https://other.example.com"), {});
for (const value of [
  undefined, null, "", "http://zap.example.com", "https://zap.example.com:8443",
  "https://zap.example.com/path", "https://zap.example.com/%2e", "https://zap.example.com/?",
  "https://zap.example.com/#", "https://user:pass@zap.example.com", "https://host.local",
  "https://host.onion", "https://host.home.arpa", "https://host", "https://127.1",
  "https://127.0.0.1", "https://[::1]", "https://one..example.com", "https://zap.example.com:"
]) {
  assert.deepEqual(startosPrimaryDomainEnv(value, value), {}, String(value));
  assert.deepEqual(startosPrimaryDomainEnv(value, origin), {}, String(value));
  assert.deepEqual(startosPrimaryDomainEnv(origin, value), {}, String(value));
}
console.log("StartOS selected/current origin transport: OK");
