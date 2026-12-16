"""Exercise the public HTTP routes and the shipped invoice UI without a wallet."""

import json
import re
import subprocess
import unittest
from contextlib import ExitStack
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

import httpx
from backend import app as backend


APP = Path(__file__).resolve().parents[1]


class Elements(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.by_id = {}
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        node = dict(attrs)
        self.tags.append((tag, node))
        if "id" in node:
            self.by_id[node["id"]] = node


class PublicPageI18nTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.config = {"aliases": {"alice": {
            "description": 'User text <em>untranslated</em> & "unchanged"',
            "amount_sat": 21, "last_offer": "lno1test",
        }}}
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        for name, value in {
            "load_config": self.config, "privacy_mode_enabled": False,
            "get_public_bolt12_address": "store@bip.example",
            "get_bip353_base_domain": "bip.example", "get_lnurl_base_domain": "ln.example",
            "_build_lnurl_info_for_address": {"lnurl": "LNURL1TEST"},
        }.items():
            self.patches.enter_context(patch.object(backend, name, return_value=value))

    async def get(self, path):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="http://test"
        ) as client:
            return await client.get(path)

    def check_catalog(self, response, scope):
        html = response.text
        page = Elements(html)
        sources = [node["src"] for tag, node in page.tags if tag == "script" and "src" in node]
        version = (APP / "VERSION").read_text().strip()
        expected = [
            f"/assets/i18n/runtime.js?v={version}",
            f"/assets/i18n/{scope}.js?v={version}",
        ]
        if scope == "landing":
            expected[1] += "&rev=8"
            expected.extend([
                "/assets/csrf-fetch.js",
                "/assets/header-nav.js?v=1",
            ])
        elif 'class="statusBar"' in html:
            expected[1] += "&rev=2"
            expected.append("/assets/qr-dialog.js?rev=1")
        self.assertEqual(sources, expected)
        self.assertIn(f'window.Bolt12I18n.use("{scope}")', html.split("</head>")[0])
        self.assertTrue(any("data-i18n-language" in node for _, node in page.tags))
        for language in ("en", "de", "es", "fr", "pl"):
            catalog = json.loads((APP / "i18n" / scope / f"{language}.json").read_text())
            if scope == "landing":
                self.assertEqual(catalog["page.title"], "BOLT12 Pay", language)
                self.assertEqual(catalog["page.heading"], "BOLT12 Pay", language)
                self.assertEqual(catalog["page.subline"], "BOLT12 · LNURL · BOLT11 · Nostr", language)
            for _, node in page.tags:
                for attr in ("data-i18n", "data-i18n-placeholder", "data-i18n-alt",
                             "data-i18n-title", "data-i18n-aria-label"):
                    if attr in node:
                        self.assertIn(node[attr], catalog, f"{scope}/{language}")
        return page

    async def test_landing_and_links_keep_user_data_and_alias_actions(self):
        for route in ("/", "/links"):
            response = await self.get(route)
            self.assertEqual(response.status_code, 200)
            page = self.check_catalog(response, "landing")
            self.assertIn('<title data-i18n="page.title">BOLT12 Pay</title>', response.text)
            self.assertRegex(response.text,
                             r'<h1 id="landingTitle"[^>]*><span aria-hidden="true">⚡</span> Lightning Payments · BOLT12 Pay</h1>')
            self.assertIn('Self-hosted Lightning addresses, payments, Nostr identity and Zaps.</span><br', response.text)
            logo = next(node for tag, node in page.tags if tag == "img" and node.get("data-i18n-alt") == "brand.logo")
            self.assertEqual(logo["src"], "/assets/icon.png")
            self.assertIn("User text &lt;em&gt;untranslated&lt;/em&gt;", response.text)
            self.assertNotIn("<em>untranslated</em>", response.text)
            self.assertTrue(any(node.get("data-alias-path") == "/alias/alice" for _, node in page.tags))
            self.assertTrue(any(node.get("data-copy-address") == "alice@bip.example" for _, node in page.tags))
            amount = next(node for _, node in page.tags if node.get("data-i18n") == "amount.fixed")
            self.assertEqual(json.loads(amount["data-i18n-params"]), {"amount": 21})

    async def test_landing_navigation_depends_on_session(self):
        for route in ("/", "/links"):
            for configured, authenticated in (
                (False, False),
                (True, False),
                (True, True),
            ):
                with self.subTest(
                    route=route,
                    configured=configured,
                    authenticated=authenticated,
                ):
                    with patch.object(
                        backend, "_is_pay_ui_configured",
                        return_value=configured
                    ), patch.object(
                        backend, "_is_pay_session_valid",
                        return_value=authenticated
                    ):
                        response = await self.get(route)

                    self.assertEqual(response.status_code, 200)
                    self.assertIn("no-store", response.headers["cache-control"])
                    self.assertIn("cookie", response.headers["vary"].lower())
                    page = self.check_catalog(response, "landing")

                    self.assertTrue(any(
                        node.get("data-copy-address") == "alice@bip.example"
                        for _, node in page.tags
                    ))

                    self.assertEqual(any(node.get("href") == "/relay" for _, node in page.tags), authenticated)
                    if authenticated:
                        for element in (
                            "landingNavToggle", "landingNavPanel",
                            "landingLogoutBtn", "landingOpenApp",
                            "landingOpenPay",
                        ):
                            self.assertIn(element, page.by_id)

                        self.assertNotIn("landingLoginBtn", page.by_id)
                        self.assertEqual(
                            page.by_id["landingOpenPay"]["href"], "/pay"
                        )
                        self.assertEqual(
                            page.by_id["landingOpenApp"]["href"], "/app"
                        )
                    else:
                        for element in (
                            "landingNavToggle", "landingNavPanel",
                            "landingLogoutBtn", "landingOpenApp",
                            "landingOpenPay",
                        ):
                            self.assertNotIn(element, page.by_id)

                        if configured:
                            self.assertEqual(
                                page.by_id["landingLoginBtn"]["href"],
                                "/pay-login?next=/pay",
                            )
                            self.assertNotIn("landingSetup", page.by_id)
                        else:
                            self.assertEqual(
                                page.by_id["landingSetup"]["href"],
                                "/app?setup=1",
                            )
                            self.assertNotIn("landingLoginBtn", page.by_id)

    async def test_empty_landing_and_missing_alias_use_their_catalogs(self):
        self.config["aliases"].clear()
        landing = await self.get("/")
        self.assertIn('data-i18n="alias.empty"', landing.text)
        for route in ("/alias/missing", "/alias/bad%20name"):
            response = await self.get(route)
            self.assertEqual(response.status_code, 404)
            self.check_catalog(response, "alias")
            self.assertIn('data-i18n="error.not_found"', response.text)

    async def test_compatibility_routes_preserve_wallet_and_qr_values(self):
        response = await self.get("/alias/alice")
        self.assertEqual(response.status_code, 200)
        page = self.check_catalog(response, "alias")
        self.assertIn("User text &lt;em&gt;untranslated&lt;/em&gt;", response.text)
        for element, target in {
            "aliasOpenWalletBtn": "alice@bip.example",
            "aliasLnurlWalletBtn": "alice@ln.example", "aliasOfferWalletBtn": "lno1test",
        }.items():
            self.assertEqual(page.by_id[element]["data-wallet-target"], target)
            self.assertIn("'lightning:'+this.dataset.walletTarget", page.by_id[element]["onclick"])
        for element, value in {"aliasOfferQr": "lno1test", "aliasBip353Qr": "alice@bip.example",
                               "aliasLnurlQr": "LNURL1TEST"}.items():
            self.assertEqual(page.by_id[element]["src"], "/api/qr/" + value)
        self.assertEqual(page.by_id["aliasLnurlQr"]["data-copy-target"], "LNURL1TEST")
        self.assertEqual(page.by_id["aliasSubline"]["data-i18n"], "page.subline")
        self.assertNotIn("aliasBolt11AmountInput", page.by_id)

    async def test_standalone_lnurl_page_has_no_bip353_or_offer_dependency(self):
        self.config["aliases"]["alice"].update(last_offer="", published=False)
        response = await self.get("/alias/alice")
        self.assertEqual(response.status_code, 200)
        page = self.check_catalog(response, "alias")
        self.assertEqual(page.by_id["aliasPrimaryString"], {
            "id": "aliasPrimaryString", "class": "mono copyable",
            "data-i18n-title": "hint.copy", "title": "Tap to copy",
        })
        self.assertEqual(page.by_id["aliasSubline"]["data-i18n"], "page.lnurl_subline")
        self.assertIn("aliasLnurlQr", page.by_id)
        self.assertNotIn("aliasBip353Qr", page.by_id)
        self.assertNotIn("aliasOfferQr", page.by_id)
        landing = await self.get("/")
        self.assertTrue(any(
            node.get("data-copy-address") == "alice@ln.example"
            for _, node in Elements(landing.text).tags
        ))

    async def test_private_page_has_no_fallback_methods_and_localizes_default_values(self):
        self.config["aliases"]["alice"].update(description="", amount_sat=None, last_offer="")
        with patch.object(backend, "privacy_mode_enabled", return_value=True):
            response = await self.get("/alias/alice")
        page = self.check_catalog(response, "alias")
        self.assertEqual(page.by_id["aliasSubline"]["data-i18n"], "page.unavailable_subline")
        self.assertIn('data-i18n="amount.variable"', response.text)
        self.assertIn('data-i18n="payment.default_description"', response.text)
        for element in ("aliasLnurlQr", "aliasOfferQr", "aliasBip353Qr", "aliasGenerateBolt11Btn", "aliasBolt11AmountInput"):
            self.assertNotIn(element, page.by_id)

    async def test_deactivated_phoenix_alias_keeps_offer_and_bip353_without_invoice_endpoints(self):
        backend_id = "phoenixd-alice"
        self.config["aliases"]["alice"]["backend_id"] = backend_id
        self.config["aliases"]["bob"] = {"last_offer": "lno1lnd"}
        self.config["lightning_backend"] = {"active": "lnd-default", "phoenixd": {
            "id": backend_id, "paused": True,
        }}

        response = await self.get("/alias/alice")
        self.assertEqual(response.status_code, 200)
        page = self.check_catalog(response, "alias")
        self.assertEqual(page.by_id["aliasOfferWalletBtn"]["data-wallet-target"], "lno1test")
        self.assertEqual(page.by_id["aliasOpenWalletBtn"]["data-wallet-target"], "alice@bip.example")
        self.assertEqual(page.by_id["aliasSubline"]["data-i18n"], "page.private_subline")
        self.assertNotIn("aliasLnurlQr", page.by_id)
        self.assertNotIn("aliasGenerateBolt11Btn", page.by_id)
        self.assertNotIn("/api/alias/alice/bolt11-fallback", response.text)
        self.assertIn("aliasGenerateBolt11Btn", Elements((await self.get("/alias/bob")).text).by_id)

        discovery_url = "/.well-known/bolt12-pay/alice"
        discovery = (await self.get(discovery_url)).json()
        self.assertEqual([method["type"] for method in discovery["methods"]], ["bolt12_offer"])
        self.assertEqual(discovery["addresses"]["bip353"], "alice@bip.example")
        self.assertIsNone(discovery["qr"]["bolt11_fallback"])
        self.assertEqual((await self.get("/.well-known/lnurlp/alice")).status_code, 404)
        self.assertEqual((await self.get("/api/lnurl/callback/alice?amount=21000")).status_code, 404)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="http://test"
        ) as client:
            fallback = await client.post("/api/alias/alice/bolt11-fallback", json={})
        self.assertEqual(fallback.status_code, 404)

        settings = self.config["lightning_backend"]
        settings["hidden_phoenixd_aliases"] = [backend_id]
        self.assertEqual((await self.get("/alias/alice")).status_code, 404)
        self.assertEqual((await self.get(discovery_url)).status_code, 404)
        landing = (await self.get("/")).text
        self.assertNotIn("/alias/alice", landing)
        self.assertIn("/alias/bob", landing)
        settings["phoenixd"] = None
        self.assertEqual((await self.get("/alias/alice")).status_code, 404)

        settings["phoenixd"] = {"id": backend_id}
        activated = await self.get("/alias/alice")
        self.assertIn("aliasLnurlQr", Elements(activated.text).by_id)
        self.assertIn("aliasGenerateBolt11Btn", Elements(activated.text).by_id)
        self.assertEqual((await self.get("/.well-known/lnurlp/alice")).status_code, 200)

    async def test_invoice_language_switch_preserves_pending_request_and_result(self):
        self.config["aliases"]["alice"]["amount_sat"] = None
        response = await self.get("/alias/alice")
        endpoint = Elements(response.text).by_id["aliasGenerateBolt11Btn"]["data-endpoint"]
        scripts = re.findall(r"<script>(.*?)</script>", response.text, flags=re.S)
        body_script = next(script for script in scripts if "function generateBolt11Fallback" in script)
        wallet_script = next(script for script in scripts if "function payBolt11Invoice" in script)
        fixture = """
const assert = require('node:assert/strict');
const nodes = new Map();
const loadCallbacks = [];
const requests = [], payments = [];
let completeRequest;
const QrDialog = {bindTrigger() {}};
const window = {
  __t: key => 'en:' + key,
  addEventListener(name, cb) { if (name === 'load') loadCallbacks.push(cb); },
  webln: { enable: async () => {}, sendPayment: async invoice => payments.push(invoice) }
};
const document = {querySelector() { return null; }, getElementById(id) {
  if (!nodes.has(id)) nodes.set(id, {dataset: {}, style: {}, focus() {}});
  return nodes.get(id);
}};
const fetch = (path, options) => {
  requests.push([path, options]);
  return new Promise(resolve => completeRequest = resolve);
};
const setTimeout = () => 1, clearTimeout = () => {};
"""
        scenario = """
(async () => {
  loadCallbacks.forEach(cb => cb());
  assert.equal(requests.length, 0);
  const button = nodes.get('aliasGenerateBolt11Btn');
  button.dataset.endpoint = """ + json.dumps(endpoint) + """;
  const amount = document.getElementById('aliasBolt11AmountInput');
  amount.value = '0';
  await button.onclick();
  assert.equal(requests.length, 0);
  assert.equal(nodes.get('aliasToast').dataset.i18n, 'error.amount_required');
  amount.value = '21';
  const pending = button.onclick();
  assert.equal(button.disabled, true);
  assert.equal(button.dataset.i18n, 'invoice.generating');
  assert.equal(requests.length, 1);
  assert.equal(requests[0][0], '/api/alias/alice/bolt11-fallback');
  assert.equal(requests[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(requests[0][1].body), {amount_sat: 21});
  window.__t = key => 'pl:' + key;
  completeRequest({ok: true, text: async () => '{"payment_request":"lnbc1test"}'});
  await pending;
  assert.equal(button.disabled, false);
  assert.equal(button.textContent, 'pl:invoice.generate');
  assert.equal(nodes.get('aliasToast').textContent, 'pl:toast.invoice_created');
  assert.equal(nodes.get('aliasBolt11String').textContent, 'lnbc1test');
  assert.equal(nodes.get('aliasBolt11Qr').src, '/api/qr/lnbc1test');
  assert.equal(payments.length, 0);
  await nodes.get('aliasBolt11WalletBtn').onclick();
  assert.deepEqual(payments, ['lnbc1test']);
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        result = subprocess.run(["node", "-"], input="\n".join((fixture, wallet_script, body_script, scenario)),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
