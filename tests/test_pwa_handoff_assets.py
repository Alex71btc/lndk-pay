import json
import re
import struct
import subprocess
import unittest
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
ADMIN = ROOT / "app" / "frontend" / "admin"
PUBLIC = ROOT / "app" / "frontend" / "public"
ANDROID = ROOT / "android-companion" / "app" / "src" / "main"
BACKEND = ROOT / "app" / "backend" / "app.py"


def png_size(path):
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError(f"Not a PNG file: {path}")
    return struct.unpack(">II", data[16:24])


class PwaInstallAssetsTest(unittest.TestCase):
    def test_pay_and_console_use_one_stable_pwa_identity(self):
        pay = json.loads((ADMIN / "pay.webmanifest").read_text())
        console = json.loads((PUBLIC / "public.webmanifest").read_text())
        pay_html = (ADMIN / "index.html").read_text()
        console_html = (PUBLIC / "index.html").read_text()

        self.assertEqual("/pay", pay["id"])
        self.assertEqual(pay["id"], console["id"])
        self.assertEqual(pay["start_url"], console["start_url"])
        self.assertEqual(pay["scope"], console["scope"])
        self.assertEqual("/pay.webmanifest", pay["related_applications"][0]["url"])
        self.assertEqual("/pay", pay["related_applications"][0]["id"])
        self.assertEqual(
            "/pay.webmanifest", console["related_applications"][0]["url"]
        )
        self.assertEqual("/pay", console["related_applications"][0]["id"])
        self.assertIn('<link rel="manifest" href="/pay.webmanifest"', pay_html)
        self.assertIn('<link rel="manifest" href="/pay.webmanifest"', console_html)
        self.assertNotIn('<link rel="manifest" href="/public.webmanifest"', console_html)

    def test_service_worker_has_effective_network_only_fetch_handler(self):
        service_worker = (PUBLIC / "service-worker.js").read_text()

        self.assertIn('self.addEventListener("fetch"', service_worker)
        self.assertIn("event.respondWith(fetch(event.request))", service_worker)
        self.assertIn('const LEGACY_CACHE_PREFIX = "bolt12-pay-"', service_worker)
        self.assertIn("caches.keys()", service_worker)
        self.assertIn("key.startsWith(LEGACY_CACHE_PREFIX)", service_worker)
        self.assertIn("caches.delete(key)", service_worker)

    def test_service_worker_update_deletes_only_legacy_app_caches(self):
        service_worker = (PUBLIC / "service-worker.js").read_text()
        script = """
const assert = require('node:assert/strict');
const vm = require('node:vm');
const listeners = {};
const deleted = [];
let skipped = false;
let claimed = false;
const context = {
  self: {
    addEventListener(name, handler) { listeners[name] = handler; },
    skipWaiting() { skipped = true; },
    clients: { claim: async () => { claimed = true; } },
  },
  caches: {
    keys: async () => ['bolt12-pay-v2', 'another-app-v1'],
    delete: async key => { deleted.push(key); return true; },
  },
  fetch: async request => `network:${request}`,
  Promise,
};
vm.runInNewContext(SOURCE, context);
(async () => {
  listeners.install({});
  assert.equal(skipped, true);
  let activation;
  listeners.activate({waitUntil(promise) { activation = promise; }});
  await activation;
  assert.deepEqual(deleted, ['bolt12-pay-v2']);
  assert.equal(claimed, true);
  for (const request of ['/pay', '/assets/i18n/console.js?v=0.4.6&rev=45', '/assets/nostr-connection.css?rev=2', '/assets/zap-activation.js?rev=15', '/assets/shared-tools.js?rev=27', '/assets/nostr-publication.js?rev=8', '/assets/nostr-connection.js?rev=4', '/assets/notification-signer.js?rev=2',
                         '/assets/shared-tool-cards.css?v=wp69-offer-icons&rev=1',
                         '/assets/i18n/pay.js?v=0.4.6&rev=109', '/assets/wallet.js?v=63']) {
    let response;
    listeners.fetch({request, respondWith(promise) { response = promise; }});
    assert.equal(await response, `network:${request}`);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
""".replace("SOURCE", json.dumps(service_worker), 1)
        result = subprocess.run(
            ["node", "-"],
            input=script,
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_service_worker_registration_and_route_bypass_cache(self):
        controller = (ADMIN / "pwa-install.js").read_text()
        backend = BACKEND.read_text()
        route = backend.split('@app.get("/service-worker.js")', 1)[1].split("@app.get(", 1)[0]
        self.assertIn('"/service-worker.js"', controller)
        self.assertIn('updateViaCache: "none"', controller)
        self.assertIn("await registration.update()", controller)
        self.assertIn('"controllerchange"', controller)
        self.assertIn("reloadWhenUpdatedWorkerTakesControl", controller)
        self.assertIn('file = PUBLIC_DIR / "service-worker.js"', route)
        self.assertIn('resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"', route)

    def test_shared_wallet_assets_use_consistent_cache_revisions(self):
        from html.parser import HTMLParser

        class ScriptSources(HTMLParser):
            def __init__(self):
                super().__init__()
                self.urls = []

            def handle_starttag(self, tag, attrs):
                values = dict(attrs)
                if tag == "script":
                    src = values.get("src")
                    if src:
                        self.urls.append(src)
                elif tag == "link" and values.get("rel") == "stylesheet":
                    href = values.get("href")
                    if href:
                        self.urls.append(href)

        required = {
            "/assets/shared-tools.js": {ADMIN / "index.html", PUBLIC / "index.html"},
            "/assets/nostr-publication.js": {PUBLIC / "index.html", ADMIN / "index.html"},
            "/assets/notification-signer.js": {PUBLIC / "index.html", ADMIN / "index.html"},
            "/assets/nostr-connection.js": {PUBLIC / "index.html", ADMIN / "index.html"},
            "/assets/nostr-connection.css": {PUBLIC / "index.html", ADMIN / "index.html"},
            "/assets/i18n/console.js": {PUBLIC / "index.html"},
            "/assets/zap-activation.js": {PUBLIC / "index.html"},
            "/assets/shared-tool-cards.css": {ADMIN / "index.html", PUBLIC / "index.html"},
            "/assets/i18n/pay.js": {ADMIN / "index.html", PUBLIC / "index.html", ADMIN / "relay.html"},
        }
        references = {asset: {} for asset in required}
        for page in (ROOT / "app" / "frontend").rglob("*.html"):
            parser = ScriptSources()
            parser.feed(page.read_text(encoding="utf-8"))
            for url in parser.urls:
                asset = urlsplit(url).path
                if asset in references:
                    self.assertNotIn(page, references[asset], f"Duplicate {asset} in {page}")
                    references[asset][page] = url

        for asset, pages in required.items():
            with self.subTest(asset=asset):
                self.assertTrue(pages <= references[asset].keys())
                urls = set(references[asset].values())
                self.assertEqual(len(urls), 1, str(references[asset]))
                url = urls.pop()
                self.assertTrue(url.startswith(asset + "?"), url)
                query = parse_qs(urlsplit(url).query, keep_blank_values=True)
                self.assertEqual(len(query.get("rev", [])), 1, url)
                self.assertRegex(query["rev"][0], r"^[1-9][0-9]*$")
                if asset == "/assets/i18n/pay.js":
                    self.assertEqual(len(query.get("v", [])), 1, url)
                    self.assertTrue(query["v"][0], url)
                # Regression: never reuse the known stale cache keys from
                # WP1f.2f. Same-version future edits still require a bump.
                self.assertNotIn(url, (
                    "/assets/shared-tools.js?rev=16",
                    "/assets/i18n/pay.js?v=0.4.5&rev=91",
                    "/assets/shared-tools.js?rev=17",
                    "/assets/shared-tools.js?rev=18",
                    "/assets/i18n/pay.js?v=0.4.5&rev=92",
                ))

    def test_javascript_assets_are_versioned_with_the_app_release(self):
        version = (ROOT / "app" / "VERSION").read_text().strip()
        pay_html = (ADMIN / "index.html").read_text()
        login_html = (ADMIN / "pay-login.html").read_text()
        console_html = (PUBLIC / "index.html").read_text()
        backend = BACKEND.read_text()

        for source in (pay_html, login_html, console_html):
            for asset in re.findall(r'src="(/[^"]+\.js\?v=[^"]+)"', source):
                if asset.startswith(("/assets/i18n/", "/pwa-install.js")):
                    query = parse_qs(urlsplit(unescape(asset)).query)
                    self.assertEqual(query.get('v'), [version], asset)
                    if 'rev' in query:
                        self.assertRegex(query['rev'][0], r'^[0-9]+$', asset)

        self.assertIn(f'/assets/i18n/runtime.js?v={version}', pay_html)
        self.assertIn(f'/assets/i18n/pay.js?v={version}', pay_html)
        self.assertIn(f'/pwa-install.js?v={version}', pay_html)
        self.assertIn('runtime.js?v={escape(APP_VERSION)}', backend)
        self.assertIn('alias.js?v={escape(APP_VERSION)}', backend)
        self.assertIn('landing.js?v={escape(APP_VERSION)}', backend)
        self.assertNotRegex(
            "\n".join((pay_html, login_html, console_html, backend)),
            r'src="/(?:assets/i18n/[^"?]+|pwa-install)\.js"',
        )

    def test_manifests_reference_icons_with_truthful_installable_sizes(self):
        for manifest_path in (
            ADMIN / "pay.webmanifest",
            PUBLIC / "public.webmanifest",
        ):
            manifest = json.loads(manifest_path.read_text())
            icons = manifest["icons"]
            icon_192 = next(
                icon
                for icon in icons
                if icon["sizes"] == "192x192"
                and "any" in icon["purpose"].split()
            )
            icon_512 = next(
                icon
                for icon in icons
                if icon["sizes"] == "512x512"
                and "any" in icon["purpose"].split()
            )
            maskable_512 = next(
                icon
                for icon in icons
                if icon["sizes"] == "512x512"
                and "maskable" in icon["purpose"].split()
            )

            self.assertEqual("/assets/icon-192.png", icon_192["src"])
            self.assertEqual(
                (192, 192), png_size(ROOT / "app" / icon_192["src"].lstrip("/"))
            )
            self.assertEqual("/assets/icon-512.png", icon_512["src"])
            self.assertEqual(
                (512, 512), png_size(ROOT / "app" / icon_512["src"].lstrip("/"))
            )
            self.assertEqual("/assets/icon-maskable.png", maskable_512["src"])
            self.assertEqual(
                (512, 512),
                png_size(ROOT / "app" / maskable_512["src"].lstrip("/")),
            )

    def test_both_install_buttons_use_the_shared_state_controller(self):
        pay_html = (ADMIN / "index.html").read_text()
        console_html = (PUBLIC / "index.html").read_text()
        controller = (ADMIN / "pwa-install.js").read_text()
        version = (ROOT / "app" / "VERSION").read_text().strip()

        self.assertIn('id="installBtn" type="button" hidden', pay_html)
        self.assertIn(f'src="/pwa-install.js?v={version}"', pay_html)
        self.assertIn(f'src="/pwa-install.js?v={version}"', console_html)
        self.assertIn('navigator.serviceWorker.register(', controller)
        self.assertIn("await registration.update()", controller)
        self.assertIn('"controllerchange"', controller)
        self.assertIn("reloadWhenUpdatedWorkerTakesControl", controller)
        self.assertIn("if (!window.isSecureContext)", controller)
        self.assertIn('setButtonState("insecure")', controller)
        self.assertIn('window.addEventListener("beforeinstallprompt"', controller)
        self.assertIn('window.addEventListener("appinstalled"', controller)
        self.assertIn("navigator.getInstalledRelatedApps", controller)
        self.assertIn('(display-mode: standalone)', controller)

    def test_install_help_explains_firefox_linux_limit(self):
        for scope, key in (("pay", "nav.install_manual"), ("console", "console.install_manual")):
            with self.subTest(scope=scope):
                catalogs = ROOT / "app" / "i18n" / scope
                german = json.loads((catalogs / "de.json").read_text())
                self.assertIn("Firefox unter Linux", german[key])
                for lang in ("en", "es", "fr", "pl"):
                    help_text = json.loads((catalogs / f"{lang}.json").read_text())[key]
                    self.assertIn("Firefox", help_text)
                    self.assertIn("Linux", help_text)

    def test_android_companion_download_is_android_only(self):
        pay_html = (ADMIN / "index.html").read_text()
        controller = (ADMIN / "pwa-install.js").read_text()
        backend = BACKEND.read_text()
        apk = ADMIN / "downloads" / "bolt12-pay-companion.apk"

        self.assertIn('id="androidCompanionBtn"', pay_html)
        self.assertIn('data-android-apk="/bolt12-pay-companion.apk"', pay_html)
        self.assertIn("function isAndroid()", controller)
        self.assertIn("button.hidden = !isAndroid()", controller)
        self.assertIn("window.location.assign(ANDROID_APK_PATH)", controller)
        self.assertIn("function isIos()", controller)
        self.assertIn('@app.get("/bolt12-pay-companion.apk")', backend)
        self.assertIn("application/vnd.android.package-archive", backend)
        self.assertTrue(apk.exists())
        self.assertTrue(apk.read_bytes().startswith(b"PK"))


class PaymentIntentHandoffTest(unittest.TestCase):
    def test_handoff_uses_fragment_and_session_storage_only(self):
        bridge = (ADMIN / "pay-intent.html").read_text()
        pay_html = (ADMIN / "index.html").read_text()

        self.assertIn("window.location.hash", bridge)
        self.assertIn("function isLightningAddress(value)", bridge)
        self.assertIn("sessionStorage.setItem(STORAGE_KEY, target)", bridge)
        self.assertIn('window.location.replace("/pay")', bridge)
        self.assertNotIn("/api/pay-", bridge)
        self.assertNotIn("fetch(", bridge)

        self.assertIn("consumeIncomingLightningIntent();", pay_html)
        self.assertIn('kind !== "ambiguous_address"', pay_html)
        self.assertIn('window.__t("intent.review")', pay_html)


class AndroidCompanionAssetsTest(unittest.TestCase):
    def test_manifest_handles_lightning_and_amethyst_bip321_with_brand_icon(self):
        manifest = (ANDROID / "AndroidManifest.xml").read_text()

        self.assertIn('android:scheme="lightning"', manifest)
        self.assertIn('android:scheme="bitcoin"', manifest)
        self.assertIn('android:icon="@mipmap/ic_app_info"', manifest)
        self.assertIn('android:name=".PaymentLinkReceiver"', manifest)
        self.assertIn('android:icon="@mipmap/ic_payment_handler"', manifest)
        self.assertTrue(
            (ANDROID / "res" / "drawable-nodpi" / "bolt12_pay_logo.png").exists()
        )
        self.assertTrue(
            (ANDROID / "res" / "mipmap-nodpi" / "ic_payment_handler.png").exists()
        )
        self.assertTrue(
            (ANDROID / "res" / "mipmap-nodpi" / "ic_app_info.png").exists()
        )
        self.assertTrue(
            (ANDROID / "res" / "mipmap-anydpi-v26" / "ic_launcher.xml").exists()
        )
        foreground = (
            ANDROID / "res" / "drawable" / "ic_launcher_foreground.xml"
        ).read_text()
        self.assertIn('android:width="58dp"', foreground)
        self.assertIn('@drawable/bolt12_pay_logo', foreground)

    def test_server_origin_is_stored_redundantly_and_synchronously(self):
        settings = (
            ANDROID
            / "java"
            / "com"
            / "bolt12pay"
            / "companion"
            / "ServerSettings.java"
        ).read_text()

        self.assertIn("AtomicFile", settings)
        self.assertIn(".commit()", settings)
        self.assertIn("server-url-v1", settings)


if __name__ == "__main__":
    unittest.main()
