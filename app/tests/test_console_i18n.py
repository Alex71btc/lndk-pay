"""Exercise the shipped Console scripts, including language switches while editing."""

import json
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path


APP = Path(__file__).resolve().parents[1]


class ConsolePage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.scripts = []
        self.script = None
        self.form = None
        self.form_owners = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.form = attrs.get("id")
        if tag == "input" and attrs.get("id"):
            self.form_owners[attrs["id"]] = self.form
        if tag == "script":
            if attrs.get("src"):
                self.scripts.append({"src": attrs["src"]})
            else:
                self.script = []
        else:
            self.tags.append(attrs)

    def handle_data(self, data):
        if self.script is not None:
            self.script.append(data)

    def handle_endtag(self, name):
        if name == "form":
            self.form = None
        if name == "script" and self.script is not None:
            self.scripts.append({"code": "".join(self.script)})
            self.script = None


class ConsoleI18nTests(unittest.TestCase):
    def test_non_login_inputs_are_separate_from_password_and_key_forms(self):
        from backend.app import _insert_manager_tools
        for html in (_insert_manager_tools((APP / "frontend/public/index.html").read_text(), authenticated=True),
                     (APP / "frontend/admin/index.html").read_text()):
            page = ConsolePage()
            page.feed(html)
            tags = {attrs["id"]: attrs for attrs in page.tags if "id" in attrs}
            for name in ("identityAliasInput", "identityPubkeyInput", "identityRelaysInput"):
                self.assertIsNone(page.form_owners[name])
                self.assertEqual(tags[name]["autocomplete"], "off")
            self.assertEqual(page.form_owners["nostrNotifyNsecInput"], "nostrNotifyCredential")
            self.assertEqual(page.form_owners["nwcUnlockPassword"], "nwcUnlockCredential")
            self.assertEqual(tags["nostrNotifyNsecInput"]["type"], "text")
            self.assertIn("-webkit-text-security:disc", tags["nostrNotifyNsecInput"]["style"])
        login = ConsolePage()
        login.feed((APP / "frontend/admin/pay-login.html").read_text())
        password = next(attrs for attrs in login.tags if attrs.get("id") == "password")
        self.assertEqual(login.form_owners["password"], "loginForm")
        self.assertEqual(password["autocomplete"], "current-password")
        self.assertEqual(password["type"], "password")

    def test_manager_layout_preserves_links_and_groups_tools(self):
        from backend.app import _insert_manager_tools
        manager = (APP / "frontend/public/index.html").read_text()
        pay = (APP / "frontend/admin/index.html").read_text()
        receive = (APP / "assets/wallet.js").read_text()
        manager = _insert_manager_tools(manager, authenticated=True)
        page = ConsolePage()
        page.feed(manager)
        tags = {attrs["id"]: attrs for attrs in page.tags if "id" in attrs}
        self.assertLess(manager.index('id="aliasManagerTitle"'), manager.index('id="managerStandardTitle"'))
        self.assertLess(manager.index('id="managerStandardTitle"'), manager.index('id="managerToolsTitle"'))
        order = ("walletTools", "managerNostr", "android-notifications", "zapNotificationsSection",
                 "nwcWalletSection", "cloudflareAliasSection")
        positions = [manager.index(f'id="{identifier}"') for identifier in order]
        self.assertEqual(positions, sorted(positions))
        heading = manager.index('id="managerToolsTitle"')
        address_details = ("managerStandardReceive", "managerDns", "managerAdvanced")
        manager_card = manager.split('<div class="managerAddressDetails">', 1)[1].split("</section>", 1)[0]
        detail_positions = [manager_card.index(f'id="{identifier}"') for identifier in address_details]
        self.assertEqual(detail_positions, sorted(detail_positions))
        self.assertLess(manager.index('id="aliasList"'), manager.index('<div class="managerAddressDetails">'))
        self.assertLess(manager.index('id="managerAdvanced"'), heading)
        for group in address_details:
            self.assertEqual(tags[group]["class"], "managerAddressDetail")
        for group in (*order, *address_details):
            self.assertNotIn("open", tags[group])
        self.assertNotIn("standardReceiveCard", manager)
        for obsolete in ("managerOffers", "offerBox", "createOfferBtn", "managerConnectionsTitle"):
            self.assertNotIn(obsolete, tags)
        for panel in ("historyCreateOfferForm", "historyDecodeOfferForm"):
            self.assertIn("hidden", tags[panel])
            self.assertEqual(manager.count(f'id="{panel}"'), 1)
            self.assertEqual(pay.count(f'id="{panel}"'), 1)
            self.assertIn(f'aria-expanded="false" aria-controls="{panel}"', manager)
        self.assertIn('href="#managerToolsTitle"', manager)
        self.assertIn('href="#walletToolsTitle"', pay)
        self.assertIn('id="loadIdentityBtn"', manager)
        for group in order:
            self.assertIn("data-i18n-scope", tags[group])
            self.assertEqual(tags[group]["class"], "section sharedTool")
        self.assertNotIn('id="txHistorySection"', manager)
        self.assertNotIn('id="liquiditySection"', manager)
        self.assertIn('Wallet Manager</title>', pay)
        self.assertIn('data-i18n="btn.pay">Pay</span>', pay)
        self.assertIn('id="setupPrivacyForm"', manager[:manager.index('id="managerStandardTitle"')])
        self.assertNotIn('id="managerPrivacyForm"', manager)
        self.assertIn('role="switch" name="payment_page_enabled"', manager)
        self.assertIn("view === 'identity' ? 'nostrIdentitySection'", pay)
        self.assertIn('id="nostrIdentitySection"', pay)
        for panel, next_panel in (("receiveStandardPanel", "receiveLnurlPanel"), ("receiveLnurlPanel", "receiveOfferQrZoom")):
            markup = receive[receive.index('id="' + panel + '"'):receive.index('id="' + next_panel + '"')]
            self.assertEqual(markup.count('href="/app#aliasManagerTitle"'), 1)

    def test_navigation_labels_match_the_manager_in_all_five_languages(self):
        for language in ("en", "de", "es", "fr", "pl"):
            with self.subTest(language=language):
                catalogs = {scope: json.loads((APP / "i18n" / scope / f"{language}.json").read_text())
                            for scope in ("console", "landing", "pay")}
                title = catalogs["console"]["console.title"]
                self.assertEqual(catalogs["console"]["alias.title"], title)
                for catalog in catalogs.values():
                    self.assertEqual(catalog["nav.console"], title)
                self.assertTrue(catalogs["pay"]["receive.manage_aliases"])
                self.assertIn("Nostr", catalogs["console"]["console.subtitle"])
        self.assertEqual(
            json.loads((APP / "i18n/console/en.json").read_text())["console.subtitle"],
            "Create and manage your own Lightning addresses, BOLT12 offers and Nostr identities.",
        )

    def test_receive_card_and_navigation_share_the_revised_manager_assets(self):
        manager = (APP / "frontend/public/index.html").read_text()
        wallet = (APP / "frontend/admin/index.html").read_text()
        shortcuts = (APP / "assets/wallet.js").read_text()
        landing = (APP / "backend/app.py").read_text()
        icon = '/assets/icons/lightning-address.svg?rev=2'
        self.assertIn(f'class="managerTitleIcon" src="{icon}"', manager)
        for source in (manager, wallet, shortcuts, landing):
            self.assertIn(icon, source)
            self.assertNotIn('/assets/icons/lightning-address.svg"', source)
        card = manager.split('<details class="managerAddressDetail" id="managerStandardReceive">', 1)[1].split('</details>', 1)[0]
        self.assertLess(card.index('id="managerStandardTitle"'), card.index('id="qrBox"'))
        self.assertLess(card.index('id="qrBox"'), card.index('id="addressBox"'))
        self.assertLess(card.index('id="fallbackAddressBox"'), card.index('id="walletOpenBtn"'))
        self.assertIn('width="132" height="132"', card)
        self.assertNotIn('address-color', manager)
        for language in ("en", "de", "es", "fr", "pl"):
            catalog = json.loads((APP / "i18n/console" / f"{language}.json").read_text())
            for key in ("manager.standard_addresses", "manager.dns", "manager.advanced"):
                self.assertTrue(catalog[key].strip(), f"{language}/{key}")
            self.assertEqual(catalog["manager.standard_bip353"], "BIP353")
            self.assertEqual(catalog["manager.standard_lnurl"], "LNURL")
            self.assertIn("(WebLN)", catalog["manager.open_wallet"])

    def test_switch_preserves_setup_editing_qr_and_pending_requests(self):
        page = ConsolePage()
        page.feed((APP / "frontend/public/index.html").read_text())
        scripts = []
        for script in page.scripts:
            if "code" in script:
                scripts.append(script["code"])
            elif script["src"].startswith(("/assets/i18n/", "/assets/qr-dialog.js", "/assets/cloudflare-zone-rules.js", "/assets/setup-", "/assets/nostr-connection.js", "/assets/nostr-publication.js", "/assets/zap-activation.js", "/assets/relay-diagnostics.js")):
                source = script["src"].split("?", 1)[0]
                scripts.append((APP / source.lstrip("/")).read_text())
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("console_language_switch.cjs"))],
            input=json.dumps({"tags": page.tags, "scripts": scripts}),
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
