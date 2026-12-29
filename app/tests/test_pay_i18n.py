"""Exercise the real /pay language-change handlers without a server or wallet."""

import json
import re
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path


APP = Path(__file__).resolve().parents[1]


class PageScripts(HTMLParser):
    def __init__(self, assets):
        super().__init__()
        self.assets = assets
        self.tags = []
        self.scripts = []
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or "" for k, v in attrs}
        if tag == "script":
            source = attrs.get("src", "")
            self.in_script = not source
            if source.startswith(("/assets/i18n/", "/assets/qr-dialog.js", "/assets/shared-offer-tools.js", "/assets/nostr-connection.js")):
                asset_path = source.split("?", 1)[0].removeprefix("/assets/")
                self.scripts.append((self.assets / asset_path).read_text(encoding="utf-8"))
        else:
            self.tags.append(attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts.append(data)


class PayLanguageChangeTests(unittest.TestCase):
    def test_history_names_are_consistent_across_both_managers_and_five_languages(self):
        names = {
            'en': ('Lightning History', 'On-chain History'),
            'de': ('Lightning-Verlauf', 'On-Chain-Verlauf'),
            'fr': ('Historique Lightning', 'Historique on-chain'),
            'es': ('Historial de Lightning', 'Historial on-chain'),
            'pl': ('Historia Lightning', 'Historia on-chain'),
        }
        obsolete = re.compile(r'\bactivit(?:y|ies|é|és|e|es)\b|\bactividad(?:es)?\b|aktivität|aktywno', re.I)
        for lang,(lightning,onchain) in names.items():
            pay=json.loads((APP/f'i18n/pay/{lang}.json').read_text())
            console=json.loads((APP/f'i18n/console/{lang}.json').read_text())
            self.assertEqual(pay['title.lightning_activity'],lightning)
            self.assertEqual(pay['wallet.activity'],onchain)
            for key in ('backend.open_activity','backend.lnd_reconcile_changed','backend.lnd_error_payments',
                        'backend.lnurl_done','toast.open_payment_activity','toast.open_payment_activity_amount',
                        'notice.onchain.private'):
                self.assertEqual(pay[key],console[key],(lang,key))
            for scope,catalog in (('pay',pay),('console',console)):
                for key,value in catalog.items():
                    self.assertNotRegex(value,obsolete,(scope,lang,key))
            self.assertIn('{amount}',pay['toast.open_payment_activity_amount'])

    def test_switching_language_preserves_inputs_offer_and_request_count(self):
        parser = PageScripts(APP / "assets")
        parser.feed((APP / "frontend/admin/index.html").read_text(encoding="utf-8"))
        runner = Path(__file__).with_name("pay_language_switch.cjs")
        completed = subprocess.run(
            ["node", str(runner)], input=json.dumps({"tags": parser.tags, "scripts": parser.scripts}),
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
