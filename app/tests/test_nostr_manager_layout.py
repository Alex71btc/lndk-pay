"""Check the real shared-section insertion without invoking a signer."""
import unittest
from pathlib import Path

from backend import app

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"


class NostrManagerLayoutTests(unittest.TestCase):
    def test_manager_sections(self):
        public = (FRONTEND / "public/index.html").read_text()
        self.assertNotIn("data-nostr-context", app._insert_manager_tools(public, authenticated=False))
        for page, toggle in (
            ((FRONTEND / "admin/index.html").read_text(), "headerNavToggle"),
            (app._insert_manager_tools(public, authenticated=True), "consoleNavToggle"),
        ):
            with self.subTest(toggle=toggle):
                self.assertEqual(page.count('id="nostrConnectOpen"'), 1)
                self.assertEqual(page.count('class="ncHeaderActions"'), 1)
                self.assertLess(page.index('id="nostrConnectOpen"'), page.index(f'id="{toggle}"'))
                self.assertEqual(page.count("data-nostr-context"), 1)
                self.assertLess(page.index("data-nostr-context"), page.index('id="identityPubkeyInput"'))
                zap = page.split('id="zapNotificationsSection"', 1)[1].split('</details>', 1)[0]
                self.assertNotIn("data-nostr-context", zap)
                self.assertNotIn("dm_signer.scope", zap)
                for control in ("dmSignerMode", "dmSignerStart", "dmSignerQr", "dmSignerBunker",
                                "dmSignerApply", "dmSignerDisconnect", "dmSignerTest", "removeNostrNotifyKeyBtn"):
                    self.assertIn(f'id="{control}"', zap)
