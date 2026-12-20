"""Run the Nostr dialog dismissal and busy-state controller regression."""
import subprocess
import unittest
from pathlib import Path


class ZapDialogUiTests(unittest.TestCase):
    def test_dismissal_preserves_explicit_save(self):
        result = subprocess.run(
            ["node", str(Path(__file__).with_name("zap_dialog_dismiss.cjs"))],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_confirmation_is_separate_and_height_bounded(self):
        html = (Path(__file__).resolve().parents[1] / "frontend/public/index.html").read_text()
        dialog = html.split('<dialog id="zapActivationDialog"', 1)[1].split("</dialog>", 1)[0]
        settings, confirmation = dialog.split('<div id="zapActivationRemoveConfirm"', 1)
        self.assertIn('id="zapActivationSettings"', settings)
        self.assertIn('id="zapActivationRelayInput"', settings)
        self.assertIn('id="zapActivationRemove"', settings)
        self.assertNotIn('id="zapActivationRemoveApply"', settings)
        self.assertIn('hidden aria-labelledby="zapActivationRemoveTitle"', confirmation)
        self.assertIn('id="zapActivationRemoveAddress"', confirmation)
        self.assertIn('id="zapActivationRemoveImpact" hidden', confirmation)
        self.assertIn('id="zapActivationRemoveReferences"', confirmation)
        self.assertIn('id="zapActivationRemoveCancel"', confirmation)
        self.assertIn('data-i18n="zap.activation.remove" hidden disabled', confirmation)
        self.assertNotIn('id="zapActivationRelayInput"', confirmation)
        style = html.split("#zapActivationDialog {", 1)[1].split("}", 1)[0]
        self.assertIn("max-height: calc(100dvh - 28px)", style)
        self.assertIn("overflow-y: auto", style)
        self.assertIn("overflow-wrap: anywhere", style)
