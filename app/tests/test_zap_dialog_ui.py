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
