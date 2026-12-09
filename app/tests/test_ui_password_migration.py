"""Exercise the durable, credential-only CAS without external services."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from backend import config, ui_password


class PasswordMigrationTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(self.path)))
        self.old = config.hash_ui_password("synthetic")
        self.raw = {"ui_password_hash": self.old, "unknown": {"keep": True}}
        self.path.write_text(json.dumps(self.raw))
        self.new = ui_password.create_ui_password_hash("synthetic")

    def test_compare_and_swap_preserves_exact_unrelated_raw_fields(self):
        self.assertTrue(config.migrate_ui_password_hash(self.old, self.new))
        self.assertEqual(json.loads(self.path.read_text()), {**self.raw, "ui_password_hash": self.new})
        self.assertFalse(config.migrate_ui_password_hash(self.old, self.new))

    def test_competing_migrations_only_one_commits(self):
        second = ui_password.create_ui_password_hash("synthetic")
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda value: config.migrate_ui_password_hash(self.old, value),
                                    (self.new, second)))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(json.loads(self.path.read_text())["ui_password_hash"],
                         self.new if results[0] else second)

    def test_reset_wins_and_migration_never_restores_missing_hash(self):
        for raw in ({"ui_password_hash": config.hash_ui_password("reset")}, {}, {"unknown": True}):
            self.path.write_text(json.dumps(raw))
            before = self.path.read_bytes()
            self.assertFalse(config.migrate_ui_password_hash(self.old, self.new))
            self.assertEqual(self.path.read_bytes(), before)
        self.path.unlink()
        self.assertFalse(config.migrate_ui_password_hash(self.old, self.new))
        self.assertFalse(self.path.exists())

    def test_invalid_profiles_are_rejected_without_writing(self):
        before = self.path.read_bytes()
        for expected, replacement in ((self.new, self.new), (self.old, self.old)):
            with self.assertRaises(ValueError):
                config.migrate_ui_password_hash(expected, replacement)
        self.assertEqual(self.path.read_bytes(), before)
