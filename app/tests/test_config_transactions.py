"""Configuration commits use only synthetic data and a temporary directory."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from backend import config


class ConfigTransactionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(self.path)))
        config.initialize_ui_password("synthetic-original")
        self.original = config.load_config()
        self.replacement = config.hash_ui_password("synthetic-reset")

    def reset(self):
        cfg = config.load_config()
        cfg["ui_password_hash"] = self.replacement
        config.save_config(cfg)
        return cfg

    def test_setup_snapshot_rejects_later_reset(self):
        edited = {**self.original, "ui_password_hash": config.hash_ui_password("synthetic-stale")}
        self.reset()
        before = self.path.read_bytes()
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(edited, expected_config=self.original)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.path.read_bytes(), before)

    def test_two_password_changes_cannot_commit_against_same_snapshot(self):
        first = {**self.original, "ui_password_hash": self.replacement}
        second = {**self.original, "ui_password_hash": config.hash_ui_password("synthetic-second")}
        config.save_runtime_config(first, expected_config=self.original)
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(second, expected_config=self.original)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(config.load_config()["ui_password_hash"], self.replacement)

    def test_unrelated_runtime_save_does_not_restore_stale_hash(self):
        self.reset()
        config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps={"fixture": {}}) or True)
        config.save_runtime_config(self.original)
        current = config.load_config()
        self.assertEqual(current["ui_password_hash"], self.replacement)
        self.assertEqual(current["pending_zaps"], {"fixture": {}})

    def test_setup_preserves_unrelated_changes(self):
        edited = {**self.original, "allow_unsigned_bip353": True}
        config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps={"fixture": {}}) or True)
        config.save_runtime_config(edited, expected_config=self.original)
        current = config.load_config()
        self.assertTrue(current["allow_unsigned_bip353"])
        self.assertEqual(current["pending_zaps"], {"fixture": {}})
        self.assertEqual(current["ui_password_hash"], self.original["ui_password_hash"])

    def test_setup_rejects_concurrent_changes_to_receiving_dependencies(self):
        for key, value in (("aliases", {"fixture": {"backend_id": "lnd-default"}}),
                           ("allow_unsigned_bip353", True),
                           ("lightning_backend", {"active": None})):
            with self.subTest(key=key):
                config.save_config(self.original)
                config.save_runtime_config({**self.original, key: value})
                edited = {**self.original, "allow_unsigned_bip353": True}
                with self.assertRaises(HTTPException) as error:
                    config.save_runtime_config(edited, expected_config=self.original)
                self.assertEqual(error.exception.status_code, 409)
                self.assertEqual(config.load_config()[key], value if key != "lightning_backend" else {"active": None, "phoenixd": None})

    def test_initialization_does_not_replace_password(self):
        self.reset()
        before = self.path.read_bytes()
        config.initialize_ui_password("synthetic-other-initial")
        self.assertEqual(self.path.read_bytes(), before)

    def test_pre_replace_io_error_preserves_old_config_and_releases_lock(self):
        before = self.path.read_bytes()
        with patch.object(config.os, "replace", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                config.save_runtime_config({**self.original, "allow_unsigned_bip353": True},
                                           expected_config=self.original)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.root.glob(".config-*")), [])
        self.reset()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / ".config.json.lock").stat().st_mode & 0o777, 0o600)

    def test_cross_process_lock_blocks_write_and_rechecks_snapshot_after_reset(self):
        env = {**os.environ, "APP_CONFIG_PATH": str(self.path),
               "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        script = '''
import sys
from backend import config
with config.config_write_transaction():
    latest = config.load_config()
    latest["ui_password_hash"] = config.hash_ui_password("synthetic-reset")
    print("locked", flush=True)
    sys.stdin.readline()
    config._write_config(latest)
'''
        process = subprocess.Popen([sys.executable, "-c", script], env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), "locked")
            edited = {**self.original, "ui_password_hash": config.hash_ui_password("synthetic-stale")}
            with self.assertRaises(HTTPException) as busy:
                config.save_runtime_config(edited, expected_config=self.original)
            self.assertEqual(busy.exception.status_code, 503)
            _, errors = process.communicate("commit\n", timeout=10)
            self.assertEqual(process.returncode, 0, errors)
            with self.assertRaises(HTTPException) as stale:
                config.save_runtime_config(edited, expected_config=self.original)
            self.assertEqual(stale.exception.status_code, 409)
            self.assertEqual(config.load_config()["ui_password_hash"], self.replacement)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=10)

    def test_raw_mutation_preserves_latest_password_and_unknown_fields(self):
        raw = {"ui_password_hash": self.replacement, "custom": {"keep": True}}
        self.path.write_text(json.dumps(raw))
        def migrate(cfg, existed):
            self.assertTrue(existed)
            cfg["nostr"] = {"zap_poll_interval": 1}
            return True
        self.assertTrue(config.update_raw_config(self.path, migrate))
        self.assertEqual(json.loads(self.path.read_text()),
                         {**raw, "nostr": {"zap_poll_interval": 1}})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        before = self.path.read_bytes()
        self.assertFalse(config.update_raw_config(self.path, lambda cfg, existed: False))
        self.assertEqual(self.path.read_bytes(), before)

    def test_raw_mutation_never_replaces_invalid_json(self):
        for malformed in (b'{broken', b'[]', b'null'):
            with self.subTest(malformed=malformed):
                self.path.write_bytes(malformed)
                with self.assertRaises(ValueError):
                    config.update_raw_config(self.path, lambda cfg, existed: True)
                self.assertEqual(self.path.read_bytes(), malformed)

    def test_raw_mutation_uses_shared_lock(self):
        import fcntl
        lock = self.root / '.config.json.lock'
        before = self.path.read_bytes()
        with lock.open('rb') as external:
            fcntl.flock(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(HTTPException) as busy:
                config.update_raw_config(self.path, lambda cfg, existed: True)
            self.assertEqual(busy.exception.status_code, 503)
            self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(config.update_raw_config(self.path, lambda cfg, existed: True))

    def test_raw_mutation_failed_replace_keeps_old_config(self):
        before = self.path.read_bytes()
        with patch.object(config.os, 'replace', side_effect=OSError('synthetic failure')):
            with self.assertRaises(OSError):
                config.update_raw_config(self.path, lambda cfg, existed: True)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.root.glob('.config-*')), [])

    def test_runtime_field_mutation_preserves_reset_and_other_fields(self):
        self.reset()
        config.update_raw_config(self.path, lambda cfg, _: cfg.update(custom={"keep": True}) or True)
        self.assertTrue(config.mutate_runtime_config(lambda cfg: cfg.update(identity_map={"alice": {}}) or True))
        current = config.load_config()
        self.assertEqual(current["ui_password_hash"], self.replacement)
        self.assertEqual(current["custom"], {"keep": True})
        self.assertEqual(current["identity_map"], {"alice": {}})

    def test_runtime_field_mutation_cannot_change_protected_fields(self):
        before = self.path.read_bytes()
        for change in (lambda cfg: cfg.update(ui_password_hash=self.replacement),
                       lambda cfg: cfg["lightning_backend"].update(active=None),
                       lambda cfg: cfg.pop("ui_password_hash")):
            with self.assertRaises(ValueError):
                config.mutate_runtime_config(lambda cfg: (change(cfg), True)[1])
            self.assertEqual(self.path.read_bytes(), before)

    def test_runtime_field_mutation_refuses_invalid_json_and_noop_is_not_written(self):
        before = self.path.read_bytes()
        self.assertFalse(config.mutate_runtime_config(lambda cfg: False))
        self.assertEqual(self.path.read_bytes(), before)
        for malformed in (b'{broken', b'[]', b'null'):
            self.path.write_bytes(malformed)
            with self.assertRaises(ValueError):
                config.mutate_runtime_config(lambda cfg: True)
            self.assertEqual(self.path.read_bytes(), malformed)

    def test_generic_runtime_save_does_not_restore_or_drop_dedicated_fields(self):
        snapshot = {**self.original, "nostr_notify_nsec": "synthetic-legacy",
                    "pending_zaps": {"deleted": {}}, "identity_map": {"old": {}}}
        config.save_config(snapshot)
        def mutate(cfg):
            cfg.pop("nostr_notify_nsec")
            cfg["pending_zaps"] = {"new": {}}
            cfg["identity_map"] = {"new": {}}
            return True
        config.mutate_runtime_config(mutate)
        config.save_runtime_config({**snapshot, "custom": True})
        current = config.load_config()
        self.assertNotIn("nostr_notify_nsec", current)
        self.assertEqual(current["pending_zaps"], {"new": {}})
        self.assertEqual(current["identity_map"], {"new": {}})
        self.assertTrue(current["custom"])

    def test_receiving_snapshot_preserves_new_zaps_identity_and_unrelated_settings(self):
        desired = copy.deepcopy(self.original)
        desired['aliases'] = {'tip': {'backend_id': 'lnd-default'}}
        config.mutate_runtime_config(lambda cfg: cfg.update(
            pending_zaps={'new': {}}, identity_map={'new': {}}, custom={'keep': True}) or True)
        config.save_runtime_config(desired, expected_config=self.original)
        saved = config.load_config()
        for key in ('pending_zaps', 'identity_map', 'custom'):
            self.assertTrue(saved[key])
        self.assertEqual(saved['aliases'], desired['aliases'])
        self.assertEqual(saved['ui_password_hash'], self.original['ui_password_hash'])

    def test_stale_receiving_publication_cannot_restore_deleted_alias(self):
        snapshot = {**self.original, 'aliases': {'tip': {'backend_id': 'lnd-default'}}}
        config.save_config(snapshot)
        snapshot = config.load_config()
        desired = copy.deepcopy(snapshot)
        desired['aliases']['tip']['last_offer'] = 'lno1fixture'
        config.mutate_runtime_config(lambda cfg: cfg.update(aliases={}, retired_payment_aliases=['tip']) or True)
        before = self.path.read_bytes()
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(desired, expected_config=snapshot)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.path.read_bytes(), before)

    def test_receiving_snapshot_checks_privacy_ownership_dns_and_credentials(self):
        for key, value in (
            ('retired_payment_aliases', ['tip']),
            ('public_standard_offer', {'offer': 'lno1replacement'}),
            ('payment_mode', 'privacy'),
            ('address_privacy', {'public_listing': True}),
            ('cloudflare', {'zone_id': 'new-zone'}),
            ('lightning_backend', {'active': None}),
            ('ui_password_hash', self.replacement),
        ):
            with self.subTest(key=key):
                config.save_config(copy.deepcopy(self.original))
                baseline = config.load_config()
                changed = copy.deepcopy(baseline)
                changed[key] = value
                config.save_config(changed)
                desired = copy.deepcopy(baseline)
                desired['aliases']['tip'] = {'backend_id': 'lnd-default'}
                before = self.path.read_bytes()
                with self.assertRaises(HTTPException) as error:
                    config.save_runtime_config(desired, expected_config=baseline)
                self.assertEqual(error.exception.status_code, 409)
                self.assertEqual(self.path.read_bytes(), before)

    def test_parallel_alias_edit_conflicts_without_losing_first_commit(self):
        first = copy.deepcopy(self.original)
        second = copy.deepcopy(self.original)
        first['aliases']['first'] = {'backend_id': 'lnd-default'}
        second['aliases']['second'] = {'backend_id': 'lnd-default'}
        config.save_runtime_config(first, expected_config=self.original)
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(second, expected_config=self.original)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(config.load_config()['aliases'], first['aliases'])

    def test_lnd_lifecycle_requires_snapshot_and_checks_other_backend_state(self):
        baseline = copy.deepcopy(self.original)
        baseline['lightning_backend']['lnd'] = {'revision': 'lnd-fixture', 'enabled': True}
        config.save_config(baseline)
        baseline = config.load_config()
        desired = copy.deepcopy(baseline)
        desired['lightning_backend']['lnd'].update(revision='lnd-next', enabled=False)
        with self.assertRaises(ValueError):
            config.save_runtime_config(desired, expected_lnd_revision='lnd-fixture')
        changed = copy.deepcopy(baseline)
        changed['lightning_backend']['active'] = 'phoenixd-fixture'
        config.save_config(changed)
        before = self.path.read_bytes()
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(desired, expected_lnd_revision='lnd-fixture',
                                       expected_config=baseline)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.path.read_bytes(), before)

    def test_lnd_lifecycle_merges_unrelated_fields_without_restoring_keys(self):
        baseline = copy.deepcopy(self.original)
        baseline['nostr_notify_nsec'] = 'synthetic-legacy'
        config.save_config(baseline)
        baseline = config.load_config()
        desired = copy.deepcopy(baseline)
        desired['lightning_backend']['lnd'] = {'revision': 'new', 'enabled': True}
        def mutate(cfg):
            cfg.pop('nostr_notify_nsec')
            cfg['pending_zaps'] = {'new': {}}
            return True
        config.mutate_runtime_config(mutate)
        result = config.save_runtime_config(desired, expected_lnd_revision=None,
                                            expected_config=baseline)
        self.assertEqual(result, config.load_config())
        self.assertNotIn('nostr_notify_nsec', result)
        self.assertEqual(result['pending_zaps'], {'new': {}})
        self.assertEqual(result['lightning_backend']['lnd']['revision'], 'new')

    def test_lnd_lifecycle_cannot_edit_password_or_other_fields(self):
        desired = copy.deepcopy(self.original)
        desired['ui_password_hash'] = self.replacement
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            config.save_runtime_config(desired, expected_lnd_revision=None,
                                       expected_config=self.original)
        self.assertEqual(self.path.read_bytes(), before)

    def test_multistep_lifecycle_cannot_rebase_on_competing_change(self):
        desired = copy.deepcopy(self.original)
        desired['lightning_backend']['phoenixd'] = {'id': 'fixture', 'paused': True}
        committed = config.save_runtime_config(desired, expected_config=self.original)
        config.mutate_runtime_config(lambda cfg: cfg.update(aliases={'new': {}}) or True)
        removal = copy.deepcopy(committed)
        removal['lightning_backend']['phoenixd'] = None
        before = self.path.read_bytes()
        with self.assertRaises(HTTPException) as error:
            config.save_runtime_config(removal, expected_config=committed)
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.path.read_bytes(), before)
