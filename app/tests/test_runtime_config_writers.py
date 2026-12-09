"""Dedicated runtime configuration writers use real, temporary JSON files."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from backend import app, config


class RuntimeConfigWriterTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(root / 'config.json')))
        config.initialize_ui_password('synthetic-password')

    def test_identity_entry_updates_do_not_drop_other_entries(self):
        app._save_identity_entry('alice', {'relays': ['wss://one.example']})
        app._save_identity_entry('bob', {'relays': ['wss://two.example']})
        app._save_identity_entry('alice', {'relays': []})
        self.assertEqual(config.load_config()['identity_map'], {
            'alice': {'relays': []}, 'bob': {'relays': ['wss://two.example']}})
        with patch.object(app, 'IDENTITY_MAP_MAX_ENTRIES', 2):
            with self.assertRaises(HTTPException):
                app._save_identity_entry('charlie', {})
            app._save_identity_entry('bob', {'relays': []})

    def test_pending_zap_insert_and_progress_preserve_new_entries(self):
        app._queue_pending_zap('old', {'published': False})
        originals = copy.deepcopy(app._get_pending_zaps())
        app._queue_pending_zap('new', {'published': False})
        app._merge_pending_zap_updates({'old': {'published': True}}, originals)
        app._queue_pending_zap('old', {'published': False})
        self.assertEqual(config.load_config()['pending_zaps'], {
            'old': {'published': True}, 'new': {'published': False}})

    def test_pending_zap_progress_does_not_restore_deleted_or_overwrite_newer(self):
        for key in ('deleted', 'advanced'):
            app._queue_pending_zap(key, {'published': False})
        originals = copy.deepcopy(app._get_pending_zaps())
        def concurrent(cfg):
            del cfg['pending_zaps']['deleted']
            cfg['pending_zaps']['advanced'] = {'published': True, 'newer': True}
            return True
        config.mutate_runtime_config(concurrent)
        app._merge_pending_zap_updates({key: {'published': False, 'retry_count': 1}
                                       for key in originals}, originals)
        self.assertEqual(config.load_config()['pending_zaps'], {
            'advanced': {'published': True, 'newer': True}})

    def test_legacy_cleanup_rechecks_exact_key_and_preserves_unrelated_changes(self):
        config.update_raw_config(config.CONFIG_PATH, lambda cfg, _: cfg.update(
            nostr_notify_nsec='synthetic-old', nostr_server_privkey='synthetic-other') or True)
        snapshot = config.load_config()
        cleaned = copy.deepcopy(snapshot)
        cleaned.pop('nostr_notify_nsec')
        config.mutate_runtime_config(lambda cfg: cfg.update(custom=True) or True)
        app._remove_migrated_nostr_config(snapshot, cleaned)
        current = config.load_config()
        self.assertNotIn('nostr_notify_nsec', current)
        self.assertEqual(current['nostr_server_privkey'], 'synthetic-other')
        self.assertTrue(current['custom'])
        config.mutate_runtime_config(lambda cfg: cfg.update(nostr_notify_nsec='synthetic-new') or True)
        with self.assertRaises(HTTPException):
            app._remove_migrated_nostr_config(snapshot, cleaned)
        self.assertEqual(config.load_config()['nostr_notify_nsec'], 'synthetic-new')
