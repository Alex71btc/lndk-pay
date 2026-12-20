"""Owner selection is independent of the interactive backend selector."""
import unittest

from fastapi import HTTPException
from backend import lightning_backends as backends


LND = backends.LND_ID
PHOENIX = "phoenixd-fixture"


def config(active, *, lnd=True, phoenix=True, paused=False):
    return {"lightning_backend": {
        "lifecycle_version": 1, "active": active,
        "lnd": {"enabled": lnd, "removed": not lnd},
        "phoenixd": {"id": PHOENIX, "paused": paused, "password": "fixture-secret"} if phoenix else None,
    }}


class NwcBackendSelectionTests(unittest.TestCase):
    def assert_rejected(self, cfg, target, *, configured=True):
        with self.assertRaises(HTTPException) as result:
            backends.nwc_creation_backend(cfg, target, lnd_configured=configured)
        self.assertEqual(result.exception.status_code, 409)
        self.assertEqual(result.exception.detail, "nwc.backend_unavailable")

    def test_single_backends(self):
        self.assertEqual(backends.nwc_creation_backend(config(LND, phoenix=False), LND, lnd_configured=True), LND)
        self.assertEqual(backends.nwc_creation_backend(config(PHOENIX, lnd=False), PHOENIX, lnd_configured=False), PHOENIX)
        self.assert_rejected(config(LND, phoenix=False), PHOENIX)
        self.assert_rejected(config(PHOENIX, lnd=False), LND)

    def test_dual_with_opposite_active_backend(self):
        for active, target in ((LND, PHOENIX), (PHOENIX, LND)):
            cfg = config(active)
            with self.subTest(active=active):
                self.assertEqual(backends.nwc_creation_backend(cfg, target, lnd_configured=True), target)
                self.assertEqual(backends.state(cfg)["active"], active)

    def test_missing_paused_and_manipulated_backends(self):
        for target in ("", "invented-backend", "LND", "fixture-secret"):
            self.assert_rejected(config(LND), target)
        self.assert_rejected(config(LND, paused=True), PHOENIX)
        self.assert_rejected(config(PHOENIX), LND, configured=False)

    def test_legacy_implicit_lnd_never_redirects_to_phoenix(self):
        self.assertEqual(backends.nwc_creation_backend({}, None, lnd_configured=True), LND)
        self.assert_rejected({}, None, configured=False)
        self.assert_rejected(config(PHOENIX), None)
