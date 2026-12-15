"""Pure policy tests; no wallet, relay or cryptographic fixtures needed."""
import unittest
from backend import zap_notifications as n


class NotificationPolicyTests(unittest.TestCase):
    EPOCH = "43" * 32
    RECIPIENT = "ab" * 32

    def config(self, mode, epoch=None):
        return {n.POLICY_KEY: {"mode": mode, "epoch": epoch or self.EPOCH},
                "identity_map": {"alias": {"nostr_pubkey": self.RECIPIENT}}}

    def job(self, mode):
        return {"identity_alias": "alias", "recipient_pubkey_hex": self.RECIPIENT,
                "notification_delivery": {"mode": mode, "epoch": self.EPOCH}}

    def test_all_delivery_intersections(self):
        targets = {"external": {"external"}, "both": {"external", "local"},
                   "integrated": {"local"}, "disabled": set()}
        for queued in targets:
            for current in targets:
                with self.subTest(queued=queued, current=current):
                    job, cfg = self.job(queued), self.config(current)
                    actual = set()
                    if n.external_allowed(job, n.policy(cfg)):
                        actual.add("external")
                    if n.eligible_for_local(job, cfg, n.recipient_map(cfg, {})):
                        actual.add("local")
                    self.assertEqual(actual, targets[queued] & targets[current])

    def test_legacy_defaults_and_malformed_plans(self):
        self.assertEqual(n.policy({}), {"mode": "external"})
        self.assertEqual(n.policy(self.config("disabled")), {"mode": "disabled"})
        job = self.job("external")
        job.pop("notification_delivery")
        cfg = self.config("both")
        self.assertTrue(n.external_allowed(job, n.policy(cfg)))
        self.assertFalse(n.eligible_for_local(job, cfg, n.recipient_map(cfg, {})))
        for invalid in (None, {}, "external", {"mode": "unknown"}):
            job["notification_delivery"] = invalid
            self.assertFalse(n.external_allowed(job, n.policy(cfg)))
            self.assertFalse(n.eligible_for_local(job, cfg, n.recipient_map(cfg, {})))

    def test_new_epoch_revokes_old_local_jobs(self):
        job = self.job("integrated")
        cfg = self.config("both", "45" * 32)
        self.assertFalse(n.eligible_for_local(job, cfg, n.recipient_map(cfg, {})))
        self.assertFalse(n.external_allowed(job, n.policy(cfg)))

    def test_disabled_projection_cannot_expose_old_events(self):
        cfg = self.config("disabled")
        cfg["pending_zaps"] = {"old": {**self.job("both"), "dm_local_staged": True}}
        self.assertIsNone(n.projection(cfg, self.RECIPIENT, {}))

    def test_privacy_and_recipient_changes_revoke_local_access(self):
        cfg = self.config("both")
        job = self.job("both")
        self.assertFalse(n.eligible_for_local(job, {**cfg, "payment_mode": "privacy"}, n.recipient_map(cfg, {})))
        self.assertFalse(n.eligible_for_local(job, cfg, {}))
