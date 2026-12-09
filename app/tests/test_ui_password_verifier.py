import unittest
from unittest.mock import patch

from argon2.low_level import Type, hash_secret

from backend import ui_password


def argon_hash(password="correct"):
    return hash_secret(
        password.encode(), b"0123456789abcdef",
        time_cost=ui_password.TIME_COST, memory_cost=ui_password.MEMORY_KIB,
        parallelism=ui_password.PARALLELISM, hash_len=32, type=Type.ID,
    ).decode()


class PasswordVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.encoded = argon_hash()

    def test_legacy_and_argon2id(self):
        import hashlib
        legacy = hashlib.sha256(b"correct").hexdigest()
        for encoded in (legacy, self.encoded):
            self.assertTrue(ui_password.verify_ui_password("correct", encoded))
            self.assertFalse(ui_password.verify_ui_password("wrong", encoded))

    def test_created_hashes_use_independent_random_salts(self):
        first = ui_password.create_ui_password_hash("correct")
        second = ui_password.create_ui_password_hash("correct")
        self.assertNotEqual(first, second)
        for encoded in (first, second):
            self.assertTrue(ui_password.is_argon_hash(encoded))
            self.assertTrue(ui_password.verify_ui_password("correct", encoded))
            self.assertFalse(ui_password.verify_ui_password("wrong", encoded))

    def test_untrusted_parameters_never_reach_native_kdf(self):
        for bad in (
            self.encoded.replace("m=32768", "m=1073741824"),
            self.encoded.replace("t=3", "t=999999"),
            self.encoded.replace("p=1", "p=99"),
            self.encoded.replace("v=19", "v=16"),
            self.encoded.replace("argon2id", "argon2i"),
            self.encoded + "A", self.encoded[:-1], "", "invalid",
        ):
            with self.subTest(encoded=bad), patch.object(ui_password, "verify_secret") as native:
                self.assertFalse(ui_password.verify_ui_password("correct", bad))
                native.assert_not_called()
