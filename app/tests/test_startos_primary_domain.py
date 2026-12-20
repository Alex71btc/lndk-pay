"""Offline verification of the optional StartOS HTTPS origin hint."""
import unittest

from backend.setup_config import startos_public_domain


class StartosPrimaryDomainTests(unittest.TestCase):
    def test_startos_primary_origin_eligibility(self):
        for value in ("https://zap.example.com", "HTTPS://Zap.Example.COM.:443/"):
            with self.subTest(value=value):
                self.assertEqual(startos_public_domain(value), "zap.example.com")
        self.assertEqual(startos_public_domain("https://bücher.example.com"), "xn--bcher-kva.example.com")
        for value in ("", "http://zap.example.com", "https://zap.example.com:8443",
                      "https://zap.example.com:", "https://zap.example.com/path",
                      "https://zap.example.com/?", "https://zap.example.com/#",
                      "https://user:pass@zap.example.com", "https://host.local",
                      "https://host.onion", "https://host.home.arpa", "https://host.test",
                      "https://host", "https://127.0.0.1", "https://127.1",
                      "https://[::1]", "https://host.not-a-public-suffix",
                      "https://co.uk", "https://foo%2eexample.com", " https://zap.example.com"):
            with self.subTest(value=value):
                self.assertEqual(startos_public_domain(value), "")
