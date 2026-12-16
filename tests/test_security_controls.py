"""Unit security tests verifying hardened remediation blocks T1110 & T1190."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "target-app"))
import app_hardened  # noqa: E402


class TestHardenedControls(unittest.TestCase):
    def setUp(self):
        app_hardened.FAILED_ATTEMPTS.clear()

    def test_command_injection_rejected(self):
        self.assertFalse(app_hardened.validate_host("127.0.0.1;cat .env"))
        self.assertFalse(app_hardened.validate_host("127.0.0.1 && whoami"))
        self.assertTrue(app_hardened.validate_host("127.0.0.1"))

        if app_hardened.Flask is not None:
            client = app_hardened.app.test_client()
            resp = client.get("/ping?host=127.0.0.1;cat%20.env")
            self.assertEqual(resp.status_code, 400)

    def test_bruteforce_rate_limited(self):
        attacker = "203.0.113.10"
        for _ in range(5):
            self.assertFalse(app_hardened.is_rate_limited(attacker))
            app_hardened.record_failed_attempt(attacker)
        self.assertTrue(app_hardened.is_rate_limited(attacker))

        if app_hardened.Flask is not None:
            app_hardened.FAILED_ATTEMPTS.clear()
            client = app_hardened.app.test_client()
            headers = {"X-Forwarded-For": attacker}
            for _ in range(5):
                r = client.post("/login", json={"username": "admin", "password": "bad"}, headers=headers)
                self.assertEqual(r.status_code, 401)
            r_blocked = client.post("/login", json={"username": "admin", "password": "bad"}, headers=headers)
            self.assertEqual(r_blocked.status_code, 429)


if __name__ == "__main__":
    unittest.main(verbosity=2)
