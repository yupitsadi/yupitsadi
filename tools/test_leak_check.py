"""Tests for tools/leak_check.sh: fail-closed on empty token, catches planted values."""
import os
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(__file__), "leak_check.sh")


def run(text: str, token: str) -> subprocess.CompletedProcess:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write(text)
    try:
        env = {"PATH": os.environ["PATH"], "GITHUB_TOKEN": token}
        return subprocess.run(["bash", SCRIPT, f.name], env=env, capture_output=True, text=True)
    finally:
        os.unlink(f.name)


# Planted values are assembled at runtime so this file itself passes the scan.
PHONE_SPACED = "+" + "91 " + "98765" + " 43210"
PHONE_PLAIN = "555" + "000" + "1234"
IPV4 = ".".join(["10", "1", "2", "3"])
IPV6 = ":".join(["2001", "db8", "0", "0", "0", "0", "0", "1"])


class LeakCheckTests(unittest.TestCase):
    def test_empty_token_refuses(self):
        r = run("clean text\n", "")
        self.assertEqual(r.returncode, 2)

    def test_clean_file_passes(self):
        r = run("Full Stack Developer, 2024-2026, camo https://camo.githubusercontent.com/ab/cd\n", "tok-xyz")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("token_matches=0 phone_matches=0 ip_matches=0", r.stdout)

    def test_spaced_international_phone(self):
        self.assertEqual(run(f"call {PHONE_SPACED}\n", "tok-xyz").returncode, 1)

    def test_plain_ten_digit_phone(self):
        self.assertEqual(run(f"call {PHONE_PLAIN}\n", "tok-xyz").returncode, 1)

    def test_ipv4(self):
        self.assertEqual(run(f"from {IPV4}\n", "tok-xyz").returncode, 1)

    def test_ipv6(self):
        self.assertEqual(run(f"from {IPV6}\n", "tok-xyz").returncode, 1)

    def test_token(self):
        r = run("leaked tok-xyz here\n", "tok-xyz")
        self.assertEqual(r.returncode, 1)
        self.assertIn("token_matches=1", r.stdout)


if __name__ == "__main__":
    unittest.main()
