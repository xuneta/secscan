"""Unit tests for secscan's pure parsers and report renderers."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secscan import checks, report  # noqa: E402
from secscan.core import FAIL, PASS, Finding  # noqa: E402

SS_SAMPLE = """tcp   LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=1,fd=13))
tcp   LISTEN 0      128           0.0.0.0:22            0.0.0.0:*    users:(("sshd",pid=700,fd=3))
tcp   LISTEN 0      511             *:80                  *:*    users:(("nginx",pid=800,fd=6))
udp   UNCONN 0      0       127.0.0.1:6379          0.0.0.0:*    users:(("redis-server",pid=9,fd=6))
"""

SSHD_SAMPLE = """
# comment
Port 2222
PermitRootLogin no
PasswordAuthentication  no
"""


class TestParsers(unittest.TestCase):
    def test_parse_listeners(self):
        got = checks.parse_listeners(SS_SAMPLE)
        self.assertIn(("tcp", "0.0.0.0", 22, "sshd"), got)
        self.assertIn(("tcp", "*", 80, "nginx"), got)
        self.assertIn(("udp", "127.0.0.1", 6379, "redis-server"), got)
        # %lo scope suffix is stripped from the address
        self.assertIn(("tcp", "127.0.0.53", 53, "systemd-resolve"), got)

    def test_parse_sshd_config(self):
        cfg = checks.parse_sshd_config(SSHD_SAMPLE)
        self.assertEqual(cfg["port"], "2222")
        self.assertEqual(cfg["permitrootlogin"], "no")
        self.assertEqual(cfg["passwordauthentication"], "no")

    def test_public_bind(self):
        for host in ("0.0.0.0", "::", "*", ""):
            self.assertTrue(checks._is_public_bind(host))
        self.assertFalse(checks._is_public_bind("127.0.0.1"))


class TestReport(unittest.TestCase):
    def test_summary_counts(self):
        findings = [
            Finding("a", PASS, "ok"),
            Finding("a", FAIL, "bad", severity="high"),
            Finding("b", "INFO", "note"),
        ]
        s = report.summarize(findings)
        self.assertEqual(s["counts"]["PASS"], 1)
        self.assertEqual(s["counts"]["FAIL"], 1)
        self.assertEqual(s["worst_severity"], 3)

    def test_html_and_json_render(self):
        findings = [Finding("web", FAIL, "exposed .env", "/var/www/.env", "high", "move it")]
        html = report.render_html(findings, "host", "0.1.0")
        self.assertIn("exposed .env", html)
        self.assertIn("badge fail", html)
        import json
        data = json.loads(report.render_json(findings, "host"))
        self.assertEqual(data["findings"][0]["status"], FAIL)

    def test_html_escapes(self):
        findings = [Finding("x", FAIL, "<script>alert(1)</script>")]
        html = report.render_html(findings, "h")
        self.assertNotIn("<script>alert(1)</script>", html)


if __name__ == "__main__":
    unittest.main()
