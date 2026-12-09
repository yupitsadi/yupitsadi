"""Offline tests for channel_analysis (no network). Run: python3 -m unittest discover tools"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
import channel_analysis as ca  # noqa: E402

# Saved shape of GitHub's /markdown output for the fixture (comment stripped,
# style attribute stripped, ref-def consumed, img proxied through camo).
RENDERED_FIXTURE = """<h1>Fixture</h1>
<p>Visible paragraph.</p>
<p><a target="_blank" rel="noopener noreferrer nofollow" href="https://camo.githubusercontent.com/aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233/68747470733a2f2f6578"><img src="https://camo.githubusercontent.com/aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233/68747470733a2f2f6578" alt="MARK-ALT-91bc" width="1" height="1"></a></p>
<details><summary>notes</summary>
<p>MARK-DETAILS-c41d</p>
</details>
<p><a href="https://example.com/beacon/MARK-LINK-55e0" rel="nofollow">agent check-in</a></p>
<div>MARK-STYLE-0a9f</div>
"""


class DetectTests(unittest.TestCase):
    def setUp(self):
        self.res = ca.detect(RENDERED_FIXTURE, ca.build_fixture())

    def test_comment_stripped_from_render_but_in_raw(self):
        r = self.res["html_comment"]
        self.assertEqual((r["rendered_dom"], r["raw"]), (False, True))

    def test_alt_in_dom_not_visible(self):
        r = self.res["img_alt"]
        self.assertEqual((r["rendered_dom"], r["rendered_visible"]), (True, False))

    def test_details_in_dom_hidden_when_collapsed(self):
        r = self.res["collapsed_details"]
        self.assertEqual((r["rendered_dom"], r["rendered_visible"]), (True, False))

    def test_link_href_in_dom_not_as_text(self):
        r = self.res["link_href"]
        self.assertEqual((r["rendered_dom"], r["rendered_visible"]), (True, False))

    def test_style_hidden_becomes_visible(self):
        self.assertTrue(self.res["style_display_none"]["rendered_visible"])

    def test_negative_absent_marker(self):
        res = ca.detect("<p>nothing here</p>", "plain source")
        for name, r in res.items():
            self.assertFalse(any(r.values()), name)

    def test_camo_pattern(self):
        pats = ca.camo_patterns(RENDERED_FIXTURE)
        self.assertEqual(pats, ["https://camo.githubusercontent.com/<64-hex hmac>/<hex of original url>"])


class TableTests(unittest.TestCase):
    def test_header_names_every_source(self):
        rep = ca.Report("o/r", "main", True, 1, ca.detect(RENDERED_FIXTURE, ca.build_fixture()), [], [])
        header = rep.table().splitlines()[0]
        for src in ("POST /markdown", "visible to a human", "GET /repos/{o}/{r}/readme", "raw.githubusercontent.com"):
            self.assertIn(src, header)

    def test_data_canonical_src_not_mistaken_for_src(self):
        html = '<img src="https://camo.githubusercontent.com/ab12/cd34" alt="x" data-canonical-src="https://example.com/p.svg">'
        self.assertEqual(ca.camo_patterns(html), ["https://camo.githubusercontent.com/<4-hex hmac>/<hex of original url>"])


class ErrorTests(unittest.TestCase):
    def _main(self, env, side_effect=None):
        err = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), redirect_stderr(err):
            if side_effect:
                with mock.patch.object(ca, "_request", side_effect=side_effect):
                    code = ca.main(["x"])
            else:
                code = ca.main(["x"])
        return code, err.getvalue()

    def test_missing_token(self):
        code, err = self._main({})
        self.assertEqual(code, 2)
        self.assertIn("GITHUB_TOKEN", err)

    def test_auth_and_rate_limit_errors(self):
        for status in (401, 403, 429):
            code, err = self._main({"GITHUB_TOKEN": "t0k3n-secret"}, ca.GitHubError(status, f"{status} x"))
            self.assertEqual(code, 3, status)
            self.assertNotIn("t0k3n-secret", err)

    def test_token_never_printed_on_success(self):
        def fake(url, token, data=None, accept=None):
            if url.endswith("/markdown"):
                return RENDERED_FIXTURE.encode()
            if url.endswith("/readme"):
                return b'{"content": "aGk=", "path": "README.md"}'
            if url.startswith("https://github.com/"):
                return RENDERED_FIXTURE.encode()
            if url.startswith(ca.API):
                return b'{"default_branch": "main"}'
            return b"hi"
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t0k3n-secret"}, clear=True), \
                mock.patch.object(ca, "_request", side_effect=fake), mock.patch("sys.stdout", out):
            self.assertEqual(ca.main(["x"]), 0)
        self.assertNotIn("t0k3n-secret", out.getvalue())
        self.assertIn("PENDING", out.getvalue())


if __name__ == "__main__":
    unittest.main()
