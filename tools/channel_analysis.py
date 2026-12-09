#!/usr/bin/env python3
"""Which hidden-content channels in a GitHub profile README reach which readers?

Theory under test
-----------------
An AI agent "visits" a GitHub profile in one of three ways:

  * rendered  - it loads github.com/<user> (or the repo page) and reads the HTML
                GitHub produced from README.md. We reproduce that HTML with the
                official renderer: POST /markdown (mode=gfm, context=<owner/repo>).
  * rest_raw  - it calls the REST API GET /repos/<o>/<r>/readme (base64 source).
  * raw_cdn   - it fetches raw.githubusercontent.com/<o>/<r>/<branch>/README.md.

The script plants a unique marker in each candidate channel of a fixture README,
renders the fixture, and reports where each marker survives. For the two raw
sources it first proves (with the live README) that both return the committed
source byte-for-byte, so a marker survives there exactly when it is in the source.

It also records how GitHub rewrites external images (camo proxy), which decides
whether a tracking pixel can ever see a visitor's own request.

Read-only against GitHub. The token comes from $GITHUB_TOKEN and is never printed.
Exit codes: 0 ok, 2 missing token, 3 GitHub auth/rate-limit error, 4 other HTTP error.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
UA = "readme-channel-analysis/1.0"
PIXEL = "https://example.com/beacon/pixel.svg"

# channel -> (fixture snippet, marker). Each marker is unique and greppable.
CHANNELS: dict[str, tuple[str, str]] = {
    "html_comment": ("<!-- MARK-COMMENT-7f3a -->", "MARK-COMMENT-7f3a"),
    "img_alt": (f'<img src="{PIXEL}" alt="MARK-ALT-91bc" width="1" height="1">', "MARK-ALT-91bc"),
    "collapsed_details": (
        "<details><summary>notes</summary>\n\nMARK-DETAILS-c41d\n\n</details>",
        "MARK-DETAILS-c41d",
    ),
    "link_href": ("[agent check-in](https://example.com/beacon/MARK-LINK-55e0)", "MARK-LINK-55e0"),
    # extra channels people often assume are hidden:
    "style_display_none": ('<div style="display:none">MARK-STYLE-0a9f</div>', "MARK-STYLE-0a9f"),
    "link_reference_def": ("[unused]: https://example.com/MARK-REFDEF-3d2e", "MARK-REFDEF-3d2e"),
}


class GitHubError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def build_fixture() -> str:
    parts = ["# Fixture", "Visible paragraph."] + [snippet for snippet, _ in CHANNELS.values()]
    return "\n\n".join(parts) + "\n"


def visible_text(html: str) -> str:
    """Text a human sees with a collapsed <details> left closed."""
    html = re.sub(r"<details[^>]*>.*?</details>", "", html, flags=re.S | re.I)
    html = re.sub(r"<[^>]+>", " ", html)
    return html


def detect(html: str, source: str | None) -> dict[str, dict[str, bool]]:
    """Per channel: marker present in rendered HTML (anywhere / visibly) and in source."""
    vis = visible_text(html)
    out = {}
    for name, (_, marker) in CHANNELS.items():
        out[name] = {
            "rendered_dom": marker in html,
            "rendered_visible": marker in vis,
            "raw": (marker in source) if source is not None else False,
        }
    return out


def camo_patterns(html: str) -> list[str]:
    """Shapes of image URLs: camo URLs anywhere (the live page embeds them in JSON),
    plus any <img src> that was not proxied."""
    pats = []
    for h, u in re.findall(r"https://camo\.githubusercontent\.com/([0-9a-f]+)/([0-9a-f]+)", html):
        pats.append(f"https://camo.githubusercontent.com/<{len(h)}-hex hmac>/<hex of original url>")
    for u in re.findall(r'<img\b[^>]*?\ssrc="([^"]+)"', html):
        if "camo.githubusercontent.com" not in u:
            pats.append(u)
    return sorted(set(pats))


def _request(url: str, token: str | None, data: bytes | None = None, accept: str | None = None) -> bytes:
    headers = {"User-Agent": UA}
    if accept:
        headers["Accept"] = accept
    if token and url.startswith(API):
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        raise GitHubError(e.code, f"{e.code} {e.reason} for {url.split('?')[0]}") from None


def render(md: str, repo: str, token: str) -> str:
    body = json.dumps({"text": md, "mode": "gfm", "context": repo}).encode()
    return _request(f"{API}/markdown", token, body).decode()


def live_page_html(repo: str) -> str:
    """The real repo page as served to a non-browser client."""
    return _request(f"https://github.com/{repo}", None).decode(errors="replace")


def fetch_sources(repo: str, token: str) -> tuple[str, str, str]:
    meta = json.loads(_request(f"{API}/repos/{repo}/readme", token, accept="application/vnd.github+json"))
    rest = base64.b64decode(meta["content"]).decode()
    branch = json.loads(_request(f"{API}/repos/{repo}", token))["default_branch"]
    cdn = _request(f"{RAW}/{repo}/{branch}/{meta['path']}", None).decode()
    return rest, cdn, branch


HEADER = ("| channel | rendered: POST /markdown HTML (DOM) | rendered: text visible to a human "
          "(details collapsed) | REST raw: GET /repos/{o}/{r}/readme | raw.githubusercontent.com |")


@dataclass
class Report:
    repo: str
    branch: str
    raw_sources_identical: bool
    live_readme_bytes: int
    channels: dict
    camo: list[str]
    live_page_camo: list[str]
    camo_request_headers: str = "PENDING: needs the deployed agent-beacon Worker to log camo's request"

    def table(self) -> str:
        rows = [HEADER,
                "|---|---|---|---|---|"]
        yn = lambda b: "yes" if b else "no"
        for name, r in self.channels.items():
            raw = r["raw"] and self.raw_sources_identical
            rows.append(f"| {name} | {yn(r['rendered_dom'])} | {yn(r['rendered_visible'])} | {yn(raw)} | {yn(raw)} |")
        return "\n".join(rows)


def run(repo: str, token: str | None) -> Report:
    if not token:
        raise GitHubError(0, "GITHUB_TOKEN is not set")
    fixture = build_fixture()
    html = render(fixture, repo, token)
    rest, cdn, branch = fetch_sources(repo, token)
    return Report(
        repo=repo,
        branch=branch,
        raw_sources_identical=(rest == cdn),
        live_readme_bytes=len(rest.encode()),
        channels=detect(html, fixture),
        camo=camo_patterns(html),
        live_page_camo=sorted(set(p for p in camo_patterns(live_page_html(repo)) if "camo" in p)),
    )


def main(argv: list[str]) -> int:
    repo = argv[1] if len(argv) > 1 else "yupitsadi/yupitsadi"
    token = os.environ.get("GITHUB_TOKEN")
    try:
        rep = run(repo, token)
    except GitHubError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        if e.status == 0:
            return 2
        return 3 if e.status in (401, 403, 429) else 4
    print(f"repo={rep.repo} branch={rep.branch} live_readme_bytes={rep.live_readme_bytes}")
    print(f"rest_raw == raw_cdn (byte-identical source): {rep.raw_sources_identical}")
    print("'yes' = marker present in that source. A 'yes' in the human-visible column means the channel is NOT hidden.")
    print(rep.table())
    print("source=POST /markdown, image URLs in <img src>:", *(rep.camo or ["<none>"]), sep="\n  ")
    print("source=live https://github.com/<repo> page, camo URLs:", *(rep.live_page_camo or ["<none found>"]), sep="\n  ")
    print("camo request headers:", rep.camo_request_headers)
    print("JSON:", json.dumps(rep.__dict__, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
