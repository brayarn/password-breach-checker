"""Guards the web page's security policy so a future edit can't quietly weaken it."""

import re
from pathlib import Path

HTML = (Path(__file__).parent.parent / "web" / "index.html").read_text(encoding="utf-8")


def _csp() -> dict[str, list[str]]:
    match = re.search(r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"', HTML)
    assert match, "index.html must declare a Content-Security-Policy"
    directives = {}
    for part in match.group(1).split(";"):
        name, *values = part.split()
        directives[name] = values
    return directives


def test_data_can_only_go_to_the_breach_api():
    assert _csp()["connect-src"] == ["https://api.pwnedpasswords.com"]


def test_everything_else_is_denied_by_default():
    csp = _csp()
    assert csp["default-src"] == ["'none'"]
    assert csp["base-uri"] == ["'none'"]
    assert csp["form-action"] == ["'none'"]


def test_no_inline_or_unsafe_code_allowed():
    csp = _csp()
    for directive in ("script-src", "style-src"):
        assert csp[directive] == ["'self'"], f"{directive} must stay 'self' only"
    assert "unsafe" not in HTML.split("Content-Security-Policy")[1].split(">")[0]


def test_page_has_no_inline_scripts_styles_or_handlers():
    assert re.search(r"<script(?![^>]*\bsrc=)[^>]*>", HTML) is None, "inline <script> found"
    assert "<style" not in HTML, "inline <style> found"
    assert 'style="' not in HTML, "inline style attribute found"
    assert re.search(r"\son[a-z]+=", HTML) is None, "inline event handler found"


def test_no_referrer_is_sent():
    assert '<meta name="referrer" content="no-referrer">' in HTML
