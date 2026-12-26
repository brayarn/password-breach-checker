"""Guards the browser extension's privacy design."""

import json
import re
from pathlib import Path

EXT = Path(__file__).parent.parent / "extension"
MANIFEST = json.loads((EXT / "manifest.json").read_text(encoding="utf-8"))
CONTENT = (EXT / "content.js").read_text(encoding="utf-8")
BACKGROUND = (EXT / "background.js").read_text(encoding="utf-8")


def test_can_only_talk_to_the_breach_api():
    assert MANIFEST["host_permissions"] == ["https://api.pwnedpasswords.com/*"]
    assert "connect-src https://api.pwnedpasswords.com" in MANIFEST["content_security_policy"]["extension_pages"]


def test_asks_for_no_extra_permissions():
    # No storage, tabs, history, cookies, webRequest... nothing beyond reading password fields
    assert "permissions" not in MANIFEST or MANIFEST["permissions"] == []
    assert "optional_permissions" not in MANIFEST


def test_content_script_only_sends_the_prefix():
    sends = re.findall(r"sendMessage\((.*?)\)", CONTENT, re.S)
    assert len(sends) == 1
    assert "prefix" in sends[0] and "value" not in sends[0] and "hash }" not in sends[0]
    assert "hash.slice(0, 5)" in CONTENT


def test_content_script_never_uses_the_network_or_storage():
    for forbidden in ("fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "chrome.storage", "indexedDB"):
        assert forbidden not in CONTENT, forbidden


def test_background_only_accepts_a_5_char_prefix_from_itself():
    assert "sender.id !== chrome.runtime.id" in BACKGROUND
    assert "/^[0-9A-F]{5}$/" in BACKGROUND
    assert "chrome.storage" not in BACKGROUND and "localStorage" not in BACKGROUND


def test_background_sends_no_cookies_or_referrer():
    assert 'credentials: "omit"' in BACKGROUND and 'referrerPolicy: "no-referrer"' in BACKGROUND
