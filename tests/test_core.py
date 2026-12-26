"""Tests run fully offline: the API call is replaced with a fake."""

import pytest

from checker.core import (
    analyze_strength,
    check_password,
    count_in_range,
    fetch_range,
    sha1_hex,
    split_hash,
)

# SHA-1("password") is a well-known test vector
PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_sha1_known_vector():
    assert sha1_hex("password") == PASSWORD_HASH


def test_split_sends_only_five_chars():
    prefix, suffix = split_hash(PASSWORD_HASH)
    assert prefix == "5BAA6"
    assert len(suffix) == 35
    assert prefix + suffix == PASSWORD_HASH


def test_count_found_and_padding_ignored():
    body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:10434004\r\nFFFFF00000000000000000000000000000:0"
    assert count_in_range("1E4C9B93F3F0682250B6CF8331B7EE68FD8", body) == 10434004
    assert count_in_range("FFFFF00000000000000000000000000000", body) == 0
    assert count_in_range("NOTTHERE", body) == 0


def test_check_password_only_sends_prefix():
    sent = []

    def fake_fetch(prefix):
        sent.append(prefix)
        return "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42"

    assert check_password("password", fetch=fake_fetch) == 42
    assert sent == ["5BAA6"]  # the full hash and the password never leave


def test_check_password_not_found():
    assert check_password("correct horse battery staple!", fetch=lambda p: "ABC:1") == 0


def test_fetch_rejects_bad_prefix():
    with pytest.raises(ValueError):
        fetch_range("not-hex")


@pytest.mark.parametrize("pw,max_score", [
    ("123", 0),
    ("password", 0),
    ("P@ssw0rd2024", 1),
    ("qwertyuiop", 1),
])
def test_weak_passwords(pw, max_score):
    assert analyze_strength(pw).score <= max_score


def test_strong_passphrase():
    report = analyze_strength("tangerine-Orbit-52-velvet-Kayak")
    assert report.score >= 3
    assert not report.issues


def test_issues_explain_why():
    report = analyze_strength("aaaa1999")
    text = " ".join(report.issues)
    assert "characters" in text and "year" in text and "Repeats" in text


# --- zxcvbn-backed estimator -------------------------------------------------

from checker import core as core_mod


def test_estimate_uses_zxcvbn_when_installed():
    pytest.importorskip("zxcvbn")
    report = core_mod.estimate_strength("Tr0ub4dor&3")
    assert report.engine == "zxcvbn"
    assert set(report.crack_times) == set(core_mod.CRACK_SCENARIOS.values())


def test_estimate_flags_common_password_with_zxcvbn():
    pytest.importorskip("zxcvbn")
    report = core_mod.estimate_strength("password1")
    assert report.score == 0
    assert report.issues  # zxcvbn gives a warning, e.g. "This is a top-100 common password"


def test_estimate_falls_back_without_zxcvbn(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "zxcvbn":
            raise ImportError
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    report = core_mod.estimate_strength("password")
    assert report.engine == "basic"
    assert report.crack_times == {}
