"""Bulk audit tests. The key rule: passwords never appear in any output."""

import hashlib
from pathlib import Path

import pytest

from checker import bulk, cli
from checker.core import StrengthReport

SAMPLE = Path(__file__).parent.parent / "examples" / "sample-export.csv"
SECRETS = ["password123", "Summer2024!", "dragon", "Glance-Coronary-Strict-Glisten3-Canon",
           "tangerine-Orbit-52-velvet-Kayak"]
BREACHED = {"password123": 250000, "Summer2024!": 900, "dragon": 1500000}


def fake_lookup(pw):
    return BREACHED.get(pw, 0)


def test_reads_chrome_style_export():
    entries = bulk.read_export(SAMPLE)
    assert len(entries) == 6
    assert entries[0].site == "Example Mail" and entries[0].username == "alex@example.com"


@pytest.mark.parametrize("header,row", [
    # Bitwarden
    ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
     ",,login,Site A,,,0,https://a.example,me,hunter2,"),
    # KeePassXC
    ('"Group","Title","Username","Password","URL","Notes"', '"Root","Site A","me","hunter2","https://a.example",""'),
    # Firefox (no name column: falls back to the URL)
    ("url,username,password,httpRealm,formActionOrigin,guid", "https://a.example,me,hunter2,,,{1}"),
    # 1Password
    ("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes", "Site A,https://a.example,me,hunter2,,,,,"),
])
def test_reads_other_password_managers(tmp_path, header, row):
    f = tmp_path / "export.csv"
    f.write_text("\ufeff" + header + "\n" + row + "\n", encoding="utf-8")  # with a BOM, as some exporters add
    [entry] = bulk.read_export(f)
    assert entry.password == "hunter2" and entry.username == "me"
    assert entry.site in ("Site A", "https://a.example")


def test_rows_without_passwords_are_skipped(tmp_path):
    f = tmp_path / "export.csv"
    f.write_text("name,username,password\nSecure note,,\nSite,me,pw1\n")
    assert len(bulk.read_export(f)) == 1


def test_missing_password_column(tmp_path):
    f = tmp_path / "export.csv"
    f.write_text("name,username\nSite,me\n")
    with pytest.raises(ValueError, match="password column"):
        bulk.read_export(f)


def fake_strength(pw):
    # Fixed strength results, so this test doesn't depend on whether zxcvbn is installed
    weak = pw in BREACHED
    return StrengthReport(score=1 if weak else 4, label="Weak" if weak else "Strong", entropy_bits=0.0)


def test_audit_finds_breaches_reuse_and_weakness(monkeypatch):
    monkeypatch.setattr(bulk, "estimate_strength", fake_strength)
    findings = bulk.audit(bulk.read_export(SAMPLE), lookup=fake_lookup)
    by_site = {f.site: f for f in findings}
    assert by_site["Example Mail"].breach_count == 250000
    assert len(by_site["Example Bank"].reused_with) == 1 and "Example Shop" in by_site["Example Bank"].reused_with[0]
    assert by_site["Example Notes"].problems == []
    assert findings[0].breach_count > 0  # worst problems first
    assert bulk.summarize(findings) == {"entries": 6, "breached": 4, "reused": 2, "weak": 4, "ok": 2}


def test_each_unique_password_is_checked_once():
    calls = []
    bulk.audit(bulk.read_export(SAMPLE), lookup=lambda pw: calls.append(pw) or 0)
    assert len(calls) == 5  # 6 entries, one password used twice


def test_no_password_in_report_or_screen(tmp_path, capsys):
    # End to end through the CLI, fully offline with a tiny database
    rows = sorted((hashlib.sha1(p.encode()).hexdigest().upper(), c) for p, c in BREACHED.items())
    db = tmp_path / "hibp.txt"
    db.write_text("".join(f"{h}:{c}\n" for h, c in rows))
    report = tmp_path / "report.csv"
    code = cli.main(["--bulk", str(SAMPLE), "--db", str(db), "--report", str(report)])
    screen = capsys.readouterr().out
    saved = report.read_text(encoding="utf-8")
    assert code == 1  # something was breached
    assert "breached" in screen and "Delete it now" in screen
    for secret in SECRETS:
        assert secret not in screen, f"password leaked to screen: {secret}"
        assert secret not in saved, f"password leaked to report: {secret}"


def test_entry_repr_hides_password():
    assert "hunter2" not in repr(bulk.Entry("site", "me", "hunter2"))
