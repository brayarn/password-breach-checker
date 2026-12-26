"""Check every password in a password-manager export at once.

Safety rules, enforced here and by tests:
- Passwords are NEVER printed or written to the report. Entries are identified
  by site and username only.
- Each unique password is checked once (reused ones aren't re-sent), through the
  normal k-anonymity lookup or a fully offline database.
- Nothing is saved besides the report you ask for.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path

from .core import RangeCache, check_password, estimate_strength

# Column names used by common password managers' CSV exports (matched case-insensitively):
# Chrome/Edge, Firefox, Bitwarden, 1Password, LastPass, KeePass/KeePassXC, Proton Pass, Dashlane
PASSWORD_COLUMNS = ["password", "login_password"]
NAME_COLUMNS = ["name", "title"]
URL_COLUMNS = ["url", "login_uri", "website", "web site", "origin"]
USER_COLUMNS = ["username", "login_username", "user name", "email", "login"]


@dataclass
class Entry:
    site: str
    username: str
    password: str = field(repr=False)  # repr=False: never shows up in logs or tracebacks


@dataclass
class Finding:
    site: str
    username: str
    breach_count: int
    strength: str
    score: int
    reused_with: list[str]

    @property
    def problems(self) -> list[str]:
        out = []
        if self.breach_count:
            out.append(f"breached ({self.breach_count:,}x)")
        if self.reused_with:
            out.append(f"reused on {len(self.reused_with) + 1} entries")
        if self.score < 3:
            out.append(f"weak ({self.strength.lower()})")
        return out

    @property
    def severity(self) -> int:
        return (3 if self.breach_count else 0) + (2 if self.reused_with else 0) + (1 if self.score < 3 else 0)


def _pick(headers: dict[str, str], candidates: list[str]) -> str | None:
    for name in candidates:
        if name in headers:
            return headers[name]
    return None


def read_export(path: str | Path) -> list[Entry]:
    """Read a password-manager CSV export. Rows without a password (notes, cards) are skipped."""
    text = Path(path).read_text(encoding="utf-8-sig")  # utf-8-sig strips the BOM some exporters add
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("The file is empty or isn't a CSV export.")
    headers = {h.strip().lower(): h for h in reader.fieldnames if h}
    pw_col = _pick(headers, PASSWORD_COLUMNS)
    if not pw_col:
        raise ValueError("Couldn't find a password column. Expected one named "
                         + " or ".join(f"'{c}'" for c in PASSWORD_COLUMNS) + ".")
    name_col, url_col, user_col = (_pick(headers, c) for c in (NAME_COLUMNS, URL_COLUMNS, USER_COLUMNS))

    entries = []
    for row in reader:
        password = (row.get(pw_col) or "")
        if not password:
            continue
        site = ((name_col and row.get(name_col)) or (url_col and row.get(url_col)) or "(unnamed)").strip()
        username = ((user_col and row.get(user_col)) or "").strip()
        entries.append(Entry(site, username, password))
    return entries


def audit(entries: list[Entry], lookup=None, progress=None) -> list[Finding]:
    """Check each unique password once, then report per entry, worst first.

    `lookup(password) -> breach count`. Default: the API via a polite cache.
    """
    if lookup is None:
        cache = RangeCache(min_interval=0.1)  # at most ~10 API requests a second
        lookup = lambda pw: check_password(pw, fetch=cache)  # noqa: E731

    groups: dict[str, list[Entry]] = {}
    for e in entries:
        groups.setdefault(e.password, []).append(e)

    findings = []
    for i, (password, group) in enumerate(groups.items(), 1):
        count = lookup(password)
        report = estimate_strength(password)
        for e in group:
            others = [f"{o.site} ({o.username})" if o.username else o.site for o in group if o is not e]
            findings.append(Finding(e.site, e.username, count, report.label, report.score, others))
        if progress:
            progress(i, len(groups))
    findings.sort(key=lambda f: (-f.severity, -f.breach_count, f.site.lower()))
    return findings


def write_report(findings: list[Finding], path: str | Path) -> None:
    """CSV report for a spreadsheet. Contains NO passwords."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["site", "username", "problems", "breach_count", "strength", "reused_with"])
        for x in findings:
            w.writerow([x.site, x.username, "; ".join(x.problems) or "ok",
                        x.breach_count, x.strength, "; ".join(x.reused_with)])


def summarize(findings: list[Finding]) -> dict[str, int]:
    return {
        "entries": len(findings),
        "breached": sum(1 for f in findings if f.breach_count),
        "reused": sum(1 for f in findings if f.reused_with),
        "weak": sum(1 for f in findings if f.score < 3),
        "ok": sum(1 for f in findings if not f.problems),
    }
