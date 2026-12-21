"""Core logic: k-anonymity breach lookup + password strength analysis.

The full password never leaves this machine. We SHA-1 hash it locally,
send only the first 5 hex characters of the hash to the Pwned Passwords
range API, and compare the returned suffixes locally.
"""

from __future__ import annotations

import hashlib
import math
import re
import string
import urllib.request
from dataclasses import dataclass, field

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "password-breach-checker (educational project)"
PREFIX_LEN = 5


# ---------------------------------------------------------------------------
# Breach lookup
# ---------------------------------------------------------------------------

def sha1_hex(password: str) -> str:
    """Return the uppercase SHA-1 hex digest of a password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(full_hash: str) -> tuple[str, str]:
    """Split a hash into the 5-char prefix (sent) and suffix (kept local)."""
    return full_hash[:PREFIX_LEN], full_hash[PREFIX_LEN:]


def fetch_range(prefix: str, timeout: float = 10.0) -> str:
    """Fetch all hash suffixes that share this prefix.

    `Add-Padding: true` makes the API add fake entries so the response
    size doesn't hint at which prefix was requested.
    """
    if not re.fullmatch(r"[0-9A-F]{5}", prefix):
        raise ValueError("prefix must be 5 uppercase hex characters")
    req = urllib.request.Request(
        API_URL.format(prefix=prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def count_in_range(suffix: str, range_body: str) -> int:
    """Find our suffix in the API response. Returns breach count (0 = not found).

    Each line looks like 'SUFFIX:COUNT'. Padding lines have a count of 0.
    """
    suffix = suffix.upper()
    for line in range_body.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate.upper() == suffix:
            try:
                return int(count)
            except ValueError:
                return 0
    return 0


def check_password(password: str, fetch=fetch_range) -> int:
    """Return how many times this password appears in known breaches."""
    prefix, suffix = split_hash(sha1_hex(password))
    return count_in_range(suffix, fetch(prefix))


# ---------------------------------------------------------------------------
# Strength analysis
# ---------------------------------------------------------------------------

COMMON_WORDS = {
    "password", "passw0rd", "qwerty", "letmein", "welcome", "admin", "login",
    "monkey", "dragon", "master", "football", "baseball", "iloveyou",
    "sunshine", "princess", "shadow", "superman", "trustno1", "abc123",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


@dataclass
class StrengthReport:
    score: int                      # 0 (very weak) .. 4 (strong)
    label: str
    entropy_bits: float
    issues: list[str] = field(default_factory=list)
    tips: list[str] = field(default_factory=list)


def _charset_size(pw: str) -> int:
    size = 0
    if any(c.islower() for c in pw):
        size += 26
    if any(c.isupper() for c in pw):
        size += 26
    if any(c.isdigit() for c in pw):
        size += 10
    if any(c in string.punctuation or c == " " for c in pw):
        size += 33
    if any(ord(c) > 127 for c in pw):
        size += 100
    return size


def _has_sequence(pw: str, run: int = 4) -> bool:
    low = pw.lower()
    for row in KEYBOARD_ROWS + [string.ascii_lowercase]:
        for i in range(len(row) - run + 1):
            chunk = row[i:i + run]
            if chunk in low or chunk[::-1] in low:
                return True
    return False


def analyze_strength(pw: str) -> StrengthReport:
    issues: list[str] = []
    tips: list[str] = []

    entropy = len(pw) * math.log2(_charset_size(pw)) if pw else 0.0

    if len(pw) < 8:
        issues.append(f"Only {len(pw)} characters long")
        tips.append("Use at least 12 characters; a passphrase of 4+ random words works well")
    elif len(pw) < 12:
        issues.append("Shorter than 12 characters")
        tips.append("Add a few more characters or words")

    low = pw.lower()
    leet = low.translate(str.maketrans("0134@$5!", "oieaassi"))
    if any(w in low or w in leet for w in COMMON_WORDS):
        issues.append("Contains a very common password word")
        tips.append("Avoid well-known words like 'password' or 'qwerty', even with symbol swaps")
        entropy = min(entropy, 20)

    if re.search(r"(.)\1{2,}", pw):
        issues.append("Repeats the same character 3+ times")
        entropy *= 0.8

    if _has_sequence(pw):
        issues.append("Contains a keyboard or alphabet sequence (like 'abcd' or 'qwer')")
        entropy *= 0.8

    if re.search(r"(19|20)\d{2}", pw):
        issues.append("Contains what looks like a year")
        tips.append("Years and birthdays are easy to guess")

    if pw and _charset_size(pw) <= 26:
        tips.append("Mix in uppercase letters, numbers or symbols, or make it longer")

    if entropy < 28:
        score, label = 0, "Very weak"
    elif entropy < 36:
        score, label = 1, "Weak"
    elif entropy < 60:
        score, label = 2, "Fair"
    elif entropy < 80:
        score, label = 3, "Good"
    else:
        score, label = 4, "Strong"

    if not tips and score < 4:
        tips.append("Use a password manager to generate and store long random passwords")

    return StrengthReport(score, label, round(entropy, 1), issues, tips)
