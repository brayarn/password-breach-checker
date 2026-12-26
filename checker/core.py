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
import threading
import time
import urllib.request
from collections import OrderedDict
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


class RangeCache:
    """Wraps a fetch function with an in-memory cache and polite pacing.

    - Cached ranges are reused for `ttl` seconds, so checking several passwords
      that share a prefix (or the same one twice) makes only one request.
    - At most `max_entries` ranges are kept; the least recently used goes first.
    - `min_interval` spaces out real network requests (useful for bulk checks).
    - MEMORY ONLY, by design: a cache on disk would leave a record of which
      prefixes you looked up. Everything here disappears when the program exits.
    """

    def __init__(self, fetch=None, ttl: float = 300.0, max_entries: int = 256,
                 min_interval: float = 0.0, clock=time.monotonic, sleep=time.sleep):
        self._fetch = fetch or fetch_range
        self.ttl, self.max_entries, self.min_interval = ttl, max_entries, min_interval
        self._clock, self._sleep = clock, sleep
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._last_request: float | None = None
        self._lock = threading.Lock()
        self.hits = self.misses = 0

    def __call__(self, prefix: str) -> str:
        prefix = prefix.upper()
        with self._lock:
            now = self._clock()
            entry = self._entries.get(prefix)
            if entry and now - entry[0] < self.ttl:
                self._entries.move_to_end(prefix)
                self.hits += 1
                return entry[1]
            self.misses += 1
            if self.min_interval and self._last_request is not None:
                wait = self.min_interval - (now - self._last_request)
                if wait > 0:
                    self._sleep(wait)
            body = self._fetch(prefix)
            self._last_request = self._clock()
            self._entries[prefix] = (self._last_request, body)
            self._entries.move_to_end(prefix)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
            return body

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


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


LABELS = ["Very weak", "Weak", "Fair", "Good", "Strong"]


@dataclass
class StrengthReport:
    score: int                      # 0 (very weak) .. 4 (strong)
    label: str
    entropy_bits: float
    issues: list[str] = field(default_factory=list)
    tips: list[str] = field(default_factory=list)
    engine: str = "basic"           # "zxcvbn" or "basic"
    # Human-readable crack-time estimates (zxcvbn only), keyed by scenario
    crack_times: dict[str, str] = field(default_factory=dict)


# Attack scenarios shown to the user, from zxcvbn's crack_times_display
CRACK_SCENARIOS = {
    "online_throttling_100_per_hour": "Guessing on a login page with rate limits",
    "offline_slow_hashing_1e4_per_second": "Stolen database, slow hash (bcrypt)",
    "offline_fast_hashing_1e10_per_second": "Stolen database, fast hash, GPU rig",
}


def estimate_strength(pw: str) -> StrengthReport:
    """Best available strength estimate.

    Uses zxcvbn (pattern matching against large dictionaries of common
    passwords, names and words) when installed; otherwise falls back to
    the simple built-in entropy heuristic below.
    """
    try:
        from zxcvbn import zxcvbn
    except ImportError:
        return analyze_strength(pw)

    result = zxcvbn(pw[:100])  # zxcvbn slows down sharply on huge inputs
    feedback = result.get("feedback") or {}
    issues = [feedback["warning"]] if feedback.get("warning") else []
    tips = list(feedback.get("suggestions") or [])
    times = result["crack_times_display"]
    score = int(result["score"])
    return StrengthReport(
        score=score,
        label=LABELS[score],
        entropy_bits=round(float(result["guesses_log10"]) * 3.3219, 1),  # log2(guesses)
        issues=issues,
        tips=tips,
        engine="zxcvbn",
        crack_times={label: str(times[key]) for key, label in CRACK_SCENARIOS.items()},
    )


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
