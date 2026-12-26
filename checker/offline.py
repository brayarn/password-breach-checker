"""Fully offline breach lookups against a downloaded copy of Pwned Passwords.

No network at all: the password, its hash and even the 5-character prefix
stay on this machine.

Two formats are supported, both produced by the official downloader
(https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader):

1. One big file sorted by hash, one `FULL40HEXHASH:COUNT` line per password
   (`haveibeenpwned-downloader pwnedpasswords`).
   It's far too big to load into memory, so we binary-search the file on
   disk: jump to the middle byte, find the next full line, compare, and
   halve the search area. Even a file of tens of gigabytes needs only about
   36 jumps, a few milliseconds.

2. A folder of per-prefix files, like `5BAA6.txt` holding `SUFFIX:COUNT` lines
   (`haveibeenpwned-downloader pwnedpasswords -s false`). We open the one file
   for our prefix and scan it, exactly like the API does.
"""

from __future__ import annotations

import os
from pathlib import Path

from .core import PREFIX_LEN, sha1_hex, split_hash


class OfflineDatabase:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path).expanduser()
        if self.path.is_dir():
            self.kind = "folder"
        elif self.path.is_file():
            self.kind = "sorted-file"
            self.size = self.path.stat().st_size
        else:
            raise FileNotFoundError(f"No breach database at {self.path}")

    # -- public --------------------------------------------------------------

    def looks_sorted(self, samples: int = 64) -> bool:
        """Spot-check that a big file is sorted, because binary search on an unsorted
        file gives wrong answers without any error. Reads `samples` evenly spaced lines."""
        if self.kind != "sorted-file" or self.size == 0:
            return True
        previous = ""
        with open(self.path, "rb") as f:
            for i in range(samples + 1):
                found = _record_from(f, self.size * i // (samples + 1))
                if found is None:
                    break
                if found[0] < previous:
                    return False
                previous = found[0]
        return True

    def count_for_password(self, password: str) -> int:
        return self.count_for_hash(sha1_hex(password))

    def count_for_hash(self, full_hash: str) -> int:
        full_hash = full_hash.strip().upper()
        if len(full_hash) != 40:
            raise ValueError("expected a 40-character SHA-1 hash")
        if self.kind == "folder":
            return self._lookup_folder(full_hash)
        return self._lookup_sorted_file(full_hash)

    # -- folder of range files ----------------------------------------------

    def _lookup_folder(self, full_hash: str) -> int:
        prefix, suffix = split_hash(full_hash)
        range_file = self.path / f"{prefix}.txt"
        if not range_file.exists():
            range_file = self.path / f"{prefix.lower()}.txt"
            if not range_file.exists():
                raise FileNotFoundError(f"Range file {prefix}.txt is missing from {self.path}")
        with open(range_file, encoding="ascii", errors="replace") as f:
            for line in f:
                candidate, _, count = line.strip().partition(":")
                candidate = candidate.upper()
                # Accept both "SUFFIX:COUNT" and "FULLHASH:COUNT" lines
                if candidate == suffix or candidate == full_hash:
                    return _to_int(count)
        return 0

    # -- one big sorted file: binary search on disk -------------------------

    def _lookup_sorted_file(self, target: str) -> int:
        with open(self.path, "rb") as f:
            lo, hi = 0, self.size
            # Invariant: the first line whose hash is >= target starts at or after `lo`,
            # and the record found from `hi` is >= target (or the end of the file).
            while lo < hi:
                mid = (lo + hi) // 2
                found = _record_from(f, mid)
                if found is None or found[0] >= target:
                    hi = mid
                else:
                    lo = mid + 1
            found = _record_from(f, lo)
        if found and found[0] == target:
            return found[1]
        return 0


def _record_from(f, pos: int) -> tuple[str, int] | None:
    """Return (hash, count) of the first complete line starting at or after `pos`."""
    if pos == 0:
        f.seek(0)
    else:
        f.seek(pos - 1)
        f.readline()  # finish the line we landed in (just "\n" if pos is a line start)
    while True:
        raw = f.readline()
        if not raw:
            return None  # past the last line
        line = raw.decode("ascii", errors="replace").strip()
        if not line:
            continue  # tolerate blank lines
        candidate, _, count = line.partition(":")
        return candidate.upper(), _to_int(count)


def _to_int(text: str) -> int:
    try:
        return int(text.strip())
    except ValueError:
        return 0


__all__ = ["OfflineDatabase", "PREFIX_LEN"]
