"""Offline database tests on generated data: no downloads, no network."""

import hashlib
import random

import pytest

from checker.offline import OfflineDatabase


def _sha1(text):
    return hashlib.sha1(text.encode()).hexdigest().upper()


@pytest.fixture(scope="module")
def records():
    rng = random.Random(42)
    known = {_sha1(p): c for p, c in [("password", 10434004), ("123456", 42000000), ("letmein", 600000)]}
    data = dict(known)
    while len(data) < 5000:
        data["%040X" % rng.getrandbits(160)] = rng.randint(1, 10_000)
    return dict(sorted(data.items()))


def _write_sorted(path, records, newline="\n", lowercase=False):
    with open(path, "w", newline="") as f:
        for h, c in records.items():
            f.write(f"{h.lower() if lowercase else h}:{c}{newline}")
    return path


@pytest.mark.parametrize("newline,lowercase", [("\n", False), ("\r\n", False), ("\n", True)])
def test_sorted_file_finds_every_record(tmp_path, records, newline, lowercase):
    db = OfflineDatabase(_write_sorted(tmp_path / "hibp.txt", records, newline, lowercase))
    assert db.kind == "sorted-file" and db.looks_sorted()
    for h, c in records.items():
        assert db.count_for_hash(h) == c


def test_sorted_file_edges_and_misses(tmp_path, records):
    db = OfflineDatabase(_write_sorted(tmp_path / "hibp.txt", records))
    hashes = list(records)
    assert db.count_for_hash(hashes[0]) == records[hashes[0]]     # first line
    assert db.count_for_hash(hashes[-1]) == records[hashes[-1]]   # last line
    assert db.count_for_hash("0" * 40) == 0                       # before everything
    assert db.count_for_hash("F" * 40) == 0                       # after everything
    rng = random.Random(7)
    for _ in range(500):
        miss = "%040X" % rng.getrandbits(160)
        if miss not in records:
            assert db.count_for_hash(miss) == 0


def test_real_passwords(tmp_path, records):
    db = OfflineDatabase(_write_sorted(tmp_path / "hibp.txt", records))
    assert db.count_for_password("password") == 10434004
    assert db.count_for_password("123456") == 42000000
    assert db.count_for_password("tangerine-Orbit-52-velvet-Kayak") == 0


def test_folder_of_range_files(tmp_path, records):
    folder = tmp_path / "hashes"
    folder.mkdir()
    by_prefix = {}
    for h, c in records.items():
        by_prefix.setdefault(h[:5], []).append(f"{h[5:]}:{c}")
    for prefix, lines in by_prefix.items():
        (folder / f"{prefix}.txt").write_text("\r\n".join(lines))
    db = OfflineDatabase(folder)
    assert db.kind == "folder"
    assert db.count_for_password("password") == 10434004
    assert db.count_for_hash(next(iter(records))) == next(iter(records.values()))


def test_unsorted_file_is_detected(tmp_path, records):
    shuffled = list(records.items())
    random.Random(1).shuffle(shuffled)
    db = OfflineDatabase(_write_sorted(tmp_path / "bad.txt", dict(shuffled)))
    assert not db.looks_sorted()


def test_missing_database(tmp_path):
    with pytest.raises(FileNotFoundError):
        OfflineDatabase(tmp_path / "nope.txt")
