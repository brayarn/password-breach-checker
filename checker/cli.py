"""Command-line interface.

Usage:
    python -m checker                       # check a password (hidden input)
    python -m checker --explain             # also show the hash split step by step
    python -m checker --generate            # make a strong passphrase
    python -m checker --generate password   # make a random password instead
    python -m checker --db pwnedpasswords.txt   # check fully offline against a downloaded list
"""

from __future__ import annotations

import argparse
import getpass
import sys
import urllib.error

from .offline import OfflineDatabase
from .generator import generate_passphrase, generate_password
from .core import check_password, estimate_strength, fetch_range, sha1_hex, split_hash


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="checker",
        description="Check a password against known breaches without revealing it.",
    )
    parser.add_argument("--explain", action="store_true",
                        help="show what is (and isn't) sent to the API")
    parser.add_argument("--offline", action="store_true",
                        help="skip the breach lookup; strength analysis only")
    parser.add_argument("--db", metavar="PATH",
                        help="check against a downloaded Pwned Passwords file or folder (no network at all)")
    gen = parser.add_argument_group("generator")
    gen.add_argument("--generate", nargs="?", const="passphrase", choices=["passphrase", "password"],
                     help="generate a strong passphrase (default) or random password")
    gen.add_argument("--words", type=int, default=5, help="words in a passphrase (default 5)")
    gen.add_argument("--length", type=int, default=20, help="length of a random password (default 20)")
    gen.add_argument("--no-symbols", action="store_true", help="random password without symbols")
    gen.add_argument("--count", type=int, default=1, help="how many to generate (default 1)")
    args = parser.parse_args(argv)

    if args.generate:
        return run_generator(args)

    db = None
    if args.db:
        try:
            db = OfflineDatabase(args.db)
        except FileNotFoundError as exc:
            print(exc)
            return 2
        if not db.looks_sorted():
            print(f"{args.db} doesn't look sorted by hash, so offline lookups would be wrong.")
            print("Use the downloader's default single-file output, or a folder of range files (-s false).")
            return 2

    password = getpass.getpass("Password to check (input hidden): ")
    if not password:
        print("No password entered.")
        return 2

    if args.explain and db:
        print(f"\nOffline mode: comparing the full hash against {db.path} on this machine.")
        print("Nothing is sent anywhere, not even the 5-character prefix.\n")
    elif args.explain:
        full = sha1_hex(password)
        prefix, suffix = split_hash(full)
        print("\nHow your password stays private:")
        print(f"  1. SHA-1 hash computed locally:  {full}")
        print(f"  2. Sent to the API (prefix):     {prefix}")
        print(f"  3. Kept on this machine (suffix): {suffix}")
        print("  4. The API returns every suffix that shares the prefix;")
        print("     we look for ours locally.\n")

    exit_code = 0
    if db:
        count = db.count_for_password(password)
        if count:
            print(f"BREACHED: seen {count:,} times in known data breaches. Do not use it.")
            exit_code = 1
        else:
            print("Not found in your downloaded breach list. (That alone doesn't make it strong.)")
    elif not args.offline:
        try:
            count = check_password(password, fetch=fetch_range)
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"Could not reach the breach API: {exc}")
            print("Tip: run with --offline for the strength check only.")
            return 3
        if count:
            print(f"BREACHED: seen {count:,} times in known data breaches. Do not use it.")
            exit_code = 1
        else:
            print("Not found in known breaches. (That alone doesn't make it strong.)")

    report = estimate_strength(password)
    print(f"\nStrength: {report.label} ({report.score}/4, ~{report.entropy_bits} bits, via {report.engine})")
    if report.crack_times:
        print("Estimated time to crack:")
        for scenario, when in report.crack_times.items():
            print(f"  {scenario:<45} {when}")
    for issue in report.issues:
        print(f"  - {issue}")
    if report.tips:
        print("Tips:")
        for tip in report.tips:
            print(f"  * {tip}")
    if report.engine == "basic":
        print("\n(Install zxcvbn for a much better estimate: pip install zxcvbn)")
    return exit_code


def run_generator(args) -> int:
    try:
        for _ in range(max(1, min(args.count, 50))):
            if args.generate == "passphrase":
                secret, bits = generate_passphrase(words=args.words)
            else:
                secret, bits = generate_password(length=args.length, symbols=not args.no_symbols)
            print(secret)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2
    report = estimate_strength(secret)
    each = " each" if args.count > 1 else ""
    print(f"\n~{bits} bits of real randomness{each}.", end=" ")
    if report.crack_times:
        fast = report.crack_times["Stolen database, fast hash, GPU rig"]
        print(f"Even against a GPU rig and a fast hash: {fast}.")
    else:
        print()
    print("Store it in a password manager. Nothing generated here is saved or sent anywhere.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
