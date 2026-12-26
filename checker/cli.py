"""Command-line interface.

Usage:
    python -m checker            # prompts for a password (hidden input)
    python -m checker --explain  # also shows the hash split step by step
"""

from __future__ import annotations

import argparse
import getpass
import sys
import urllib.error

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
    args = parser.parse_args(argv)

    password = getpass.getpass("Password to check (input hidden): ")
    if not password:
        print("No password entered.")
        return 2

    if args.explain:
        full = sha1_hex(password)
        prefix, suffix = split_hash(full)
        print("\nHow your password stays private:")
        print(f"  1. SHA-1 hash computed locally:  {full}")
        print(f"  2. Sent to the API (prefix):     {prefix}")
        print(f"  3. Kept on this machine (suffix): {suffix}")
        print("  4. The API returns every suffix that shares the prefix;")
        print("     we look for ours locally.\n")

    exit_code = 0
    if not args.offline:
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


if __name__ == "__main__":
    sys.exit(main())
