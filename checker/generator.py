"""Secure password and passphrase generation.

Everything random here comes from the `secrets` module, which uses the
operating system's cryptographically secure random number generator.
Never use the `random` module for passwords: its output is predictable
once an attacker has seen enough of it.
"""

from __future__ import annotations

import math
import secrets
import string
from functools import lru_cache
from importlib import resources

SYMBOLS = "!@#$%^&*-_=+?"
# Characters that are easy to misread (l/1/I, O/0) are left out of random passwords
AMBIGUOUS = set("l1IO0")


@lru_cache(maxsize=1)
def load_wordlist() -> tuple[str, ...]:
    """The EFF large wordlist: 7,776 common, easy-to-type, distinct words.

    7,776 = 6^5, so each word can also be picked by rolling five dice.
    """
    text = resources.files("checker").joinpath("data/eff_large_wordlist.txt").read_text("utf-8")
    words = tuple(text.split())
    if len(words) != 7776 or len(set(words)) != 7776:
        raise RuntimeError("wordlist is corrupted: expected 7,776 unique words")
    return words


def generate_passphrase(words: int = 5, separator: str = "-",
                        capitalize: bool = True, add_number: bool = True) -> tuple[str, float]:
    """Return (passphrase, entropy_bits).

    Entropy only counts the randomness we actually add: which words were
    picked, plus where the digit went and which digit it was. Capitalizing
    every word adds nothing, because it's predictable; it's there so the
    result passes "must contain an uppercase letter" rules.
    """
    if not 3 <= words <= 20:
        raise ValueError("words must be between 3 and 20")
    wordlist = load_wordlist()
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    bits = words * math.log2(len(wordlist))
    if add_number:
        i = secrets.randbelow(words)
        chosen[i] += str(secrets.randbelow(10))
        bits += math.log2(words) + math.log2(10)
    return separator.join(chosen), round(bits, 1)


def generate_password(length: int = 20, symbols: bool = True) -> tuple[str, float]:
    """Return (random_password, entropy_bits).

    Guarantees at least one lowercase, uppercase, digit (and symbol if
    enabled), because many sites require them.
    """
    if not 8 <= length <= 128:
        raise ValueError("length must be between 8 and 128")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    groups = ["".join(c for c in g if c not in AMBIGUOUS) for g in groups]
    alphabet = "".join(groups)

    chars = [secrets.choice(g) for g in groups]                # one from each group
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)                       # so required ones aren't always first
    # Slightly generous estimate: the "one of each group" rule removes a sliver of possibilities
    bits = length * math.log2(len(alphabet))
    return "".join(chars), round(bits, 1)
