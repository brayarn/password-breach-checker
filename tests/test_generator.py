"""Generator tests: structure, character rules, and that only `secrets` is used."""

import math
import string

import pytest

from checker import generator
from checker.generator import AMBIGUOUS, SYMBOLS, generate_passphrase, generate_password, load_wordlist


def test_wordlist_is_the_full_eff_list():
    words = load_wordlist()
    assert len(words) == 7776 == 6 ** 5
    assert len(set(words)) == 7776


def test_passphrase_shape_and_entropy():
    phrase, bits = generate_passphrase(words=5)
    parts = phrase.split("-")
    assert len(parts) >= 5  # a few EFF words contain hyphens, e.g. "t-shirt"
    assert sum(c.isdigit() for c in phrase) == 1
    expected = 5 * math.log2(7776) + math.log2(5) + math.log2(10)
    assert bits == round(expected, 1)
    assert bits > 64


def test_passphrase_rejects_too_few_words():
    with pytest.raises(ValueError):
        generate_passphrase(words=2)


@pytest.mark.parametrize("length", [8, 20, 64])
def test_password_has_every_character_group(length):
    for _ in range(50):
        pw, _ = generate_password(length=length)
        assert len(pw) == length
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in SYMBOLS for c in pw)
        assert not AMBIGUOUS & set(pw)


def test_password_without_symbols():
    pw, _ = generate_password(length=30, symbols=False)
    assert pw.isalnum()


def test_results_are_not_repeated():
    assert len({generate_passphrase()[0] for _ in range(200)}) == 200
    assert len({generate_password()[0] for _ in range(200)}) == 200


def test_never_uses_the_insecure_random_module():
    source = open(generator.__file__, encoding="utf-8").read()
    assert "import random" not in source and "from random" not in source
