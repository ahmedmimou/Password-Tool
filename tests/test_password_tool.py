"""Tests for password_tool.py. Run from the project root: python -m pytest"""

import math
import string

import pytest

from password_tool import (
    calculate_entropy,
    check_password,
    generate_password,
    get_level,
)


# --- calculate_entropy -------------------------------------------------------

def test_entropy_of_empty_password_is_zero():
    assert calculate_entropy("") == 0.0


def test_entropy_lowercase_only():
    # 8 lowercase letters -> pool of 26 characters
    assert calculate_entropy("abcdefgh") == pytest.approx(8 * math.log2(26))


def test_entropy_all_character_types():
    # lowercase + uppercase + digits + symbols -> pool of 26 + 26 + 10 + 32 = 94
    assert calculate_entropy("Ab1!") == pytest.approx(4 * math.log2(94))


def test_longer_password_has_more_entropy():
    assert calculate_entropy("abcdefghijklmnop") > calculate_entropy("Ab1!Ab1!")


# --- get_level ---------------------------------------------------------------

@pytest.mark.parametrize(
    "entropy, expected",
    [
        (0, "Weak"),
        (39.9, "Weak"),
        (40, "Medium"),
        (59.9, "Medium"),
        (60, "Strong"),
        (120, "Strong"),
    ],
)
def test_get_level(entropy, expected):
    assert get_level(entropy) == expected


# --- check_password ----------------------------------------------------------

def test_common_password_is_weak():
    entropy, level, tips = check_password("password1!")
    assert level == "Weak"
    assert entropy == 0.0
    assert any("common" in tip for tip in tips)


def test_common_password_check_ignores_case():
    _, level, _ = check_password("PASSWORD")
    assert level == "Weak"


def test_short_simple_password_is_weak():
    _, level, _ = check_password("abc")
    assert level == "Weak"


def test_strong_password():
    _, level, _ = check_password("Tr0ub4dor&3xyz")
    assert level == "Strong"


def test_short_password_gets_length_tip():
    _, _, tips = check_password("Ab1!")
    assert any("longer" in tip for tip in tips)


def test_missing_digit_gets_digit_tip():
    _, _, tips = check_password("OnlyLettersHere")
    assert any("digits" in tip for tip in tips)


# --- generate_password -------------------------------------------------------

def test_generated_password_has_requested_length():
    assert len(generate_password(20)) == 20


def test_default_length_is_16():
    assert len(generate_password()) == 16


def test_generated_password_has_all_character_types():
    # Repeat many times: randomness could hide a bug in a single run
    for _ in range(100):
        password = generate_password(12)
        assert any(c.islower() for c in password)
        assert any(c.isupper() for c in password)
        assert any(c.isdigit() for c in password)
        assert any(c in string.punctuation for c in password)


def test_no_symbols_option():
    for _ in range(100):
        password = generate_password(16, use_symbols=False)
        assert not any(c in string.punctuation for c in password)


def test_too_short_length_raises_error():
    with pytest.raises(ValueError):
        generate_password(5)


def test_two_generated_passwords_are_different():
    assert generate_password() != generate_password()


def test_generated_password_is_strong():
    _, level, _ = check_password(generate_password())
    assert level == "Strong"