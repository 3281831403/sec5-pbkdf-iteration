"""Public smoke tests for PBKDF2 parameter parsing and strength policy."""

from __future__ import annotations

import pytest

from pbkdfp import batch_derive, check_params, derive, parse_params

SALT = bytes(range(16))
OTHER_SALT = bytes(range(16, 32))
SPEC = (
    "algorithm=pbkdf2_hmac_sha256;iterations=200000;"
    "salt=000102030405060708090a0b0c0d0e0f;dklen=32"
)
POLICY = {"min_iterations": 600000, "min_salt_len": 16}


def test_salt_segment_is_hexadecimal_encoded() -> None:
    params = parse_params(SPEC)
    assert params["salt"] == SALT
    assert params["algorithm"] == "pbkdf2_hmac_sha256"
    assert params["iterations"] == 200000


def test_iterations_below_the_policy_are_rejected() -> None:
    params = {
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": 1000,
        "salt": SALT,
        "dklen": 32,
    }
    with pytest.raises(ValueError):
        check_params(params, POLICY)


def test_derived_key_length_is_capped() -> None:
    with pytest.raises(ValueError):
        derive("password", SALT, 1200, 128)


def test_batch_derive_uses_each_salt() -> None:
    items = [
        {"password": "password", "salt": SALT, "iterations": 1200, "dklen": 32},
        {"password": "password", "salt": OTHER_SALT, "iterations": 1200, "dklen": 32},
    ]
    first, second = batch_derive(items)
    assert first != second


def test_unknown_parameter_keys_are_rejected() -> None:
    with pytest.raises(ValueError):
        parse_params(SPEC + ";extra=1")