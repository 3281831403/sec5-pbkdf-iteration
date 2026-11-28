"""Contract tests for parameter parsing, policy checks and derivation."""

from __future__ import annotations

import unicodedata

import pytest

from pbkdfp import batch_derive, check_params, derive, parse_params

SALT = bytes(range(16))
OTHER_SALT = bytes(range(16, 32))
SALT_HEX = SALT.hex()
OTHER_SALT_HEX = OTHER_SALT.hex()
POLICY = {"min_iterations": 600000, "min_salt_len": 16}


def spec(**overrides: str) -> str:
    fields = {
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": "600000",
        "salt": SALT_HEX,
        "dklen": "32",
    }
    fields.update(overrides)
    return ";".join("%s=%s" % (key, value) for key, value in fields.items())


# --- parsing -------------------------------------------------------------


def test_parse_decodes_hex_salt_and_lowercases_algorithm() -> None:
    params = parse_params(spec(algorithm="PBKDF2_HMAC_SHA256"))
    assert params == {
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": 600000,
        "salt": SALT,
        "dklen": 32,
    }


def test_parse_rejects_duplicate_keys() -> None:
    with pytest.raises(ValueError):
        parse_params(spec() + ";iterations=1000")


def test_parse_rejects_unknown_keys() -> None:
    with pytest.raises(ValueError):
        parse_params(spec() + ";extra=1")


@pytest.mark.parametrize("key", ["algorithm", "iterations", "salt", "dklen"])
def test_parse_requires_every_key(key: str) -> None:
    fields = {
        "algorithm": "pbkdf2_hmac_sha256",
        "iterations": "600000",
        "salt": SALT_HEX,
        "dklen": "32",
    }
    del fields[key]
    with pytest.raises(ValueError):
        parse_params(";".join("%s=%s" % pair for pair in fields.items()))


@pytest.mark.parametrize("bad_salt", ["zz" * 16, "abc", " 00", SALT_HEX + "0"])
def test_parse_rejects_bad_hex_salt(bad_salt: str) -> None:
    with pytest.raises(ValueError):
        parse_params(spec(salt=bad_salt))


def test_empty_salt_parses_but_fails_policy() -> None:
    params = parse_params(spec(salt=""))
    assert params["salt"] == b""
    with pytest.raises(ValueError):
        check_params(params, POLICY)


def test_parse_normalises_algorithm_case() -> None:
    assert parse_params(spec(algorithm="PbKdF2_HMAC_SHA1"))["algorithm"] == (
        "pbkdf2_hmac_sha1"
    )


@pytest.mark.parametrize("bad_iterations", ["0", "-1", "1.5", "abc", ""])
def test_parse_rejects_non_positive_iterations(bad_iterations: str) -> None:
    with pytest.raises(ValueError):
        parse_params(spec(iterations=bad_iterations))


@pytest.mark.parametrize("bad_dklen", ["15", "65", "0", "-32", "abc"])
def test_parse_rejects_dklen_outside_closed_range(bad_dklen: str) -> None:
    with pytest.raises(ValueError):
        parse_params(spec(dklen=bad_dklen))


@pytest.mark.parametrize("dklen", ["16", "64"])
def test_parse_accepts_dklen_endpoints(dklen: str) -> None:
    assert parse_params(spec(dklen=dklen))["dklen"] == int(dklen)


def test_parameter_errors_share_one_message_and_never_leak_salt() -> None:
    messages = set()
    for bad in (
        spec() + ";extra=1",
        spec(salt="zz" * 16),
        spec(salt=SALT_HEX + "0"),
        spec(iterations="0"),
        spec(dklen="65"),
        spec(algorithm="md5"),
    ):
        with pytest.raises(ValueError) as excinfo:
            parse_params(bad)
        assert SALT_HEX not in str(excinfo.value)
        messages.add(str(excinfo.value))
    assert len(messages) == 1


# --- policy --------------------------------------------------------------


def test_policy_iteration_lower_bound_is_closed() -> None:
    params = parse_params(spec(iterations=str(POLICY["min_iterations"])))
    assert check_params(params, POLICY)["iterations"] == POLICY["min_iterations"]


def test_policy_iteration_below_lower_bound_is_rejected() -> None:
    params = parse_params(spec(iterations=str(POLICY["min_iterations"] - 1)))
    with pytest.raises(ValueError):
        check_params(params, POLICY)


def test_policy_salt_lower_bound_uses_decoded_bytes() -> None:
    short = parse_params(spec(salt="00" * 15))
    with pytest.raises(ValueError):
        check_params(short, POLICY)
    exact = parse_params(spec(salt="00" * 16))
    assert check_params(exact, POLICY)["salt_len"] == 16


def test_policy_algorithm_whitelist_is_enforced() -> None:
    params = parse_params(spec(algorithm="pbkdf2_hmac_sha1"))
    with pytest.raises(ValueError):
        check_params(params, {"algorithms": ["pbkdf2_hmac_sha256"]})


# --- derivation ----------------------------------------------------------


def test_derive_is_deterministic() -> None:
    assert derive("password", SALT, 1200, 32) == derive("password", SALT, 1200, 32)


def test_derive_normalises_nfkc() -> None:
    composed = "pässword"
    decomposed = unicodedata.normalize("NFD", composed)
    assert derive(composed, SALT, 1200, 32) == derive(decomposed, SALT, 1200, 32)


@pytest.mark.parametrize("dklen", [16, 64])
def test_derive_accepts_dklen_endpoints(dklen: int) -> None:
    assert len(derive("password", SALT, 1200, dklen)) == dklen * 2


def test_batch_uses_each_item_salt_and_iterations() -> None:
    items = [
        {"password": "password", "salt": SALT, "iterations": 1200, "dklen": 32},
        {"password": "password", "salt": OTHER_SALT, "iterations": 1300, "dklen": 32},
    ]
    first, second = batch_derive(items)
    assert first == derive("password", SALT, 1200, 32)
    assert second == derive("password", OTHER_SALT, 1300, 32)
    assert first != second
