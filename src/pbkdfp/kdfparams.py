"""PBKDF2 parameter parsing, policy checks and deterministic derivation.

The module models the credential-migration path: a textual parameter spec is
parsed into a dictionary, a policy decides whether the parameters are strong
enough, and single or batched derivations produce lowercase hexadecimal keys.

Every rejected parameter is reported with the same message.  In particular the
message never contains the salt, so a diagnostic cannot leak credential
material.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, Dict, List

_ALGORITHMS = ("pbkdf2_hmac_sha1", "pbkdf2_hmac_sha256", "pbkdf2_hmac_sha512")
_DEFAULT_ALGORITHM = "pbkdf2_hmac_sha256"
_HASH_NAMES = {
    "pbkdf2_hmac_sha1": "sha1",
    "pbkdf2_hmac_sha256": "sha256",
    "pbkdf2_hmac_sha512": "sha512",
}
_PARAM_KEYS = ("algorithm", "iterations", "salt", "dklen")

_MIN_DKLEN = 16
_MAX_DKLEN = 64
_MIN_SALT_LEN = 8
_MIN_ITERATIONS = 1

#: Text shared by every parameter error.
_INVALID = "invalid parameters"

_HEX_RE = re.compile(r"[0-9a-fA-F]*")


def _invalid() -> ValueError:
    """Return the uniform parameter error (never contains the salt)."""
    return ValueError(_INVALID)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_decimal(text: Any) -> int:
    """Parse an unsigned ASCII decimal integer, rejecting everything else."""
    if (
        not isinstance(text, str)
        or not text
        or not text.isascii()
        or not text.isdigit()
    ):
        raise _invalid()
    try:
        return int(text)
    except ValueError:  # pragma: no cover - only for absurdly long inputs
        raise _invalid() from None


def _parse_salt(text: Any) -> bytes:
    """Decode a hexadecimal salt, rejecting non-hex characters and odd length."""
    if (
        not isinstance(text, str)
        or _HEX_RE.fullmatch(text) is None
        or len(text) % 2 != 0
    ):
        raise _invalid()
    return bytes.fromhex(text)


def parse_params(spec: str) -> Dict[str, Any]:
    """Parse one textual parameter spec into its four fields.

    The spec is a semicolon-separated sequence of ``key=value`` segments.  All
    four keys must occur exactly once; duplicate, unknown, missing and
    malformed segments are rejected.
    """
    if not isinstance(spec, str):
        raise _invalid()

    fields: Dict[str, str] = {}
    for chunk in spec.split(";"):
        if not chunk:
            raise _invalid()
        name, sep, value = chunk.partition("=")
        if not sep or not name:
            raise _invalid()
        if name not in _PARAM_KEYS:
            raise _invalid()
        if name in fields:
            raise _invalid()
        fields[name] = value

    if any(key not in fields for key in _PARAM_KEYS):
        raise _invalid()

    algorithm = fields["algorithm"].lower()
    if algorithm not in _ALGORITHMS:
        raise _invalid()

    iterations = _parse_decimal(fields["iterations"])
    if iterations < _MIN_ITERATIONS:
        raise _invalid()

    salt = _parse_salt(fields["salt"])

    dklen = _parse_decimal(fields["dklen"])
    if not (_MIN_DKLEN <= dklen <= _MAX_DKLEN):
        raise _invalid()

    return {
        "algorithm": algorithm,
        "iterations": iterations,
        "salt": salt,
        "dklen": dklen,
    }


def check_params(params: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Check parsed parameters against a strength policy.

    Iteration and salt-length lower bounds are closed intervals: a value equal
    to the policy minimum is accepted.  The salt lower bound is measured in
    decoded bytes.
    """
    if not isinstance(params, Mapping) or not isinstance(policy, Mapping):
        raise _invalid()

    algorithm = params.get("algorithm")
    if not isinstance(algorithm, str):
        raise _invalid()
    algorithm = algorithm.lower()
    if algorithm not in _ALGORITHMS:
        raise _invalid()

    raw_allowed = policy.get("algorithms", _ALGORITHMS)
    if raw_allowed is None:
        raw_allowed = _ALGORITHMS
    if isinstance(raw_allowed, str) or not isinstance(
        raw_allowed, (list, tuple, set, frozenset)
    ):
        raise _invalid()
    allowed = {item.lower() for item in raw_allowed if isinstance(item, str)}
    if algorithm not in allowed:
        raise _invalid()

    min_iterations = policy.get("min_iterations", _MIN_ITERATIONS)
    if not _is_int(min_iterations) or min_iterations < _MIN_ITERATIONS:
        raise _invalid()
    iterations = params.get("iterations")
    if (
        not _is_int(iterations)
        or iterations < _MIN_ITERATIONS
        or iterations < min_iterations
    ):
        raise _invalid()

    salt = params.get("salt")
    if not isinstance(salt, (bytes, bytearray)):
        raise _invalid()
    salt_bytes = bytes(salt)
    min_salt_len = policy.get("min_salt_len", _MIN_SALT_LEN)
    if not _is_int(min_salt_len) or min_salt_len < 0:
        raise _invalid()
    if len(salt_bytes) < min_salt_len:
        raise _invalid()

    dklen = params.get("dklen")
    if not _is_int(dklen) or not (_MIN_DKLEN <= dklen <= _MAX_DKLEN):
        raise _invalid()

    return {
        "algorithm": algorithm,
        "iterations": iterations,
        "salt_len": len(salt_bytes),
        "dklen": dklen,
    }


def derive(
    password: str,
    salt: bytes,
    iterations: int,
    dklen: int,
    algorithm: str = _DEFAULT_ALGORITHM,
) -> str:
    """Derive one key from a password, salt, iteration count and length.

    The password is NFKC-normalised before UTF-8 encoding, so canonically
    equivalent passwords yield the same key.  The result is lowercase hex.
    """
    if not isinstance(password, str):
        raise _invalid()
    if not isinstance(salt, (bytes, bytearray)):
        raise _invalid()
    salt_bytes = bytes(salt)
    if not _is_int(iterations) or iterations < _MIN_ITERATIONS:
        raise _invalid()
    if not _is_int(dklen) or not (_MIN_DKLEN <= dklen <= _MAX_DKLEN):
        raise _invalid()
    if not isinstance(algorithm, str):
        raise _invalid()
    hash_name = _HASH_NAMES.get(algorithm.lower())
    if hash_name is None:
        raise _invalid()

    normalized = unicodedata.normalize("NFKC", password)
    raw = normalized.encode("utf-8")
    return hashlib.pbkdf2_hmac(hash_name, raw, salt_bytes, iterations, dklen).hex()


def batch_derive(items: Sequence[Mapping[str, Any]]) -> List[str]:
    """Derive one key per item, each item using its own salt and iterations."""
    if isinstance(items, (str, bytes, bytearray)) or not isinstance(items, Sequence):
        raise _invalid()

    results: List[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise _invalid()
        try:
            password = item["password"]
            salt = item["salt"]
            iterations = item["iterations"]
            dklen = item["dklen"]
        except (KeyError, TypeError):
            raise _invalid() from None
        algorithm = item.get("algorithm", _DEFAULT_ALGORITHM)
        results.append(derive(password, salt, iterations, dklen, algorithm))
    return results
