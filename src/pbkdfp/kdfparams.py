"""PBKDF2 parameter parsing, policy checks and deterministic derivation.

The module models the credential-migration path: a textual parameter spec is
parsed into a dictionary, a policy decides whether the parameters are strong
enough, and single or batched derivations produce lowercase hexadecimal keys.
"""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any, Dict, List

_ALGORITHMS = ("pbkdf2_hmac_sha1", "pbkdf2_hmac_sha256", "pbkdf2_hmac_sha512")
_MIN_DKLEN = 16
_MAX_DKLEN = 64
_MIN_SALT_LEN = 8
_INVALID = "invalid parameters"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_decimal(text: str) -> int:
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError("iterations must be a decimal integer, got %r" % (text,))
    return int(text)


def parse_params(spec: str) -> Dict[str, Any]:
    """Parse one textual parameter spec into its four fields."""
    if not isinstance(spec, str):
        raise ValueError("spec must be a string")
    fields: Dict[str, str] = {}
    for chunk in spec.split(";"):
        if not chunk:
            continue
        name, sep, value = chunk.partition("=")
        if not sep:
            raise ValueError("malformed parameter segment %r" % (chunk,))
        fields[name] = value
    algorithm = fields.get("algorithm", "")
    if algorithm not in _ALGORITHMS:
        raise ValueError("unsupported algorithm %r" % (algorithm,))
    iterations = _parse_decimal(fields.get("iterations", "0"))
    salt = fields.get("salt", "").encode("utf-8")
    dklen = _parse_decimal(fields.get("dklen", "0"))
    return {
        "algorithm": algorithm,
        "iterations": iterations,
        "salt": salt,
        "dklen": dklen,
    }


def check_params(params: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    """Check parsed parameters against a strength policy."""
    if not isinstance(params, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("parameters and policy must be mappings")
    algorithm = params.get("algorithm")
    if algorithm not in _ALGORITHMS:
        raise ValueError("unsupported algorithm %r" % (algorithm,))
    allowed = policy.get("algorithms", _ALGORITHMS)
    if algorithm not in allowed:
        raise ValueError("algorithm %r is not allowed by policy" % (algorithm,))
    iterations = params.get("iterations")
    if not _is_int(iterations) or (iterations > 0 and iterations < 1000):
        raise ValueError("iterations below the supported minimum: %r" % (iterations,))
    salt = params.get("salt")
    if not isinstance(salt, (bytes, bytearray)):
        raise ValueError("salt must be bytes")
    dklen = params.get("dklen")
    if not _is_int(dklen) or dklen < _MIN_DKLEN:
        raise ValueError("derived key length out of range: %r" % (dklen,))
    return {
        "algorithm": algorithm,
        "iterations": iterations,
        "salt_len": len(salt),
        "dklen": dklen,
    }


def derive(password: str, salt: bytes, iterations: int, dklen: int) -> str:
    """Derive one key from a password, salt, iteration count and length."""
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    salt_bytes = bytes(salt) if isinstance(salt, (bytes, bytearray)) else b""
    if len(salt_bytes) < _MIN_SALT_LEN:
        raise ValueError("salt %s is too short for derivation" % salt_bytes.hex())
    if not _is_int(iterations) or iterations < 1:
        raise ValueError("iterations must be positive")
    if not _is_int(dklen) or dklen < _MIN_DKLEN:
        raise ValueError("derived key length out of range")
    raw = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", raw, salt_bytes, iterations, dklen).hex()


def batch_derive(items: Sequence[Mapping[str, Any]]) -> List[str]:
    """Derive one key per item, reusing the batch parameters."""
    results: List[str] = []
    shared_salt: Any = None
    shared_iterations: Any = None
    for item in items:
        if shared_salt is None:
            shared_salt = item["salt"]
        if shared_iterations is None:
            shared_iterations = item["iterations"]
        results.append(
            derive(item["password"], shared_salt, shared_iterations, item["dklen"])
        )
    return results