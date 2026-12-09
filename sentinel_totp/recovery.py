"""One-time recovery code generation and constant-time KDF verification.

Supports both PBKDF2-HMAC-SHA256 (>=200k iterations, default) and memory-hard
stdlib ``scrypt`` (recommended for GPU/ASIC-resistant hardening).
Enforces strict upper and lower work-factor bounds and input length caps to
defend against weak-hash downgrade and KDF CPU/memory DoS (CWE-400).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Literal, Sequence

# 32-character unambiguous alphabet (omits 0, 1, I, O) -> 5 bits per character.
_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
DEFAULT_RECOVERY_COUNT: int = 8
DEFAULT_CODE_GROUPS: int = 3
DEFAULT_GROUP_LENGTH: int = 4  # 12 chars = 60 bits of entropy
HARDENED_256_CODE_GROUPS: int = 6
HARDENED_256_GROUP_LENGTH: int = 4  # 24 chars = 120 bits of entropy

DEFAULT_PBKDF2_ITERATIONS: int = 210_000
OWASP_PBKDF2_ITERATIONS: int = 600_000
MIN_PBKDF2_ITERATIONS: int = 200_000
MAX_PBKDF2_ITERATIONS: int = 5_000_000

# Stdlib scrypt defaults (N=32768, r=8, p=1 -> 32 MiB memory-hard cost)
DEFAULT_SCRYPT_N: int = 32_768
DEFAULT_SCRYPT_R: int = 8
DEFAULT_SCRYPT_P: int = 1
MIN_SCRYPT_N: int = 16_384
MAX_SCRYPT_N: int = 131_072
MIN_SCRYPT_R: int = 8
MAX_SCRYPT_R: int = 16
MIN_SCRYPT_P: int = 1
MAX_SCRYPT_P: int = 4
_SCRYPT_MAXMEM: int = 128 * 1024 * 1024  # 128 MiB safety ceiling

MAX_RECOVERY_CODE_LEN: int = 128
SALT_BYTES: int = 16
DK_BYTES: int = 32
_PBKDF2_SCHEME = "pbkdf2_sha256"
_SCRYPT_SCHEME = "scrypt"

RecoveryKdf = Literal["pbkdf2_sha256", "scrypt"]


def _is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def normalize_recovery_code(code: str) -> str:
    """Normalize user-entered recovery code by removing separators and uppercasing.

    Returns an empty string if ``code`` is not a string or exceeds
    ``MAX_RECOVERY_CODE_LEN`` (KDF DoS guard).
    """
    if not isinstance(code, str) or len(code) > MAX_RECOVERY_CODE_LEN:
        return ""
    return "".join(code.split()).replace("-", "").upper()


def generate_recovery_codes(
    count: int = DEFAULT_RECOVERY_COUNT,
    *,
    groups: int = DEFAULT_CODE_GROUPS,
    group_length: int = DEFAULT_GROUP_LENGTH,
) -> list[str]:
    """Generate ``count`` high-entropy one-time recovery codes."""
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0 or count > 64:
        raise ValueError(f"count must be an integer between 1 and 64; got {count!r}")
    if isinstance(groups, bool) or not isinstance(groups, int) or groups <= 0 or groups > 12:
        raise ValueError(f"groups must be an integer between 1 and 12; got {groups!r}")
    if (
        isinstance(group_length, bool)
        or not isinstance(group_length, int)
        or group_length <= 0
        or group_length > 12
    ):
        raise ValueError(f"group_length must be an integer between 1 and 12; got {group_length!r}")

    codes: list[str] = []
    seen: set[str] = set()
    while len(codes) < count:
        parts = [
            "".join(secrets.choice(_ALPHABET) for _ in range(group_length))
            for _ in range(groups)
        ]
        formatted = "-".join(parts)
        if formatted not in seen:
            seen.add(formatted)
            codes.append(formatted)
    return codes


def hash_recovery_code(
    code: str,
    *,
    kdf: RecoveryKdf = "pbkdf2_sha256",
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    scrypt_n: int = DEFAULT_SCRYPT_N,
    scrypt_r: int = DEFAULT_SCRYPT_R,
    scrypt_p: int = DEFAULT_SCRYPT_P,
    salt: bytes | None = None,
) -> str:
    """Hash a single recovery code with a unique per-code salt.

    Supported KDFs (both pure Python stdlib):
    - ``pbkdf2_sha256``: ``pbkdf2_sha256$<iterations>$<salt_hex>$<digest_hex>``
    - ``scrypt``: ``scrypt$<N>$<r>$<p>$<salt_hex>$<digest_hex>`` (memory-hard)
    """
    normalized = normalize_recovery_code(code)
    if not normalized:
        raise ValueError("Recovery code must be non-empty and within maximum length")

    actual_salt = secrets.token_bytes(SALT_BYTES) if salt is None else bytes(salt)
    if len(actual_salt) < SALT_BYTES:
        raise ValueError(f"salt must be at least {SALT_BYTES} bytes")

    if kdf == _PBKDF2_SCHEME:
        if (
            isinstance(iterations, bool)
            or not isinstance(iterations, int)
            or iterations < MIN_PBKDF2_ITERATIONS
            or iterations > MAX_PBKDF2_ITERATIONS
        ):
            raise ValueError(
                f"iterations must be an integer between {MIN_PBKDF2_ITERATIONS} and "
                f"{MAX_PBKDF2_ITERATIONS}; got {iterations!r}"
            )
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            normalized.encode("utf-8"),
            actual_salt,
            iterations,
            dklen=DK_BYTES,
        )
        return f"{_PBKDF2_SCHEME}${iterations}${actual_salt.hex()}${digest.hex()}"

    if kdf == _SCRYPT_SCHEME:
        if (
            isinstance(scrypt_n, bool)
            or not isinstance(scrypt_n, int)
            or not _is_power_of_two(scrypt_n)
            or scrypt_n < MIN_SCRYPT_N
            or scrypt_n > MAX_SCRYPT_N
        ):
            raise ValueError(
                f"scrypt_n must be a power of two between {MIN_SCRYPT_N} and {MAX_SCRYPT_N}"
            )
        if (
            isinstance(scrypt_r, bool)
            or not isinstance(scrypt_r, int)
            or scrypt_r < MIN_SCRYPT_R
            or scrypt_r > MAX_SCRYPT_R
        ):
            raise ValueError(f"scrypt_r must be between {MIN_SCRYPT_R} and {MAX_SCRYPT_R}")
        if (
            isinstance(scrypt_p, bool)
            or not isinstance(scrypt_p, int)
            or scrypt_p < MIN_SCRYPT_P
            or scrypt_p > MAX_SCRYPT_P
        ):
            raise ValueError(f"scrypt_p must be between {MIN_SCRYPT_P} and {MAX_SCRYPT_P}")

        digest = hashlib.scrypt(
            normalized.encode("utf-8"),
            salt=actual_salt,
            n=scrypt_n,
            r=scrypt_r,
            p=scrypt_p,
            maxmem=_SCRYPT_MAXMEM,
            dklen=DK_BYTES,
        )
        return f"{_SCRYPT_SCHEME}${scrypt_n}${scrypt_r}${scrypt_p}${actual_salt.hex()}${digest.hex()}"

    raise ValueError(f"Unsupported recovery KDF {kdf!r}; expected 'pbkdf2_sha256' or 'scrypt'")


def verify_recovery_code_hash(code: str, stored_hash: str) -> bool:
    """Verify a candidate recovery code against a stored hash in constant time."""
    normalized = normalize_recovery_code(code)
    if not normalized or not isinstance(stored_hash, str) or len(stored_hash) > 512:
        return False

    parts = stored_hash.split("$")
    if not parts:
        return False

    scheme = parts[0]
    if scheme == _PBKDF2_SCHEME:
        if len(parts) != 4:
            return False
        _, iter_str, salt_hex, expected_hex = parts
        try:
            iterations = int(iter_str)
            if iterations < MIN_PBKDF2_ITERATIONS or iterations > MAX_PBKDF2_ITERATIONS:
                return False
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(expected_hex)
        except ValueError:
            return False

        if len(salt) < SALT_BYTES or len(expected) != DK_BYTES:
            return False

        computed = hashlib.pbkdf2_hmac(
            "sha256",
            normalized.encode("utf-8"),
            salt,
            iterations,
            dklen=DK_BYTES,
        )
        return hmac.compare_digest(computed, expected)

    if scheme == _SCRYPT_SCHEME:
        if len(parts) != 6:
            return False
        _, n_str, r_str, p_str, salt_hex, expected_hex = parts
        try:
            n_val = int(n_str)
            r_val = int(r_str)
            p_val = int(p_str)
            if (
                not _is_power_of_two(n_val)
                or n_val < MIN_SCRYPT_N
                or n_val > MAX_SCRYPT_N
                or r_val < MIN_SCRYPT_R
                or r_val > MAX_SCRYPT_R
                or p_val < MIN_SCRYPT_P
                or p_val > MAX_SCRYPT_P
            ):
                return False
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(expected_hex)
        except ValueError:
            return False

        if len(salt) < SALT_BYTES or len(expected) != DK_BYTES:
            return False

        computed = hashlib.scrypt(
            normalized.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=r_val,
            p=p_val,
            maxmem=_SCRYPT_MAXMEM,
            dklen=DK_BYTES,
        )
        return hmac.compare_digest(computed, expected)

    return False


def consume_recovery_code(
    code: str,
    stored_hashes: Sequence[str],
) -> tuple[bool, list[str]]:
    """Verify and consume one recovery code from a sequence of stored hashes.

    Evaluates every stored hash without early return so verification time does not
    leak which index matched. Returns ``(matched, remaining_hashes)``.
    """
    normalized = normalize_recovery_code(code)
    if not normalized or not stored_hashes:
        return False, list(stored_hashes)

    matched_index: int | None = None
    for idx, stored in enumerate(stored_hashes):
        if verify_recovery_code_hash(normalized, stored):
            matched_index = idx

    if matched_index is None:
        return False, list(stored_hashes)

    remaining = [h for i, h in enumerate(stored_hashes) if i != matched_index]
    return True, remaining
