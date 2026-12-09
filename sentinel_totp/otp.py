"""Core RFC 4226 (HOTP) and RFC 6238 (TOTP) primitives.

Pure Python standard library implementation with zero external dependencies.
Hardened against timing side-channels (CWE-208), input/control-character
injection (CWE-20/CWE-74), and CPU resource exhaustion (CWE-400).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import struct
import time
from typing import Callable
from urllib.parse import quote, urlencode

SUPPORTED_ALGORITHMS: dict[str, Callable[[], hashlib._Hash]] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}

SUPPORTED_DIGITS: frozenset[int] = frozenset({6, 7, 8})
DEFAULT_SECRET_BYTES: int = 20  # 160 bits (RFC 4226 recommended)
HARDENED_256_SECRET_BYTES: int = 32  # 256 bits (~128-bit Grover security margin)
MIN_SECRET_BYTES: int = 10  # 80 bits minimum (RFC 4226 Section 4)
MAX_SECRET_BYTES: int = 128  # 1024 bits upper cap (DoS guard)
MAX_SECRET_STR_LEN: int = 512
MAX_WINDOW: int = 10
MAX_ISSUER_LEN: int = 128
MAX_ACCOUNT_NAME_LEN: int = 256
MAX_CODE_LEN: int = 32
DEFAULT_PERIOD: int = 30
DEFAULT_DIGITS: int = 6
DEFAULT_ALGORITHM: str = "SHA1"
DEFAULT_WINDOW: int = 1


def _reject_control_chars(value: str, field_name: str) -> None:
    """Reject ASCII control characters (including CR/LF/NUL) to prevent injection."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{field_name} must not contain control characters")


def normalize_algorithm(algorithm: str) -> str:
    """Validate and normalize a hash algorithm name to 'SHA1', 'SHA256', or 'SHA512'."""
    if not isinstance(algorithm, str):
        raise ValueError(f"Unsupported algorithm: {algorithm!r}")
    normalized = algorithm.strip().upper().replace("-", "").replace("_", "")
    if normalized not in SUPPORTED_ALGORITHMS:
        allowed = ", ".join(sorted(SUPPORTED_ALGORITHMS))
        raise ValueError(f"Unsupported algorithm {algorithm!r}; expected one of: {allowed}")
    return normalized


def validate_digits(digits: int) -> int:
    """Validate OTP digit length (6, 7, or 8)."""
    if isinstance(digits, bool) or not isinstance(digits, int) or digits not in SUPPORTED_DIGITS:
        raise ValueError(f"digits must be 6, 7, or 8; got {digits!r}")
    return digits


def validate_period(period: int) -> int:
    """Validate TOTP time-step period in seconds."""
    if isinstance(period, bool) or not isinstance(period, int) or period <= 0:
        raise ValueError(f"period must be a positive integer; got {period!r}")
    return period


def validate_window(window: int) -> int:
    """Validate TOTP drift window within safe CPU bounds."""
    if isinstance(window, bool) or not isinstance(window, int) or window < 0 or window > MAX_WINDOW:
        raise ValueError(f"window must be an integer between 0 and {MAX_WINDOW}; got {window!r}")
    return window


def generate_secret(num_bytes: int = DEFAULT_SECRET_BYTES) -> str:
    """Generate a cryptographically secure, unpadded Base32-encoded shared secret.

    Defaults to 20 random bytes (160 bits). Pass ``num_bytes=32`` (256 bits) for
    roughly a 128-bit security margin against Grover search.
    """
    if (
        isinstance(num_bytes, bool)
        or not isinstance(num_bytes, int)
        or num_bytes < MIN_SECRET_BYTES
        or num_bytes > MAX_SECRET_BYTES
    ):
        raise ValueError(
            f"num_bytes must be an integer between {MIN_SECRET_BYTES} and {MAX_SECRET_BYTES}; "
            f"got {num_bytes!r}"
        )
    raw = secrets.token_bytes(num_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def format_secret_manual(secret: str, *, group_size: int = 4, separator: str = " ") -> str:
    """Format a Base32 secret into human-readable groups for manual authenticator entry.

    Example: ``'JBSWY3DPEHPK3PXP'`` -> ``'JBSW Y3DP EHPK 3PXP'``.
    """
    if isinstance(group_size, bool) or not isinstance(group_size, int) or group_size <= 0:
        raise ValueError(f"group_size must be a positive integer; got {group_size!r}")
    if not isinstance(separator, str) or not separator:
        raise ValueError("separator must be a non-empty string")
    raw = decode_secret(secret)
    canonical = base64.b32encode(raw).decode("ascii").rstrip("=")
    return separator.join(canonical[i : i + group_size] for i in range(0, len(canonical), group_size))


def decode_secret(secret: str | bytes) -> bytes:
    """Decode a Base32 secret string (or accept raw bytes directly)."""
    if isinstance(secret, (bytes, bytearray)):
        if not secret:
            raise ValueError("Secret bytes must not be empty")
        if len(secret) > MAX_SECRET_BYTES:
            raise ValueError(f"Secret exceeds maximum length of {MAX_SECRET_BYTES} bytes")
        return bytes(secret)
    if not isinstance(secret, str):
        raise ValueError("Secret must be a Base32 string or bytes")
    if len(secret) > MAX_SECRET_STR_LEN:
        raise ValueError(f"Secret string exceeds maximum length of {MAX_SECRET_STR_LEN} characters")
    cleaned = "".join(secret.split()).replace("-", "").upper().rstrip("=")
    if not cleaned:
        raise ValueError("Secret must not be empty")
    padding_needed = (-len(cleaned)) % 8
    padded = cleaned + ("=" * padding_needed)
    try:
        decoded = base64.b32decode(padded.encode("ascii"), casefold=False)
    except Exception as exc:
        raise ValueError("Invalid Base32 secret") from exc
    if not decoded:
        raise ValueError("Secret must not be empty")
    if len(decoded) > MAX_SECRET_BYTES:
        raise ValueError(f"Secret exceeds maximum length of {MAX_SECRET_BYTES} bytes")
    return decoded


def hotp(
    secret: str | bytes,
    counter: int,
    *,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """Compute an RFC 4226 HOTP value for the given secret and 64-bit counter."""
    if isinstance(counter, bool) or not isinstance(counter, int) or counter < 0:
        raise ValueError(f"counter must be a non-negative integer; got {counter!r}")
    if counter >= (1 << 64):
        raise ValueError("counter must fit in an unsigned 64-bit integer")

    validate_digits(digits)
    algo = normalize_algorithm(algorithm)
    key = decode_secret(secret)

    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(key, counter_bytes, SUPPORTED_ALGORITHMS[algo]).digest()

    # Dynamic truncation (RFC 4226 Section 5.3)
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    code_int = binary % (10**digits)
    return f"{code_int:0{digits}d}"


def time_step(
    timestamp: float | int | None = None,
    *,
    period: int = DEFAULT_PERIOD,
    t0: int = 0,
) -> int:
    """Convert a UTC UNIX epoch timestamp into an RFC 6238 time-step counter."""
    validate_period(period)
    if isinstance(t0, bool) or not isinstance(t0, int):
        raise ValueError(f"t0 must be an integer; got {t0!r}")
    ts = time.time() if timestamp is None else timestamp
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        raise ValueError(f"timestamp must be a finite number; got {ts!r}")
    step = (math.floor(ts) - t0) // period
    if step < 0:
        raise ValueError(f"Computed time step is negative ({step}); check timestamp and t0")
    return step


def totp(
    secret: str | bytes,
    *,
    timestamp: float | int | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
    t0: int = 0,
) -> str:
    """Compute an RFC 6238 TOTP value for the given UTC epoch timestamp."""
    step = time_step(timestamp, period=period, t0=t0)
    return hotp(secret, step, digits=digits, algorithm=algorithm)


def verify_totp_detailed(
    secret: str | bytes,
    code: str,
    *,
    timestamp: float | int | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
    window: int = DEFAULT_WINDOW,
    last_used_step: int | None = None,
    t0: int = 0,
) -> tuple[int | None, bool]:
    """Verify a TOTP code and distinguish invalid codes from replayed time-steps.

    All candidate steps in ``[current_step - window, current_step + window]`` are
    evaluated in constant time using ``hmac.compare_digest``.

    Returns ``(matched_step, replayed)``:
    - ``(step, False)`` when valid and strictly newer than ``last_used_step``.
    - ``(None, True)`` when the code matches a step ``<= last_used_step``.
    - ``(None, False)`` when the code does not match any step in the window.
    """
    validate_digits(digits)
    validate_period(period)
    normalize_algorithm(algorithm)
    validate_window(window)

    if not isinstance(code, str) or len(code) > MAX_CODE_LEN:
        return None, False
    normalized_code = "".join(code.split())
    if len(normalized_code) != digits or not normalized_code.isascii() or not normalized_code.isdigit():
        return None, False

    key = decode_secret(secret)
    current = time_step(timestamp, period=period, t0=t0)
    start_step = max(0, current - window)
    end_step = current + window

    matched_step: int | None = None
    for candidate_step in range(start_step, end_step + 1):
        expected = hotp(key, candidate_step, digits=digits, algorithm=algorithm)
        if hmac.compare_digest(expected, normalized_code):
            matched_step = candidate_step

    if matched_step is None:
        return None, False
    if last_used_step is not None and matched_step <= last_used_step:
        return None, True
    return matched_step, False


def verify_totp(
    secret: str | bytes,
    code: str,
    *,
    timestamp: float | int | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
    window: int = DEFAULT_WINDOW,
    last_used_step: int | None = None,
    t0: int = 0,
) -> int | None:
    """Verify a TOTP code with configurable drift window and replay protection.

    Returns the matched time-step integer if valid and not replayed
    (``matched_step > last_used_step`` when ``last_used_step`` is provided),
    otherwise ``None``.
    """
    matched_step, _ = verify_totp_detailed(
        secret,
        code,
        timestamp=timestamp,
        period=period,
        digits=digits,
        algorithm=algorithm,
        window=window,
        last_used_step=last_used_step,
        t0=t0,
    )
    return matched_step


def build_provisioning_uri(
    secret: str,
    account_name: str,
    issuer: str,
    *,
    algorithm: str = DEFAULT_ALGORITHM,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
) -> str:
    """Build an ``otpauth://totp/...`` URI per the Key Uri Format specification.

    Spaces are percent-encoded as ``%20`` (not ``+``) for maximum authenticator
    compatibility. Control characters and colons in ``issuer`` are rejected.
    """
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("issuer must be a non-empty string")
    if len(issuer) > MAX_ISSUER_LEN:
        raise ValueError(f"issuer must be at most {MAX_ISSUER_LEN} characters")
    _reject_control_chars(issuer, "issuer")
    if ":" in issuer:
        raise ValueError("issuer must not contain ':' per the Key Uri Format specification")

    if not isinstance(account_name, str) or not account_name.strip():
        raise ValueError("account_name must be a non-empty string")
    if len(account_name) > MAX_ACCOUNT_NAME_LEN:
        raise ValueError(f"account_name must be at most {MAX_ACCOUNT_NAME_LEN} characters")
    _reject_control_chars(account_name, "account_name")

    algo = normalize_algorithm(algorithm)
    validate_digits(digits)
    validate_period(period)

    raw = decode_secret(secret)
    canonical_secret = base64.b32encode(raw).decode("ascii").rstrip("=")

    encoded_issuer = quote(issuer, safe="")
    encoded_account = quote(account_name, safe="")
    label = f"{encoded_issuer}:{encoded_account}"

    params = urlencode(
        [
            ("secret", canonical_secret),
            ("issuer", issuer),
            ("algorithm", algo),
            ("digits", str(digits)),
            ("period", str(period)),
        ],
        quote_via=quote,
    )
    return f"otpauth://totp/{label}?{params}"
