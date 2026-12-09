"""High-level 2FA enrollment, verification, audit hooks, lockout, and security profiles."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Mapping

from .otp import (
    DEFAULT_ALGORITHM,
    DEFAULT_DIGITS,
    DEFAULT_PERIOD,
    DEFAULT_SECRET_BYTES,
    DEFAULT_WINDOW,
    HARDENED_256_SECRET_BYTES,
    _reject_control_chars,
    build_provisioning_uri,
    format_secret_manual,
    generate_secret,
    normalize_algorithm,
    validate_digits,
    validate_period,
    validate_window,
    verify_totp,
    verify_totp_detailed,
)
from .qr import render_qr_svg
from .recovery import (
    DEFAULT_CODE_GROUPS,
    DEFAULT_GROUP_LENGTH,
    DEFAULT_PBKDF2_ITERATIONS,
    DEFAULT_RECOVERY_COUNT,
    DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R,
    MAX_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS,
    HARDENED_256_CODE_GROUPS,
    HARDENED_256_GROUP_LENGTH,
    RecoveryKdf,
    consume_recovery_code,
    generate_recovery_codes,
    hash_recovery_code,
)
from .store import AtomicSecretStore, SecretStore, SubjectRecord

DEFAULT_MAX_FAILED_ATTEMPTS: int = 5
DEFAULT_LOCKOUT_SECONDS: float = 300.0
DEFAULT_PENDING_TTL_SECONDS: float = 900.0  # 15 minutes
MAX_SUBJECT_ID_LEN: int = 256

# Fixed non-secret dummy key used to equalize verification work for unknown/pending/locked subjects.
_DUMMY_KEY: bytes = b"\x00" * 32


class SentinelTotpError(Exception):
    """Base exception for Sentinel TOTP lifecycle errors."""


class AlreadyEnrolledError(SentinelTotpError):
    """Raised when starting enrollment for a subject who already has active 2FA."""


class SecurityProfile(str, Enum):
    """Pre-configured cryptographic security profiles for ``TotpService``."""

    STANDARD = "standard"
    HARDENED_COMPAT = "hardened_compat"
    HARDENED_256 = "hardened_256"


class VerifyReason(str, Enum):
    """Structured outcome reason for TOTP and recovery verification."""

    VALID = "valid"
    INVALID_CODE = "invalid_code"
    REPLAYED = "replayed"
    LOCKED = "locked"
    NOT_ENROLLED = "not_enrolled"
    CONFLICT = "conflict"
    EXPIRED = "expired"


class AuditEventType(str, Enum):
    """Structured security audit event types emitted by ``TotpService``."""

    ENROLLMENT_STARTED = "enrollment_started"
    ENROLLMENT_CONFIRMED = "enrollment_confirmed"
    ENROLLMENT_FAILED = "enrollment_failed"
    ENROLLMENT_EXPIRED = "enrollment_expired"
    VERIFY_SUCCEEDED = "verify_succeeded"
    VERIFY_FAILED = "verify_failed"
    VERIFY_REPLAYED = "verify_replayed"
    VERIFY_LOCKED = "verify_locked"
    VERIFY_CONFLICT = "verify_conflict"
    RECOVERY_SUCCEEDED = "recovery_succeeded"
    RECOVERY_FAILED = "recovery_failed"
    RECOVERY_LOCKED = "recovery_locked"
    RECOVERY_CONFLICT = "recovery_conflict"
    RECOVERY_REGENERATED = "recovery_regenerated"
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    ACCOUNT_RESET = "account_reset"


@dataclass(frozen=True)
class AuditEvent:
    """Immutable, secret-free security audit event suitable for SIEM/compliance logs."""

    event_type: AuditEventType
    subject_id: str
    timestamp: float
    issuer: str
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))


AuditCallback = Callable[[AuditEvent], None]


@dataclass(frozen=True)
class VerifyResult:
    """Detailed verification result returned by ``verify_detailed`` / ``verify_recovery_detailed``.

    Evaluates truthy when ``valid`` is ``True``.
    """

    valid: bool
    reason: VerifyReason
    locked_until: float | None = None
    remaining_attempts: int | None = None
    matched_step: int | None = None

    def __bool__(self) -> bool:
        return self.valid


_PROFILE_DEFAULTS: dict[SecurityProfile, dict[str, Any]] = {
    SecurityProfile.STANDARD: {
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
        "window": 1,
        "secret_bytes": DEFAULT_SECRET_BYTES,
        "recovery_code_count": DEFAULT_RECOVERY_COUNT,
        "recovery_code_groups": DEFAULT_CODE_GROUPS,
        "recovery_group_length": DEFAULT_GROUP_LENGTH,
        "recovery_kdf": "pbkdf2_sha256",
        "recovery_iterations": DEFAULT_PBKDF2_ITERATIONS,
        "max_failed_attempts": DEFAULT_MAX_FAILED_ATTEMPTS,
        "lockout_seconds": DEFAULT_LOCKOUT_SECONDS,
        "pending_ttl_seconds": DEFAULT_PENDING_TTL_SECONDS,
    },
    SecurityProfile.HARDENED_COMPAT: {
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
        "window": 1,
        "secret_bytes": HARDENED_256_SECRET_BYTES,
        "recovery_code_count": DEFAULT_RECOVERY_COUNT,
        "recovery_code_groups": 4,
        "recovery_group_length": 4,  # 16 chars = 80 bits
        "recovery_kdf": "scrypt",
        "recovery_iterations": DEFAULT_PBKDF2_ITERATIONS,
        "max_failed_attempts": DEFAULT_MAX_FAILED_ATTEMPTS,
        "lockout_seconds": DEFAULT_LOCKOUT_SECONDS,
        "pending_ttl_seconds": DEFAULT_PENDING_TTL_SECONDS,
    },
    SecurityProfile.HARDENED_256: {
        "algorithm": "SHA256",
        "digits": 8,
        "period": 30,
        "window": 1,
        "secret_bytes": HARDENED_256_SECRET_BYTES,
        "recovery_code_count": DEFAULT_RECOVERY_COUNT,
        "recovery_code_groups": HARDENED_256_CODE_GROUPS,
        "recovery_group_length": HARDENED_256_GROUP_LENGTH,  # 24 chars = 120 bits
        "recovery_kdf": "scrypt",
        "recovery_iterations": DEFAULT_PBKDF2_ITERATIONS,
        "max_failed_attempts": DEFAULT_MAX_FAILED_ATTEMPTS,
        "lockout_seconds": DEFAULT_LOCKOUT_SECONDS,
        "pending_ttl_seconds": DEFAULT_PENDING_TTL_SECONDS,
    },
}


@dataclass(frozen=True)
class EnrollmentChallenge:
    """Pending enrollment payload returned by ``begin_enrollment()``.

    ``__repr__`` redacts sensitive fields to prevent log leakage (CWE-532).
    """

    subject_id: str
    secret: str
    provisioning_uri: str
    qr_svg: str
    expires_at: float | None = None

    @property
    def formatted_secret(self) -> str:
        """Return ``secret`` grouped in 4-character blocks for easy manual entry."""
        return format_secret_manual(self.secret)

    def __repr__(self) -> str:
        return (
            f"EnrollmentChallenge(subject_id={self.subject_id!r}, "
            f"secret='[REDACTED]', provisioning_uri='[REDACTED]', "
            f"qr_svg='<svg {len(self.qr_svg)} chars>', "
            f"expires_at={self.expires_at!r})"
        )


@dataclass(frozen=True)
class ConfirmationResult:
    """Result returned by ``confirm_enrollment()`` and ``regenerate_recovery_codes()``.

    Evaluates truthy when ``activated`` is ``True``. ``recovery_codes`` contains
    the plaintext one-time recovery codes (returned once).
    ``__repr__`` redacts ``recovery_codes`` to prevent log leakage (CWE-532).
    """

    activated: bool
    recovery_codes: tuple[str, ...] = ()
    reason: VerifyReason = VerifyReason.VALID

    def __bool__(self) -> bool:
        return self.activated

    def __repr__(self) -> str:
        return (
            f"ConfirmationResult(activated={self.activated!r}, "
            f"recovery_codes=[{len(self.recovery_codes)} redacted], "
            f"reason={self.reason!r})"
        )


def _validate_subject_id(subject_id: str) -> None:
    if not isinstance(subject_id, str) or not subject_id.strip():
        raise ValueError("subject_id must be a non-empty string")
    if len(subject_id) > MAX_SUBJECT_ID_LEN:
        raise ValueError(f"subject_id must be at most {MAX_SUBJECT_ID_LEN} characters")
    _reject_control_chars(subject_id, "subject_id")


class TotpService:
    """Framework-agnostic TOTP 2FA enrollment, verification, audit, lockout, and reset service."""

    def __init__(
        self,
        store: SecretStore,
        *,
        issuer: str,
        algorithm: str = DEFAULT_ALGORITHM,
        digits: int = DEFAULT_DIGITS,
        period: int = DEFAULT_PERIOD,
        window: int = DEFAULT_WINDOW,
        secret_bytes: int = DEFAULT_SECRET_BYTES,
        recovery_code_count: int = DEFAULT_RECOVERY_COUNT,
        recovery_code_groups: int = DEFAULT_CODE_GROUPS,
        recovery_group_length: int = DEFAULT_GROUP_LENGTH,
        recovery_kdf: RecoveryKdf = "pbkdf2_sha256",
        recovery_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        recovery_scrypt_n: int = DEFAULT_SCRYPT_N,
        recovery_scrypt_r: int = DEFAULT_SCRYPT_R,
        recovery_scrypt_p: int = DEFAULT_SCRYPT_P,
        max_failed_attempts: int | None = DEFAULT_MAX_FAILED_ATTEMPTS,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
        pending_ttl_seconds: float | None = DEFAULT_PENDING_TTL_SECONDS,
        qr_ec_level: str = "M",
        on_event: AuditCallback | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer must be a non-empty string")
        _reject_control_chars(issuer, "issuer")
        if ":" in issuer:
            raise ValueError("issuer must not contain ':' per the Key Uri Format specification")

        validate_window(window)

        if recovery_kdf not in ("pbkdf2_sha256", "scrypt"):
            raise ValueError(
                f"recovery_kdf must be 'pbkdf2_sha256' or 'scrypt'; got {recovery_kdf!r}"
            )
        if (
            isinstance(recovery_iterations, bool)
            or not isinstance(recovery_iterations, int)
            or recovery_iterations < MIN_PBKDF2_ITERATIONS
            or recovery_iterations > MAX_PBKDF2_ITERATIONS
        ):
            raise ValueError(
                f"recovery_iterations must be an integer between {MIN_PBKDF2_ITERATIONS} "
                f"and {MAX_PBKDF2_ITERATIONS}"
            )
        if (
            isinstance(recovery_code_count, bool)
            or not isinstance(recovery_code_count, int)
            or recovery_code_count <= 0
            or recovery_code_count > 64
        ):
            raise ValueError("recovery_code_count must be an integer between 1 and 64")
        if max_failed_attempts is not None:
            if (
                isinstance(max_failed_attempts, bool)
                or not isinstance(max_failed_attempts, int)
                or max_failed_attempts <= 0
            ):
                raise ValueError("max_failed_attempts must be a positive integer or None")
        if (
            isinstance(lockout_seconds, bool)
            or not isinstance(lockout_seconds, (int, float))
            or lockout_seconds <= 0
        ):
            raise ValueError("lockout_seconds must be a positive number")
        if pending_ttl_seconds is not None:
            if (
                isinstance(pending_ttl_seconds, bool)
                or not isinstance(pending_ttl_seconds, (int, float))
                or pending_ttl_seconds <= 0
            ):
                raise ValueError("pending_ttl_seconds must be a positive number or None")

        self.store = store
        self.issuer = issuer
        self.algorithm = normalize_algorithm(algorithm)
        self.digits = validate_digits(digits)
        self.period = validate_period(period)
        self.window = window
        self.secret_bytes = secret_bytes
        self.recovery_code_count = recovery_code_count
        self.recovery_code_groups = recovery_code_groups
        self.recovery_group_length = recovery_group_length
        self.recovery_kdf: RecoveryKdf = recovery_kdf
        self.recovery_iterations = recovery_iterations
        self.recovery_scrypt_n = recovery_scrypt_n
        self.recovery_scrypt_r = recovery_scrypt_r
        self.recovery_scrypt_p = recovery_scrypt_p
        self.max_failed_attempts = max_failed_attempts
        self.lockout_seconds = float(lockout_seconds)
        self.pending_ttl_seconds = None if pending_ttl_seconds is None else float(pending_ttl_seconds)
        self.qr_ec_level = qr_ec_level
        self._on_event = on_event
        self._clock: Callable[[], float] = time.time if clock is None else clock

    @classmethod
    def from_profile(
        cls,
        store: SecretStore,
        profile: SecurityProfile,
        *,
        issuer: str,
        **overrides: Any,
    ) -> TotpService:
        """Instantiate ``TotpService`` from a named ``SecurityProfile``."""
        if not isinstance(profile, SecurityProfile):
            raise ValueError(f"Expected a SecurityProfile enum member; got {profile!r}")
        kwargs = dict(_PROFILE_DEFAULTS[profile])
        kwargs.update(overrides)
        return cls(store, issuer=issuer, **kwargs)

    @classmethod
    def hardened_256(
        cls,
        store: SecretStore,
        *,
        issuer: str,
        **overrides: Any,
    ) -> TotpService:
        """Convenience constructor using ``SecurityProfile.HARDENED_256``."""
        return cls.from_profile(
            store,
            SecurityProfile.HARDENED_256,
            issuer=issuer,
            **overrides,
        )

    def _emit(
        self,
        event_type: AuditEventType,
        subject_id: str,
        now: float,
        **metadata: Any,
    ) -> None:
        if self._on_event is None:
            return
        event = AuditEvent(
            event_type=event_type,
            subject_id=subject_id,
            timestamp=now,
            issuer=self.issuer,
            metadata=MappingProxyType(dict(metadata)),
        )
        self._on_event(event)

    def _commit_update(self, expected_version: int, record: SubjectRecord) -> bool:
        """Atomically persist state transition using CAS when supported by the store."""
        if isinstance(self.store, AtomicSecretStore):
            return self.store.compare_and_swap(expected_version, record)
        self.store.save(record)
        return True

    def _dummy_verify_work(self, now: float) -> None:
        """Run a constant-work dummy TOTP check to avoid subject-enumeration timing leaks."""
        verify_totp(
            _DUMMY_KEY,
            "0" * self.digits,
            timestamp=now,
            period=self.period,
            digits=self.digits,
            algorithm=self.algorithm,
            window=self.window,
        )

    def _generate_recovery_bundle(self) -> tuple[tuple[str, ...], list[str]]:
        plain_codes = generate_recovery_codes(
            self.recovery_code_count,
            groups=self.recovery_code_groups,
            group_length=self.recovery_group_length,
        )
        hashes = [
            hash_recovery_code(
                c,
                kdf=self.recovery_kdf,
                iterations=self.recovery_iterations,
                scrypt_n=self.recovery_scrypt_n,
                scrypt_r=self.recovery_scrypt_r,
                scrypt_p=self.recovery_scrypt_p,
            )
            for c in plain_codes
        ]
        return tuple(plain_codes), hashes

    def _record_failure(
        self,
        expected_version: int,
        record: SubjectRecord,
        now: float,
    ) -> tuple[float | None, int | None]:
        """Increment failed attempt counter and lock subject if threshold reached.

        Returns ``(locked_until, remaining_attempts)``.
        """
        if self.max_failed_attempts is None:
            return None, None
        record.failed_attempts += 1
        locked_until: float | None = None
        remaining: int
        if record.failed_attempts >= self.max_failed_attempts:
            locked_until = now + self.lockout_seconds
            record.locked_until = locked_until
            record.failed_attempts = 0
            remaining = 0
        else:
            remaining = self.max_failed_attempts - record.failed_attempts

        if self._commit_update(expected_version, record) and locked_until is not None:
            self._emit(
                AuditEventType.ACCOUNT_LOCKED,
                record.subject_id,
                now,
                locked_until=locked_until,
                lockout_seconds=self.lockout_seconds,
            )
        return locked_until, remaining

    def begin_enrollment(
        self,
        subject_id: str,
        *,
        account_name: str | None = None,
    ) -> EnrollmentChallenge:
        """Start 2FA enrollment for ``subject_id``.

        Persists a **pending** record with optional expiration TTL and returns
        the secret, ``otpauth://`` URI, and offline SVG QR code. The secret
        cannot authenticate until ``confirm_enrollment()`` verifies a live code.
        """
        _validate_subject_id(subject_id)

        existing = self.store.load(subject_id)
        if existing is not None and existing.status == "active":
            raise AlreadyEnrolledError(
                f"Subject {subject_id!r} already has active 2FA; call reset() before re-enrolling"
            )

        now = float(self._clock())
        acct = subject_id if account_name is None else account_name
        secret = generate_secret(self.secret_bytes)
        uri = build_provisioning_uri(
            secret,
            account_name=acct,
            issuer=self.issuer,
            algorithm=self.algorithm,
            digits=self.digits,
            period=self.period,
        )
        qr_svg = render_qr_svg(uri, ec_level=self.qr_ec_level)
        expires_at = None if self.pending_ttl_seconds is None else now + self.pending_ttl_seconds

        record = SubjectRecord(
            subject_id=subject_id,
            secret=secret,
            status="pending",
            issuer=self.issuer,
            account_name=acct,
            algorithm=self.algorithm,
            digits=self.digits,
            period=self.period,
            last_used_step=None,
            recovery_code_hashes=[],
            created_at=now,
            confirmed_at=None,
            version=0 if existing is None else existing.version,
            failed_attempts=0,
            locked_until=None,
        )
        self.store.save(record)
        self._emit(
            AuditEventType.ENROLLMENT_STARTED,
            subject_id,
            now,
            algorithm=self.algorithm,
            digits=self.digits,
            period=self.period,
            expires_at=expires_at,
        )
        return EnrollmentChallenge(
            subject_id=subject_id,
            secret=secret,
            provisioning_uri=uri,
            qr_svg=qr_svg,
            expires_at=expires_at,
        )

    def confirm_enrollment(self, subject_id: str, code: str) -> ConfirmationResult:
        """Confirm a pending enrollment by verifying a live TOTP code.

        Enforces ``pending_ttl_seconds`` expiration, activates 2FA atomically
        via CAS, records the confirmed time-step to prevent immediate replay,
        generates one-time recovery codes, persists ONLY their salted KDF hashes,
        and returns plaintext codes once.
        """
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None or record.status != "pending":
            self._dummy_verify_work(now)
            self._emit(
                AuditEventType.ENROLLMENT_FAILED,
                subject_id,
                now,
                reason=VerifyReason.NOT_ENROLLED.value,
            )
            return ConfirmationResult(activated=False, reason=VerifyReason.NOT_ENROLLED)

        if self.pending_ttl_seconds is not None and (now - record.created_at) > self.pending_ttl_seconds:
            self.store.delete(subject_id)
            self._dummy_verify_work(now)
            self._emit(AuditEventType.ENROLLMENT_EXPIRED, subject_id, now)
            return ConfirmationResult(activated=False, reason=VerifyReason.EXPIRED)

        if record.locked_until is not None and now < record.locked_until:
            self._dummy_verify_work(now)
            self._emit(
                AuditEventType.ENROLLMENT_FAILED,
                subject_id,
                now,
                reason=VerifyReason.LOCKED.value,
                locked_until=record.locked_until,
            )
            return ConfirmationResult(activated=False, reason=VerifyReason.LOCKED)

        expected_version = record.version
        matched_step = verify_totp(
            record.secret,
            code,
            timestamp=now,
            period=record.period,
            digits=record.digits,
            algorithm=record.algorithm,
            window=self.window,
            last_used_step=None,
        )
        if matched_step is None:
            self._record_failure(expected_version, record, now)
            self._emit(
                AuditEventType.ENROLLMENT_FAILED,
                subject_id,
                now,
                reason=VerifyReason.INVALID_CODE.value,
            )
            return ConfirmationResult(activated=False, reason=VerifyReason.INVALID_CODE)

        plain_codes, hashes = self._generate_recovery_bundle()

        record.status = "active"
        record.last_used_step = matched_step
        record.recovery_code_hashes = hashes
        record.confirmed_at = now
        record.failed_attempts = 0
        record.locked_until = None

        if not self._commit_update(expected_version, record):
            self._emit(
                AuditEventType.ENROLLMENT_FAILED,
                subject_id,
                now,
                reason=VerifyReason.CONFLICT.value,
            )
            return ConfirmationResult(activated=False, reason=VerifyReason.CONFLICT)

        self._emit(
            AuditEventType.ENROLLMENT_CONFIRMED,
            subject_id,
            now,
            recovery_code_count=len(plain_codes),
        )
        return ConfirmationResult(
            activated=True,
            recovery_codes=plain_codes,
            reason=VerifyReason.VALID,
        )

    def verify_detailed(self, subject_id: str, code: str) -> VerifyResult:
        """Verify a TOTP login challenge and return a structured ``VerifyResult``."""
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None or record.status != "active":
            self._dummy_verify_work(now)
            self._emit(
                AuditEventType.VERIFY_FAILED,
                subject_id,
                now,
                reason=VerifyReason.NOT_ENROLLED.value,
            )
            return VerifyResult(valid=False, reason=VerifyReason.NOT_ENROLLED)

        if record.locked_until is not None and now < record.locked_until:
            self._dummy_verify_work(now)
            self._emit(
                AuditEventType.VERIFY_LOCKED,
                subject_id,
                now,
                locked_until=record.locked_until,
            )
            return VerifyResult(
                valid=False,
                reason=VerifyReason.LOCKED,
                locked_until=record.locked_until,
                remaining_attempts=0,
            )

        expected_version = record.version
        matched_step, replayed = verify_totp_detailed(
            record.secret,
            code,
            timestamp=now,
            period=record.period,
            digits=record.digits,
            algorithm=record.algorithm,
            window=self.window,
            last_used_step=record.last_used_step,
        )
        if matched_step is None:
            locked_until, remaining = self._record_failure(expected_version, record, now)
            if replayed:
                self._emit(AuditEventType.VERIFY_REPLAYED, subject_id, now)
                return VerifyResult(
                    valid=False,
                    reason=VerifyReason.REPLAYED,
                    locked_until=locked_until,
                    remaining_attempts=remaining,
                )
            self._emit(
                AuditEventType.VERIFY_FAILED,
                subject_id,
                now,
                reason=VerifyReason.INVALID_CODE.value,
            )
            return VerifyResult(
                valid=False,
                reason=VerifyReason.INVALID_CODE,
                locked_until=locked_until,
                remaining_attempts=remaining,
            )

        record.last_used_step = matched_step
        record.failed_attempts = 0
        record.locked_until = None
        if not self._commit_update(expected_version, record):
            self._emit(AuditEventType.VERIFY_CONFLICT, subject_id, now)
            return VerifyResult(valid=False, reason=VerifyReason.CONFLICT)

        self._emit(AuditEventType.VERIFY_SUCCEEDED, subject_id, now, step=matched_step)
        return VerifyResult(valid=True, reason=VerifyReason.VALID, matched_step=matched_step)

    def verify(self, subject_id: str, code: str) -> bool:
        """Verify a TOTP login challenge with atomic replay protection and lockout."""
        return self.verify_detailed(subject_id, code).valid

    def verify_recovery_detailed(self, subject_id: str, code: str) -> VerifyResult:
        """Verify and atomically consume a single-use recovery code with structured result."""
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None or record.status != "active":
            self._emit(
                AuditEventType.RECOVERY_FAILED,
                subject_id,
                now,
                reason=VerifyReason.NOT_ENROLLED.value,
            )
            return VerifyResult(valid=False, reason=VerifyReason.NOT_ENROLLED)

        if record.locked_until is not None and now < record.locked_until:
            self._emit(
                AuditEventType.RECOVERY_LOCKED,
                subject_id,
                now,
                locked_until=record.locked_until,
            )
            return VerifyResult(
                valid=False,
                reason=VerifyReason.LOCKED,
                locked_until=record.locked_until,
                remaining_attempts=0,
            )

        if not record.recovery_code_hashes:
            self._emit(
                AuditEventType.RECOVERY_FAILED,
                subject_id,
                now,
                reason=VerifyReason.INVALID_CODE.value,
                remaining_codes=0,
            )
            return VerifyResult(valid=False, reason=VerifyReason.INVALID_CODE)

        expected_version = record.version
        matched, remaining_hashes = consume_recovery_code(code, record.recovery_code_hashes)
        if not matched:
            locked_until, remaining_attempts = self._record_failure(expected_version, record, now)
            self._emit(
                AuditEventType.RECOVERY_FAILED,
                subject_id,
                now,
                reason=VerifyReason.INVALID_CODE.value,
            )
            return VerifyResult(
                valid=False,
                reason=VerifyReason.INVALID_CODE,
                locked_until=locked_until,
                remaining_attempts=remaining_attempts,
            )

        record.recovery_code_hashes = remaining_hashes
        record.failed_attempts = 0
        record.locked_until = None
        if not self._commit_update(expected_version, record):
            self._emit(AuditEventType.RECOVERY_CONFLICT, subject_id, now)
            return VerifyResult(valid=False, reason=VerifyReason.CONFLICT)

        self._emit(
            AuditEventType.RECOVERY_SUCCEEDED,
            subject_id,
            now,
            remaining_codes=len(remaining_hashes),
        )
        return VerifyResult(valid=True, reason=VerifyReason.VALID)

    def verify_recovery(self, subject_id: str, code: str) -> bool:
        """Verify and atomically consume a single-use recovery code."""
        return self.verify_recovery_detailed(subject_id, code).valid

    def regenerate_recovery_codes(self, subject_id: str, code: str) -> ConfirmationResult:
        """Replace all recovery codes after verifying a live, non-replayed TOTP code.

        Atomically updates ``last_used_step`` and replaces all stored recovery
        hashes via CAS without requiring the user to re-enroll their authenticator.
        """
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None or record.status != "active":
            self._dummy_verify_work(now)
            return ConfirmationResult(activated=False, reason=VerifyReason.NOT_ENROLLED)

        if record.locked_until is not None and now < record.locked_until:
            self._dummy_verify_work(now)
            self._emit(
                AuditEventType.VERIFY_LOCKED,
                subject_id,
                now,
                locked_until=record.locked_until,
            )
            return ConfirmationResult(activated=False, reason=VerifyReason.LOCKED)

        expected_version = record.version
        matched_step, replayed = verify_totp_detailed(
            record.secret,
            code,
            timestamp=now,
            period=record.period,
            digits=record.digits,
            algorithm=record.algorithm,
            window=self.window,
            last_used_step=record.last_used_step,
        )
        if matched_step is None:
            self._record_failure(expected_version, record, now)
            reason = VerifyReason.REPLAYED if replayed else VerifyReason.INVALID_CODE
            self._emit(
                AuditEventType.VERIFY_REPLAYED if replayed else AuditEventType.VERIFY_FAILED,
                subject_id,
                now,
                reason=reason.value,
            )
            return ConfirmationResult(activated=False, reason=reason)

        plain_codes, hashes = self._generate_recovery_bundle()
        record.last_used_step = matched_step
        record.recovery_code_hashes = hashes
        record.failed_attempts = 0
        record.locked_until = None

        if not self._commit_update(expected_version, record):
            self._emit(AuditEventType.VERIFY_CONFLICT, subject_id, now)
            return ConfirmationResult(activated=False, reason=VerifyReason.CONFLICT)

        self._emit(
            AuditEventType.RECOVERY_REGENERATED,
            subject_id,
            now,
            initiated_by="subject",
            recovery_code_count=len(plain_codes),
        )
        return ConfirmationResult(
            activated=True,
            recovery_codes=plain_codes,
            reason=VerifyReason.VALID,
        )

    def admin_regenerate_recovery_codes(self, subject_id: str) -> ConfirmationResult:
        """Admin-initiated replacement of recovery codes for an active subject."""
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None or record.status != "active":
            return ConfirmationResult(activated=False, reason=VerifyReason.NOT_ENROLLED)

        expected_version = record.version
        plain_codes, hashes = self._generate_recovery_bundle()
        record.recovery_code_hashes = hashes
        if not self._commit_update(expected_version, record):
            return ConfirmationResult(activated=False, reason=VerifyReason.CONFLICT)

        self._emit(
            AuditEventType.RECOVERY_REGENERATED,
            subject_id,
            now,
            initiated_by="admin",
            recovery_code_count=len(plain_codes),
        )
        return ConfirmationResult(
            activated=True,
            recovery_codes=plain_codes,
            reason=VerifyReason.VALID,
        )

    def is_locked(self, subject_id: str) -> bool:
        """Return ``True`` if ``subject_id`` is currently locked out from verification."""
        record = self.store.load(subject_id)
        if record is None or record.locked_until is None:
            return False
        return float(self._clock()) < record.locked_until

    def unlock(self, subject_id: str) -> bool:
        """Admin-initiated unlock: clear lockout and failure count without resetting 2FA."""
        now = float(self._clock())
        record = self.store.load(subject_id)
        if record is None:
            return False
        expected_version = record.version
        record.failed_attempts = 0
        record.locked_until = None
        ok = self._commit_update(expected_version, record)
        if ok:
            self._emit(AuditEventType.ACCOUNT_UNLOCKED, subject_id, now)
        return ok

    def reset(self, subject_id: str) -> bool:
        """Admin-initiated reset: invalidate secret, lockout state, and unused recovery codes."""
        now = float(self._clock())
        existing = self.store.load(subject_id)
        if existing is None:
            return False
        self.store.delete(subject_id)
        self._emit(
            AuditEventType.ACCOUNT_RESET,
            subject_id,
            now,
            previous_status=existing.status,
        )
        return True

    def is_enrolled(self, subject_id: str) -> bool:
        """Return ``True`` if ``subject_id`` has confirmed, active 2FA."""
        record = self.store.load(subject_id)
        return record is not None and record.status == "active"

    def remaining_recovery_codes(self, subject_id: str) -> int:
        """Return the number of unused recovery codes remaining for an active subject."""
        record = self.store.load(subject_id)
        if record is None or record.status != "active":
            return 0
        return len(record.recovery_code_hashes)
