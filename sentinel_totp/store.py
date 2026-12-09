"""Storage interface, atomic CAS stores, and AEAD at-rest encryption wrapper.

The core library never binds to an ORM or web framework. Implement the
``SecretStore`` protocol to persist TOTP records in your own database, or wrap
any ``SecretStore`` with ``EncryptingSecretStore`` to encrypt secrets at rest
with subject-bound Additional Authenticated Data (AAD).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import stat
import threading
from dataclasses import dataclass, field
from typing import Literal, Mapping, Protocol, runtime_checkable

EnrollmentStatus = Literal["pending", "active"]

_AAD_PREFIX = b"sentinel-totp:v1:secret:"
_AESGCM_SCHEME = "aes256gcm"
_AES256_KEY_BYTES = 32  # 256-bit key (~128-bit Grover security margin)
_AESGCM_NONCE_BYTES = 12


@dataclass
class SubjectRecord:
    """Persisted 2FA state for a single subject (user/account).

    ``__repr__`` redacts ``secret`` and ``recovery_code_hashes`` to prevent
    accidental secret leakage into application logs or tracebacks (CWE-532).
    """

    subject_id: str
    secret: str
    status: EnrollmentStatus
    issuer: str
    account_name: str
    algorithm: str = "SHA1"
    digits: int = 6
    period: int = 30
    last_used_step: int | None = None
    recovery_code_hashes: list[str] = field(default_factory=list)
    created_at: float = 0.0
    confirmed_at: float | None = None
    version: int = 0
    failed_attempts: int = 0
    locked_until: float | None = None

    def copy(self) -> SubjectRecord:
        """Return an isolated copy of this record."""
        return SubjectRecord(
            subject_id=self.subject_id,
            secret=self.secret,
            status=self.status,
            issuer=self.issuer,
            account_name=self.account_name,
            algorithm=self.algorithm,
            digits=self.digits,
            period=self.period,
            last_used_step=self.last_used_step,
            recovery_code_hashes=list(self.recovery_code_hashes),
            created_at=self.created_at,
            confirmed_at=self.confirmed_at,
            version=self.version,
            failed_attempts=self.failed_attempts,
            locked_until=self.locked_until,
        )

    def __repr__(self) -> str:
        return (
            f"SubjectRecord(subject_id={self.subject_id!r}, secret='[REDACTED]', "
            f"status={self.status!r}, issuer={self.issuer!r}, "
            f"account_name={self.account_name!r}, algorithm={self.algorithm!r}, "
            f"digits={self.digits!r}, period={self.period!r}, "
            f"last_used_step={self.last_used_step!r}, "
            f"recovery_code_hashes=[{len(self.recovery_code_hashes)} redacted], "
            f"version={self.version!r}, failed_attempts={self.failed_attempts!r}, "
            f"locked_until={self.locked_until!r})"
        )


@runtime_checkable
class SecretStore(Protocol):
    """Minimal persistence contract keyed by ``subject_id``."""

    def load(self, subject_id: str) -> SubjectRecord | None:
        """Return the stored record for ``subject_id``, or ``None`` if absent."""
        ...

    def save(self, record: SubjectRecord) -> None:
        """Insert or replace the stored record for ``record.subject_id``."""
        ...

    def delete(self, subject_id: str) -> None:
        """Remove any stored record for ``subject_id`` (no-op if absent)."""
        ...


@runtime_checkable
class AtomicSecretStore(SecretStore, Protocol):
    """Extended ``SecretStore`` supporting optimistic compare-and-swap (CWE-367 guard)."""

    def compare_and_swap(self, expected_version: int, record: SubjectRecord) -> bool:
        """Atomically update ``record`` only if stored ``version == expected_version``.

        Increments ``record.version`` to ``expected_version + 1`` on success and
        returns ``True``; returns ``False`` without modifying storage on version
        mismatch (concurrent replay/race detected).
        """
        ...


@runtime_checkable
class SecretCipher(Protocol):
    """AEAD encryption interface for protecting TOTP secrets at rest."""

    def encrypt(self, plaintext: str, *, associated_data: bytes) -> str:
        """Encrypt ``plaintext`` bound to ``associated_data``."""
        ...

    def decrypt(self, ciphertext: str, *, associated_data: bytes) -> str:
        """Decrypt and authenticate ``ciphertext`` against ``associated_data``."""
        ...


class AesGcmSecretCipher:
    """AES-256-GCM ``SecretCipher`` with key-ID rotation and subject-bound AAD.

    Requires the optional ``crypto`` extra (``pip install sentinel-totp[crypto]``).
    Uses 256-bit keys (~128-bit security margin against Grover search) and a fresh
    cryptographically random 96-bit nonce per encryption.
    """

    def __init__(self, keys: Mapping[str, bytes], *, active_key_id: str) -> None:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise ImportError(
                "AesGcmSecretCipher requires the 'cryptography' package. "
                "Install the optional extra with: pip install sentinel-totp[crypto]"
            ) from exc

        if not keys:
            raise ValueError("keys mapping must not be empty")
        if active_key_id not in keys:
            raise ValueError(f"active_key_id {active_key_id!r} not found in keys")

        self._active_key_id = active_key_id
        self._ciphers: dict[str, object] = {}
        for kid, raw_key in keys.items():
            if not isinstance(kid, str) or not kid or "$" in kid:
                raise ValueError(f"Invalid key id: {kid!r}")
            if not isinstance(raw_key, (bytes, bytearray)) or len(raw_key) != _AES256_KEY_BYTES:
                raise ValueError(
                    f"Key {kid!r} must be exactly {_AES256_KEY_BYTES} bytes (256 bits) for AES-256-GCM"
                )
            self._ciphers[kid] = AESGCM(bytes(raw_key))

    def encrypt(self, plaintext: str, *, associated_data: bytes) -> str:
        nonce = secrets.token_bytes(_AESGCM_NONCE_BYTES)
        cipher = self._ciphers[self._active_key_id]
        ct: bytes = cipher.encrypt(nonce, plaintext.encode("utf-8"), associated_data)  # type: ignore[attr-defined]
        nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
        ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii")
        return f"{_AESGCM_SCHEME}${self._active_key_id}${nonce_b64}${ct_b64}"

    def needs_reencrypt(self, ciphertext: str) -> bool:
        """Return ``True`` if ``ciphertext`` was not encrypted with ``active_key_id``."""
        parts = ciphertext.split("$")
        if len(parts) != 4 or parts[0] != _AESGCM_SCHEME:
            return True
        return parts[1] != self._active_key_id

    def decrypt(self, ciphertext: str, *, associated_data: bytes) -> str:
        parts = ciphertext.split("$")
        if len(parts) != 4 or parts[0] != _AESGCM_SCHEME:
            raise ValueError("Invalid encrypted secret envelope")
        _, kid, nonce_b64, ct_b64 = parts
        cipher = self._ciphers.get(kid)
        if cipher is None:
            raise ValueError(f"Unknown encryption key id: {kid!r}")
        nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
        ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
        plain: bytes = cipher.decrypt(nonce, ct, associated_data)  # type: ignore[attr-defined]
        return plain.decode("utf-8")


class EncryptingSecretStore:
    """``SecretStore`` decorator that AEAD-encrypts ``record.secret`` at rest.

    Binds ``subject_id`` into Additional Authenticated Data (AAD) so an attacker
    with database write access cannot swap one subject's encrypted secret into
    another subject's row (CWE-345). Preserves atomic ``compare_and_swap`` when
    wrapping an ``AtomicSecretStore`` and supports online key rotation via
    ``needs_reencrypt()`` and ``reencrypt()``.
    """

    def __init__(self, inner: SecretStore, cipher: SecretCipher) -> None:
        self._inner = inner
        self._cipher = cipher

    @staticmethod
    def _aad(subject_id: str) -> bytes:
        return _AAD_PREFIX + subject_id.encode("utf-8")

    def load(self, subject_id: str) -> SubjectRecord | None:
        record = self._inner.load(subject_id)
        if record is None:
            return None
        decrypted = record.copy()
        decrypted.secret = self._cipher.decrypt(
            record.secret,
            associated_data=self._aad(subject_id),
        )
        return decrypted

    def save(self, record: SubjectRecord) -> None:
        encrypted = record.copy()
        encrypted.secret = self._cipher.encrypt(
            record.secret,
            associated_data=self._aad(record.subject_id),
        )
        self._inner.save(encrypted)
        record.version = encrypted.version

    def compare_and_swap(self, expected_version: int, record: SubjectRecord) -> bool:
        encrypted = record.copy()
        encrypted.secret = self._cipher.encrypt(
            record.secret,
            associated_data=self._aad(record.subject_id),
        )
        if isinstance(self._inner, AtomicSecretStore):
            ok = self._inner.compare_and_swap(expected_version, encrypted)
            if ok:
                record.version = encrypted.version
            return ok
        current = self._inner.load(record.subject_id)
        if current is None or current.version != expected_version:
            return False
        encrypted.version = expected_version + 1
        self._inner.save(encrypted)
        record.version = encrypted.version
        return True

    def needs_reencrypt(self, subject_id: str) -> bool:
        """Return ``True`` if ``subject_id`` is encrypted with a non-active key.

        Returns ``False`` if ``subject_id`` does not exist. If the underlying
        ``SecretCipher`` does not expose ``needs_reencrypt()``, returns ``True``
        so callers can rotate unconditionally.
        """
        raw_record = self._inner.load(subject_id)
        if raw_record is None:
            return False
        checker = getattr(self._cipher, "needs_reencrypt", None)
        if callable(checker):
            return bool(checker(raw_record.secret))
        return True

    def reencrypt(self, subject_id: str) -> bool:
        """Re-encrypt ``subject_id``'s secret with the cipher's active key via atomic CAS.

        Safe to run online during key rotation; preserves ``last_used_step``,
        recovery hashes, and lockout state without disrupting active users.
        Returns ``True`` if rotated, ``False`` if absent or a concurrent write occurred.
        """
        record = self.load(subject_id)
        if record is None:
            return False
        expected_version = record.version
        return self.compare_and_swap(expected_version, record)

    def delete(self, subject_id: str) -> None:
        self._inner.delete(subject_id)


class InMemorySecretStore:
    """Thread-safe in-memory ``AtomicSecretStore`` for tests and local development."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, SubjectRecord] = {}

    def load(self, subject_id: str) -> SubjectRecord | None:
        with self._lock:
            record = self._records.get(subject_id)
            return None if record is None else record.copy()

    def save(self, record: SubjectRecord) -> None:
        with self._lock:
            stored = record.copy()
            stored.version = record.version + 1
            self._records[record.subject_id] = stored
            record.version = stored.version

    def compare_and_swap(self, expected_version: int, record: SubjectRecord) -> bool:
        with self._lock:
            current = self._records.get(record.subject_id)
            if current is None or current.version != expected_version:
                return False
            updated = record.copy()
            updated.version = expected_version + 1
            self._records[record.subject_id] = updated
            record.version = updated.version
            return True

    def delete(self, subject_id: str) -> None:
        with self._lock:
            self._records.pop(subject_id, None)


class SQLiteSecretStore:
    """Standard-library SQLite ``AtomicSecretStore`` reference implementation.

    Supports atomic optimistic compare-and-swap via ``BEGIN IMMEDIATE`` so
    concurrent replay or recovery-code race conditions cannot succeed (CWE-367).
    On POSIX systems, restricts newly created database files to ``0o600``
    (owner read/write only, CWE-732). Wrap with ``EncryptingSecretStore`` in
    production to encrypt secrets at rest.
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS sentinel_totp_subjects (
        subject_id TEXT PRIMARY KEY,
        secret TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'active')),
        issuer TEXT NOT NULL,
        account_name TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        digits INTEGER NOT NULL,
        period INTEGER NOT NULL,
        last_used_step INTEGER,
        recovery_code_hashes TEXT NOT NULL,
        created_at REAL NOT NULL,
        confirmed_at REAL,
        version INTEGER NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until REAL
    )
    """

    _MIGRATION_COLUMNS: tuple[tuple[str, str], ...] = (
        ("version", "INTEGER NOT NULL DEFAULT 0"),
        ("failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "REAL"),
    )

    def __init__(self, path: str | os.PathLike[str] = ":memory:") -> None:
        self._path = os.fspath(path)
        self._lock = threading.RLock()
        is_file = self._path != ":memory:"
        existed = is_file and os.path.exists(self._path)

        self._conn = sqlite3.connect(
            self._path,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row

        if is_file and not existed and os.name == "posix":
            try:
                os.chmod(self._path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass

        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if is_file:
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute(self._SCHEMA)
            self._ensure_columns()

    def _ensure_columns(self) -> None:
        existing = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(sentinel_totp_subjects)").fetchall()
        }
        for col_name, col_def in self._MIGRATION_COLUMNS:
            if col_name not in existing:
                self._conn.execute(
                    f"ALTER TABLE sentinel_totp_subjects ADD COLUMN {col_name} {col_def}"
                )

    def load(self, subject_id: str) -> SubjectRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT subject_id, secret, status, issuer, account_name,
                       algorithm, digits, period, last_used_step,
                       recovery_code_hashes, created_at, confirmed_at,
                       version, failed_attempts, locked_until
                FROM sentinel_totp_subjects
                WHERE subject_id = ?
                """,
                (subject_id,),
            ).fetchone()
            if row is None:
                return None
            try:
                raw_hashes = json.loads(row["recovery_code_hashes"])
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"Corrupted recovery_code_hashes JSON for subject {subject_id!r}"
                ) from exc
            if not isinstance(raw_hashes, list) or not all(isinstance(h, str) for h in raw_hashes):
                raise ValueError(
                    f"Invalid recovery_code_hashes structure for subject {subject_id!r}"
                )
            return SubjectRecord(
                subject_id=row["subject_id"],
                secret=row["secret"],
                status=row["status"],
                issuer=row["issuer"],
                account_name=row["account_name"],
                algorithm=row["algorithm"],
                digits=row["digits"],
                period=row["period"],
                last_used_step=row["last_used_step"],
                recovery_code_hashes=list(raw_hashes),
                created_at=row["created_at"],
                confirmed_at=row["confirmed_at"],
                version=row["version"],
                failed_attempts=row["failed_attempts"],
                locked_until=row["locked_until"],
            )

    def save(self, record: SubjectRecord) -> None:
        hashes_json = json.dumps(list(record.recovery_code_hashes))
        next_version = record.version + 1
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO sentinel_totp_subjects (
                        subject_id, secret, status, issuer, account_name,
                        algorithm, digits, period, last_used_step,
                        recovery_code_hashes, created_at, confirmed_at,
                        version, failed_attempts, locked_until
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.subject_id,
                        record.secret,
                        record.status,
                        record.issuer,
                        record.account_name,
                        record.algorithm,
                        record.digits,
                        record.period,
                        record.last_used_step,
                        hashes_json,
                        record.created_at,
                        record.confirmed_at,
                        next_version,
                        record.failed_attempts,
                        record.locked_until,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            record.version = next_version

    def compare_and_swap(self, expected_version: int, record: SubjectRecord) -> bool:
        hashes_json = json.dumps(list(record.recovery_code_hashes))
        next_version = expected_version + 1
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE sentinel_totp_subjects
                    SET secret = ?, status = ?, issuer = ?, account_name = ?,
                        algorithm = ?, digits = ?, period = ?, last_used_step = ?,
                        recovery_code_hashes = ?, created_at = ?, confirmed_at = ?,
                        version = ?, failed_attempts = ?, locked_until = ?
                    WHERE subject_id = ? AND version = ?
                    """,
                    (
                        record.secret,
                        record.status,
                        record.issuer,
                        record.account_name,
                        record.algorithm,
                        record.digits,
                        record.period,
                        record.last_used_step,
                        hashes_json,
                        record.created_at,
                        record.confirmed_at,
                        next_version,
                        record.failed_attempts,
                        record.locked_until,
                        record.subject_id,
                        expected_version,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            if cur.rowcount == 1:
                record.version = next_version
                return True
            return False

    def delete(self, subject_id: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM sentinel_totp_subjects WHERE subject_id = ?",
                    (subject_id,),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteSecretStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
