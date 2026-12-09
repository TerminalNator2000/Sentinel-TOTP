"""Reference PostgreSQL AtomicSecretStore adapter for multi-worker deployments.

Works with any DB-API 2.0 PostgreSQL driver (``psycopg`` v3, ``psycopg2``).
Wrap with ``EncryptingSecretStore(PostgresSecretStore(get_conn), cipher)`` in
production so ``secret`` is AES-256-GCM encrypted at rest with subject-bound AAD.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from sentinel_totp import SubjectRecord


class PostgresSecretStore:
    """Multi-worker PostgreSQL ``AtomicSecretStore`` using optimistic CAS."""

    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS sentinel_totp_subjects (
        subject_id TEXT PRIMARY KEY,
        secret TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'active')),
        issuer TEXT NOT NULL,
        account_name TEXT NOT NULL,
        algorithm TEXT NOT NULL,
        digits INTEGER NOT NULL,
        period INTEGER NOT NULL,
        last_used_step BIGINT,
        recovery_code_hashes TEXT NOT NULL,
        created_at DOUBLE PRECISION NOT NULL,
        confirmed_at DOUBLE PRECISION,
        version BIGINT NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until DOUBLE PRECISION
    )
    """

    def __init__(self, connect: Callable[[], Any]) -> None:
        """Initialize with a callable returning a DB-API 2.0 PostgreSQL connection/context."""
        self._connect = connect

    def ensure_schema(self) -> None:
        """Create the table if it does not already exist."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(self.SCHEMA_SQL)
            conn.commit()

    def load(self, subject_id: str) -> SubjectRecord | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT subject_id, secret, status, issuer, account_name,
                           algorithm, digits, period, last_used_step,
                           recovery_code_hashes, created_at, confirmed_at,
                           version, failed_attempts, locked_until
                    FROM sentinel_totp_subjects
                    WHERE subject_id = %s
                    """,
                    (subject_id,),
                )
                row = cur.fetchone()
        if row is None:
            return None
        return SubjectRecord(
            subject_id=row[0],
            secret=row[1],
            status=row[2],
            issuer=row[3],
            account_name=row[4],
            algorithm=row[5],
            digits=row[6],
            period=row[7],
            last_used_step=row[8],
            recovery_code_hashes=list(json.loads(row[9])),
            created_at=row[10],
            confirmed_at=row[11],
            version=row[12],
            failed_attempts=row[13],
            locked_until=row[14],
        )

    def save(self, record: SubjectRecord) -> None:
        hashes_json = json.dumps(list(record.recovery_code_hashes))
        next_version = record.version + 1
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO sentinel_totp_subjects (
                        subject_id, secret, status, issuer, account_name,
                        algorithm, digits, period, last_used_step,
                        recovery_code_hashes, created_at, confirmed_at,
                        version, failed_attempts, locked_until
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (subject_id) DO UPDATE SET
                        secret = EXCLUDED.secret,
                        status = EXCLUDED.status,
                        issuer = EXCLUDED.issuer,
                        account_name = EXCLUDED.account_name,
                        algorithm = EXCLUDED.algorithm,
                        digits = EXCLUDED.digits,
                        period = EXCLUDED.period,
                        last_used_step = EXCLUDED.last_used_step,
                        recovery_code_hashes = EXCLUDED.recovery_code_hashes,
                        created_at = EXCLUDED.created_at,
                        confirmed_at = EXCLUDED.confirmed_at,
                        version = EXCLUDED.version,
                        failed_attempts = EXCLUDED.failed_attempts,
                        locked_until = EXCLUDED.locked_until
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
            conn.commit()
        record.version = next_version

    def compare_and_swap(self, expected_version: int, record: SubjectRecord) -> bool:
        """Atomically update the row only if ``version = expected_version``."""
        hashes_json = json.dumps(list(record.recovery_code_hashes))
        next_version = expected_version + 1
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE sentinel_totp_subjects
                    SET secret = %s, status = %s, issuer = %s, account_name = %s,
                        algorithm = %s, digits = %s, period = %s, last_used_step = %s,
                        recovery_code_hashes = %s, created_at = %s, confirmed_at = %s,
                        version = %s, failed_attempts = %s, locked_until = %s
                    WHERE subject_id = %s AND version = %s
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
                updated = cur.rowcount == 1
            conn.commit()
        if updated:
            record.version = next_version
        return updated

    def delete(self, subject_id: str) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM sentinel_totp_subjects WHERE subject_id = %s",
                    (subject_id,),
                )
            conn.commit()
