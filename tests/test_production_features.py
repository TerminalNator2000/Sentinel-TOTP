"""Production feature, audit hook, TTL, key rotation, fuzz, and edge-case tests."""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sentinel_totp import (
    AuditEvent,
    AuditEventType,
    EncryptingSecretStore,
    InMemorySecretStore,
    SQLiteSecretStore,
    TotpService,
    VerifyReason,
    build_provisioning_uri,
    encode_qr,
    generate_secret,
    render_qr_svg,
    totp,
)
try:
    from test_qr import _decode_qr_matrix, _extract_matrix_from_svg
except ImportError:
    from tests.test_qr import _decode_qr_matrix, _extract_matrix_from_svg


class FakeClock:
    def __init__(self, start: float = 1_700_000_010.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _RotatableTestCipher:
    """Pure-stdlib multi-key AEAD test cipher supporting key rotation."""

    def __init__(self, keys: dict[str, bytes], *, active_key_id: str) -> None:
        self._keys = dict(keys)
        self._active_key_id = active_key_id

    def encrypt(self, plaintext: str, *, associated_data: bytes) -> str:
        key = self._keys[self._active_key_id]
        raw = plaintext.encode("utf-8")
        stream = hashlib.sha256(key + associated_data).digest()
        ct = bytes(b ^ stream[i % len(stream)] for i, b in enumerate(raw))
        tag = hmac.new(key, associated_data + b"|" + ct, hashlib.sha256).digest()
        return (
            f"rot${self._active_key_id}$"
            + base64.urlsafe_b64encode(ct).decode("ascii")
            + "$"
            + base64.urlsafe_b64encode(tag).decode("ascii")
        )

    def needs_reencrypt(self, ciphertext: str) -> bool:
        parts = ciphertext.split("$")
        return len(parts) != 4 or parts[0] != "rot" or parts[1] != self._active_key_id

    def decrypt(self, ciphertext: str, *, associated_data: bytes) -> str:
        scheme, kid, ct_b64, tag_b64 = ciphertext.split("$")
        if scheme != "rot" or kid not in self._keys:
            raise ValueError(f"Unknown key id: {kid!r}")
        key = self._keys[kid]
        ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
        tag = base64.urlsafe_b64decode(tag_b64.encode("ascii"))
        expected = hmac.new(key, associated_data + b"|" + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("MAC mismatch")
        stream = hashlib.sha256(key + associated_data).digest()
        return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(ct)).decode("utf-8")


class TestAuditHooksAndDetailedResults(unittest.TestCase):
    """Verify structured VerifyResult reasons and secret-free AuditEvent emissions."""

    def test_audit_events_cover_full_lifecycle_and_never_leak_secrets(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        events: list[AuditEvent] = []
        store = InMemorySecretStore()
        svc = TotpService(
            store,
            issuer="AuditApp",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
            max_failed_attempts=2,
            lockout_seconds=120,
            on_event=events.append,
            clock=clock,
        )

        # Not enrolled check
        r_missing = svc.verify_detailed("u-audit", "123456")
        self.assertFalse(r_missing)
        self.assertEqual(r_missing.reason, VerifyReason.NOT_ENROLLED)

        # Start & confirm enrollment
        ch = svc.begin_enrollment("u-audit")
        enroll_code = totp(ch.secret, timestamp=clock.now)
        conf = svc.confirm_enrollment("u-audit", enroll_code)
        self.assertTrue(conf)

        # Immediate replay -> REPLAYED reason + VERIFY_REPLAYED event
        r_replay = svc.verify_detailed("u-audit", enroll_code)
        self.assertFalse(r_replay)
        self.assertEqual(r_replay.reason, VerifyReason.REPLAYED)
        self.assertEqual(r_replay.remaining_attempts, 1)

        # Second failure triggers lockout
        bad = "000000" if enroll_code != "000000" else "999999"
        r_bad = svc.verify_detailed("u-audit", bad)
        self.assertFalse(r_bad)
        self.assertEqual(r_bad.reason, VerifyReason.INVALID_CODE)
        self.assertIsNotNone(r_bad.locked_until)

        # While locked -> LOCKED reason
        clock.advance(30)
        fresh = totp(ch.secret, timestamp=clock.now)
        r_locked = svc.verify_detailed("u-audit", fresh)
        self.assertFalse(r_locked)
        self.assertEqual(r_locked.reason, VerifyReason.LOCKED)

        # Unlock -> VALID verify
        self.assertTrue(svc.unlock("u-audit"))
        r_ok = svc.verify_detailed("u-audit", fresh)
        self.assertTrue(r_ok)
        self.assertEqual(r_ok.reason, VerifyReason.VALID)
        self.assertIsNotNone(r_ok.matched_step)

        # Recovery verify detailed
        r_rec = svc.verify_recovery_detailed("u-audit", conf.recovery_codes[0])
        self.assertTrue(r_rec)
        self.assertEqual(r_rec.reason, VerifyReason.VALID)

        # Reset
        self.assertTrue(svc.reset("u-audit"))

        seen_types = [e.event_type for e in events]
        for expected in (
            AuditEventType.ENROLLMENT_STARTED,
            AuditEventType.ENROLLMENT_CONFIRMED,
            AuditEventType.VERIFY_REPLAYED,
            AuditEventType.VERIFY_FAILED,
            AuditEventType.ACCOUNT_LOCKED,
            AuditEventType.VERIFY_LOCKED,
            AuditEventType.ACCOUNT_UNLOCKED,
            AuditEventType.VERIFY_SUCCEEDED,
            AuditEventType.RECOVERY_SUCCEEDED,
            AuditEventType.ACCOUNT_RESET,
        ):
            self.assertIn(expected, seen_types)

        # Strict zero-secret invariant across every emitted AuditEvent
        sensitive_tokens = [ch.secret, ch.provisioning_uri, enroll_code, fresh, *conf.recovery_codes]
        for ev in events:
            serialized = repr(ev)
            for token in sensitive_tokens:
                self.assertNotIn(token, serialized)


class TestPendingTtlAndRecoveryRegeneration(unittest.TestCase):
    """Pending enrollment TTL expiration and recovery-code regeneration tests."""

    def test_pending_enrollment_expires_after_ttl(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        events: list[AuditEvent] = []
        store = InMemorySecretStore()
        svc = TotpService(
            store,
            issuer="TtlApp",
            pending_ttl_seconds=300,
            on_event=events.append,
            clock=clock,
        )

        ch = svc.begin_enrollment("u-ttl")
        self.assertEqual(ch.expires_at, clock.now + 300)

        # Advance past TTL (301s)
        clock.advance(301)
        code = totp(ch.secret, timestamp=clock.now)
        res = svc.confirm_enrollment("u-ttl", code)
        self.assertFalse(res)
        self.assertEqual(res.reason, VerifyReason.EXPIRED)
        self.assertIsNone(store.load("u-ttl"))
        self.assertIn(AuditEventType.ENROLLMENT_EXPIRED, [e.event_type for e in events])

    def test_regenerate_recovery_codes_self_service_and_admin(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        events: list[AuditEvent] = []
        store = InMemorySecretStore()
        svc = TotpService(
            store,
            issuer="RegenApp",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
            on_event=events.append,
            clock=clock,
        )

        ch = svc.begin_enrollment("u-regen")
        enroll_code = totp(ch.secret, timestamp=clock.now)
        conf = svc.confirm_enrollment("u-regen", enroll_code)
        self.assertTrue(conf)
        old_codes = conf.recovery_codes

        # Replaying confirmation code to regenerate MUST fail with REPLAYED
        bad_regen = svc.regenerate_recovery_codes("u-regen", enroll_code)
        self.assertFalse(bad_regen)
        self.assertEqual(bad_regen.reason, VerifyReason.REPLAYED)

        # Fresh live code atomically replaces recovery codes without changing TOTP secret
        clock.advance(30)
        live_code = totp(ch.secret, timestamp=clock.now)
        regen = svc.regenerate_recovery_codes("u-regen", live_code)
        self.assertTrue(regen)
        self.assertEqual(len(regen.recovery_codes), 8)
        self.assertNotEqual(set(regen.recovery_codes), set(old_codes))

        # Old recovery codes are invalidated; new recovery code works; same TOTP code cannot be replayed
        self.assertFalse(svc.verify("u-regen", live_code))
        self.assertFalse(svc.verify_recovery("u-regen", old_codes[0]))
        self.assertTrue(svc.verify_recovery("u-regen", regen.recovery_codes[0]))
        self.assertEqual(svc.remaining_recovery_codes("u-regen"), 7)

        # Admin regeneration restores full 8 fresh codes without changing secret
        admin_regen = svc.admin_regenerate_recovery_codes("u-regen")
        self.assertTrue(admin_regen)
        self.assertEqual(svc.remaining_recovery_codes("u-regen"), 8)
        self.assertFalse(svc.verify_recovery("u-regen", regen.recovery_codes[1]))
        self.assertTrue(svc.verify_recovery("u-regen", admin_regen.recovery_codes[0]))

        # TOTP secret still works on the next step
        clock.advance(30)
        self.assertTrue(svc.verify("u-regen", totp(ch.secret, timestamp=clock.now)))
        regen_events = [e for e in events if e.event_type == AuditEventType.RECOVERY_REGENERATED]
        self.assertEqual([e.metadata["initiated_by"] for e in regen_events], ["subject", "admin"])


class TestKeyRotationFuzzAndEdgeCases(unittest.TestCase):
    """Online key rotation, Unicode/Y2100/QR-boundary edge cases, DB corruption, and examples."""

    def test_encrypting_store_online_key_rotation_and_old_key_retirement(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        k1 = b"A" * 32
        k2 = b"B" * 32
        inner = SQLiteSecretStore(":memory:")
        try:
            store_k1 = EncryptingSecretStore(inner, _RotatableTestCipher({"k1": k1}, active_key_id="k1"))
            svc1 = TotpService(
                store_k1,
                issuer="RotateApp",
                recovery_kdf="scrypt",
                recovery_scrypt_n=16384,
                clock=clock,
            )
            ch = svc1.begin_enrollment("u-rot")
            conf = svc1.confirm_enrollment("u-rot", totp(ch.secret, timestamp=clock.now))
            self.assertTrue(conf)

            # Switch to dual-key cipher with k2 active
            store_k1_k2 = EncryptingSecretStore(
                inner, _RotatableTestCipher({"k1": k1, "k2": k2}, active_key_id="k2")
            )
            self.assertTrue(store_k1_k2.needs_reencrypt("u-rot"))
            self.assertFalse(store_k1_k2.needs_reencrypt("missing-user"))
            self.assertTrue(store_k1_k2.reencrypt("u-rot"))
            self.assertFalse(store_k1_k2.needs_reencrypt("u-rot"))

            # Retire k1 completely — user still authenticates seamlessly under k2 only
            store_k2_only = EncryptingSecretStore(
                inner, _RotatableTestCipher({"k2": k2}, active_key_id="k2")
            )
            svc2 = TotpService(store_k2_only, issuer="RotateApp", clock=clock)
            clock.advance(30)
            self.assertTrue(svc2.verify("u-rot", totp(ch.secret, timestamp=clock.now)))
            self.assertTrue(svc2.verify_recovery("u-rot", conf.recovery_codes[0]))
        finally:
            inner.close()

    def test_unicode_emoji_uri_qr_round_trip_and_y2100_timestamps(self) -> None:
        secret = generate_secret(32)
        uri = build_provisioning_uri(secret, "josé.garcía+🔐@example.jp", "Sécurité Santé")
        svg = render_qr_svg(uri, ec_level="M", border=4)
        _, _, _, decoded = _decode_qr_matrix(_extract_matrix_from_svg(svg, border=4))
        self.assertEqual(decoded.decode("utf-8"), uri)

        # Y2038 and Y2100 UTC timestamps compute cleanly without 32-bit overflow
        for future_ts in (2_200_000_000, 4_102_444_800, 10_000_000_000):
            code = totp(secret, timestamp=future_ts, algorithm="SHA512", digits=8)
            self.assertEqual(len(code), 8)
            self.assertTrue(code.isdigit())

    def test_qr_capacity_boundaries_versions_1_through_20(self) -> None:
        # Exact boundary byte lengths at EC level L: v1 max=17 bytes, v9 max=230, v10 max=271, v20 max=858
        for payload_len in (1, 17, 18, 230, 231, 858):
            payload = ("A" * payload_len).encode("ascii")
            qr = encode_qr(payload, ec_level="L")
            _, _, _, decoded = _decode_qr_matrix(qr.modules)
            self.assertEqual(decoded, payload)

        # 859 bytes exceeds Version 20-L (858 bytes) and raises ValueError cleanly
        with self.assertRaises(ValueError):
            encode_qr("A" * 859, ec_level="L")

    def test_sqlite_rejects_corrupted_recovery_hashes_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "corrupt.sqlite3"
            with SQLiteSecretStore(db_path) as store:
                svc = TotpService(store, issuer="CorruptApp")
                svc.begin_enrollment("u-corrupt")

            conn = sqlite3.connect(db_path)
            conn.execute(
                "UPDATE sentinel_totp_subjects SET recovery_code_hashes = '{bad json' WHERE subject_id = 'u-corrupt'"
            )
            conn.commit()
            conn.close()

            with SQLiteSecretStore(db_path) as store:
                with self.assertRaises(ValueError):
                    store.load("u-corrupt")

    def test_postgres_example_store_contract_and_all_examples_parse(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        examples_dir = repo_root / "examples"
        if not examples_dir.is_dir():
            self.skipTest("examples/ directory is not present outside source checkout")
        for py_file in sorted(examples_dir.glob("*.py")):
            ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        # Load PostgresSecretStore and verify CAS + CRUD SQL against an in-memory SQLite shim
        spec = importlib.util.spec_from_file_location(
            "postgres_store", examples_dir / "postgres_store.py"
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        sqlite_conn = sqlite3.connect(":memory:")

        class _PgCursorShim:
            def __init__(self, cur: sqlite3.Cursor) -> None:
                self._cur = cur

            def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
                self._cur.execute(sql.replace("%s", "?"), params)

            def fetchone(self) -> Any:
                return self._cur.fetchone()

            @property
            def rowcount(self) -> int:
                return self._cur.rowcount

            def __enter__(self) -> _PgCursorShim:
                return self

            def __exit__(self, *args: object) -> None:
                self._cur.close()

        class _PgConnShim:
            def cursor(self) -> _PgCursorShim:
                return _PgCursorShim(sqlite_conn.cursor())

            def commit(self) -> None:
                sqlite_conn.commit()

            def __enter__(self) -> _PgConnShim:
                return self

            def __exit__(self, *args: object) -> None:
                pass

        try:
            pg_store = mod.PostgresSecretStore(_PgConnShim)
            pg_store.ensure_schema()
            clock = FakeClock(1_700_000_010.0)
            svc = TotpService(
                pg_store,
                issuer="PgApp",
                recovery_kdf="scrypt",
                recovery_scrypt_n=16384,
                clock=clock,
            )
            ch = svc.begin_enrollment("pg-user")
            code = totp(ch.secret, timestamp=clock.now)
            self.assertTrue(svc.confirm_enrollment("pg-user", code))
            self.assertFalse(svc.verify("pg-user", code))  # Replay rejected via CAS
            clock.advance(30)
            self.assertTrue(svc.verify("pg-user", totp(ch.secret, timestamp=clock.now)))
            self.assertTrue(svc.reset("pg-user"))
            self.assertIsNone(pg_store.load("pg-user"))
        finally:
            sqlite_conn.close()


if __name__ == "__main__":
    unittest.main()
