"""Security hardening, 256-bit Grover-margin profile, concurrency CAS, lockout, and CVE/CWE tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sentinel_totp import (
    AesGcmSecretCipher,
    EncryptingSecretStore,
    InMemorySecretStore,
    SQLiteSecretStore,
    SecurityProfile,
    TotpService,
    build_provisioning_uri,
    decode_secret,
    generate_secret,
    hash_recovery_code,
    render_qr_png,
    render_qr_svg,
    time_step,
    totp,
    verify_recovery_code_hash,
    verify_totp,
)


class FakeClock:
    def __init__(self, start: float = 1_700_000_010.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _TestHmacAeadCipher:
    """Pure-stdlib test cipher implementing SecretCipher with AAD authentication."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def encrypt(self, plaintext: str, *, associated_data: bytes) -> str:
        raw = plaintext.encode("utf-8")
        stream = hashlib.sha256(self._key + associated_data).digest()
        ct = bytes(b ^ stream[i % len(stream)] for i, b in enumerate(raw))
        tag = hmac.new(self._key, associated_data + b"|" + ct, hashlib.sha256).digest()
        return (
            "testaead$"
            + base64.urlsafe_b64encode(ct).decode("ascii")
            + "$"
            + base64.urlsafe_b64encode(tag).decode("ascii")
        )

    def decrypt(self, ciphertext: str, *, associated_data: bytes) -> str:
        scheme, ct_b64, tag_b64 = ciphertext.split("$")
        if scheme != "testaead":
            raise ValueError("Bad scheme")
        ct = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
        tag = base64.urlsafe_b64decode(tag_b64.encode("ascii"))
        expected = hmac.new(self._key, associated_data + b"|" + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Authentication tag mismatch (AAD or ciphertext tampered)")
        stream = hashlib.sha256(self._key + associated_data).digest()
        return bytes(b ^ stream[i % len(stream)] for i, b in enumerate(ct)).decode("utf-8")


class TestHardened256AndScryptHardening(unittest.TestCase):
    """Hardened 256-bit Grover-margin profiles and memory-hard scrypt KDF tests."""

    def test_hardened_256_profile_parameters_and_end_to_end(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        store = InMemorySecretStore()
        svc = TotpService.hardened_256(store, issuer="HardenedVault", clock=clock)

        challenge = svc.begin_enrollment("h256-user", account_name="h256@example.com")
        # 256-bit secret (32 bytes -> ~128-bit Grover search margin)
        self.assertEqual(len(decode_secret(challenge.secret)), 32)
        self.assertIn("algorithm=SHA256", challenge.provisioning_uri)
        self.assertIn("digits=8", challenge.provisioning_uri)

        code = totp(challenge.secret, timestamp=clock.now, algorithm="SHA256", digits=8)
        self.assertEqual(len(code), 8)
        conf = svc.confirm_enrollment("h256-user", code)
        self.assertTrue(conf)
        self.assertEqual(len(conf.recovery_codes), 8)

        # 24-char (120-bit) recovery codes hashed with memory-hard scrypt
        for rc in conf.recovery_codes:
            self.assertEqual(len(rc.replace("-", "")), 24)
        stored = store.load("h256-user")
        assert stored is not None
        for h in stored.recovery_code_hashes:
            self.assertTrue(h.startswith("scrypt$32768$8$1$"))

        # Verify recovery code works once
        self.assertTrue(svc.verify_recovery("h256-user", conf.recovery_codes[0]))
        self.assertFalse(svc.verify_recovery("h256-user", conf.recovery_codes[0]))

    def test_hardened_compat_profile_uses_256bit_secret_with_sha1_6digit(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        store = InMemorySecretStore()
        svc = TotpService.from_profile(
            store, SecurityProfile.HARDENED_COMPAT, issuer="CompatApp", clock=clock
        )
        ch = svc.begin_enrollment("compat-user")
        self.assertEqual(len(decode_secret(ch.secret)), 32)
        self.assertIn("algorithm=SHA1", ch.provisioning_uri)
        self.assertIn("digits=6", ch.provisioning_uri)
        conf = svc.confirm_enrollment("compat-user", totp(ch.secret, timestamp=clock.now))
        self.assertTrue(conf)
        self.assertEqual(len(conf.recovery_codes[0].replace("-", "")), 16)

    def test_scrypt_and_pbkdf2_kdf_dos_and_downgrade_guards(self) -> None:
        # Weak scrypt N rejected
        with self.assertRaises(ValueError):
            hash_recovery_code("ABCD-EFGH-JKLM", kdf="scrypt", scrypt_n=1024)
        # Non-power-of-two scrypt N rejected
        with self.assertRaises(ValueError):
            hash_recovery_code("ABCD-EFGH-JKLM", kdf="scrypt", scrypt_n=20000)
        # Excessive scrypt N (memory DoS) rejected
        with self.assertRaises(ValueError):
            hash_recovery_code("ABCD-EFGH-JKLM", kdf="scrypt", scrypt_n=1 << 20)

        # Tampered hash strings with weak or DoS parameters rejected on verify
        salt = "aa" * 16
        digest = "bb" * 32
        self.assertFalse(verify_recovery_code_hash("ABCD-EFGH-JKLM", f"scrypt$1024$8$1${salt}${digest}"))
        self.assertFalse(verify_recovery_code_hash("ABCD-EFGH-JKLM", f"scrypt$1048576$8$1${salt}${digest}"))
        self.assertFalse(verify_recovery_code_hash("ABCD-EFGH-JKLM", f"pbkdf2_sha256$99999999${salt}${digest}"))

        # Oversized candidate code rejected immediately before KDF (CWE-400)
        valid_hash = hash_recovery_code("ABCD-EFGH-JKLM", kdf="scrypt", scrypt_n=16384)
        self.assertFalse(verify_recovery_code_hash("A" * 100_000, valid_hash))


class TestConcurrencyRaceAndLockout(unittest.TestCase):
    """Atomic CAS race-condition replay defense (CWE-367) and lockout (CWE-307)."""

    def _run_concurrent_replay_test(self, store) -> None:
        clock = FakeClock(1_700_000_010.0)
        svc = TotpService(
            store,
            issuer="RaceApp",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
            max_failed_attempts=None,
            clock=clock,
        )
        ch = svc.begin_enrollment("race-user")
        conf = svc.confirm_enrollment("race-user", totp(ch.secret, timestamp=clock.now))
        self.assertTrue(conf)

        # 1. Parallel TOTP replay race: 12 threads submit the exact same fresh step simultaneously
        clock.advance(30)
        fresh_code = totp(ch.secret, timestamp=clock.now)
        n_threads = 12
        barrier = threading.Barrier(n_threads)
        results: list[bool] = []
        results_lock = threading.Lock()

        def worker_totp() -> None:
            barrier.wait()
            ok = svc.verify("race-user", fresh_code)
            with results_lock:
                results.append(ok)

        threads = [threading.Thread(target=worker_totp) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 1, f"Expected exactly 1 winner, got {results}")

        # 2. Parallel recovery code double-spend race
        target_rc = conf.recovery_codes[0]
        rec_results: list[bool] = []
        barrier2 = threading.Barrier(n_threads)

        def worker_rec() -> None:
            barrier2.wait()
            ok = svc.verify_recovery("race-user", target_rc)
            with results_lock:
                rec_results.append(ok)

        threads2 = [threading.Thread(target=worker_rec) for _ in range(n_threads)]
        for t in threads2:
            t.start()
        for t in threads2:
            t.join()

        self.assertEqual(rec_results.count(True), 1, f"Expected exactly 1 winner, got {rec_results}")
        self.assertEqual(svc.remaining_recovery_codes("race-user"), 7)

    def test_concurrent_replay_blocked_in_memory(self) -> None:
        self._run_concurrent_replay_test(InMemorySecretStore())

    def test_concurrent_replay_blocked_in_sqlite_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with SQLiteSecretStore(Path(tmpdir) / "race.sqlite3") as store:
                self._run_concurrent_replay_test(store)

    def test_persistent_lockout_and_admin_unlock(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "lockout.sqlite3"
            with SQLiteSecretStore(db_path) as store1:
                svc1 = TotpService(
                    store1,
                    issuer="LockApp",
                    recovery_kdf="scrypt",
                    recovery_scrypt_n=16384,
                    max_failed_attempts=3,
                    lockout_seconds=300,
                    clock=clock,
                )
                ch = svc1.begin_enrollment("locked-user")
                conf = svc1.confirm_enrollment("locked-user", totp(ch.secret, timestamp=clock.now))
                self.assertTrue(conf)

                clock.advance(30)
                valid_code = totp(ch.secret, timestamp=clock.now)
                bad_code = "000000" if valid_code != "000000" else "999999"

                # 3 failed attempts trigger lockout
                self.assertFalse(svc1.verify("locked-user", bad_code))
                self.assertFalse(svc1.is_locked("locked-user"))
                self.assertFalse(svc1.verify("locked-user", bad_code))
                self.assertFalse(svc1.is_locked("locked-user"))
                self.assertFalse(svc1.verify("locked-user", bad_code))
                self.assertTrue(svc1.is_locked("locked-user"))

                # Even a valid TOTP and valid recovery code are rejected while locked
                self.assertFalse(svc1.verify("locked-user", valid_code))
                self.assertFalse(svc1.verify_recovery("locked-user", conf.recovery_codes[0]))

            # Reopen DB from disk: lockout persists across restarts
            with SQLiteSecretStore(db_path) as store2:
                svc2 = TotpService(
                    store2,
                    issuer="LockApp",
                    max_failed_attempts=3,
                    lockout_seconds=300,
                    clock=clock,
                )
                self.assertTrue(svc2.is_locked("locked-user"))
                self.assertFalse(svc2.verify("locked-user", valid_code))

                # Admin unlock clears lockout immediately
                self.assertTrue(svc2.unlock("locked-user"))
                self.assertFalse(svc2.is_locked("locked-user"))
                self.assertTrue(svc2.verify("locked-user", valid_code))

                # Trigger lockout again and verify expiry after lockout_seconds
                clock.advance(30)
                next_valid = totp(ch.secret, timestamp=clock.now)
                next_bad = "111111" if next_valid != "111111" else "222222"
                for _ in range(3):
                    self.assertFalse(svc2.verify("locked-user", next_bad))
                self.assertTrue(svc2.is_locked("locked-user"))

                clock.advance(301)
                self.assertFalse(svc2.is_locked("locked-user"))
                self.assertTrue(svc2.verify("locked-user", totp(ch.secret, timestamp=clock.now)))


class TestAtRestEncryptionRedactionAndInputGuards(unittest.TestCase):
    """AEAD encryption at rest, cross-subject swap defense, redaction, and injection/DoS guards."""

    def test_encrypting_store_protects_secrets_and_blocks_cross_subject_swap(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        inner = InMemorySecretStore()
        cipher = _TestHmacAeadCipher(b"0123456789abcdef0123456789abcdef")
        enc_store = EncryptingSecretStore(inner, cipher)
        svc = TotpService(
            enc_store,
            issuer="EncApp",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
            clock=clock,
        )

        ch_a = svc.begin_enrollment("alice")
        ch_b = svc.begin_enrollment("bob")
        self.assertTrue(svc.confirm_enrollment("alice", totp(ch_a.secret, timestamp=clock.now)))
        self.assertTrue(svc.confirm_enrollment("bob", totp(ch_b.secret, timestamp=clock.now)))

        # Raw inner store holds ciphertext, NEVER plaintext secret
        raw_a = inner.load("alice")
        raw_b = inner.load("bob")
        assert raw_a is not None and raw_b is not None
        self.assertNotEqual(raw_a.secret, ch_a.secret)
        self.assertTrue(raw_a.secret.startswith("testaead$"))

        # Simulate DB attacker swapping Alice's ciphertext into Bob's row (CWE-345)
        raw_b.secret = raw_a.secret
        inner.save(raw_b)
        with self.assertRaises(ValueError):
            enc_store.load("bob")

    def test_aes_gcm_cipher_missing_cryptography_raises_clear_error(self) -> None:
        with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat.primitives.ciphers.aead": None}):
            with self.assertRaises(ImportError) as ctx:
                AesGcmSecretCipher({"k1": b"x" * 32}, active_key_id="k1")
            self.assertIn("sentinel-totp[crypto]", str(ctx.exception))

    def test_repr_redacts_secrets_uris_and_recovery_codes(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        store = InMemorySecretStore()
        svc = TotpService(
            store,
            issuer="RedactApp",
            recovery_kdf="scrypt",
            recovery_scrypt_n=16384,
            clock=clock,
        )
        ch = svc.begin_enrollment("redact-user")
        conf = svc.confirm_enrollment("redact-user", totp(ch.secret, timestamp=clock.now))
        rec = store.load("redact-user")
        assert rec is not None

        self.assertNotIn(ch.secret, repr(ch))
        self.assertNotIn("otpauth://", repr(ch))
        self.assertNotIn(ch.secret, repr(rec))
        for rc in conf.recovery_codes:
            self.assertNotIn(rc, repr(conf))
        for h in rec.recovery_code_hashes:
            self.assertNotIn(h, repr(rec))

    def test_injection_xss_and_dos_guards(self) -> None:
        # Control characters rejected (CWE-20 / CWE-74)
        secret = generate_secret()
        with self.assertRaises(ValueError):
            build_provisioning_uri(secret, "alice\r\n@example.com", "Acme")
        with self.assertRaises(ValueError):
            build_provisioning_uri(secret, "alice@example.com", "Acme\x00Corp")

        svc = TotpService(InMemorySecretStore(), issuer="GuardApp")
        with self.assertRaises(ValueError):
            svc.begin_enrollment("user\nid")

        # SVG color allowlist blocks XSS/injection payloads (CWE-79)
        for bad_color in ("red; onload=alert(1)", "url(https://evil.example)", "#12345", "rgb(0,0,0)"):
            with self.assertRaises(ValueError):
                render_qr_svg("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A", dark_color=bad_color)

        # QR dimension caps block OOM / decompression-bomb allocation (CWE-400)
        with self.assertRaises(ValueError):
            render_qr_svg("HELLO", module_size=1000)
        with self.assertRaises(ValueError):
            render_qr_svg("HELLO", border=100)
        with self.assertRaises(ValueError):
            render_qr_png("HELLO", module_size=500)

        # OTP bounds block CPU DoS and NaN/Inf timestamps (CWE-400)
        with self.assertRaises(ValueError):
            verify_totp(secret, "123456", window=100)
        with self.assertRaises(ValueError):
            generate_secret(512)
        with self.assertRaises(ValueError):
            time_step(math.nan)
        with self.assertRaises(ValueError):
            time_step(math.inf)
        self.assertIsNone(verify_totp(secret, "1" * 10_000, timestamp=1_700_000_010))

    def test_sqlite_auto_migrates_legacy_v1_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.sqlite3"
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE sentinel_totp_subjects (
                    subject_id TEXT PRIMARY KEY,
                    secret TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    account_name TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    digits INTEGER NOT NULL,
                    period INTEGER NOT NULL,
                    last_used_step INTEGER,
                    recovery_code_hashes TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    confirmed_at REAL
                )
                """
            )
            secret = generate_secret()
            conn.execute(
                """
                INSERT INTO sentinel_totp_subjects VALUES (
                    'legacy-user', ?, 'active', 'LegacyApp', 'u@example.com',
                    'SHA1', 6, 30, NULL, '[]', 1700000000.0, 1700000001.0
                )
                """,
                (secret,),
            )
            conn.commit()
            conn.close()

            clock = FakeClock(1_700_000_100.0)
            with SQLiteSecretStore(db_path) as store:
                svc = TotpService(store, issuer="LegacyApp", clock=clock)
                self.assertTrue(svc.is_enrolled("legacy-user"))
                self.assertTrue(svc.verify("legacy-user", totp(secret, timestamp=clock.now)))


if __name__ == "__main__":
    unittest.main()
