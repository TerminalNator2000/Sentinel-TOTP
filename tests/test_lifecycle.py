"""Enrollment lifecycle, replay protection, window, recovery, reset, and store tests."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sentinel_totp import (
    AlreadyEnrolledError,
    InMemorySecretStore,
    SQLiteSecretStore,
    SecretStore,
    TotpService,
    totp,
)


class FakeClock:
    """Deterministic UTC epoch clock for testing time steps and drift windows."""

    def __init__(self, start: float = 1_700_000_010.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _LifecycleTestMixin:
    """Shared lifecycle test suite executed against both InMemory and SQLite stores."""

    def make_store(self) -> SecretStore:
        raise NotImplementedError

    def test_pending_secret_cannot_authenticate_until_confirmed(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        svc = TotpService(self.make_store(), issuer="SentinelApp", clock=clock)

        challenge = svc.begin_enrollment("user-1", account_name="alice@example.com")
        self.assertEqual(challenge.subject_id, "user-1")
        self.assertIn("otpauth://totp/", challenge.provisioning_uri)
        self.assertIn("<svg ", challenge.qr_svg)
        self.assertFalse(svc.is_enrolled("user-1"))

        # Even with a mathematically valid live code, a pending secret MUST NOT authenticate
        live_code = totp(challenge.secret, timestamp=clock.now)
        self.assertFalse(svc.verify("user-1", live_code))
        self.assertEqual(svc.remaining_recovery_codes("user-1"), 0)

        # Wrong confirmation code leaves enrollment pending
        bad = svc.confirm_enrollment("user-1", "000000" if live_code != "000000" else "999999")
        self.assertFalse(bad)
        self.assertFalse(bad.activated)
        self.assertEqual(bad.recovery_codes, ())
        self.assertFalse(svc.is_enrolled("user-1"))
        self.assertFalse(svc.verify("user-1", live_code))

        # Valid confirmation activates 2FA and returns 8 recovery codes once
        confirmed = svc.confirm_enrollment("user-1", live_code)
        self.assertTrue(confirmed)
        self.assertTrue(confirmed.activated)
        self.assertEqual(len(confirmed.recovery_codes), 8)
        self.assertTrue(svc.is_enrolled("user-1"))
        self.assertEqual(svc.remaining_recovery_codes("user-1"), 8)

        # Only hashes are stored — never plaintext recovery codes
        stored = svc.store.load("user-1")
        assert stored is not None
        for plain in confirmed.recovery_codes:
            for stored_hash in stored.recovery_code_hashes:
                self.assertNotIn(plain.replace("-", ""), stored_hash)

    def test_replay_protection_blocks_reused_and_older_steps(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        svc = TotpService(self.make_store(), issuer="SentinelApp", window=1, clock=clock)

        challenge = svc.begin_enrollment("user-replay")
        enroll_code = totp(challenge.secret, timestamp=clock.now)
        self.assertTrue(svc.confirm_enrollment("user-replay", enroll_code))

        # Immediate replay of the confirmation code in the same step MUST fail
        self.assertFalse(svc.verify("user-replay", enroll_code))

        # Advance 1 step (+30s): new code succeeds once
        clock.advance(30)
        step1_code = totp(challenge.secret, timestamp=clock.now)
        self.assertTrue(svc.verify("user-replay", step1_code))

        # Replaying the exact same step1_code MUST fail
        self.assertFalse(svc.verify("user-replay", step1_code))

        # Replaying an earlier step (step 0, still inside window=-1) MUST also fail
        self.assertFalse(svc.verify("user-replay", enroll_code))

        # Advance 1 more step (+30s): fresh step2_code succeeds
        clock.advance(30)
        step2_code = totp(challenge.secret, timestamp=clock.now)
        self.assertTrue(svc.verify("user-replay", step2_code))

    def test_configurable_drift_window_behavior(self) -> None:
        # Strict window=0: only exact current step accepted
        clock0 = FakeClock(1_700_000_010.0)
        svc0 = TotpService(self.make_store(), issuer="SentinelApp", window=0, clock=clock0)
        ch0 = svc0.begin_enrollment("u-strict")
        self.assertTrue(svc0.confirm_enrollment("u-strict", totp(ch0.secret, timestamp=clock0.now)))

        clock0.advance(60)  # +2 steps ahead of enrollment
        prev_code = totp(ch0.secret, timestamp=clock0.now - 30)
        next_code = totp(ch0.secret, timestamp=clock0.now + 30)
        curr_code = totp(ch0.secret, timestamp=clock0.now)
        self.assertFalse(svc0.verify("u-strict", prev_code))
        self.assertFalse(svc0.verify("u-strict", next_code))
        self.assertTrue(svc0.verify("u-strict", curr_code))

        # Default window=1: accepts -1, 0, +1 (monotonically), rejects -2 and +2
        clock1 = FakeClock(1_700_000_010.0)
        svc1 = TotpService(self.make_store(), issuer="SentinelApp", window=1, clock=clock1)
        ch1 = svc1.begin_enrollment("u-win1")
        self.assertTrue(svc1.confirm_enrollment("u-win1", totp(ch1.secret, timestamp=clock1.now)))

        clock1.advance(120)  # +4 steps ahead so -1 is > last_used_step
        minus2 = totp(ch1.secret, timestamp=clock1.now - 60)
        plus2 = totp(ch1.secret, timestamp=clock1.now + 60)
        minus1 = totp(ch1.secret, timestamp=clock1.now - 30)
        plus1 = totp(ch1.secret, timestamp=clock1.now + 30)

        self.assertFalse(svc1.verify("u-win1", minus2))
        self.assertFalse(svc1.verify("u-win1", plus2))
        self.assertTrue(svc1.verify("u-win1", minus1))
        self.assertTrue(svc1.verify("u-win1", plus1))

    def test_recovery_code_single_use_and_reset_invalidates_everything(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        svc = TotpService(self.make_store(), issuer="SentinelApp", clock=clock)

        ch = svc.begin_enrollment("user-rec")
        conf = svc.confirm_enrollment("user-rec", totp(ch.secret, timestamp=clock.now))
        self.assertTrue(conf)
        codes = conf.recovery_codes

        # First recovery code works exactly once
        self.assertTrue(svc.verify_recovery("user-rec", codes[0]))
        self.assertEqual(svc.remaining_recovery_codes("user-rec"), 7)
        self.assertFalse(svc.verify_recovery("user-rec", codes[0]))
        self.assertEqual(svc.remaining_recovery_codes("user-rec"), 7)

        # Invalid recovery code does not consume any valid code
        self.assertFalse(svc.verify_recovery("user-rec", "2222-3333-4444"))
        self.assertEqual(svc.remaining_recovery_codes("user-rec"), 7)

        # Admin reset invalidates secret AND all remaining unused recovery codes
        self.assertTrue(svc.reset("user-rec"))
        self.assertFalse(svc.reset("user-rec"))  # Second reset is a clean no-op
        self.assertFalse(svc.is_enrolled("user-rec"))
        self.assertEqual(svc.remaining_recovery_codes("user-rec"), 0)

        clock.advance(60)
        self.assertFalse(svc.verify("user-rec", totp(ch.secret, timestamp=clock.now)))
        self.assertFalse(svc.verify_recovery("user-rec", codes[1]))

        # Subject can re-enroll cleanly after reset
        ch2 = svc.begin_enrollment("user-rec")
        self.assertNotEqual(ch2.secret, ch.secret)
        self.assertTrue(svc.confirm_enrollment("user-rec", totp(ch2.secret, timestamp=clock.now)))
        self.assertTrue(svc.is_enrolled("user-rec"))

    def test_re_enrolling_active_subject_requires_reset(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        svc = TotpService(self.make_store(), issuer="SentinelApp", clock=clock)

        # Calling begin_enrollment twice while pending replaces pending secret cleanly
        ch1 = svc.begin_enrollment("user-dup")
        ch2 = svc.begin_enrollment("user-dup")
        self.assertNotEqual(ch1.secret, ch2.secret)
        # Old pending secret's code cannot confirm
        self.assertFalse(svc.confirm_enrollment("user-dup", totp(ch1.secret, timestamp=clock.now)))
        # Latest pending secret's code confirms
        self.assertTrue(svc.confirm_enrollment("user-dup", totp(ch2.secret, timestamp=clock.now)))

        # Once active, begin_enrollment raises AlreadyEnrolledError until reset()
        with self.assertRaises(AlreadyEnrolledError):
            svc.begin_enrollment("user-dup")


class TestInMemoryLifecycle(_LifecycleTestMixin, unittest.TestCase):
    def make_store(self) -> SecretStore:
        return InMemorySecretStore()


class TestSQLiteInMemoryLifecycle(_LifecycleTestMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._stores: list[SQLiteSecretStore] = []

    def tearDown(self) -> None:
        for s in self._stores:
            s.close()

    def make_store(self) -> SecretStore:
        store = SQLiteSecretStore(":memory:")
        self._stores.append(store)
        return store


class TestSQLiteFileRoundTripAndZeroDeps(unittest.TestCase):
    """Verify persistent SQLite round-trip across connections and zero-dependency core."""

    def test_sqlite_file_persistence_round_trip(self) -> None:
        clock = FakeClock(1_700_000_010.0)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "totp.sqlite3"

            # Session 1: enroll, confirm, use one recovery code, verify one TOTP step
            with SQLiteSecretStore(db_path) as store1:
                svc1 = TotpService(
                    store1,
                    issuer="PersistApp",
                    algorithm="SHA256",
                    digits=8,
                    period=60,
                    clock=clock,
                )
                ch = svc1.begin_enrollment("persisted-user", account_name="ops@example.com")
                conf = svc1.confirm_enrollment(
                    "persisted-user",
                    totp(ch.secret, timestamp=clock.now, algorithm="SHA256", digits=8, period=60),
                )
                self.assertTrue(conf)
                used_recovery = conf.recovery_codes[0]
                unused_recovery = conf.recovery_codes[1]
                self.assertTrue(svc1.verify_recovery("persisted-user", used_recovery))

                clock.advance(60)
                used_totp = totp(
                    ch.secret, timestamp=clock.now, algorithm="SHA256", digits=8, period=60
                )
                self.assertTrue(svc1.verify("persisted-user", used_totp))

            # Session 2: reopen same SQLite file from disk
            with SQLiteSecretStore(db_path) as store2:
                svc2 = TotpService(store2, issuer="PersistApp", clock=clock)
                self.assertTrue(svc2.is_enrolled("persisted-user"))
                self.assertEqual(svc2.remaining_recovery_codes("persisted-user"), 7)

                # Replay of previously used TOTP and recovery code MUST still fail
                self.assertFalse(svc2.verify("persisted-user", used_totp))
                self.assertFalse(svc2.verify_recovery("persisted-user", used_recovery))

                # Unused recovery code and next TOTP step succeed
                self.assertTrue(svc2.verify_recovery("persisted-user", unused_recovery))
                self.assertEqual(svc2.remaining_recovery_codes("persisted-user"), 6)

                clock.advance(60)
                next_totp = totp(
                    ch.secret, timestamp=clock.now, algorithm="SHA256", digits=8, period=60
                )
                self.assertTrue(svc2.verify("persisted-user", next_totp))

    def test_core_uses_zero_third_party_dependencies(self) -> None:
        """Importing and exercising sentinel_totp core must not pull any non-stdlib module."""
        import site
        import sentinel_totp

        pkg_file = Path(sentinel_totp.__file__).resolve()
        pkg_parent = pkg_file.parent.parent

        site_dirs = {Path(p).resolve() for p in site.getsitepackages()}
        user_site = site.getusersitepackages()
        if user_site:
            site_dirs.add(Path(user_site).resolve())

        env = os.environ.copy()
        # Only add runtime package parent to PYTHONPATH when running from an uninstalled
        # source checkout; when installed in site-packages, import directly from the venv.
        if pkg_parent not in site_dirs:
            existing_pp = env.get("PYTHONPATH")
            env["PYTHONPATH"] = (
                str(pkg_parent)
                if not existing_pp
                else f"{pkg_parent}{os.pathsep}{existing_pp}"
            )

        check_script = (
            "import site, sys; "
            "site.main(); "
            "before = set(sys.modules); "
            "import sentinel_totp as st; "
            "store = st.InMemorySecretStore(); "
            "svc = st.TotpService(store, issuer='ZeroDep'); "
            "ch = svc.begin_enrollment('u1'); "
            "c = st.totp(ch.secret); "
            "assert svc.confirm_enrollment('u1', c); "
            "added = set(sys.modules) - before; "
            "stdlib = sys.stdlib_module_names; "
            "non_std = sorted(m for m in added "
            "if m.split('.')[0] not in stdlib and m.split('.')[0] != 'sentinel_totp'); "
            "assert not non_std, f'Unexpected non-stdlib imports: {non_std}'"
        )
        proc = subprocess.run(
            [sys.executable, "-S", "-c", check_script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")


if __name__ == "__main__":
    unittest.main()
