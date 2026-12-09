"""Recovery code generation, PBKDF2-HMAC-SHA256 hashing, and single-use tests."""

from __future__ import annotations

import unittest

from sentinel_totp import (
    DEFAULT_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS,
    consume_recovery_code,
    generate_recovery_codes,
    hash_recovery_code,
    verify_recovery_code_hash,
)


class TestRecoveryCodes(unittest.TestCase):
    """Verify recovery code entropy, PBKDF2 hashing, salting, and single-use behavior."""

    def test_generate_default_eight_unique_codes(self) -> None:
        codes = generate_recovery_codes()
        self.assertEqual(len(codes), 8)
        self.assertEqual(len(set(codes)), 8)
        for code in codes:
            parts = code.split("-")
            self.assertEqual(len(parts), 3)
            self.assertTrue(all(len(p) == 4 for p in parts))

    def test_hash_uses_pbkdf2_sha256_per_code_salt_and_min_200k_iterations(self) -> None:
        code = "ABCD-EFGH-JKLM"
        h1 = hash_recovery_code(code)
        h2 = hash_recovery_code(code)

        # Unique per-code salt means two hashes of the same code differ
        self.assertNotEqual(h1, h2)
        self.assertNotIn("ABCD", h1)

        scheme, iter_str, salt_hex, digest_hex = h1.split("$")
        self.assertEqual(scheme, "pbkdf2_sha256")
        self.assertGreaterEqual(int(iter_str), MIN_PBKDF2_ITERATIONS)
        self.assertEqual(int(iter_str), DEFAULT_PBKDF2_ITERATIONS)
        self.assertEqual(len(bytes.fromhex(salt_hex)), 16)
        self.assertEqual(len(bytes.fromhex(digest_hex)), 32)

        self.assertTrue(verify_recovery_code_hash(code, h1))
        self.assertTrue(verify_recovery_code_hash(code, h2))

    def test_rejects_weak_iteration_count(self) -> None:
        with self.assertRaises(ValueError):
            hash_recovery_code("ABCD-EFGH-JKLM", iterations=100_000)

        fake_weak = "pbkdf2_sha256$10000$" + ("aa" * 16) + "$" + ("bb" * 32)
        self.assertFalse(verify_recovery_code_hash("ABCD-EFGH-JKLM", fake_weak))

    def test_verification_tolerates_case_and_separators(self) -> None:
        code = generate_recovery_codes(1)[0]
        stored = hash_recovery_code(code)
        self.assertTrue(verify_recovery_code_hash(code.lower(), stored))
        self.assertTrue(verify_recovery_code_hash(code.replace("-", ""), stored))
        self.assertTrue(verify_recovery_code_hash(f"  {code.replace('-', ' ')}  ", stored))
        self.assertFalse(verify_recovery_code_hash("ZZZZ-ZZZZ-ZZZZ", stored))

    def test_consume_recovery_code_is_single_use(self) -> None:
        codes = generate_recovery_codes(4)
        hashes = [hash_recovery_code(c) for c in codes]

        ok, remaining = consume_recovery_code(codes[1], hashes)
        self.assertTrue(ok)
        self.assertEqual(len(remaining), 3)

        # Replaying the exact same recovery code must fail
        ok_again, remaining_after = consume_recovery_code(codes[1], remaining)
        self.assertFalse(ok_again)
        self.assertEqual(remaining_after, remaining)

        # Other unused codes still work once each
        for unused in (codes[0], codes[2], codes[3]):
            ok_u, remaining = consume_recovery_code(unused, remaining)
            self.assertTrue(ok_u)
        self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
