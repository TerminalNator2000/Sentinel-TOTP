"""RFC 4226 (HOTP) and RFC 6238 (TOTP) compliance tests plus secret and URI tests."""

from __future__ import annotations

import unittest
from urllib.parse import parse_qs, urlparse

from sentinel_totp import (
    build_provisioning_uri,
    decode_secret,
    generate_secret,
    hotp,
    time_step,
    totp,
    verify_totp,
)


class TestRfc4226HotpVectors(unittest.TestCase):
    """RFC 4226 Appendix D — HOTP SHA-1 6-digit test values."""

    # ASCII string "12345678901234567890" (20 bytes)
    SECRET = b"12345678901234567890"
    EXPECTED = [
        (0, "755224"),
        (1, "287082"),
        (2, "359152"),
        (3, "969429"),
        (4, "338314"),
        (5, "254676"),
        (6, "287922"),
        (7, "162583"),
        (8, "399871"),
        (9, "520489"),
    ]

    def test_all_rfc4226_appendix_d_vectors(self) -> None:
        for counter, expected in self.EXPECTED:
            with self.subTest(counter=counter):
                self.assertEqual(hotp(self.SECRET, counter, digits=6, algorithm="SHA1"), expected)

    def test_base32_secret_matches_raw_bytes(self) -> None:
        # Base32 encoding of b"12345678901234567890" is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        for counter, expected in self.EXPECTED:
            self.assertEqual(hotp(b32, counter), expected)


class TestRfc6238TotpVectors(unittest.TestCase):
    """RFC 6238 Appendix B — TOTP SHA-1, SHA-256, and SHA-512 8-digit test values."""

    SECRET_SHA1 = b"12345678901234567890"  # 20 bytes
    SECRET_SHA256 = b"12345678901234567890123456789012"  # 32 bytes
    SECRET_SHA512 = (
        b"1234567890123456789012345678901234567890123456789012345678901234"
    )  # 64 bytes

    VECTORS = [
        # (unix_time, expected_sha1, expected_sha256, expected_sha512)
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1111111111, "14050471", "67062674", "99943326"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
        (20000000000, "65353130", "77737706", "47863826"),
    ]

    def test_all_rfc6238_appendix_b_vectors(self) -> None:
        for ts, exp_sha1, exp_sha256, exp_sha512 in self.VECTORS:
            with self.subTest(timestamp=ts, algorithm="SHA1"):
                self.assertEqual(
                    totp(self.SECRET_SHA1, timestamp=ts, period=30, digits=8, algorithm="SHA1"),
                    exp_sha1,
                )
            with self.subTest(timestamp=ts, algorithm="SHA256"):
                self.assertEqual(
                    totp(self.SECRET_SHA256, timestamp=ts, period=30, digits=8, algorithm="SHA256"),
                    exp_sha256,
                )
            with self.subTest(timestamp=ts, algorithm="SHA512"):
                self.assertEqual(
                    totp(self.SECRET_SHA512, timestamp=ts, period=30, digits=8, algorithm="SHA512"),
                    exp_sha512,
                )

    def test_algorithm_alias_normalization(self) -> None:
        self.assertEqual(
            totp(self.SECRET_SHA256, timestamp=59, digits=8, algorithm="sha-256"),
            "46119246",
        )
        self.assertEqual(
            totp(self.SECRET_SHA512, timestamp=59, digits=8, algorithm="sha_512"),
            "90693936",
        )


class TestSecretsDigitsAndUri(unittest.TestCase):
    """Secret generation, parameter validation, and otpauth:// URI tests."""

    def test_generate_secret_default_160_bits(self) -> None:
        s1 = generate_secret()
        s2 = generate_secret()
        self.assertNotEqual(s1, s2)
        self.assertEqual(len(s1), 32)  # 20 bytes -> 32 unpadded Base32 chars
        self.assertNotIn("=", s1)
        self.assertEqual(len(decode_secret(s1)), 20)

    def test_decode_secret_tolerates_case_padding_and_spaces(self) -> None:
        raw = b"12345678901234567890"
        formatted = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq"
        self.assertEqual(decode_secret(formatted), raw)

        # 12 bytes requires Base32 padding ("====")
        raw_padded = b"123456789012"
        padded_b32 = "gezdgnbvgy3tqojqgeza===="
        self.assertEqual(decode_secret(padded_b32), raw_padded)
        self.assertEqual(decode_secret(padded_b32.rstrip("=")), raw_padded)

    def test_invalid_parameters_rejected(self) -> None:
        with self.assertRaises(ValueError):
            generate_secret(8)  # Below 80-bit minimum
        with self.assertRaises(ValueError):
            hotp(b"12345678901234567890", -1)
        with self.assertRaises(ValueError):
            hotp(b"12345678901234567890", 0, digits=5)
        with self.assertRaises(ValueError):
            hotp(b"12345678901234567890", 0, digits=9)
        with self.assertRaises(ValueError):
            hotp(b"12345678901234567890", 0, algorithm="MD5")
        with self.assertRaises(ValueError):
            time_step(100, period=0)
        with self.assertRaises(ValueError):
            decode_secret("NOT!VALID!BASE32")

    def test_digits_6_7_8_supported(self) -> None:
        secret = generate_secret()
        for d in (6, 7, 8):
            code = totp(secret, timestamp=1700000000, digits=d)
            self.assertEqual(len(code), d)
            self.assertTrue(code.isdigit())
            matched = verify_totp(secret, code, timestamp=1700000000, digits=d)
            self.assertEqual(matched, 1700000000 // 30)

    def test_provisioning_uri_key_uri_format(self) -> None:
        secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        uri = build_provisioning_uri(
            secret,
            account_name="alice+ops@example.com",
            issuer="Acme Health",
            algorithm="SHA256",
            digits=8,
            period=60,
        )
        self.assertTrue(uri.startswith("otpauth://totp/Acme%20Health:alice%2Bops%40example.com?"))
        # Must use %20 (not +) for spaces in issuer query param
        self.assertIn("issuer=Acme%20Health", uri)
        self.assertNotIn("issuer=Acme+Health", uri)

        parsed = urlparse(uri)
        qs = parse_qs(parsed.query)
        self.assertEqual(qs["secret"], [secret])
        self.assertEqual(qs["issuer"], ["Acme Health"])
        self.assertEqual(qs["algorithm"], ["SHA256"])
        self.assertEqual(qs["digits"], ["8"])
        self.assertEqual(qs["period"], ["60"])

    def test_provisioning_uri_rejects_colon_in_issuer(self) -> None:
        with self.assertRaises(ValueError):
            build_provisioning_uri(generate_secret(), "alice@example.com", "Bad:Issuer")


if __name__ == "__main__":
    unittest.main()
