"""Offline ISO/IEC 18004 QR code encoder, SVG, and optional PNG tests.

Includes an independent ISO/IEC 18004 QR matrix decoder that validates finder
patterns, format BCH, version BCH, Reed-Solomon syndromes, and exact byte-mode
payload recovery — including round-tripping straight from the rendered SVG path.
"""

from __future__ import annotations

import re
import sys
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

from sentinel_totp import build_provisioning_uri, encode_qr, generate_secret, render_qr_png, render_qr_svg
from sentinel_totp.qr import (
    _ALIGNMENT_COORDS,
    _EC_TABLE,
    _GF_EXP,
    _GF_LOG,
    _gf_mul,
    _mask_condition,
    _place_function_patterns,
    _total_raw_modules,
)

_FORMAT_EC_DECODE = {0b01: "L", 0b00: "M", 0b11: "Q", 0b10: "H"}


def _decode_qr_matrix(modules: tuple[tuple[bool, ...], ...]) -> tuple[int, str, int, bytes]:
    """Independently decode an ISO/IEC 18004 Byte-mode QR matrix and verify all checksums."""
    size = len(modules)
    assert (size - 17) % 4 == 0, f"Invalid QR dimension: {size}"
    version = (size - 17) // 4

    # 1. Verify dark module
    assert modules[4 * version + 9][8] is True, "Dark module missing"

    # 2. Verify all three 7x7 finder patterns
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(7):
            for dc in range(7):
                expected = dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)
                assert modules[top + dr][left + dc] is expected, (
                    f"Finder pattern mismatch at ({top + dr}, {left + dc})"
                )

    # 3. Verify timing patterns
    for i in range(8, size - 8):
        assert modules[6][i] is (i % 2 == 0), f"Horizontal timing mismatch at col {i}"
        assert modules[i][6] is (i % 2 == 0), f"Vertical timing mismatch at row {i}"

    # 4. Read and cross-check both 15-bit format information copies
    copy1_coords = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    fmt1 = 0
    for r, c in copy1_coords:
        fmt1 = (fmt1 << 1) | int(modules[r][c])

    fmt2 = 0
    for i in range(7):
        fmt2 = (fmt2 << 1) | int(modules[size - 1 - i][8])
    for i in range(8):
        fmt2 = (fmt2 << 1) | int(modules[8][size - 8 + i])

    assert fmt1 == fmt2, f"Format strips disagree: {fmt1:#x} vs {fmt2:#x}"
    unmasked_fmt = fmt1 ^ 0x5412

    # Verify BCH(15, 5) remainder == 0 modulo 0x537
    rem = unmasked_fmt
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    assert rem == 0, f"Invalid format BCH remainder: {rem:#x}"

    ec_bits = (unmasked_fmt >> 13) & 0b11
    mask = (unmasked_fmt >> 10) & 0b111
    ec_level = _FORMAT_EC_DECODE[ec_bits]

    # 5. For version >= 7, verify both 18-bit version info blocks
    if version >= 7:
        v1 = 0
        v2 = 0
        for i in range(18):
            a = size - 11 + (i % 3)
            b = i // 3
            v1 |= int(modules[b][a]) << i
            v2 |= int(modules[a][b]) << i
        assert v1 == v2, f"Version info blocks disagree: {v1:#x} vs {v2:#x}"
        assert (v1 >> 12) == version, f"Decoded version {v1 >> 12} != {version}"
        vrem = v1
        for shift in range(5, -1, -1):
            if vrem & (1 << (shift + 12)):
                vrem ^= 0x1F25 << shift
        assert vrem == 0, f"Invalid version BCH remainder: {vrem:#x}"

    # 6. Extract unmasked data+EC bits in ISO zigzag order
    _, is_func = _place_function_patterns(version)
    bits: list[int] = []
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not is_func[r][c]:
                    val = modules[r][c] ^ _mask_condition(mask, r, c)
                    bits.append(int(val))
        upward = not upward
        col -= 2

    total_cw = _total_raw_modules(version) // 8
    raw_cw = [
        int("".join(str(b) for b in bits[i * 8 : (i + 1) * 8]), 2)
        for i in range(total_cw)
    ]

    # 7. De-interleave RS blocks and verify zero syndromes for every block
    ec_per_block, num_blocks = _EC_TABLE[ec_level][version]
    total_data_cw = total_cw - ec_per_block * num_blocks
    short_len = total_data_cw // num_blocks
    num_long = total_data_cw % num_blocks
    num_short = num_blocks - num_long

    data_blocks: list[list[int]] = [[] for _ in range(num_blocks)]
    ec_blocks: list[list[int]] = [[] for _ in range(num_blocks)]
    idx = 0
    for col_i in range(short_len + (1 if num_long > 0 else 0)):
        for b in range(num_blocks):
            if col_i < short_len or b >= num_short:
                data_blocks[b].append(raw_cw[idx])
                idx += 1
    for _ in range(ec_per_block):
        for b in range(num_blocks):
            ec_blocks[b].append(raw_cw[idx])
            idx += 1
    assert idx == total_cw

    # Verify Reed-Solomon syndromes for each block: P(alpha^j) == 0 for j in 0..ec_per_block-1
    for b_idx, (db, eb) in enumerate(zip(data_blocks, ec_blocks)):
        full_block = db + eb
        for j in range(ec_per_block):
            root = _GF_EXP[j]
            syndrome = 0
            for coeff in full_block:
                syndrome = _gf_mul(syndrome, root) ^ coeff
            assert syndrome == 0, f"RS syndrome non-zero for block {b_idx}, root {j}: {syndrome}"

    # 8. Reassemble data bitstream and decode Byte-mode payload
    data_bytes_all = [cw for block in data_blocks for cw in block]
    data_bits = "".join(f"{cw:08b}" for cw in data_bytes_all)

    mode = int(data_bits[:4], 2)
    assert mode == 0b0100, f"Expected Byte mode (4), got {mode}"
    cc_bits = 8 if version <= 9 else 16
    length = int(data_bits[4 : 4 + cc_bits], 2)
    pos = 4 + cc_bits
    payload = bytes(
        int(data_bits[pos + i * 8 : pos + (i + 1) * 8], 2)
        for i in range(length)
    )
    return version, ec_level, mask, payload


def _extract_matrix_from_svg(svg_text: str, border: int = 4) -> tuple[tuple[bool, ...], ...]:
    """Parse our rendered SVG path back into a boolean QR module grid."""
    root = ET.fromstring(svg_text)
    view_box = root.attrib["viewBox"].split()
    dim = int(view_box[2])
    qr_size = dim - 2 * border
    grid = [[False] * qr_size for _ in range(qr_size)]

    ns = "{http://www.w3.org/2000/svg}"
    path_el = root.find(f"{ns}path")
    assert path_el is not None, "SVG missing <path> element"
    d = path_el.attrib["d"]

    for match in re.finditer(r"M(\d+),(\d+)h(\d+)v1h-\d+z", d):
        x, y, run_len = int(match.group(1)), int(match.group(2)), int(match.group(3))
        r = y - border
        for dx in range(run_len):
            c = x + dx - border
            grid[r][c] = True

    return tuple(tuple(row) for row in grid)


class TestQrEncoderAndSvg(unittest.TestCase):
    """Tests for offline ISO/IEC 18004 QR encoding, SVG rendering, and optional PNG."""

    def test_round_trip_decode_provisioning_uri_across_ec_levels(self) -> None:
        secret = generate_secret()
        uri = build_provisioning_uri(secret, "alice@example.com", "Sentinel Demo")
        for level in ("L", "M", "Q", "H"):
            with self.subTest(ec_level=level):
                qr = encode_qr(uri, ec_level=level)
                ver, ec, mask, payload = _decode_qr_matrix(qr.modules)
                self.assertEqual(ver, qr.version)
                self.assertEqual(ec, level)
                self.assertEqual(mask, qr.mask)
                self.assertEqual(payload.decode("utf-8"), uri)

    def test_round_trip_across_short_medium_and_long_versions(self) -> None:
        # Covers Version 1 (<7), Version 7..9 (>=7, 8-bit count), and Version 10+ (16-bit count)
        samples = [
            "HELLO",  # Version 1
            "otpauth://totp/Acme:a@b.co?secret=JBSWY3DPEHPK3PXP&issuer=Acme",  # Version 4-5
            build_provisioning_uri(
                generate_secret(),
                "alice.smith@example.com",
                "Sentinel Portal",
                algorithm="SHA256",
                digits=8,
                period=30,
            ),  # ~145 bytes -> Version 8 (7..9, includes Version Info BCH)
            build_provisioning_uri(
                generate_secret(32),
                "very.long.account.identifier." + ("x" * 140) + "@example.org",
                "Global Authentication Authority",
                algorithm="SHA512",
                digits=8,
                period=60,
            ),  # Version >= 10 (16-bit byte count)
        ]
        versions_seen: list[int] = []
        for text in samples:
            qr = encode_qr(text, ec_level="M")
            versions_seen.append(qr.version)
            ver, ec, _, payload = _decode_qr_matrix(qr.modules)
            self.assertEqual(ver, qr.version)
            self.assertEqual(ec, "M")
            self.assertEqual(payload.decode("utf-8"), text)

        self.assertTrue(any(v == 1 for v in versions_seen))
        self.assertTrue(any(7 <= v <= 9 for v in versions_seen))
        self.assertTrue(any(v >= 10 for v in versions_seen))

    def test_svg_is_well_formed_offline_and_decodes_to_exact_uri(self) -> None:
        uri = build_provisioning_uri(generate_secret(), "bob@example.com", "Sentinel TOTP")
        svg = render_qr_svg(uri, ec_level="M", border=4, module_size=6)

        # Well-formed XML check
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")

        # No external references, scripts, images, or non-xmlns URLs
        lower = svg.lower()
        for forbidden in ("href=", "src=", "url(", "<script", "<image", "https://", "data:"):
            self.assertNotIn(forbidden, lower)
        # Only allowed http:// occurrence is the standard XML namespace attribute
        without_xmlns = svg.replace('xmlns="http://www.w3.org/2000/svg"', "")
        self.assertNotIn("http://", without_xmlns.lower())

        # End-to-end round-trip: SVG path -> boolean matrix -> ISO/IEC 18004 decode -> exact URI
        matrix_from_svg = _extract_matrix_from_svg(svg, border=4)
        _, _, _, decoded_bytes = _decode_qr_matrix(matrix_from_svg)
        self.assertEqual(decoded_bytes.decode("utf-8"), uri)

    def test_alignment_and_ec_table_invariants(self) -> None:
        for version in range(1, 21):
            self.assertIn(version, _ALIGNMENT_COORDS)
            total_cw = _total_raw_modules(version) // 8
            for level in ("L", "M", "Q", "H"):
                ec_per_block, num_blocks = _EC_TABLE[level][version]
                data_cw = total_cw - ec_per_block * num_blocks
                self.assertGreater(data_cw, 0)
                self.assertGreater(data_cw // num_blocks, 0)

    def test_png_optional_extra(self) -> None:
        uri = build_provisioning_uri(generate_secret(), "png@example.com", "Sentinel")
        try:
            import PIL  # noqa: F401
        except ImportError:
            with self.assertRaises(ImportError):
                render_qr_png(uri)
        else:
            png_bytes = render_qr_png(uri, border=4, module_size=4)
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertGreater(len(png_bytes), 100)

    def test_png_missing_pillow_raises_clear_importerror(self) -> None:
        with mock.patch.dict(sys.modules, {"PIL": None, "PIL.Image": None}):
            with self.assertRaises(ImportError) as ctx:
                render_qr_png("otpauth://totp/Test:user?secret=JBSWY3DPEHPK3PXP&issuer=Test")
            self.assertIn("sentinel-totp[png]", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
