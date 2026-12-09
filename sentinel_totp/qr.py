"""Pure-stdlib ISO/IEC 18004 QR Code encoder with inline SVG and optional PNG output.

Generates QR codes completely offline with zero network calls and zero external
dependencies for SVG output. Optional PNG output requires ``Pillow`` via the
``sentinel-totp[png]`` extra.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass

MAX_BORDER: int = 32
MAX_MODULE_SIZE: int = 64
_SAFE_COLOR_RE = re.compile(r"^(?:#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})|[a-zA-Z]{3,20})$")

# ISO/IEC 18004 Annex E: Alignment pattern center coordinates for Versions 1..20.
_ALIGNMENT_COORDS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
    15: (6, 26, 48, 70),
    16: (6, 26, 50, 74),
    17: (6, 30, 54, 78),
    18: (6, 30, 56, 82),
    19: (6, 30, 58, 86),
    20: (6, 34, 62, 90),
}

# ISO/IEC 18004 Table 9: (ec_codewords_per_block, num_blocks) for Versions 1..20.
_EC_TABLE: dict[str, dict[int, tuple[int, int]]] = {
    "L": {
        1: (7, 1),
        2: (10, 1),
        3: (15, 1),
        4: (20, 1),
        5: (26, 1),
        6: (18, 2),
        7: (20, 2),
        8: (24, 2),
        9: (30, 2),
        10: (18, 4),
        11: (20, 4),
        12: (24, 4),
        13: (26, 4),
        14: (30, 4),
        15: (22, 6),
        16: (24, 6),
        17: (28, 6),
        18: (30, 6),
        19: (28, 7),
        20: (28, 8),
    },
    "M": {
        1: (10, 1),
        2: (16, 1),
        3: (26, 1),
        4: (18, 2),
        5: (24, 2),
        6: (16, 4),
        7: (18, 4),
        8: (22, 4),
        9: (22, 5),
        10: (26, 5),
        11: (30, 5),
        12: (22, 8),
        13: (22, 9),
        14: (24, 9),
        15: (24, 10),
        16: (28, 10),
        17: (28, 11),
        18: (26, 13),
        19: (26, 14),
        20: (26, 16),
    },
    "Q": {
        1: (13, 1),
        2: (22, 1),
        3: (18, 2),
        4: (26, 2),
        5: (18, 4),
        6: (24, 4),
        7: (18, 6),
        8: (22, 6),
        9: (20, 8),
        10: (24, 8),
        11: (28, 8),
        12: (26, 10),
        13: (24, 12),
        14: (20, 16),
        15: (30, 12),
        16: (24, 17),
        17: (28, 16),
        18: (28, 18),
        19: (26, 21),
        20: (30, 20),
    },
    "H": {
        1: (17, 1),
        2: (28, 1),
        3: (22, 2),
        4: (16, 4),
        5: (22, 4),
        6: (28, 4),
        7: (26, 5),
        8: (26, 6),
        9: (24, 8),
        10: (28, 8),
        11: (24, 11),
        12: (28, 11),
        13: (22, 16),
        14: (24, 16),
        15: (24, 18),
        16: (30, 16),
        17: (28, 19),
        18: (28, 21),
        19: (26, 25),
        20: (28, 25),
    },
}

# ISO/IEC 18004 Table 25: 2-bit format indicator for error correction level.
_EC_FORMAT_BITS: dict[str, int] = {
    "L": 0b01,
    "M": 0b00,
    "Q": 0b11,
    "H": 0b10,
}

MAX_QR_VERSION: int = 20

# Precompute GF(256) exp/log tables with primitive polynomial 0x11D.
_GF_EXP: list[int] = [0] * 512
_GF_LOG: list[int] = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    """Build Reed-Solomon generator polynomial of given degree in GF(256)."""
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        next_poly = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            next_poly[j] ^= coeff
            next_poly[j + 1] ^= _gf_mul(coeff, root)
        poly = next_poly
    return poly


def _rs_compute_remainder(data: list[int], ec_len: int) -> list[int]:
    """Compute Reed-Solomon error-correction codewords for a single block."""
    gen = _rs_generator_poly(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for j in range(ec_len):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return rem


def _total_raw_modules(version: int) -> int:
    """Return total raw data+EC module count for a QR version."""
    size = 17 + 4 * version
    modules = size * size
    modules -= 3 * 64  # Three 7x7 finder patterns + 1-module separators
    modules -= 31  # Two 15-bit format strips + 1 dark module
    modules -= 2 * (size - 16)  # Horizontal & vertical timing strips
    if version >= 2:
        n = len(_ALIGNMENT_COORDS[version])
        modules -= 25 * (n * n - 3) - 10 * (n - 2)
    if version >= 7:
        modules -= 36  # Two 6x3 version information blocks
    return modules


def _total_data_codewords(version: int, ec_level: str) -> int:
    total_cw = _total_raw_modules(version) // 8
    ec_per_block, num_blocks = _EC_TABLE[ec_level][version]
    return total_cw - (ec_per_block * num_blocks)


def _byte_count_bits(version: int) -> int:
    return 8 if version <= 9 else 16


def _select_version(payload_len: int, ec_level: str) -> int:
    for version in range(1, MAX_QR_VERSION + 1):
        data_bits = _total_data_codewords(version, ec_level) * 8
        needed_bits = 4 + _byte_count_bits(version) + (payload_len * 8)
        if needed_bits <= data_bits:
            return version
    raise ValueError(
        f"Payload of {payload_len} bytes exceeds maximum capacity for QR Version {MAX_QR_VERSION} ({ec_level})"
    )


def _encode_data_codewords(payload: bytes, version: int, ec_level: str) -> list[int]:
    """Encode UTF-8 payload bytes in Byte mode (0100) with ISO terminator and padding."""
    total_data_cw = _total_data_codewords(version, ec_level)
    capacity_bits = total_data_cw * 8

    bits: list[int] = []

    def append_bits(value: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((value >> shift) & 1)

    # Mode indicator: Byte mode = 0100
    append_bits(0b0100, 4)
    # Character count indicator
    append_bits(len(payload), _byte_count_bits(version))
    # Payload bytes
    for b in payload:
        append_bits(b, 8)

    # Terminator: up to 4 zero bits
    terminator = min(4, capacity_bits - len(bits))
    append_bits(0, terminator)

    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    # Convert bits to bytes
    codewords = [
        int("".join(str(bit) for bit in bits[i : i + 8]), 2)
        for i in range(0, len(bits), 8)
    ]

    # Alternating pad codewords 0xEC, 0x11
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[pad_idx])
        pad_idx ^= 1

    return codewords


def _interleave_blocks(data_cw: list[int], version: int, ec_level: str) -> list[int]:
    """Split data codewords into RS blocks, compute EC codewords, and interleave."""
    total_cw = _total_raw_modules(version) // 8
    ec_per_block, num_blocks = _EC_TABLE[ec_level][version]
    total_data_cw = total_cw - ec_per_block * num_blocks

    short_len = total_data_cw // num_blocks
    num_long = total_data_cw % num_blocks
    num_short = num_blocks - num_long

    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for i in range(num_blocks):
        block_len = short_len if i < num_short else short_len + 1
        block = data_cw[offset : offset + block_len]
        offset += block_len
        data_blocks.append(block)
        ec_blocks.append(_rs_compute_remainder(block, ec_per_block))

    result: list[int] = []
    max_data_len = short_len + (1 if num_long > 0 else 0)
    for col in range(max_data_len):
        for block in data_blocks:
            if col < len(block):
                result.append(block[col])
    for col in range(ec_per_block):
        for ec in ec_blocks:
            result.append(ec[col])
    return result


def _format_info_bits(ec_level: str, mask: int) -> int:
    """Compute 15-bit BCH(15, 5) + masked format information per ISO/IEC 18004."""
    data = (_EC_FORMAT_BITS[ec_level] << 3) | mask
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _version_info_bits(version: int) -> int:
    """Compute 18-bit BCH(18, 6) version information for Versions >= 7."""
    rem = version << 12
    for shift in range(5, -1, -1):
        if rem & (1 << (shift + 12)):
            rem ^= 0x1F25 << shift
    return (version << 12) | rem


def _mask_condition(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    raise ValueError(f"Invalid mask pattern: {mask}")


def _place_function_patterns(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    """Allocate matrix + function-module bitmap with finder, timing, alignment, and reserved areas."""
    size = 17 + 4 * version
    matrix = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        matrix[r][c] = dark
        is_func[r][c] = True

    # Timing patterns (row 6 and col 6)
    for i in range(size):
        set_func(6, i, i % 2 == 0)
        set_func(i, 6, i % 2 == 0)

    # Finder patterns (7x7) with 1-module white separator
    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, in_outer and (on_border or in_center))

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Alignment patterns (5x5)
    coords = _ALIGNMENT_COORDS[version]
    for cy in coords:
        for cx in coords:
            if (cy < 9 and cx < 9) or (cy < 9 and cx > size - 10) or (cy > size - 10 and cx < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(cy + dr, cx + dc, dark)

    # Reserve format info modules
    for i in range(9):
        if i != 6:
            set_func(8, i, False)
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
    for i in range(7):
        set_func(size - 1 - i, 8, False)

    # Dark module at (4 * version + 9, 8)
    set_func(4 * version + 9, 8, True)

    # Version info blocks for Versions >= 7
    if version >= 7:
        ver_bits = _version_info_bits(version)
        for i in range(18):
            dark = bool((ver_bits >> i) & 1)
            a = size - 11 + (i % 3)
            b = i // 3
            set_func(b, a, dark)
            set_func(a, b, dark)

    return matrix, is_func


def _write_format_info(matrix: list[list[bool]], ec_level: str, mask: int) -> None:
    """Write 15-bit format information into both redundant strips."""
    size = len(matrix)
    bits = _format_info_bits(ec_level, mask)

    # Copy 1 around top-left finder (bit 14 at (8,0) .. bit 0 at (0,8))
    copy1_coords = (
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    )
    for idx, (r, c) in enumerate(copy1_coords):
        matrix[r][c] = bool((bits >> (14 - idx)) & 1)

    # Copy 2 split between bottom-left (bits 14..8) and top-right (bits 7..0)
    for i in range(7):
        matrix[size - 1 - i][8] = bool((bits >> (14 - i)) & 1)
    for i in range(8):
        matrix[8][size - 8 + i] = bool((bits >> (7 - i)) & 1)


def _place_codewords(
    matrix: list[list[bool]],
    is_func: list[list[bool]],
    codewords: list[int],
) -> None:
    """Place interleaved codeword bits (and trailing 0 remainder bits) in zigzag order."""
    size = len(matrix)
    total_bits = len(codewords) * 8
    bit_idx = 0

    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not is_func[r][c]:
                    dark = False
                    if bit_idx < total_bits:
                        dark = bool((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1)
                    matrix[r][c] = dark
                    bit_idx += 1
        upward = not upward
        col -= 2


def _penalty_score(matrix: list[list[bool]]) -> int:
    """Evaluate ISO/IEC 18004 Section 7.8.3.1 mask penalty rules (Rules 1-4)."""
    size = len(matrix)
    penalty = 0

    # Rule 1: Runs of 5+ adjacent same-color modules in rows and columns
    def score_line(line: list[bool]) -> int:
        line_pen = 0
        run_color = line[0]
        run_len = 1
        for val in line[1:]:
            if val == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    line_pen += 3 + (run_len - 5)
                run_color = val
                run_len = 1
        if run_len >= 5:
            line_pen += 3 + (run_len - 5)
        return line_pen

    # Rule 3: Finder-like 1:1:3:1:1 patterns with 4 light modules on either side
    pat_a = (True, False, True, True, True, False, True, False, False, False, False)
    pat_b = (False, False, False, False, True, False, True, True, True, False, True)

    def score_finder_like(line: list[bool]) -> int:
        hits = 0
        for i in range(size - 10):
            seg = tuple(line[i : i + 11])
            if seg == pat_a or seg == pat_b:
                hits += 40
        return hits

    for r in range(size):
        row = matrix[r]
        penalty += score_line(row)
        penalty += score_finder_like(row)

    for c in range(size):
        col = [matrix[r][c] for r in range(size)]
        penalty += score_line(col)
        penalty += score_finder_like(col)

    # Rule 2: 2x2 blocks of identical color (+3 each)
    for r in range(size - 1):
        row_curr = matrix[r]
        row_next = matrix[r + 1]
        for c in range(size - 1):
            v = row_curr[c]
            if v == row_curr[c + 1] == row_next[c] == row_next[c + 1]:
                penalty += 3

    # Rule 4: Dark-to-total module balance
    dark_count = sum(1 for row in matrix for cell in row if cell)
    total = size * size
    k = abs(dark_count * 20 - total * 10) // total
    penalty += k * 10
    return penalty


@dataclass(frozen=True)
class QrMatrix:
    """Encoded ISO/IEC 18004 QR symbol matrix."""

    version: int
    ec_level: str
    mask: int
    modules: tuple[tuple[bool, ...], ...]

    @property
    def size(self) -> int:
        return len(self.modules)


def encode_qr(data: str | bytes, *, ec_level: str = "M") -> QrMatrix:
    """Encode a UTF-8 string or bytes into an ISO/IEC 18004 QR symbol matrix."""
    level = ec_level.strip().upper() if isinstance(ec_level, str) else ""
    if level not in _EC_TABLE:
        raise ValueError(f"ec_level must be one of L, M, Q, H; got {ec_level!r}")

    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if not payload:
        raise ValueError("QR data must not be empty")

    version = _select_version(len(payload), level)
    data_cw = _encode_data_codewords(payload, version, level)
    final_cw = _interleave_blocks(data_cw, version, level)

    base_matrix, is_func = _place_function_patterns(version)
    _place_codewords(base_matrix, is_func, final_cw)

    size = len(base_matrix)
    best_mask = 0
    best_penalty = 1 << 30
    best_matrix: list[list[bool]] | None = None

    for mask in range(8):
        candidate = [
            [
                base_matrix[r][c] if is_func[r][c] else (base_matrix[r][c] ^ _mask_condition(mask, r, c))
                for c in range(size)
            ]
            for r in range(size)
        ]
        _write_format_info(candidate, level, mask)
        score = _penalty_score(candidate)
        if score < best_penalty:
            best_penalty = score
            best_mask = mask
            best_matrix = candidate

    assert best_matrix is not None
    return QrMatrix(
        version=version,
        ec_level=level,
        mask=best_mask,
        modules=tuple(tuple(row) for row in best_matrix),
    )


def _validate_color(color: str, name: str) -> str:
    """Strictly allowlist hex (#RGB / #RRGGBB) or plain alphabetic CSS color names."""
    if not isinstance(color, str):
        raise ValueError(f"{name} must be a color string")
    cleaned = color.strip()
    if not _SAFE_COLOR_RE.fullmatch(cleaned):
        raise ValueError(
            f"{name} must be a hex color (#RGB or #RRGGBB) or plain color name; got {color!r}"
        )
    return cleaned


def _validate_render_dimensions(border: int, module_size: int) -> None:
    if isinstance(border, bool) or not isinstance(border, int) or border < 0 or border > MAX_BORDER:
        raise ValueError(f"border must be an integer between 0 and {MAX_BORDER}; got {border!r}")
    if (
        isinstance(module_size, bool)
        or not isinstance(module_size, int)
        or module_size <= 0
        or module_size > MAX_MODULE_SIZE
    ):
        raise ValueError(
            f"module_size must be an integer between 1 and {MAX_MODULE_SIZE}; got {module_size!r}"
        )


def render_qr_svg(
    data: str | bytes,
    *,
    ec_level: str = "M",
    border: int = 4,
    module_size: int = 8,
    dark_color: str = "#000000",
    light_color: str = "#ffffff",
) -> str:
    """Render an ISO/IEC 18004 QR code as a self-contained inline SVG string.

    Pure Python standard library — makes no external network calls and emits no
    external links, scripts, or CDN references.
    """
    _validate_render_dimensions(border, module_size)

    dark = _validate_color(dark_color, "dark_color")
    light = _validate_color(light_color, "light_color")

    qr = encode_qr(data, ec_level=ec_level)
    dim = qr.size + 2 * border
    px_dim = dim * module_size

    # Compact path emitting each dark module as a 1x1 unit square in viewBox coordinates.
    path_parts: list[str] = []
    for r, row in enumerate(qr.modules):
        y = r + border
        c = 0
        while c < qr.size:
            if row[c]:
                run_start = c
                while c < qr.size and row[c]:
                    c += 1
                run_len = c - run_start
                x = run_start + border
                path_parts.append(f"M{x},{y}h{run_len}v1h-{run_len}z")
            else:
                c += 1

    path_d = "".join(path_parts)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{px_dim}" height="{px_dim}" viewBox="0 0 {dim} {dim}" '
        f'shape-rendering="crispEdges" role="img" aria-label="TOTP QR code">'
        f'<rect width="{dim}" height="{dim}" fill="{light}"/>'
        f'<path d="{path_d}" fill="{dark}"/>'
        f"</svg>"
    )


def render_qr_png(
    data: str | bytes,
    *,
    ec_level: str = "M",
    border: int = 4,
    module_size: int = 8,
    dark_color: str = "#000000",
    light_color: str = "#ffffff",
) -> bytes:
    """Render an ISO/IEC 18004 QR code as PNG bytes.

    Requires the optional ``png`` extra (``pip install sentinel-totp[png]``).
    """
    _validate_render_dimensions(border, module_size)

    dark = _validate_color(dark_color, "dark_color")
    light = _validate_color(light_color, "light_color")

    try:
        from PIL import Image, ImageColor
    except ImportError as exc:
        raise ImportError(
            "PNG rendering requires Pillow. Install the optional extra with: "
            "pip install sentinel-totp[png]"
        ) from exc

    qr = encode_qr(data, ec_level=ec_level)
    dim = qr.size + 2 * border
    dark_rgb = ImageColor.getrgb(dark)
    light_rgb = ImageColor.getrgb(light)

    img = Image.new("RGB", (dim, dim), light_rgb)
    pixels = img.load()
    assert pixels is not None
    for r, row in enumerate(qr.modules):
        for c, is_dark in enumerate(row):
            if is_dark:
                pixels[c + border, r + border] = dark_rgb

    if module_size > 1:
        img = img.resize(
            (dim * module_size, dim * module_size),
            resample=Image.Resampling.NEAREST,
        )

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
