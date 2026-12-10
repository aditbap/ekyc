#!/usr/bin/env python3
"""Pure-stdlib synthetic ID-1 card fixture generator for ekyc-document tests.

Generates completely synthetic geometric ID-1 cards (no real KTPs, no real PII,
no real faces) on contrasting dark/textured backgrounds, plus negative quality
fixtures (blank, heavily blurred, excessive glare), and writes manifest.json.

Uses only Python 3 standard library modules (zlib, struct, json, math, random).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import struct
import zlib
from pathlib import Path

ID1_ASPECT = 85.60 / 53.98  # ~1.58577


def write_png_rgb(path: Path, width: int, height: int, rgb_bytes: bytearray) -> None:
    """Encode an RGB8 buffer as a valid PNG using only zlib and struct."""
    assert len(rgb_bytes) == width * height * 3

    def chunk(tag: bytes, data: bytes) -> bytes:
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    stride = width * 3
    raw_rows = bytearray((stride + 1) * height)
    for y in range(height):
        dst_off = y * (stride + 1)
        src_off = y * stride
        raw_rows[dst_off] = 0  # filter type None
        raw_rows[dst_off + 1 : dst_off + 1 + stride] = rgb_bytes[src_off : src_off + stride]

    idat = zlib.compress(bytes(raw_rows), level=6)
    png_data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    path.write_bytes(png_data)


def build_synthetic_card(w: int = 856, h: int = 540) -> bytearray:
    """Create a 856x540 synthetic ID-1 card bitmap with borders, text bars, and geometric photo."""
    buf = bytearray(w * h * 3)
    for y in range(h):
        ty = y / max(1, h - 1)
        for x in range(w):
            tx = x / max(1, w - 1)
            # Light cyan/sky-blue gradient with subtle security wave
            wave = 6.0 * math.sin(tx * 18.0 + ty * 6.0)
            r = int(max(0, min(255, 178 + 26 * tx + wave)))
            g = int(max(0, min(255, 214 + 22 * ty + wave * 0.7)))
            b = int(max(0, min(255, 238 + 14 * (1.0 - tx))))
            idx = (y * w + x) * 3
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b

    def fill_rect(x0: int, y0: int, x1: int, y1: int, color: tuple[int, int, int]) -> None:
        cx0, cx1 = max(0, x0), min(w, x1)
        cy0, cy1 = max(0, y0), min(h, y1)
        cr, cg, cb = color
        for yy in range(cy0, cy1):
            row_off = yy * w * 3
            for xx in range(cx0, cx1):
                i = row_off + xx * 3
                buf[i] = cr
                buf[i + 1] = cg
                buf[i + 2] = cb

    # Crisp dark navy outer border
    border = 6
    fill_rect(0, 0, w, border, (28, 48, 78))
    fill_rect(0, h - border, w, h, (28, 48, 78))
    fill_rect(0, 0, border, h, (28, 48, 78))
    fill_rect(w - border, 0, w, h, (28, 48, 78))

    # Top header strip + simulated title bars
    fill_rect(36, 28, 560, 52, (24, 38, 64))
    fill_rect(120, 62, 470, 80, (36, 54, 86))

    # Simulated NIK bar (bold dark bar)
    fill_rect(42, 114, 150, 134, (30, 36, 48))
    fill_rect(175, 110, 520, 140, (18, 24, 36))

    # Simulated field label + value bars
    field_rows = [
        (165, 140, 440),
        (198, 160, 410),
        (231, 150, 390),
        (264, 175, 510),
        (297, 130, 360),
        (330, 155, 420),
        (363, 145, 380),
        (396, 165, 450),
        (429, 135, 340),
        (462, 150, 395),
    ]
    for ry, lbl_end, val_end in field_rows:
        fill_rect(42, ry, lbl_end, ry + 14, (45, 55, 70))
        fill_rect(195, ry, val_end, ry + 16, (25, 32, 46))

    # Synthetic geometric photo box on the right (solid red background + abstract silhouette)
    px0, py0, px1, py1 = 605, 115, 815, 385
    fill_rect(px0 - 3, py0 - 3, px1 + 3, py1 + 3, (25, 38, 60))
    fill_rect(px0, py0, px1, py1, (185, 38, 42))

    # Abstract geometric head & shoulders (non-photographic)
    cx = (px0 + px1) // 2
    cy = py0 + 105
    for yy in range(py0, py1):
        for xx in range(px0, px1):
            dx = xx - cx
            dy = yy - cy
            # Circle head + rounded shoulders
            in_head = dx * dx + dy * dy <= 44 * 44
            in_shoulders = (yy > py0 + 155) and ((dx / 84.0) ** 2 + ((yy - py1) / 98.0) ** 2 <= 1.0)
            if in_head:
                i = (yy * w + xx) * 3
                buf[i], buf[i + 1], buf[i + 2] = 225, 190, 165
            elif in_shoulders:
                i = (yy * w + xx) * 3
                buf[i], buf[i + 1], buf[i + 2] = 35, 52, 85

    # Signature box below photo
    fill_rect(635, 415, 790, 485, (235, 242, 248))
    fill_rect(655, 445, 770, 455, (30, 40, 58))
    return buf


def solve_8x8(a: list[list[float]], b: list[float]) -> list[float]:
    """Solve 8x8 linear system with partial pivoting."""
    a = [row[:] for row in a]
    b = b[:]
    for col in range(8):
        pivot = max(range(col, 8), key=lambda r: abs(a[r][col]))
        a[col], a[pivot] = a[pivot], a[col]
        b[col], b[pivot] = b[pivot], b[col]
        diag = a[col][col]
        for row in range(col + 1, 8):
            factor = a[row][col] / diag
            for k in range(col, 8):
                a[row][k] -= factor * a[col][k]
            b[row] -= factor * b[col]
    x = [0.0] * 8
    for row in range(7, -1, -1):
        s = b[row] - sum(a[row][k] * x[k] for k in range(row + 1, 8))
        x[row] = s / a[row][row]
    return x


def compute_homography(dst_pts: list[tuple[float, float]], src_w: int, src_h: int) -> list[float]:
    """Compute homography mapping canvas (x, y) -> card (u, v)."""
    src_pts = [(0.0, 0.0), (src_w - 1.0, 0.0), (src_w - 1.0, src_h - 1.0), (0.0, src_h - 1.0)]
    a: list[list[float]] = []
    b: list[float] = []
    for (x, y), (u, v) in zip(dst_pts, src_pts):
        a.append([x, y, 1.0, 0.0, 0.0, 0.0, -x * u, -y * u])
        b.append(u)
        a.append([0.0, 0.0, 0.0, x, y, 1.0, -x * v, -y * v])
        b.append(v)
    return solve_8x8(a, b)


def make_background(w: int, h: int, style: str, seed: int) -> bytearray:
    """Generate contrasting dark/textured background."""
    rng = random.Random(seed)
    buf = bytearray(w * h * 3)
    for y in range(h):
        for x in range(w):
            if style == "slate":
                n = rng.randint(-6, 6)
                r, g, b = 34 + n, 38 + n, 46 + n
            elif style == "wood":
                grain = int(10 * math.sin(y * 0.14 + 2.5 * math.sin(x * 0.025)))
                n = rng.randint(-4, 4)
                r = 56 + grain + n
                g = 38 + (grain * 2) // 3 + n
                b = 26 + grain // 2 + n
            elif style == "fabric":
                weave = 7 if ((x // 4 + y // 4) % 2 == 0) else -7
                n = rng.randint(-5, 5)
                r, g, b = 28 + weave + n, 36 + weave + n, 52 + weave + n
            elif style == "noisy":
                n = rng.randint(-14, 14)
                r, g, b = 44 + n, 42 + n, 40 + n
            else:  # charcoal
                grad = int(16 * (x / max(1, w - 1)))
                n = rng.randint(-5, 5)
                r, g, b = 24 + grad + n, 26 + grad + n, 30 + grad + n

            idx = (y * w + x) * 3
            buf[idx] = max(0, min(255, r))
            buf[idx + 1] = max(0, min(255, g))
            buf[idx + 2] = max(0, min(255, b))
    return buf


def render_card_on_canvas(
    card: bytearray,
    card_w: int,
    card_h: int,
    canvas_w: int,
    canvas_h: int,
    dst_quad: list[tuple[float, float]],
    bg_style: str,
    seed: int,
    brightness_scale: float = 1.0,
    noise_amp: int = 2,
) -> bytearray:
    """Composite a perspective-transformed card onto a textured background canvas."""
    canvas = make_background(canvas_w, canvas_h, bg_style, seed)
    h_mat = compute_homography(dst_quad, card_w, card_h)
    rng = random.Random(seed + 999)

    min_x = max(0, int(math.floor(min(p[0] for p in dst_quad))) - 1)
    max_x = min(canvas_w - 1, int(math.ceil(max(p[0] for p in dst_quad))) + 1)
    min_y = max(0, int(math.floor(min(p[1] for p in dst_quad))) - 1)
    max_y = min(canvas_h - 1, int(math.ceil(max(p[1] for p in dst_quad))) + 1)

    for y in range(min_y, max_y + 1):
        for x in range(min_x, max_x + 1):
            denom = h_mat[6] * x + h_mat[7] * y + 1.0
            if abs(denom) < 1e-9:
                continue
            u = (h_mat[0] * x + h_mat[1] * y + h_mat[2]) / denom
            v = (h_mat[3] * x + h_mat[4] * y + h_mat[5]) / denom
            if 0.0 <= u <= card_w - 1.0 and 0.0 <= v <= card_h - 1.0:
                u0 = int(math.floor(u))
                v0 = int(math.floor(v))
                u1 = min(card_w - 1, u0 + 1)
                v1 = min(card_h - 1, v0 + 1)
                fu = u - u0
                fv = v - v0
                w00 = (1.0 - fu) * (1.0 - fv)
                w10 = fu * (1.0 - fv)
                w01 = (1.0 - fu) * fv
                w11 = fu * fv

                i00 = (v0 * card_w + u0) * 3
                i10 = (v0 * card_w + u1) * 3
                i01 = (v1 * card_w + u0) * 3
                i11 = (v1 * card_w + u1) * 3

                dst_idx = (y * canvas_w + x) * 3
                n = rng.randint(-noise_amp, noise_amp) if noise_amp > 0 else 0
                for c in range(3):
                    val = (
                        w00 * card[i00 + c]
                        + w10 * card[i10 + c]
                        + w01 * card[i01 + c]
                        + w11 * card[i11 + c]
                    ) * brightness_scale + n
                    canvas[dst_idx + c] = max(0, min(255, int(round(val))))
    return canvas


def rotated_rect_quad(
    cx: float,
    cy: float,
    card_w: float,
    angle_deg: float,
    skew_top: float = 0.0,
    skew_right: float = 0.0,
) -> list[tuple[float, float]]:
    """Build 4 corners [TL, TR, BR, BL] with ID-1 aspect ratio, rotation, and optional perspective skew."""
    card_h = card_w / ID1_ASPECT
    hw = card_w / 2.0
    hh = card_h / 2.0
    local = [
        (-hw + skew_top, -hh),
        (hw - skew_top, -hh + skew_right),
        (hw, hh - skew_right),
        (-hw, hh),
    ]
    rad = math.radians(angle_deg)
    cos_a = math.cos(rad)
    sin_a = math.sin(rad)
    return [
        (cx + lx * cos_a - ly * sin_a, cy + lx * sin_a + ly * cos_a)
        for lx, ly in local
    ]


def box_blur_separable(buf: bytearray, w: int, h: int, radius: int, passes: int) -> bytearray:
    """Fast separable box blur using prefix sums."""
    cur = bytearray(buf)
    for _ in range(passes):
        # Horizontal pass
        tmp = bytearray(w * h * 3)
        win = 2 * radius + 1
        for y in range(h):
            row_off = y * w * 3
            for c in range(3):
                acc = sum(cur[row_off + min(w - 1, max(0, x)) * 3 + c] for x in range(-radius, radius + 1))
                for x in range(w):
                    tmp[row_off + x * 3 + c] = acc // win
                    x_out = max(0, x - radius)
                    x_in = min(w - 1, x + radius + 1)
                    acc += cur[row_off + x_in * 3 + c] - cur[row_off + x_out * 3 + c]
        # Vertical pass
        nxt = bytearray(w * h * 3)
        for x in range(w):
            for c in range(3):
                acc = sum(tmp[(min(h - 1, max(0, y)) * w + x) * 3 + c] for y in range(-radius, radius + 1))
                for y in range(h):
                    nxt[(y * w + x) * 3 + c] = acc // win
                    y_out = max(0, y - radius)
                    y_in = min(h - 1, y + radius + 1)
                    acc += tmp[(y_in * w + x) * 3 + c] - tmp[(y_out * w + x) * 3 + c]
        cur = nxt
    return cur


def generate_fixtures(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    card_w, card_h = 856, 540
    card = build_synthetic_card(card_w, card_h)

    specs = [
        # Positive fixtures (12 varied scenes)
        ("pos_01_centered.png", 800, 600, rotated_rect_quad(400, 300, 620, 0.0), "slate", 101, 1.0, 2, True, "positive", None),
        ("pos_02_tight_crop.png", 920, 590, rotated_rect_quad(460, 295, 830, 0.5), "charcoal", 102, 1.0, 1, True, "positive", None),
        ("pos_03_padded_small.png", 1000, 750, rotated_rect_quad(460, 360, 560, -1.5), "fabric", 103, 0.98, 2, True, "positive", None),
        ("pos_04_rotated_pos6.png", 900, 680, rotated_rect_quad(450, 340, 650, 6.0), "wood", 104, 1.0, 2, True, "positive", None),
        ("pos_05_rotated_neg8.png", 900, 680, rotated_rect_quad(450, 340, 640, -8.0), "charcoal", 105, 0.96, 2, True, "positive", None),
        ("pos_06_skew_trapezoid.png", 920, 700, rotated_rect_quad(460, 350, 660, 1.0, skew_top=28.0), "slate", 106, 1.0, 2, True, "positive", None),
        ("pos_07_skew_side.png", 920, 700, rotated_rect_quad(460, 350, 660, -2.0, skew_right=20.0), "fabric", 107, 1.0, 2, True, "positive", None),
        ("pos_08_rotated_14deg.png", 960, 720, rotated_rect_quad(480, 360, 620, 14.0, skew_top=14.0), "wood", 108, 0.97, 2, True, "positive", None),
        ("pos_09_dim_lighting.png", 860, 640, rotated_rect_quad(430, 320, 640, 2.0), "charcoal", 109, 0.72, 2, True, "positive", None),
        ("pos_10_noisy_bg.png", 880, 660, rotated_rect_quad(440, 330, 630, -3.5), "noisy", 110, 1.0, 5, True, "positive", None),
        ("pos_11_offcenter_br.png", 960, 720, rotated_rect_quad(545, 405, 610, -5.0), "slate", 111, 1.0, 2, True, "positive", None),
        ("pos_12_portrait_frame.png", 700, 900, rotated_rect_quad(350, 450, 560, 3.0), "fabric", 112, 1.0, 2, True, "positive", None),
    ]

    manifest_entries = []
    for fname, cw, ch, quad, bg, seed, bscale, namp, should_loc, kind, exp_reason in specs:
        img = render_card_on_canvas(card, card_w, card_h, cw, ch, quad, bg, seed, bscale, namp)
        write_png_rgb(out_dir / fname, cw, ch, img)
        manifest_entries.append(
            {
                "filename": fname,
                "should_locate": should_loc,
                "kind": kind,
                "expected_reason": exp_reason,
                "width": cw,
                "height": ch,
                "src_quad": [[round(x, 2), round(y, 2)] for x, y in quad],
            }
        )

    # Negative 1: Blank uniform gray image
    bw, bh = 800, 600
    blank = bytearray([128, 128, 128] * (bw * bh))
    write_png_rgb(out_dir / "neg_01_blank.png", bw, bh, blank)
    manifest_entries.append(
        {
            "filename": "neg_01_blank.png",
            "should_locate": False,
            "kind": "negative_blank",
            "expected_reason": "LOW_QUALITY",
            "width": bw,
            "height": bh,
            "src_quad": None,
        }
    )

    # Negative 2: Heavily blurred card image
    blur_quad = rotated_rect_quad(400, 300, 620, 2.0)
    sharp_for_blur = render_card_on_canvas(card, card_w, card_h, bw, bh, blur_quad, "slate", 201, 1.0, 0)
    blurred = box_blur_separable(sharp_for_blur, bw, bh, radius=10, passes=4)
    write_png_rgb(out_dir / "neg_02_blurry.png", bw, bh, blurred)
    manifest_entries.append(
        {
            "filename": "neg_02_blurry.png",
            "should_locate": False,
            "kind": "negative_blurry",
            "expected_reason": "LOW_QUALITY",
            "width": bw,
            "height": bh,
            "src_quad": None,
        }
    )

    # Negative 3: Heavy blown-out specular glare (> 35% saturated white)
    glare_quad = rotated_rect_quad(400, 300, 620, -1.0)
    glare_img = render_card_on_canvas(card, card_w, card_h, bw, bh, glare_quad, "slate", 202, 1.0, 2)
    for y in range(bh):
        for x in range(bw):
            dx = (x - 400) / 260.0
            dy = (y - 300) / 170.0
            if dx * dx + dy * dy <= 1.0:
                idx = (y * bw + x) * 3
                glare_img[idx] = 255
                glare_img[idx + 1] = 255
                glare_img[idx + 2] = 255
    write_png_rgb(out_dir / "neg_03_glare.png", bw, bh, glare_img)
    manifest_entries.append(
        {
            "filename": "neg_03_glare.png",
            "should_locate": False,
            "kind": "negative_glare",
            "expected_reason": "LOW_QUALITY",
            "width": bw,
            "height": bh,
            "src_quad": None,
        }
    )

    manifest = {
        "version": 1,
        "generator": "ml/synth/ktp_generator.py",
        "fixtures": manifest_entries,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic ID-1 KTP fixtures.")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("tests/fixtures/ktp_synthetic"),
        help="Output directory for synthetic PNG fixtures and manifest.json",
    )
    args = parser.parse_args()
    generate_fixtures(args.out)


if __name__ == "__main__":
    main()
