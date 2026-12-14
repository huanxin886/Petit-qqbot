"""2x Retina 中性通透磨砂玻璃画布、系统字体探测与抗锯齿绘图原语。

所有半透明元素均绘制在独立 RGBA 局部图层再通过 `Image.alpha_composite` 合成，
避免 Pillow `ImageDraw` 直接覆写 alpha 产生刺眼实心色块。
"""

from __future__ import annotations

import io
import os
import random
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

try:
    from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont

    HAS_PILLOW = True
except ImportError:  # pragma: no cover
    HAS_PILLOW = False

ThemeName = Literal["dark", "light"]

SCALE = 2
CARD_W = 680
OUTER_PAD = 28
INNER_PAD = 28


@dataclass(frozen=True, slots=True)
class Palette:
    bg_start: tuple[int, int, int]
    bg_end: tuple[int, int, int]
    orbs: tuple[tuple[float, float, float, tuple[int, int, int], float], ...]
    is_dark: bool
    fg_primary: tuple[int, int, int, int]
    fg_secondary: tuple[int, int, int, int]
    fg_muted: tuple[int, int, int, int]
    sub_fill: tuple[int, int, int, int]
    sub_border: tuple[int, int, int, int]
    pill_fill: tuple[int, int, int, int]
    pill_border: tuple[int, int, int, int]
    code_fill: tuple[int, int, int, int]
    code_fg: tuple[int, int, int, int]
    divider: tuple[int, int, int, int]
    dot_accent: tuple[int, int, int, int]
    dot_ok: tuple[int, int, int, int]
    dot_warm: tuple[int, int, int, int]


DARK_PALETTE = Palette(
    bg_start=(12, 15, 22),
    bg_end=(21, 26, 36),
    orbs=(
        (0.16, 0.14, 0.54, (130, 165, 210), 0.22),
        (0.86, 0.24, 0.48, (186, 174, 156), 0.16),
        (0.55, 0.88, 0.56, (112, 152, 178), 0.18),
    ),
    is_dark=True,
    fg_primary=(244, 247, 252, 255),
    fg_secondary=(196, 205, 219, 255),
    fg_muted=(144, 155, 173, 255),
    sub_fill=(255, 255, 255, 16),
    sub_border=(255, 255, 255, 32),
    pill_fill=(255, 255, 255, 22),
    pill_border=(255, 255, 255, 42),
    code_fill=(255, 255, 255, 28),
    code_fg=(245, 248, 255, 255),
    divider=(255, 255, 255, 24),
    dot_accent=(126, 186, 242, 255),
    dot_ok=(110, 209, 158, 255),
    dot_warm=(238, 186, 108, 255),
)

LIGHT_PALETTE = Palette(
    bg_start=(237, 241, 247),
    bg_end=(224, 232, 242),
    orbs=(
        (0.18, 0.15, 0.52, (168, 198, 232), 0.34),
        (0.84, 0.28, 0.46, (226, 210, 188), 0.28),
        (0.48, 0.86, 0.54, (176, 206, 218), 0.26),
    ),
    is_dark=False,
    fg_primary=(24, 30, 41, 255),
    fg_secondary=(68, 78, 94, 255),
    fg_muted=(110, 121, 138, 255),
    sub_fill=(255, 255, 255, 125),
    sub_border=(255, 255, 255, 195),
    pill_fill=(255, 255, 255, 155),
    pill_border=(15, 23, 42, 24),
    code_fill=(15, 23, 42, 16),
    code_fg=(28, 38, 54, 255),
    divider=(15, 23, 42, 22),
    dot_accent=(56, 132, 214, 255),
    dot_ok=(46, 156, 104, 255),
    dot_warm=(208, 136, 44, 255),
)


_BEIJING_TZ = timezone(timedelta(hours=8))


def default_scheduled_theme(now: datetime | None = None) -> ThemeName:
    """按北京时间（UTC+8）轮转默认主题：20:00-07:00 深色，其余时间浅色。"""
    dt = (now or datetime.now(_BEIJING_TZ)).astimezone(_BEIJING_TZ)
    return "dark" if (dt.hour >= 20 or dt.hour < 7) else "light"


def get_palette(theme: ThemeName | None = None) -> Palette:
    resolved = default_scheduled_theme() if theme is None else theme
    return DARK_PALETTE if resolved == "dark" else LIGHT_PALETTE


def _find_font(candidates: Sequence[str]) -> str | None:
    dirs: list[Path] = []
    if sys.platform == "win32":
        windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        dirs.extend([windir / "Fonts", Path.home() / "AppData/Local/Microsoft/Windows/Fonts"])
    elif sys.platform == "darwin":
        dirs.extend(
            [
                Path("/System/Library/Fonts"),
                Path("/System/Library/Fonts/Supplemental"),
                Path("/Library/Fonts"),
            ]
        )
    else:
        dirs.extend([Path("/usr/share/fonts"), Path("/usr/local/share/fonts")])
    for name in candidates:
        for base in dirs:
            direct = base / name
            if direct.is_file():
                return str(direct)
            if base.is_dir() and sys.platform not in ("win32", "darwin"):
                hit = next(base.rglob(name), None)
                if hit is not None and hit.is_file():
                    return str(hit)
    return None


def _load_font(candidates: Sequence[str], px: int) -> Any:
    path = _find_font(candidates)
    if path:
        try:
            return ImageFont.truetype(path, size=px)
        except OSError:
            pass
    try:
        return ImageFont.load_default(size=px)
    except TypeError:  # pragma: no cover
        return ImageFont.load_default()


def load_fonts(scale: int = SCALE) -> dict[str, Any]:
    reg = (
        "msyh.ttc",
        "PingFang.ttc",
        "NotoSansSC-Regular.otf",
        "NotoSansCJK-Regular.ttc",
        "Deng.ttf",
        "simhei.ttf",
        "DejaVuSans.ttf",
    )
    bold = (
        "msyhbd.ttc",
        "PingFang.ttc",
        "NotoSansSC-Bold.otf",
        "NotoSansCJK-Bold.ttc",
        "Dengb.ttf",
        "msyh.ttc",
        "DejaVuSans-Bold.ttf",
    )
    mono = (
        "CascadiaMono.ttf",
        "JetBrainsMono-Regular.ttf",
        "consola.ttf",
        "Menlo.ttc",
        "DejaVuSansMono.ttf",
        "msyh.ttc",
    )
    return {
        "eyebrow": _load_font(bold, round(12.2 * scale)),
        "badge": _load_font(bold, round(11.4 * scale)),
        "title": _load_font(bold, round(22.0 * scale)),
        "subtitle": _load_font(reg, round(13.0 * scale)),
        "section": _load_font(bold, round(12.8 * scale)),
        "label": _load_font(reg, round(11.4 * scale)),
        "value": _load_font(bold, round(15.2 * scale)),
        "body": _load_font(reg, round(13.4 * scale)),
        "code": _load_font(mono, round(12.8 * scale)),
        "cjk_code": _load_font(bold, round(12.6 * scale)),
        "footer": _load_font(reg, round(11.0 * scale)),
    }


def pick_mono_font(fonts: dict[str, Any], text: str) -> Any:
    return fonts["cjk_code"] if any(ord(ch) > 0x2E7F for ch in text) else fonts["code"]


def measure_text(draw: Any, text: str, font: Any) -> tuple[int, int]:
    bbox = draw.textbbox((0, 0), text or " ", font=font)
    return int(bbox[2] - bbox[0]), int(bbox[3] - bbox[1])


def truncate_px(draw: Any, text: str, font: Any, max_w: int) -> str:
    clean = " ".join(str(text).split())
    if not clean or measure_text(draw, clean, font)[0] <= max_w:
        return clean
    lo, hi = 0, len(clean)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if measure_text(draw, clean[:mid] + "…", font)[0] <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return (clean[:lo] + "…") if lo > 0 else "…"


def wrap_text(draw: Any, text: str, font: Any, max_w: int, max_lines: int = 4) -> list[str]:
    lines: list[str] = []
    for para in (text or "").splitlines():
        para = para.strip()
        if not para:
            continue
        cur = ""
        for ch in para:
            cand = cur + ch
            if cur and measure_text(draw, cand, font)[0] > max_w:
                lines.append(cur)
                cur = ch
                if len(lines) >= max_lines:
                    break
            else:
                cur = cand
        if len(lines) >= max_lines:
            break
        if cur:
            lines.append(cur)
    lines = lines[:max_lines]
    if len(lines) == max_lines:
        lines[-1] = truncate_px(draw, lines[-1], font, max_w)
    return lines


def aa_rounded_mask(w: int, h: int, radius: int) -> Any:
    ss = 2
    big = Image.new("L", (w * ss, h * ss), 0)
    ImageDraw.Draw(big).rounded_rectangle(
        (0, 0, w * ss - 1, h * ss - 1), radius=radius * ss, fill=255
    )
    return big.resize((w, h), Image.Resampling.LANCZOS)


def draw_glass_box(
    canvas: Any,
    box: tuple[int, int, int, int],
    radius: int,
    *,
    fill: tuple[int, int, int, int] | None = None,
    outline: tuple[int, int, int, int] | None = None,
    outline_w: int = 1,
    top_hi: int = 0,
) -> None:
    x0, y0, x1, y1 = box
    bw, bh = max(1, x1 - x0), max(1, y1 - y0)
    layer = Image.new("RGBA", (bw, bh), (0, 0, 0, 0))
    if fill and fill[3] > 0:
        layer.paste(Image.new("RGBA", (bw, bh), fill), (0, 0), aa_rounded_mask(bw, bh, radius))
    if top_hi > 0 and bw > radius * 2:
        ImageDraw.Draw(layer).line(
            [(radius, max(1, outline_w)), (bw - radius, max(1, outline_w))],
            fill=(255, 255, 255, top_hi),
            width=max(1, outline_w),
        )
    if outline and outline[3] > 0:
        ImageDraw.Draw(layer).rounded_rectangle(
            (0, 0, bw - 1, bh - 1), radius=radius, outline=outline, width=outline_w
        )
    canvas.alpha_composite(layer, dest=(x0, y0))


def draw_dot(canvas: Any, cx: int, cy: int, r: int, color: tuple[int, int, int, int]) -> None:
    d = r * 2 + 2
    layer = Image.new("RGBA", (d, d), (0, 0, 0, 0))
    ImageDraw.Draw(layer).ellipse((1, 1, d - 2, d - 2), fill=color)
    canvas.alpha_composite(layer, dest=(cx - r - 1, cy - r - 1))


def build_frosted_canvas(card_h_css: int, pal: Palette) -> tuple[Any, tuple[int, int, int, int]]:
    s = SCALE
    w = (CARD_W + OUTER_PAD * 2) * s
    h = (card_h_css + OUTER_PAD * 2) * s
    sw, sh = max(120, w // 4), max(80, h // 4)
    base = Image.new("RGBA", (sw, sh))
    denom = max(1.0, float(sw + sh - 2))
    sr, sg, sb = pal.bg_start
    er, eg, eb = pal.bg_end
    base.putdata(
        [
            (
                round(sr + (er - sr) * ((px + py) / denom)),
                round(sg + (eg - sg) * ((px + py) / denom)),
                round(sb + (eb - sb) * ((px + py) / denom)),
                255,
            )
            for py in range(sh)
            for px in range(sw)
        ]
    )
    for cx_r, cy_r, rad_r, (cr, cg, cb), op in pal.orbs:
        orb = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        cx, cy = cx_r * sw, cy_r * sh
        rx = rad_r * sw * 0.66
        ry = max(rad_r * sh * 0.74, rx * 0.68)
        ImageDraw.Draw(orb).ellipse(
            (cx - rx, cy - ry, cx + rx, cy + ry),
            fill=(cr, cg, cb, max(1, min(255, round(op * 255)))),
        )
        orb = orb.filter(ImageFilter.GaussianBlur(radius=max(16.0, rx * 0.48)))
        base.alpha_composite(orb)

    canvas = base.resize((w, h), Image.Resampling.BICUBIC)
    rng = random.Random(2026)
    tile = Image.new("RGBA", (128, 128))
    tile.putdata([(v, v, v, 4) for v in (rng.randint(0, 255) for _ in range(128 * 128))])
    noise = Image.new("RGBA", (w, h))
    for ny in range(0, h, 128):
        for nx in range(0, w, 128):
            noise.paste(tile, (nx, ny))
    canvas = Image.alpha_composite(canvas, noise)

    cx0, cy0 = OUTER_PAD * s, OUTER_PAD * s
    cw, ch = CARD_W * s, card_h_css * s
    radius = 22 * s

    shadow = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle(
        (cx0, cy0 + 10 * s, cx0 + cw, cy0 + ch + 10 * s),
        radius=radius,
        fill=(6, 10, 20, 92 if pal.is_dark else 34),
    )
    canvas.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(radius=18 * s)))

    crop = canvas.crop((cx0, cy0, cx0 + cw, cy0 + ch))
    blurred = (
        crop.resize((max(1, cw // 2), max(1, ch // 2)), Image.Resampling.BILINEAR)
        .filter(ImageFilter.GaussianBlur(radius=20 * s))
        .resize((cw, ch), Image.Resampling.BICUBIC)
    )
    frosted = ImageEnhance.Color(blurred.convert("RGB")).enhance(1.26).convert("RGBA")
    tint = Image.new("RGBA", (1, ch))
    if pal.is_dark:
        tint.putdata([(22, 27, 38, round(182 - 22 * (r / max(1, ch - 1)))) for r in range(ch)])
    else:
        tint.putdata([(255, 255, 255, round(192 - 24 * (r / max(1, ch - 1)))) for r in range(ch)])
    frosted = Image.alpha_composite(frosted, tint.resize((cw, ch), Image.Resampling.BILINEAR))
    panel = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    panel.paste(frosted, (0, 0), aa_rounded_mask(cw, ch, radius))
    canvas.alpha_composite(panel, dest=(cx0, cy0))

    draw_glass_box(
        canvas,
        (cx0, cy0, cx0 + cw, cy0 + ch),
        radius,
        outline=(255, 255, 255, 42) if pal.is_dark else (255, 255, 255, 220),
        outline_w=max(1, s),
        top_hi=78 if pal.is_dark else 235,
    )
    return canvas, (cx0, cy0, cx0 + cw, cy0 + ch)


def draw_card_header(
    canvas: Any,
    draw: Any,
    fonts: dict[str, Any],
    pal: Palette,
    *,
    x: int,
    right_x: int,
    y: int,
    eyebrow: str,
    badge: str,
    dot_color: tuple[int, int, int, int],
    title: str,
    subtitle: str = "",
) -> int:
    s = SCALE
    draw_dot(canvas, x + 4 * s, y + 8 * s, 4 * s, dot_color)
    draw.text((x + 15 * s, y), eyebrow, font=fonts["eyebrow"], fill=pal.fg_muted)

    if badge:
        bw, bh = measure_text(draw, badge, fonts["badge"])
        px, py = 11 * s, 5 * s
        pw, ph = bw + px * 2, bh + py * 2
        bx0, by0 = right_x - pw, y - 3 * s
        draw_glass_box(
            canvas,
            (bx0, by0, right_x, by0 + ph),
            ph // 2,
            fill=pal.pill_fill,
            outline=pal.pill_border,
            outline_w=max(1, s // 2),
        )
        draw.text((bx0 + px, by0 + py - 1), badge, font=fonts["badge"], fill=pal.fg_secondary)

    y += 28 * s
    draw.text(
        (x, y),
        truncate_px(draw, title, fonts["title"], right_x - x),
        font=fonts["title"],
        fill=pal.fg_primary,
    )
    y += 34 * s
    if subtitle:
        draw.text(
            (x, y),
            truncate_px(draw, subtitle, fonts["subtitle"], right_x - x),
            font=fonts["subtitle"],
            fill=pal.fg_secondary,
        )
        y += 24 * s
    return y + 10 * s


def draw_card_footer(
    canvas: Any,
    draw: Any,
    fonts: dict[str, Any],
    pal: Palette,
    *,
    x: int,
    right_x: int,
    y: int,
    left_text: str,
    right_text: str = "星布谷地助手",
) -> None:
    s = SCALE
    bar = Image.new("RGBA", (right_x - x, max(1, s // 2)), pal.divider)
    canvas.alpha_composite(bar, dest=(x, y))
    fy = y + 12 * s
    draw.text((x, fy), left_text, font=fonts["footer"], fill=pal.fg_muted)
    rw, _ = measure_text(draw, right_text, fonts["footer"])
    draw.text((right_x - rw, fy), right_text, font=fonts["footer"], fill=pal.fg_muted)


def export_png_bytes(canvas: Any) -> bytes:
    """导出高质量压缩 PNG（自动剥离多余透明通道并在视觉无损 PSNR 护栏内最优压缩）。"""
    from hx_qqbot_sdk import optimize_png_bytes

    buf = io.BytesIO()
    canvas.convert("RGB").save(buf, format="PNG", compress_level=6)
    return optimize_png_bytes(buf.getvalue())
