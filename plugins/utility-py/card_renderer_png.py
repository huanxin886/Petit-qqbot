"""Pillow 2x Retina 真磨砂玻璃 PNG 卡片图渲染实现（可选增强模块）。

核心技术细节：
- Pillow `ImageDraw.Draw(rgba_img)` 对 RGBA 像素直接覆写而不做 alpha 混合；
  本模块所有半透明层（漫射光斑、投影、毛玻璃背板、嵌套次级玻璃、微噪点、边框高光）
  均在独立 RGBA 图层绘制后经 `Image.alpha_composite` 合成，保证光学通透度准确。
- 卡片背板真实裁剪云雾背景并施加高斯模糊 + 轻度饱和增强，模拟 `backdrop-filter: blur(28px)`。
- 圆角遮罩采用 2x 超采样后 `LANCZOS` 下采样，避免大圆角边缘锯齿。
"""

from __future__ import annotations

import io
import os
import random
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .card_renderer import ThemeName

try:
    from PIL import Image, ImageDraw, ImageEnhance, ImageFilter, ImageFont

    HAS_PILLOW = True
except ImportError:  # pragma: no cover - 仅在无 Pillow 环境触发
    HAS_PILLOW = False


def _find_font_path(candidates: Sequence[str]) -> str | None:
    search_dirs: list[Path] = []
    if sys.platform == "win32":
        windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
        search_dirs.extend(
            [windir / "Fonts", Path.home() / "AppData/Local/Microsoft/Windows/Fonts"]
        )
    elif sys.platform == "darwin":
        search_dirs.extend(
            [
                Path("/System/Library/Fonts"),
                Path("/System/Library/Fonts/Supplemental"),
                Path("/Library/Fonts"),
                Path.home() / "Library/Fonts",
            ]
        )
    else:
        search_dirs.extend(
            [
                Path("/usr/share/fonts"),
                Path("/usr/local/share/fonts"),
                Path.home() / ".local/share/fonts",
            ]
        )

    for name in candidates:
        for base in search_dirs:
            direct = base / name
            if direct.is_file():
                return str(direct)
            if base.is_dir() and sys.platform not in ("win32", "darwin"):
                hit = next(base.rglob(name), None)
                if hit is not None and hit.is_file():
                    return str(hit)
    return None


def _load_font(candidates: Sequence[str], size_px: int) -> Any:
    path = _find_font_path(candidates)
    if path is not None:
        try:
            return ImageFont.truetype(path, size=size_px)
        except OSError:
            pass
    try:
        return ImageFont.load_default(size=size_px)
    except TypeError:  # pragma: no cover - 兼容老版本 Pillow
        return ImageFont.load_default()


def _load_font_set(scale: int) -> dict[str, Any]:
    sans_regular = (
        "msyh.ttc",
        "PingFang.ttc",
        "NotoSansSC-Regular.otf",
        "NotoSansCJK-Regular.ttc",
        "NotoSansSC-VF.ttf",
        "Deng.ttf",
        "simhei.ttf",
        "DejaVuSans.ttf",
    )
    sans_bold = (
        "msyhbd.ttc",
        "PingFang.ttc",
        "NotoSansSC-Bold.otf",
        "NotoSansCJK-Bold.ttc",
        "Dengb.ttf",
        "msyh.ttc",
        "simhei.ttf",
        "DejaVuSans-Bold.ttf",
    )
    mono_regular = (
        "JetBrainsMono-Regular.ttf",
        "CascadiaMono.ttf",
        "consola.ttf",
        "Menlo.ttc",
        "DejaVuSansMono.ttf",
        "msyh.ttc",
    )
    return {
        "eyebrow": _load_font(sans_bold, round(12.2 * scale)),
        "badge": _load_font(sans_bold, round(11.2 * scale)),
        "title": _load_font(sans_bold, round(21.5 * scale)),
        "ref": _load_font(mono_regular, round(13.8 * scale)),
        "quote": _load_font(sans_regular, round(13.2 * scale)),
        "field_key": _load_font(sans_regular, round(10.8 * scale)),
        "field_val": _load_font(sans_bold, round(13.0 * scale)),
        "field_code": _load_font(mono_regular, round(11.8 * scale)),
        "body": _load_font(sans_regular, round(13.2 * scale)),
        "footer": _load_font(sans_regular, round(11.0 * scale)),
        "brand": _load_font(sans_bold, round(10.8 * scale)),
        "cjk_code": _load_font(sans_regular, round(11.8 * scale)),
    }


def _pick_code_font(fonts: dict[str, Any], text: str) -> Any:
    return fonts["cjk_code"] if any(ord(ch) > 0x2E7F for ch in text) else fonts["field_code"]


def _aa_rounded_mask(w: int, h: int, radius: int) -> Any:
    """2x 超采样抗锯齿圆角遮罩，让大圆角玻璃边缘丝滑无锯齿。"""
    ss = 2
    big = Image.new("L", (w * ss, h * ss), 0)
    ImageDraw.Draw(big).rounded_rectangle(
        (0, 0, w * ss - 1, h * ss - 1), radius=radius * ss, fill=255
    )
    return big.resize((w, h), Image.Resampling.LANCZOS)


def _composite_rounded_box(
    canvas: Any,
    box: tuple[int, int, int, int],
    radius: int,
    *,
    fill: tuple[int, int, int, int] | None = None,
    outline: tuple[int, int, int, int] | None = None,
    outline_width: int = 1,
    top_highlight_alpha: int = 0,
) -> None:
    """通过独立 RGBA 局部图层 + `alpha_composite` 精确绘制半透明圆角玻璃面板。"""
    x0, y0, x1, y1 = box
    bw, bh = max(1, x1 - x0), max(1, y1 - y0)
    layer = Image.new("RGBA", (bw, bh), (0, 0, 0, 0))
    if fill is not None and fill[3] > 0:
        mask = _aa_rounded_mask(bw, bh, radius)
        solid = Image.new("RGBA", (bw, bh), fill)
        layer.paste(solid, (0, 0), mask)
    if top_highlight_alpha > 0 and bw > radius * 2:
        hi = ImageDraw.Draw(layer)
        hi.line(
            [(radius, max(1, outline_width)), (bw - radius, max(1, outline_width))],
            fill=(255, 255, 255, top_highlight_alpha),
            width=max(1, outline_width),
        )
    if outline is not None and outline[3] > 0:
        od = ImageDraw.Draw(layer)
        od.rounded_rectangle(
            (0, 0, bw - 1, bh - 1), radius=radius, outline=outline, width=outline_width
        )
    canvas.alpha_composite(layer, dest=(x0, y0))


def _build_ambient_background(
    w: int,
    h: int,
    start_rgb: tuple[int, int, int],
    end_rgb: tuple[int, int, int],
    orbs: Sequence[tuple[float, float, float, str, float]],
    hex_to_rgb: Any,
) -> Any:
    """在 1/4 分辨率合成斜向云雾底色与超大半径漫射光斑再双三次放大，丝滑无色带且极快。"""
    sw, sh = max(120, w // 4), max(80, h // 4)
    base = Image.new("RGBA", (sw, sh))
    pixels: list[tuple[int, int, int, int]] = []
    denom = max(1.0, float(sw + sh - 2))
    sr, sg, sb = start_rgb
    er, eg, eb = end_rgb
    for py in range(sh):
        for px in range(sw):
            k = (px + py) / denom
            pixels.append(
                (
                    round(sr + (er - sr) * k),
                    round(sg + (eg - sg) * k),
                    round(sb + (eb - sb) * k),
                    255,
                )
            )
    base.putdata(pixels)

    for cx_r, cy_r, r_r, color_hex, opacity in orbs:
        orb_layer = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        od = ImageDraw.Draw(orb_layer)
        cx, cy = cx_r * sw, cy_r * sh
        rx = r_r * sw * 0.68
        ry = max(r_r * sh * 0.78, rx * 0.68)
        cr, cg, cb = hex_to_rgb(color_hex)
        od.ellipse(
            (cx - rx, cy - ry, cx + rx, cy + ry),
            fill=(cr, cg, cb, max(1, min(255, round(opacity * 255)))),
        )
        blur_r = max(18.0, rx * 0.48)
        orb_layer = orb_layer.filter(ImageFilter.GaussianBlur(radius=blur_r))
        base.alpha_composite(orb_layer)

    full = base.resize((w, h), Image.Resampling.BICUBIC)
    return _apply_subtle_grain(full, alpha=5)


def _apply_subtle_grain(img: Any, *, alpha: int) -> Any:
    """叠加确定性微弱光学噪点 tile，增强磨砂玻璃细腻颗粒感并消除渐变色带。"""
    tile_sz = 128
    rng = random.Random(42)
    tile = Image.new("RGBA", (tile_sz, tile_sz))
    tile.putdata(
        [(v, v, v, alpha) for v in (rng.randint(0, 255) for _ in range(tile_sz * tile_sz))]
    )
    noise = Image.new("RGBA", img.size)
    w, h = img.size
    for ny in range(0, h, tile_sz):
        for nx in range(0, w, tile_sz):
            noise.paste(tile, (nx, ny))
    return Image.alpha_composite(img, noise)


def _build_frosted_glass_panel(
    bg_canvas: Any,
    card_x: int,
    card_y: int,
    card_w: int,
    card_h: int,
    radius: int,
    scale: int,
    *,
    is_dark: bool,
) -> Any:
    """裁剪卡片下方背景并执行真实模糊 + 轻度饱和增强，再叠加垂直玻璃渐变与斜向光泽。"""
    crop = bg_canvas.crop((card_x, card_y, card_x + card_w, card_y + card_h))
    # 半分辨率模糊后放大：视觉等价于 `backdrop-filter: blur(28px)` 且耗时降低约 4 倍
    half = crop.resize((max(1, card_w // 2), max(1, card_h // 2)), Image.Resampling.BILINEAR)
    blurred = half.filter(ImageFilter.GaussianBlur(radius=22 * scale)).resize(
        (card_w, card_h), Image.Resampling.BICUBIC
    )
    saturated = ImageEnhance.Color(blurred.convert("RGB")).enhance(1.38).convert("RGBA")

    # 垂直半透明玻璃底膜（模拟自然天光下上亮下沉的真实玻璃厚度）
    tint = Image.new("RGBA", (1, card_h))
    tint_col: list[tuple[int, int, int, int]] = []
    for row in range(card_h):
        k = row / max(1, card_h - 1)
        if is_dark:
            r = round(38 - 17 * k)
            g = round(40 - 18 * k)
            b = round(46 - 20 * k)
            a = round((0.60 - 0.08 * k) * 255)
            tint_col.append((r, g, b, a))
        else:
            a = round((0.70 - 0.16 * k) * 255)
            tint_col.append((255, 255, 255, a))
    tint.putdata(tint_col)
    panel = Image.alpha_composite(
        saturated, tint.resize((card_w, card_h), Image.Resampling.NEAREST)
    )

    # 极克制左上角斜向玻璃镜面微反光（低分辨率插值保证顺滑）
    sw, sh = max(64, card_w // 8), max(32, card_h // 8)
    sheen_small = Image.new("RGBA", (sw, sh))
    peak = 0.055 if is_dark else 0.24
    sheen_px: list[tuple[int, int, int, int]] = []
    for sy in range(sh):
        for sx in range(sw):
            diag = (sx / max(1, sw - 1)) * 0.62 + (sy / max(1, sh - 1)) * 0.38
            strength = max(0.0, 1.0 - diag * 2.15) ** 1.6
            sheen_px.append((255, 255, 255, round(peak * strength * 255)))
    sheen_small.putdata(sheen_px)
    panel = Image.alpha_composite(
        panel, sheen_small.resize((card_w, card_h), Image.Resampling.BICUBIC)
    )

    # 顶部 1px 柔和内高光（水平两端淡出）
    hi_layer = Image.new("RGBA", (card_w, card_h), (0, 0, 0, 0))
    hd = ImageDraw.Draw(hi_layer)
    max_hi = 54 if is_dark else 242
    span = max(1, card_w - radius * 2)
    hi_h = max(1, round(0.9 * scale))
    for hx in range(radius, card_w - radius, 4):
        pos = (hx - radius) / span
        falloff = max(0.0, 1.0 - abs(pos * 2.0 - 1.0) ** 2.2)
        hd.rectangle(
            (hx, max(1, scale // 2), min(card_w - radius, hx + 4), max(1, scale // 2) + hi_h),
            fill=(255, 255, 255, round(max_hi * falloff)),
        )
    panel = Image.alpha_composite(panel, hi_layer)

    masked = Image.new("RGBA", (card_w, card_h), (0, 0, 0, 0))
    masked.paste(panel, (0, 0), _aa_rounded_mask(card_w, card_h, radius))
    return masked


def _composite_status_dot(
    canvas: Any, cx: float, cy: float, r: float, rgb: tuple[int, int, int]
) -> None:
    """绘制 7px 极简柔和语义小圆点（带 15% 极轻外晕）。"""
    pad = max(8, round(r * 2.6))
    sz = pad * 2
    layer = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    hr = r * 1.72
    d.ellipse((pad - hr, pad - hr, pad + hr, pad + hr), fill=(*rgb, 42))
    d.ellipse((pad - r, pad - r, pad + r, pad + r), fill=(*rgb, 255))
    canvas.alpha_composite(layer, dest=(round(cx - pad), round(cy - pad)))


def render_card_png_impl(
    spec: Any,
    theme: ThemeName = "dark",
    *,
    width: int = 760,
    scale: int = 2,
    ref_number: str | None = None,
    brand: str = "hx-qqbot",
) -> bytes:
    """使用 Pillow 渲染 2x Retina 真磨砂玻璃 PNG 字节。"""
    if not HAS_PILLOW:  # pragma: no cover
        raise RuntimeError(
            "Pillow is not installed. Install optional extra `pillow>=10.0` "
            "or fall back to `render_card_svg()`."
        )

    from card_renderer import (
        AMBIENT_ORBS,
        NEUTRAL_TOKENS,
        TONE_PALETTES,
        _clean_text,
        _hex_to_rgb,
        _normalize_spec,
        _truncate_px,
        _validate_theme,
        _wrap_px,
    )

    t = _validate_theme(theme)
    card = _normalize_spec(spec, ref_number=ref_number)
    sc = max(1, min(3, int(scale)))
    w = max(520, int(width)) * sc
    tokens = NEUTRAL_TOKENS[t]
    accent_rgb = _hex_to_rgb(TONE_PALETTES[card.tone][f"accent_{t}"])
    is_dark = t == "dark"
    fonts = _load_font_set(sc)

    outer_x, outer_y = 40 * sc, 38 * sc
    card_x, card_y = outer_x, outer_y
    card_w = w - outer_x * 2
    radius = 24 * sc
    inner_radius = 14 * sc
    pad_x = 32 * sc
    content_x = card_x + pad_x
    content_w = card_w - pad_x * 2

    has_meta_row = bool(card.eyebrow or card.badge)
    badge_text = ""
    pill_w = 0.0
    pill_h = 24 * sc
    if card.badge:
        badge_text = _truncate_px(card.badge, 180 * sc, fonts["badge"].getlength)
        pill_w = max(56 * sc, 24 * sc + float(fonts["badge"].getlength(badge_text)) + 12 * sc)

    ref_w = (float(fonts["ref"].getlength(card.ref_number)) + 16 * sc) if card.ref_number else 0.0
    title_lead = 0 if has_meta_row else 16 * sc
    title_lines = _wrap_px(
        card.title, max(180 * sc, content_w - ref_w - title_lead), 3, fonts["title"].getlength
    )
    q_lines = (
        _wrap_px(card.summary_quote, content_w - 36 * sc, 4, fonts["quote"].getlength)
        if card.summary_quote
        else []
    )
    b_lines = _wrap_px(card.body, content_w, 6, fonts["body"].getlength) if card.body else []

    y_calc = 28 * sc + (34 * sc if has_meta_row else 0) + len(title_lines) * (31 * sc) + 12 * sc
    if q_lines:
        y_calc += 26 * sc + len(q_lines) * (21 * sc) - 4 * sc + 16 * sc
    if card.fields:
        rows_count = (len(card.fields) + 1) // 2
        y_calc += rows_count * (58 * sc) + max(0, rows_count - 1) * (12 * sc) + 18 * sc
    if b_lines:
        y_calc += len(b_lines) * (22 * sc) + 12 * sc
    card_h = y_calc + 4 * sc + 47 * sc
    total_h = card_h + outer_y * 2

    # 1. 云雾中性画布 + 超大半径漫射柔光圆斑 + 极轻光学微噪点
    bg_canvas = _build_ambient_background(
        w,
        total_h,
        _hex_to_rgb(tokens["bg_canvas"]),
        _hex_to_rgb(tokens["bg_canvas_end"]),
        AMBIENT_ORBS[t],
        _hex_to_rgb,
    )
    canvas = bg_canvas.copy()

    # 2. 柔和多层扩散阴影（Dark 用深黑自然沉降，绝不使用彩色发光）
    shadow_specs = (
        [(18 * sc, 20 * sc, (0, 0, 0, 118))]
        if is_dark
        else [(2 * sc, 3 * sc, (15, 23, 42, 11)), (16 * sc, 22 * sc, (15, 23, 42, 22))]
    )
    for dy, blur_r, rgba in shadow_specs:
        sh = Image.new("RGBA", (w, total_h), (0, 0, 0, 0))
        ImageDraw.Draw(sh).rounded_rectangle(
            (card_x, card_y + dy, card_x + card_w, card_y + card_h + dy),
            radius=radius,
            fill=rgba,
        )
        canvas.alpha_composite(sh.filter(ImageFilter.GaussianBlur(radius=blur_r)))

    # 3. 真磨砂玻璃面板 + 1px 细腻玻璃外边框
    panel = _build_frosted_glass_panel(
        bg_canvas, card_x, card_y, card_w, card_h, radius, sc, is_dark=is_dark
    )
    canvas.alpha_composite(panel, dest=(card_x, card_y))

    if not is_dark:
        _composite_rounded_box(
            canvas,
            (card_x, card_y, card_x + card_w, card_y + card_h),
            radius,
            outline=(15, 23, 42, 17),
            outline_width=max(1, sc),
        )
    inset = max(1, sc // 2)
    _composite_rounded_box(
        canvas,
        (card_x + inset, card_y + inset, card_x + card_w - inset, card_y + card_h - inset),
        max(1, radius - inset),
        outline=(255, 255, 255, 34 if is_dark else 220),
        outline_width=inset,
    )

    sub_fill = (255, 255, 255, 13 if is_dark else 128)
    sub_outline = (255, 255, 255, 23) if is_dark else (15, 23, 42, 17)
    sub_hi = 22 if is_dark else 208
    code_fill = (255, 255, 255, 20) if is_dark else (15, 23, 42, 13)
    text_pri = (*_hex_to_rgb(tokens["text_primary"]), 255)
    text_sec = (*_hex_to_rgb(tokens["text_secondary"]), 255)
    text_mut = (*_hex_to_rgb(tokens["text_muted"]), 255)

    y = card_y + 28 * sc

    # 4. 顶部元信息行（eyebrow + 中性玻璃 pill + 7px 柔和语义小圆点）
    if has_meta_row:
        if card.badge:
            pill_x = round(content_x + content_w - pill_w)
            pill_y = y - 2 * sc
            _composite_rounded_box(
                canvas,
                (pill_x, pill_y, round(pill_x + pill_w), pill_y + pill_h),
                12 * sc,
                fill=(255, 255, 255, 17 if is_dark else 160),
                outline=(255, 255, 255, 31) if is_dark else (15, 23, 42, 21),
                outline_width=max(1, sc // 2),
            )
            _composite_status_dot(
                canvas, pill_x + 13 * sc, pill_y + pill_h / 2, 3.5 * sc, accent_rgb
            )
            ImageDraw.Draw(canvas).text(
                (pill_x + 22.5 * sc, pill_y + pill_h / 2),
                badge_text,
                font=fonts["badge"],
                fill=text_sec,
                anchor="lm",
            )
        if card.eyebrow:
            left_x = float(content_x)
            if not card.badge:
                _composite_status_dot(canvas, left_x + 4 * sc, y + 10 * sc, 3.5 * sc, accent_rgb)
                left_x += 14 * sc
            eyebrow_text = _truncate_px(
                card.eyebrow,
                max(120 * sc, content_w - (pill_w + 16 * sc if pill_w else 0.0)),
                fonts["eyebrow"].getlength,
            )
            ImageDraw.Draw(canvas).text(
                (left_x, y + 10 * sc),
                eyebrow_text,
                font=fonts["eyebrow"],
                fill=text_sec,
                anchor="lm",
            )
        y += 34 * sc

    # 5. 高对比单色主标题 + 可选编号
    draw = ImageDraw.Draw(canvas)
    if card.ref_number:
        draw.text(
            (content_x + content_w, y + 14 * sc),
            card.ref_number,
            font=fonts["ref"],
            fill=text_mut,
            anchor="rm",
        )
    for idx, line in enumerate(title_lines):
        tx = float(content_x)
        if not has_meta_row and idx == 0:
            _composite_status_dot(canvas, tx + 4.5 * sc, y + 14 * sc, 3.8 * sc, accent_rgb)
            draw = ImageDraw.Draw(canvas)
            tx += 16 * sc
        draw.text((tx, y), line, font=fonts["title"], fill=text_pri)
        y += 31 * sc
    y += 12 * sc

    # 6. 嵌套玻璃摘要块（零左侧彩色粗条）
    if q_lines:
        q_h = 26 * sc + len(q_lines) * (21 * sc) - 4 * sc
        _composite_rounded_box(
            canvas,
            (content_x, y, content_x + content_w, y + q_h),
            inner_radius,
            fill=sub_fill,
            outline=sub_outline,
            outline_width=max(1, sc // 2),
            top_highlight_alpha=sub_hi,
        )
        draw = ImageDraw.Draw(canvas)
        qy = y + 12 * sc
        for line in q_lines:
            draw.text((content_x + 18 * sc, qy), line, font=fonts["quote"], fill=text_sec)
            qy += 21 * sc
        y += q_h + 16 * sc

    # 7. 2 列同心圆角玻璃元数据网格
    if card.fields:
        gap_x, gap_y = 12 * sc, 12 * sc
        cell_h = 58 * sc
        col_w = (content_w - gap_x) / 2.0
        total = len(card.fields)
        for idx, item in enumerate(card.fields):
            row_i, col_i = divmod(idx, 2)
            is_span_full = total % 2 == 1 and idx == total - 1
            cx = round(content_x + (0.0 if is_span_full else col_i * (col_w + gap_x)))
            cw = round(float(content_w) if is_span_full else col_w)
            cy = y + row_i * (cell_h + gap_y)

            _composite_rounded_box(
                canvas,
                (cx, cy, cx + cw, cy + cell_h),
                inner_radius,
                fill=sub_fill,
                outline=sub_outline,
                outline_width=max(1, sc // 2),
                top_highlight_alpha=sub_hi,
            )
            key_text = _truncate_px(item.key, cw - 32 * sc, fonts["field_key"].getlength)
            ImageDraw.Draw(canvas).text(
                (cx + 16 * sc, cy + 17 * sc),
                key_text,
                font=fonts["field_key"],
                fill=text_mut,
                anchor="lm",
            )
            if item.code:
                vf = _pick_code_font(fonts, item.value)
                val_text = _truncate_px(item.value, cw - 44 * sc, vf.getlength)
                vw = round(min(cw - 32 * sc, float(vf.getlength(val_text)) + 14 * sc))
                _composite_rounded_box(
                    canvas,
                    (cx + 14 * sc, cy + 28 * sc, cx + 14 * sc + vw, cy + 49 * sc),
                    6 * sc,
                    fill=code_fill,
                )
                ImageDraw.Draw(canvas).text(
                    (cx + 21 * sc, cy + 38.5 * sc),
                    val_text,
                    font=vf,
                    fill=text_pri,
                    anchor="lm",
                )
            else:
                val_text = _truncate_px(item.value, cw - 32 * sc, fonts["field_val"].getlength)
                ImageDraw.Draw(canvas).text(
                    (cx + 16 * sc, cy + 39 * sc),
                    val_text,
                    font=fonts["field_val"],
                    fill=text_pri,
                    anchor="lm",
                )

        rows_count = (total + 1) // 2
        y += rows_count * cell_h + max(0, rows_count - 1) * gap_y + 18 * sc

    # 8. 正文段落
    if b_lines:
        draw = ImageDraw.Draw(canvas)
        for line in b_lines:
            draw.text((content_x, y), line, font=fonts["body"], fill=text_sec)
            y += 22 * sc
        y += 12 * sc

    # 9. 极细分隔线与克制页脚（零装饰圆点）
    y += 4 * sc
    div_layer = Image.new(
        "RGBA", (content_w, max(1, sc // 2)), (255, 255, 255, 23) if is_dark else (15, 23, 42, 18)
    )
    canvas.alpha_composite(div_layer, dest=(content_x, y))

    foot_mid_y = y + 23 * sc
    brand_clean = _clean_text(brand, single_line=True)
    brand_tw = float(fonts["brand"].getlength(brand_clean)) if brand_clean else 0.0
    draw = ImageDraw.Draw(canvas)
    if card.footnote:
        foot_left = _truncate_px(
            card.footnote,
            max(120 * sc, content_w - brand_tw - 20 * sc),
            fonts["footer"].getlength,
        )
        draw.text(
            (content_x, foot_mid_y), foot_left, font=fonts["footer"], fill=text_mut, anchor="lm"
        )
    if brand_clean:
        draw.text(
            (content_x + content_w, foot_mid_y),
            brand_clean,
            font=fonts["brand"],
            fill=text_mut,
            anchor="rm",
        )

    buf = io.BytesIO()
    canvas.convert("RGB").save(buf, format="PNG", optimize=True)
    return buf.getvalue()
