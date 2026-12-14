"""Apple / ChatGPT 克制风中性通透磨砂玻璃卡片图渲染器（Dark / Light 双主题）。

视觉原则：
- 零顶部/左侧彩色粗条、零点阵网格、零紫/蓝紫霓虹光晕、零强制全大写装饰眉标
- 柔和中性云雾画布 + 超大半径低饱和漫射光斑，让半透明圆角玻璃面板透出细腻层次
- 状态仅以一枚 7px 柔和语义小圆点 + 干净中性玻璃胶囊表达，正文维持高对比黑白单色层次
- 无 Pillow 时零外部依赖稳定输出矢量磨砂 SVG；安装 Pillow 时输出 2x Retina 真模糊 PNG
- 全部用户输入经 XML 1.0 控制字符剥离与严格转义，防 SVG XSS / XML 注入
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from xml.sax.saxutils import escape as xml_escape

from card_renderer_png import HAS_PILLOW as _HAS_PILLOW
from card_renderer_png import render_card_png_impl

ThemeName = Literal["dark", "light"]

def _pal(glyph: str, al: str, ad: str, sl: str, sd: str) -> dict[str, str]:
    return {
        "glyph": glyph,
        "accent_light": al,
        "accent_dark": ad,
        "surface_light": sl,
        "surface_dark": sd,
    }


# 与 `docs/design-system.md` 对齐的 6 种语义色调（仅用于 7px 极简状态小圆点，绝不铺大色块）
TONE_PALETTES: dict[str, dict[str, str]] = {
    "neutral": _pal("◆", "#52525B", "#A1A1AA", "#F4F4F5", "#27272A"),
    "info": _pal("●", "#2563EB", "#60A5FA", "#EFF6FF", "#172554"),
    "success": _pal("✓", "#16A34A", "#4ADE80", "#F0FDF4", "#052E16"),
    "warning": _pal("△", "#D97706", "#FBBF24", "#FFFBEB", "#451A03"),
    "danger": _pal("✕", "#DC2626", "#F87171", "#FEF2F2", "#450A0A"),
    "merged": _pal("◈", "#7C3AED", "#A78BFA", "#F5F3FF", "#2E1065"),
}

# 中性磨砂玻璃基底色 token（与 OAuth 预览页 `#eff1f4` / `#0b0c0e` 云雾玻璃体系一致）
NEUTRAL_TOKENS: dict[ThemeName, dict[str, str]] = {
    "light": {
        "bg_canvas": "#EFF1F4",
        "bg_canvas_end": "#F4F3F0",
        "bg_surface": "#FFFFFF",
        "bg_subtle": "#FFFFFF",
        "bg_code": "#0F172A",
        "border_hairline": "#D8DCE3",
        "text_primary": "#111113",
        "text_secondary": "#52555E",
        "text_muted": "#7C808B",
    },
    "dark": {
        "bg_canvas": "#0B0C0E",
        "bg_canvas_end": "#111318",
        "bg_surface": "#18191C",
        "bg_subtle": "#FFFFFF",
        "bg_code": "#FFFFFF",
        "border_hairline": "#2A2C32",
        "text_primary": "#F5F5F7",
        "text_secondary": "#A9ADB6",
        "text_muted": "#747882",
    },
}

# 中性低饱和漫射光斑配置：(cx_ratio, cy_ratio, r_ratio, hex_color, opacity)
# 严禁紫色/蓝紫/青霓虹色，仅使用云雾银蓝、暖砂灰、月白与冷石墨
AMBIENT_ORBS: dict[ThemeName, tuple[tuple[float, float, float, str, float], ...]] = {
    "light": (
        (0.18, 0.16, 0.44, "#B6C8DE", 0.62),  # 雾银蓝柔光
        (0.84, 0.80, 0.48, "#D8D1CA", 0.58),  # 暖砂灰柔光
        (0.62, 0.10, 0.36, "#FFFFFF", 0.82),  # 自然天光白
        (0.14, 0.88, 0.38, "#C9D3DF", 0.42),  # 淡冷灰过渡
    ),
    "dark": (
        (0.18, 0.14, 0.44, "#94A3B8", 0.24),  # 极克制冷银雾
        (0.84, 0.82, 0.46, "#A1A1AA", 0.17),  # 柔灰漫射
        (0.58, 0.12, 0.34, "#E4E4E7", 0.11),  # 淡月白微光
        (0.16, 0.86, 0.36, "#475569", 0.16),  # 深石板底雾
    ),
}

_FONT_SANS_CSS = (
    '-apple-system, BlinkMacSystemFont, "SF Pro Text", Inter, "Segoe UI", '
    '"PingFang SC", "Microsoft YaHei", "Noto Sans SC", sans-serif'
)
_FONT_MONO_CSS = (
    '"SF Mono", "JetBrains Mono", "Cascadia Mono", ui-monospace, SFMono-Regular, '
    'Menlo, Consolas, "Microsoft YaHei", monospace'
)

# XML 1.0 禁止的控制字符（保留 \t \n \r）
_INVALID_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MAX_RENDER_FIELDS = 8


def is_pillow_available() -> bool:
    """返回当前 Python 环境是否已安装 Pillow（用于 2x Retina PNG 渲染）。"""
    return _HAS_PILLOW


@dataclass(frozen=True, slots=True)
class _FieldItem:
    key: str
    value: str
    code: bool = False


@dataclass(frozen=True, slots=True)
class _NormalizedCard:
    tone: str
    eyebrow: str | None
    title: str
    ref_number: str | None
    badge: str | None
    summary_quote: str | None
    fields: tuple[_FieldItem, ...]
    body: str | None
    footnote: str | None


def _clean_text(value: Any, *, single_line: bool = False) -> str:
    text = _INVALID_XML_CTRL_RE.sub("", str(value))
    if single_line:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        return re.sub(r"\s{2,}", " ", text).strip()
    return text.replace("\r\n", "\n").replace("\r", "\n").strip()


def _esc(text: str) -> str:
    """严格 XML/SVG 文本与属性转义，防止注入标签、脚本与事件属性。"""
    return xml_escape(_INVALID_XML_CTRL_RE.sub("", text), {'"': "&quot;", "'": "&#39;"})


def _validate_theme(theme: str) -> ThemeName:
    t = theme.strip().lower()
    if t not in ("dark", "light"):
        raise ValueError(f"unsupported theme `{theme}`: expected 'dark' or 'light'")
    return t  # type: ignore[return-value]


def _normalize_spec(spec: Any, *, ref_number: str | None = None) -> _NormalizedCard:
    """兼容 `CardSpec` 实例、`dict` 或鸭子类型对象，并做字段清洗与 tone 白名单收敛。"""
    raw: dict[str, Any]
    if isinstance(spec, Mapping):
        raw = dict(spec)
    elif hasattr(spec, "to_dict") and callable(spec.to_dict):
        raw = dict(spec.to_dict())
    else:
        raise TypeError(f"unsupported card spec type: {type(spec).__name__}")

    tone_raw = str(raw.get("tone", "neutral")).strip().lower()
    tone = tone_raw if tone_raw in TONE_PALETTES else "neutral"

    title = _clean_text(raw.get("title", ""), single_line=True)
    if not title:
        raise ValueError("card spec `title` must not be empty")

    # 保留自然大小写，不再强行转全大写或插入默认 "NOTIFICATION" 装饰眉标
    eyebrow_raw = raw.get("eyebrow")
    eyebrow = _clean_text(eyebrow_raw, single_line=True) if eyebrow_raw else None
    eyebrow = eyebrow or None

    badge_raw = raw.get("badge")
    badge = _clean_text(badge_raw, single_line=True) if badge_raw else None
    badge = badge or None

    ref_raw = ref_number if ref_number is not None else raw.get("ref_number")
    ref_clean = _clean_text(ref_raw, single_line=True) if ref_raw else None
    ref_clean = ref_clean or None

    quote_raw = raw.get("summary_quote")
    summary_quote = _clean_text(quote_raw) if quote_raw else None
    summary_quote = summary_quote or None

    fields_out: list[_FieldItem] = []
    for item in raw.get("fields") or ():
        if isinstance(item, Mapping):
            k = _clean_text(item.get("key", ""), single_line=True)
            v = _clean_text(item.get("value", ""), single_line=True)
            code = bool(item.get("code", False))
            if k or v:
                fields_out.append(_FieldItem(key=k or "-", value=v or "-", code=code))
        if len(fields_out) >= _MAX_RENDER_FIELDS:
            break

    body_raw = raw.get("body_markdown")
    body: str | None = None
    if body_raw:
        budget = raw.get("body_max_chars")
        cleaned_body = _clean_text(body_raw)
        if isinstance(budget, int) and budget > 0 and len(cleaned_body) > budget:
            cleaned_body = f"{cleaned_body[: max(0, budget - 1)]}…" if budget > 1 else "…"
        body = cleaned_body or None

    footnote_raw = raw.get("footnote")
    footnote = _clean_text(footnote_raw, single_line=True) if footnote_raw else None
    footnote = footnote or None

    return _NormalizedCard(
        tone=tone,
        eyebrow=eyebrow,
        title=title,
        ref_number=ref_clean,
        badge=badge,
        summary_quote=summary_quote,
        fields=tuple(fields_out),
        body=body,
        footnote=footnote,
    )


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _blend_hex(fg_hex: str, bg_hex: str, alpha: float) -> str:
    fr, fg, fb = _hex_to_rgb(fg_hex)
    br, bg, bb = _hex_to_rgb(bg_hex)
    r = round(fr * alpha + br * (1.0 - alpha))
    g = round(fg * alpha + bg * (1.0 - alpha))
    b = round(fb * alpha + bb * (1.0 - alpha))
    return f"#{r:02X}{g:02X}{b:02X}"


def _char_em(ch: str, *, mono: bool = False) -> float:
    """估算单字符视觉宽度（相对 font-size 的 em 倍数），用于 SVG 跨平台安全折行与截断。"""
    ea = unicodedata.east_asian_width(ch)
    if ea in ("W", "F"):
        return 1.02
    if mono:
        return 0.61
    if ch in "ilI1.,:;|!`'\"· ":
        return 0.34
    if ch in "mwMW@#%&":
        return 0.84
    if ch.isupper():
        return 0.68
    return 0.55


def _estimate_px(text: str, font_size: float, *, mono: bool = False) -> float:
    if not text:
        return 0.0
    return sum(_char_em(ch, mono=mono) for ch in text) * font_size


def _truncate_px(text: str, max_px: float, measure_fn: Any) -> str:
    if measure_fn(text) <= max_px:
        return text
    ellipsis = "…"
    ell_w = measure_fn(ellipsis)
    if max_px <= ell_w:
        return ellipsis
    out: list[str] = []
    for ch in text:
        candidate = "".join(out) + ch
        if measure_fn(candidate) + ell_w > max_px:
            break
        out.append(ch)
    return "".join(out).rstrip() + ellipsis


def _wrap_px(text: str, max_px: float, max_lines: int, measure_fn: Any) -> list[str]:
    """按像素预算做 CJK/拉丁混合折行，超过 `max_lines` 时末行优雅截断为 `…`。"""
    lines: list[str] = []
    paragraphs = text.split("\n")
    for p_idx, para in enumerate(paragraphs):
        raw = para.strip()
        if not raw:
            continue
        cur = ""
        for ch in raw:
            if not cur and ch == " ":
                continue
            cand = cur + ch
            if measure_fn(cand) <= max_px:
                cur = cand
                continue
            split_at = cur.rfind(" ")
            if split_at > 0 and ord(ch) < 128 and split_at >= len(cur) // 2:
                lines.append(cur[:split_at].rstrip())
                cur = (cur[split_at + 1 :] + ch).lstrip()
            else:
                lines.append(cur.rstrip())
                cur = "" if ch == " " else ch
            if len(lines) == max_lines:
                lines[-1] = _truncate_px(lines[-1] + " " + cur.strip(), max_px, measure_fn)
                return lines
        if cur.strip():
            if len(lines) == max_lines - 1 and any(p.strip() for p in paragraphs[p_idx + 1 :]):
                lines.append(_truncate_px(cur.strip() + " …", max_px, measure_fn))
                return lines
            lines.append(cur.rstrip())
            if len(lines) == max_lines:
                return lines
    return lines or [""]


def _svg_ambient_defs_and_shapes(
    theme: ThemeName, w: int, total_h: int
) -> tuple[list[str], list[str]]:
    """构造中性云雾漫射光斑（零紫/零霓虹），供画布背景与卡片内部毛玻璃折射层共用。"""
    defs: list[str] = []
    shapes: list[str] = []
    for idx, (cx_r, cy_r, r_r, color, opacity) in enumerate(AMBIENT_ORBS[theme]):
        gid = f"orb-{idx}"
        cx = cx_r * w
        cy = cy_r * total_h
        rx = r_r * w
        ry = max(r_r * total_h * 1.15, rx * 0.68)
        defs.append(
            f'<radialGradient id="{gid}" cx="50%" cy="50%" r="50%">'
            f'<stop offset="0%" stop-color="{color}" stop-opacity="{opacity:.2f}"/>'
            f'<stop offset="52%" stop-color="{color}" stop-opacity="{opacity * 0.42:.2f}"/>'
            f'<stop offset="100%" stop-color="{color}" stop-opacity="0"/>'
            "</radialGradient>"
        )
        shapes.append(
            f'<ellipse cx="{cx:.1f}" cy="{cy:.1f}" rx="{rx:.1f}" ry="{ry:.1f}" fill="url(#{gid})"/>'
        )
    return defs, shapes


def render_card_svg(
    spec: Any,
    theme: ThemeName = "dark",
    *,
    width: int = 760,
    ref_number: str | None = None,
    brand: str = "hx-qqbot",
) -> str:
    """将 `CardSpec` 或字典渲染为 Apple / ChatGPT 风格中性磨砂玻璃 SVG 字符串。"""
    t = _validate_theme(theme)
    card = _normalize_spec(spec, ref_number=ref_number)
    w = max(520, int(width))
    tokens = NEUTRAL_TOKENS[t]
    accent = TONE_PALETTES[card.tone][f"accent_{t}"]
    is_dark = t == "dark"

    # 留足外围云雾呼吸空间，凸显半透明磨砂玻璃悬浮质感
    outer_x, outer_y = 40, 38
    card_x, card_y = outer_x, outer_y
    card_w = w - outer_x * 2
    radius = 24
    inner_radius = 14  # 同心圆角：outer 24 - 视觉内距收束为 14
    pad_x = 32
    content_x = card_x + pad_x
    content_w = card_w - pad_x * 2

    # 次级玻璃面板与胶囊的中性透明参数
    pill_fill = "#FFFFFF"
    pill_fill_op = "0.065" if is_dark else "0.62"
    pill_stroke = "#FFFFFF" if is_dark else "#0F172A"
    pill_stroke_op = "0.12" if is_dark else "0.08"

    sub_fill = "#FFFFFF"
    sub_fill_op = "0.048" if is_dark else "0.50"
    sub_stroke = "#FFFFFF" if is_dark else "#0F172A"
    sub_stroke_op = "0.09" if is_dark else "0.065"
    sub_hi_op = "0.09" if is_dark else "0.82"

    code_fill = "#FFFFFF" if is_dark else "#0F172A"
    code_fill_op = "0.075" if is_dark else "0.048"

    div_stroke = "#FFFFFF" if is_dark else "#0F172A"
    div_op = "0.09" if is_dark else "0.07"

    y = card_y + 28
    body_elems: list[str] = []

    # ---- 1. 顶部元信息行（仅在提供 eyebrow 或 badge 时渲染，绝不硬塞冗余装饰眉标） ----
    has_meta_row = bool(card.eyebrow or card.badge)
    if has_meta_row:
        pill_w = 0.0
        pill_h = 24.0
        if card.badge:
            badge_text = _truncate_px(
                card.badge, 180.0, lambda s: _estimate_px(s, 11.5, mono=False)
            )
            badge_tw = _estimate_px(badge_text, 11.5, mono=False)
            pill_w = max(56.0, 24.0 + badge_tw + 12.0)
            pill_x = content_x + content_w - pill_w
            pill_y = y - 2
            body_elems.append(
                f'<rect x="{pill_x:.1f}" y="{pill_y:.1f}" width="{pill_w:.1f}" '
                f'height="{pill_h:.1f}" rx="12" fill="{pill_fill}" '
                f'fill-opacity="{pill_fill_op}" stroke="{pill_stroke}" '
                f'stroke-opacity="{pill_stroke_op}" stroke-width="1"/>'
            )
            # 极简 7px 柔和语义小圆点（附极轻外晕）
            dot_cx = pill_x + 13.0
            dot_cy = pill_y + pill_h / 2.0
            body_elems.append(
                f'<circle cx="{dot_cx:.1f}" cy="{dot_cy:.1f}" r="6.0" '
                f'fill="{accent}" fill-opacity="0.16"/>'
            )
            body_elems.append(
                f'<circle cx="{dot_cx:.1f}" cy="{dot_cy:.1f}" r="3.5" fill="{accent}"/>'
            )
            body_elems.append(
                f'<text x="{pill_x + 22.5:.1f}" y="{pill_y + 15.8:.1f}" '
                f'font-family=\'{_FONT_SANS_CSS}\' font-size="11.5" font-weight="500" '
                f'fill="{tokens["text_secondary"]}">{_esc(badge_text)}</text>'
            )

        if card.eyebrow:
            # 无 badge 时把 7px 语义小圆点轻放在来源文本前
            left_x = float(content_x)
            if not card.badge:
                body_elems.append(
                    f'<circle cx="{left_x + 4.0:.1f}" cy="{y + 10.0:.1f}" r="3.5" fill="{accent}"/>'
                )
                left_x += 14.0
            eyebrow_max_w = content_w - (pill_w + 16.0 if pill_w else 0.0) - (left_x - content_x)
            eyebrow_text = _truncate_px(
                card.eyebrow, max(120.0, eyebrow_max_w), lambda s: _estimate_px(s, 12.5, mono=False)
            )
            body_elems.append(
                f'<text x="{left_x:.1f}" y="{y + 14.0:.1f}" '
                f'font-family=\'{_FONT_SANS_CSS}\' font-size="12.5" font-weight="500" '
                f'fill="{tokens["text_secondary"]}">{_esc(eyebrow_text)}</text>'
            )
        y += 34

    # ---- 2. 高对比单色主标题 + 可选编号 ----
    ref_w = 0.0
    if card.ref_number:
        ref_w = _estimate_px(card.ref_number, 14.0, mono=True) + 16.0
        body_elems.append(
            f'<text x="{content_x + content_w}" y="{y + 21}" text-anchor="end" '
            f'font-family=\'{_FONT_MONO_CSS}\' font-size="14" font-weight="500" '
            f'fill="{tokens["text_muted"]}">{_esc(card.ref_number)}</text>'
        )

    title_lines = _wrap_px(
        card.title,
        max(180.0, content_w - ref_w),
        max_lines=3,
        measure_fn=lambda s: _estimate_px(s, 22.0, mono=False),
    )
    for idx, line in enumerate(title_lines):
        tx = float(content_x)
        # 当既无 eyebrow 又无 badge 时，在标题首行前放置极简 7px 语义小圆点
        if not has_meta_row and idx == 0:
            body_elems.append(
                f'<circle cx="{tx + 4.5:.1f}" cy="{y + 14.0:.1f}" r="3.8" fill="{accent}"/>'
            )
            tx += 16.0
        body_elems.append(
            f'<text x="{tx:.1f}" y="{y + 22}" '
            f'font-family=\'{_FONT_SANS_CSS}\' font-size="22" font-weight="650" '
            f'letter-spacing="-0.35" fill="{tokens["text_primary"]}">{_esc(line)}</text>'
        )
        y += 31
    y += 12

    # ---- 3. 嵌套玻璃摘要块（去掉左侧粗彩色竖线，保持纯净通透） ----
    if card.summary_quote:
        q_pad_x, q_pad_y = 18, 13
        q_lines = _wrap_px(
            card.summary_quote,
            content_w - q_pad_x * 2,
            max_lines=4,
            measure_fn=lambda s: _estimate_px(s, 13.5, mono=False),
        )
        q_line_h = 21
        q_h = q_pad_y * 2 + len(q_lines) * q_line_h - 4
        body_elems.append(
            f'<rect x="{content_x}" y="{y}" width="{content_w}" height="{q_h}" '
            f'rx="{inner_radius}" fill="{sub_fill}" fill-opacity="{sub_fill_op}" '
            f'stroke="{sub_stroke}" stroke-opacity="{sub_stroke_op}" stroke-width="1"/>'
        )
        body_elems.append(
            f'<line x1="{content_x + inner_radius}" y1="{y + 1}" '
            f'x2="{content_x + content_w - inner_radius}" y2="{y + 1}" '
            f'stroke="#FFFFFF" stroke-opacity="{sub_hi_op}" stroke-width="1"/>'
        )
        qy = y + q_pad_y + 14
        for line in q_lines:
            body_elems.append(
                f'<text x="{content_x + q_pad_x}" y="{qy}" '
                f'font-family=\'{_FONT_SANS_CSS}\' font-size="13.5" font-weight="400" '
                f'fill="{tokens["text_secondary"]}">{_esc(line)}</text>'
            )
            qy += q_line_h
        y += q_h + 16

    # ---- 4. 2 列同心圆角玻璃元数据网格 ----
    if card.fields:
        gap_x, gap_y = 12, 12
        cell_h = 58
        col_w = (content_w - gap_x) / 2.0
        total = len(card.fields)
        for idx, item in enumerate(card.fields):
            row_i, col_i = divmod(idx, 2)
            is_span_full = total % 2 == 1 and idx == total - 1
            cx = content_x + (0.0 if is_span_full else col_i * (col_w + gap_x))
            cw = float(content_w) if is_span_full else col_w
            cy = y + row_i * (cell_h + gap_y)

            body_elems.append(
                f'<rect x="{cx:.1f}" y="{cy:.1f}" width="{cw:.1f}" height="{cell_h}" '
                f'rx="{inner_radius}" fill="{sub_fill}" fill-opacity="{sub_fill_op}" '
                f'stroke="{sub_stroke}" stroke-opacity="{sub_stroke_op}" stroke-width="1"/>'
            )
            body_elems.append(
                f'<line x1="{cx + inner_radius:.1f}" y1="{cy + 1:.1f}" '
                f'x2="{cx + cw - inner_radius:.1f}" y2="{cy + 1:.1f}" '
                f'stroke="#FFFFFF" stroke-opacity="{sub_hi_op}" stroke-width="1"/>'
            )
            key_label = _truncate_px(item.key, cw - 32, lambda s: _estimate_px(s, 11.0, mono=False))
            body_elems.append(
                f'<text x="{cx + 16:.1f}" y="{cy + 20.5:.1f}" '
                f'font-family=\'{_FONT_SANS_CSS}\' font-size="11" font-weight="500" '
                f'fill="{tokens["text_muted"]}">{_esc(key_label)}</text>'
            )
            if item.code:
                val_text = _truncate_px(
                    item.value, cw - 44, lambda s: _estimate_px(s, 12.2, mono=True)
                )
                vw = min(cw - 32, _estimate_px(val_text, 12.2, mono=True) + 14)
                body_elems.append(
                    f'<rect x="{cx + 14:.1f}" y="{cy + 28:.1f}" width="{vw:.1f}" height="21" '
                    f'rx="6" fill="{code_fill}" fill-opacity="{code_fill_op}"/>'
                )
                body_elems.append(
                    f'<text x="{cx + 21:.1f}" y="{cy + 42.5:.1f}" '
                    f'font-family=\'{_FONT_MONO_CSS}\' font-size="12.2" font-weight="500" '
                    f'fill="{tokens["text_primary"]}">{_esc(val_text)}</text>'
                )
            else:
                val_text = _truncate_px(
                    item.value, cw - 32, lambda s: _estimate_px(s, 13.5, mono=False)
                )
                body_elems.append(
                    f'<text x="{cx + 16:.1f}" y="{cy + 43.0:.1f}" '
                    f'font-family=\'{_FONT_SANS_CSS}\' font-size="13.5" font-weight="550" '
                    f'fill="{tokens["text_primary"]}">{_esc(val_text)}</text>'
                )

        rows_count = (total + 1) // 2
        y += rows_count * cell_h + max(0, rows_count - 1) * gap_y + 18

    # ---- 5. 正文段落 ----
    if card.body:
        b_lines = _wrap_px(
            card.body,
            content_w,
            max_lines=6,
            measure_fn=lambda s: _estimate_px(s, 13.5, mono=False),
        )
        for line in b_lines:
            body_elems.append(
                f'<text x="{content_x}" y="{y + 14}" '
                f'font-family=\'{_FONT_SANS_CSS}\' font-size="13.5" font-weight="400" '
                f'fill="{tokens["text_secondary"]}">{_esc(line)}</text>'
            )
            y += 22
        y += 12

    # ---- 6. 极细分隔线与克制页脚 ----
    y += 4
    body_elems.append(
        f'<line x1="{content_x}" y1="{y}" x2="{content_x + content_w}" y2="{y}" '
        f'stroke="{div_stroke}" stroke-opacity="{div_op}" stroke-width="1"/>'
    )
    foot_y = y + 25
    brand_clean = _clean_text(brand, single_line=True)
    brand_w = (_estimate_px(brand_clean, 11.0, mono=False) + 12.0) if brand_clean else 0.0
    if card.footnote:
        foot_left = _truncate_px(
            card.footnote,
            max(120.0, content_w - brand_w - 12.0),
            lambda s: _estimate_px(s, 11.2, mono=False),
        )
        body_elems.append(
            f'<text x="{content_x}" y="{foot_y}" '
            f"font-family='{_FONT_SANS_CSS}' font-size=\"11.2\" "
            f'fill="{tokens["text_muted"]}">{_esc(foot_left)}</text>'
        )
    if brand_clean:
        body_elems.append(
            f'<text x="{content_x + content_w}" y="{foot_y}" text-anchor="end" '
            f'font-family=\'{_FONT_SANS_CSS}\' font-size="11" font-weight="500" '
            f'fill="{tokens["text_muted"]}" fill-opacity="0.78">{_esc(brand_clean)}</text>'
        )

    card_h = (foot_y + 22) - card_y
    total_h = card_h + outer_y * 2

    orb_defs, orb_shapes = _svg_ambient_defs_and_shapes(t, w, total_h)
    glass_top, glass_top_op = ("#25272D", "0.60") if is_dark else ("#FFFFFF", "0.70")
    glass_bot, glass_bot_op = ("#15161A", "0.52") if is_dark else ("#FFFFFF", "0.54")
    sheen_peak = "0.06" if is_dark else "0.28"
    rim_stroke, rim_op = ("#FFFFFF", "0.13") if is_dark else ("#FFFFFF", "0.86")
    top_hi_op = "0.20" if is_dark else "0.96"
    outer_ring = (
        ""
        if is_dark
        else (
            f'<rect x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" '
            f'rx="{radius}" fill="none" stroke="#0F172A" stroke-opacity="0.065" stroke-width="1"/>'
        )
    )
    shadow_def = (
        '<filter id="glass-shadow" x="-12%" y="-14%" width="124%" height="136%">'
        '<feDropShadow dx="0" dy="18" stdDeviation="20" '
        'flood-color="#000000" flood-opacity="0.46"/>'
        "</filter>"
        if is_dark
        else (
            '<filter id="glass-shadow" x="-12%" y="-14%" width="124%" height="136%">'
            '<feDropShadow dx="0" dy="2" stdDeviation="3" '
            'flood-color="#0F172A" flood-opacity="0.04"/>'
            '<feDropShadow dx="0" dy="16" stdDeviation="22" '
            'flood-color="#0F172A" flood-opacity="0.085"/>'
            "</filter>"
        )
    )

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{total_h}" '
        f'viewBox="0 0 {w} {total_h}" role="img" aria-label="{_esc(card.title)}">',
        "<defs>",
        '<linearGradient id="canvas-bg" x1="0%" y1="0%" x2="100%" y2="100%">'
        f'<stop offset="0%" stop-color="{tokens["bg_canvas"]}"/>'
        f'<stop offset="100%" stop-color="{tokens["bg_canvas_end"]}"/>'
        "</linearGradient>",
        *orb_defs,
        '<filter id="glass-blur" x="-15%" y="-15%" width="130%" height="130%">'
        '<feGaussianBlur stdDeviation="28"/>'
        "</filter>",
        '<filter id="grain-fx" x="0%" y="0%" width="100%" height="100%">'
        '<feTurbulence type="fractalNoise" baseFrequency="0.82" numOctaves="2" '
        'stitchTiles="stitch"/>'
        '<feColorMatrix type="saturate" values="0"/>'
        "</filter>",
        shadow_def,
        '<clipPath id="card-clip">'
        f'<rect x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" rx="{radius}"/>'
        "</clipPath>",
        '<linearGradient id="glass-fill" x1="0%" y1="0%" x2="0%" y2="100%">'
        f'<stop offset="0%" stop-color="{glass_top}" stop-opacity="{glass_top_op}"/>'
        f'<stop offset="100%" stop-color="{glass_bot}" stop-opacity="{glass_bot_op}"/>'
        "</linearGradient>",
        '<linearGradient id="glass-sheen" x1="0%" y1="0%" x2="100%" y2="85%">'
        f'<stop offset="0%" stop-color="#FFFFFF" stop-opacity="{sheen_peak}"/>'
        '<stop offset="45%" stop-color="#FFFFFF" stop-opacity="0"/>'
        '<stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>'
        "</linearGradient>",
        '<linearGradient id="top-highlight" x1="0%" y1="0%" x2="100%" y2="0%">'
        '<stop offset="0%" stop-color="#FFFFFF" stop-opacity="0"/>'
        f'<stop offset="28%" stop-color="#FFFFFF" stop-opacity="{top_hi_op}"/>'
        f'<stop offset="72%" stop-color="#FFFFFF" stop-opacity="{top_hi_op}"/>'
        '<stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>'
        "</linearGradient>",
        "</defs>",
        # 柔和云雾画布与漫射柔光圆斑
        f'<rect width="{w}" height="{total_h}" fill="url(#canvas-bg)"/>',
        *orb_shapes,
        # 极轻光学微噪点
        f'<rect width="{w}" height="{total_h}" filter="url(#grain-fx)" opacity="0.022"/>',
        # 柔和扩散投影载体
        f'<rect x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" rx="{radius}" '
        f'fill="{glass_top}" fill-opacity="0.22" filter="url(#glass-shadow)"/>',
        # 裁剪于大圆角内的磨砂玻璃折射层（模糊背板 + 半透明渐变 + 轻斜向光泽）
        '<g clip-path="url(#card-clip)">',
        '<g filter="url(#glass-blur)">',
        f'<rect width="{w}" height="{total_h}" fill="url(#canvas-bg)"/>',
        *orb_shapes,
        "</g>",
        f'<rect x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" '
        'fill="url(#glass-fill)"/>',
        f'<rect x="{card_x}" y="{card_y}" width="{card_w}" height="{card_h}" '
        'fill="url(#glass-sheen)"/>',
        f'<rect x="{card_x + radius}" y="{card_y + 0.8}" width="{card_w - radius * 2}" '
        'height="1.2" fill="url(#top-highlight)"/>',
        "</g>",
        # 1px 细腻玻璃外边框
        outer_ring,
        f'<rect x="{card_x + 0.5}" y="{card_y + 0.5}" width="{card_w - 1}" '
        f'height="{card_h - 1}" rx="{radius}" fill="none" stroke="{rim_stroke}" '
        f'stroke-opacity="{rim_op}" stroke-width="1"/>',
        *body_elems,
        "</svg>",
    ]
    return "\n".join(part for part in svg_parts if part)


# ---- Pillow 2x Retina 真磨砂玻璃 PNG 渲染（委托至 card_renderer_png） ----


def render_card_png(
    spec: Any,
    theme: ThemeName = "dark",
    *,
    width: int = 760,
    scale: int = 2,
    ref_number: str | None = None,
    brand: str = "hx-qqbot",
) -> bytes:
    """使用 Pillow 渲染 2x Retina 真磨砂玻璃 PNG 字节（未安装 Pillow 时抛 `RuntimeError`）。"""
    return render_card_png_impl(
        spec,
        theme=theme,
        width=width,
        scale=scale,
        ref_number=ref_number,
        brand=brand,
    )


def export_demo_samples(out_dir: str | Path, *, include_png: bool = True) -> list[Path]:
    """导出亮/暗双主题磨砂玻璃示范卡片（SVG + 2x Retina PNG），供视觉验收。"""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    demos: list[tuple[str, dict[str, Any], str | None]] = [
        (
            "api-status-online",
            {
                "tone": "success",
                "eyebrow": "api.example.com",
                "title": "服务响应正常",
                "badge": "正常",
                "summary_quote": "健康检查返回 HTTP 200，平均延迟比上次快了 14 ms。",
                "fields": [
                    {"key": "端点", "value": "/health", "code": True},
                    {"key": "往返延迟", "value": "38 ms (-14 ms)", "code": True},
                    {"key": "状态码", "value": "200 OK", "code": True},
                    {"key": "服务版本", "value": "hx-gateway v2.4.1", "code": False},
                ],
                "footnote": "2026-12-07 18:20 UTC · 上次 52 ms",
            },
            "#s01",
        ),
        (
            "pr-merged",
            {
                "tone": "merged",
                "eyebrow": "example-org/petit-qqbot",
                "title": "修复令牌并发刷新竞态",
                "badge": "已合并",
                "summary_quote": "高并发过期时合并为单次刷新，同时兼容整型和字符串有效期。",
                "fields": [
                    {"key": "分支", "value": "fix/token-singleflight", "code": True},
                    {"key": "提交", "value": "9f42c1a (+148 / -32)", "code": True},
                    {"key": "作者", "value": "@example-user", "code": False},
                    {"key": "检查项", "value": "14 / 14 通过", "code": False},
                ],
                "body_markdown": (
                    "已通过 8 路并发过期回环测试，并补齐 Python SDK 线格式一致性校验。"
                ),
                "footnote": "2026-12-07 18:20 UTC · 短编号 #r12",
            },
            "#r12",
        ),
        (
            "hitokoto-quote",
            {
                "tone": "info",
                "eyebrow": "每日一言",
                "title": "把多余的拿掉，留下的才清楚。",
                "badge": "摘录",
                "summary_quote": "好的界面很少大声说话，只在需要的时候给出准确反馈。",
                "fields": [
                    {"key": "来源", "value": "Design Engineering Notes", "code": False},
                    {"key": "延迟", "value": "42 ms", "code": True},
                    {"key": "编号", "value": "htk_2048", "code": True},
                ],
                "footnote": "发送 /hitokoto 换一条",
            },
            None,
        ),
    ]

    written: list[Path] = []
    for slug, spec, ref_num in demos:
        for theme in ("dark", "light"):
            svg_path = target_dir / f"{slug}-{theme}.svg"
            svg_path.write_text(
                render_card_svg(spec, theme=theme, ref_number=ref_num),
                encoding="utf-8",
            )
            written.append(svg_path)
            if include_png and _HAS_PILLOW:
                png_path = target_dir / f"{slug}-{theme}.png"
                png_path.write_bytes(render_card_png(spec, theme=theme, ref_number=ref_num))
                written.append(png_path)
    return written
