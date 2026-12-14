"""《星布谷地》2x Retina 暖奶油可爱绘本手帐画布与 4x 超采样矢量绘图原语。

设计原则：
- 全量代码精绘（暖绘本纸底、微纤维纸感、云朵星芒暗纹、缝线虚线卡片、4x 超采样圆环与 6 大图鉴图标），
  彻底消除 AI 出图的字形发糊、边缘碎裂与畸形图标。
- 支持「塔法暖金草原」「禾夏清新水乡」与「格连暖木小铺」三套官方风手帐色盘。
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any

from .glass_canvas import (
    HAS_PILLOW,
    SCALE,
    _load_font,
    export_png_bytes,
    measure_text,
    pick_mono_font,
    truncate_px,
)

if HAS_PILLOW:
    from PIL import Image, ImageDraw, ImageFilter

STORY_W = 760  # 逻辑宽度（2x Retina 输出 1520px，QQ 大图清晰锐利）


@dataclass(frozen=True, slots=True)
class StoryTheme:
    name: str
    paper_top: tuple[int, int, int]
    paper_bottom: tuple[int, int, int]
    watermark: tuple[int, int, int, int]
    card_bg: tuple[int, int, int, int]
    card_border: tuple[int, int, int, int]
    card_shadow: tuple[int, int, int, int]
    band_bg: tuple[int, int, int, int]
    band_border: tuple[int, int, int, int]
    sub_bg: tuple[int, int, int, int]
    sub_border: tuple[int, int, int, int]
    accent: tuple[int, int, int, int]
    accent_soft: tuple[int, int, int, int]
    accent_fg: tuple[int, int, int, int]
    ink_primary: tuple[int, int, int, int]
    ink_secondary: tuple[int, int, int, int]
    ink_muted: tuple[int, int, int, int]
    online_dot: tuple[int, int, int, int]
    offline_dot: tuple[int, int, int, int]
    sparkle: tuple[int, int, int, int]
    ring_track: tuple[int, int, int, int]
    ring_fill: tuple[int, int, int, int]
    code_bg: tuple[int, int, int, int]
    code_fg: tuple[int, int, int, int]
    surge_bg: tuple[int, int, int, int]
    surge_fg: tuple[int, int, int, int]


TAFA_STORY_THEME = StoryTheme(
    name="tafa",
    paper_top=(248, 242, 224),
    paper_bottom=(242, 232, 206),
    watermark=(223, 205, 162, 72),
    card_bg=(253, 250, 241, 246),
    card_border=(226, 205, 162, 210),
    card_shadow=(154, 122, 72, 34),
    band_bg=(250, 245, 230, 232),
    band_border=(230, 212, 174, 185),
    sub_bg=(255, 253, 247, 248),
    sub_border=(232, 217, 184, 210),
    accent=(234, 195, 102, 255),
    accent_soft=(249, 237, 200, 255),
    accent_fg=(79, 58, 34, 255),
    ink_primary=(76, 58, 42, 255),
    ink_secondary=(118, 96, 74, 255),
    ink_muted=(154, 134, 110, 255),
    online_dot=(96, 186, 112, 255),
    offline_dot=(176, 166, 152, 255),
    sparkle=(236, 185, 76, 255),
    ring_track=(238, 228, 204, 255),
    ring_fill=(226, 166, 54, 255),
    code_bg=(92, 68, 46, 255),
    code_fg=(253, 248, 236, 255),
    surge_bg=(235, 108, 44, 255),
    surge_fg=(255, 251, 246, 255),
)

HEXIA_STORY_THEME = StoryTheme(
    name="hexia",
    paper_top=(245, 251, 241),
    paper_bottom=(235, 246, 231),
    watermark=(180, 214, 186, 74),
    card_bg=(253, 254, 250, 246),
    card_border=(190, 220, 195, 215),
    card_shadow=(84, 124, 92, 30),
    band_bg=(253, 242, 245, 236),  # 柔和淡樱粉友邻柔带
    band_border=(238, 205, 214, 190),
    sub_bg=(255, 254, 250, 248),
    sub_border=(204, 226, 206, 210),
    accent=(126, 194, 138, 255),
    accent_soft=(227, 245, 230, 255),
    accent_fg=(48, 86, 56, 255),
    ink_primary=(56, 70, 58, 255),
    ink_secondary=(96, 114, 98, 255),
    ink_muted=(136, 152, 138, 255),
    online_dot=(88, 188, 114, 255),
    offline_dot=(162, 174, 164, 255),
    sparkle=(236, 182, 82, 255),
    ring_track=(224, 238, 223, 255),
    ring_fill=(102, 184, 122, 255),
    code_bg=(66, 94, 72, 255),
    code_fg=(250, 253, 248, 255),
    surge_bg=(235, 108, 44, 255),
    surge_fg=(255, 251, 246, 255),
)

MARKET_GLENN_THEME = StoryTheme(
    name="market_glenn",
    paper_top=(248, 241, 222),
    paper_bottom=(240, 228, 200),
    watermark=(218, 196, 154, 68),
    card_bg=(253, 249, 239, 248),
    card_border=(220, 194, 146, 215),
    card_shadow=(144, 108, 58, 36),
    band_bg=(249, 242, 224, 235),
    band_border=(224, 198, 152, 200),
    sub_bg=(255, 253, 246, 250),
    sub_border=(226, 204, 164, 215),
    accent=(226, 180, 96, 255),
    accent_soft=(249, 234, 196, 255),
    accent_fg=(78, 54, 30, 255),
    ink_primary=(74, 54, 36, 255),
    ink_secondary=(118, 92, 66, 255),
    ink_muted=(154, 128, 102, 255),
    online_dot=(82, 176, 114, 255),
    offline_dot=(172, 158, 142, 255),
    sparkle=(236, 174, 62, 255),
    ring_track=(236, 224, 198, 255),
    ring_fill=(226, 158, 52, 255),
    code_bg=(90, 64, 42, 255),
    code_fg=(254, 248, 236, 255),
    surge_bg=(232, 102, 40, 255),
    surge_fg=(255, 252, 248, 255),
)

CODEX_CATEGORY_COLORS: dict[str, tuple[int, int, int, int]] = {
    "生物": (76, 176, 146, 255),
    "动物": (76, 176, 146, 255),
    "植物": (132, 186, 78, 255),
    "菜肴": (228, 168, 52, 255),
    "食物": (228, 168, 52, 255),
    "家具": (208, 152, 74, 255),
    "服饰": (204, 124, 134, 255),
    "杂物": (106, 142, 196, 255),
    "材料": (106, 142, 196, 255),
}


def load_story_fonts(scale: int = SCALE) -> dict[str, Any]:
    """加载柔和圆润、清晰易读的中英文字体集合（兼容 Windows / macOS / Linux Noto CJK）。"""
    reg = (
        "msyh.ttc",
        "PingFang.ttc",
        "NotoSansSC-Regular.otf",
        "NotoSansCJK-Regular.ttc",
        "Deng.ttf",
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
        "JetBrainsMono-SemiBold.ttf",
        "JetBrainsMono-Regular.ttf",
        "Consolas.ttf",
        "consolab.ttf",
        "DejaVuSansMono-Bold.ttf",
        "DejaVuSansMono.ttf",
        "NotoSansMonoCJKsc-Bold.otf",
    )
    return {
        "hero": _load_font(bold, 30 * scale),
        "title": _load_font(bold, 22 * scale),
        "section": _load_font(bold, 18 * scale),
        "sub": _load_font(reg, 13 * scale),
        "name": _load_font(bold, 16 * scale),
        "body": _load_font(reg, 14 * scale),
        "body_bold": _load_font(bold, 14 * scale),
        "metric_big": _load_font(bold, 24 * scale),
        "metric_val": _load_font(bold, 18 * scale),
        "label": _load_font(reg, 12 * scale),
        "label_bold": _load_font(bold, 12 * scale),
        "badge": _load_font(bold, 11 * scale),
        "code": _load_font(mono, 14 * scale),
        "code_cjk": _load_font(bold, 13 * scale),
        "footer": _load_font(reg, 11 * scale),
    }


def draw_four_point_star(
    draw: Any, cx: int, cy: int, r: int, fill: tuple[int, int, int, int]
) -> None:
    inner = max(2, int(r * 0.34))
    pts = [
        (cx, cy - r),
        (cx + inner, cy - inner),
        (cx + r, cy),
        (cx + inner, cy + inner),
        (cx, cy + r),
        (cx - inner, cy + inner),
        (cx - r, cy),
        (cx - inner, cy - inner),
    ]
    draw.polygon(pts, fill=fill)


def _draw_soft_cloud(
    draw: Any, cx: int, cy: int, size: int, fill: tuple[int, int, int, int]
) -> None:
    r = size // 3
    draw.ellipse((cx - size // 2, cy - r // 2, cx - size // 2 + r * 2, cy + r * 3 // 2), fill=fill)
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=fill)
    draw.ellipse((cx + r // 4, cy - r // 2, cx + r * 9 // 4, cy + r * 3 // 2), fill=fill)
    draw.rounded_rectangle(
        (cx - size // 2 + r // 2, cy, cx + r * 7 // 4, cy + r * 3 // 2), radius=r // 2, fill=fill
    )


def build_storybook_canvas(card_h_logical: int, theme: StoryTheme) -> Any:
    """绘制柔和暖奶油/水乡绘本纸底，附微纸纹与云朵/星芒水印。"""
    s = SCALE
    w, h = STORY_W * s, card_h_logical * s
    grad = Image.new("RGB", (1, h))
    gpx = grad.load()
    r0, g0, b0 = theme.paper_top
    r1, g1, b1 = theme.paper_bottom
    for y in range(h):
        t = y / max(1, h - 1)
        gpx[0, y] = (
            int(r0 + (r1 - r0) * t),
            int(g0 + (g1 - g0) * t),
            int(b0 + (b1 - b0) * t),
        )
    canvas = grad.resize((w, h), Image.Resampling.BILINEAR).convert("RGBA")

    # 极细暖绘本纸张纤维微噪点（低幅值、无脏灰块）
    rng = random.Random(20261208)
    n_w, n_h = max(1, w // 4), max(1, h // 4)
    noise = Image.new("RGBA", (n_w, n_h))
    npx = noise.load()
    for ny in range(n_h):
        for nx in range(n_w):
            v = rng.randint(-12, 12)
            npx[nx, ny] = (255, 250, 236, 10) if v > 0 else (150, 126, 92, 7)
    canvas = Image.alpha_composite(canvas, noise.resize((w, h), Image.Resampling.BILINEAR))

    # 柔和背景云朵与星芒暗纹
    wm = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    wd = ImageDraw.Draw(wm)
    cloud_col = theme.watermark
    star_col = (cloud_col[0], cloud_col[1], cloud_col[2], min(110, cloud_col[3] + 24))
    for rx, ry, sz in (
        (0.12, 0.06, 48),
        (0.86, 0.12, 56),
        (0.08, 0.42, 44),
        (0.92, 0.56, 52),
        (0.14, 0.84, 50),
        (0.78, 0.91, 44),
    ):
        _draw_soft_cloud(wd, int(w * rx), int(h * ry), sz * s, cloud_col)
    for rx, ry, rad in (
        (0.38, 0.04, 10),
        (0.62, 0.09, 7),
        (0.94, 0.34, 9),
        (0.05, 0.66, 8),
        (0.50, 0.96, 8),
    ):
        draw_four_point_star(wd, int(w * rx), int(h * ry), rad * s, star_col)

    # 顶部柔和淡彩弧光（禾夏偏草绿、塔法偏暖金）
    if theme.name == "hexia":
        glow = Image.new("RGBA", (w, 160 * s), (0, 0, 0, 0))
        gd = ImageDraw.Draw(glow)
        gd.ellipse((-80 * s, -90 * s, w + 80 * s, 110 * s), fill=(198, 232, 198, 72))
        glow = glow.filter(ImageFilter.GaussianBlur(radius=24 * s))
        wm.alpha_composite(glow, (0, 0))

    return Image.alpha_composite(canvas, wm)


def draw_paper_card(
    canvas: Any,
    box: tuple[int, int, int, int],
    radius: int,
    *,
    fill: tuple[int, int, int, int],
    outline: tuple[int, int, int, int] | None = None,
    outline_w: int = 2,
    shadow: tuple[int, int, int, int] | None = None,
    shadow_offset: tuple[int, int] = (0, 6),
) -> None:
    """绘制带柔和纸影的圆角手帐卡片。"""
    x0, y0, x1, y1 = box
    if shadow is not None:
        pad = 24
        sw, sh = (x1 - x0) + pad * 2, (y1 - y0) + pad * 2
        sh_layer = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
        sd = ImageDraw.Draw(sh_layer)
        sd.rounded_rectangle(
            (pad, pad, pad + (x1 - x0), pad + (y1 - y0)), radius=radius, fill=shadow
        )
        sh_layer = sh_layer.filter(ImageFilter.GaussianBlur(radius=10))
        canvas.alpha_composite(sh_layer, (x0 - pad + shadow_offset[0], y0 - pad + shadow_offset[1]))

    layer = Image.new("RGBA", (x1 - x0 + 4, y1 - y0 + 4), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    ld.rounded_rectangle(
        (2, 2, x1 - x0 + 2, y1 - y0 + 2),
        radius=radius,
        fill=fill,
        outline=outline,
        width=outline_w if outline is not None else 0,
    )
    canvas.alpha_composite(layer, (x0 - 2, y0 - 2))


def draw_dashed_rounded_rect(
    draw: Any,
    box: tuple[int, int, int, int],
    radius: int,
    *,
    color: tuple[int, int, int, int],
    width: int = 2,
    dash: int = 10,
    gap: int = 7,
) -> None:
    """绘制手帐缝线风虚线内边框。"""
    x0, y0, x1, y1 = box
    step = dash + gap
    for x in range(x0 + radius, x1 - radius, step):
        ex = min(x + dash, x1 - radius)
        draw.line((x, y0, ex, y0), fill=color, width=width)
        draw.line((x, y1, ex, y1), fill=color, width=width)
    for y in range(y0 + radius, y1 - radius, step):
        ey = min(y + dash, y1 - radius)
        draw.line((x0, y, x0, ey), fill=color, width=width)
        draw.line((x1, y, x1, ey), fill=color, width=width)


def draw_wood_banner(canvas: Any, box: tuple[int, int, int, int], radius: int) -> None:
    """绘制方案 A 格连小铺的蜂蜜暖木招牌横幅（柔和木纹 + 两侧悬挂圆钉）。"""
    s = SCALE
    x0, y0, x1, y1 = box
    draw_paper_card(
        canvas,
        box,
        radius,
        fill=(232, 198, 128, 255),
        outline=(192, 148, 82, 255),
        outline_w=2 * s,
        shadow=(140, 100, 48, 42),
        shadow_offset=(0, 4 * s),
    )
    # 细微木纹与内框装饰线
    w, h = x1 - x0, y1 - y0
    grain = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grain)
    for frac in (0.24, 0.52, 0.78):
        gy = int(h * frac)
        gd.line((16 * s, gy, w - 16 * s, gy), fill=(214, 174, 102, 75), width=max(1, s))
    gd.rounded_rectangle(
        (6 * s, 6 * s, w - 6 * s, h - 6 * s),
        radius=max(4, radius - 5 * s),
        outline=(252, 238, 204, 150),
        width=max(1, s),
    )
    # 两侧挂牌小木钉
    for px in (18 * s, w - 18 * s):
        for py in (18 * s, h - 18 * s):
            r = 4 * s
            gd.ellipse((px - r, py - r, px + r, py + r), fill=(166, 118, 62, 210))
            gd.ellipse(
                (px - r // 2, py - r // 2, px + r // 2, py + r // 2), fill=(252, 238, 206, 220)
            )
    canvas.alpha_composite(grain, (x0, y0))


def draw_pill(
    canvas: Any,
    draw: Any,
    x: int,
    y: int,
    text: str,
    font: Any,
    *,
    fill: tuple[int, int, int, int],
    fg: tuple[int, int, int, int],
    outline: tuple[int, int, int, int] | None = None,
    pad_x: int = 12,
    pad_y: int = 5,
    max_w: int | None = None,
) -> tuple[int, int]:
    """绘制圆润胶囊标签并返回 `(width, height)`。"""
    s = SCALE
    px, py = pad_x * s, pad_y * s
    fit = truncate_px(draw, text, font, max_w - px * 2) if max_w else text
    tw, th = measure_text(draw, fit, font)
    pw, ph = tw + px * 2, th + py * 2
    draw_paper_card(
        canvas,
        (x, y, x + pw, y + ph),
        ph // 2,
        fill=fill,
        outline=outline,
        outline_w=max(1, s // 2) if outline else 0,
    )
    draw.text((x + px, y + py - s // 2), fit, font=font, fill=fg)
    return pw, ph


def draw_section_title(
    draw: Any,
    x: int,
    y: int,
    right_x: int,
    title: str,
    fonts: dict[str, Any],
    theme: StoryTheme,
) -> int:
    """绘制带四芒星小图标和浅色分割线的手帐分区标题，返回下一行 y。"""
    s = SCALE
    draw_four_point_star(draw, x + 9 * s, y + 11 * s, 9 * s, theme.sparkle)
    draw.text((x + 24 * s, y), title, font=fonts["section"], fill=theme.ink_primary)
    tw, _ = measure_text(draw, title, fonts["section"])
    lx0 = x + 36 * s + tw
    if lx0 + 24 * s < right_x:
        draw.line((lx0, y + 12 * s, right_x, y + 12 * s), fill=theme.card_border, width=max(1, s))
    return y + 30 * s


def paste_circular_avatar(
    canvas: Any,
    center: tuple[int, int],
    diameter: int,
    avatar_img: Any | None,
    *,
    fallback_char: str,
    fallback_font: Any,
    ring_color: tuple[int, int, int, int],
    ring_bg: tuple[int, int, int, int] = (255, 252, 244, 255),
    ring_w: int = 4,
) -> None:
    """将真实玩家/卖家头像裁为抗锯齿正圆并加暖白描边与柔影；缺图时优雅绘出首字徽章。"""
    s = SCALE
    cx, cy = center
    outer_d = diameter + ring_w * 2
    ox, oy = cx - outer_d // 2, cy - outer_d // 2

    # 柔影 + 暖白底圈
    sh = Image.new("RGBA", (outer_d + 24, outer_d + 24), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sh)
    sd.ellipse((12, 12, 12 + outer_d, 12 + outer_d), fill=(120, 96, 62, 42))
    sh = sh.filter(ImageFilter.GaussianBlur(radius=6))
    canvas.alpha_composite(sh, (ox - 12, oy - 12 + 3 * s))

    ring_layer = Image.new("RGBA", (outer_d, outer_d), (0, 0, 0, 0))
    rd = ImageDraw.Draw(ring_layer)
    rd.ellipse((0, 0, outer_d - 1, outer_d - 1), fill=ring_bg, outline=ring_color, width=max(2, s))
    canvas.alpha_composite(ring_layer, (ox, oy))

    ix, iy = cx - diameter // 2, cy - diameter // 2
    if avatar_img is not None:
        # 居中裁方并抗锯齿圆遮罩
        aw, ah = avatar_img.size
        side = min(aw, ah)
        cropped = avatar_img.crop(
            ((aw - side) // 2, (ah - side) // 2, (aw + side) // 2, (ah + side) // 2)
        )
        resized = cropped.resize((diameter, diameter), Image.Resampling.LANCZOS).convert("RGBA")
        # 4x 超采样圆形遮罩防锯齿
        mask_hi = Image.new("L", (diameter * 2, diameter * 2), 0)
        ImageDraw.Draw(mask_hi).ellipse((0, 0, diameter * 2 - 1, diameter * 2 - 1), fill=255)
        mask = mask_hi.resize((diameter, diameter), Image.Resampling.LANCZOS)
        circ = Image.new("RGBA", (diameter, diameter), (0, 0, 0, 0))
        circ.paste(resized, (0, 0), mask)
        canvas.alpha_composite(circ, (ix, iy))
    else:
        fb = Image.new("RGBA", (diameter, diameter), (0, 0, 0, 0))
        fd = ImageDraw.Draw(fb)
        fd.ellipse((0, 0, diameter - 1, diameter - 1), fill=(242, 224, 180, 255))
        ch = (fallback_char or "星")[:1]
        tw, th = measure_text(fd, ch, fallback_font)
        fd.text(
            ((diameter - tw) // 2, (diameter - th) // 2 - s),
            ch,
            font=fallback_font,
            fill=(92, 68, 42, 255),
        )
        canvas.alpha_composite(fb, (ix, iy))


def paste_sticker(
    canvas: Any,
    sticker: Any | None,
    box: tuple[int, int, int, int],
    *,
    align: str = "center",
    shadow_alpha: int = 38,
) -> None:
    """等比缩放精修粗蜡笔贴纸并以柔和手帐纸影贴合进目标区域。"""
    if sticker is None:
        return
    x0, y0, x1, y1 = box
    bw, bh = max(1, x1 - x0), max(1, y1 - y0)
    sw, sh = sticker.size
    ratio = min(bw / max(1, sw), bh / max(1, sh))
    nw, nh = max(1, int(round(sw * ratio))), max(1, int(round(sh * ratio)))
    resized = sticker.resize((nw, nh), Image.Resampling.LANCZOS)

    if align == "bottom_right":
        px, py = x1 - nw, y1 - nh
    elif align == "bottom_center":
        px, py = x0 + (bw - nw) // 2, y1 - nh
    else:
        px, py = x0 + (bw - nw) // 2, y0 + (bh - nh) // 2

    if shadow_alpha > 0:
        alpha = resized.getchannel("A")
        pad = 16
        sh_im = Image.new("RGBA", (nw + pad * 2, nh + pad * 2), (0, 0, 0, 0))
        sh_fill = Image.new("RGBA", (nw, nh), (110, 86, 56, shadow_alpha))
        sh_im.paste(sh_fill, (pad, pad), alpha)
        sh_im = sh_im.filter(ImageFilter.GaussianBlur(radius=6))
        canvas.alpha_composite(sh_im, (px - pad, py - pad + 4))

    canvas.alpha_composite(resized, (px, py))


def draw_donut_ring(
    canvas: Any,
    center: tuple[int, int],
    diameter: int,
    percent: float,
    *,
    track_color: tuple[int, int, int, int],
    fill_color: tuple[int, int, int, int],
    thickness: int,
) -> None:
    """4x 超采样绘制圆润端帽的抗锯齿环形进度图。"""
    hi = 4
    d_hi = diameter * hi
    t_hi = thickness * hi
    layer = Image.new("RGBA", (d_hi, d_hi), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    pad = t_hi // 2 + 4
    bbox = (pad, pad, d_hi - pad, d_hi - pad)
    ld.arc(bbox, start=0, end=360, fill=track_color, width=t_hi)

    pct = max(0.0, min(100.0, float(percent)))
    if pct > 0.1:
        span = 360.0 * (pct / 100.0)
        start_deg = -90.0
        end_deg = start_deg + span
        ld.arc(bbox, start=start_deg, end=end_deg, fill=fill_color, width=t_hi)
        # 圆润端帽
        cx_hi, cy_hi = d_hi / 2.0, d_hi / 2.0
        rad_mid = (bbox[2] - bbox[0]) / 2.0 - (t_hi / 2.0)
        cap_r = t_hi / 2.0
        for deg in (start_deg, end_deg):
            ang = math.radians(deg)
            ex = cx_hi + rad_mid * math.cos(ang)
            ey = cy_hi + rad_mid * math.sin(ang)
            ld.ellipse((ex - cap_r, ey - cap_r, ex + cap_r, ey + cap_r), fill=fill_color)

    out = layer.resize((diameter, diameter), Image.Resampling.LANCZOS)
    canvas.alpha_composite(out, (center[0] - diameter // 2, center[1] - diameter // 2))


def draw_progress_bar(
    canvas: Any,
    box: tuple[int, int, int, int],
    ratio: float,
    *,
    track: tuple[int, int, int, int],
    fill: tuple[int, int, int, int],
) -> None:
    """绘制两端全圆角细进度条。"""
    x0, y0, x1, y1 = box
    w, h = max(2, x1 - x0), max(2, y1 - y0)
    r = h // 2
    layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    ld.rounded_rectangle((0, 0, w - 1, h - 1), radius=r, fill=track)
    clamped = max(0.0, min(1.0, float(ratio)))
    if clamped > 0.0:
        fw = max(h, int(round(w * clamped)))
        ld.rounded_rectangle((0, 0, min(w - 1, fw), h - 1), radius=r, fill=fill)
    canvas.alpha_composite(layer, (x0, y0))


def draw_codex_icon(
    canvas: Any,
    center: tuple[int, int],
    size: int,
    category_name: str,
    color: tuple[int, int, int, int],
) -> None:
    """4x 超采样精绘 6 大万象收藏简洁矢量风图标（零 AI 畸形轮廓）。"""
    hi = 4
    dim = size * hi
    layer = Image.new("RGBA", (dim, dim), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    u = dim / 100.0
    cat = category_name.strip()

    if cat in ("生物", "动物"):
        # 可爱小爪印
        d.ellipse((28 * u, 46 * u, 72 * u, 84 * u), fill=color)
        for cx, cy, rx, ry in (
            (22, 36, 9, 12),
            (40, 23, 9, 13),
            (60, 23, 9, 13),
            (78, 36, 9, 12),
        ):
            d.ellipse(((cx - rx) * u, (cy - ry) * u, (cx + rx) * u, (cy + ry) * u), fill=color)
    elif cat == "植物":
        # 双叶嫩芽
        d.rounded_rectangle((46 * u, 44 * u, 54 * u, 84 * u), radius=4 * u, fill=color)
        d.pieslice((14 * u, 22 * u, 54 * u, 60 * u), start=180, end=360, fill=color)
        d.ellipse((16 * u, 28 * u, 50 * u, 54 * u), fill=color)
        d.ellipse((50 * u, 20 * u, 86 * u, 48 * u), fill=color)
    elif cat in ("菜肴", "食物"):
        # 经典餐盘盖
        d.ellipse((44 * u, 20 * u, 56 * u, 32 * u), fill=color)
        d.pieslice((16 * u, 28 * u, 84 * u, 96 * u), start=180, end=360, fill=color)
        d.rounded_rectangle((10 * u, 66 * u, 90 * u, 76 * u), radius=5 * u, fill=color)
    elif cat == "家具":
        # 温暖单人小沙发
        d.rounded_rectangle((22 * u, 22 * u, 78 * u, 58 * u), radius=12 * u, fill=color)
        d.rounded_rectangle((14 * u, 46 * u, 86 * u, 74 * u), radius=10 * u, fill=color)
        d.rounded_rectangle((22 * u, 72 * u, 32 * u, 84 * u), radius=3 * u, fill=color)
        d.rounded_rectangle((68 * u, 72 * u, 78 * u, 84 * u), radius=3 * u, fill=color)
    elif cat == "服饰":
        # 简洁可爱小 T 恤
        d.polygon(
            [
                (30 * u, 20 * u),
                (70 * u, 20 * u),
                (88 * u, 38 * u),
                (76 * u, 50 * u),
                (68 * u, 42 * u),
                (68 * u, 82 * u),
                (32 * u, 82 * u),
                (32 * u, 42 * u),
                (24 * u, 50 * u),
                (12 * u, 38 * u),
            ],
            fill=color,
        )
        d.ellipse((41 * u, 14 * u, 59 * u, 30 * u), fill=(0, 0, 0, 0))
    else:
        # 杂物 / 材料：可爱束口小布袋
        d.polygon(
            [(36 * u, 16 * u), (64 * u, 16 * u), (58 * u, 30 * u), (42 * u, 30 * u)], fill=color
        )
        d.rounded_rectangle((22 * u, 30 * u, 78 * u, 82 * u), radius=20 * u, fill=color)
        d.rounded_rectangle(
            (36 * u, 27 * u, 64 * u, 34 * u), radius=3 * u, fill=(255, 250, 238, 220)
        )

    out = layer.resize((size, size), Image.Resampling.LANCZOS)
    canvas.alpha_composite(out, (center[0] - size // 2, center[1] - size // 2))


__all__ = [
    "CODEX_CATEGORY_COLORS",
    "HAS_PILLOW",
    "HEXIA_STORY_THEME",
    "MARKET_GLENN_THEME",
    "SCALE",
    "STORY_W",
    "TAFA_STORY_THEME",
    "StoryTheme",
    "build_storybook_canvas",
    "draw_codex_icon",
    "draw_dashed_rounded_rect",
    "draw_donut_ring",
    "draw_four_point_star",
    "draw_paper_card",
    "draw_pill",
    "draw_progress_bar",
    "draw_section_title",
    "draw_wood_banner",
    "export_png_bytes",
    "load_story_fonts",
    "measure_text",
    "paste_circular_avatar",
    "paste_sticker",
    "pick_mono_font",
    "truncate_px",
]
