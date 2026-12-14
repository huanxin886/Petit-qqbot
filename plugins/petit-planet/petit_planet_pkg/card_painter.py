"""《星布谷地》4 种业务卡片 2x Retina PNG 渲染器入口。

- `render_player_card_png`：双星系（塔法 / 禾夏）可爱手帐风星球名片
- `render_market_card_png`：格连暖木小铺手帐风好星友市集
- `render_codex_card_png`：繁星档案馆图鉴条目
- `render_qr_card_png`：米游社官方扫码卡片（缺失可选依赖 `segno` 时返回 `None`）
"""

from __future__ import annotations

from .glass_canvas import (
    CARD_W,
    HAS_PILLOW,
    INNER_PAD,
    SCALE,
    ThemeName,
    build_frosted_canvas,
    draw_card_footer,
    draw_card_header,
    draw_glass_box,
    export_png_bytes,
    get_palette,
    load_fonts,
    measure_text,
    truncate_px,
    wrap_text,
)
from .mys_models import WikiDetail, WikiEntry
from .profile_market_painter import (
    render_market_card_png as render_market_card_png,
)
from .profile_market_painter import (
    render_player_card_png as render_player_card_png,
)

if HAS_PILLOW:
    from PIL import Image, ImageDraw


def is_pillow_available() -> bool:
    return HAS_PILLOW


def render_codex_card_png(
    item: WikiEntry,
    detail: WikiDetail | None = None,
    *,
    theme: ThemeName | None = None,
) -> bytes | None:
    """渲染繁星档案馆图鉴条目 2x 磨砂 PNG。"""
    if not HAS_PILLOW:
        return None
    pal = get_palette(theme)
    fonts = load_fonts()
    s = SCALE

    extra_tags = detail.tags if detail and detail.available else ()
    tags = tuple(dict.fromkeys([*item.tags, *extra_tags]))[:5]
    summary = (
        detail.summary
        if detail and detail.available and detail.summary
        else item.summary or "该条目暂无补充简介，可在米游社繁星档案馆查看完整资料。"
    )
    attrs = list(detail.attributes[:4]) if detail and detail.available else []

    probe = ImageDraw.Draw(Image.new("RGBA", (10, 10)))
    content_w = (CARD_W - INNER_PAD * 2) * s
    sum_lines = wrap_text(probe, summary, fonts["body"], content_w - 32 * s, max_lines=4)
    attr_rows = (len(attrs) + 1) // 2
    card_h = (
        156
        + (36 if tags else 0)
        + (26 + len(sum_lines) * 23)
        + (16 + attr_rows * 62 if attrs else 0)
        + 50
    )

    canvas, (cx0, cy0, cx1, cy1) = build_frosted_canvas(card_h, pal)
    draw = ImageDraw.Draw(canvas)
    x0, right_x = cx0 + INNER_PAD * s, cx1 - INNER_PAD * s
    y = cy0 + INNER_PAD * s

    sub = f"条目编号 #{item.content_id}" if item.content_id else "繁星档案馆收录"
    if detail is not None and not detail.available:
        sub += " · 详情页暂未开放，展示列表摘要"

    y = draw_card_header(
        canvas,
        draw,
        fonts,
        pal,
        x=x0,
        right_x=right_x,
        y=y,
        eyebrow="星布谷地 · 繁星档案馆",
        badge=item.channel_name or "图鉴条目",
        dot_color=pal.dot_ok,
        title=item.title,
        subtitle=sub,
    )

    if tags:
        tx = x0
        for tag in tags:
            tw, th = measure_text(draw, tag, fonts["badge"])
            pw, ph = tw + 20 * s, th + 10 * s
            if tx + pw > right_x:
                break
            draw_glass_box(
                canvas,
                (tx, y, tx + pw, y + ph),
                ph // 2,
                fill=pal.pill_fill,
                outline=pal.pill_border,
                outline_w=max(1, s // 2),
            )
            draw.text((tx + 10 * s, y + 4 * s), tag, font=fonts["badge"], fill=pal.fg_secondary)
            tx += pw + 8 * s
        y += 34 * s

    sum_h = 22 * s + len(sum_lines) * 22 * s
    draw_glass_box(
        canvas,
        (x0, y, right_x, y + sum_h),
        14 * s,
        fill=pal.sub_fill,
        outline=pal.sub_border,
        outline_w=max(1, s // 2),
    )
    ly = y + 11 * s
    for ln in sum_lines:
        draw.text((x0 + 16 * s, ly), ln, font=fonts["body"], fill=pal.fg_primary)
        ly += 22 * s
    y += sum_h + 14 * s

    if attrs:
        gap = 12 * s
        col_w = (right_x - x0 - gap) // 2
        for idx, (k, v) in enumerate(attrs):
            col, row = idx % 2, idx // 2
            bx, by = x0 + col * (col_w + gap), y + row * 60 * s
            draw_glass_box(
                canvas,
                (bx, by, bx + col_w, by + 52 * s),
                12 * s,
                fill=pal.sub_fill,
                outline=pal.sub_border,
                outline_w=max(1, s // 2),
            )
            draw.text((bx + 14 * s, by + 8 * s), k, font=fonts["label"], fill=pal.fg_muted)
            v_fit = truncate_px(draw, v, fonts["body"], col_w - 28 * s)
            draw.text((bx + 14 * s, by + 26 * s), v_fit, font=fonts["body"], fill=pal.fg_primary)

    draw_card_footer(
        canvas,
        draw,
        fonts,
        pal,
        x=x0,
        right_x=right_x,
        y=cy1 - 44 * s,
        left_text="数据来源：米游社繁星档案馆",
    )
    return export_png_bytes(canvas)


def render_qr_card_png(
    qr_url: str,
    expires_secs: int = 150,
    *,
    theme: ThemeName | None = None,
) -> bytes | None:
    """使用可选依赖 `segno` 将扫码 URL 绘入磨砂玻璃 PNG；缺失依赖时返回 `None`。"""
    if not HAS_PILLOW or not qr_url.strip():
        return None
    try:
        import segno
    except ImportError:
        return None

    pal = get_palette(theme)
    fonts = load_fonts()
    s = SCALE
    canvas, (cx0, cy0, cx1, cy1) = build_frosted_canvas(436, pal)
    draw = ImageDraw.Draw(canvas)
    x0, right_x = cx0 + INNER_PAD * s, cx1 - INNER_PAD * s
    y = cy0 + INNER_PAD * s

    y = draw_card_header(
        canvas,
        draw,
        fonts,
        pal,
        x=x0,
        right_x=right_x,
        y=y,
        eyebrow="星布谷地 · 米游社扫码登录",
        badge=f"有效 {int(expires_secs)} 秒",
        dot_color=pal.dot_accent,
        title="请使用米游社 App 扫描二维码",
        subtitle="扫码确认后将加密保存凭据，绝不向群内展示任何令牌",
    )

    qr = segno.make(qr_url.strip(), error="m")
    matrix = list(qr.matrix)
    dim = len(matrix)
    qr_px, quiet = 216 * s, 16 * s
    frame_sz = qr_px + quiet * 2
    fx0, fy0 = (cx0 + cx1 - frame_sz) // 2, y + 4 * s

    draw_glass_box(
        canvas,
        (fx0, fy0, fx0 + frame_sz, fy0 + frame_sz),
        16 * s,
        fill=(255, 255, 255, 255),
        outline=pal.pill_border,
        outline_w=max(1, s // 2),
    )

    cell = max(2, qr_px // max(1, dim))
    actual_qr = cell * dim
    ox = fx0 + (frame_sz - actual_qr) // 2
    oy = fy0 + (frame_sz - actual_qr) // 2
    for r_idx, row in enumerate(matrix):
        for c_idx, dark_bit in enumerate(row):
            if dark_bit:
                px0, py0 = ox + c_idx * cell, oy + r_idx * cell
                draw.rectangle((px0, py0, px0 + cell - 1, py0 + cell - 1), fill=(18, 22, 30, 255))

    draw_card_footer(
        canvas,
        draw,
        fonts,
        pal,
        x=x0,
        right_x=right_x,
        y=cy1 - 44 * s,
        left_text="仅限本人扫描 · 请勿转发二维码图片",
    )
    return export_png_bytes(canvas)
