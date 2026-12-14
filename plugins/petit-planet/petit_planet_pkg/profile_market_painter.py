"""《星布谷地》星球名片（双星系动态切换）与好星友市集（格连暖木小铺方案 A）2x 精绘渲染器。

- `render_player_card_png`：按玩家星系自动切换「塔法暖金草原 / 禾夏清新水乡」主题与手绘小星球，
  使用玩家真实米游社头像、精修友邻粗蜡笔小 Q 立绘（未收录平滑回退官方真头像）、4x 超采样万象收藏圆环
  与 6 大分类进度条，并在右下角贴合精修「缇卡」捧小星球伴游角标。
- `render_market_card_png`：格连暖木小铺手帐风，含蜂蜜木牌顶栏、「缇卡」抱蔬果菜篮角标、
  自家格连收购价（真实作物图标 + 暴涨徽章）、种子货架、倒计时与全服高价排行（卖家真头像 + 星空码）。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .glass_canvas import ThemeName
from .image_assets import (
    is_hexia_galaxy,
    load_mascot_sticker,
    load_npc_sticker,
    load_planet_sticker,
)
from .mys_models import CodexCategoryProgress, MarketSnapshot, NpcEntry, PlanetProfile
from .storybook_canvas import (
    CODEX_CATEGORY_COLORS,
    HAS_PILLOW,
    HEXIA_STORY_THEME,
    MARKET_GLENN_THEME,
    SCALE,
    STORY_W,
    TAFA_STORY_THEME,
    build_storybook_canvas,
    draw_codex_icon,
    draw_dashed_rounded_rect,
    draw_donut_ring,
    draw_four_point_star,
    draw_paper_card,
    draw_pill,
    draw_progress_bar,
    draw_section_title,
    draw_wood_banner,
    export_png_bytes,
    load_story_fonts,
    measure_text,
    paste_circular_avatar,
    paste_sticker,
    pick_mono_font,
    truncate_px,
)

if HAS_PILLOW:
    from PIL import Image, ImageDraw


def _format_star_land(profile: PlanetProfile) -> str:
    land = (profile.main_land_name or "").strip()
    if land and not land.endswith("星") and len(land) <= 6:
        land = f"{land}星"
    galaxy = (profile.galaxy_name or "").strip()
    if galaxy and land:
        g_label = galaxy if galaxy.endswith("星系") else f"{galaxy}星系"
        return f"{g_label} · {land}"
    return profile.planet_name


def _resolve_npc_entries(
    profile: PlanetProfile, npcs: Sequence[tuple[str, str]] | None
) -> list[NpcEntry]:
    if npcs is not None:
        return [NpcEntry(name=n, tag=t) for n, t in npcs]
    if profile.npc_entries:
        return list(profile.npc_entries)
    return [NpcEntry(name=n, tag=t) for n, t in profile.npcs]


def _resolve_hero_metrics(profile: PlanetProfile) -> list[tuple[str, str]]:
    days_txt = f"{profile.active_days}天" if profile.active_days is not None else "—"
    tree_txt = f"{profile.level}级" if profile.level is not None else "—"
    house_val = profile.house_score
    if house_val is None:
        for k, v in profile.stats:
            if "房屋" in k:
                house_val = v
                break
    house_txt = str(house_val) if house_val is not None else "—"
    return [("已入住", days_txt), ("露卡树", tree_txt), ("房屋评分", house_txt)]


def _paste_icon_thumb(
    canvas: Any,
    img: Any | None,
    box: tuple[int, int, int, int],
    *,
    fallback_bg: tuple[int, int, int, int],
    fallback_char: str,
    fallback_font: Any,
) -> None:
    x0, y0, x1, y1 = box
    w, h = max(1, x1 - x0), max(1, y1 - y0)
    if img is not None:
        iw, ih = img.size
        ratio = min(w / max(1, iw), h / max(1, ih))
        nw, nh = max(1, int(round(iw * ratio))), max(1, int(round(ih * ratio)))
        resized = img.resize((nw, nh), Image.Resampling.LANCZOS)
        canvas.alpha_composite(resized, (x0 + (w - nw) // 2, y0 + (h - nh) // 2))
    else:
        layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ld = ImageDraw.Draw(layer)
        ld.ellipse((0, 0, w - 1, h - 1), fill=fallback_bg)
        ch = (fallback_char or "星")[:1]
        tw, th = measure_text(ld, ch, fallback_font)
        ld.text(((w - tw) // 2, (h - th) // 2 - 2), ch, font=fallback_font, fill=(92, 68, 42, 255))
        canvas.alpha_composite(layer, (x0, y0))


def render_player_card_png(
    profile: PlanetProfile,
    npcs: Sequence[tuple[str, str]] | None = None,
    *,
    theme: ThemeName = "light",
    remote_images: Mapping[str, Any] | None = None,
) -> bytes | None:
    """渲染《星布谷地》双星系可爱手帐风星球名片 2x PNG（右下角附缇卡角标）。"""
    del theme  # 按玩家星系自动切换塔法暖金 / 禾夏清新水乡手帐风
    if not HAS_PILLOW:
        return None

    hexia = is_hexia_galaxy(profile.galaxy_name, profile.galaxy_type, profile.planet_name)
    st = HEXIA_STORY_THEME if hexia else TAFA_STORY_THEME
    fonts = load_story_fonts()
    s = SCALE
    img_map = remote_images or {}

    npc_items = _resolve_npc_entries(profile, npcs)[:6]
    codex_cats: list[CodexCategoryProgress] = list(profile.codex_categories)[:6]
    fallback_stats = list(profile.stats)[:6] if not codex_cats else []

    npc_rows = (len(npc_items) + 2) // 3 if npc_items else 0
    codex_rows = (len(codex_cats) + 1) // 2 if codex_cats else (len(fallback_stats) + 1) // 2

    # 精确计算整卡高度（留足右下角缇卡伴游角标呼吸空间）
    pad_x = 30
    hero_block_h = 266
    npc_block_h = (58 + npc_rows * 194 + 14) if npc_rows else 0
    has_ring = profile.codex_percent is not None or profile.codex_cur is not None
    codex_top_h = 132 if has_ring else 12
    codex_grid_h = codex_rows * 74 if codex_rows else 56
    codex_block_h = 54 + codex_top_h + codex_grid_h + 24
    footer_h = 112  # 为右下角「缇卡」角标贴纸预留舒展落款带

    total_h = (
        24 + hero_block_h + (18 + npc_block_h if npc_block_h else 0) + 18 + codex_block_h + footer_h
    )
    canvas = build_storybook_canvas(total_h, st)
    draw = ImageDraw.Draw(canvas)

    x0, right_x = pad_x * s, (STORY_W - pad_x) * s
    y = 24 * s

    # ---- 1. 顶部：我的星球护照卡（左） + 粗蜡笔浮空星球（右） ----
    hero_title = "我的星球"
    draw.text((x0 + 4 * s, y), hero_title, font=fonts["hero"], fill=st.ink_primary)
    htw, _ = measure_text(draw, hero_title, fonts["hero"])
    draw.line(
        (x0 + 4 * s, y + 38 * s, x0 + htw + 14 * s, y + 38 * s),
        fill=st.accent,
        width=4 * s,
    )

    # 左侧护照主卡
    pass_x0, pass_y0 = x0, y + 48 * s
    pass_w = 408 * s
    pass_h = 214 * s
    draw_paper_card(
        canvas,
        (pass_x0, pass_y0, pass_x0 + pass_w, pass_y0 + pass_h),
        22 * s,
        fill=st.card_bg,
        outline=st.card_border,
        outline_w=max(2, s),
        shadow=st.card_shadow,
    )

    # 玩家真实头像（严格使用米游社真实头像，缺图时回退首字圆章）
    av_diam = 78 * s
    av_cx = pass_x0 + 56 * s
    av_cy = pass_y0 + 54 * s
    real_avatar = img_map.get(profile.avatar_url) if profile.avatar_url else None
    paste_circular_avatar(
        canvas,
        (av_cx, av_cy),
        av_diam,
        real_avatar,
        fallback_char=profile.nickname,
        fallback_font=fonts["hero"],
        ring_color=st.accent,
        ring_w=4 * s,
    )

    # 昵称 + 在线状态 + UID
    nx = pass_x0 + 108 * s
    ny = pass_y0 + 18 * s
    nick_fit = truncate_px(draw, profile.nickname, fonts["title"], pass_w - 196 * s)
    draw.text((nx, ny), nick_fit, font=fonts["title"], fill=st.ink_primary)
    ntw, _ = measure_text(draw, nick_fit, fonts["title"])

    if profile.is_online is not None:
        dot_col = st.online_dot if profile.is_online else st.offline_dot
        st_txt = "在线" if profile.is_online else "离线"
        dx = nx + ntw + 10 * s
        dy = ny + 9 * s
        draw.ellipse((dx, dy, dx + 10 * s, dy + 10 * s), fill=dot_col)
        draw.text((dx + 14 * s, ny + 6 * s), st_txt, font=fonts["label_bold"], fill=dot_col)

    draw.text(
        (nx, ny + 32 * s),
        f"UID  {profile.role_id}",
        font=fonts["sub"],
        fill=st.ink_secondary,
    )

    # 星系 · 星屿胶囊
    star_label = _format_star_land(profile)
    draw_pill(
        canvas,
        draw,
        pass_x0 + 18 * s,
        pass_y0 + 104 * s,
        star_label,
        fonts["body_bold"],
        fill=st.accent_soft,
        fg=st.accent_fg,
        outline=st.accent,
        pad_x=16,
        pad_y=6,
        max_w=pass_w - 36 * s,
    )

    # 三列核心指标：已入住 / 露卡树 / 房屋评分
    metrics = _resolve_hero_metrics(profile)
    m_y = pass_y0 + 148 * s
    col_w = (pass_w - 28 * s) // 3
    for idx, (m_label, m_val) in enumerate(metrics):
        mx = pass_x0 + 14 * s + idx * col_w
        if idx > 0:
            for dot_y in range(m_y + 6 * s, m_y + 48 * s, 9 * s):
                draw.ellipse((mx - 2 * s, dot_y, mx + 2 * s, dot_y + 4 * s), fill=st.card_border)
        lw, _ = measure_text(draw, m_label, fonts["label"])
        vw, _ = measure_text(draw, m_val, fonts["metric_val"])
        draw.text(
            (mx + (col_w - lw) // 2, m_y + 2 * s), m_label, font=fonts["label"], fill=st.ink_muted
        )
        draw.text(
            (mx + (col_w - vw) // 2, m_y + 22 * s),
            m_val,
            font=fonts["metric_val"],
            fill=st.ink_primary,
        )

    # 右侧：精修粗蜡笔「塔法 / 禾夏」手绘小星球
    planet_sticker = load_planet_sticker(
        profile.galaxy_name, profile.galaxy_type, profile.planet_name
    )
    paste_sticker(
        canvas,
        planet_sticker,
        (pass_x0 + pass_w + 14 * s, y + 2 * s, right_x + 4 * s, y + 266 * s),
        align="center",
        shadow_alpha=34,
    )

    y += hero_block_h * s + 18 * s

    # ---- 2. 中段：入住友邻（粗蜡笔小 Q 立绘，未收录平滑回退官方真实头像） ----
    if npc_items:
        band_h = npc_block_h * s
        draw_paper_card(
            canvas,
            (x0, y, right_x, y + band_h),
            24 * s,
            fill=st.band_bg,
            outline=st.band_border,
            outline_w=max(2, s),
            shadow=st.card_shadow,
        )
        inner_x0, inner_x1 = x0 + 22 * s, right_x - 22 * s
        ny_cur = draw_section_title(draw, inner_x0, y + 18 * s, inner_x1, "入住友邻", fonts, st)
        ny_cur += 6 * s

        card_gap = 16 * s
        cols = min(3, len(npc_items))
        tile_w = (inner_x1 - inner_x0 - card_gap * 2) // 3
        tile_h = 182 * s
        for r_idx in range(npc_rows):
            row_slice = npc_items[r_idx * 3 : r_idx * 3 + 3]
            row_total_w = len(row_slice) * tile_w + (len(row_slice) - 1) * card_gap
            start_x = inner_x0 + (
                (inner_x1 - inner_x0 - row_total_w) // 2 if len(row_slice) < 3 else 0
            )
            ry = ny_cur + r_idx * (tile_h + 12 * s)
            for c_idx, npc in enumerate(row_slice):
                tx = start_x + c_idx * (tile_w + card_gap)
                draw_paper_card(
                    canvas,
                    (tx, ry, tx + tile_w, ry + tile_h),
                    18 * s,
                    fill=st.sub_bg,
                    outline=st.sub_border,
                    outline_w=max(1, s),
                )
                sticker = load_npc_sticker(npc.name)
                if sticker is not None:
                    paste_sticker(
                        canvas,
                        sticker,
                        (tx + 12 * s, ry + 8 * s, tx + tile_w - 12 * s, ry + 138 * s),
                        align="bottom_center",
                        shadow_alpha=24,
                    )
                else:
                    npc_av = img_map.get(npc.icon_url) if npc.icon_url else None
                    paste_circular_avatar(
                        canvas,
                        (tx + tile_w // 2, ry + 72 * s),
                        102 * s,
                        npc_av,
                        fallback_char=npc.name,
                        fallback_font=fonts["hero"],
                        ring_color=st.accent,
                        ring_w=4 * s,
                    )
                # 底部友邻名 + 好感标签
                tag_txt = (
                    f"{npc.name} · 好感 Lv.{npc.favor_level}"
                    if npc.favor_level is not None
                    else (f"{npc.name} · {npc.tag}" if npc.tag else npc.name)
                )
                fit_tag = truncate_px(draw, tag_txt, fonts["label_bold"], tile_w - 20 * s)
                tw, _ = measure_text(draw, fit_tag, fonts["label_bold"])
                draw_paper_card(
                    canvas,
                    (tx + 10 * s, ry + 144 * s, tx + tile_w - 10 * s, ry + 172 * s),
                    14 * s,
                    fill=st.accent_soft,
                )
                draw.text(
                    (tx + (tile_w - tw) // 2, ry + 150 * s),
                    fit_tag,
                    font=fonts["label_bold"],
                    fill=st.accent_fg,
                )
        del cols
        y += band_h + 18 * s

    # ---- 3. 下段：万象收藏（4x 抗锯齿圆环 + 完整 6 大分类进度条） ----
    c_box_h = codex_block_h * s
    draw_paper_card(
        canvas,
        (x0, y, right_x, y + c_box_h),
        24 * s,
        fill=st.card_bg,
        outline=st.card_border,
        outline_w=max(2, s),
        shadow=st.card_shadow,
    )
    inner_x0, inner_x1 = x0 + 22 * s, right_x - 22 * s
    cy_cur = draw_section_title(draw, inner_x0, y + 18 * s, inner_x1, "万象收藏", fonts, st)

    if has_ring:
        pct = profile.codex_percent
        if pct is None and profile.codex_cur is not None and profile.codex_total:
            pct = round(profile.codex_cur * 100.0 / profile.codex_total, 1)
        pct_val = pct or 0.0
        ring_d = 114 * s
        rcx = inner_x0 + 88 * s
        rcy = cy_cur + 62 * s
        draw_donut_ring(
            canvas,
            (rcx, rcy),
            ring_d,
            pct_val,
            track_color=st.ring_track,
            fill_color=st.ring_fill,
            thickness=13 * s,
        )
        pct_str = f"{pct_val:.1f}%"
        ptw, pth = measure_text(draw, pct_str, fonts["metric_val"])
        draw.text(
            (rcx - ptw // 2, rcy - pth // 2 - 9 * s),
            pct_str,
            font=fonts["metric_val"],
            fill=st.ink_primary,
        )
        sub_lbl = "收集度"
        slw, _ = measure_text(draw, sub_lbl, fonts["label"])
        draw.text((rcx - slw // 2, rcy + 10 * s), sub_lbl, font=fonts["label"], fill=st.ink_muted)

        # 右侧总结栏
        sx = inner_x0 + 180 * s
        for dot_y in range(cy_cur + 14 * s, cy_cur + 112 * s, 9 * s):
            draw.ellipse((sx - 18 * s, dot_y, sx - 14 * s, dot_y + 4 * s), fill=st.card_border)

        cur_s = f"{profile.codex_cur:,}" if profile.codex_cur is not None else "—"
        tot_s = f"{profile.codex_total:,}" if profile.codex_total is not None else "—"
        draw.text((sx, cy_cur + 22 * s), "已收集", font=fonts["body_bold"], fill=st.ink_secondary)
        draw.text(
            (sx + 108 * s, cy_cur + 18 * s), cur_s, font=fonts["metric_val"], fill=st.ring_fill
        )
        cw_num, _ = measure_text(draw, cur_s, fonts["metric_val"])
        draw.text(
            (sx + 114 * s + cw_num, cy_cur + 22 * s),
            f"/ {tot_s}",
            font=fonts["body_bold"],
            fill=st.ink_primary,
        )

        draw.line(
            (sx, cy_cur + 62 * s, inner_x1 - 12 * s, cy_cur + 62 * s),
            fill=st.card_border,
            width=max(1, s),
        )

        score_s = f"{profile.codex_score:,}" if profile.codex_score is not None else "—"
        draw.text(
            (sx, cy_cur + 76 * s), "万象收藏值", font=fonts["body_bold"], fill=st.ink_secondary
        )
        draw.text(
            (sx + 108 * s, cy_cur + 72 * s), score_s, font=fonts["metric_val"], fill=st.ring_fill
        )

        cy_cur += 130 * s
    else:
        cy_cur += 10 * s

    # 2x3 六大分类进度条卡片
    grid_gap = 14 * s
    cat_w = (inner_x1 - inner_x0 - grid_gap) // 2
    cat_h = 62 * s
    if codex_cats:
        for idx, cat in enumerate(codex_cats):
            col, row = idx % 2, idx // 2
            bx = inner_x0 + col * (cat_w + grid_gap)
            by = cy_cur + row * (cat_h + 12 * s)
            draw_paper_card(
                canvas,
                (bx, by, bx + cat_w, by + cat_h),
                16 * s,
                fill=st.sub_bg,
                outline=st.sub_border,
                outline_w=max(1, s),
            )
            bar_col = CODEX_CATEGORY_COLORS.get(cat.name, st.ring_fill)
            draw_codex_icon(
                canvas, (bx + 30 * s, by + cat_h // 2), 34 * s, cat.name, st.ink_primary
            )
            tx = bx + 58 * s
            draw.text((tx, by + 11 * s), cat.name, font=fonts["body_bold"], fill=st.ink_primary)
            cur_t = str(cat.cur)
            tot_t = f" / {cat.total}"
            draw.text((tx + 54 * s, by + 11 * s), cur_t, font=fonts["body_bold"], fill=bar_col)
            cw_c, _ = measure_text(draw, cur_t, fonts["body_bold"])
            draw.text(
                (tx + 54 * s + cw_c, by + 12 * s), tot_t, font=fonts["label"], fill=st.ink_secondary
            )
            ratio = (cat.cur / cat.total) if cat.total > 0 else 0.0
            draw_progress_bar(
                canvas,
                (tx, by + 40 * s, bx + cat_w - 16 * s, by + 49 * s),
                ratio,
                track=st.ring_track,
                fill=bar_col,
            )
    elif fallback_stats:
        for idx, (k, v) in enumerate(fallback_stats):
            col, row = idx % 2, idx // 2
            bx = inner_x0 + col * (cat_w + grid_gap)
            by = cy_cur + row * (cat_h + 12 * s)
            draw_paper_card(
                canvas,
                (bx, by, bx + cat_w, by + cat_h),
                16 * s,
                fill=st.sub_bg,
                outline=st.sub_border,
                outline_w=max(1, s),
            )
            draw.text((bx + 16 * s, by + 10 * s), k, font=fonts["label"], fill=st.ink_muted)
            v_fit = truncate_px(draw, v, fonts["body_bold"], cat_w - 32 * s)
            draw.text(
                (bx + 16 * s, by + 30 * s), v_fit, font=fonts["body_bold"], fill=st.ink_primary
            )

    # ---- 4. 底部落款带 + 右下角「缇卡」粗蜡笔伴游角标 ----
    foot_y = y + c_box_h + 30 * s
    galaxy_tag = "禾夏星系星球名片" if hexia else "塔法星系星球名片"
    draw_four_point_star(draw, x0 + 14 * s, foot_y + 22 * s, 7 * s, st.sparkle)
    draw.text(
        (x0 + 28 * s, foot_y + 13 * s),
        f"星布喵小助手 · {galaxy_tag}",
        font=fonts["body_bold"],
        fill=st.ink_secondary,
    )
    draw.text(
        (x0 + 28 * s, foot_y + 39 * s),
        "数据实时同步自米游社星布谷地战绩 · 仅展示公开档案",
        font=fonts["footer"],
        fill=st.ink_muted,
    )

    mascot = load_mascot_sticker("profile")
    paste_sticker(
        canvas,
        mascot,
        (right_x - 140 * s, y + c_box_h - 12 * s, right_x + 8 * s, total_h * s - 8 * s),
        align="bottom_right",
        shadow_alpha=30,
    )

    return export_png_bytes(canvas)


def render_market_card_png(
    snapshot: MarketSnapshot,
    *,
    crop_filter: str | None = None,
    theme: ThemeName = "light",
    remote_images: Mapping[str, Any] | None = None,
) -> bytes | None:
    """渲染《星布谷地》好星友市集 2x 格连暖木小铺手帐风 PNG（方案 A）。"""
    del theme
    if not HAS_PILLOW:
        return None

    st = MARKET_GLENN_THEME
    fonts = load_story_fonts()
    s = SCALE
    img_map = remote_images or {}

    own = list(snapshot.own_shop_prices)[:3]
    seeds = list(snapshot.seed_prices)[:3]
    listings = list(snapshot.listings)[:6]

    pad_x = 30
    banner_h = 154
    own_section_h = (60 + 128 + (48 if seeds else 0) + 18) if (own or seeds) else 0
    list_rows = max(1, len(listings))
    list_section_h = 54 + list_rows * 68 + 18
    footer_h = 56

    total_h = (
        24
        + banner_h
        + (16 + own_section_h if own_section_h else 0)
        + 16
        + list_section_h
        + footer_h
    )
    canvas = build_storybook_canvas(total_h, st)
    draw = ImageDraw.Draw(canvas)

    x0, right_x = pad_x * s, (STORY_W - pad_x) * s
    y = 24 * s

    # ---- 1. 顶部蜂蜜暖木小铺招牌 + 「缇卡」抱菜篮角标 ----
    b_y0, b_y1 = y + 10 * s, y + banner_h * s
    draw_wood_banner(canvas, (x0, b_y0, right_x, b_y1), 22 * s)

    bx = x0 + 26 * s
    title_txt = "好星友市集 · 今日格连菜价"
    draw.text((bx, b_y0 + 18 * s), title_txt, font=fonts["title"], fill=st.ink_primary)

    # 筛选标签或玩家星空码条
    sub_y = b_y0 + 54 * s
    cur_x = bx
    if crop_filter:
        pw, _ = draw_pill(
            canvas,
            draw,
            cur_x,
            sub_y,
            f"筛选：{crop_filter}",
            fonts["badge"],
            fill=st.surge_bg,
            fg=st.surge_fg,
            pad_x=11,
            pad_y=4,
        )
        cur_x += pw + 8 * s
    if snapshot.visit_code and snapshot.visit_code_available:
        vc_txt = f"我的星空码 {snapshot.visit_code}"
        pw, _ = draw_pill(
            canvas,
            draw,
            cur_x,
            sub_y,
            vc_txt,
            fonts["badge"],
            fill=st.code_bg,
            fg=st.code_fg,
            pad_x=11,
            pad_y=4,
            max_w=340 * s,
        )
        cur_x += pw + 8 * s

    # 倒计时胶囊行
    cd_y = b_y0 + 92 * s
    cd_x = bx
    cd_pills: list[str] = []
    if snapshot.refresh_hint:
        cd_pills.append(f"菜价 {snapshot.refresh_hint}")
    if snapshot.seed_refresh_hint:
        cd_pills.append(f"种子 {snapshot.seed_refresh_hint}")
    if snapshot.weekly_refresh_hint and len(cd_pills) < 2:
        cd_pills.append(f"每周 {snapshot.weekly_refresh_hint}")
    if not cd_pills:
        cd_pills.append("高价排行与星空码实时拉取")

    for pill_txt in cd_pills:
        if cd_x > right_x - 190 * s:
            break
        pw, _ = draw_pill(
            canvas,
            draw,
            cd_x,
            cd_y,
            pill_txt,
            fonts["label_bold"],
            fill=(255, 250, 236, 238),
            fg=st.ink_secondary,
            outline=(204, 168, 108, 200),
            pad_x=11,
            pad_y=4,
            max_w=240 * s,
        )
        cd_x += pw + 8 * s

    # 右上角精修「缇卡」抱蔬果菜篮粗蜡笔贴纸
    market_mascot = load_mascot_sticker("market")
    paste_sticker(
        canvas,
        market_mascot,
        (right_x - 156 * s, y + 2 * s, right_x - 2 * s, b_y1 + 2 * s),
        align="bottom_right",
        shadow_alpha=34,
    )

    y = b_y1 + 16 * s

    # ---- 2. 自家格连商店收购价（缝线暖白三联卡 + 暴涨徽章 + 种子货架） ----
    if own or seeds:
        sec_h = own_section_h * s
        draw_paper_card(
            canvas,
            (x0, y, right_x, y + sec_h),
            24 * s,
            fill=st.card_bg,
            outline=st.card_border,
            outline_w=max(2, s),
            shadow=st.card_shadow,
        )
        ix0, ix1 = x0 + 22 * s, right_x - 22 * s
        oy = draw_section_title(
            draw, ix0, y + 20 * s, ix1 - 56 * s, "自家格连商店收购价", fonts, st
        )
        oy += 6 * s

        # 右侧迷你格连松鼠店长角标（完整位于标题栏内，零遮挡下方作物卡）
        gelian = load_npc_sticker("格连")
        if gelian is not None:
            paste_sticker(
                canvas,
                gelian,
                (ix1 - 46 * s, y + 8 * s, ix1, y + 52 * s),
                align="center",
                shadow_alpha=18,
            )

        if own:
            gap = 14 * s
            cw = (ix1 - ix0 - gap * 2) // 3
            ch = 118 * s
            row_start = ix0 + (
                (ix1 - ix0 - (len(own) * cw + (len(own) - 1) * gap)) // 2 if len(own) < 3 else 0
            )
            for idx, entry in enumerate(own):
                cx = row_start + idx * (cw + gap)
                cy = oy + 4 * s
                draw_paper_card(
                    canvas,
                    (cx, cy, cx + cw, cy + ch),
                    16 * s,
                    fill=st.sub_bg,
                    outline=st.sub_border,
                    outline_w=max(1, s),
                )
                draw_dashed_rounded_rect(
                    draw,
                    (cx + 6 * s, cy + 6 * s, cx + cw - 6 * s, cy + ch - 6 * s),
                    10 * s,
                    color=(224, 198, 152, 185),
                    width=max(1, s // 2),
                )
                # 暴涨倍率暖橙徽章
                if entry.multiplier >= 150:
                    btxt = f"{entry.multiplier}% 暴涨"
                    btw, _ = measure_text(draw, btxt, fonts["badge"])
                    draw_pill(
                        canvas,
                        draw,
                        cx + cw - btw - 26 * s,
                        cy + 10 * s,
                        btxt,
                        fonts["badge"],
                        fill=st.surge_bg,
                        fg=st.surge_fg,
                        pad_x=8,
                        pad_y=3,
                    )
                elif entry.multiplier > 0:
                    btxt = f"{entry.multiplier}%"
                    btw, _ = measure_text(draw, btxt, fonts["badge"])
                    draw_pill(
                        canvas,
                        draw,
                        cx + cw - btw - 24 * s,
                        cy + 10 * s,
                        btxt,
                        fonts["badge"],
                        fill=st.accent_soft,
                        fg=st.accent_fg,
                        pad_x=7,
                        pad_y=3,
                    )

                crop_im = img_map.get(entry.icon_url) if entry.icon_url else None
                _paste_icon_thumb(
                    canvas,
                    crop_im,
                    (cx + 14 * s, cy + 28 * s, cx + 62 * s, cy + 76 * s),
                    fallback_bg=st.accent_soft,
                    fallback_char=entry.name,
                    fallback_font=fonts["name"],
                )
                name_fit = truncate_px(draw, entry.name, fonts["name"], cw - 80 * s)
                draw.text(
                    (cx + 70 * s, cy + 38 * s), name_fit, font=fonts["name"], fill=st.ink_primary
                )
                draw.text(
                    (cx + 70 * s, cy + 66 * s),
                    f"{entry.price}",
                    font=fonts["metric_big"],
                    fill=st.surge_bg if entry.multiplier >= 150 else st.ink_primary,
                )
                pw_num, _ = measure_text(draw, str(entry.price), fonts["metric_big"])
                draw.text(
                    (cx + 76 * s + pw_num, cy + 76 * s),
                    "碎星",
                    font=fonts["label_bold"],
                    fill=st.ink_secondary,
                )
            oy += ch + 14 * s

        if seeds:
            draw_paper_card(
                canvas,
                (ix0, oy, ix1, oy + 40 * s),
                12 * s,
                fill=st.accent_soft,
                outline=st.card_border,
                outline_w=max(1, s // 2),
            )
            draw.text(
                (ix0 + 14 * s, oy + 11 * s),
                "自家种子货架",
                font=fonts["label_bold"],
                fill=st.accent_fg,
            )
            sx = ix0 + 112 * s
            for seed in seeds:
                if sx > ix1 - 120 * s:
                    break
                s_im = img_map.get(seed.icon_url) if seed.icon_url else None
                if s_im is not None:
                    _paste_icon_thumb(
                        canvas,
                        s_im,
                        (sx, oy + 7 * s, sx + 26 * s, oy + 33 * s),
                        fallback_bg=st.sub_bg,
                        fallback_char=seed.name,
                        fallback_font=fonts["badge"],
                    )
                    sx += 30 * s
                s_txt = f"{seed.name} {seed.price}碎星"
                draw.text((sx, oy + 11 * s), s_txt, font=fonts["label"], fill=st.ink_primary)
                stw, _ = measure_text(draw, s_txt, fonts["label"])
                sx += stw + 20 * s

        y += sec_h + 16 * s

    # ---- 3. 全服市集高价排行 ----
    l_sec_h = list_section_h * s
    draw_paper_card(
        canvas,
        (x0, y, right_x, y + l_sec_h),
        24 * s,
        fill=st.card_bg,
        outline=st.card_border,
        outline_w=max(2, s),
        shadow=st.card_shadow,
    )
    ix0, ix1 = x0 + 22 * s, right_x - 22 * s
    ly = draw_section_title(draw, ix0, y + 18 * s, ix1, "全服市集高价排行", fonts, st)
    ly += 4 * s

    rank_colors = (
        (236, 174, 52, 255),
        (158, 178, 198, 255),
        (206, 146, 98, 255),
    )

    if not listings:
        draw_paper_card(
            canvas,
            (ix0, ly, ix1, ly + 56 * s),
            14 * s,
            fill=st.sub_bg,
            outline=st.sub_border,
            outline_w=max(1, s),
        )
        draw.text(
            (ix0 + 18 * s, ly + 17 * s),
            "暂未匹配到对应的全服市集挂单，可稍后刷新查看。",
            font=fonts["body"],
            fill=st.ink_muted,
        )
    else:
        for idx, item in enumerate(listings):
            ry = ly + idx * 66 * s
            row_h = 56 * s
            draw_paper_card(
                canvas,
                (ix0, ry, ix1, ry + row_h),
                15 * s,
                fill=st.sub_bg,
                outline=st.sub_border,
                outline_w=max(1, s),
            )
            # 排名小勋章
            rcol = rank_colors[idx] if idx < 3 else (218, 200, 168, 255)
            rfg = (255, 252, 245, 255) if idx < 3 else st.ink_secondary
            rbox = (ix0 + 12 * s, ry + 13 * s, ix0 + 46 * s, ry + 43 * s)
            draw_paper_card(canvas, rbox, 10 * s, fill=rcol)
            rtxt = f"#{idx + 1}"
            rtw, rth = measure_text(draw, rtxt, fonts["label_bold"])
            draw.text(
                (ix0 + 29 * s - rtw // 2, ry + 28 * s - rth // 2 - s),
                rtxt,
                font=fonts["label_bold"],
                fill=rfg,
            )

            # 真实作物图标 + 作物名
            c_im = img_map.get(item.crop_icon_url) if item.crop_icon_url else None
            _paste_icon_thumb(
                canvas,
                c_im,
                (ix0 + 56 * s, ry + 10 * s, ix0 + 92 * s, ry + 46 * s),
                fallback_bg=st.accent_soft,
                fallback_char=item.crop_name,
                fallback_font=fonts["label_bold"],
            )
            crop_fit = truncate_px(draw, item.crop_name, fonts["name"], 110 * s)
            draw.text(
                (ix0 + 100 * s, ry + 17 * s), crop_fit, font=fonts["name"], fill=st.ink_primary
            )

            # 醒目碎星价格
            p_str = f"{item.price}"
            draw.text(
                (ix0 + 212 * s, ry + 14 * s),
                p_str,
                font=fonts["metric_val"],
                fill=st.surge_bg if idx == 0 else (76, 152, 92, 255),
            )
            pw_p, _ = measure_text(draw, p_str, fonts["metric_val"])
            draw.text(
                (ix0 + 217 * s + pw_p, ry + 20 * s),
                "碎星",
                font=fonts["label_bold"],
                fill=st.ink_secondary,
            )

            # 卖家真实头像 + 昵称
            seller_av = img_map.get(item.seller_avatar_url) if item.seller_avatar_url else None
            paste_circular_avatar(
                canvas,
                (ix0 + 322 * s, ry + row_h // 2),
                32 * s,
                seller_av,
                fallback_char=item.seller or "友",
                fallback_font=fonts["label_bold"],
                ring_color=st.card_border,
                ring_w=2 * s,
            )
            seller_fit = truncate_px(draw, item.seller or "匿名种星人", fonts["body"], 124 * s)
            draw.text(
                (ix0 + 346 * s, ry + 18 * s), seller_fit, font=fonts["body"], fill=st.ink_secondary
            )

            # 右侧高对比深可可星空码胶囊
            code_str = item.planet_code or "未公开"
            is_open = code_str not in ("未公开", "—")
            cfont = pick_mono_font(fonts, code_str)
            cw_code, ch_code = measure_text(draw, code_str, cfont)
            pill_w = max(116 * s, min(cw_code + 28 * s, 168 * s))
            px0 = ix1 - 12 * s - pill_w
            draw_paper_card(
                canvas,
                (px0, ry + 11 * s, ix1 - 12 * s, ry + 45 * s),
                11 * s,
                fill=st.code_bg if is_open else st.accent_soft,
            )
            c_fit = truncate_px(draw, code_str, cfont, pill_w - 18 * s)
            cfw, _ = measure_text(draw, c_fit, cfont)
            draw.text(
                (px0 + (pill_w - cfw) // 2, ry + 28 * s - ch_code // 2 - s),
                c_fit,
                font=cfont,
                fill=st.code_fg if is_open else st.ink_muted,
            )

    # ---- 4. 底部提示（矢量四芒星零缺字） ----
    foot_txt = "行情实时变化 · 拜访前请核对星空码 · 星布喵小助手"
    fw, _ = measure_text(draw, foot_txt, fonts["footer"])
    fx = (STORY_W * s - fw) // 2
    fy = y + l_sec_h + 18 * s
    draw_four_point_star(draw, fx - 14 * s, fy + 6 * s, 5 * s, st.sparkle)
    draw.text((fx, fy), foot_txt, font=fonts["footer"], fill=st.ink_muted)
    draw_four_point_star(draw, fx + fw + 14 * s, fy + 6 * s, 5 * s, st.sparkle)

    return export_png_bytes(canvas)
