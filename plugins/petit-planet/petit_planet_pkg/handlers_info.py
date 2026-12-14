"""《星布谷地》信息查询处理器、双轨加密凭据读取与中文卡片构建。

覆盖指令：
- `/图鉴`（繁星档案馆 10 大分类浏览、搜索与 `-2010` 降级渲染）
- `/公告`（含 `/活动`、`/资讯` 与 `<帖子ID>` 详情查看）
- `/兑换码`（5 分钟缓存公开聚合接口，行内代码胶囊方便复制）
- `/市集`（双轨鉴权：个人 Cookie 优先，否则回退 `PETIT_MYS_SERVICE_COOKIE`）
- `/名片` & `/友邻`（无参仅查本人；带 UID 支持本人 > 服务账号 > 本地已登录账号回退 + 2x PNG）
- `/便笺`（个人绑定 Cookie 实时便笺查询，优雅处理 `-100` 与权限未开）
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
from hx_qqbot_sdk import (
    CardButton,
    CardSpec,
    DispatchOutcome,
    ErrorHandler,
    EventDispatchParams,
    HostClient,
    escape_qq_markdown,
    info_card,
    neutral_card,
    warning_card,
)

from .card_painter import (
    render_market_card_png,
    render_player_card_png,
)
from .crypto_box import CookieCryptoBox
from .image_assets import fetch_safe_images, has_npc_sticker
from .mys_client import MysClient
from .mys_models import (
    NEWS_TYPES,
    MarketSnapshot,
    MysApiError,
    NewsItem,
    PlanetNote,
    PlanetProfile,
    PostDetail,
    RedeemCode,
    WikiDetail,
    WikiEntry,
)
from .store_helpers import (
    QueryCookieCandidate,
    handle_mys_command_error,
    is_group_envelope,
    now_cst_hm,
    reply_bind_guide_or_ignore,
    reply_png_or_card,
    resolve_profile_query_cookies,
    resolve_query_cookie,
)

logger = logging.getLogger("petit_planet")
_DEFAULT_PLANET_REGION = "prod_gf_cn"

_NEWS_TYPE_LABELS: dict[int, str] = {1: "公告", 2: "活动", 3: "资讯"}


def _extract_command_head(params: EventDispatchParams) -> str:
    """识别实际触发的指令前缀（先剥离 QQ 群聊/频道前导 `<@...>` 提及标签）。"""
    raw = (params.envelope.text_content or "").strip()
    while raw.startswith("<@") and ">" in raw:
        raw = raw.split(">", 1)[1].lstrip()
    if raw:
        return raw.split(maxsplit=1)[0].strip()
    return (params.route_key or "").strip()


# ---- 免登核心指令通用互动按钮行（严格遵循每行 <=3、单卡 <=1 Primary、零禁用指令） ----


def _wiki_action_row(*, include_overview: bool = False) -> list[CardButton]:
    first = (
        CardButton.command("wiki_home", "图鉴总览", "/图鉴").with_enter(True).secondary()
        if include_overview
        else CardButton.command("wiki_npc", "友邻图鉴", "/图鉴 友邻").with_enter(True).secondary()
    )
    return [
        first,
        CardButton.command("wiki_crop", "作物图鉴", "/图鉴 作物").with_enter(True).secondary(),
        CardButton.command("wiki_search", "搜图鉴", "/图鉴 ").with_enter(False).primary(),
    ]


def _news_action_rows() -> tuple[list[CardButton], list[CardButton]]:
    row1 = [
        CardButton.command("news_notice", "官方公告", "/公告").with_enter(True).outline(),
        CardButton.command("news_event", "最新活动", "/活动").with_enter(True).outline(),
        CardButton.command("news_info", "官方资讯", "/资讯").with_enter(True).outline(),
    ]
    row2 = [
        CardButton.command("news_codes", "查看兑换码", "/兑换码").with_enter(True).primary(),
        CardButton.command("news_wiki", "繁星图鉴", "/图鉴").with_enter(True).secondary(),
    ]
    return row1, row2


def _codes_action_row() -> list[CardButton]:
    return [
        CardButton.command("codes_refresh", "刷新兑换码", "/兑换码").with_enter(True).primary(),
        CardButton.command("codes_event", "最新活动", "/活动").with_enter(True).secondary(),
        CardButton.command("codes_wiki", "繁星图鉴", "/图鉴").with_enter(True).secondary(),
    ]


def _market_action_row(crop_filter: str | None = None) -> list[CardButton]:
    clean_crop = (crop_filter or "").replace("\r", " ").replace("\n", " ").strip()[:32]
    refresh_cmd = f"/市集 {clean_crop}" if clean_crop else "/市集"
    return [
        CardButton.command("market_refresh", "刷新市集", refresh_cmd).with_enter(True).primary(),
        CardButton.command("market_profile", "星球名片", "/名片").with_enter(True).outline(),
        CardButton.command("market_note", "实时便签", "/便签").with_enter(True).secondary(),
    ]


def _profile_action_row(role_id: str | None = None) -> list[CardButton]:
    clean_uid = (role_id or "").strip()
    has_uid = clean_uid.isdigit()
    profile_cmd = f"/名片 {clean_uid}" if has_uid else "/名片"
    npcs_cmd = f"/友邻 {clean_uid}" if has_uid else "/友邻"
    return [
        CardButton.command("profile_refresh", "刷新名片", profile_cmd).with_enter(True).primary(),
        CardButton.command("profile_npcs", "查看友邻", npcs_cmd).with_enter(True).outline(),
        CardButton.command("profile_market", "好星友市集", "/市集").with_enter(True).secondary(),
    ]


def _profile_extra_row(*, is_group: bool = False) -> list[CardButton]:
    buttons = [
        CardButton.command("profile_note", "实时便签", "/便签").with_enter(True).outline(),
    ]
    if not is_group:
        buttons.append(
            CardButton.command("profile_mys", "米游社菜单", "/米游社").with_enter(True).secondary()
        )
    return buttons


def _note_action_row(*, is_group: bool = False) -> list[CardButton]:
    buttons = [
        CardButton.command("note_refresh", "刷新便笺", "/便笺").with_enter(True).primary(),
    ]
    if not is_group:
        buttons.append(
            CardButton.command("note_signin", "每日签到", "/米游社 签到").with_enter(True).outline()
        )
    buttons.append(
        CardButton.command("note_market", "好星友市集", "/市集").with_enter(True).secondary()
    )
    return buttons


# ---- 1. /图鉴 ----


def build_wiki_entry_card(
    item: WikiEntry, detail: WikiDetail | None, related: list[WikiEntry]
) -> CardSpec:
    builder = info_card(
        item.title,
        eyebrow="星布谷地 · 繁星档案馆",
        badge=item.channel_name or "图鉴",
    )
    summary = (
        detail.summary
        if detail and detail.available and detail.summary
        else item.summary or "该条目暂无补充简介。"
    )
    builder.summary_quote(summary)
    extra_tags = detail.tags if detail and detail.available else ()
    tags = tuple(dict.fromkeys([*item.tags, *extra_tags]))
    if tags:
        builder.field("标签", " / ".join(tags[:5]))
    if detail and detail.available:
        for k, v in detail.attributes[:4]:
            builder.field(k, v)
    elif detail is not None and not detail.available:
        builder.field("详情说明", "当前详情页暂未开放，已展示列表摘要")
    if len(related) > 1:
        builder.field("相关结果", "、".join(e.title for e in related[1:6]))
    builder.footnote("数据来源：米游社繁星档案馆")
    builder.action_row(_wiki_action_row(include_overview=True))
    return builder.build()


def build_wiki_beta_notice_card() -> CardSpec:
    """繁星档案馆内测暂未开放说明卡（待米游社官方开放图鉴数据后即可一键恢复）。"""
    return (
        info_card(
            "繁星档案馆内测中暂未开放",
            eyebrow="星布谷地 · 繁星档案馆",
            badge="内测暂未开放",
        )
        .summary_quote(
            "米游社《星布谷地》繁星档案馆目前仍处于官方内测阶段，"
            "暂未对外开放图鉴数据（接口当前为空）。待官方正式上线图鉴内容后将第一时间恢复查询。"
        )
        .field("当前状态", "官方繁星档案馆接口内测中，暂不开放图鉴查询")
        .field(
            "已开放功能",
            "星球名片（/名片）、好星友市集（/市集）、实时便签（/便签）、官方公告与兑换码均正常可用",
        )
        .action_row(
            [
                CardButton.command("beta_news", "官方公告", "/公告").with_enter(True).primary(),
                CardButton.command("beta_event", "最新活动", "/活动").with_enter(True).outline(),
                CardButton.command("beta_codes", "实时兑换码", "/兑换码")
                .with_enter(True)
                .secondary(),
            ]
        )
        .footnote("星布喵小助手 · 将在官方图鉴开放后第一时间同步上线")
        .build()
    )


async def handle_wiki_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    del mys, error_handler
    await client.reply_card(params.envelope, build_wiki_beta_notice_card())
    return DispatchOutcome.handled()


# ---- 2. /公告 ----


def build_news_list_card(news_type: int, items: list[NewsItem]) -> CardSpec:
    label = _NEWS_TYPE_LABELS.get(news_type, "公告")
    row1, row2 = _news_action_rows()
    if not items:
        return (
            neutral_card(f"暂无最新{label}", eyebrow="星布谷地 · 官方动态", badge=label)
            .summary_quote("米游社当前未返回可展示的官方动态。")
            .action_row(row1)
            .action_row(row2)
            .build()
        )
    lines = []
    for item in items[:5]:
        pid = item.post_id.replace("`", "").replace("\n", "")
        subj = escape_qq_markdown(item.subject)
        ts = f" · {escape_qq_markdown(item.created_at)}" if item.created_at else ""
        lines.append(f"- `{pid}` {subj}{ts}")
    return (
        info_card(f"星布谷地最新{label}", eyebrow="星布谷地 · 官方动态", badge=label)
        .body_markdown_raw("\n".join(lines))
        .code_field("查看全文", f"/公告 {items[0].post_id}")
        .footnote("点击下方按钮可快速切换板块或查兑换码")
        .action_row(row1)
        .action_row(row2)
        .build()
    )


def build_post_detail_card(post: PostDetail) -> CardSpec:
    row1, row2 = _news_action_rows()
    builder = info_card(post.subject, eyebrow="星布谷地 · 官方帖子", badge=f"帖子 {post.post_id}")
    if post.content_text:
        builder.body(post.content_text)
    builder.field("发布者", post.author)
    if post.created_at:
        builder.field("发布时间", post.created_at)
    builder.footnote("数据来源：米游社星布谷地官方版块")
    builder.action_row(row1).action_row(row2)
    return builder.build()


async def handle_news_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    arg = (params.command_args or "").strip()
    head = _extract_command_head(params)

    try:
        if arg.isdigit():
            detail = await mys.get_post_detail(arg)
            await client.reply_card(params.envelope, build_post_detail_card(detail))
            return DispatchOutcome.handled()

        if arg in NEWS_TYPES:
            news_type = NEWS_TYPES[arg]
        elif head.endswith("活动"):
            news_type = NEWS_TYPES["活动"]
        elif head.endswith("资讯"):
            news_type = NEWS_TYPES["资讯"]
        else:
            news_type = NEWS_TYPES["公告"]

        items = await mys.get_news(news_type, page_size=5)
        await client.reply_card(params.envelope, build_news_list_card(news_type, items))
    except Exception as exc:
        return await handle_mys_command_error(
            client,
            params.envelope,
            exc,
            command="/公告",
            action_name="官方动态",
            stage="news_fetch",
            error_handler=error_handler,
        )
    return DispatchOutcome.handled()


# ---- 3. /兑换码 ----


def build_redeem_codes_card(codes: list[RedeemCode]) -> CardSpec:
    if not codes:
        return (
            neutral_card("当前暂无有效兑换码", eyebrow="星布谷地 · 兑换码", badge="暂无")
            .summary_quote("暂未收录正在生效中的官方礼包兑换码，后续有新码将自动更新。")
            .footnote("兑换码列表缓存 5 分钟")
            .action_row(_codes_action_row())
            .build()
        )
    lines: list[str] = []
    for item in codes[:12]:
        safe_code = item.code.replace("`", "").replace("\n", "")
        reward_raw = item.reward or (
            "、".join(item.all_rewards[:3]) if item.all_rewards else "游戏内道具"
        )
        reward_txt = escape_qq_markdown(reward_raw)
        exp_txt = f"（有效期：{escape_qq_markdown(item.expires_at)}）" if item.expires_at else ""
        lines.append(f"- `{safe_code}` — {reward_txt}{exp_txt}")
    return (
        info_card("星布谷地最新兑换码", eyebrow="星布谷地 · 兑换码", badge=f"共 {len(codes)} 个")
        .body_markdown_raw("\n".join(lines))
        .footnote("请长按复制行内代码前往游戏内兑换 · 缓存 5 分钟")
        .action_row(_codes_action_row())
        .build()
    )


async def handle_codes_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    try:
        codes = await mys.get_redeem_codes()
        await client.reply_card(params.envelope, build_redeem_codes_card(codes))
    except Exception as exc:
        return await handle_mys_command_error(
            client,
            params.envelope,
            exc,
            command="/兑换码",
            action_name="兑换码",
            stage="codes_fetch",
            error_handler=error_handler,
        )
    return DispatchOutcome.handled()


# ---- 4. /市集 ----


def build_market_card(
    snapshot: MarketSnapshot, *, crop_filter: str | None = None, source: str = "user"
) -> CardSpec:
    badge = (
        f"筛选：{crop_filter}"
        if crop_filter
        else ("公用行情" if source == "service" else "实时行情")
    )
    builder = info_card("好星友市集与格连商店行情", eyebrow="星布谷地 · 好星友市集", badge=badge)
    if snapshot.own_shop_prices:
        own_txt = " / ".join(f"{x.name} {x.price}{x.unit}" for x in snapshot.own_shop_prices[:4])
        builder.field("自家格连商店", own_txt)
    if snapshot.refresh_hint:
        builder.field("刷新提示", snapshot.refresh_hint)
    if snapshot.listings:
        rows = []
        for idx, item in enumerate(snapshot.listings[:6], start=1):
            extra = f" · {escape_qq_markdown(item.seller)}" if item.seller else ""
            crop = escape_qq_markdown(item.crop_name)
            pcode = item.planet_code.replace("`", "").replace("\n", "")
            rows.append(f"{idx}. {crop} **{item.price} 碎星** · 星空码 `{pcode}`{extra}")
        builder.body_markdown_raw("\n".join(rows))
    else:
        builder.summary_quote("当前条件下暂无可展示的市集高价挂单。")
    builder.action_row(_market_action_row(crop_filter))
    builder.footnote("行情实时变动 · 拜访星球前请核对星空码")
    return builder.build()


async def handle_market_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    crypto_box: CookieCryptoBox,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    cookie, source, meta = await resolve_query_cookie(
        client, crypto_box, params.envelope.actor_openid, allow_service_fallback=True
    )
    if not cookie:
        return await reply_bind_guide_or_ignore(client, params.envelope, "好星友市集")

    crop_kw = (params.command_args or "").replace("\r", " ").replace("\n", " ").strip()[:32] or None
    try:
        role_id = str(meta.get("role_id") or "").strip() if source == "user" else ""
        server = str(meta.get("region") or "").strip() if source == "user" else ""
        snapshot = await mys.fetch_market_snapshot(
            cookie,
            crop_keyword=crop_kw,
            include_own_shop=(source == "user"),
            role_id=role_id or None,
            server=server or None,
        )
        icon_urls: list[str | None] = [
            snapshot.player_avatar_url,
            *(e.icon_url for e in snapshot.own_shop_prices[:3]),
            *(e.icon_url for e in snapshot.seed_prices[:3]),
            *(it.crop_icon_url for it in snapshot.listings[:6]),
            *(it.seller_avatar_url for it in snapshot.listings[:6]),
        ]
        remote_images = await fetch_safe_images(icon_urls, max_urls=16)
        png = render_market_card_png(snapshot, crop_filter=crop_kw, remote_images=remote_images)
        fallback = build_market_card(snapshot, crop_filter=crop_kw, source=source)
        m_badges: list[str] = []
        if crop_kw:
            m_badges.append(f"筛选 {crop_kw}")
        if snapshot.own_shop_prices:
            top_own = max(snapshot.own_shop_prices, key=lambda x: x.price)
            m_badges.append(f"自家最高 {top_own.name} {top_own.price}碎星")
        elif snapshot.listings:
            top_pub = snapshot.listings[0]
            m_badges.append(f"榜首 {top_pub.crop_name} {top_pub.price}碎星")
        if snapshot.refresh_hint:
            m_badges.append(snapshot.refresh_hint)
        m_foot = f"星布喵小助手 · 行情实时波动 · 拜访前请核对星空码 · {now_cst_hm()}"
        await reply_png_or_card(
            client,
            params.envelope,
            png,
            "market-card.png",
            fallback,
            prefer_markdown=True,
            md_alt="好星友市集实时行情",
            md_headline="好星友市集 · 今日格连菜价",
            md_badges=m_badges[:3],
            md_footnote=m_foot,
        )
    except Exception as exc:
        return await handle_mys_command_error(
            client,
            params.envelope,
            exc,
            command="/市集",
            action_name="好星友市集",
            stage="market_fetch",
            error_handler=error_handler,
        )
    return DispatchOutcome.handled()


# ---- 5. /名片 & /友邻 ----


def build_profile_card(profile: PlanetProfile, *, focus_npcs: bool = False) -> CardSpec:
    title = f"{profile.planet_name} · 友邻档案" if focus_npcs else profile.planet_name
    badge = f"Lv.{profile.level}" if profile.level is not None else "星屿档案"
    builder = info_card(title, eyebrow="星布谷地 · 星球名片", badge=badge)
    builder.field("种星人", profile.nickname)
    builder.code_field("角色编号", profile.role_id)
    if profile.active_days is not None:
        builder.field("活跃天数", f"{profile.active_days} 天")
    if not focus_npcs:
        for k, v in profile.stats[:4]:
            builder.field(k, v)
    if profile.npcs:
        builder.body("\n".join(f"- {name}（{tag}）" for name, tag in profile.npcs[:10]))
    elif focus_npcs:
        builder.summary_quote("暂未查询到已结识的星屿友邻记录。")
    builder.action_row(_profile_action_row(profile.role_id))
    builder.footnote("数据来源：米游社星布谷地名片")
    return builder.build()


async def _resolve_role_identity(
    mys: MysClient, cookie: str, meta: dict[str, Any], explicit_uid: str
) -> tuple[str, str, str] | None:
    if explicit_uid:
        return explicit_uid, str(meta.get("region") or _DEFAULT_PLANET_REGION), ""
    saved_rid = str(meta.get("role_id") or "").strip()
    if saved_rid:
        return (
            saved_rid,
            str(meta.get("region") or _DEFAULT_PLANET_REGION),
            str(meta.get("nickname") or ""),
        )
    roles = await mys.get_user_game_roles(cookie)
    if not roles:
        return None
    first = roles[0]
    return first.role_id, first.region, first.nickname


def _is_profile_auth_expired_error(exc: Exception) -> bool:
    if isinstance(exc, MysApiError) and exc.is_auth_expired:
        return True
    return (
        isinstance(exc, httpx.HTTPStatusError)
        and exc.response is not None
        and exc.response.status_code in (401, 403)
    )


def _format_retry_error_code(exc: Exception) -> str:
    if isinstance(exc, MysApiError):
        return str(exc.retcode)
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        return str(exc.response.status_code)
    return "-"


async def _fetch_profile_for_explicit_uid(
    mys: MysClient,
    explicit_uid: str,
    candidates: list[QueryCookieCandidate],
) -> tuple[PlanetProfile | None, bool]:
    """按候选顺序查询指定 UID 名片；凭据失效/风控时切换下一候选。

    返回值 `(profile, no_usable_login)`：
    - 查询成功返回 `(profile, False)`；
    - 发起者本人未绑定且全部复用候选均登录失效时返回 `(None, True)`，由上层提示未绑定；
    - 目标未公开、网络异常、全部风控或本人账号失效时向上抛对应异常。
    """
    has_personal = any(c.source == "user" for c in candidates)
    personal_exc: Exception | None = None
    last_exc: Exception | None = None
    all_auth_expired = True

    for idx, cand in enumerate(candidates):
        server = cand.region or _DEFAULT_PLANET_REGION
        try:
            profile = await mys.fetch_planet_profile(cand.cookie, explicit_uid, server)
            return profile, False
        except Exception as exc:
            auth_err = _is_profile_auth_expired_error(exc)
            captcha_err = isinstance(exc, MysApiError) and exc.is_captcha_required
            if not (auth_err or captcha_err):
                raise
            if cand.source == "user" and personal_exc is None:
                personal_exc = exc
            if not auth_err:
                all_auth_expired = False
            last_exc = exc
            if idx + 1 < len(candidates):
                logger.info(
                    "名片查询凭据不可用，切换下一候选: source=%s err=%s code=%s",
                    cand.source,
                    type(exc).__name__,
                    _format_retry_error_code(exc),
                )

    if not has_personal and all_auth_expired:
        return None, True
    final_exc = personal_exc if (has_personal and personal_exc is not None) else last_exc
    if isinstance(final_exc, httpx.HTTPStatusError) and _is_profile_auth_expired_error(final_exc):
        raise MysApiError(-100, "凭据鉴权已失效") from final_exc
    if final_exc is not None:
        raise final_exc
    return None, True


async def handle_profile_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    crypto_box: CookieCryptoBox,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    head = _extract_command_head(params)
    focus_npcs = head.endswith("友邻")
    action_name = "友邻档案" if focus_npcs else "星球名片"
    arg = (params.command_args or "").strip()
    explicit_uid = arg if (arg.isascii() and arg.isdigit()) else ""

    try:
        if explicit_uid:
            # 带明确 UID 时允许复用服务账号与本地其他已登录账号，单账号失效自动切换
            candidates = await resolve_profile_query_cookies(
                client,
                crypto_box,
                params.envelope.actor_openid,
                allow_shared_fallback=True,
            )
            if not candidates:
                return await reply_bind_guide_or_ignore(client, params.envelope, action_name)
            profile, no_usable_login = await _fetch_profile_for_explicit_uid(
                mys, explicit_uid, candidates
            )
            if no_usable_login or profile is None:
                return await reply_bind_guide_or_ignore(client, params.envelope, action_name)
            role_id = profile.role_id
        else:
            # 无参查询自己严格要求本人绑定，不复用服务账号或他人本地凭据
            cookie, _, meta = await resolve_query_cookie(
                client, crypto_box, params.envelope.actor_openid, allow_service_fallback=False
            )
            if not cookie:
                return await reply_bind_guide_or_ignore(
                    client, params.envelope, action_name, personal_only=True
                )
            resolved = await _resolve_role_identity(mys, cookie, meta, "")
            if resolved is None:
                card = (
                    warning_card("未找到星布谷地角色", eyebrow="星布谷地 · 星球名片", badge="缺少角色")
                    .summary_quote("当前账号下未检索到星布谷地角色，也可直接指定编号查询。")
                    .code_field("指定编号查询", "/名片 <游戏UID>")
                    .build()
                )
                await client.reply_card(params.envelope, card)
                return DispatchOutcome.handled()
            role_id, server, _ = resolved
            profile = await mys.fetch_planet_profile(cookie, role_id, server)

        fallback = build_profile_card(profile, focus_npcs=focus_npcs)
        if focus_npcs:
            await client.reply_card(params.envelope, fallback)
        else:
            img_urls: list[str | None] = [profile.avatar_url]
            for npc in profile.npc_entries[:6]:
                if not has_npc_sticker(npc.name) and npc.icon_url:
                    img_urls.append(npc.icon_url)
            remote_images = await fetch_safe_images(img_urls, max_urls=8)
            png = render_player_card_png(profile, remote_images=remote_images)
            p_badges: list[str] = []
            if profile.level is not None:
                p_badges.append(f"露卡树 Lv.{profile.level}")
            if profile.codex_percent is not None:
                p_badges.append(f"万象收藏 {profile.codex_percent:.1f}%")
            if profile.house_score is not None:
                p_badges.append(f"房屋评分 {profile.house_score}")
            p_card_kb = (
                info_card(profile.planet_name)
                .action_row(_profile_action_row(profile.role_id))
                .action_row(_profile_extra_row(is_group=is_group_envelope(params.envelope)))
                .build()
                .build_keyboard()
            )
            p_foot = f"星布喵小助手 · 实时同步自米游社 · {now_cst_hm()}"
            await reply_png_or_card(
                client,
                params.envelope,
                png,
                f"planet-{role_id}.png",
                fallback,
                prefer_markdown=True,
                md_alt=f"{profile.nickname}的星球名片",
                md_headline=f"{profile.nickname} · {profile.planet_name}",
                md_badges=p_badges[:3],
                md_footnote=p_foot,
                md_keyboard=p_card_kb,
            )
    except Exception as exc:
        return await handle_mys_command_error(
            client,
            params.envelope,
            exc,
            command="/友邻" if focus_npcs else "/名片",
            action_name=action_name,
            stage="profile_fetch",
            error_handler=error_handler,
        )
    return DispatchOutcome.handled()


# ---- 6. /便笺 ----


def build_note_card(note: PlanetNote, *, is_group: bool = False) -> CardSpec:
    title = f"{note.nickname}的实时便笺" if note.nickname else "星布谷地实时便笺"
    builder = info_card(title, eyebrow="星布谷地 · 实时便笺", badge="实时同步")
    if note.role_id:
        builder.code_field("角色编号", note.role_id)
    for k, v in note.items[:8]:
        builder.field(k, v)
    if note.highlights:
        builder.body("\n".join(f"- {ln}" for ln in note.highlights))
    elif not note.items:
        builder.summary_quote("米游社当前未返回可展示的便笺指标，请稍后刷新。")
    builder.action_row(_note_action_row(is_group=is_group))
    builder.footnote("数据聚合自星布谷地实况、格连商店与每日签到")
    return builder.build()


async def handle_note_command(
    client: HostClient,
    params: EventDispatchParams,
    mys: MysClient,
    crypto_box: CookieCryptoBox,
    *,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    cookie, _, meta = await resolve_query_cookie(
        client, crypto_box, params.envelope.actor_openid, allow_service_fallback=False
    )
    if not cookie:
        return await reply_bind_guide_or_ignore(
            client, params.envelope, "实时便笺", personal_only=True
        )

    try:
        resolved = await _resolve_role_identity(mys, cookie, meta, "")
        role_id, server, nickname = resolved if resolved is not None else ("", "", "")
        note = await mys.get_daily_note(
            cookie,
            role_id=role_id or None,
            server=server or None,
            nickname=nickname,
        )
        await client.reply_card(
            params.envelope,
            build_note_card(note, is_group=is_group_envelope(params.envelope)),
        )
    except Exception as exc:
        return await handle_mys_command_error(
            client,
            params.envelope,
            exc,
            command="/便笺",
            action_name="实时便笺",
            stage="note_fetch",
            error_handler=error_handler,
        )
    return DispatchOutcome.handled()
