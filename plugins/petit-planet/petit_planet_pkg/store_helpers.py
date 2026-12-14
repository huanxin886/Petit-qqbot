"""《星布谷地》加密凭据 KV 读写、多源查询鉴权、PNG 优先回复与通用错误卡片。"""

from __future__ import annotations

import logging
import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import httpx
from hx_qqbot_sdk import (
    CardButton,
    CardImage,
    CardSpec,
    DispatchOutcome,
    ErrorHandler,
    EventEnvelope,
    FileType,
    HostClient,
    MediaUploadError,
    RpcError,
    danger_card,
    escape_qq_markdown,
    info_card,
    neutral_card,
    redact_error_text,
    success_card,
    warning_card,
)

from .crypto_box import CookieCryptoBox, CryptoError, mask_cookie_summary, mask_id
from .mys_models import MysApiError, SigninResult
from .mys_public import has_valid_auth_token

logger = logging.getLogger("petit_planet")

KV_USER_COOKIE_PREFIX = "user_cookie:"
KV_USER_COOKIE_INDEX_KEY = "user_cookie_index"
_COOKIE_INDEX_MAX_ITEMS = 200
_SHARED_COOKIE_MAX_PAGES = 10
_SHARED_COOKIE_PAGE_SIZE = 50
_SHARED_COOKIE_MAX_CANDIDATES = 16


@dataclass(frozen=True, slots=True)
class QueryCookieCandidate:
    """可用于指定 UID 名片查询的凭据候选项（不含复用账号身份信息，cookie 禁止 repr）。"""

    cookie: str = field(repr=False)
    source: str
    region: str = ""


def cmd_btn(
    btn_id: str, label: str, command: str, *, enter: bool = True, style: str = "secondary"
) -> CardButton:
    """构造统一风格的指令按钮（供账号菜单、引导卡与状态卡复用）。"""
    btn = CardButton.command(btn_id, label, command).with_enter(enter)
    return {
        "primary": btn.primary,
        "outline": btn.outline,
        "danger": btn.danger,
    }.get(style, btn.secondary)()


def redact_sensitive_text(text: str, *, max_len: int = 180) -> str:
    """脱敏可能包含 Cookie/Token/JSON 凭据字段的单行文案，防止回显至群聊或日志。"""
    cleaned = redact_error_text(text or "", max_len=max_len)
    return " ".join(part.strip() for part in cleaned.splitlines() if part.strip())


def is_private_envelope(envelope: EventEnvelope) -> bool:
    """判断事件是否来自 1:1 私聊场景（`c2c` 好友单聊或 `direct_message` 频道私信）。"""
    return envelope.source_target is not None and envelope.source_target.kind in (
        "c2c",
        "direct_message",
    )


def is_group_envelope(envelope: EventEnvelope) -> bool:
    """判断事件是否来自 QQ 群聊场景（`group`）。"""
    return envelope.source_target is not None and envelope.source_target.kind == "group"


_TZ_CST = timezone(timedelta(hours=8))


def now_utc_text() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def now_cst_hm() -> str:
    """返回北京时间 `HH:MM +08:00` 紧凑时间戳，供卡片底栏角标使用。"""
    return datetime.now(_TZ_CST).strftime("%H:%M +08:00")


def _decrypt_cookie_record(
    crypto_box: CookieCryptoBox, openid: str, raw_value: Any
) -> tuple[str | None, dict[str, Any]]:
    if not isinstance(raw_value, dict):
        return None, {"corrupted": True}
    sealed = raw_value.get("sealed")
    if not isinstance(sealed, str):
        return None, {"corrupted": True}
    try:
        plain = crypto_box.decrypt(sealed, aad=openid)
    except CryptoError:
        return None, {"corrupted": True}
    return plain, {k: v for k, v in raw_value.items() if k != "sealed"}


async def _load_cookie_index(client: HostClient) -> list[str]:
    try:
        res = await client.kv_get(KV_USER_COOKIE_INDEX_KEY)
    except Exception as exc:
        logger.warning("读取本地账号索引失败: %s", type(exc).__name__)
        return []
    if not res.found or not isinstance(res.value, list):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in res.value:
        if isinstance(item, str) and item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= _COOKIE_INDEX_MAX_ITEMS:
                break
    return out


async def _write_cookie_index(client: HostClient, openids: list[str]) -> None:
    try:
        await client.kv_set(KV_USER_COOKIE_INDEX_KEY, openids[:_COOKIE_INDEX_MAX_ITEMS])
    except Exception as exc:
        logger.warning("写入本地账号索引失败: %s", type(exc).__name__)


async def _mutate_cookie_index(client: HostClient, openid: str, *, remove: bool = False) -> None:
    if not openid:
        return
    current = await _load_cookie_index(client)
    updated = [oid for oid in current if oid != openid]
    if not remove:
        updated.insert(0, openid)
    updated = updated[:_COOKIE_INDEX_MAX_ITEMS]
    if updated != current:
        await _write_cookie_index(client, updated)


async def load_user_cookie(
    client: HostClient,
    crypto_box: CookieCryptoBox,
    openid: str | None,
) -> tuple[str | None, dict[str, Any]]:
    """从宿主 KV 读取并解密用户个人米游社凭据（绝不向外暴露明文）。"""
    if not openid:
        return None, {}
    res = await client.kv_get(f"{KV_USER_COOKIE_PREFIX}{openid}")
    if not res.found:
        return None, {}
    return _decrypt_cookie_record(crypto_box, openid, res.value)


async def save_user_cookie(
    client: HostClient,
    crypto_box: CookieCryptoBox,
    openid: str,
    cookie: str,
    *,
    uid: str = "",
    role_id: str = "",
    region: str = "",
    nickname: str = "",
) -> dict[str, Any]:
    """加密用户 Cookie 并仅以密文 + 脱敏摘要落盘至宿主 KV（空认证令牌一律拒绝）。"""
    if not has_valid_auth_token(cookie):
        raise MysApiError(-100, "凭据缺少有效认证令牌")
    sealed = crypto_box.encrypt(cookie, aad=openid)
    record: dict[str, Any] = {
        "sealed": sealed,
        "uid_masked": mask_id(uid) if uid else "",
        "role_id": role_id,
        "region": region,
        "nickname": nickname,
        "summary": mask_cookie_summary(cookie),
        "updated_at": now_utc_text(),
    }
    await client.kv_set(f"{KV_USER_COOKIE_PREFIX}{openid}", record)
    await _mutate_cookie_index(client, openid, remove=False)
    return {k: v for k, v in record.items() if k != "sealed"}


async def delete_user_cookie(client: HostClient, openid: str) -> bool:
    """删除用户加密凭据并同步从全局索引移除。"""
    deleted = await client.kv_delete(f"{KV_USER_COOKIE_PREFIX}{openid}")
    await _mutate_cookie_index(client, openid, remove=True)
    return deleted


async def resolve_query_cookie(
    client: HostClient,
    crypto_box: CookieCryptoBox,
    openid: str | None,
    *,
    allow_service_fallback: bool,
) -> tuple[str | None, str, dict[str, Any]]:
    """双轨鉴权解析：优先用户加密 Cookie，必要时回退环境变量公用服务 Cookie。"""
    user_cookie, meta = await load_user_cookie(client, crypto_box, openid)
    if user_cookie:
        return user_cookie, "user", meta
    if allow_service_fallback:
        svc = os.environ.get("PETIT_MYS_SERVICE_COOKIE", "").strip()
        if svc:
            return svc, "service", meta
    return None, "none", meta


async def _list_shared_cookie_candidates(
    client: HostClient,
    crypto_box: CookieCryptoBox,
    *,
    exclude_openid: str | None,
    limit: int = _SHARED_COOKIE_MAX_CANDIDATES,
) -> list[QueryCookieCandidate]:
    """收集本地其他已登录账号的可用凭据，优先经 `kv_list` 扫描并兼容历史无索引数据。"""
    existing_index = await _load_cookie_index(client)
    index_rank = {oid: idx for idx, oid in enumerate(existing_index)}
    kv_list_fn = getattr(client, "kv_list", None)
    listed_ok, fully_scanned = False, False
    valid_records: list[tuple[str, str, str, str]] = []

    if callable(kv_list_fn):
        cursor: str | None = None
        seen_keys: set[str] = set()
        try:
            for _ in range(_SHARED_COOKIE_MAX_PAGES):
                page = await kv_list_fn(
                    prefix=KV_USER_COOKIE_PREFIX, limit=_SHARED_COOKIE_PAGE_SIZE, cursor=cursor
                )
                for entry in page.entries:
                    key = str(getattr(entry, "key", "") or "")
                    if not key.startswith(KV_USER_COOKIE_PREFIX) or key in seen_keys:
                        continue
                    seen_keys.add(key)
                    oid = key[len(KV_USER_COOKIE_PREFIX) :]
                    if not oid:
                        continue
                    plain, meta = _decrypt_cookie_record(
                        crypto_box, oid, getattr(entry, "value", None)
                    )
                    if plain and has_valid_auth_token(plain):
                        valid_records.append(
                            (
                                str(meta.get("updated_at") or ""),
                                oid,
                                plain,
                                str(meta.get("region") or "").strip(),
                            )
                        )
                next_cursor = getattr(page, "next_cursor", None)
                if not next_cursor or next_cursor == cursor:
                    fully_scanned = True
                    break
                cursor = next_cursor
            listed_ok = True
        except Exception as exc:
            logger.warning("列举本地绑定账号失败，降级读取全局索引: %s", type(exc).__name__)
            valid_records.clear()

    if listed_ok:
        # 最新更新的账号优先；同分钟内按索引顺位优先，降低撞上旧过期凭据的概率
        valid_records.sort(
            key=lambda item: (item[0], -index_rank.get(item[1], len(existing_index) + 1)),
            reverse=True,
        )
        synced = [oid for _, oid, _, _ in valid_records]
        if not fully_scanned:
            synced_set = set(synced)
            synced.extend(oid for oid in existing_index if oid not in synced_set)
        synced = synced[:_COOKIE_INDEX_MAX_ITEMS]
        if synced != existing_index:
            await _write_cookie_index(client, synced)
    else:
        for oid in existing_index:
            if not oid or oid == exclude_openid:
                continue
            try:
                plain, meta = await load_user_cookie(client, crypto_box, oid)
            except Exception as exc:
                logger.warning("读取索引账号凭据失败，已跳过: %s", type(exc).__name__)
                continue
            if plain and has_valid_auth_token(plain):
                valid_records.append(
                    (
                        str(meta.get("updated_at") or ""),
                        oid,
                        plain,
                        str(meta.get("region") or "").strip(),
                    )
                )
                if len(valid_records) >= limit:
                    break

    out: list[QueryCookieCandidate] = []
    for _, oid, plain, region in valid_records:
        if oid == exclude_openid:
            continue
        out.append(QueryCookieCandidate(cookie=plain, source="shared", region=region))
        if len(out) >= limit:
            break
    return out


async def resolve_profile_query_cookies(
    client: HostClient,
    crypto_box: CookieCryptoBox,
    openid: str | None,
    *,
    allow_shared_fallback: bool,
    max_candidates: int = _SHARED_COOKIE_MAX_CANDIDATES,
) -> list[QueryCookieCandidate]:
    """按「本人 > 服务账号 > 本地其他已登录账号」生成去重凭据候选列表。"""
    candidates: list[QueryCookieCandidate] = []
    seen_cookies: set[str] = set()

    def _add(cand: QueryCookieCandidate) -> None:
        if cand.cookie and cand.cookie not in seen_cookies and len(candidates) < max_candidates:
            seen_cookies.add(cand.cookie)
            candidates.append(cand)

    user_cookie, meta = await load_user_cookie(client, crypto_box, openid)
    if user_cookie:
        _add(
            QueryCookieCandidate(
                cookie=user_cookie,
                source="user",
                region=str(meta.get("region") or "").strip(),
            )
        )
    if not allow_shared_fallback:
        return candidates

    svc = os.environ.get("PETIT_MYS_SERVICE_COOKIE", "").strip()
    if svc:
        _add(QueryCookieCandidate(cookie=svc, source="service"))

    remaining = max_candidates - len(candidates)
    if remaining > 0:
        shared = await _list_shared_cookie_candidates(
            client, crypto_box, exclude_openid=openid, limit=remaining + len(seen_cookies)
        )
        for cand in shared:
            _add(cand)
    return candidates


def _read_png_dimensions(png_bytes: bytes) -> tuple[int | None, int | None]:
    """零解码读取 PNG IHDR 像素尺寸，供 QQ Markdown `![alt #Wpx #Hpx](url)` 锁定比例。"""
    if (
        len(png_bytes) >= 24
        and png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        and png_bytes[12:16] == b"IHDR"
    ):
        w, h = struct.unpack(">II", png_bytes[16:24])
        if 0 < w <= 8192 and 0 < h <= 8192:
            return int(w), int(h)
    return None, None


def _escape_code_pill(text: str) -> str:
    return text.replace("`", "'").replace("\r", " ").replace("\n", " ").strip()


def _build_image_markdown_body(
    image_url: str,
    *,
    alt: str,
    width_px: int | None,
    height_px: int | None,
    headline: str | None = None,
    badges: Sequence[str] = (),
    footnote: str | None = None,
) -> str:
    """组装无顶部赘余标题的图文 Markdown（全宽大图 + 精致分隔底栏 + 胶囊标签 + 柔和角标）。"""
    img_md = CardImage(
        alt=alt or "星布谷地卡片",
        url=image_url,
        width_px=width_px,
        height_px=height_px,
    ).to_qq_markdown()

    footer_lines: list[str] = []
    if headline and headline.strip():
        footer_lines.append(f"> ✦ **{escape_qq_markdown(headline.strip())}**")
    pills = [f"`{clean}`" for b in badges if (clean := _escape_code_pill(b))]
    if pills:
        footer_lines.append("> " + "  ".join(pills))

    if footnote and footnote.strip():
        for ln in footnote.strip().splitlines():
            clean_ln = ln.strip()
            if clean_ln:
                footer_lines.append(f"> {escape_qq_markdown(clean_ln)}")

    if not footer_lines:
        return img_md
    return f"{img_md}\n\n***\n" + "\n".join(footer_lines)


async def reply_png_or_card(
    client: HostClient,
    envelope: EventEnvelope,
    png_bytes: bytes | None,
    filename: str,
    fallback_card: CardSpec,
    *,
    caption: str | None = None,
    prefer_markdown: bool = False,
    md_alt: str = "星布谷地卡片",
    md_headline: str | None = None,
    md_badges: Sequence[str] = (),
    md_footnote: str | None = None,
    md_keyboard: dict[str, Any] | None = None,
    public_url_ttl: int = 86400,
) -> None:
    """上传 2x PNG 并优先按模式回传：

    - `prefer_markdown=True`：签发公网签名图片 URL，以原生 Markdown 嵌图 + 精致底栏 + 按钮发送
      （群聊无自动艾特、不耗主动配额）；签名或发送失败自动降级直传 `reply_media` → 文字卡片。
    - `prefer_markdown=False`（如登录二维码）：仅走 QQ 富媒体私密上传 `reply_media`，
      绝不签发公网链接。
    """
    if png_bytes:
        reg = None
        try:
            reg = await client.upload_media_bytes(
                FileType.IMAGE, filename, "image/png", png_bytes
            )
        except (RpcError, MediaUploadError, httpx.HTTPError) as exc:
            logger.warning("PNG 卡片上传失败，自动降级为文字卡片: %s", type(exc).__name__)

        if reg is not None:
            if prefer_markdown:
                try:
                    pub = await client.media_public_url(reg.media_id, ttl_seconds=public_url_ttl)
                    w_px, h_px = _read_png_dimensions(png_bytes)
                    md_content = _build_image_markdown_body(
                        pub.url,
                        alt=md_alt,
                        width_px=w_px,
                        height_px=h_px,
                        headline=md_headline,
                        badges=md_badges,
                        footnote=md_footnote,
                    )
                    kb = md_keyboard if md_keyboard is not None else fallback_card.build_keyboard()
                    await client.reply_raw_markdown(envelope, md_content, keyboard=kb)
                    return
                except (
                    RpcError,
                    MediaUploadError,
                    httpx.HTTPError,
                    AttributeError,
                    ValueError,
                ) as exc:
                    logger.warning(
                        "Markdown 嵌图发送失败，回退为富媒体直传: %s", type(exc).__name__
                    )
            try:
                await client.reply_media(envelope, reg.media_id, caption=caption)
                return
            except (RpcError, MediaUploadError, httpx.HTTPError) as exc:
                logger.warning("PNG 卡片直传失败，自动降级为文字卡片: %s", type(exc).__name__)
    await client.reply_card(envelope, fallback_card)


def build_bind_guide_card(feature_name: str, *, personal_only: bool = False) -> CardSpec:
    desc = (
        f"查询「{feature_name}」需要使用您个人绑定的米游社凭据。"
        if personal_only
        else f"尚未检测到可用的米游社凭据，无法查询「{feature_name}」。"
    )
    return (
        info_card(
            f"请先绑定米游社账号以使用{feature_name}",
            eyebrow="星布谷地 · 账号引导",
            badge="未绑定",
        )
        .summary_quote(desc)
        .code_field("推荐方式", "/米游社 扫码")
        .code_field("私聊绑定", "/米游社 绑定 <Cookie>")
        .action_row(
            [
                CardButton.command("guide_qr", "一键扫码登录", "/米游社 扫码")
                .with_enter(True)
                .primary(),
                CardButton.command("guide_menu", "米游社菜单", "/米游社")
                .with_enter(True)
                .outline(),
                CardButton.command("guide_wiki", "繁星图鉴", "/图鉴")
                .with_enter(True)
                .secondary(),
            ]
        )
        .footnote("个人凭据经认证加密保存 · 严禁在群聊直接发送 Cookie")
        .build()
    )


async def reply_bind_guide_or_ignore(
    client: HostClient,
    envelope: EventEnvelope,
    feature_name: str,
    *,
    personal_only: bool = False,
) -> DispatchOutcome:
    """群聊内静默忽略未绑定/账号引导卡片；私聊与频道仍发送完整引导卡片。"""
    if is_group_envelope(envelope):
        return DispatchOutcome.ignored()
    await client.reply_card(
        envelope, build_bind_guide_card(feature_name, personal_only=personal_only)
    )
    return DispatchOutcome.handled()


def build_mys_error_card(
    action: str, exc: MysApiError, *, is_admin: bool = False, is_private: bool = False
) -> CardSpec:
    show_code = is_admin and is_private
    if exc.is_auth_expired:
        builder = (
            warning_card(
                f"{action}失败：米游社登录态已失效",
                eyebrow="星布谷地 · 凭据过期",
                badge="需重新登录",
            )
            .summary_quote("当前绑定的米游社凭据已过期或失效，请重新扫码更新绑定。")
            .code_field("重新绑定", "/米游社 扫码")
        )
        if show_code:
            builder.code_field("错误码", str(exc.retcode))
        return builder.action_row(
            [
                cmd_btn("err_rebind_qr", "重新扫码登录", "/米游社 扫码", style="primary"),
                cmd_btn("err_menu", "米游社菜单", "/米游社", style="outline"),
                cmd_btn("err_unbind", "解除绑定", "/米游社 解绑", style="danger"),
            ]
        ).build()
    if exc.is_permission_denied:
        builder = warning_card(
            f"{action}未开启数据权限",
            eyebrow="星布谷地 · 权限提示",
            badge="未公开",
        ).summary_quote(
            "米游社返回数据未公开或实时便笺权限未开启，请打开米游社 App -> 我的 -> "
            "我的角色 -> 隐私设置，开启《星布谷地》信息与便笺展示后再试。"
        )
        if show_code:
            builder.code_field("错误码", str(exc.retcode))
        return builder.build()
    # 通用上游异常不回显原始响应文本，仅私聊管理员可见内部错误码
    builder = danger_card(
        f"{action}查询失败", eyebrow="星布谷地 · 接口异常", badge="失败"
    ).summary_quote("米游社接口暂时返回异常，请稍后重试。")
    if show_code:
        builder.code_field("错误码", str(exc.retcode))
    return builder.build()


def build_qr_success_card(uid: str, role_nickname: str) -> CardSpec:
    """构造扫码登录成功后的中文确认卡片。"""
    return (
        success_card("米游社扫码绑定成功", eyebrow="星布谷地 · 米游社账号", badge="已绑定")
        .code_field("通行证号", mask_id(uid) if uid else "已绑定")
        .field("星布谷地角色", role_nickname or "暂未建角")
        .code_field("立即体验", "/名片 或 /便笺")
        .action_row(
            [
                CardButton.command("qr_ok_sign", "每日签到", "/米游社 签到")
                .with_enter(True)
                .primary(),
                CardButton.command("qr_ok_profile", "星球名片", "/名片")
                .with_enter(True)
                .outline(),
                CardButton.command("qr_ok_note", "实时便笺", "/便笺")
                .with_enter(True)
                .secondary(),
            ]
        )
        .footnote("凭据已加密保存 · 随时可发送 /米游社 解绑 删除")
        .build()
    )


def build_qr_expired_card() -> CardSpec:
    """构造二维码过期/超时后的提示卡片。"""
    return (
        warning_card("登录二维码已过期", eyebrow="星布谷地 · 扫码登录", badge="已过期")
        .summary_quote("本次扫码会话已超时失效，请点击下方按钮重新获取二维码。")
        .action_row(
            [
                CardButton.command("qr_exp_retry", "重新扫码登录", "/米游社 扫码")
                .with_enter(True)
                .primary(),
                CardButton.command("qr_exp_menu", "米游社菜单", "/米游社")
                .with_enter(True)
                .outline(),
            ]
        )
        .build()
    )


def build_qr_failed_card(*, retcode: int | None = None) -> CardSpec:
    """构造扫码确认后换票/落盘失败的安全提示卡片（绝不回显凭据原文）。"""
    builder = danger_card(
        "米游社扫码绑定未完成", eyebrow="星布谷地 · 扫码登录", badge="绑定失败"
    ).summary_quote("已收到扫码确认，但换取或保存账号凭据时遇到异常，请点击下方按钮重试。")
    if retcode is not None:
        builder.code_field("错误码", str(retcode))
    return (
        builder.action_row(
            [
                cmd_btn("qr_fail_retry", "重新扫码登录", "/米游社 扫码", style="primary"),
                cmd_btn("qr_fail_menu", "米游社菜单", "/米游社", style="outline"),
            ]
        )
        .footnote("若反复失败，也可在私聊窗口使用 /米游社 绑定 <Cookie>")
        .build()
    )


def build_qr_private_only_card() -> CardSpec:
    """群聊/频道拦截扫码登录的私聊安全引导卡片。"""
    return (
        warning_card(
            "请与机器人私聊发起扫码登录", eyebrow="星布谷地 · 扫码安全保护", badge="仅限私聊"
        )
        .summary_quote(
            "群聊或频道内发送登录二维码易被他人误扫导致账号错绑。"
            "请点击机器人头像进入好友私聊窗口，再发送 /米游社 扫码。"
        )
        .code_field("私聊指令", "/米游社 扫码")
        .action_row(
            [
                cmd_btn("qr_blk_status", "绑定状态", "/米游社 状态", style="outline"),
                cmd_btn("qr_blk_wiki", "繁星图鉴", "/图鉴"),
            ]
        )
        .build()
    )


def build_qr_text_guide_card(url: str, secs: int) -> CardSpec:
    """无本地二维码绘图组件时的文本扫码链接降级卡片。"""
    return (
        info_card("请使用米游社 App 扫码确认", eyebrow="星布谷地 · 扫码登录", badge="文本降级")
        .summary_quote(
            "当前环境未启用本地二维码绘图组件（可选安装 segno），"
            "请将下方扫码链接转为二维码后用米游社 App 扫描，或私聊执行 /米游社 绑定。"
        )
        .code_field("官方扫码地址", url)
        .field("有效时间", f"约 {secs} 秒")
        .footnote("安全提示：此链接仅限本人使用，切勿转发给他人")
        .build()
    )


def build_bind_blocked_card() -> CardSpec:
    """群聊/频道误发 Cookie 时的紧急撤回安全拦截卡片。"""
    return (
        danger_card(
            "请立即撤回消息！禁止在群聊或频道发送 Cookie",
            eyebrow="星布谷地 · 安全拦截",
            badge="已拦截",
        )
        .summary_quote(
            "Cookie 属于高敏感账号凭据，本机器人已拒绝读取和保存您刚才的消息。"
            "请立刻撤回原消息，并在与机器人私聊时绑定，或直接使用 /米游社 扫码。"
        )
        .code_field("安全替代方案", "/米游社 扫码")
        .action_row(
            [
                cmd_btn("bind_blk_qr", "官方扫码登录", "/米游社 扫码", style="primary"),
                cmd_btn("bind_blk_menu", "米游社菜单", "/米游社", style="outline"),
            ]
        )
        .build()
    )


def build_bind_usage_card() -> CardSpec:
    """私聊手动绑定缺少 Cookie 参数时的用法说明卡片。"""
    return (
        info_card("私聊绑定用法说明", eyebrow="星布谷地 · 米游社账号", badge="用法")
        .summary_quote("请在与机器人的私聊窗口发送完整米游社 Cookie 完成加密绑定。")
        .code_field("命令格式", "/米游社 绑定 <Cookie>")
        .code_field("更安全方式", "/米游社 扫码")
        .action_row(
            [
                cmd_btn("bind_usage_qr", "官方扫码登录", "/米游社 扫码", style="primary"),
                cmd_btn("bind_usage_menu", "米游社菜单", "/米游社", style="outline"),
            ]
        )
        .build()
    )


def build_mys_menu_card(
    *,
    is_c2c: bool,
    is_bound: bool,
    is_corrupted: bool,
    status_error: bool,
    meta: dict[str, Any],
) -> CardSpec:
    """构建 `/米游社`（含 `/米友社` 别名）无参登录与账号管理互动按钮菜单。"""
    if status_error:
        builder = warning_card(
            "米游社登录与账号菜单", eyebrow="星布谷地 · 米游社账号", badge="状态异常"
        ).summary_quote("暂时无法读取本地绑定状态，请稍后重试或联系管理员检查服务。")
    else:
        badge = "已绑定" if is_bound else ("需重绑" if is_corrupted else "未绑定")
        builder = info_card("米游社登录与账号菜单", eyebrow="星布谷地 · 米游社账号", badge=badge)
        if is_bound:
            uid_text = str(meta.get("uid_masked") or meta.get("summary") or "已加密保存")
            role_text = str(meta.get("nickname") or "暂未建角")
            builder.summary_quote(
                "当前已绑定米游社账号，点击下方按钮即可每日签到、查看名片与实时便笺。"
            )
            builder.code_field("通行证号", uid_text)
            builder.field("星布谷地角色", role_text)
        elif is_corrupted:
            builder.summary_quote(
                "本地加密凭据已损坏或密钥已变更，请点击下方按钮重新发起官方扫码登录。"
            )
            builder.code_field("重新扫码", "/米游社 扫码")
        elif is_c2c:
            builder.summary_quote(
                "点击下方按钮即可发起米游社官方扫码登录，凭据采用本地认证加密存储。"
            )
            builder.code_field("官方扫码", "/米游社 扫码")
            builder.code_field("解锁功能", "/名片 · /便笺 · /市集")
        else:
            builder.summary_quote(
                "支持直接在群内发起官方扫码登录（仅限本人扫描，切勿在群内直接发送原始 Cookie）。"
            )
            builder.code_field("群内扫码", "/米游社 扫码")
            builder.code_field("解锁功能", "/名片 · /便笺 · /市集")

    row1 = [
        cmd_btn("mys_qr", "官方扫码登录", "/米游社 扫码", style="primary"),
        cmd_btn("mys_signin", "每日签到", "/米游社 签到", style="outline"),
        cmd_btn("mys_status", "绑定状态", "/米游社 状态"),
    ]
    if is_bound:
        row2 = [
            cmd_btn("mys_profile", "星球名片", "/名片"),
            cmd_btn("mys_note", "实时便笺", "/便笺"),
            cmd_btn("mys_unbind", "解除绑定", "/米游社 解绑", style="danger"),
        ]
    elif is_c2c:
        row2 = [
            cmd_btn("mys_bind", "私聊手动绑定", "/米游社 绑定 ", enter=False),
            cmd_btn("mys_market", "好星友市集", "/市集"),
            cmd_btn("mys_wiki", "繁星图鉴", "/图鉴"),
        ]
    else:
        row2 = [
            cmd_btn("mys_market", "好星友市集", "/市集"),
            cmd_btn("mys_wiki", "繁星图鉴", "/图鉴"),
            cmd_btn("mys_news", "官方公告", "/公告"),
        ]
    return (
        builder.action_row(row1)
        .action_row(row2)
        .footnote("支持 /米游社 与 /米友社 · 群内支持本人扫码，原始 Cookie 仅限私聊")
        .build()
    )


def build_unbind_card(deleted: bool) -> CardSpec:
    """构造解绑成功或尚未绑定的反馈卡片。"""
    builder = (
        success_card("已解除米游社账号绑定", eyebrow="星布谷地 · 米游社账号", badge="已解绑")
        if deleted
        else neutral_card("当前尚未绑定米游社账号", eyebrow="星布谷地 · 米游社账号", badge="未绑定")
    )
    return builder.action_row(
        [
            cmd_btn("unbind_relogin", "重新扫码登录", "/米游社 扫码", style="primary"),
            cmd_btn("unbind_menu", "米游社菜单", "/米游社", style="outline"),
            cmd_btn("unbind_wiki", "繁星图鉴", "/图鉴"),
        ]
    ).build()


def build_bind_success_card(meta: dict[str, Any], nickname: str) -> CardSpec:
    """构造私聊加密绑定成功卡片（绝不回显原始 Cookie）。"""
    return (
        success_card("米游社凭据已加密绑定", eyebrow="星布谷地 · 米游社账号", badge="已绑定")
        .field("凭据摘要", str(meta.get("summary") or "已加密保存"))
        .field("星布谷地角色", nickname or "暂未检索到角色")
        .code_field("查看状态", "/米游社 状态")
        .action_row(
            [
                cmd_btn("bind_ok_sign", "每日签到", "/米游社 签到", style="primary"),
                cmd_btn("bind_ok_status", "绑定状态", "/米游社 状态", style="outline"),
                cmd_btn("bind_ok_profile", "星球名片", "/名片"),
            ]
        )
        .footnote("本地采用认证加密保存 · 严禁外传原始 Cookie")
        .build()
    )


def build_corrupted_cookie_card() -> CardSpec:
    """构造本地加密凭据损坏时的重新绑定提示卡片。"""
    return (
        warning_card("本地加密凭据已损坏", eyebrow="星布谷地 · 米游社账号", badge="需重绑")
        .summary_quote("加密密钥变更或记录损坏，请先解绑后重新 /米游社 扫码。")
        .code_field("重新绑定", "/米游社 扫码")
        .action_row(
            [
                cmd_btn("st_corrupt_qr", "重新扫码登录", "/米游社 扫码", style="primary"),
                cmd_btn("st_corrupt_unbind", "解除绑定", "/米游社 解绑", style="danger"),
            ]
        )
        .build()
    )


def build_account_status_card(meta: dict[str, Any], role_text: str, sign_text: str) -> CardSpec:
    """构造米游社账号绑定状态脱敏展示卡片。"""
    return (
        info_card("米游社账号绑定状态", eyebrow="星布谷地 · 米游社账号", badge="正常")
        .field("凭据摘要", str(meta.get("summary") or "已加密保存"))
        .field("绑定角色", role_text)
        .field("每日签到", sign_text)
        .field("更新时间", str(meta.get("updated_at") or "—"))
        .action_row(
            [
                cmd_btn("st_signin", "每日签到", "/米游社 签到", style="primary"),
                cmd_btn("st_profile", "星球名片", "/名片", style="outline"),
                cmd_btn("st_unbind", "解除绑定", "/米游社 解绑", style="danger"),
            ]
        )
        .footnote("发送 /米游社 签到 或 /米游社 解绑 管理账号")
        .build()
    )


def build_signin_result_card(
    res: SigninResult, *, is_admin: bool = False, is_private: bool = False
) -> CardSpec:
    """构造每日签到结果卡片（风控错误码仅在私聊对管理员展示）。"""
    if res.captcha_required:
        builder = warning_card(
            "需要手动完成安全验证", eyebrow="星布谷地 · 每日签到", badge="触发风控"
        ).summary_quote(res.message)
        if is_admin and is_private:
            builder.code_field("错误码", str(res.retcode))
        return (
            builder.action_row(
                [
                    cmd_btn("sign_retry", "重试签到", "/米游社 签到", style="primary"),
                    cmd_btn("sign_status", "绑定状态", "/米游社 状态", style="outline"),
                    cmd_btn("sign_menu", "米游社菜单", "/米游社"),
                ]
            )
            .footnote("本插件遵守官方安全规范，不自动绕过验证码")
            .build()
        )
    if res.already_signed:
        return (
            info_card("今日已完成签到", eyebrow="星布谷地 · 每日签到", badge="已签到")
            .summary_quote(res.message)
            .action_row(
                [
                    cmd_btn("signed_profile", "星球名片", "/名片", style="primary"),
                    cmd_btn("signed_note", "实时便笺", "/便笺", style="outline"),
                    cmd_btn("signed_status", "绑定状态", "/米游社 状态"),
                ]
            )
            .build()
        )
    builder = success_card(
        "星布谷地每日签到成功", eyebrow="星布谷地 · 每日签到", badge="签到成功"
    ).summary_quote(res.message)
    if res.total_sign_day is not None:
        builder.field("本月累计签到", f"{res.total_sign_day} 天")
    return builder.action_row(
        [
            cmd_btn("sign_ok_profile", "星球名片", "/名片", style="primary"),
            cmd_btn("sign_ok_note", "实时便笺", "/便笺", style="outline"),
            cmd_btn("sign_ok_status", "绑定状态", "/米游社 状态"),
        ]
    ).build()


async def handle_mys_command_error(
    client: HostClient,
    envelope: EventEnvelope,
    exc: Exception,
    *,
    command: str,
    action_name: str,
    stage: str,
    error_handler: ErrorHandler | None = None,
) -> DispatchOutcome:
    """已知业务错误保留友好引导卡；群聊遇登录失效/需重绑静默忽略；其余走 V8 `ErrorHandler`。"""
    if isinstance(exc, MysApiError):
        if exc.is_auth_expired:
            if is_group_envelope(envelope):
                return DispatchOutcome.ignored()
            await client.reply_card(
                envelope,
                build_mys_error_card(
                    action_name,
                    exc,
                    is_admin=envelope.effective_actor_level().is_admin(),
                    is_private=is_private_envelope(envelope),
                ),
            )
            return DispatchOutcome.handled()
        if exc.is_permission_denied:
            await client.reply_card(
                envelope,
                build_mys_error_card(
                    action_name,
                    exc,
                    is_admin=envelope.effective_actor_level().is_admin(),
                    is_private=is_private_envelope(envelope),
                ),
            )
            return DispatchOutcome.handled()
        code = f"MYS_{exc.retcode}"
    else:
        code = f"{stage.upper()}_{type(exc).__name__.upper()}"
    handler = error_handler if error_handler is not None else ErrorHandler()
    await handler.handle_exception(
        client,
        envelope,
        command=command,
        exc=exc,
        error_code=code,
        stage=stage,
        send_card=True,
    )
    return DispatchOutcome.handled()
