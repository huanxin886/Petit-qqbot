"""《星布谷地》QQ 机器人 Sidecar 插件主装配与公告订阅/Cron 推送。"""

from __future__ import annotations

import contextlib
import logging
import os
from pathlib import Path
from typing import Any

import httpx
from hx_qqbot_sdk import (
    CardButton,
    CardSpec,
    CommandSubroute,
    CronTriggerParams,
    DispatchOutcome,
    EventDispatchParams,
    HostClient,
    MessageTarget,
    PluginApp,
    RpcError,
    info_card,
    neutral_card,
    success_card,
    warning_card,
)

from .crypto_box import CookieCryptoBox
from .handlers_account import MysAccountHandler
from .handlers_info import (
    handle_codes_command,
    handle_market_command,
    handle_news_command,
    handle_note_command,
    handle_profile_command,
    handle_wiki_command,
)
from .mys_client import MysClient
from .mys_models import MysApiError, NewsItem

logger = logging.getLogger("petit_planet")

KV_SUBS_KEY = "news_subs:targets"
KV_NEWS_SEEN_KEY = "news_seen_ids"
_NEWS_BADGE_MAP = {1: "官方公告", 2: "最新活动"}


def _default_data_dir() -> Path:
    raw = os.environ.get("BOT_PLUGIN_DATA_DIR", "").strip()
    return Path(raw) if raw else Path.cwd() / ".petit_data"


def _build_news_push_card(item: NewsItem) -> CardSpec:
    badge = _NEWS_BADGE_MAP.get(item.news_type, "官方动态")
    builder = info_card(item.subject, eyebrow="星布谷地 · 订阅推送", badge=badge)
    if item.summary:
        builder.summary_quote(item.summary)
    if item.created_at:
        builder.field("发布时间", item.created_at)
    builder.code_field("查看全文", f"/公告 {item.post_id}")
    builder.footnote("管理员可发送 /星布订阅 关闭 退订本群推送")
    builder.action_row(
        [
            CardButton.command("push_notice", "官方公告", "/公告").with_enter(True).outline(),
            CardButton.command("push_event", "最新活动", "/活动").with_enter(True).outline(),
            CardButton.command("push_codes", "查看兑换码", "/兑换码").with_enter(True).primary(),
        ]
    )
    return builder.build()


def build_app(
    *,
    mys_client: MysClient | None = None,
    crypto_box: CookieCryptoBox | None = None,
    qr_poll_interval: float = 3.0,
    qr_timeout_seconds: float = 150.0,
    max_concurrent_qr: int = 32,
) -> PluginApp:
    """构造并装配《星布谷地》插件 `PluginApp`（支持注入 mock 客户端与轮询参数）。"""
    # 严禁 httpx/httpcore 在 INFO 级别打印含 stoken 查询参数的完整请求 URL
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    mys = mys_client or MysClient()
    box_holder: list[CookieCryptoBox] = [crypto_box] if crypto_box is not None else []

    def _get_box(client: HostClient) -> CookieCryptoBox:
        if not box_holder:
            data_dir = getattr(client, "data_dir", None) or _default_data_dir()
            box_holder.append(CookieCryptoBox.from_env_or_dir(Path(data_dir)))
        return box_holder[0]

    app = PluginApp(plugin_version="0.1.0")
    account = MysAccountHandler(
        mys,
        _get_box,
        error_handler=app.error_handler,
        qr_poll_interval=qr_poll_interval,
        qr_timeout_seconds=qr_timeout_seconds,
        max_concurrent_qr=max_concurrent_qr,
    )

    @app.command(
        "/图鉴",
        aliases=["/星布图鉴", "/百科"],
        description="繁星档案馆图鉴（官方内测中暂未开放）",
        usage="/图鉴",
        category="星布谷地",
        admin_only=False,
        min_level="user",
    )
    async def cmd_wiki(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_wiki_command(client, params, mys, error_handler=app.error_handler)

    @app.command(
        "/公告",
        aliases=["/星布公告", "/活动", "/资讯"],
        description="查看星布谷地最新公告、活动、资讯或帖子全文",
        usage="/公告 [公告|活动|资讯|<帖子ID>]",
        category="星布谷地",
        admin_only=False,
        min_level="user",
        subcommands=[
            CommandSubroute(name="公告", description="查看最新官方公告", min_level="user"),
            CommandSubroute(name="活动", description="查看最新活动预告", min_level="user"),
            CommandSubroute(name="资讯", description="查看最新官方资讯", min_level="user"),
        ],
    )
    async def cmd_news(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_news_command(client, params, mys, error_handler=app.error_handler)

    @app.command(
        "/兑换码",
        aliases=["/礼包码", "/星布兑换码"],
        description="查询当前生效中的星布谷地兑换码与奖励",
        usage="/兑换码",
        category="星布谷地",
        admin_only=False,
        min_level="user",
    )
    async def cmd_codes(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_codes_command(client, params, mys, error_handler=app.error_handler)

    @app.command(
        "/市集",
        aliases=["/商人", "/菜市", "/商店", "/星布市集"],
        description="查看自家格连商店收购价与全服好星友市集高价行情",
        usage="/市集 [作物名]",
        category="星布谷地",
        admin_only=False,
        min_level="user",
    )
    async def cmd_market(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_market_command(
            client, params, mys, _get_box(client), error_handler=app.error_handler
        )

    @app.command(
        "/名片",
        aliases=["/星布名片", "/玩家", "/友邻"],
        description="生成星球名片 2x 磨砂卡或查看已结识星屿友邻",
        usage="/名片 [游戏UID]",
        category="星布谷地",
        admin_only=False,
        min_level="user",
    )
    async def cmd_profile(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_profile_command(
            client, params, mys, _get_box(client), error_handler=app.error_handler
        )

    @app.command(
        "/便笺",
        aliases=["/便签", "/星布便笺", "/星布便签", "/体力"],
        description="查看星布谷地实况、格连商店刷新倒计时与每日签到进度",
        usage="/便笺",
        category="星布谷地",
        admin_only=False,
        min_level="user",
    )
    async def cmd_note(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await handle_note_command(
            client, params, mys, _get_box(client), error_handler=app.error_handler
        )

    @app.command(
        "/米游社",
        aliases=["/米友社", "/星布登录", "/星布绑定"],
        description="打开米游社登录与账号菜单（扫码登录、状态、签到与解绑）",
        usage="/米游社 [扫码|绑定|状态|解绑|签到]",
        category="星布谷地",
        admin_only=False,
        min_level="user",
        subcommands=[
            CommandSubroute(
                name="扫码", description="生成官方扫码登录会话（推荐）", min_level="user"
            ),
            CommandSubroute(
                name="绑定",
                description="仅限私聊加密绑定（/米游社 绑定 <Cookie>）",
                min_level="user",
            ),
            CommandSubroute(
                name="状态", description="查看当前脱敏绑定与签到状态", min_level="user"
            ),
            CommandSubroute(name="解绑", description="删除本账号的加密凭据", min_level="user"),
            CommandSubroute(name="签到", description="执行星布谷地每日福利签到", min_level="user"),
        ],
    )
    async def cmd_mys(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await account.handle(client, params)

    @app.command(
        "/星布订阅",
        description="开启、关闭或查看当前群/频道的星布谷地公告与活动推送",
        usage="/星布订阅 <开启|关闭|状态>",
        category="系统运维与调试",
        admin_only=True,
        min_level="admin",
        subcommands=[
            CommandSubroute(
                name="开启", description="在本群/频道开启新公告与活动自动推送", min_level="admin"
            ),
            CommandSubroute(
                name="关闭", description="取消本群/频道的公告与活动推送", min_level="admin"
            ),
            CommandSubroute(name="状态", description="查看当前订阅状态与订阅数", min_level="admin"),
        ],
    )
    async def cmd_subscribe(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        if not params.envelope.has_level("admin"):
            card = (
                warning_card("权限不足", eyebrow="星布谷地 · 公告订阅", badge="仅限管理员")
                .summary_quote("仅机器人管理员可管理本群或频道的星布谷地公告推送订阅。")
                .build()
            )
            await client.reply_card(params.envelope, card)
            return DispatchOutcome.handled()

        target = params.envelope.source_target
        if target is None:
            card = warning_card(
                "缺少发信目标", eyebrow="星布谷地 · 公告订阅", badge="无效上下文"
            ).build()
            await client.reply_card(params.envelope, card)
            return DispatchOutcome.handled()

        sub = (params.command_args or "").strip() or "状态"
        kv_res = await client.kv_get(KV_SUBS_KEY)
        subs: dict[str, Any] = (
            dict(kv_res.value) if kv_res.found and isinstance(kv_res.value, dict) else {}
        )
        tkey = target.target_key()

        if sub == "开启":
            subs[tkey] = {"bot_id": params.envelope.bot_id, "target": target.to_dict()}
            await client.kv_set(KV_SUBS_KEY, subs)
            card = (
                success_card(
                    "已开启星布谷地公告推送", eyebrow="星布谷地 · 公告订阅", badge="已开启"
                )
                .summary_quote("后续每 15 分钟巡检最新公告与活动，有新内容时第一时间推送。")
                .code_field("当前目标", tkey)
                .build()
            )
        elif sub == "关闭":
            existed = subs.pop(tkey, None) is not None
            await client.kv_set(KV_SUBS_KEY, subs)
            card = (
                success_card("已关闭本会话公告推送", eyebrow="星布谷地 · 公告订阅", badge="已关闭")
                if existed
                else neutral_card(
                    "本会话尚未开启订阅", eyebrow="星布谷地 · 公告订阅", badge="未订阅"
                )
            ).build()
        else:
            is_on = tkey in subs
            card = (
                info_card(
                    "星布谷地公告订阅状态",
                    eyebrow="星布谷地 · 公告订阅",
                    badge="已开启" if is_on else "未开启",
                )
                .field("本会话状态", "已订阅" if is_on else "未订阅")
                .field("全局订阅数", f"{len(subs)} 个会话")
                .code_field("切换指令", "/星布订阅 开启 或 关闭")
                .build()
            )
        await client.reply_card(params.envelope, card)
        return DispatchOutcome.handled()

    @app.cron(
        "petit_news_poll",
        "*/15 * * * *",
        description="每 15 分钟检查星布谷地新公告与活动并增量推送",
    )
    async def cron_news_poll(client: HostClient, _params: CronTriggerParams) -> None:
        fresh_items: list[NewsItem] = []
        for ntype in (1, 2):
            with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
                fresh_items.extend(await mys.get_news(ntype, page_size=5))
        if not fresh_items:
            return

        seen_res = await client.kv_get(KV_NEWS_SEEN_KEY)
        if not seen_res.found or not isinstance(seen_res.value, list):
            baseline = list(dict.fromkeys(it.post_id for it in fresh_items))[:100]
            await client.kv_set(KV_NEWS_SEEN_KEY, baseline)
            return

        seen_set = {str(x) for x in seen_res.value}
        new_items = [it for it in fresh_items if it.post_id not in seen_set]
        if not new_items:
            return

        updated_seen = list(dict.fromkeys([*(it.post_id for it in new_items), *seen_res.value]))[
            :100
        ]
        await client.kv_set(KV_NEWS_SEEN_KEY, updated_seen)

        subs_res = await client.kv_get(KV_SUBS_KEY)
        subs = subs_res.value if subs_res.found and isinstance(subs_res.value, dict) else {}
        for item in new_items:
            card = _build_news_push_card(item)
            for entry in subs.values():
                if not isinstance(entry, dict) or not isinstance(entry.get("target"), dict):
                    continue
                with contextlib.suppress(RpcError, ValueError, Exception):
                    target = MessageTarget.from_dict(entry["target"])
                    await client.send_proactive_card(
                        str(entry.get("bot_id") or ""),
                        target,
                        card,
                        enqueue_on_quota_exceeded=True,
                        idempotency_key=f"petit-news:{item.post_id}:{target.target_key()}",
                    )

    return app


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    # `PluginApp.run()` 为 async 协程；同步进程入口必须调用 `run_forever()`
    build_app().run_forever()
