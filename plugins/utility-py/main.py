"""`utility-py` Python Sidecar 示范插件入口。

提供以下指令与按钮互动回调：
- `/hitokoto [分类]`：从本地离线一言库随机抽取一言（零外网依赖，附「换一条」回调与快捷分类按钮）
- `/api-status`：探测 `/health` 延迟与状态，使用宿主 KV 对比上次检测结果
- `/card [dark|light] <标题> | <摘要>`：渲染大厂风双主题卡片图，同时演示
  `upload_media_bytes` 直传与 `media_public_url` 签名外链两种发送路径
- 回调 `util:hitokoto`、`util:card_theme:<dark|light>`（均立即调用 `ack_interaction`）
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

# 允许在未执行 `pip install -e ../../sdks/python` 时直接通过源码目录运行本示范插件
_SDK_SRC = Path(__file__).resolve().parents[2] / "sdks" / "python" / "src"
if _SDK_SRC.is_dir() and str(_SDK_SRC) not in sys.path:
    sys.path.insert(0, str(_SDK_SRC))

from hx_qqbot_sdk import (  # noqa: E402
    CardButton,
    CardImage,
    CardSpec,
    CardTone,
    DispatchOutcome,
    EventDispatchParams,
    FileType,
    HostClient,
    InteractionAckCode,
    PluginApp,
    RpcError,
    danger_card,
    info_card,
    success_card,
    warning_card,
)

from api_client import (  # noqa: E402
    DEFAULT_API_BASE_URL,
    HealthProbeResult,
    HitokotoResult,
    check_api_health,
    validate_api_base_url,
)
from card_renderer import (  # noqa: E402
    ThemeName,
    is_pillow_available,
    render_card_png,
)
from hitokoto_store import HitokotoCorpus  # noqa: E402

logger = logging.getLogger("utility_py")

_BEIJING_TZ = timezone(timedelta(hours=8))

KV_API_STATUS_LAST = "api_status:last"
KV_CARD_LAST_PREFIX = "card_last:"
CARD_CACHE_TTL_SECONDS = 3600
MEDIA_URL_TTL_SECONDS = 600


def default_scheduled_theme(now: datetime | None = None) -> ThemeName:
    """按北京时间（UTC+8）轮转默认主题：20:00-07:00 深色，其余时间浅色。"""
    dt = (now or datetime.now(_BEIJING_TZ)).astimezone(_BEIJING_TZ)
    return "dark" if (dt.hour >= 20 or dt.hour < 7) else "light"


def parse_card_command_args(
    raw_args: str, *, now: datetime | None = None
) -> tuple[ThemeName, str, str, str]:
    """解析 `/card [dark|light] [--mode media|url|both] <标题> | <摘要>`。

    未显式指定主题时按北京时间昼夜轮转（20:00-07:00 深色，其余时间浅色）。
    返回 `(theme, title, summary, mode)`。
    """
    text = (raw_args or "").strip()
    theme: ThemeName = default_scheduled_theme(now)
    mode = "both"

    tokens = text.split(maxsplit=1)
    while tokens:
        head = tokens[0].lower()
        rest = tokens[1].strip() if len(tokens) > 1 else ""
        if head in ("dark", "light"):
            theme = head  # type: ignore[assignment]
            text = rest
            tokens = text.split(maxsplit=1)
            continue
        if head in ("--mode=media", "--mode=url", "--mode=both"):
            mode = head.split("=", 1)[1]
            text = rest
            tokens = text.split(maxsplit=1)
            continue
        if head == "--mode" and rest:
            sub = rest.split(maxsplit=1)
            if sub[0].lower() in ("media", "url", "both"):
                mode = sub[0].lower()
                text = sub[1].strip() if len(sub) > 1 else ""
                tokens = text.split(maxsplit=1)
                continue
        break

    if not text:
        return (
            theme,
            "Hx-qqbot Sidecar 卡片示例",
            "用法：/card [dark|light] <标题> | <摘要>",
            mode,
        )

    if "|" in text:
        title_part, summary_part = text.split("|", 1)
        title = title_part.strip() or "状态通知"
        summary = summary_part.strip() or "由 utility-py 本地渲染生成。"
        return theme, title, summary, mode

    return theme, text, "由 utility-py 本地双主题卡片渲染器实时生成。", mode


def build_hitokoto_card(item: HitokotoResult) -> CardSpec:
    """将本地一言结果构造为克制精密风 `CardSpec`（附「换一条」与快捷分类按钮）。"""
    builder = (
        info_card("每日一言", eyebrow="实用工具 · 一言", badge="一言")
        .summary_quote(item.content)
    )
    if item.source:
        builder.field("出处", item.source)
    if item.author:
        builder.field("作者", item.author)
    if item.category:
        builder.code_field("分类", item.category)

    now_cn = datetime.now(_BEIJING_TZ).strftime("%Y-%m-%d %H:%M +08:00")
    builder.footnote(f"{now_cn} · 本地一言库")
    builder.action_row(
        [
            CardButton.callback("hitokoto_next", "换一条", "util:hitokoto")
            .primary()
            .with_plain_hint("/hitokoto"),
            CardButton.command("hitokoto_poetry", "诗词", "/一言 诗词")
            .with_enter(True)
            .outline(),
            CardButton.command("hitokoto_anime", "动漫", "/一言 动漫")
            .with_enter(True)
            .outline(),
        ]
    )
    return builder.try_build()


def build_api_status_card(
    probe: HealthProbeResult,
    base_url: str,
    previous: dict[str, Any] | None,
) -> CardSpec:
    """构造 API 健康探针卡片，并与 KV 中记录的上次探测做延迟/状态对比。"""
    if probe.ok:
        builder = success_card(
            "接口运行正常",
            eyebrow="接口探活",
            badge="在线",
        )
        quote = f"端点返回 HTTP {probe.status_code}，当前往返延迟 {probe.latency_ms} ms。"
    elif probe.status_code is not None:
        builder = warning_card(
            "接口响应异常",
            eyebrow="接口探活",
            badge=f"HTTP {probe.status_code}",
        )
        quote = probe.detail or f"健康检查返回非 2xx 状态码（HTTP {probe.status_code}）。"
    else:
        builder = danger_card(
            "接口不可达",
            eyebrow="接口探活",
            badge="离线",
        )
        quote = probe.detail or "探测请求超时或连接失败。"

    delta_text = "首次探测"
    if isinstance(previous, dict) and isinstance(previous.get("latency_ms"), int | float):
        prev_ms = int(previous["latency_ms"])
        diff = probe.latency_ms - prev_ms
        sign = "+" if diff > 0 else ""
        prev_state = "在线" if previous.get("ok") else "离线"
        delta_text = f"{sign}{diff} ms（上次 {prev_ms} ms · {prev_state}）"

    builder.summary_quote(quote)
    builder.code_field("接口地址", f"{base_url}/health")
    builder.code_field("响应延迟", f"{probe.latency_ms} ms")
    builder.code_field("状态码", str(probe.status_code) if probe.status_code is not None else "无")
    builder.field("趋势对比", delta_text)
    if probe.service:
        builder.field("服务名", probe.service)
    if probe.version:
        builder.code_field("版本", probe.version)

    prev_time = previous.get("checked_at") if isinstance(previous, dict) else None
    foot = f"{probe.checked_at}" + (f" · 上次 {prev_time}" if prev_time else "")
    builder.footnote(foot)
    builder.action_row(
        [CardButton.command("status_retry", "重新探测", "/api-status").secondary().with_enter(True)]
    )
    return builder.try_build()


def _resolve_base_url(explicit: str | None) -> str:
    raw = explicit if explicit is not None else os.environ.get("HX_API_BASE_URL")
    return validate_api_base_url(raw or DEFAULT_API_BASE_URL)


def _render_card_artifact(
    title: str,
    summary: str,
    theme: ThemeName,
) -> tuple[bytes, str, str, str] | None:
    """渲染 2x Retina PNG 卡片字节；若环境缺失 Pillow 则返回 `None`。

    宿主 `MediaService` 白名单与 QQ OpenAPI v2 `file_type=1` 刻意禁止 `image/svg+xml`
    （防 SVG XSS），因此此处绝不回退上传 SVG。
    """
    if not is_pillow_available():
        return None
    now = datetime.now(_BEIJING_TZ).strftime("%Y-%m-%d %H:%M +08:00")
    render_spec = CardSpec(
        tone=CardTone.INFO if theme == "dark" else CardTone.NEUTRAL,
        eyebrow="卡片预览",
        title=title,
        badge="深色" if theme == "dark" else "浅色",
        summary_quote=summary,
        fields=[],
        footnote=now,
    )
    data = render_card_png(render_spec, theme=theme, width=760, scale=2)
    return data, f"card-{theme}.png", "image/png", "PNG 2x 高清"


async def _send_rendered_card(
    client: HostClient,
    params: EventDispatchParams,
    *,
    theme: ThemeName,
    title: str,
    summary: str,
    mode: str = "both",
) -> None:
    env = params.envelope
    artifact = _render_card_artifact(title, summary, theme)
    if artifact is None:
        # 缺失 Pillow 时直接降级为结构化文本/Markdown 卡片，不向宿主上传 SVG
        fallback_card = (
            warning_card(title, eyebrow="磨砂卡片渲染 · 文本降级", badge="缺少图像库")
            .summary_quote(summary)
            .field("状态", "当前运行环境未安装 Pillow，已跳过图片上传")
            .code_field("修复方式", 'pip install "pillow>=10.0"')
            .footnote("为防止 SVG 注入且满足 QQ 图片类型约束，仅允许上传 PNG")
            .try_build()
        )
        await client.reply_card(env, fallback_card)
        return

    data, filename, content_type, fmt_label = artifact
    uploaded = await client.upload_media_bytes(
        file_type=FileType.IMAGE,
        filename=filename,
        content_type=content_type,
        data=data,
    )

    # 缓存最近一次参数供主题切换按钮复用（仅存非敏感展示文本）
    if env.source_target is not None:
        cache_key = f"{KV_CARD_LAST_PREFIX}{env.source_target.target_key()}"
        try:
            await client.kv_set(
                cache_key,
                {"title": title, "summary": summary, "mode": mode},
                ttl_seconds=CARD_CACHE_TTL_SECONDS,
            )
        except RpcError as exc:
            logger.debug("skip caching last card params: %s", exc)

    theme_zh = "深色" if theme == "dark" else "浅色"
    # 路径 1：直接通过 media_id 发送富媒体消息
    if mode in ("media", "both"):
        await client.reply_media(env, uploaded.media_id, caption=f"{title}（{theme_zh}）")

    # 路径 2：签发短期公网 URL 嵌入 CardSpec 图片槽位，附双主题切换按钮
    if mode in ("url", "both"):
        public = await client.media_public_url(uploaded.media_id, ttl_seconds=MEDIA_URL_TTL_SECONDS)
        alt_theme: ThemeName = "light" if theme == "dark" else "dark"
        alt_label = "切换浅色" if alt_theme == "light" else "切换深色"
        path_desc = "直传媒体 + 签名 URL" if mode == "both" else "签名 URL"
        card = (
            info_card(title, eyebrow="磨砂卡片渲染", badge=theme_zh)
            .summary_quote(summary)
            .code_field("格式", fmt_label)
            .code_field("媒体编号", uploaded.media_id)
            .code_field("大小", f"{uploaded.size_bytes} B")
            .field("路径", path_desc)
            .image(CardImage(alt=title, url=public.url, width_px=760, height_px=340))
            .footnote(f"签名链接有效期至 {public.expires_at}")
            .action_row(
                [
                    CardButton.callback(
                        f"theme_{alt_theme}",
                        alt_label,
                        f"util:card_theme:{alt_theme}",
                    )
                    .outline()
                    .with_plain_hint(f"/card {alt_theme} {title} | {summary}"),
                    CardButton.link("open_img", "查看原图", public.url).secondary(),
                ]
            )
            .try_build()
        )
        await client.reply_card(env, card)


def create_app(
    *,
    api_base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    timeout: float = 5.0,
    hitokoto_dir: Path | str | None = None,
) -> PluginApp:
    """构造 `utility-py` 的 `PluginApp`（支持测试注入 mock `http_client` 与自定义一言语料目录）。"""
    safe_base = _resolve_base_url(api_base_url)
    corpus = HitokotoCorpus(hitokoto_dir)
    app = PluginApp(plugin_version="0.1.0", rpc_timeout=10.0)

    async def _reply_hitokoto(
        client: HostClient,
        params: EventDispatchParams,
        category_query: str | None = None,
    ) -> DispatchOutcome:
        item = corpus.pick(category_query)
        card = build_hitokoto_card(item)
        await client.reply_card(params.envelope, card)
        return DispatchOutcome.handled()

    async def _reply_admin_required(
        client: HostClient, params: EventDispatchParams
    ) -> DispatchOutcome:
        # 纵深 RBAC 守卫：即使绕过宿主前置拦截，非管理员仍无法执行运维/媒体写入指令
        card = (
            warning_card("权限不足", badge="仅管理员")
            .summary_quote("该指令仅限管理员使用，发送 /help 查看可用指令。")
            .try_build()
        )
        await client.reply_card(params.envelope, card)
        return DispatchOutcome.handled()

    @app.command(
        "/hitokoto",
        aliases=["/一言", "/quote"],
        description="本地离线随机一言（支持 动画/诗词/文学/游戏 等分类）",
        usage="/hitokoto [分类]",
        admin_only=False,
        min_level="user",
        category="娱乐与工具",
    )
    async def cmd_hitokoto(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return await _reply_hitokoto(client, params, params.command_args)

    @app.command(
        "/api-status",
        aliases=["/ping-api", "/apistatus"],
        description="探测 api.example.com 健康状态与延迟变化",
        usage="/api-status",
        admin_only=True,
        min_level="admin",
        category="系统运维与调试",
    )
    async def cmd_api_status(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        if not params.envelope.has_level("admin"):
            return await _reply_admin_required(client, params)
        prev_data: dict[str, Any] | None = None
        try:
            kv = await client.kv_get(KV_API_STATUS_LAST)
            if kv.found and isinstance(kv.value, dict):
                prev_data = kv.value
        except RpcError as exc:
            logger.warning("kv_get `%s` failed: %s", KV_API_STATUS_LAST, exc)

        probe = await check_api_health(safe_base, http_client=http_client, timeout=timeout)

        try:
            await client.kv_set(
                KV_API_STATUS_LAST,
                {
                    "ok": probe.ok,
                    "status_code": probe.status_code,
                    "latency_ms": probe.latency_ms,
                    "checked_at": probe.checked_at,
                },
                ttl_seconds=86400,
            )
        except RpcError as exc:
            logger.warning("kv_set `%s` failed: %s", KV_API_STATUS_LAST, exc)

        card = build_api_status_card(probe, safe_base, prev_data)
        await client.reply_card(params.envelope, card)
        return DispatchOutcome.handled()

    @app.command(
        "/card",
        description="渲染大厂风格双主题卡片图（支持 media 直传与 public_url 外链）",
        usage="/card [dark|light] [--mode media|url|both] <标题> | <摘要>",
        admin_only=True,
        min_level="admin",
        category="系统运维与调试",
    )
    async def cmd_card(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        if not params.envelope.has_level("admin"):
            return await _reply_admin_required(client, params)
        theme, title, summary, mode = parse_card_command_args(params.command_args or "")
        await _send_rendered_card(
            client, params, theme=theme, title=title, summary=summary, mode=mode
        )
        return DispatchOutcome.handled()

    @app.interaction("util:hitokoto", description="换一条一言回调")
    async def on_hitokoto_callback(
        client: HostClient, params: EventDispatchParams
    ) -> DispatchOutcome:
        env = params.envelope
        if env.interaction_id:
            # QQ 要求 3 秒内确认互动，先立即 ack 再发起外部 HTTP 请求
            await client.ack_interaction(env.bot_id, env.interaction_id, InteractionAckCode.SUCCESS)
        return await _reply_hitokoto(client, params)

    @app.interaction("util:card_theme:", description="切换卡片渲染主题（dark / light）")
    async def on_card_theme_callback(
        client: HostClient, params: EventDispatchParams
    ) -> DispatchOutcome:
        env = params.envelope
        if not env.has_level("admin"):
            if env.interaction_id:
                await client.ack_interaction(
                    env.bot_id, env.interaction_id, InteractionAckCode.ADMIN_ONLY
                )
            return DispatchOutcome.ignored()
        raw_data = env.button_data or params.route_key or ""
        requested = raw_data.removeprefix("util:card_theme:").strip().lower()
        if requested not in ("dark", "light"):
            if env.interaction_id:
                await client.ack_interaction(
                    env.bot_id, env.interaction_id, InteractionAckCode.FAILED
                )
            return DispatchOutcome.ignored()

        if env.interaction_id:
            await client.ack_interaction(env.bot_id, env.interaction_id, InteractionAckCode.SUCCESS)

        title = "卡片主题切换示例"
        summary = f"已重新渲染为{'深色' if requested == 'dark' else '浅色'}主题卡片。"
        mode = "both"
        if env.source_target is not None:
            cache_key = f"{KV_CARD_LAST_PREFIX}{env.source_target.target_key()}"
            try:
                cached = await client.kv_get(cache_key)
                if cached.found and isinstance(cached.value, dict):
                    title = str(cached.value.get("title") or title)
                    summary = str(cached.value.get("summary") or summary)
                    cached_mode = str(cached.value.get("mode") or mode)
                    if cached_mode in ("media", "url", "both"):
                        mode = cached_mode
            except RpcError as exc:
                logger.debug("skip loading cached card params: %s", exc)

        await _send_rendered_card(
            client,
            params,
            theme=requested,  # type: ignore[arg-type]
            title=title,
            summary=summary,
            mode=mode,
        )
        return DispatchOutcome.handled()

    return app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    app = create_app()
    app.run_forever()


if __name__ == "__main__":
    main()
