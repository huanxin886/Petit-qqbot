"""异步并发 `HostClient` 与宿主注入环境变量加载器 `PluginEnvConfig`。

通过单一双向 WebSocket 通道上的 `asyncio.Future` pending map 实现多路复用并发 RPC，
富媒体大文件二进制上传走 `POST BOT_MEDIA_HTTP_URL` 避免 WebSocket Base64 膨胀。
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

from ._client_extras import PluginEnvConfig as PluginEnvConfig
from ._client_extras import _GithubClientMixin
from ._image_opt import optimize_png_bytes
from .card import CardBuilder, CardSpec, RenderMode
from .errors import (
    ConnectionClosedError,
    MediaUploadError,
    RpcError,
    RpcTimeoutError,
)
from .protocol import (
    ErrorReportParams,
    ErrorReportResult,
    EventEnvelope,
    FileType,
    HeaderNames,
    InboxDrainResult,
    InboxListResult,
    InteractionAckCode,
    KvGetResult,
    KvListResult,
    MediaPublicUrlResult,
    MediaRegisterFileResult,
    MessageBody,
    MessageTarget,
    Methods,
    QqSendResult,
    RpcId,
    SessionAcquireResult,
    encode_request,
)

# 写队列哨兵：保证所有先前排队的 JSON-RPC 响应帧 flush 后再关闭 WebSocket
CLOSE_SENTINEL = object()


class HostClient(_GithubClientMixin):
    """供插件异步处理器并发调用宿主能力的 RPC / 富媒体客户端。"""

    def __init__(
        self,
        env: PluginEnvConfig,
        outbound_queue: asyncio.Queue[str | object],
        pending: dict[RpcId, asyncio.Future[dict[str, Any]]],
        http_client: httpx.AsyncClient,
        *,
        default_timeout: float = 15.0,
    ) -> None:
        self._env = env
        self._outbound_queue = outbound_queue
        self._pending = pending
        self._http = http_client
        self._default_timeout = float(default_timeout)
        self._closed = False
        self._granted_capabilities: tuple[str, ...] = ()
        self._bot_ids: tuple[str, ...] = ()

    @property
    def plugin_id(self) -> str:
        return self._env.plugin_id

    @property
    def data_dir(self) -> Path:
        return self._env.data_dir

    @property
    def tmp_dir(self) -> Path:
        return self._env.tmp_dir

    @property
    def granted_capabilities(self) -> tuple[str, ...]:
        """`plugin.hello` 握手后宿主实际授予的能力列表。"""
        return self._granted_capabilities

    @property
    def bot_ids(self) -> tuple[str, ...]:
        """`plugin.hello` 握手返回的逻辑 Bot ID 列表。"""
        return self._bot_ids

    def _set_hello_metadata(
        self, granted_capabilities: Sequence[str], bot_ids: Sequence[str]
    ) -> None:
        self._granted_capabilities = tuple(granted_capabilities)
        self._bot_ids = tuple(bot_ids)

    def _mark_closed(self) -> None:
        self._closed = True

    def __repr__(self) -> str:
        return (
            f"HostClient(plugin_id={self._env.plugin_id!r}, "
            f"rpc_ws_url={self._env.rpc_ws_url!r}, "
            f"default_timeout={self._default_timeout!r})"
        )

    async def call(
        self,
        method: str,
        params: Any = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        """发送 JSON-RPC 2.0 请求并等待带超时的响应结果。"""
        if self._closed:
            raise ConnectionClosedError("WebSocket control channel is closed")

        effective_timeout = self._default_timeout if timeout is None else float(timeout)
        req_id = str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, Any]] = loop.create_future()

        # 先登记 pending 再入队发送，避免极快回包在登记完成前到达而被丢弃
        self._pending[req_id] = future
        frame_text = encode_request(req_id, method, {} if params is None else params)
        try:
            await self._outbound_queue.put(frame_text)
        except Exception:
            self._pending.pop(req_id, None)
            raise

        try:
            response = await asyncio.wait_for(future, timeout=effective_timeout)
        except TimeoutError as exc:
            self._pending.pop(req_id, None)
            raise RpcTimeoutError(method, effective_timeout) from exc
        except asyncio.CancelledError:
            self._pending.pop(req_id, None)
            raise
        except Exception:
            self._pending.pop(req_id, None)
            raise

        if "error" in response and response["error"] is not None:
            raise RpcError.from_dict(response["error"])
        return response.get("result")

    # ---- QQ 发信、互动与管理 ----

    async def send(self, params: dict[str, Any]) -> QqSendResult:
        """完整参数的 `qq.send` 底层调用入口。"""
        raw = await self.call(Methods.QQ_SEND, params)
        return QqSendResult.from_dict(raw)

    async def send_text(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        text: str,
        *,
        reply_to_msg_id: str | None = None,
        reply_to_event_id: str | None = None,
        proactive: bool | None = None,
        enqueue_on_quota_exceeded: bool = False,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """发送纯文本消息（未传回复凭据时默认视为主动推送）。"""
        is_proactive = (
            reply_to_msg_id is None and reply_to_event_id is None
            if proactive is None
            else bool(proactive)
        )
        payload = _build_send_params(
            bot_id=bot_id,
            target=target,
            body=MessageBody.text(text),
            render_mode=RenderMode.PLAIN_TEXT,
            reply_to_msg_id=reply_to_msg_id,
            reply_to_event_id=reply_to_event_id,
            proactive=is_proactive,
            enqueue_on_quota_exceeded=enqueue_on_quota_exceeded,
            idempotency_key=idempotency_key,
        )
        return await self.send(payload)

    async def send_card(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        card: CardSpec | CardBuilder | dict[str, Any],
        *,
        reply_to_msg_id: str | None = None,
        reply_to_event_id: str | None = None,
        render_mode: RenderMode | str = RenderMode.AUTO,
        proactive: bool | None = None,
        enqueue_on_quota_exceeded: bool = False,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """发送卡片消息（默认 `RenderMode.AUTO` 由宿主执行三级自动降级）。"""
        card_dict = _normalize_and_validate_card(card)
        is_proactive = (
            reply_to_msg_id is None and reply_to_event_id is None
            if proactive is None
            else bool(proactive)
        )
        payload = _build_send_params(
            bot_id=bot_id,
            target=target,
            body=MessageBody.card(card_dict),
            render_mode=RenderMode(render_mode),
            reply_to_msg_id=reply_to_msg_id,
            reply_to_event_id=reply_to_event_id,
            proactive=is_proactive,
            enqueue_on_quota_exceeded=enqueue_on_quota_exceeded,
            idempotency_key=idempotency_key,
        )
        return await self.send(payload)

    async def send_proactive_card(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        card: CardSpec | CardBuilder | dict[str, Any],
        *,
        enqueue_on_quota_exceeded: bool = False,
        render_mode: RenderMode | str = RenderMode.AUTO,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """主动推送卡片消息（需 `qq:send_proactive` 能力）。"""
        return await self.send_card(
            bot_id,
            target,
            card,
            render_mode=render_mode,
            proactive=True,
            enqueue_on_quota_exceeded=enqueue_on_quota_exceeded,
            idempotency_key=idempotency_key,
        )

    async def reply_card(
        self,
        envelope: EventEnvelope,
        card: CardSpec | CardBuilder | dict[str, Any],
        *,
        render_mode: RenderMode | str = RenderMode.AUTO,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """基于事件信封自动绑定 `bot_id`/`target`/`msg_id`/`event_id` 被动回复卡片。"""
        target = _require_target(envelope)
        return await self.send_card(
            envelope.bot_id,
            target,
            card,
            reply_to_msg_id=envelope.msg_id,
            reply_to_event_id=envelope.event_id,
            render_mode=render_mode,
            proactive=False,
            idempotency_key=idempotency_key,
        )

    async def send_raw_markdown(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        content: str,
        *,
        keyboard: dict[str, Any] | None = None,
        reply_to_msg_id: str | None = None,
        reply_to_event_id: str | None = None,
        proactive: bool | None = None,
        enqueue_on_quota_exceeded: bool = False,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """发送原生 Markdown（可选附带 Inline Keyboard，不强制包裹 CardSpec 顶部标题）。"""
        is_proactive = (
            reply_to_msg_id is None and reply_to_event_id is None
            if proactive is None
            else bool(proactive)
        )
        payload = _build_send_params(
            bot_id=bot_id,
            target=target,
            body=MessageBody.raw_markdown({"content": content}, keyboard=keyboard),
            render_mode=RenderMode.NATIVE_MARKDOWN,
            reply_to_msg_id=reply_to_msg_id,
            reply_to_event_id=reply_to_event_id,
            proactive=is_proactive,
            enqueue_on_quota_exceeded=enqueue_on_quota_exceeded,
            idempotency_key=idempotency_key,
        )
        return await self.send(payload)

    async def reply_raw_markdown(
        self,
        envelope: EventEnvelope,
        content: str,
        *,
        keyboard: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """基于事件信封被动回复原生 Markdown（支持嵌图与底部按钮，群聊无自动艾特）。"""
        target = _require_target(envelope)
        return await self.send_raw_markdown(
            envelope.bot_id,
            target,
            content,
            keyboard=keyboard,
            reply_to_msg_id=envelope.msg_id,
            reply_to_event_id=envelope.event_id,
            proactive=False,
            idempotency_key=idempotency_key,
        )

    async def reply_text(
        self,
        envelope: EventEnvelope,
        text: str,
        *,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """基于事件信封被动回复纯文本。"""
        target = _require_target(envelope)
        return await self.send_text(
            envelope.bot_id,
            target,
            text,
            reply_to_msg_id=envelope.msg_id,
            reply_to_event_id=envelope.event_id,
            proactive=False,
            idempotency_key=idempotency_key,
        )

    async def send_media(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        media_id: str,
        *,
        caption: str | None = None,
        reply_to_msg_id: str | None = None,
        reply_to_event_id: str | None = None,
        proactive: bool | None = None,
        enqueue_on_quota_exceeded: bool = False,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """发送已通过 `upload_media_bytes` / `register_media_file` 登记的富媒体消息。"""
        is_proactive = (
            reply_to_msg_id is None and reply_to_event_id is None
            if proactive is None
            else bool(proactive)
        )
        payload = _build_send_params(
            bot_id=bot_id,
            target=target,
            body=MessageBody.media(media_id, caption=caption),
            render_mode=RenderMode.AUTO,
            reply_to_msg_id=reply_to_msg_id,
            reply_to_event_id=reply_to_event_id,
            proactive=is_proactive,
            enqueue_on_quota_exceeded=enqueue_on_quota_exceeded,
            idempotency_key=idempotency_key,
        )
        return await self.send(payload)

    async def reply_media(
        self,
        envelope: EventEnvelope,
        media_id: str,
        *,
        caption: str | None = None,
        idempotency_key: str | None = None,
    ) -> QqSendResult:
        """基于事件信封被动回复已上传的富媒体。"""
        target = _require_target(envelope)
        return await self.send_media(
            envelope.bot_id,
            target,
            media_id,
            caption=caption,
            reply_to_msg_id=envelope.msg_id,
            reply_to_event_id=envelope.event_id,
            proactive=False,
            idempotency_key=idempotency_key,
        )

    async def ack_interaction(
        self,
        bot_id: str,
        interaction_id: str,
        code: InteractionAckCode | int = InteractionAckCode.SUCCESS,
    ) -> bool:
        """确认 Inline Keyboard 按钮互动回调（`qq.interaction_ack`）。"""
        raw = await self.call(
            Methods.QQ_INTERACTION_ACK,
            {
                "bot_id": bot_id,
                "interaction_id": interaction_id,
                "code": int(InteractionAckCode(code)),
            },
        )
        return bool(raw["ack"])

    async def recall(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        message_id: str,
        *,
        hide_tip: bool = False,
    ) -> bool:
        """撤回指定消息（`qq.recall`）。"""
        raw = await self.call(
            Methods.QQ_RECALL,
            {
                "bot_id": bot_id,
                "target": _target_to_dict(target),
                "message_id": message_id,
                "hide_tip": bool(hide_tip),
            },
        )
        return bool(raw["recalled"])

    async def moderate(self, bot_id: str, action: dict[str, Any]) -> bool:
        """执行群管或频道管理动作（`qq.moderate`）。"""
        raw = await self.call(Methods.QQ_MODERATE, {"bot_id": bot_id, "action": action})
        return bool(raw["ok"])

    # ---- 富媒体 ----

    async def upload_media_bytes(
        self,
        file_type: FileType | int,
        filename: str,
        content_type: str,
        data: bytes,
        *,
        optimize_png: bool = True,
    ) -> MediaRegisterFileResult:
        """通过宿主本地 HTTP 端点直传富媒体原始字节（`POST BOT_MEDIA_HTTP_URL`）。

        当上传 PNG 图片且 `optimize_png=True` 时，自动通过质量护栏 PNG 压缩器在视觉无损前提下
        缩减体积（在独立线程中执行，不阻塞异步事件循环）。
        """
        ft = int(FileType(file_type))
        # 剥离 CR/LF 防止 HTTP Header 注入
        safe_filename = filename.replace("\r", "").replace("\n", "")
        safe_content_type = content_type.replace("\r", "").replace("\n", "")
        payload = data
        if (
            optimize_png
            and ft == int(FileType.IMAGE)
            and (
                safe_content_type.lower().split(";", 1)[0].strip() == "image/png"
                or payload.startswith(b"\x89PNG\r\n\x1a\n")
            )
        ):
            payload = await asyncio.to_thread(optimize_png_bytes, payload)
        headers = {
            HeaderNames.AUTHORIZATION: f"Bearer {self._env.plugin_token}",
            "Content-Type": safe_content_type,
            HeaderNames.PLUGIN_ID: self._env.plugin_id,
            HeaderNames.MEDIA_FILE_TYPE: str(ft),
            HeaderNames.MEDIA_FILENAME: safe_filename,
        }
        resp = await self._http.post(
            self._env.media_http_url,
            headers=headers,
            content=payload,
            timeout=self._default_timeout,
        )
        if not resp.is_success:
            raise MediaUploadError(resp.status_code, resp.text)
        return MediaRegisterFileResult.from_dict(resp.json())

    async def register_media_file(
        self,
        path: str,
        file_type: FileType | int,
        *,
        filename: str | None = None,
        content_type: str | None = None,
        ttl_seconds: int | None = None,
    ) -> MediaRegisterFileResult:
        """登记插件数据/临时目录内的本地文件为媒体资产（`media.register_file`）。"""
        params: dict[str, Any] = {"path": path, "file_type": int(FileType(file_type))}
        if filename is not None:
            params["filename"] = filename
        if content_type is not None:
            params["content_type"] = content_type
        if ttl_seconds is not None:
            params["ttl_seconds"] = int(ttl_seconds)
        raw = await self.call(Methods.MEDIA_REGISTER_FILE, params)
        return MediaRegisterFileResult.from_dict(raw)

    async def media_public_url(
        self, media_id: str, *, ttl_seconds: int | None = None
    ) -> MediaPublicUrlResult:
        """为已登记媒体签发短期公网访问 URL（`media.public_url`）。"""
        params: dict[str, Any] = {"media_id": media_id}
        if ttl_seconds is not None:
            params["ttl_seconds"] = int(ttl_seconds)
        raw = await self.call(Methods.MEDIA_PUBLIC_URL, params)
        return MediaPublicUrlResult.from_dict(raw)

    # ---- KV 存储（按 plugin_id 自动隔离） ----

    async def kv_get(self, key: str) -> KvGetResult:
        raw = await self.call(Methods.KV_GET, {"key": key})
        return KvGetResult.from_dict(raw)

    async def kv_set(self, key: str, value: Any, *, ttl_seconds: int | None = None) -> bool:
        params: dict[str, Any] = {"key": key, "value": value}
        if ttl_seconds is not None:
            params["ttl_seconds"] = int(ttl_seconds)
        raw = await self.call(Methods.KV_SET, params)
        return bool(raw["ok"])

    async def kv_delete(self, key: str) -> bool:
        raw = await self.call(Methods.KV_DELETE, {"key": key})
        return bool(raw["deleted"])

    async def kv_list(
        self,
        *,
        prefix: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> KvListResult:
        params: dict[str, Any] = {}
        if prefix is not None:
            params["prefix"] = prefix
        if limit is not None:
            params["limit"] = int(limit)
        if cursor is not None:
            params["cursor"] = cursor
        raw = await self.call(Methods.KV_LIST, params)
        return KvListResult.from_dict(raw)

    # ---- 会话锁与待读收件箱 ----

    async def acquire_session(
        self,
        session_key: str,
        ttl_seconds: int,
        *,
        metadata: Any = None,
    ) -> SessionAcquireResult:
        params: dict[str, Any] = {"session_key": session_key, "ttl_seconds": int(ttl_seconds)}
        if metadata is not None:
            params["metadata"] = metadata
        raw = await self.call(Methods.SESSION_ACQUIRE, params)
        return SessionAcquireResult.from_dict(raw)

    async def release_session(self, session_key: str, *, lease_token: str | None = None) -> bool:
        params: dict[str, Any] = {"session_key": session_key}
        if lease_token is not None:
            params["lease_token"] = lease_token
        raw = await self.call(Methods.SESSION_RELEASE, params)
        return bool(raw["released"])

    async def inbox_list(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        *,
        limit: int | None = None,
    ) -> InboxListResult:
        params: dict[str, Any] = {"bot_id": bot_id, "target": _target_to_dict(target)}
        if limit is not None:
            params["limit"] = int(limit)
        raw = await self.call(Methods.INBOX_LIST, params)
        return InboxListResult.from_dict(raw)

    async def inbox_drain(
        self,
        bot_id: str,
        target: MessageTarget | dict[str, Any],
        *,
        limit: int | None = None,
    ) -> InboxDrainResult:
        params: dict[str, Any] = {"bot_id": bot_id, "target": _target_to_dict(target)}
        if limit is not None:
            params["limit"] = int(limit)
        raw = await self.call(Methods.INBOX_DRAIN, params)
        return InboxDrainResult.from_dict(raw)

    # ---- V8 异常上报与分级排障卡片 ----

    async def report_error(
        self,
        envelope: EventEnvelope,
        *,
        command: str,
        error_code: str = "PLUGIN_ERROR",
        error_summary: str,
        error_detail: str = "",
        send_card: bool = True,
    ) -> ErrorReportResult:
        """通过 `error.report` 将已脱敏的插件异常上报宿主并按权限渲染反馈卡片。"""
        params = ErrorReportParams(
            bot_id=envelope.bot_id,
            command=command,
            error_code=error_code,
            error_summary=error_summary,
            error_detail=error_detail,
            actor_openid=envelope.actor_openid or "",
            source_target=envelope.source_target,
            reply_msg_id=envelope.msg_id,
            reply_event_id=envelope.event_id,
            send_card=bool(send_card),
        )
        raw = await self.call(Methods.ERROR_REPORT, params.to_dict())
        return ErrorReportResult.from_dict(raw)


def _target_to_dict(target: MessageTarget | dict[str, Any]) -> dict[str, Any]:
    return target.to_dict() if isinstance(target, MessageTarget) else dict(target)


def _require_target(envelope: EventEnvelope) -> MessageTarget:
    if envelope.source_target is None:
        raise ValueError(f"event `{envelope.event_type}` does not carry `source_target`")
    return envelope.source_target


def _normalize_and_validate_card(card: CardSpec | CardBuilder | dict[str, Any]) -> dict[str, Any]:
    if isinstance(card, CardBuilder):
        spec = card.build()
        spec.validate()
        return spec.to_dict()
    if isinstance(card, CardSpec):
        card.validate()
        return card.to_dict()
    return dict(card)


def _build_send_params(
    *,
    bot_id: str,
    target: MessageTarget | dict[str, Any],
    body: dict[str, Any],
    render_mode: RenderMode,
    reply_to_msg_id: str | None,
    reply_to_event_id: str | None,
    proactive: bool,
    enqueue_on_quota_exceeded: bool,
    idempotency_key: str | None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "bot_id": bot_id,
        "target": _target_to_dict(target),
        "body": body,
        "render_mode": str(render_mode),
        "proactive": bool(proactive),
        "enqueue_on_quota_exceeded": bool(enqueue_on_quota_exceeded),
    }
    if reply_to_msg_id is not None:
        out["reply_to_msg_id"] = reply_to_msg_id
    if reply_to_event_id is not None:
        out["reply_to_event_id"] = reply_to_event_id
    if idempotency_key is not None:
        out["idempotency_key"] = idempotency_key
    return out
