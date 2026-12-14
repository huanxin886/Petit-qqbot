"""Sidecar 双向 WebSocket 控制面运行时 `PluginRuntime`。

负责 Upgrade 鉴权建连、`plugin.hello` / `plugin.register` 握手、后台自动心跳、
入站请求并发隔离与收到 `host.shutdown` 后的先 ACK 再排空优雅退出。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

from .client import CLOSE_SENTINEL, HostClient, PluginEnvConfig
from .error_handler import redact_error_text
from .errors import ConnectionClosedError, RpcError
from .protocol import (
    PROTOCOL_VERSION,
    SDK_NAME,
    SDK_VERSION,
    HostShutdownParams,
    Methods,
    PluginHelloResult,
    PluginRegisterResult,
    RpcId,
    encode_response_err,
    encode_response_ok,
    parse_rpc_frame,
)

if TYPE_CHECKING:
    from .app import PluginApp

logger = logging.getLogger("hx_qqbot_sdk")

DEFAULT_OUTBOUND_QUEUE_SIZE = 256
DEFAULT_MIN_HEARTBEAT_MS = 500
# 匹配宿主最大 2 MiB webhook body 经 Base64 编码（~2.67 MiB）+ JSON-RPC 封套后的单帧体积
DEFAULT_WS_MAX_SIZE = 4 * 1024 * 1024
_FALLBACK_RPC_ERROR_MSG = "internal plugin error"


def _safe_redact_exception(exc: BaseException) -> str:
    """安全提取并脱敏异常文本；即便异常 `__str__` 或脱敏函数抛错也稳定返回固定文案。"""
    try:
        raw = exc.message if isinstance(exc, RpcError) else str(exc)
        cleaned = redact_error_text(str(raw), max_len=240)
        return cleaned or _FALLBACK_RPC_ERROR_MSG
    except Exception:
        return _FALLBACK_RPC_ERROR_MSG


@dataclass(frozen=True, slots=True)
class ShutdownSummary:
    """`PluginRuntime.run` 退出时的摘要信息。"""

    graceful: bool
    reason: str | None = None
    timed_out_tasks: int = 0


class PluginRuntime:
    """Sidecar WebSocket 控制面运行时。"""

    def __init__(
        self,
        config: PluginEnvConfig,
        *,
        min_heartbeat_ms: int = DEFAULT_MIN_HEARTBEAT_MS,
        outbound_queue_size: int = DEFAULT_OUTBOUND_QUEUE_SIZE,
        max_ws_size: int = DEFAULT_WS_MAX_SIZE,
    ) -> None:
        self.config = config
        self._min_heartbeat_ms = max(1, int(min_heartbeat_ms))
        self._outbound_queue_size = max(8, int(outbound_queue_size))
        self._max_ws_size = max(64 * 1024, int(max_ws_size))

    @property
    def max_ws_size(self) -> int:
        """单条 WebSocket 帧允许的最大字节数（默认 4 MiB）。"""
        return self._max_ws_size

    @classmethod
    def from_env(cls, **kwargs: Any) -> PluginRuntime:
        return cls(PluginEnvConfig.from_env(), **kwargs)

    async def run(self, app: PluginApp) -> ShutdownSummary:
        """建立 WS 连接、握手注册、维护心跳并在停机时排空在途处理器。"""
        headers = self.config.ws_headers()
        outbound_queue: asyncio.Queue[str | object] = asyncio.Queue(
            maxsize=self._outbound_queue_size
        )
        pending: dict[RpcId, asyncio.Future[dict[str, Any]]] = {}
        in_flight_tasks: set[asyncio.Task[None]] = set()
        drained_event = asyncio.Event()
        drained_event.set()
        shutdown_event = asyncio.Event()
        shutdown_holder: list[HostShutdownParams] = []

        async with (
            httpx.AsyncClient(timeout=app.rpc_timeout, follow_redirects=False) as http_client,
            ws_connect(
                self.config.rpc_ws_url,
                additional_headers=headers,
                max_size=self._max_ws_size,
            ) as ws,
        ):
            client = HostClient(
                self.config,
                outbound_queue,
                pending,
                http_client,
                default_timeout=app.rpc_timeout,
            )

            def _fail_all_pending(reason: str) -> None:
                err = ConnectionClosedError(reason)
                for fut in list(pending.values()):
                    if not fut.done():
                        fut.set_exception(err)
                pending.clear()

            async def _writer() -> None:
                try:
                    while True:
                        item = await outbound_queue.get()
                        if item is CLOSE_SENTINEL:
                            await ws.close()
                            break
                        if isinstance(item, str):
                            await ws.send(item)
                except ConnectionClosed:
                    pass
                except Exception as exc:
                    logger.warning("WebSocket writer exited with error: %s", type(exc).__name__)

            def _spawn_inbound(req_id: RpcId, method: str, params: Any) -> None:
                drained_event.clear()

                async def _runner() -> None:
                    try:
                        result = await app.dispatch_rpc(client, method, params)
                        frame_out = encode_response_ok(req_id, result)
                    except RpcError as rpc_err:
                        # 保留错误码，但脱敏消息并清空任意 data，杜绝借 RpcError 透传敏感明文
                        safe_msg = _safe_redact_exception(rpc_err)
                        frame_out = encode_response_err(
                            req_id, RpcError(rpc_err.code, safe_msg, data=None)
                        )
                    except Exception as exc:
                        # 严禁输出原始未脱敏 traceback 或将原始异常文本回传给宿主
                        safe_msg = _safe_redact_exception(exc)
                        logger.error(
                            "unhandled exception in handler for `%s`: %s (%s)",
                            method,
                            type(exc).__name__,
                            safe_msg,
                        )
                        err_text = (
                            f"handler failed ({type(exc).__name__}): {safe_msg}"
                            if safe_msg != _FALLBACK_RPC_ERROR_MSG
                            else _FALLBACK_RPC_ERROR_MSG
                        )
                        frame_out = encode_response_err(req_id, RpcError.internal(err_text))
                    with contextlib.suppress(Exception):
                        await outbound_queue.put(frame_out)

                task = asyncio.create_task(_runner(), name=f"rpc-in:{method}")
                in_flight_tasks.add(task)

                def _on_done(done_task: asyncio.Task[None]) -> None:
                    in_flight_tasks.discard(done_task)
                    if not in_flight_tasks:
                        drained_event.set()

                task.add_done_callback(_on_done)

            async def _reader() -> None:
                try:
                    async for message in ws:
                        if not isinstance(message, str):
                            continue
                        try:
                            kind, frame = parse_rpc_frame(message)
                        except RpcError as exc:
                            logger.warning("ignoring invalid JSON-RPC frame: %s", exc)
                            continue

                        if kind == "response":
                            fut = pending.pop(frame["id"], None)
                            if fut is not None and not fut.done():
                                fut.set_result(frame)
                            continue

                        method = frame["method"]
                        params = frame.get("params")

                        if method == Methods.HOST_SHUTDOWN:
                            sd_params = HostShutdownParams.from_dict(params)
                            if kind == "request":
                                await outbound_queue.put(
                                    encode_response_ok(frame["id"], {"ack": True})
                                )
                            if not shutdown_holder:
                                shutdown_holder.append(sd_params)
                                shutdown_event.set()
                            # 若仍有在途 handler，保持 reader 运行以接收其 RPC 响应直至排空
                            if not in_flight_tasks:
                                break
                            continue

                        if kind == "notification":
                            logger.debug("received host notification: %s", method)
                            continue

                        if shutdown_event.is_set():
                            await outbound_queue.put(
                                encode_response_err(
                                    frame["id"],
                                    RpcError.internal("plugin is shutting down"),
                                )
                            )
                            continue

                        _spawn_inbound(frame["id"], method, params)
                except ConnectionClosed:
                    pass
                except Exception as exc:
                    logger.warning("WebSocket reader exited with error: %s", type(exc).__name__)
                finally:
                    client._mark_closed()
                    _fail_all_pending("WebSocket control channel closed")

            writer_task = asyncio.create_task(_writer(), name="rpc-writer")
            reader_task = asyncio.create_task(_reader(), name="rpc-reader")
            heartbeat_task: asyncio.Task[None] | None = None

            try:
                # 1. 首帧握手：plugin.hello
                hello_raw = await client.call(
                    Methods.PLUGIN_HELLO,
                    {
                        "plugin_id": self.config.plugin_id,
                        "token": self.config.plugin_token,
                        "protocol_version": PROTOCOL_VERSION,
                        "sdk_name": SDK_NAME,
                        "sdk_version": SDK_VERSION,
                        "plugin_version": app.plugin_version,
                    },
                )
                hello = PluginHelloResult.from_dict(hello_raw)
                client._set_hello_metadata(hello.granted_capabilities, hello.bot_ids)
                logger.info(
                    "plugin.hello ok (plugin_id=%s, host_version=%s, granted_caps=%d)",
                    self.config.plugin_id,
                    hello.host_version,
                    len(hello.granted_capabilities),
                )

                # 2. 注册路由与订阅：plugin.register
                reg_raw = await client.call(Methods.PLUGIN_REGISTER, app.registration_payload())
                reg = PluginRegisterResult.from_dict(reg_raw)
                for warning in reg.warnings:
                    logger.warning("plugin.register warning: %s", warning)

                # 3. 后台自动心跳：plugin.heartbeat
                interval_s = max(hello.heartbeat_interval_ms, self._min_heartbeat_ms) / 1000.0

                async def _heartbeat() -> None:
                    while not shutdown_event.is_set():
                        try:
                            await asyncio.wait_for(shutdown_event.wait(), timeout=interval_s)
                            break
                        except TimeoutError:
                            pass
                        try:
                            await client.call(
                                Methods.PLUGIN_HEARTBEAT,
                                {"in_flight": len(in_flight_tasks)},
                            )
                        except Exception as exc:
                            if not shutdown_event.is_set():
                                logger.warning("plugin.heartbeat failed: %s", type(exc).__name__)
                            break

                heartbeat_task = asyncio.create_task(_heartbeat(), name="rpc-heartbeat")

                # 4. 等待宿主下发 host.shutdown 或对端断连
                shutdown_waiter = asyncio.create_task(shutdown_event.wait(), name="rpc-sd-wait")
                done, _ = await asyncio.wait(
                    {reader_task, shutdown_waiter},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if shutdown_waiter not in done:
                    shutdown_waiter.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await shutdown_waiter

                if heartbeat_task is not None:
                    heartbeat_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await heartbeat_task

                timed_out = 0
                if shutdown_holder:
                    sd = shutdown_holder[0]
                    grace_s = sd.grace_period_ms / 1000.0
                    if in_flight_tasks and grace_s > 0:
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(drained_event.wait(), timeout=grace_s)
                    if in_flight_tasks:
                        timed_out = len(in_flight_tasks)
                        for t in list(in_flight_tasks):
                            t.cancel()
                        await asyncio.gather(*list(in_flight_tasks), return_exceptions=True)
                    return ShutdownSummary(
                        graceful=True,
                        reason=sd.reason or None,
                        timed_out_tasks=timed_out,
                    )

                if in_flight_tasks:
                    for t in list(in_flight_tasks):
                        t.cancel()
                    await asyncio.gather(*list(in_flight_tasks), return_exceptions=True)
                return ShutdownSummary(graceful=False)
            finally:
                if heartbeat_task is not None and not heartbeat_task.done():
                    heartbeat_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await heartbeat_task
                # FIFO 队尾投递关闭哨兵，确保 `{"ack": true}` 及排空响应已全部发出
                if not writer_task.done():
                    with contextlib.suppress(TimeoutError, asyncio.QueueFull):
                        await asyncio.wait_for(outbound_queue.put(CLOSE_SENTINEL), timeout=0.5)
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer_task, timeout=2.0)
                if not reader_task.done():
                    reader_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await reader_task
                client._mark_closed()
                _fail_all_pending("runtime stopped")
