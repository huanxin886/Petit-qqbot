"""运行时边界回归测试：`run_forever` 退出码语义与 4 MiB WebSocket 大帧支持。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from websockets.asyncio.server import ServerConnection
from websockets.asyncio.server import serve as ws_serve

from hx_qqbot_sdk import PluginApp, PluginEnvConfig, PluginRuntime, ShutdownSummary
from hx_qqbot_sdk.runtime import DEFAULT_WS_MAX_SIZE


def _make_cfg(ws_url: str, tmp_path: Path) -> PluginEnvConfig:
    return PluginEnvConfig(
        plugin_id="limit-py",
        rpc_ws_url=ws_url,
        media_http_url="http://127.0.0.1:19999/media",
        plugin_token="hxpt_test_token",
        data_dir=tmp_path / "data",
        tmp_dir=tmp_path / "tmp",
    )


def test_run_forever_exit_codes_for_graceful_vs_unexpected_disconnect(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    app = PluginApp()
    cfg = _make_cfg("ws://127.0.0.1:1/rpc", tmp_path)

    async def _graceful_run(*_args: Any, **_kwargs: Any) -> ShutdownSummary:
        return ShutdownSummary(graceful=True, reason="host_stop")

    monkeypatch.setattr(PluginApp, "run", _graceful_run)
    with pytest.raises(SystemExit) as ok_exit:
        app.run_forever(cfg)
    assert ok_exit.value.code == 0

    async def _ungraceful_run(*_args: Any, **_kwargs: Any) -> ShutdownSummary:
        return ShutdownSummary(graceful=False)

    monkeypatch.setattr(PluginApp, "run", _ungraceful_run)
    with pytest.raises(SystemExit) as fail_exit:
        app.run_forever(cfg)
    assert fail_exit.value.code == 1


async def test_ws_runtime_accepts_payload_larger_than_1mib_up_to_4mib(tmp_path: Path) -> None:
    assert DEFAULT_WS_MAX_SIZE == 4 * 1024 * 1024

    # 1.5 MiB 载荷（超过 websockets 默认 1 MiB 限制，模拟宿主转发大体积 Base64 webhook）
    big_blob = "A" * (1_536 * 1024)
    received_len = 0
    ack_received = asyncio.Event()

    async def mock_host(ws: ServerConnection) -> None:
        async for raw in ws:
            frame = json.loads(raw)
            method = frame.get("method")
            if method == "plugin.hello":
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": frame["id"],
                            "result": {
                                "host_version": "0.1.0",
                                "protocol_version": "1.0",
                                "granted_capabilities": [],
                                "heartbeat_interval_ms": 60_000,
                                "bot_ids": ["main"],
                            },
                        }
                    )
                )
            elif method == "plugin.register":
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": frame["id"],
                            "result": {"registered": True, "warnings": []},
                        }
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": "big-http",
                            "method": "http.forward",
                            "params": {
                                "method": "POST",
                                "path": "/webhook",
                                "body_base64": big_blob,
                            },
                        }
                    )
                )
            elif frame.get("id") == "big-http":
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": "sd",
                            "method": "host.shutdown",
                            "params": {"reason": "done", "grace_period_ms": 1000},
                        }
                    )
                )
            elif frame.get("id") == "sd":
                ack_received.set()
                break

    app = PluginApp()

    @app.http("wh", path_prefix="/webhook")
    async def on_wh(_client: Any, params: Any) -> dict[str, Any]:
        nonlocal received_len
        received_len = len(params.body_base64)
        return {"status": 200, "headers": {}, "body_base64": ""}

    async with ws_serve(mock_host, "127.0.0.1", 0, max_size=DEFAULT_WS_MAX_SIZE) as server:
        port = server.sockets[0].getsockname()[1]
        runtime = PluginRuntime(_make_cfg(f"ws://127.0.0.1:{port}/rpc", tmp_path))
        assert runtime.max_ws_size == 4 * 1024 * 1024
        summary = await runtime.run(app)
        await asyncio.wait_for(ack_received.wait(), timeout=2.0)

    assert received_len == len(big_blob)
    assert summary.graceful is True
