"""Sidecar Python SDK WS 生命周期、双向并发 RPC、错误码、媒体上传与优雅停机测试。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from websockets.asyncio.server import ServerConnection
from websockets.asyncio.server import serve as ws_serve

from hx_qqbot_sdk import (
    CAPABILITY_DENIED,
    CONFIRMATION_REQUIRED,
    NOT_BOUND,
    PROTOCOL_VERSION,
    QUOTA_EXCEEDED,
    RATE_LIMITED,
    ROUTE_CONFLICT,
    UNAUTHORIZED,
    ConfigError,
    DispatchOutcome,
    ErrorCode,
    EventDispatchParams,
    EventGuardResult,
    HostClient,
    HttpForwardResult,
    InteractionAckCode,
    PluginApp,
    PluginEnvConfig,
    RouteScope,
    RpcError,
    RpcTimeoutError,
    info_card,
)
from hx_qqbot_sdk.protocol import encode_response_ok, parse_rpc_frame


def _make_envelope(
    *,
    bot_id: str = "main",
    event_type: str = "GROUP_AT_MESSAGE_CREATE",
    msg_id: str | None = "MSG_1",
    interaction_id: str | None = None,
    button_data: str | None = None,
) -> dict[str, Any]:
    event_body: dict[str, Any] = {"t": event_type, "d": {"id": msg_id or "EV"}}
    if button_data is not None:
        event_body["d"]["data"] = {"resolved": {"button_data": button_data, "button_id": "btn_1"}}
    return {
        "bot_id": bot_id,
        "app_id": "10203040",
        "sandbox": False,
        "event_id": "ev_01",
        "event_type": event_type,
        "received_at": "2026-12-07T10:00:00Z",
        "source_target": {"kind": "group", "group_openid": "GRP_1"},
        "actor_openid": "MEM_1",
        "msg_id": msg_id,
        "interaction_id": interaction_id,
        "text_content": "/demo",
        "event": event_body,
    }


def _make_env(
    ws_url: str, tmp_path: Path, media_url: str = "http://127.0.0.1:19999/media"
) -> PluginEnvConfig:
    return PluginEnvConfig(
        plugin_id="demo-py",
        rpc_ws_url=ws_url,
        media_http_url=media_url,
        plugin_token="hxpt_secret_token_never_log",
        data_dir=tmp_path / "data",
        tmp_dir=tmp_path / "tmp",
    )


def test_env_config_validation_and_token_redaction(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="BOT_PLUGIN_ID"):
        PluginEnvConfig.from_env({})

    cfg = _make_env("ws://127.0.0.1:18790/internal/rpc", tmp_path)
    assert "hxpt_secret_token_never_log" not in repr(cfg)
    assert "[REDACTED]" in repr(cfg)
    assert cfg.ws_headers() == {
        "Authorization": "Bearer hxpt_secret_token_never_log",
        "X-Plugin-Id": "demo-py",
    }

    bad_cfg = PluginEnvConfig(
        plugin_id="demo-py",
        rpc_ws_url="ws://127.0.0.1:1/rpc",
        media_http_url="http://127.0.0.1:1/media",
        plugin_token="tok\r\nEvil: 1",
        data_dir=tmp_path,
        tmp_dir=tmp_path,
    )
    with pytest.raises(ConfigError, match="CR/LF"):
        bad_cfg.ws_headers()


def test_jsonrpc_frame_parsing_and_error_codes() -> None:
    assert (
        CAPABILITY_DENIED,
        UNAUTHORIZED,
        RATE_LIMITED,
        QUOTA_EXCEEDED,
        CONFIRMATION_REQUIRED,
        NOT_BOUND,
        ROUTE_CONFLICT,
    ) == (-32010, -32011, -32012, -32013, -32014, -32015, -32016)

    # result: null 必须合法保留
    ok_null = encode_response_ok(7, None)
    assert '"result":null' in ok_null
    kind, frame = parse_rpc_frame(ok_null)
    assert kind == "response"
    assert frame["id"] == 7
    assert frame["result"] is None

    # result 与 error 互斥
    with pytest.raises(RpcError) as exc_info:
        parse_rpc_frame('{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}')
    assert exc_info.value.code == ErrorCode.INVALID_REQUEST

    # 错误协议版本拒绝
    with pytest.raises(RpcError) as exc_info:
        parse_rpc_frame('{"jsonrpc":"1.0","id":1,"method":"ping"}')
    assert exc_info.value.code == ErrorCode.INVALID_REQUEST

    # bool 不可作为 id
    with pytest.raises(RpcError) as exc_info:
        parse_rpc_frame('{"jsonrpc":"2.0","id":true,"method":"ping"}')
    assert exc_info.value.code == ErrorCode.INVALID_REQUEST

    # 非法 JSON
    with pytest.raises(RpcError) as exc_info:
        parse_rpc_frame("{bad")
    assert exc_info.value.code == ErrorCode.PARSE_ERROR


async def test_full_ws_lifecycle_handshake_heartbeat_concurrent_rpc_and_shutdown(
    tmp_path: Path,
) -> None:
    captured_headers: dict[str, str] = {}
    received_methods: list[str] = []
    hello_params: dict[str, Any] = {}
    register_params: dict[str, Any] = {}
    heartbeats: list[dict[str, Any]] = []
    outbound_calls: list[tuple[str, dict[str, Any]]] = []
    host_responses: dict[str | int, dict[str, Any]] = {}
    shutdown_ack_before_drain: list[str] = []

    handler_started = asyncio.Event()
    allow_handler_finish = asyncio.Event()

    async def mock_host(ws: ServerConnection) -> None:
        assert ws.request is not None
        captured_headers["authorization"] = ws.request.headers.get("Authorization", "")
        captured_headers["x-plugin-id"] = ws.request.headers.get("X-Plugin-Id", "")

        pending_slow_kv: list[tuple[str | int, str]] = []
        hb_received = asyncio.Event()
        script_done = asyncio.Event()

        async def _recv_loop() -> None:
            async for raw in ws:
                frame = json.loads(raw)
                if "method" in frame:
                    method = frame["method"]
                    req_id = frame["id"]
                    params = frame.get("params") or {}
                    received_methods.append(method)

                    if method == "plugin.hello":
                        hello_params.update(params)
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {
                                        "host_version": "0.1.0-mock",
                                        "protocol_version": "1.0",
                                        "granted_capabilities": [
                                            "qq:send_passive",
                                            "kv:rw",
                                            "github:read",
                                        ],
                                        "heartbeat_interval_ms": 40,
                                        "bot_ids": ["main"],
                                    },
                                }
                            )
                        )
                    elif method == "plugin.register":
                        register_params.update(params)
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {"registered": True, "warnings": []},
                                }
                            )
                        )
                    elif method == "plugin.heartbeat":
                        heartbeats.append(params)
                        hb_received.set()
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {"host_time_unix_ms": 1796636700000},
                                }
                            )
                        )
                    elif method == "kv.get":
                        key = params["key"]
                        outbound_calls.append((method, params))
                        if key == "slow":
                            # 故意延迟并乱序回包，验证 pending map 并发隔离
                            pending_slow_kv.append((req_id, key))
                        elif key == "fast":
                            await ws.send(
                                json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "result": {"found": True, "value": "fast-val"},
                                    }
                                )
                            )
                            for slow_id, _ in pending_slow_kv:
                                await ws.send(
                                    json.dumps(
                                        {
                                            "jsonrpc": "2.0",
                                            "id": slow_id,
                                            "result": {"found": True, "value": "slow-val"},
                                        }
                                    )
                                )
                            pending_slow_kv.clear()
                        elif key == "denied":
                            await ws.send(
                                json.dumps(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "error": {
                                            "code": -32010,
                                            "message": "missing capability",
                                            "data": {"cap": "kv:rw"},
                                        },
                                    }
                                )
                            )
                        elif key == "timeout":
                            # 不回包，触发客户端 RPC 超时
                            pass
                    elif method == "kv.set":
                        outbound_calls.append((method, params))
                        if params.get("key") == "drain_marker":
                            shutdown_ack_before_drain.append("drain_kv_set")
                        await ws.send(
                            json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                        )
                    elif method == "qq.send":
                        outbound_calls.append((method, params))
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {
                                        "message_id": "M_99",
                                        "rendered_mode": "native_markdown",
                                        "queued_to_inbox": False,
                                    },
                                }
                            )
                        )
                    elif method == "qq.interaction_ack":
                        outbound_calls.append((method, params))
                        await ws.send(
                            json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"ack": True}})
                        )
                    elif method == "error.report":
                        outbound_calls.append((method, params))
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {
                                        "incident_id": "inc-boom-1",
                                        "consent_status": "pending",
                                        "card_sent": True,
                                    },
                                }
                            )
                        )
                    else:
                        outbound_calls.append((method, params))
                        await ws.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}))
                else:
                    rid = frame["id"]
                    host_responses[rid] = frame
                    if rid == "sd-1":
                        shutdown_ack_before_drain.append("shutdown_ack")
                        allow_handler_finish.set()
                    elif rid == "cmd-drain":
                        shutdown_ack_before_drain.append("drain_cmd_done")
                    if {"cmd-1", "cmd-boom", "cron-boom", "cmd-filtered", "cmd-drain"}.issubset(
                        host_responses.keys()
                    ):
                        script_done.set()

        recv_task = asyncio.create_task(_recv_loop())
        try:
            # 等待至少一次心跳到达（证明 hello -> register -> heartbeat 均成功）
            await asyncio.wait_for(hb_received.wait(), timeout=2.0)

            # 1. 触发双向并发 RPC 指令
            await ws.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "cmd-1",
                        "method": "event.dispatch",
                        "params": {
                            "route_kind": "command",
                            "route_key": "/conc",
                            "command_args": "arg1",
                            "envelope": _make_envelope(),
                        },
                    }
                )
            )
            # 2. 触发未捕获异常隔离测试
            await ws.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "cmd-boom",
                        "method": "event.dispatch",
                        "params": {
                            "route_kind": "command",
                            "route_key": "/boom",
                            "envelope": _make_envelope(),
                        },
                    }
                )
            )
            # 3. 触发 bot_filter 拦截测试（只允许 main，发 other 应 ignored）
            await ws.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "cmd-filtered",
                        "method": "event.dispatch",
                        "params": {
                            "route_kind": "command",
                            "route_key": "/conc",
                            "envelope": _make_envelope(bot_id="other"),
                        },
                    }
                )
            )
            # 4. 触发 interaction / guard / cron / http / github_webhook / observer / fallback
            for req in [
                {
                    "id": "int-1",
                    "method": "event.dispatch",
                    "params": {
                        "route_kind": "interaction",
                        "route_key": "demo:sub:42",
                        "envelope": _make_envelope(
                            event_type="INTERACTION_CREATE",
                            interaction_id="INT_1",
                            button_data="demo:sub:42",
                        ),
                    },
                },
                {
                    "id": "guard-1",
                    "method": "event.guard",
                    "params": {"guard_id": "spam_guard", "envelope": _make_envelope()},
                },
                {
                    "id": "cron-1",
                    "method": "cron.trigger",
                    "params": {"cron_id": "tick", "scheduled_at": "2026-12-07T10:00:00Z"},
                },
                {
                    "id": "cron-boom",
                    "method": "cron.trigger",
                    "params": {"cron_id": "boom_cron", "scheduled_at": "2026-12-07T10:00:00Z"},
                },
                {
                    "id": "http-1",
                    "method": "http.forward",
                    "params": {"method": "GET", "path": "/hooks/ping", "query": "a=1"},
                },
                {
                    "id": "gh-1",
                    "method": "webhook.github",
                    "params": {
                        "delivery_id": "d1",
                        "event": "push",
                        "received_at": "2026-12-07T10:00:00Z",
                        "payload": {"ref": "refs/heads/main"},
                    },
                },
                {
                    "id": "obs-1",
                    "method": "event.dispatch",
                    "params": {
                        "route_kind": "observer",
                        "route_key": "audit_obs",
                        "envelope": _make_envelope(),
                    },
                },
                {
                    "id": "fb-1",
                    "method": "event.dispatch",
                    "params": {"route_kind": "fallback", "envelope": _make_envelope()},
                },
            ]:
                await ws.send(json.dumps({"jsonrpc": "2.0", **req}))

            # 5. 启动一个耗时 handler，在其在途期间发送 host.shutdown 验证先 ack 再排空！
            await ws.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "cmd-drain",
                        "method": "event.dispatch",
                        "params": {
                            "route_kind": "command",
                            "route_key": "/slow",
                            "envelope": _make_envelope(),
                        },
                    }
                )
            )
            await asyncio.wait_for(handler_started.wait(), timeout=2.0)
            await ws.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "sd-1",
                        "method": "host.shutdown",
                        "params": {"reason": "unit_test_stop", "grace_period_ms": 3000},
                    }
                )
            )
            await asyncio.wait_for(script_done.wait(), timeout=3.0)
        finally:
            await asyncio.sleep(0.05)
            recv_task.cancel()

    app = PluginApp(plugin_version="0.9.0", rpc_timeout=2.0)
    concurrent_results: list[Any] = []
    interaction_hits: list[str] = []
    observer_hits: list[str] = []

    @app.command(
        "/conc",
        aliases=["/c"],
        description="并发测试",
        usage="/conc",
        scopes=[RouteScope.GROUP],
        priority=50,
        bot_filter=["main"],
    )
    async def cmd_conc(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        slow_task = asyncio.create_task(client.kv_get("slow"))
        await asyncio.sleep(0.02)
        fast_task = asyncio.create_task(client.kv_get("fast"))
        slow_res, fast_res = await asyncio.gather(slow_task, fast_task)
        concurrent_results.extend([slow_res.value, fast_res.value])

        with pytest.raises(RpcError) as denied_err:
            await client.kv_get("denied")
        assert denied_err.value.code == CAPABILITY_DENIED
        assert denied_err.value.data == {"cap": "kv:rw"}

        with pytest.raises(RpcTimeoutError):
            await client.call("kv.get", {"key": "timeout"}, timeout=0.06)

        await client.reply_card(params.envelope, info_card("Done", badge="OK").build())
        return DispatchOutcome.handled()

    @app.command("/boom")
    async def cmd_boom(_client: HostClient, _params: EventDispatchParams) -> None:
        raise RuntimeError("unexpected boom")

    @app.command("/slow")
    async def cmd_slow(client: HostClient, _params: EventDispatchParams) -> DispatchOutcome:
        handler_started.set()
        await allow_handler_finish.wait()
        # 停机排空期间继续通过 WS 调用宿主 RPC，验证 reader 未被提前撕断
        assert await client.kv_set("drain_marker", True) is True
        return DispatchOutcome.handled()

    @app.interaction("demo:")
    async def int_short(_client: HostClient, _params: EventDispatchParams) -> None:
        interaction_hits.append("short")

    @app.interaction("demo:sub:", description="更具体前缀")
    async def int_long(client: HostClient, params: EventDispatchParams) -> None:
        interaction_hits.append("long")
        assert params.envelope.interaction_id == "INT_1"
        assert await client.ack_interaction("main", "INT_1", InteractionAckCode.SUCCESS) is True

    @app.guard("spam_guard", event_types=["GROUP_AT_MESSAGE_CREATE"], priority=10)
    async def on_guard(_client: HostClient, _params: Any) -> EventGuardResult:
        return EventGuardResult.block("spam")

    @app.observer("audit_obs", event_types=["GROUP_AT_MESSAGE_CREATE"])
    async def on_observer(_client: HostClient, params: EventDispatchParams) -> None:
        observer_hits.append(params.envelope.event_id)

    @app.fallback(priority=20)
    async def fb_second(_client: HostClient, _params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.handled()

    @app.fallback(priority=10)
    async def fb_first(_client: HostClient, _params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.ignored()

    @app.cron("tick", "*/5 * * * *", description="每5分钟")
    async def on_cron(_client: HostClient, _params: Any) -> bool:
        return True

    @app.cron("boom_cron", "*/10 * * * *", description="异常隔离测试")
    async def on_boom_cron(_client: HostClient, _params: Any) -> bool:
        raise RuntimeError("cron unexpected boom")

    @app.http("hooks", path_prefix="/hooks")
    async def on_http(_client: HostClient, params: Any) -> HttpForwardResult:
        return HttpForwardResult.json({"path": params.path, "query": params.query})

    @app.github_webhook(events=["push", "pull_request"])
    async def on_gh(_client: HostClient, _params: Any) -> bool:
        return True

    async with ws_serve(mock_host, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        cfg = _make_env(f"ws://127.0.0.1:{port}/internal/rpc", tmp_path)
        summary = await app.run(cfg, min_heartbeat_ms=20)

    # 校验 Upgrade 头与握手顺序
    assert captured_headers == {
        "authorization": "Bearer hxpt_secret_token_never_log",
        "x-plugin-id": "demo-py",
    }
    assert received_methods[:2] == ["plugin.hello", "plugin.register"]
    assert hello_params["protocol_version"] == PROTOCOL_VERSION
    assert hello_params["plugin_id"] == "demo-py"
    assert hello_params["plugin_version"] == "0.9.0"

    # 校验 plugin.register 严格对齐 Rust CommandRoute（透传 usage，不含本地 bot_filter）
    cmd_wire = register_params["commands"][0]
    assert cmd_wire == {
        "name": "/conc",
        "aliases": ["/c"],
        "description": "并发测试",
        "scopes": ["group"],
        "priority": 50,
        "usage": "/conc",
    }
    assert register_params["fallback"] is True
    assert register_params["http_enabled"] is True
    assert register_params["github_webhook_events"] == ["pull_request", "push"]
    assert len(heartbeats) >= 1
    assert "in_flight" in heartbeats[0]

    # 校验双向并发 RPC、V8 指令异常自动上报、运行时异常隔离、bot_filter 与路由结果
    assert concurrent_results == ["slow-val", "fast-val"]
    assert host_responses["cmd-1"]["result"] == {"outcome": {"kind": "handled"}}
    assert host_responses["cmd-boom"]["result"] == {"outcome": {"kind": "handled"}}
    assert any(m == "error.report" and p["command"] == "/boom" for m, p in outbound_calls)
    assert len(app.error_collector) == 1
    assert host_responses["cron-boom"]["error"]["code"] == ErrorCode.INTERNAL_ERROR
    assert host_responses["cmd-filtered"]["result"] == {"outcome": {"kind": "ignored"}}
    assert interaction_hits == ["long"]
    assert host_responses["guard-1"]["result"] == {"action": "block", "reason": "spam"}
    assert host_responses["cron-1"]["result"] == {"ok": True}
    assert host_responses["http-1"]["result"]["status"] == 200
    assert host_responses["gh-1"]["result"] == {"accepted": True}
    assert observer_hits == ["ev_01"]
    assert host_responses["fb-1"]["result"] == {"outcome": {"kind": "handled"}}

    # 校验优雅停机顺序：先 ack host.shutdown，再完成在途 RPC 与 handler 响应
    assert host_responses["sd-1"]["result"] == {"ack": True}
    assert shutdown_ack_before_drain == ["shutdown_ack", "drain_kv_set", "drain_cmd_done"]
    assert summary.graceful is True
    assert summary.reason == "unit_test_stop"
    assert summary.timed_out_tasks == 0
