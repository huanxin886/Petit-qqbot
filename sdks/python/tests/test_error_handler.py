"""V8 异常脱敏、ErrorCollector、ErrorHandler 分级卡片、PluginApp 拦截与 error.report 线格式测试。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

from hx_qqbot_sdk import (
    ActionType,
    CardSpec,
    ErrorCollector,
    ErrorHandler,
    ErrorRecord,
    ErrorReportParams,
    ErrorReportResult,
    EventDispatchParams,
    EventEnvelope,
    HostClient,
    MessageTarget,
    Methods,
    PermissionLevel,
    PluginApp,
    PluginEnvConfig,
    RpcError,
    redact_error_text,
)


def _make_envelope(
    *,
    actor_level: PermissionLevel | str = PermissionLevel.USER,
    target: MessageTarget | None = None,
    actor_openid: str | None = "USER_OPENID_1",
    msg_id: str | None = "MSG_99",
    event_id: str = "EV_99",
) -> EventEnvelope:
    return EventEnvelope(
        bot_id="bot-main",
        app_id="10203040",
        sandbox=False,
        event_id=event_id,
        event_type="GROUP_AT_MESSAGE_CREATE",
        received_at="2026-12-08T05:00:00Z",
        event={"t": "GROUP_AT_MESSAGE_CREATE", "d": {"id": msg_id or "EV_99"}},
        source_target=target if target is not None else MessageTarget.group("GRP_1"),
        actor_openid=actor_openid,
        actor_level=actor_level,
        msg_id=msg_id,
        text_content="/boom",
    )


def test_redact_error_text_and_collector_eviction() -> None:
    raw = (
        '{"stoken": "secret_stoken_1", "ltoken_v2": "secret_lt_2", '
        '"cookie": "ltuid_v2=1; cookie_token_v2=secret_ct_3", '
        '"Set-Cookie": ["ltuid=1; ltoken=arr_secret_9", "stoken=arr_secret_10"]}\n'
        "Cookie: ltuid=1; ltoken=secret_hdr_4; custom_ck=secret_ck_11\n"
        "cookie=ltuid=1; multi_seg=secret_multi_12; path=/\n"
        "Authorization: Bearer secret_jwt_5\n"
        'header Bearer "quoted_jwt_13" and Bearer \'quoted_jwt_14\'\n'
        "password=correct horse battery staple; safe_after=ok\n"
        "URL https://api.example/x?stoken=secret_q_6&cookie_token=secret_q_7&page=2 "
        "https://api.example/y?stoken%3Dpct_sec_15%26uid%3D42 "
        "https://api.example/z?%73token%3Dpct_sec_16&ok=1 "
        "token=hxpt_secret_plugin_8"
    )
    cleaned = redact_error_text(raw, max_len=2000)
    for leak in (
        "secret_stoken_1",
        "secret_lt_2",
        "secret_ct_3",
        "secret_hdr_4",
        "secret_jwt_5",
        "secret_q_6",
        "secret_q_7",
        "hxpt_secret_plugin_8",
        "arr_secret_9",
        "arr_secret_10",
        "secret_ck_11",
        "secret_multi_12",
        "quoted_jwt_13",
        "quoted_jwt_14",
        "correct horse battery staple",
        "pct_sec_15",
        "pct_sec_16",
    ):
        assert leak not in cleaned
    assert "page=2" in cleaned
    assert "safe_after=ok" in cleaned

    # 超大原始输入在脱敏前按 UTF-8 字节硬截断（<= 16384 字节，6000 个中文字符 = 18000 字节）
    huge_cjk = ("中" * 6000) + "stoken=tail_beyond_16k_bytes"
    huge_out = redact_error_text(huge_cjk, max_len=100)
    assert len(huge_out) == 100
    assert "tail_beyond_16k_bytes" not in huge_out

    # 结构化扫描：含 `]` 的多行 JSON 数组、转义 JSON、Unicode 转义键、引号 Cookie 与多词密码不吞后键
    structured_raw = (
        '{\n  "cookie": [\n    "a]1; stoken=arr_brk_1",\n    "b=arr_brk_2"\n  ],\n  "ok": 1\n}\n'
        '{"raw": "{\\"stoken\\":\\"esc_sec_1\\", '
        '\\"cookie\\":[\\"a]1; s=esc_sec_2\\", \\"b=esc_sec_3\\"]}"}\n'
        '{"\\u0073token": "uni_sec_1", "\\u0063ookie": "a=1; b=uni_sec_2"}\n'
        '{cookie="a=1; secret=qck_1"} keep=yes\n'
        'Cookie: "a=1; secret=qck_2"\n'
        "password: my pass token=sec_after_pwd\n"
        "passwd=multi word pass api_key: ak_after_pwd"
    )
    structured_out = redact_error_text(structured_raw, max_len=2000)
    for leak in (
        "arr_brk_1",
        "arr_brk_2",
        "esc_sec_1",
        "esc_sec_2",
        "esc_sec_3",
        "uni_sec_1",
        "uni_sec_2",
        "qck_1",
        "qck_2",
        "my pass",
        "sec_after_pwd",
        "multi word pass",
        "ak_after_pwd",
    ):
        assert leak not in structured_out
    assert '"ok": 1' in structured_out
    assert "keep=yes" in structured_out
    assert "password: *** token=***" in structured_out
    assert "passwd=*** api_key: ***" in structured_out

    # 截断边界严格遵守 max_len
    truncated = redact_error_text("甲" * 120, max_len=32)
    assert len(truncated) == 32
    assert truncated.endswith("…")

    # ErrorCollector 默认上限 256，支持自定义有界环形淘汰与自动脱敏
    assert ErrorCollector().max_records == 256
    collector = ErrorCollector(max_records=3)
    for idx in range(5):
        rec = collector.record(
            command="/市集" if idx % 2 == 0 else "/便笺",
            error_code=f"E{idx}",
            error_summary=f"err-{idx} stoken=leak_{idx}",
            error_detail=f"Authorization: Bearer bearer_{idx}",
            stage="fetch",
            bot_id="bot-main",
            actor_openid="u1",
            actor_level=PermissionLevel.USER,
        )
        assert isinstance(rec, ErrorRecord)
        assert f"leak_{idx}" not in rec.error_summary
        assert f"bearer_{idx}" not in rec.error_detail

    assert len(collector) == 3
    recent = collector.recent(limit=2)
    assert [r.error_code for r in recent] == ["E4", "E3"]
    assert [r.error_code for r in collector.recent(limit=10)] == ["E4", "E3", "E2"]
    assert collector.recent(limit=0) == []
    assert collector.counts_by_command() == {"/市集": 2, "/便笺": 1}


def test_error_handler_fallback_cards_by_permission_level() -> None:
    handler = ErrorHandler()
    long_detail = (
        "阶段：exchange_stoken\n"
        "Cookie: ltuid_v2=1; ltoken_v2=secret_cookie_val\n"
        + ("诊断上下文片段-" * 80)
    )
    summary = "MysApiError(-100): stoken=secret_stoken_val expired"

    # 普通成员 & 受信任成员：温和提示，绝不泄漏错误码/摘要/堆栈/明文凭据
    for lvl in (PermissionLevel.USER, PermissionLevel.TRUSTED):
        card = handler.build_fallback_card(
            lvl,
            command="/市集",
            error_code="MYS_-100",
            error_summary=summary,
            error_detail=long_detail,
        )
        assert card.validate_enterprise() == []
        plain = card.render_plain_text()
        assert "出了点小问题" in card.title
        assert "MYS_-100" not in plain
        assert "MysApiError" not in plain
        assert "secret_stoken_val" not in plain
        assert "secret_cookie_val" not in plain
        assert "诊断上下文片段" not in plain
        assert len(card.actions) == 1
        btn = card.actions[0][0]
        assert btn.action_type == ActionType.COMMAND
        assert btn.label == "重试指令"
        assert btn.data == "/市集"

    # 含敏感词或多参指令不提供重试按钮
    unsafe_card = handler.build_fallback_card(
        PermissionLevel.USER,
        command="/米游社 绑定 stoken=abc",
        error_code="E_BIND",
        error_summary="bad",
    )
    assert unsafe_card.validate_enterprise() == []
    assert unsafe_card.actions == []

    # 群聊/频道下即使是宿主确认的管理员/超管也一律降级普通安全卡（不泄详情与身份）
    for priv_lvl in (PermissionLevel.ADMIN, PermissionLevel.SUPER_ADMIN):
        grp_admin_card = handler.build_fallback_card(
            priv_lvl,
            command="/市集",
            error_code="MYS_-100",
            error_summary=summary,
            error_detail=long_detail,
            is_private=False,
            consent_status="reported",
            diagnostic_level=priv_lvl,
        )
        assert grp_admin_card.validate_enterprise() == []
        grp_plain = grp_admin_card.render_plain_text()
        assert "出了点小问题" in grp_admin_card.title
        assert "MYS_-100" not in grp_plain
        assert "MysApiError" not in grp_plain
        assert "诊断上下文片段" not in grp_plain
        assert "secret_stoken_val" not in grp_plain

    # 宿主未确认（consent_status=None 或 pending 撤权态），即使私聊管理员也必须退回普通安全卡
    for unconfirmed in (None, "pending"):
        stale_card = handler.build_fallback_card(
            PermissionLevel.ADMIN,
            command="/市集",
            error_code="MYS_-100",
            error_summary=summary,
            error_detail=long_detail,
            is_private=True,
            consent_status=unconfirmed,
            diagnostic_level=PermissionLevel.ADMIN,
        )
        assert stale_card.validate_enterprise() == []
        stale_plain = stale_card.render_plain_text()
        assert "出了点小问题" in stale_card.title
        assert "MYS_-100" not in stale_plain
        assert "MysApiError" not in stale_plain

    # 私聊已确认管理员（按宿主 diagnostic_level="admin" 授权）：可见错误码、脱敏摘要与较短诊断片段
    admin_card = handler.build_fallback_card(
        PermissionLevel.USER,
        command="/市集",
        error_code="MYS_-100",
        error_summary=summary,
        error_detail=long_detail,
        is_private=True,
        host_result=ErrorReportResult(
            incident_id="inc-adm",
            consent_status="reported",
            card_sent=False,
            diagnostic_level="admin",
        ),
    )
    assert admin_card.validate_enterprise() == []
    admin_plain = admin_card.render_plain_text()
    assert "MYS_-100" in admin_plain
    assert "secret_stoken_val" not in admin_plain
    assert "secret_cookie_val" not in admin_plain
    assert admin_card.body_markdown is not None

    # 私聊已确认超管（按宿主 diagnostic_level="super_admin" 授权）：可见更长诊断详情片段
    super_card = handler.build_fallback_card(
        PermissionLevel.USER,
        command="/市集",
        error_code="MYS_-100",
        error_summary=summary,
        error_detail=long_detail,
        is_private=True,
        host_result=ErrorReportResult(
            incident_id="inc-sup",
            consent_status="reported",
            card_sent=False,
            diagnostic_level="super_admin",
        ),
    )
    assert super_card.validate_enterprise() == []
    super_plain = super_card.render_plain_text()
    assert "MYS_-100" in super_plain
    assert "secret_stoken_val" not in super_plain
    assert "secret_cookie_val" not in super_plain
    assert super_card.body_markdown is not None
    assert len(super_card.body_markdown) > len(admin_card.body_markdown)


async def test_plugin_app_auto_reports_and_falls_back() -> None:
    app = PluginApp(plugin_version="0.1.0")
    assert app.error_handler.collector is app.error_collector

    @app.command("/boom")
    async def cmd_boom(_client: Any, _params: EventDispatchParams) -> None:
        raise ValueError("上游异常 stoken=leak_in_exc_123")

    # 1. 宿主支持 report_error：自动调用 report_error，不再重复发本地回退卡
    class _ReportingClient:
        def __init__(self) -> None:
            self.reports: list[dict[str, Any]] = []
            self.cards: list[CardSpec] = []

        async def report_error(
            self,
            envelope: EventEnvelope,
            *,
            command: str,
            error_code: str,
            error_summary: str,
            error_detail: str = "",
            send_card: bool = True,
        ) -> ErrorReportResult:
            self.reports.append(
                {
                    "bot_id": envelope.bot_id,
                    "command": command,
                    "error_code": error_code,
                    "error_summary": error_summary,
                    "error_detail": error_detail,
                    "send_card": send_card,
                }
            )
            return ErrorReportResult(
                incident_id="inc-001", consent_status="pending", card_sent=True
            )

        async def reply_card(self, _envelope: EventEnvelope, card: CardSpec) -> None:
            self.cards.append(card)

    rep_client = _ReportingClient()
    dispatch_payload = {
        "route_kind": "command",
        "route_key": "/boom",
        "envelope": _make_envelope(actor_level=PermissionLevel.USER).to_dict(),
    }
    res = await app.dispatch_rpc(rep_client, Methods.EVENT_DISPATCH, dispatch_payload)  # type: ignore[arg-type]
    assert res == {"outcome": {"kind": "handled"}}
    assert len(rep_client.reports) == 1
    assert rep_client.cards == []
    assert rep_client.reports[0]["command"] == "/boom"
    assert "leak_in_exc_123" not in rep_client.reports[0]["error_summary"]
    assert "leak_in_exc_123" not in rep_client.reports[0]["error_detail"]
    assert "command_handler" in rep_client.reports[0]["error_detail"]
    assert app.error_collector.counts_by_command() == {"/boom": 1}

    # 2. 宿主 report_error RPC 失败：静默降级为按权限分级的本地回退卡片
    class _FailingReportClient:
        def __init__(self) -> None:
            self.cards: list[CardSpec] = []

        async def report_error(self, *_args: Any, **_kwargs: Any) -> ErrorReportResult:
            raise RpcError.method_not_found(Methods.ERROR_REPORT)

        async def reply_card(self, _envelope: EventEnvelope, card: CardSpec) -> None:
            assert card.validate_enterprise() == []
            self.cards.append(card)

    fallback_client = _FailingReportClient()
    await app.dispatch_rpc(fallback_client, Methods.EVENT_DISPATCH, dispatch_payload)  # type: ignore[arg-type]
    assert len(fallback_client.cards) == 1
    user_plain = fallback_client.cards[0].render_plain_text()
    assert "出了点小问题" in user_plain
    assert "ValueError" not in user_plain
    assert "leak_in_exc_123" not in user_plain

    # 宿主不可达（report_error 失败）时，即使私聊管理员也绝不凭旧 envelope 泄详情
    admin_c2c_payload = {
        "route_kind": "command",
        "route_key": "/boom",
        "envelope": _make_envelope(
            actor_level=PermissionLevel.ADMIN,
            target=MessageTarget.c2c("ADMIN_C2C"),
        ).to_dict(),
    }
    await app.dispatch_rpc(fallback_client, Methods.EVENT_DISPATCH, admin_c2c_payload)  # type: ignore[arg-type]
    assert len(fallback_client.cards) == 2
    unreach_admin_plain = fallback_client.cards[1].render_plain_text()
    assert "出了点小问题" in unreach_admin_plain
    assert "PLUGIN_VALUEERROR" not in unreach_admin_plain
    assert "leak_in_exc_123" not in unreach_admin_plain

    # 3. 宿主 report_error 返回 card_sent=False：按 consent_status 与 consent_allowed 精确控制降级卡
    class _NoCardReportClient:
        def __init__(self, res_obj: ErrorReportResult) -> None:
            self._res = res_obj
            self.cards: list[CardSpec] = []

        async def report_error(self, *_args: Any, **_kwargs: Any) -> ErrorReportResult:
            return self._res

        async def reply_card(self, _envelope: EventEnvelope, card: CardSpec) -> None:
            assert card.validate_enterprise() == []
            self.cards.append(card)

    nocard_client = _NoCardReportClient(
        ErrorReportResult(
            incident_id="inc-nocard",
            consent_status="pending",
            card_sent=False,
            consent_allowed=True,
        )
    )
    res_nocard = await app.error_handler.handle_exception(
        nocard_client,
        _make_envelope(actor_level=PermissionLevel.USER),
        command="/boom",
        exc=RuntimeError("boom"),
        send_card=True,
    )
    assert res_nocard is not None and res_nocard.incident_id == "inc-nocard"
    assert len(nocard_client.cards) == 1
    nocard = nocard_client.cards[0]
    assert nocard.validate_enterprise() == []
    assert "出了点小问题" in nocard.title
    btn_datas = [btn.data for row in nocard.actions for btn in row]
    assert "host:err:consent:inc-nocard" in btn_datas
    assert "host:err:decline:inc-nocard" in btn_datas
    nocard_plain = nocard.render_plain_text()
    assert "/上报 同意 inc-nocard" in nocard_plain
    assert "/上报 拒绝 inc-nocard" in nocard_plain


async def test_host_client_report_error_wire_format(tmp_path: Path) -> None:
    captured: list[tuple[str, dict[str, Any]]] = []
    queue: asyncio.Queue[str | object] = asyncio.Queue()
    pending: dict[str | int, asyncio.Future[dict[str, Any]]] = {}

    async def _responder() -> None:
        while True:
            item = await queue.get()
            if not isinstance(item, str):
                break
            req = json.loads(item)
            captured.append((req["method"], req["params"]))
            fut = pending.pop(req["id"])
            fut.set_result(
                {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "incident_id": "inc-20261208-01",
                        "consent_status": "pending_consent",
                        "card_sent": True,
                    },
                }
            )

    resp_task = asyncio.create_task(_responder())
    try:
        cfg = PluginEnvConfig(
            plugin_id="petit-planet",
            rpc_ws_url="ws://127.0.0.1:1/rpc",
            media_http_url="http://127.0.0.1:1/media",
            plugin_token="hxpt_test_tok",
            data_dir=tmp_path / "data",
            tmp_dir=tmp_path / "tmp",
        )
        async with httpx.AsyncClient() as http_client:
            client = HostClient(cfg, queue, pending, http_client)
            env = _make_envelope(
                actor_level=PermissionLevel.USER,
                target=MessageTarget.c2c("C2C_OPENID_1"),
                actor_openid="C2C_OPENID_1",
                msg_id="MSG_42",
                event_id="EV_42",
            )
            result = await client.report_error(
                env,
                command="/米游社",
                error_code="MYS_-100",
                error_summary="扫码换票失败",
                error_detail="stage=exchange",
                send_card=True,
            )
            assert result == ErrorReportResult(
                incident_id="inc-20261208-01",
                consent_status="pending_consent",
                card_sent=True,
            )
    finally:
        await queue.put(None)
        await resp_task

    assert len(captured) == 1
    method, wire = captured[0]
    assert method == Methods.ERROR_REPORT == "error.report"
    assert wire == {
        "bot_id": "bot-main",
        "command": "/米游社",
        "error_code": "MYS_-100",
        "error_summary": "扫码换票失败",
        "error_detail": "stage=exchange",
        "actor_openid": "C2C_OPENID_1",
        "source_target": {"kind": "c2c", "openid": "C2C_OPENID_1"},
        "reply_msg_id": "MSG_42",
        "reply_event_id": "EV_42",
        "send_card": True,
    }

    # 校验 ErrorReportParams 往返序列化及可选字段省略规则
    parsed = ErrorReportParams.from_dict(wire)
    assert parsed.to_dict() == wire
    minimal = ErrorReportParams(bot_id="b1", command="/ping", error_summary="oops")
    assert minimal.to_dict() == {
        "bot_id": "b1",
        "command": "/ping",
        "error_code": "PLUGIN_ERROR",
        "error_summary": "oops",
        "error_detail": "",
        "actor_openid": "",
        "send_card": True,
    }


async def test_runtime_unhandled_exception_redacts_rpc_error_and_logs(
    tmp_path: Path, caplog: Any
) -> None:
    """校验 PluginRuntime 捕获未处理异常时同时脱敏日志与 JSON-RPC 错误消息（不打原始堆栈）。"""
    from websockets.asyncio.server import ServerConnection
    from websockets.asyncio.server import serve as ws_serve

    from hx_qqbot_sdk import ErrorCode

    host_frames: dict[str, dict[str, Any]] = {}
    done_ev = asyncio.Event()

    async def _mock_host(ws: ServerConnection) -> None:
        async def _recv() -> None:
            async for raw in ws:
                frame = json.loads(raw)
                if "method" in frame:
                    m, rid = frame["method"], frame["id"]
                    if m == "plugin.hello":
                        res: dict[str, Any] = {
                            "host_version": "0.1.0",
                            "protocol_version": "1.0",
                            "granted_capabilities": [],
                            "heartbeat_interval_ms": 5000,
                            "bot_ids": ["main"],
                        }
                    elif m == "plugin.register":
                        res = {"registered": True, "warnings": []}
                    else:
                        res = {"host_time_unix_ms": 1796636700000}
                    await ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}))
                    if m == "plugin.register":
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "cron-leak",
                                    "method": "cron.trigger",
                                    "params": {
                                        "cron_id": "leak_cron",
                                        "scheduled_at": "2026-12-08T06:00:00Z",
                                    },
                                }
                            )
                        )
                else:
                    host_frames[str(frame["id"])] = frame
                    if "cron-leak" in host_frames:
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "sd-1",
                                    "method": "host.shutdown",
                                    "params": {"reason": "done", "grace_period_ms": 1000},
                                }
                            )
                        )
                        done_ev.set()

        t = asyncio.create_task(_recv())
        try:
            await asyncio.wait_for(done_ev.wait(), timeout=3.0)
            await asyncio.sleep(0.05)
        finally:
            t.cancel()

    app = PluginApp(plugin_version="0.1.0", rpc_timeout=2.0)

    @app.cron("leak_cron", "*/5 * * * *")
    async def _leak_cron(_client: HostClient, _params: Any) -> bool:
        raise RuntimeError("boom stoken=runtime_secret_777 Cookie: ltoken_v2=runtime_ck_888")

    with caplog.at_level("ERROR", logger="hx_qqbot_sdk"):
        async with ws_serve(_mock_host, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            cfg = PluginEnvConfig(
                plugin_id="demo-py",
                rpc_ws_url=f"ws://127.0.0.1:{port}/rpc",
                media_http_url="http://127.0.0.1:1/media",
                plugin_token="hxpt_test_tok",
                data_dir=tmp_path / "data",
                tmp_dir=tmp_path / "tmp",
            )
            await app.run(cfg, min_heartbeat_ms=500)

    err = host_frames["cron-leak"]["error"]
    assert err["code"] == ErrorCode.INTERNAL_ERROR
    assert "runtime_secret_777" not in err["message"]
    assert "runtime_ck_888" not in err["message"]
    assert "runtime_secret_777" not in caplog.text
    assert "runtime_ck_888" not in caplog.text
    assert "Traceback (most recent call last)" not in caplog.text
