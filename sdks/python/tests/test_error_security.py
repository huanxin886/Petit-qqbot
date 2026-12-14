"""SDK 第三轮安全加固专项单测：孤立代理字符、带引号多段 Cookie、撤权零泄露与 RpcError 脱敏。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from websockets.asyncio.server import ServerConnection
from websockets.asyncio.server import serve as ws_serve

from hx_qqbot_sdk import (
    CardSpec,
    ErrorHandler,
    ErrorReportResult,
    EventEnvelope,
    HostClient,
    MessageTarget,
    PermissionLevel,
    PluginApp,
    PluginEnvConfig,
    RpcError,
    redact_error_text,
)


def _env(
    *,
    actor_level: PermissionLevel = PermissionLevel.USER,
    target: MessageTarget | None = None,
) -> EventEnvelope:
    return EventEnvelope(
        bot_id="bot-main",
        app_id="10203040",
        sandbox=False,
        event_id="EV_1",
        event_type="C2C_MESSAGE_CREATE",
        received_at="2026-12-08T07:00:00Z",
        event={"t": "C2C_MESSAGE_CREATE", "d": {"id": "M_1"}},
        source_target=target if target is not None else MessageTarget.c2c("OPENID_1"),
        actor_openid="OPENID_1",
        actor_level=actor_level,
        msg_id="M_1",
        text_content="/boom",
    )


def test_redact_lone_surrogates_quoted_cookies_and_json_newline_colon() -> None:
    """校验孤立 Unicode 代理字符不崩、带引号多段 Cookie 整段消费及 JSON 冒号后换行脱敏。"""
    # 1. 孤立代理字符不触发 UnicodeEncodeError 且仍能正确脱敏
    surrogate_text = "\ud800prefix stoken=surrogate_secret_1\udfff tail"
    out_surr = redact_error_text(surrogate_text, max_len=200)
    assert "surrogate_secret_1" not in out_surr
    assert "tail" in out_surr

    # 2. 带引号多段 Cookie（含未加引号的 `)` 字符）整段消费不截断残留
    raw_cookies = (
        'Cookie="a=1"; b=leak_after_first_quote\n'
        'Cookie=a="1;2"; b=leak_after_mid_quote\n'
        "Cookie=a=foo)bar; b=leak_after_rparen\n"
        'Set-Cookie: a="1;2"; b=leak_set_cookie_tail\n'
        '{Cookie="x=1"; y=leak_in_brace} safe_outside=ok\n'
        '{"stoken":\n  "nl_stoken_val", "cookie":\r\n  ["a]1", "nl_ck_val"], "ok": 1}'
    )
    cleaned = redact_error_text(raw_cookies, max_len=2000)
    for leak in (
        "a=1",
        "leak_after_first_quote",
        "1;2",
        "leak_after_mid_quote",
        "foo)bar",
        "leak_after_rparen",
        "leak_set_cookie_tail",
        "x=1",
        "leak_in_brace",
        "nl_stoken_val",
        "nl_ck_val",
    ):
        assert leak not in cleaned
    assert "safe_outside=ok" in cleaned
    assert '"ok": 1' in cleaned


async def test_revoked_admin_and_consent_allowed_false_fallback_cards() -> None:
    """校验撤权（pending+card_sent=False）不泄详情、consent_allowed=False 不渲染无效同意按钮。"""
    handler = ErrorHandler()

    class _StubClient:
        def __init__(self, result: ErrorReportResult) -> None:
            self._result = result
            self.cards: list[CardSpec] = []

        async def report_error(self, *_args: Any, **_kwargs: Any) -> ErrorReportResult:
            return self._result

        async def reply_card(self, _env: EventEnvelope, card: CardSpec) -> None:
            assert card.validate_enterprise() == []
            self.cards.append(card)

    # 1. 管理员已被撤权：宿主返回 pending + card_sent=False + consent_allowed=True -> 严禁泄详情
    revoked_client = _StubClient(
        ErrorReportResult.from_dict(
            {
                "incident_id": "inc-revoked",
                "consent_status": "pending",
                "card_sent": False,
                "consent_allowed": True,
            }
        )
    )
    await handler.handle_exception(
        revoked_client,
        _env(actor_level=PermissionLevel.ADMIN, target=MessageTarget.c2c("ADM_1")),
        command="/市集",
        exc=RuntimeError("internal db trace secret_xyz"),
        error_code="ERR_INTERNAL_99",
    )
    revoked_card = revoked_client.cards[-1]
    revoked_plain = revoked_card.render_plain_text()
    assert "出了点小问题" in revoked_card.title
    assert "ERR_INTERNAL_99" not in revoked_plain
    assert "internal db trace" not in revoked_plain
    assert "/上报 同意 inc-revoked" in revoked_plain
    assert any(
        btn.data == "host:err:consent:inc-revoked" for r in revoked_card.actions for btn in r
    )

    # 2. consent_allowed=False（如匿名工单）：绝不渲染无效的同意/拒绝按钮，但保留工单参考号
    anon_client = _StubClient(
        ErrorReportResult.from_dict(
            {
                "incident_id": "inc-anon-7",
                "consent_status": "pending",
                "card_sent": False,
                "consent_allowed": False,
            }
        )
    )
    await handler.handle_exception(
        anon_client,
        _env(actor_level=PermissionLevel.USER),
        command="/市集",
        exc=RuntimeError("boom"),
    )
    anon_card = anon_client.cards[-1]
    anon_plain = anon_card.render_plain_text()
    assert "inc-anon-7" in anon_plain
    assert "/上报 同意" not in anon_plain
    assert all(not btn.data.startswith("host:err:") for row in anon_card.actions for btn in row)

    # 3. 宿主明确确认 reported + diagnostic_level="admin"：
    #    - 即使旧信封为 SUPER_ADMIN（超管降权管理员），私聊仅按 admin 260 字符截断；
    #    - 公开群聊一律降级普通用户安全卡（零诊断详情与身份暴露）
    confirmed_res = ErrorReportResult.from_dict(
        {
            "incident_id": "inc-adm-1",
            "consent_status": "reported",
            "card_sent": False,
            "consent_allowed": False,
            "diagnostic_level": "admin",
        }
    )
    demoted_client = _StubClient(confirmed_res)
    await handler.handle_exception(
        demoted_client,
        _env(actor_level=PermissionLevel.SUPER_ADMIN, target=MessageTarget.c2c("SUP_1")),
        command="/市集",
        exc=RuntimeError("diag detail " + ("长诊断段-" * 120)),
        error_code="ERR_DIAG_1",
    )
    demoted_card = demoted_client.cards[-1]
    assert demoted_card.eyebrow == "管理员排障诊断"
    assert "ERR_DIAG_1" in demoted_card.render_plain_text()
    assert demoted_card.body_markdown is not None
    assert len(demoted_card.body_markdown) <= 260

    grp_client = _StubClient(confirmed_res)
    await handler.handle_exception(
        grp_client,
        _env(actor_level=PermissionLevel.SUPER_ADMIN, target=MessageTarget.group("GRP_1")),
        command="/市集",
        exc=RuntimeError("diag detail"),
        error_code="ERR_DIAG_1",
    )
    assert "出了点小问题" in grp_client.cards[-1].title
    assert "ERR_DIAG_1" not in grp_client.cards[-1].render_plain_text()


async def test_runtime_explicit_rpc_error_redacts_message_and_strips_data(
    tmp_path: Path,
) -> None:
    """校验 PluginRuntime 拦截显式 RpcError 时保留 code、脱敏 message 并清空 data。"""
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
                                    "id": "rpc-err-1",
                                    "method": "cron.trigger",
                                    "params": {
                                        "cron_id": "rpc_err_cron",
                                        "scheduled_at": "2026-12-08T07:00:00Z",
                                    },
                                }
                            )
                        )
                        await ws.send(
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "broken-str-1",
                                    "method": "cron.trigger",
                                    "params": {
                                        "cron_id": "broken_str_cron",
                                        "scheduled_at": "2026-12-08T07:00:00Z",
                                    },
                                }
                            )
                        )
                else:
                    host_frames[str(frame["id"])] = frame
                    if {"rpc-err-1", "broken-str-1"}.issubset(host_frames.keys()):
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

    class _BrokenStrError(Exception):
        def __str__(self) -> str:
            raise RuntimeError("boom inside __str__")

    @app.cron("rpc_err_cron", "*/5 * * * *")
    async def _rpc_err_cron(_client: HostClient, _params: Any) -> bool:
        raise RpcError(
            -32099,
            'denied stoken=rpc_msg_secret_1 Cookie="a=1"; b=rpc_msg_secret_2',
            data={"cookie": "rpc_data_secret_3"},
        )

    @app.cron("broken_str_cron", "*/5 * * * *")
    async def _broken_str_cron(_client: HostClient, _params: Any) -> bool:
        raise _BrokenStrError()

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

    err = host_frames["rpc-err-1"]["error"]
    assert err["code"] == -32099
    assert "rpc_msg_secret_1" not in err["message"]
    assert "rpc_msg_secret_2" not in err["message"]
    assert "data" not in err

    broken_err = host_frames["broken-str-1"]["error"]
    assert broken_err["code"] == -32603
    assert broken_err["message"] == "internal plugin error"


def test_redact_rfc6265_brackets_braces_and_outer_delimiters() -> None:
    """校验 RFC 6265 合法 `]`/`}` Cookie 值、行级外围定界与裸单字段零截断泄露。"""
    raw = (
        "Cookie: a=foo]bar; b=sec_rbrack_1\n"
        "Cookie: a=foo}bar; b=sec_rbrace_2\n"
        "Cookie=a=foo}; b=sec_rbrace_semi_3\n"
        "Cookie=a=foo]; b=sec_rbrack_semi_4\n"
        "[tag] Cookie: a=foo]bar; b=sec_tag_5\n"
        "can't parse Cookie: a=foo]bar; b=sec_apos_6\n"
        '{"error": "Cookie: a=foo}bar; b=sec_json_7", "code": 500}\n'
        '{"error": "Authorization: Bearer sec_auth_8", "ok": 1}\n'
        '{\\"error\\": \\"Cookie: a=foo}bar; b=sec_esc_9\\", \\"keep\\": 2}\n'
        '{"raw": "{\\"error\\": \\"Cookie: a=foo}bar; b=sec_nested_10\\", \\"keep2\\": 3}"}\n'
        "{Cookie=a=foo}bar; b=sec_brace_mid_11} safe_outside=ok1\n"
        "{Cookie=a=foo}; b=sec_brace_semi_12} safe_outside=ok2\n"
        "[Cookie=a=foo]bar; b=sec_brack_mid_13] safe_outside=ok3\n"
        "ltoken_v2=abc]def}ghi; ok=keep_single\n"
        "{ltoken_v2=sec_in_brace_14} ok=keep_brace\n"
        '{"err": "ltoken_v2=abc]def}ghi", "keep3": 4}\n'
        '{"err": "Cookie: ", "empty_ok": 5}'
    )
    cleaned = redact_error_text(raw, max_len=4000)
    for leak in (
        "foo]bar",
        "sec_rbrack_1",
        "foo}bar",
        "sec_rbrace_2",
        "sec_rbrace_semi_3",
        "sec_rbrack_semi_4",
        "sec_tag_5",
        "sec_apos_6",
        "sec_json_7",
        "sec_auth_8",
        "sec_esc_9",
        "sec_nested_10",
        "sec_brace_mid_11",
        "sec_brace_semi_12",
        "sec_brack_mid_13",
        "abc]def}ghi",
        "sec_in_brace_14",
    ):
        assert leak not in cleaned
    for kept in (
        "[tag] Cookie: ***",
        "can't parse Cookie: ***",
        '"code": 500',
        '"ok": 1',
        '\\"keep\\": 2',
        '\\"keep2\\": 3',
        "safe_outside=ok1",
        "safe_outside=ok2",
        "safe_outside=ok3",
        "ltoken_v2=***; ok=keep_single",
        "{ltoken_v2=***} ok=keep_brace",
        '"keep3": 4',
        '"empty_ok": 5',
    ):
        assert kept in cleaned


def test_redact_bare_single_amp_quote_angle_vs_query_context() -> None:
    """普通日志裸字段中的 `&`/`'`/`<`/`>` 全脱敏不截断，URL 查询参数与单引号字典边界保留。"""
    raw = (
        "ltoken_v2=abc&def'ghi<1>2; ok=keep_log\n"
        "{ltoken_v2=brace_a&brace_b'c<1>2} ok=keep_brace\n"
        "https://api.example/x?stoken=sec_a&ltoken_v2=sec_b&page=2\n"
        "a=1&stoken=form_sec_c&page=3\n"
        "<https://api.example/y?stoken=angle_sec_d#frag>\n"
        "<https://api.example/z?stoken=angle_sec_e>\n"
        "{'msg': 'ltoken_v2=dict_a&dict_b', 'ok': True}"
    )
    cleaned = redact_error_text(raw, max_len=2000)
    for leak in (
        "abc",
        "def",
        "ghi",
        "<1>2",
        "brace_a",
        "brace_b",
        "sec_a",
        "sec_b",
        "form_sec_c",
        "angle_sec_d",
        "angle_sec_e",
        "dict_a",
        "dict_b",
    ):
        assert leak not in cleaned
    for kept in (
        "ltoken_v2=***; ok=keep_log",
        "{ltoken_v2=***} ok=keep_brace",
        "https://api.example/x?stoken=***&ltoken_v2=***&page=2",
        "a=1&stoken=***&page=3",
        "<https://api.example/y?stoken=***#frag>",
        "<https://api.example/z?stoken=***>",
        "{'msg': 'ltoken_v2=***', 'ok': True}",
    ):
        assert kept in cleaned


def test_redact_bare_leading_bracket_brace_quote_cookie_octets() -> None:
    """裸凭据以 `[`/`{`/`'`/`"` 开头且含后续 cookie-octet 或未闭合时完整脱敏不漏尾部。"""
    raw = (
        "ltoken_v2=[abc]def; ok=keep_brk\n"
        "ltoken_v2=[abc]def]ghi; ok=keep_brk2\n"
        "ltoken_v2={abc}def; ok=keep_brc\n"
        "ltoken_v2='abc'def; ok=keep_sq\n"
        'token="q1"tail_after_dq; ok=keep_dq\n'
        "ltoken_v2=[abc; ok=keep_unclosed\n"
        "{ltoken_v2=[abc]def} ok=keep_outer\n"
        "{ltoken_v2={abc}def} ok=keep_outer_brc\n"
        "https://api.example/x?ltoken_v2=[abc]def&page=7\n"
        '{"cookie": ["a]1", "b=json_arr_sec"], "ok": 1}\n'
        'cookie=["a=arr_sec_1", "b=arr_sec_2"] ok=keep_arr\n'
        "token='single_q_sec', ok=keep_sq_struct\n"
        "{token='in_brace_sq_sec'} ok=keep_brace_sq\n"
        'cookies=["a=1", "b=2"] ok=keep_non_sensitive'
    )
    cleaned = redact_error_text(raw, max_len=3000)
    for leak in (
        "[abc]",
        "def",
        "ghi",
        "{abc}",
        "'abc'",
        "tail_after_dq",
        "json_arr_sec",
        "arr_sec_1",
        "arr_sec_2",
        "single_q_sec",
        "in_brace_sq_sec",
    ):
        assert leak not in cleaned
    for kept in (
        "ltoken_v2=***; ok=keep_brk",
        "ltoken_v2=***; ok=keep_brk2",
        "ltoken_v2=***; ok=keep_brc",
        "ltoken_v2=***; ok=keep_sq",
        "token=***; ok=keep_dq",
        "ltoken_v2=***; ok=keep_unclosed",
        "{ltoken_v2=***} ok=keep_outer",
        "{ltoken_v2=***} ok=keep_outer_brc",
        "https://api.example/x?ltoken_v2=***&page=7",
        '{"cookie": ["***"], "ok": 1}',
        'cookie=["***"] ok=keep_arr',
        "token='***', ok=keep_sq_struct",
        "{token='***'} ok=keep_brace_sq",
        'cookies=["a=1", "b=2"] ok=keep_non_sensitive',
    ):
        assert kept in cleaned
