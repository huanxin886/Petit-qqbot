"""《星布谷地》米游社菜单、扫码异常分级上报与 V8 报错处理单测。"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_TESTS_DIR = Path(__file__).resolve().parent
_SDK_SRC = _PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for _p in (str(_TESTS_DIR), str(_PLUGIN_DIR), str(_SDK_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hx_qqbot_sdk import (  # noqa: E402
    ActionType,
    ButtonStyle,
    CardSpec,
    DispatchOutcome,
    ErrorReportResult,
    EventEnvelope,
    RpcError,
)
from test_petit_core import FakeHostClient, make_dispatch, mock_mys_client  # noqa: E402

from petit_planet_pkg.app import build_app  # noqa: E402
from petit_planet_pkg.crypto_box import CookieCryptoBox  # noqa: E402
from petit_planet_pkg.handlers_info import (  # noqa: E402
    build_market_card,
    build_note_card,
    build_profile_card,
)
from petit_planet_pkg.mys_models import (  # noqa: E402
    MarketListing,
    MarketSnapshot,
    MysApiError,
    PlanetNote,
    PlanetProfile,
)
from petit_planet_pkg.store_helpers import (  # noqa: E402
    build_bind_guide_card,
    build_mys_error_card,
    redact_sensitive_text,
)


class ReportingFakeHostClient(FakeHostClient):
    """支持 `report_error` RPC 的内存伪宿主客户端，用于校验 V8 错误上报载荷。"""

    def __init__(self, data_dir: Path, *, fail_report: bool = False) -> None:
        super().__init__(data_dir)
        self.fail_report = fail_report
        self.reports: list[dict[str, Any]] = []
        self.report_event = asyncio.Event()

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
        if self.fail_report:
            raise RpcError(-32601, "error.report unavailable")
        self.reports.append(
            {
                "bot_id": envelope.bot_id,
                "actor_openid": envelope.actor_openid,
                "actor_level": str(envelope.effective_actor_level()),
                "command": command,
                "error_code": error_code,
                "error_summary": error_summary,
                "error_detail": error_detail,
                "send_card": send_card,
            }
        )
        self.report_event.set()
        return ErrorReportResult(
            incident_id=f"inc-{len(self.reports)}",
            consent_status="pending",
            card_sent=send_card,
        )


def _assert_buttons(card: CardSpec) -> list[tuple[str, str, bool | None, ButtonStyle]]:
    assert card.validate_enterprise() == []
    assert len(card.actions) >= 1
    primary_count = 0
    out: list[tuple[str, str, bool | None, ButtonStyle]] = []
    for row in card.actions:
        assert 1 <= len(row) <= 3
        for btn in row:
            assert btn.action_type == ActionType.COMMAND
            assert 1 <= len(btn.label) <= 16
            if btn.style == ButtonStyle.PRIMARY:
                primary_count += 1
            out.append((btn.label, btn.data, btn.enter, btn.style))
    assert primary_count <= 1
    return out


async def test_mys_alias_login_menu_and_account_info_buttons(tmp_path: Path) -> None:
    """校验 `/米友社` 别名、`/米游社` 双态按钮菜单及账号/市集/名片/便笺全部卡片按钮规范。"""
    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(crypto_box=box)
    host = FakeHostClient(tmp_path)

    wire = {entry.name: entry.to_wire_dict() for entry in app.commands}
    assert "/米友社" in wire["/米游社"]["aliases"]
    assert app._command_map["/米友社"] is app._command_map["/米游社"]

    await app._command_map["/米友社"].handler(host, make_dispatch("/米友社", "", kind="c2c"))
    unbound_card = host.cards[-1]
    assert unbound_card.title == "米游社登录与账号菜单"
    assert unbound_card.badge == "未绑定"
    assert len(unbound_card.actions) == 2
    unbound_btns = _assert_buttons(unbound_card)
    assert ("官方扫码登录", "/米游社 扫码", True, ButtonStyle.PRIMARY) in unbound_btns
    assert ("每日签到", "/米游社 签到", True, ButtonStyle.OUTLINE) in unbound_btns
    assert ("绑定状态", "/米游社 状态", True, ButtonStyle.SECONDARY) in unbound_btns
    assert ("私聊手动绑定", "/米游社 绑定 ", False, ButtonStyle.SECONDARY) in unbound_btns
    assert ("好星友市集", "/市集", True, ButtonStyle.SECONDARY) in unbound_btns
    assert ("繁星图鉴", "/图鉴", True, ButtonStyle.SECONDARY) in unbound_btns

    # 群聊内发送 `/米游社`（含菜单、扫码、绑定等子命令）一律静默忽略，不发送任何回复
    cards_before_group = len(host.cards)
    for grp_args in ("", "扫码", "绑定 ltoken_v2=leak"):
        out = await app._command_map["/米友社"].handler(
            host, make_dispatch("/米游社", grp_args, kind="group")
        )
        assert out == DispatchOutcome.ignored()
    assert len(host.cards) == cards_before_group

    # 损坏凭据态优雅降级为「需重绑」
    host.kv["user_cookie:user-openid-1"] = "corrupted-non-dict"
    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "", kind="c2c"))
    assert host.cards[-1].badge == "需重绑"
    _assert_buttons(host.cards[-1])

    # 已绑定态脱敏展示与按钮切换
    host.kv["user_cookie:user-openid-1"] = {
        "sealed": box.encrypt("ltuid_v2=88776655; ltoken_v2=super_secret_val", aad="user-openid-1"),
        "uid_masked": "88***55",
        "nickname": "星旅者",
        "summary": "ltuid=88***55",
    }
    await app._command_map["/米友社"].handler(
        host, make_dispatch("/米友社", "未知子指令", kind="c2c")
    )
    bound_card = host.cards[-1]
    assert bound_card.title == "米游社登录与账号菜单"
    assert bound_card.badge == "已绑定"
    bound_plain = bound_card.render_plain_text()
    assert "88***55" in bound_plain and "星旅者" in bound_plain
    assert "super_secret_val" not in bound_plain
    bound_btns = _assert_buttons(bound_card)
    assert ("星球名片", "/名片", True, ButtonStyle.SECONDARY) in bound_btns
    assert ("实时便笺", "/便笺", True, ButtonStyle.SECONDARY) in bound_btns
    assert ("解除绑定", "/米游社 解绑", True, ButtonStyle.DANGER) in bound_btns

    # KV 读取异常明确提示「状态异常」
    async def _boom_kv_get(_key: str) -> object:
        raise RpcError(-32010, "kv permission denied")

    host.kv_get = _boom_kv_get  # type: ignore[method-assign]
    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "", kind="c2c"))
    assert host.cards[-1].badge == "状态异常"
    _assert_buttons(host.cards[-1])

    raw_leak = (
        '{"stoken": "leak_json_tok"} Authorization: Bearer secret_b99 '
        "Cookie: ltuid_v2=1; ltoken_v2=leak_ck_456"
    )
    leaked_err = build_mys_error_card("每日签到", MysApiError(-500, raw_leak))
    leaked_text = leaked_err.render_plain_text()
    for secret in ("leak_json_tok", "secret_b99", "leak_ck_456"):
        assert secret not in leaked_text
        assert secret not in redact_sensitive_text(raw_leak)

    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING

    guide_btns = _assert_buttons(build_bind_guide_card("实时便笺", personal_only=True))
    assert ("一键扫码登录", "/米游社 扫码", True, ButtonStyle.PRIMARY) in guide_btns
    assert ("米游社菜单", "/米游社", True, ButtonStyle.OUTLINE) in guide_btns

    expired_btns = _assert_buttons(build_mys_error_card("每日签到", MysApiError(-100, "登录失效")))
    assert ("重新扫码登录", "/米游社 扫码", True, ButtonStyle.PRIMARY) in expired_btns

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "解绑", kind="c2c"))
    _assert_buttons(host.cards[-1])

    market_btns = _assert_buttons(
        build_market_card(
            MarketSnapshot(listings=(MarketListing("星露莓", 420, "STAR-88", "晴风"),)),
            crop_filter="星露莓",
        )
    )
    assert ("刷新市集", "/市集 星露莓", True, ButtonStyle.PRIMARY) in market_btns

    profile = PlanetProfile(
        role_id="5001",
        server="cn_gf01",
        nickname="星旅者",
        planet_name="浮光岛",
        level=18,
        active_days=30,
        stats=(),
        npcs=(("莫白", "挚友"),),
    )
    profile_btns = _assert_buttons(build_profile_card(profile, focus_npcs=False))
    assert ("刷新名片", "/名片 5001", True, ButtonStyle.PRIMARY) in profile_btns
    assert ("查看友邻", "/友邻 5001", True, ButtonStyle.OUTLINE) in profile_btns
    _assert_buttons(build_profile_card(profile, focus_npcs=True))

    note_btns = _assert_buttons(
        build_note_card(PlanetNote(role_id="5001", nickname="星旅者", items=(("体力", "160/200"),)))
    )
    assert ("刷新便笺", "/便笺", True, ButtonStyle.PRIMARY) in note_btns
    assert ("每日签到", "/米游社 签到", True, ButtonStyle.OUTLINE) in note_btns


async def test_qr_login_failure_report_fallback_and_expired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验扫码换票异常走 error.report、普通用户隐藏 retcode、管理员展示 retcode 与过期卡片。"""
    monkeypatch.setitem(sys.modules, "segno", None)

    def _fail_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "createQRLogin" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-f", "url": "https://user.miyoushe.com/qr-login/tk-f"},
                },
            )
        if "queryQRLoginStatus" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "status": "Confirmed",
                        "tokens": [{"token_type": 1, "token": "v2_stoken_secret"}],
                        "user_info": {"mid": "mid_1", "aid": "10086"},
                    },
                },
            )
        if "passport-api.mihoyo.com/account/auth/api/getCookieAccountInfoBySToken" in url:
            assert "stoken" not in str(req.url.query)
            return httpx.Response(
                200, json={"retcode": -100, "message": "stoken=v2_stoken_secret expired"}
            )
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)

    # 1. 宿主支持 report_error：直接上报 MYS_-100 且彻底脱敏 stoken
    app_rpc = build_app(
        mys_client=mock_mys_client(_fail_handler),
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=1.0,
    )
    rpc_host = ReportingFakeHostClient(tmp_path)
    await app_rpc._command_map["/米游社"].handler(
        rpc_host, make_dispatch("/米游社", "扫码", kind="c2c", actor_level="user")
    )
    await asyncio.wait_for(rpc_host.report_event.wait(), timeout=2.0)
    assert len(rpc_host.reports) == 1
    assert rpc_host.reports[0]["command"] == "/米游社"
    assert rpc_host.reports[0]["error_code"] == "MYS_-100"
    assert rpc_host.reports[0]["send_card"] is True
    assert "v2_stoken_secret" not in rpc_host.reports[0]["error_detail"]
    assert "v2_stoken_secret" not in rpc_host.reports[0]["error_summary"]

    # 2. 宿主无 report_error 回退：拿不到宿主实时授权时无论普通用户或管理员均不暴露内部 retcode
    app_user = build_app(
        mys_client=mock_mys_client(_fail_handler),
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=1.0,
    )
    host_user = FakeHostClient(tmp_path)
    await app_user._command_map["/米游社"].handler(
        host_user, make_dispatch("/米游社", "扫码", kind="c2c", actor_level="user")
    )
    host_user.reply_event.clear()
    await asyncio.wait_for(host_user.reply_event.wait(), timeout=2.0)
    assert "出了点小问题" in host_user.cards[-1].title
    user_fail_text = host_user.cards[-1].render_plain_text()
    assert "-100" not in user_fail_text
    assert "v2_stoken_secret" not in user_fail_text

    app_admin = build_app(
        mys_client=mock_mys_client(_fail_handler),
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=1.0,
    )
    host_admin = FakeHostClient(tmp_path)
    await app_admin._command_map["/米游社"].handler(
        host_admin, make_dispatch("/米游社", "扫码", kind="c2c", actor_level="admin")
    )
    host_admin.reply_event.clear()
    await asyncio.wait_for(host_admin.reply_event.wait(), timeout=2.0)
    assert "出了点小问题" in host_admin.cards[-1].title
    admin_fail_text = host_admin.cards[-1].render_plain_text()
    assert "-100" not in admin_fail_text and "v2_stoken_secret" not in admin_fail_text

    # 3. 二维码过期卡片
    def _exp_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "createQRLogin" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-e", "url": "https://user.miyoushe.com/qr-login/tk-e"},
                },
            )
        if "queryQRLoginStatus" in url:
            return httpx.Response(200, json={"retcode": -106, "message": "expired"})
        raise AssertionError(f"unexpected url: {url}")

    app_exp = build_app(
        mys_client=mock_mys_client(_exp_handler),
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=1.0,
    )
    host_exp = FakeHostClient(tmp_path)
    await app_exp._command_map["/米游社"].handler(
        host_exp, make_dispatch("/米游社", "扫码", kind="c2c")
    )
    host_exp.reply_event.clear()
    await asyncio.wait_for(host_exp.reply_event.wait(), timeout=2.0)
    assert host_exp.cards[-1].badge == "已过期"


async def test_v8_tiered_error_reporting_for_qr_signin_market_profile_note(
    tmp_path: Path,
) -> None:
    """校验扫码建单、签到、市集、名片、便笺的网络/未知异常统一走 V8 上报与分级回退。"""

    def _boom_network(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream down stoken=net_leak_999", request=req)

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_boom_network), crypto_box=box)

    def _seed_cookie(target_host: FakeHostClient) -> None:
        target_host.kv["user_cookie:user-openid-1"] = {
            "sealed": box.encrypt("ltuid_v2=11223344; ltoken_v2=lt_ok", aad="user-openid-1"),
            "role_id": "5001",
            "region": "cn_gf01",
            "nickname": "微光",
        }

    # 1. 支持 report_error 的宿主：5 条路径均通过 error.report 上报且释放扫码会话锁
    rpc_host = ReportingFakeHostClient(tmp_path)
    _seed_cookie(rpc_host)

    await app._command_map["/米游社"].handler(
        rpc_host, make_dispatch("/米游社", "扫码", kind="c2c")
    )
    assert rpc_host.released_sessions == ["bot-main:petit_qr:user-openid-1"]
    await app._command_map["/米游社"].handler(rpc_host, make_dispatch("/米游社", "签到", kind="c2c"))
    await app._command_map["/市集"].handler(rpc_host, make_dispatch("/市集"))
    await app._command_map["/名片"].handler(rpc_host, make_dispatch("/名片"))
    await app._command_map["/便笺"].handler(rpc_host, make_dispatch("/便笺"))

    assert [r["command"] for r in rpc_host.reports] == [
        "/米游社 扫码",
        "/米游社 签到",
        "/市集",
        "/名片",
        "/便笺",
    ]
    for rep in rpc_host.reports:
        assert rep["send_card"] is True
        assert "net_leak_999" not in rep["error_summary"]
        assert "net_leak_999" not in rep["error_detail"]

    # 2. 不支持 report_error（或调用失败）：无论普通用户还是私聊管理员均退回安全提示，绝不泄详情
    fb_host = ReportingFakeHostClient(tmp_path, fail_report=True)
    _seed_cookie(fb_host)

    await app._command_map["/市集"].handler(fb_host, make_dispatch("/市集", actor_level="user"))
    user_plain = fb_host.cards[-1].render_plain_text()
    assert "出了点小问题" in user_plain
    assert "ConnectError" not in user_plain
    assert "net_leak_999" not in user_plain

    await app._command_map["/便笺"].handler(
        fb_host, make_dispatch("/便笺", kind="c2c", actor_level="admin")
    )
    unreach_admin_plain = fb_host.cards[-1].render_plain_text()
    assert "出了点小问题" in unreach_admin_plain
    assert "NOTE_FETCH_CONNECTERROR" not in unreach_admin_plain
    assert "net_leak_999" not in unreach_admin_plain

    # 3. 宿主明确确认 reported + diagnostic_level="admin" 且 card_sent=False：
    #    私聊管理员见详情，公开群聊降级普通安全卡
    class _ConfirmedNoCardHost(ReportingFakeHostClient):
        async def report_error(self, envelope: EventEnvelope, **kwargs: Any) -> ErrorReportResult:
            res = await super().report_error(envelope, **kwargs)
            return ErrorReportResult(
                incident_id=res.incident_id,
                consent_status="reported",
                card_sent=False,
                consent_allowed=False,
                diagnostic_level="admin",
            )

    confirmed_host = _ConfirmedNoCardHost(tmp_path)
    _seed_cookie(confirmed_host)
    await app._command_map["/便笺"].handler(
        confirmed_host, make_dispatch("/便笺", kind="group", actor_level="admin")
    )
    grp_admin_plain = confirmed_host.cards[-1].render_plain_text()
    assert "出了点小问题" in confirmed_host.cards[-1].title
    assert "NOTE_FETCH_CONNECTERROR" not in grp_admin_plain
    assert "net_leak_999" not in grp_admin_plain

    await app._command_map["/便笺"].handler(
        confirmed_host, make_dispatch("/便笺", kind="c2c", actor_level="admin")
    )
    admin_plain = confirmed_host.cards[-1].render_plain_text()
    assert "NOTE_FETCH_CONNECTERROR" in admin_plain
    assert "net_leak_999" not in admin_plain
