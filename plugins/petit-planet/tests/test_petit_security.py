"""《星布谷地》安全加固专项单测：凭据防回显、Cookie 校验、竞态取消、锁释放与连续轮询故障。"""

from __future__ import annotations

import asyncio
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

from hx_qqbot_sdk import CardSpec, ErrorReportResult, EventEnvelope  # noqa: E402
from test_petit_core import FakeHostClient, make_dispatch, mock_mys_client  # noqa: E402
from test_petit_mys_menu import ReportingFakeHostClient  # noqa: E402

from petit_planet_pkg.app import build_app  # noqa: E402
from petit_planet_pkg.crypto_box import CookieCryptoBox  # noqa: E402
from petit_planet_pkg.mys_models import (  # noqa: E402
    ExchangedCredentials,
    MysApiError,
    QrLoginSession,
    QrPollResult,
)
from petit_planet_pkg.mys_public import _extract_response_cookies  # noqa: E402
from petit_planet_pkg.store_helpers import build_mys_error_card  # noqa: E402


def test_credential_dataclass_repr_redacts_secrets() -> None:
    """敏感数据类 repr 绝不泄露 ticket/url/stoken/cookie。"""
    sess = QrLoginSession(
        ticket="tk_secret_1",
        url="https://user.miyoushe.com/qr?ticket=tk_secret_1",
        device_id="dev-1",
    )
    poll = QrPollResult(
        status="Confirmed",
        stoken="stoken_secret_2",
        mid="mid_1",
        aid="10086",
        cookie="ltoken_v2=ck_secret_3",
    )
    creds = ExchangedCredentials(cookie="cookie_token_v2=ck_secret_4", uid="10086")

    for secret, obj in (
        ("tk_secret_1", sess),
        ("stoken_secret_2", poll),
        ("ck_secret_3", poll),
        ("ck_secret_4", creds),
    ):
        assert secret not in repr(obj)


def test_extract_response_cookies_handles_conflict_expiry_and_domain() -> None:
    """校验多 Path 不冲突、Path=/other 拒绝、RFC 6265 跨主域拒绝及同响应 Max-Age=0 删除覆盖。"""
    req = httpx.Request("POST", "https://passport-api.miyoushe.com/account/queryQRLoginStatus")
    resp = httpx.Response(
        200,
        request=req,
        headers=[
            ("set-cookie", "ltoken_v2=val_root; Path=/; Domain=.miyoushe.com; Max-Age=3600"),
            ("set-cookie", "ltoken_v2=val_sub; Path=/account; Domain=.miyoushe.com; Max-Age=3600"),
            ("set-cookie", "ltuid_v2=wrong_path; Path=/other; Domain=.miyoushe.com; Max-Age=3600"),
            ("set-cookie", "stoken=cross_dom_bad; Path=/; Domain=.mihoyo.com; Max-Age=3600"),
            (
                "set-cookie",
                "ltoken=cross_host_bad; Path=/; Domain=api-takumi.mihoyo.com; Max-Age=3600",
            ),
            ("set-cookie", "tracking_id=non_allowlist; Path=/; Domain=.miyoushe.com; Max-Age=3600"),
            # 先写后删：同 (domain, path, name) 的 Max-Age=0 与过期 Expires 必须删除先前旧值
            ("set-cookie", "cookie_token=old_ct; Path=/; Domain=.miyoushe.com; Max-Age=3600"),
            ("set-cookie", "cookie_token=old_ct; Path=/; Domain=.miyoushe.com; Max-Age=0"),
            ("set-cookie", "account_id=old_aid; Path=/; Domain=.miyoushe.com; Max-Age=3600"),
            (
                "set-cookie",
                "account_id=old_aid; Path=/; Domain=.miyoushe.com; "
                "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            ),
            ("set-cookie", "stoken_v2=bad_1; Path=/; Domain=evil.com; Max-Age=3600"),
            ("set-cookie", "mid=bad_2; Path=/; Domain=evilmiyoushe.com; Max-Age=3600"),
            # RFC 6265 §4.1.2.2：有效正整数 Max-Age 优先于过去的 Expires，Cookie 必须保留
            (
                "set-cookie",
                "account_id_v2=keep_by_max_age; Path=/; Domain=.miyoushe.com; "
                "Max-Age=600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            ),
            ("set-cookie", "cookie_token_v2=ok_ct; Path=/; Max-Age=3600"),
        ],
    )
    extracted = _extract_response_cookies(resp)
    assert extracted["ltoken_v2"] in ("val_root", "val_sub")
    assert extracted["cookie_token_v2"] == "ok_ct"
    assert extracted["account_id_v2"] == "keep_by_max_age"
    assert "ltuid_v2" not in extracted
    assert "stoken" not in extracted
    assert "ltoken" not in extracted
    assert "tracking_id" not in extracted
    assert "cookie_token" not in extracted
    assert "account_id" not in extracted
    assert "stoken_v2" not in extracted
    assert "mid" not in extracted


async def test_qr_url_origin_validation_and_empty_exchange_and_expired_cookie() -> None:
    """校验扫码 URL 白名单、401/403 拒存、空认证令牌拒存、畸形 tokens 校验与空换票拒绝。"""
    for bad_url in ("https://evil.example/qr", "http://user.miyoushe.com/qr"):
        mys_bad = mock_mys_client(
            lambda _req, u=bad_url: httpx.Response(
                200, json={"retcode": 0, "data": {"ticket": "tk", "url": u}}
            )
        )
        with pytest.raises(MysApiError, match="扫码地址来源异常"):
            await mys_bad.create_qr_login()

    # query_qr_login 遇到非 list / 非 dict 的 tokens 必须抛 MysApiError 而非 TypeError
    for bad_tokens in ("invalid-str", [123]):
        mys_bad_tok = mock_mys_client(
            lambda _req, bt=bad_tokens: httpx.Response(
                200, json={"retcode": 0, "data": {"status": "Confirmed", "tokens": bt}}
            )
        )
        with pytest.raises(MysApiError, match="扫码响应格式异常"):
            await mys_bad_tok.query_qr_login("tk", "dev-1")

    # build_credentials_from_cookie 遇到 -100 或 HTTP 401/403 必须上抛拒绝落盘
    mys_exp = mock_mys_client(
        lambda _req: httpx.Response(200, json={"retcode": -100, "message": "not login"})
    )
    with pytest.raises(MysApiError) as exp_err:
        await mys_exp.build_credentials_from_cookie("ltoken_v2=expired_tok", uid="10086")
    assert exp_err.value.is_auth_expired

    for status in (401, 403):
        mys_http_deny = mock_mys_client(
            lambda req, st=status: httpx.Response(st, request=req, text="denied")
        )
        with pytest.raises(MysApiError, match="凭据鉴权被拒绝") as deny_err:
            await mys_http_deny.build_credentials_from_cookie("ltoken_v2=bad_tok", uid="10086")
        assert deny_err.value.is_auth_expired

    # 空认证令牌 Cookie 必须拒绝
    with pytest.raises(MysApiError, match="缺少有效认证令牌"):
        await mys_exp.build_credentials_from_cookie("ltuid_v2=10086; ltoken_v2= ;", uid="10086")

    # exchange_stoken 返回空 cookie_token 和空 ltoken 必须拒绝
    mys_empty = mock_mys_client(
        lambda _req: httpx.Response(200, json={"retcode": 0, "data": {"uid": "10086"}})
    )
    with pytest.raises(MysApiError, match="换票未返回有效令牌"):
        await mys_empty.exchange_stoken("st_1", "mid_1", "10086")


async def test_unbind_and_manual_bind_cancel_inflight_qr_without_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验解绑与手动绑定递增代际并取消在途扫码，旧扫码不得写回 KV 或发绑定成功卡。"""
    monkeypatch.setitem(sys.modules, "segno", None)
    confirm_gate = asyncio.Event()
    role_started = asyncio.Event()

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "createQRLogin" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-race", "url": "https://user.miyoushe.com/qr/race"},
                },
            )
        if "queryQRLoginStatus" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"status": "Confirmed", "user_info": {"mid": "m1", "aid": "88001"}},
                },
                headers=[("set-cookie", "ltoken_v2=old_qr_tok; Path=/; Max-Age=3600")],
            )
        if "getUserGameRolesByCookie" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"list": []}})
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    mys = mock_mys_client(_handler)
    orig_build = mys.build_credentials_from_cookie

    async def _slow_build(cookie: str, *, uid: str = "") -> ExchangedCredentials:
        role_started.set()
        await confirm_gate.wait()
        return await orig_build(cookie, uid=uid)

    mys.build_credentials_from_cookie = _slow_build  # type: ignore[method-assign]
    app = build_app(mys_client=mys, crypto_box=box, qr_poll_interval=0.01, qr_timeout_seconds=2.0)
    host = FakeHostClient(tmp_path)

    # 1. 启动扫码，在换票/补角色阶段执行 /米游社 解绑 -> 不得落盘且不发已绑定卡
    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "扫码", kind="c2c"))
    await asyncio.wait_for(role_started.wait(), timeout=2.0)
    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "解绑", kind="c2c"))
    confirm_gate.set()
    await asyncio.sleep(0.05)
    assert "user_cookie:user-openid-1" not in host.kv
    assert all(card.badge != "已绑定" for card in host.cards)

    # 2. 再次启动扫码，在途中执行手动绑定 -> 手动凭据不得被旧扫码覆盖
    confirm_gate.clear()
    role_started.clear()
    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "扫码", kind="c2c"))
    await asyncio.wait_for(role_started.wait(), timeout=2.0)
    await app._command_map["/米游社"].handler(
        host,
        make_dispatch("/米游社", "绑定 ltuid_v2=77001; ltoken_v2=manual_tok", kind="c2c"),
    )
    confirm_gate.set()
    await asyncio.sleep(0.05)
    stored = host.kv["user_cookie:user-openid-1"]
    assert box.decrypt(stored["sealed"], aad="user-openid-1") == (
        "ltuid_v2=77001; ltoken_v2=manual_tok"
    )


async def test_qr_lease_release_on_reply_error_and_poll_fault_threshold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验发卡失败必释会话锁、连续 5 次轮询故障上报而非伪装过期、card_sent=False 回退。"""
    monkeypatch.setitem(sys.modules, "segno", None)
    box = CookieCryptoBox.from_env_or_dir(tmp_path)

    # 1. 创建扫码成功但 reply_card 抛错 -> 必须释放 lease_token
    mys_ok = mock_mys_client(
        lambda _req: httpx.Response(
            200,
            json={
                "retcode": 0,
                "data": {"ticket": "tk-lease", "url": "https://user.miyoushe.com/qr/lease"},
            },
        )
    )
    app_lease = build_app(mys_client=mys_ok, crypto_box=box, qr_poll_interval=0.01)

    class _FailFirstReplyHost(ReportingFakeHostClient):
        def __init__(self, data_dir: Path) -> None:
            super().__init__(data_dir)
            self._failed_once = False

        async def reply_card(self, envelope: EventEnvelope, card: CardSpec, **kw: Any) -> Any:
            if not self._failed_once:
                self._failed_once = True
                raise RuntimeError("send failed")
            return await super().reply_card(envelope, card, **kw)

    lease_host = _FailFirstReplyHost(tmp_path)
    await app_lease._command_map["/米游社"].handler(
        lease_host, make_dispatch("/米游社", "扫码", kind="c2c")
    )
    assert lease_host.acquired_sessions == ["bot-main:petit_qr:user-openid-1"]
    assert lease_host.released_sessions == ["bot-main:petit_qr:user-openid-1"]
    assert len(lease_host.reports) == 1

    # 2. 轮询连续故障 5 次 -> 中止并上报（不伪装过期），且 card_sent=False 时回退本地发卡
    def _poll_boom(req: httpx.Request) -> httpx.Response:
        if "createQRLogin" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-poll", "url": "https://user.miyoushe.com/qr/poll"},
                },
            )
        raise httpx.ConnectError("poll boom", request=req)

    class _NoCardReportHost(ReportingFakeHostClient):
        def __init__(self, data_dir: Path, *, consent_allowed: bool = True) -> None:
            super().__init__(data_dir)
            self._consent_allowed = consent_allowed

        async def report_error(self, envelope: EventEnvelope, **kwargs: Any) -> ErrorReportResult:
            res = await super().report_error(envelope, **kwargs)
            return ErrorReportResult(
                incident_id=res.incident_id,
                consent_status=res.consent_status,
                card_sent=False,
                consent_allowed=self._consent_allowed,
            )

    app_poll = build_app(
        mys_client=mock_mys_client(_poll_boom),
        crypto_box=box,
        qr_poll_interval=0.005,
        qr_timeout_seconds=5.0,
    )
    poll_host = _NoCardReportHost(tmp_path, consent_allowed=True)
    await app_poll._command_map["/米游社"].handler(
        poll_host, make_dispatch("/米游社", "扫码", kind="c2c", actor_level="user")
    )
    poll_host.reply_event.clear()
    await asyncio.wait_for(poll_host.reply_event.wait(), timeout=2.0)
    assert len(poll_host.reports) == 1
    assert "qr_poll" in poll_host.reports[0]["error_detail"]
    poll_card = poll_host.cards[-1]
    assert poll_card.badge != "已过期"
    assert "inc-1" in poll_card.render_plain_text()
    assert any(btn.data == "host:err:consent:inc-1" for r in poll_card.actions for btn in r)

    # 3. 扫码确认但缺少凭据字段 -> 同样走 error.report，consent_allowed=False 时不发无效同意按钮
    def _missing_creds(req: httpx.Request) -> httpx.Response:
        if "createQRLogin" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-miss", "url": "https://user.miyoushe.com/qr/miss"},
                },
            )
        return httpx.Response(200, json={"retcode": 0, "data": {"status": "Confirmed"}})

    app_miss = build_app(
        mys_client=mock_mys_client(_missing_creds),
        crypto_box=box,
        qr_poll_interval=0.005,
        qr_timeout_seconds=2.0,
    )
    miss_host = _NoCardReportHost(tmp_path, consent_allowed=False)
    await app_miss._command_map["/米游社"].handler(
        miss_host, make_dispatch("/米游社", "扫码", kind="c2c", actor_level="user")
    )
    miss_host.reply_event.clear()
    await asyncio.wait_for(miss_host.reply_event.wait(), timeout=2.0)
    assert len(miss_host.reports) == 1
    assert "qr_missing_credentials" in miss_host.reports[0]["error_detail"]
    miss_card = miss_host.cards[-1]
    assert "inc-1" in miss_card.render_plain_text()
    assert all(not btn.data.startswith("host:err:") for r in miss_card.actions for btn in r)


async def test_public_cmds_v8_error_handling_and_retcode_admin_gate(tmp_path: Path) -> None:
    """校验 /图鉴 /公告 /兑换码 统一走 V8 报错不漏原文，且 retcode 仅对管理员可见。"""
    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(
        mys_client=mock_mys_client(
            lambda req: (_ for _ in ()).throw(httpx.ConnectError("raw_secret_exc_42", request=req))
        ),
        crypto_box=box,
    )
    host = FakeHostClient(tmp_path)
    for cmd, args in (("/公告", ""), ("/兑换码", "")):
        await app._command_map[cmd].handler(host, make_dispatch(cmd, args, actor_level="user"))
        plain = host.cards[-1].render_plain_text()
        assert "出了点小问题" in plain
        assert "raw_secret_exc_42" not in plain

    # build_mys_error_card 仅私聊管理员显示 retcode；群聊管理员与普通用户均隐藏
    user_err = build_mys_error_card(
        "每日签到", MysApiError(-100, "expired"), is_admin=False, is_private=True
    )
    grp_admin_err = build_mys_error_card(
        "每日签到", MysApiError(-100, "expired"), is_admin=True, is_private=False
    )
    priv_admin_err = build_mys_error_card(
        "每日签到", MysApiError(-100, "expired"), is_admin=True, is_private=True
    )
    assert "-100" not in user_err.render_plain_text()
    assert "-100" not in grp_admin_err.render_plain_text()
    assert "-100" in priv_admin_err.render_plain_text()

    # 签到风控卡同样仅对私聊管理员显示错误码，群聊管理员严禁展示 retcode
    app_cap = build_app(
        mys_client=mock_mys_client(
            lambda _req: httpx.Response(
                200, json={"retcode": 1034, "message": "验证码校验失败", "data": {"is_risk": True}}
            )
        ),
        crypto_box=box,
    )
    cap_host = FakeHostClient(tmp_path)
    cap_host.kv["user_cookie:user-openid-1"] = {
        "sealed": box.encrypt("ltuid_v2=1122; cookie_token_v2=ct_1", aad="user-openid-1")
    }
    await app_cap._command_map["/米游社"].handler(
        cap_host, make_dispatch("/米游社", "签到", kind="c2c", actor_level="user")
    )
    assert "1034" not in cap_host.cards[-1].render_plain_text()
    await app_cap._command_map["/米游社"].handler(
        cap_host, make_dispatch("/米游社", "签到", kind="group", actor_level="admin")
    )
    assert "1034" not in cap_host.cards[-1].render_plain_text()
    await app_cap._command_map["/米游社"].handler(
        cap_host, make_dispatch("/米游社", "签到", kind="c2c", actor_level="admin")
    )
    assert "1034" in cap_host.cards[-1].render_plain_text()


async def test_bind_401_empty_token_unbind_race_and_qr_poll_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验手动绑定 401 拒存、空令牌拒存、校验期间解绑不复活 KV 及扫码轮询超时不落盘。"""
    monkeypatch.setitem(sys.modules, "segno", None)
    box = CookieCryptoBox.from_env_or_dir(tmp_path)

    # 1. 手动绑定空令牌 & HTTP 401 拒存
    app_401 = build_app(
        mys_client=mock_mys_client(lambda req: httpx.Response(401, request=req, text="denied")),
        crypto_box=box,
    )
    host_401 = FakeHostClient(tmp_path)
    await app_401._command_map["/米游社"].handler(
        host_401, make_dispatch("/米游社", "绑定 ltuid_v2=123; ltoken_v2= ;", kind="c2c")
    )
    assert host_401.cards[-1].badge == "格式无效"
    assert "user_cookie:user-openid-1" not in host_401.kv

    await app_401._command_map["/米游社"].handler(
        host_401, make_dispatch("/米游社", "绑定 ltuid_v2=123; ltoken_v2=bad_tok", kind="c2c")
    )
    assert host_401.cards[-1].badge == "需重新登录"
    assert "user_cookie:user-openid-1" not in host_401.kv

    # 2. 手动绑定校验期间并发解绑 -> 锁内复查代际后取消保存，不复活已删 KV
    bind_gate = asyncio.Event()
    bind_started = asyncio.Event()
    mys_race = mock_mys_client(
        lambda _req: httpx.Response(200, json={"retcode": 0, "data": {"list": []}})
    )

    async def _slow_roles(_cookie: str) -> list[Any]:
        bind_started.set()
        await bind_gate.wait()
        return []

    mys_race.get_user_game_roles = _slow_roles  # type: ignore[method-assign]
    app_race = build_app(mys_client=mys_race, crypto_box=box)
    host_race = FakeHostClient(tmp_path)
    bind_task = asyncio.create_task(
        app_race._command_map["/米游社"].handler(
            host_race,
            make_dispatch("/米游社", "绑定 ltuid_v2=555; ltoken_v2=race_tok", kind="c2c"),
        )
    )
    await asyncio.wait_for(bind_started.wait(), timeout=2.0)
    await app_race._command_map["/米游社"].handler(
        host_race, make_dispatch("/米游社", "解绑", kind="c2c")
    )
    bind_gate.set()
    await asyncio.wait_for(bind_task, timeout=2.0)
    assert "user_cookie:user-openid-1" not in host_race.kv
    assert host_race.cards[-1].badge == "已取消"

    # 3. 扫码轮询超过 deadline 才返回 Confirmed -> 视为过期绝不落盘
    def _qr_create_only(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "retcode": 0,
                "data": {"ticket": "tk-late", "url": "https://user.miyoushe.com/qr/late"},
            },
        )

    mys_late = mock_mys_client(_qr_create_only)

    async def _late_poll(_ticket: str, _dev: str) -> QrPollResult:
        await asyncio.sleep(0.25)
        return QrPollResult(status="Confirmed", aid="99", cookie="ltoken_v2=late_tok")

    mys_late.query_qr_login = _late_poll  # type: ignore[method-assign]
    app_late = build_app(
        mys_client=mys_late,
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=0.08,
    )
    host_late = FakeHostClient(tmp_path)
    await app_late._command_map["/米游社"].handler(
        host_late, make_dispatch("/米游社", "扫码", kind="c2c")
    )
    host_late.reply_event.clear()
    await asyncio.wait_for(host_late.reply_event.wait(), timeout=2.0)
    assert host_late.cards[-1].badge == "已过期"
    assert "user_cookie:user-openid-1" not in host_late.kv


async def test_concurrent_qr_creation_guard_cap_and_prestart_cancel_releases_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验并发双扫码建单拦截、建单期计入并发上限及任务启动前 cancel() 必释放会话锁。"""
    monkeypatch.setitem(sys.modules, "segno", None)
    box = CookieCryptoBox.from_env_or_dir(tmp_path)

    create_gate = asyncio.Event()
    create_started = asyncio.Event()
    create_calls = 0

    mys = mock_mys_client(
        lambda _req: httpx.Response(200, json={"retcode": 0, "data": {"status": "Created"}})
    )

    async def _slow_create(_device_id: str | None = None) -> QrLoginSession:
        nonlocal create_calls
        create_calls += 1
        create_started.set()
        await create_gate.wait()
        return QrLoginSession(
            ticket=f"tk-{create_calls}",
            url=f"https://user.miyoushe.com/qr/{create_calls}",
            device_id="dev-c",
        )

    mys.create_qr_login = _slow_create  # type: ignore[method-assign]
    app = build_app(
        mys_client=mys,
        crypto_box=box,
        qr_poll_interval=0.5,
        qr_timeout_seconds=2.0,
        max_concurrent_qr=1,
    )
    host = FakeHostClient(tmp_path)

    # 1. user-A 开始建单（阻塞在 create_qr_login）时，同步已占满并发上限 1
    t1 = asyncio.create_task(
        app._command_map["/米游社"].handler(
            host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-A")
        )
    )
    await asyncio.wait_for(create_started.wait(), timeout=2.0)

    # 同用户并发第二次扫码 -> 立即被拒绝，不重复调 create_qr_login
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-A")
    )
    assert host.cards[-1].badge == "等待确认"

    # 另一用户并发扫码 -> 建单期已计入 max_concurrent_qr=1，立即提示请稍候
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-B")
    )
    assert host.cards[-1].badge == "请稍候"
    assert create_calls == 1

    # 2. 放行建单后，在后台任务尚未进入 try/finally 前立即解绑/cancel -> 必须释放会话锁且仅一次
    create_gate.set()
    await asyncio.wait_for(t1, timeout=2.0)
    # t1 刚 create_task 返回，后台协程尚未获得事件循环调度，此时直接解绑触发启动前 cancel
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "解绑", kind="c2c", openid="user-A")
    )
    await asyncio.sleep(0.05)
    assert host.acquired_sessions == ["bot-main:petit_qr:user-A"]
    assert host.released_sessions == ["bot-main:petit_qr:user-A"]

    # 3. 解绑与 acquire_session() 交错：解绑发生时 lease_token 尚未返回，迟到令牌必须 100% 释放
    from hx_qqbot_sdk import SessionAcquireResult

    acq_started = asyncio.Event()
    acq_gate = asyncio.Event()

    class _SlowAcquireHost(FakeHostClient):
        async def acquire_session(
            self, session_key: str, ttl_seconds: int, *, metadata: Any = None
        ) -> SessionAcquireResult:
            acq_started.set()
            await acq_gate.wait()
            return await super().acquire_session(session_key, ttl_seconds, metadata=metadata)

    late_host = _SlowAcquireHost(tmp_path)
    app_late_acq = build_app(
        mys_client=mock_mys_client(
            lambda _req: httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-x", "url": "https://user.miyoushe.com/qr/x"},
                },
            )
        ),
        crypto_box=box,
    )
    qr_task = asyncio.create_task(
        app_late_acq._command_map["/米游社"].handler(
            late_host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-late")
        )
    )
    await asyncio.wait_for(acq_started.wait(), timeout=2.0)
    await app_late_acq._command_map["/米游社"].handler(
        late_host, make_dispatch("/米游社", "解绑", kind="c2c", openid="user-late")
    )
    acq_gate.set()
    await asyncio.wait_for(qr_task, timeout=2.0)
    assert late_host.acquired_sessions == ["bot-main:petit_qr:user-late"]
    assert late_host.released_sessions == ["bot-main:petit_qr:user-late"]


def test_extract_response_cookies_rfc6265_max_age_syntax() -> None:
    """RFC 6265 §5.2.2：拒绝 `+3600`/`3_600`/`-`/Unicode 数字等非法 Max-Age，回退 Expires。"""
    from petit_planet_pkg.mys_public import _RFC6265_MAX_AGE_RE

    assert _RFC6265_MAX_AGE_RE.fullmatch("３６００") is None
    assert _RFC6265_MAX_AGE_RE.fullmatch("+3600") is None
    assert _RFC6265_MAX_AGE_RE.fullmatch("3_600") is None
    assert _RFC6265_MAX_AGE_RE.fullmatch("-") is None
    assert _RFC6265_MAX_AGE_RE.fullmatch("-1") is not None

    req = httpx.Request("POST", "https://passport-api.miyoushe.com/account/queryQRLoginStatus")
    dom = "Path=/; Domain=.miyoushe.com"
    past = "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    resp = httpx.Response(
        200,
        request=req,
        headers=[
            ("set-cookie", f"ltoken_v2=bad_plus; {dom}; Max-Age=+3600; {past}"),
            ("set-cookie", f"stoken=bad_under; {dom}; Max-Age=3_600; {past}"),
            ("set-cookie", f"ltoken=bad_dash; {dom}; Max-Age=-; {past}"),
            ("set-cookie", f"account_id_v2=sess_ok; {dom}; Max-Age=3_600"),
            ("set-cookie", f"cookie_token_v2=ok_pos; {dom}; Max-Age=3600; {past}"),
            ("set-cookie", f"cookie_token=drop_zero; {dom}; Max-Age=3600"),
            ("set-cookie", f"cookie_token=drop_zero; {dom}; Max-Age=0"),
            ("set-cookie", f"account_id=drop_neg; {dom}; Max-Age=3600"),
            ("set-cookie", f"account_id=drop_neg; {dom}; Max-Age=-1"),
        ],
    )
    extracted = _extract_response_cookies(resp)
    assert extracted == {"account_id_v2": "sess_ok", "cookie_token_v2": "ok_pos"}
