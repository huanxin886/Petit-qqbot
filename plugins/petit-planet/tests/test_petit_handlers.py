"""《星布谷地》账号绑定、扫码状态机、签到、便笺、市集、名片与订阅推送单测。"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path

import httpx
import pytest

_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_TESTS_DIR = Path(__file__).resolve().parent
_SDK_SRC = _PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for _p in (str(_TESTS_DIR), str(_PLUGIN_DIR), str(_SDK_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hx_qqbot_sdk import CronTriggerParams, DispatchOutcome, RpcError  # noqa: E402
from test_petit_core import FakeHostClient, make_dispatch, mock_mys_client  # noqa: E402

from petit_planet_pkg.app import KV_NEWS_SEEN_KEY, KV_SUBS_KEY, build_app  # noqa: E402
from petit_planet_pkg.crypto_box import CookieCryptoBox  # noqa: E402
from petit_planet_pkg.mys_models import SIGN_ACT_ID  # noqa: E402
from petit_planet_pkg.store_helpers import (  # noqa: E402
    KV_USER_COOKIE_INDEX_KEY,
    QueryCookieCandidate,
    save_user_cookie,
)


async def test_qr_login_state_machine_and_encrypted_kv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验官方 Web 扫码 Set-Cookie 一步签发 V2 凭据、零耗主动配额被动回复与加密落盘。"""
    monkeypatch.setitem(sys.modules, "segno", None)
    poll_seq = iter(
        [
            (200, {"retcode": 0, "data": {"status": "Created"}}, []),
            (200, {"retcode": 0, "data": {"status": "Scanned"}}, []),
            (
                200,
                {
                    "retcode": 0,
                    "data": {
                        "status": "Confirmed",
                        "tokens": [],
                        "user_info": {"mid": "mid_9988", "aid": "88776655"},
                    },
                },
                [
                    ("set-cookie", "ltoken_v2=v2_lt_secret_1; Path=/; HttpOnly"),
                    ("set-cookie", "ltmid_v2=mid_9988; Path=/"),
                    ("set-cookie", "cookie_token_v2=v2_ct_secret_1; Path=/"),
                    ("set-cookie", "account_id_v2=88776655; Path=/"),
                ],
            ),
        ]
    )

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "web/createQRLogin" in url:
            assert req.headers.get("x-rpc-app_id") == "bll8iq97cem8"
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-1", "url": "https://user.miyoushe.com/qr-login/tk-1"},
                },
            )
        if "web/queryQRLoginStatus" in url:
            status_code, body, hdrs = next(poll_seq)
            return httpx.Response(status_code, json=body, headers=hdrs)
        if "getUserGameRolesByCookie" in url:
            ck = req.headers.get("cookie", "")
            assert "ltoken_v2=v2_lt_secret_1" in ck and "cookie_token_v2=v2_ct_secret_1" in ck
            role = {"game_uid": "5001001", "region": "cn_gf01", "nickname": "星旅者", "level": 18}
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [role]}})
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(
        mys_client=mock_mys_client(_handler),
        crypto_box=box,
        qr_poll_interval=0.01,
        qr_timeout_seconds=2.0,
    )
    host = FakeHostClient(tmp_path)

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "扫码", kind="c2c"))
    assert host.cards[-1].badge == "文本降级"
    host.reply_event.clear()

    await asyncio.wait_for(host.reply_event.wait(), timeout=2.0)
    assert host.cards[-1].badge == "已绑定"
    assert host.proactive_cards == []
    assert host.acquired_sessions == ["bot-main:petit_qr:user-openid-1"]
    raw_stored = json.dumps(host.kv["user_cookie:user-openid-1"], ensure_ascii=False)
    assert "v2_ct_secret_1" not in raw_stored
    assert "v2_lt_secret_1" not in raw_stored
    assert host.kv["user_cookie:user-openid-1"]["sealed"].startswith("enc:v1:")
    assert "88***55" in raw_stored


async def test_group_bind_blocked_and_c2c_bind_status_unbind(tmp_path: Path) -> None:
    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "getUserGameRolesByCookie" in url:
            role = {"game_uid": "66001", "region": "cn_gf01", "nickname": "晴风"}
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [role]}})
        if "event/luna/hyg/info" in url:
            assert req.headers.get("x-rpc-signgame") == "hyg"
            return httpx.Response(
                200, json={"retcode": 0, "data": {"total_sign_day": 12, "is_sign": True}}
            )
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)
    raw_ck = "ltuid_v2=99887766; ltoken_v2=very_secret_ltoken_xyz"

    # 群聊静默忽略，不回复且绝不存储
    grp_out = await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", f"绑定 {raw_ck}", kind="group")
    )
    assert grp_out == DispatchOutcome.ignored()
    assert not host.cards
    assert "user_cookie:user-openid-1" not in host.kv

    # 频道同样拦截
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", f"绑定 {raw_ck}", kind="channel")
    )
    assert "user_cookie:user-openid-1" not in host.kv

    # 私聊加密绑定 + 状态脱敏 + 解绑
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", f"绑定 {raw_ck}", kind="c2c")
    )
    assert host.cards[-1].badge == "已绑定"
    assert "very_secret_ltoken_xyz" not in json.dumps(host.kv, ensure_ascii=False)

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "状态", kind="c2c"))
    st_text = host.cards[-1].render_plain_text()
    assert "99***66" in st_text and "本月累计 12 天" in st_text
    assert "very_secret_ltoken_xyz" not in st_text

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "解绑", kind="c2c"))
    assert host.cards[-1].badge == "已解绑"
    assert "user_cookie:user-openid-1" not in host.kv


async def test_signin_headers_already_signed_and_captcha(tmp_path: Path) -> None:
    sign_responses = iter(
        [
            {"retcode": 0, "message": "OK", "data": {}},
            {"retcode": -5003, "message": "你已经签到过了"},
            {"retcode": 1034, "message": "验证码校验失败", "data": {"is_risk": True}},
        ]
    )

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "event/luna/hyg/sign" in url:
            assert req.headers.get("x-rpc-signgame") == "hyg"
            body = json.loads(req.content.decode("utf-8"))
            assert body["act_id"] == SIGN_ACT_ID
            return httpx.Response(200, json=next(sign_responses))
        if "event/luna/hyg/info" in url:
            assert req.headers.get("x-rpc-signgame") == "hyg"
            return httpx.Response(200, json={"retcode": 0, "data": {"total_sign_day": 7}})
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)
    host.kv["user_cookie:user-openid-1"] = {
        "sealed": box.encrypt("ltuid_v2=11223344; cookie_token_v2=ct_ok", aad="user-openid-1"),
        "role_id": "5001",
        "region": "cn_gf01",
    }

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "签到", kind="c2c"))
    assert host.cards[-1].badge == "签到成功"
    assert "7 天" in host.cards[-1].render_plain_text()

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "签到", kind="c2c"))
    assert host.cards[-1].badge == "已签到"

    await app._command_map["/米游社"].handler(host, make_dispatch("/米游社", "签到", kind="c2c"))
    assert host.cards[-1].badge == "触发风控"
    assert "手动完成" in host.cards[-1].render_plain_text()


async def test_daily_note_success_expired_and_permission_denied(tmp_path: Path) -> None:
    mode = {"state": "ok"}

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if mode["state"] == "expired":
            return httpx.Response(200, json={"retcode": -100, "message": "not login"})
        if mode["state"] == "denied":
            return httpx.Response(200, json={"retcode": 10102, "message": "data is not public"})
        if "role/basicInfo" in url:
            assert req.url.params.get("uid") == "5001"
            assert req.url.params.get("region") == "prod_gf_cn"
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "nickname": "微光",
                        "main_land_name": "星海",
                        "galaxy_name": "塔法",
                        "planet_tree_level": 14,
                        "cumulative_login_days": 5,
                        "is_online": True,
                    },
                },
            )
        if "event/luna/hyg/info" in url:
            return httpx.Response(
                200, json={"retcode": 0, "data": {"total_sign_day": 4, "is_sign": True}}
            )
        if "common/badge/v1/login/account" in url:
            return httpx.Response(
                200,
                json={"retcode": 0, "data": {}},
                headers={"Set-Cookie": "e_hyg_token=ev_tok_1; Path=/; Domain=.mihoyo.com"},
            )
        if "hyg_wet_market/shop/home" in url:
            assert req.url.params.get("game_biz") == "hyg_cn"
            assert "e_hyg_token=ev_tok_1" in req.headers.get("Cookie", "")
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "crop_countdown": {"remain_seconds": "7200"},
                        "seed_countdown": {"remain_seconds": "43200"},
                        "crops": [{"name": "小麦", "price": 24, "price_multiplier": 203}],
                        "visit_code": {"code": "QXMNVUZP", "available": True},
                    },
                },
            )
        if "hyg/index" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "codex": {
                            "codex_score": "5958",
                            "total_progress": {"cur": "355", "total": "2283", "percent": 15.5},
                        }
                    },
                },
            )
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)

    assert app._command_map["/便签"] is app._command_map["/便笺"]
    # 群聊未绑定静默忽略，不发账号引导/未绑定卡片；私聊正常返回未绑定引导卡
    out_grp_unbound = await app._command_map["/便笺"].handler(host, make_dispatch("/便笺"))
    assert out_grp_unbound == DispatchOutcome.ignored()
    assert host.cards == []
    await app._command_map["/便笺"].handler(host, make_dispatch("/便笺", kind="c2c"))
    assert host.cards[-1].badge == "未绑定"

    host.kv["user_cookie:user-openid-1"] = {
        "sealed": box.encrypt("ltuid_v2=11223344; ltoken_v2=lt_ok", aad="user-openid-1"),
        "role_id": "5001",
        "region": "prod_gf_cn",
        "nickname": "微光",
    }

    await app._command_map["/便签"].handler(host, make_dispatch("/便签"))
    note_card_grp = host.cards[-1]
    note_txt = note_card_grp.render_plain_text()
    assert "露卡树 Lv.14" in note_txt and "2小时0分后刷新" in note_txt and "今日已签到" in note_txt
    assert "小麦 24(203%)" in note_txt and "355/2283" in note_txt
    grp_note_cmds = [b.data for row in note_card_grp.actions for b in row]
    assert "/米游社 签到" not in grp_note_cmds

    await app._command_map["/便签"].handler(host, make_dispatch("/便签", kind="c2c"))
    c2c_note_cmds = [b.data for row in host.cards[-1].actions for b in row]
    assert "/米游社 签到" in c2c_note_cmds

    mode["state"] = "expired"
    cards_before_exp = len(host.cards)
    out_grp_exp = await app._command_map["/便笺"].handler(host, make_dispatch("/便笺"))
    assert out_grp_exp == DispatchOutcome.ignored()
    assert len(host.cards) == cards_before_exp
    await app._command_map["/便笺"].handler(host, make_dispatch("/便笺", kind="c2c"))
    assert host.cards[-1].badge == "需重新登录"

    mode["state"] = "denied"
    await app._command_map["/便笺"].handler(host, make_dispatch("/便笺"))
    assert host.cards[-1].badge == "未公开"


async def test_market_and_profile_dual_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "getUserGameRolesByCookie" in url:
            role = {"game_uid": "10086001", "region": "prod_gf_cn", "nickname": "朝露"}
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [role]}})
        if "common/badge/v1/login/account" in url:
            return httpx.Response(
                200,
                json={"retcode": 0, "data": {}},
                headers={"Set-Cookie": "e_hyg_token=ev_tok_mkt; Path=/; Domain=.mihoyo.com"},
            )
        if "market/filter_options" in url:
            assert req.url.params.get("game_biz") == "hyg_cn"
            assert req.url.params.get("dict_type") == "crop"
            items = [{"id": 30215, "value": "星光番茄"}]
            return httpx.Response(200, json={"retcode": 0, "data": {"items": items}})
        if "market/list" in url:
            assert req.url.params.get("game_biz") == "hyg_cn"
            assert req.url.params.get("type") == "Crop"
            assert req.url.params.get("filter_item_id") == "30215"
            assert "e_hyg_token=ev_tok_mkt" in req.headers.get("Cookie", "")
            entry = {
                "publisher": {"uid": "1001", "nickname": "品客叔叔"},
                "item": {"item_id": 30215, "name": "星光番茄", "price": 588},
                "visit_code": "STAR-7777",
                "stale_period": False,
            }
            return httpx.Response(200, json={"retcode": 0, "data": {"entries": [entry]}})
        if "hyg/index" in url:
            assert req.url.params.get("uid") == "10086001"
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "codex": {
                            "codex_score": "5958",
                            "total_progress": {"cur": "355", "total": "2283", "percent": 15.5},
                            "list": [{"name": "动物", "cur": "119", "total": "269"}],
                        },
                        "achievement": {"most_recent_score": "645"},
                    },
                },
            )
        if "role/basicInfo" in url:
            assert req.url.params.get("uid") == "10086001"
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "nickname": "朝露",
                        "main_land_name": "晨曦星",
                        "galaxy_name": "塔法",
                        "planet_tree_level": 20,
                        "cumulative_login_days": 15,
                    },
                },
            )
        if "npc/basic" in url:
            assert req.url.params.get("uid") == "10086001"
            npc = {"name_mi18n": "云果", "favor_level": 4}
            return httpx.Response(200, json={"retcode": 0, "data": {"nap_list": [npc]}})
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.delenv("PETIT_MYS_SERVICE_COOKIE", raising=False)
    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)

    # 群聊未绑定静默忽略，私聊返回未绑定引导卡
    out_mkt_grp = await app._command_map["/市集"].handler(host, make_dispatch("/市集"))
    assert out_mkt_grp == DispatchOutcome.ignored()
    assert host.cards == []
    await app._command_map["/市集"].handler(host, make_dispatch("/市集", kind="c2c"))
    assert host.cards[-1].badge == "未绑定"

    monkeypatch.setenv("PETIT_MYS_SERVICE_COOKIE", "ltuid_v2=10001; ltoken_v2=svc_tok")
    await app._command_map["/市集"].handler(host, make_dispatch("/市集", "番茄"))
    assert host.uploads[-1][1] == "market-card.png"
    assert len(host.raw_markdowns) == 1
    mkt_md, mkt_kb = host.raw_markdowns[-1]
    assert "![好星友市集实时行情 #1520px #" in mkt_md
    assert "https://petit.example.test/media/media-" in mkt_md
    assert "\n***\n> ✦ **好星友市集" in mkt_md
    assert "\n> `筛选 番茄`" in mkt_md
    assert mkt_kb is not None and len(mkt_kb["content"]["rows"]) == 1

    await app._command_map["/名片"].handler(host, make_dispatch("/名片", "10086001"))
    assert host.uploads[-1][1] == "planet-10086001.png"
    assert len(host.raw_markdowns) == 2
    prof_md, prof_kb = host.raw_markdowns[-1]
    assert "![朝露的星球名片 #1520px #" in prof_md
    assert "\n***\n> ✦ **朝露 · 晨曦星 · 塔法星系**\n> `露卡树 Lv.20`  `万象收藏 15.5%`" in prof_md
    assert prof_kb is not None and len(prof_kb["content"]["rows"]) == 2
    assert "/米游社" not in json.dumps(prof_kb, ensure_ascii=False)

    # 私聊名片卡片保留米游社菜单按钮
    await app._command_map["/名片"].handler(host, make_dispatch("/名片", "10086001", kind="c2c"))
    _, prof_kb_c2c = host.raw_markdowns[-1]
    assert "/米游社" in json.dumps(prof_kb_c2c, ensure_ascii=False)

    # 公网媒体签名不可用时，优雅回退至富媒体直传 reply_media
    host.public_url_base = None
    await app._command_map["/名片"].handler(host, make_dispatch("/名片", "10086001"))
    assert len(host.media_replies) == 1

    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "10086001", raw_text="/友邻 10086001")
    )
    assert "云果" in (host.cards[-1].body_markdown or "")


async def test_subscribe_admin_guard_and_cron_incremental_push(tmp_path: Path) -> None:
    batch_0 = {
        1: [{"post_id": "101", "subject": "历史旧公告"}],
        2: [{"post_id": "201", "subject": "旧活动"}],
    }
    batch_1 = {
        1: [
            {"post_id": "102", "subject": "新版本上线公告"},
            {"post_id": "101", "subject": "历史旧公告"},
        ],
        2: [{"post_id": "201", "subject": "旧活动"}],
    }
    news_batches = [batch_0, batch_1]
    round_idx = {"n": 0}

    def _handler(req: httpx.Request) -> httpx.Response:
        ntype = int(req.url.params.get("type", "1"))
        posts = [{"post": p} for p in news_batches[round_idx["n"]][ntype]]
        return httpx.Response(200, json={"retcode": 0, "data": {"list": posts}})

    app = build_app(
        mys_client=mock_mys_client(_handler),
        crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path),
    )
    host = FakeHostClient(tmp_path)

    await app._command_map["/星布订阅"].handler(
        host, make_dispatch("/星布订阅", "开启", is_admin=False)
    )
    assert host.cards[-1].badge == "仅限管理员"
    assert KV_SUBS_KEY not in host.kv

    await app._command_map["/星布订阅"].handler(
        host, make_dispatch("/星布订阅", "开启", is_admin=True)
    )
    assert host.cards[-1].badge == "已开启"

    cron_fn = app._crons["petit_news_poll"].handler
    trigger = CronTriggerParams(cron_id="petit_news_poll", scheduled_at="2026-12-08T00:15:00Z")

    await cron_fn(host, trigger)
    assert set(host.kv[KV_NEWS_SEEN_KEY]) == {"101", "201"}
    assert host.proactive_cards == []

    round_idx["n"] = 1
    await cron_fn(host, trigger)
    assert len(host.proactive_cards) == 1
    assert host.proactive_cards[0][2].title == "新版本上线公告"

    await cron_fn(host, trigger)
    assert len(host.proactive_cards) == 1


async def test_group_mention_aliases_activity_info_and_npcs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_news_types: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "getNewsList" in url:
            ntype = str(req.url.params.get("type", "1"))
            seen_news_types.append(ntype)
            post = {"post_id": f"88{ntype}", "subject": f"板块-{ntype}", "created_at": 1765000000}
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [{"post": post}]}})
        if "hyg/index" in url:
            role = {"nickname": "晴岚", "planet_name": "浮光岛"}
            return httpx.Response(200, json={"retcode": 0, "data": {"role": role}})
        if "role/basicInfo" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"nickname": "晴岚"}})
        if "npc/basic" in url:
            return httpx.Response(
                200, json={"retcode": 0, "data": {"list": [{"name": "莫白", "favor_level": 5}]}}
            )
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setenv("PETIT_MYS_SERVICE_COOKIE", "ltuid_v2=10001; ltoken_v2=svc_tok")
    app = build_app(
        mys_client=mock_mys_client(_handler),
        crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path),
    )
    host = FakeHostClient(tmp_path)

    await app._command_map["/公告"].handler(
        host, make_dispatch("/公告", "", raw_text="<@!12345> /活动")
    )
    await app._command_map["/公告"].handler(
        host, make_dispatch("/公告", "", raw_text="<@!12345> /资讯")
    )
    assert seen_news_types == ["2", "3"]
    assert host.cards[0].badge == "活动"
    assert host.cards[1].badge == "资讯"

    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "10086001", raw_text="<@!12345> /友邻 10086001")
    )
    assert "友邻档案" in host.cards[-1].title
    assert "莫白" in (host.cards[-1].body_markdown or "")


async def test_qr_concurrency_cap_and_three_segment_session_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "segno", None)

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "createQRLogin" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {"ticket": "tk-cap", "url": "https://user.miyoushe.com/qr-login/cap"},
                },
            )
        if "queryQRLoginStatus" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"status": "Created"}})
        raise AssertionError(f"unexpected url: {url}")

    app = build_app(
        mys_client=mock_mys_client(_handler),
        crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path),
        qr_poll_interval=0.05,
        qr_timeout_seconds=0.12,
        max_concurrent_qr=1,
    )
    host = FakeHostClient(tmp_path)

    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-A")
    )
    assert host.acquired_sessions == ["bot-main:petit_qr:user-A"]

    # 达到全局并发上限 1 时，第二位不同用户被友好拒绝
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-B")
    )
    assert host.cards[-1].badge == "请稍候"
    assert "扫码人数较多" in host.cards[-1].title
    assert host.acquired_sessions == ["bot-main:petit_qr:user-A"]

    # 等首位超时清理并释放会话锁后，第二位用户可恢复发起
    await asyncio.sleep(0.22)
    assert host.released_sessions == ["bot-main:petit_qr:user-A"]
    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "扫码", kind="c2c", openid="user-B")
    )
    assert host.acquired_sessions == ["bot-main:petit_qr:user-A", "bot-main:petit_qr:user-B"]
    await asyncio.sleep(0.22)


async def test_petit_planet_command_min_levels_and_actor_level_guard(tmp_path: Path) -> None:
    app = build_app(crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path))
    wire = {entry.name: entry.to_wire_dict() for entry in app.commands}

    for user_cmd in ("/图鉴", "/公告", "/兑换码", "/市集", "/名片", "/便笺", "/米游社"):
        assert wire[user_cmd]["min_level"] == "user"
        assert "admin_only" not in wire[user_cmd]
        for sub in wire[user_cmd].get("subcommands", []):
            assert sub["min_level"] == "user"

    assert wire["/星布订阅"]["min_level"] == "admin"
    assert wire["/星布订阅"]["admin_only"] is True
    for sub in wire["/星布订阅"]["subcommands"]:
        assert sub["min_level"] == "admin"
        assert sub["admin_only"] is True

    host = FakeHostClient(tmp_path)
    # trusted 成员不能执行管理员指令
    await app._command_map["/星布订阅"].handler(
        host, make_dispatch("/星布订阅", "开启", actor_level="trusted")
    )
    assert host.cards[-1].badge == "仅限管理员"

    # super_admin 通过 has_level("admin") 校验
    await app._command_map["/星布订阅"].handler(
        host, make_dispatch("/星布订阅", "开启", actor_level="super_admin")
    )
    assert host.cards[-1].badge == "已开启"


async def test_profile_uid_reuses_local_account_and_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """校验未绑定用户带 UID 查名片复用本地已登录账号、无参查自己仍提示未绑定且绝不泄密。"""
    monkeypatch.delenv("PETIT_MYS_SERVICE_COOKIE", raising=False)
    caplog.set_level(logging.INFO, logger="petit_planet")
    api_calls: list[tuple[str, str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        cookie_hdr = req.headers.get("Cookie", "")
        if "getUserGameRolesByCookie" in url:
            role = {"game_uid": "88001122", "region": "prod_gf_cn", "nickname": "借号房主"}
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [role]}})
        if "hyg/index" in url:
            api_calls.append(
                (req.url.params.get("uid", ""), req.url.params.get("region", ""), cookie_hdr)
            )
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "codex": {
                            "codex_score": "3200",
                            "total_progress": {"cur": "200", "total": "2000", "percent": 10.0},
                        }
                    },
                },
            )
        if "role/basicInfo" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "nickname": "目标旅人",
                        "main_land_name": "星露岛",
                        "galaxy_name": "禾夏",
                        "planet_tree_level": 18,
                    },
                },
            )
        if "npc/basic" in url:
            return httpx.Response(
                200, json={"retcode": 0, "data": {"nap_list": [{"name_mi18n": "莫白"}]}}
            )
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)

    # 1. 本地无任何已登录账号、无服务账号 -> 群聊静默不发未绑定卡，私聊返回未绑定引导卡
    out_grp_none = await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-openid-1")
    )
    assert out_grp_none == DispatchOutcome.ignored()
    assert host.cards == []
    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", kind="c2c", openid="guest-openid-1")
    )
    assert host.cards[-1].badge == "未绑定"
    assert api_calls == []

    # 2. 其他群友私聊绑定账号（落盘密文并写入全局索引）
    await app._command_map["/米游社"].handler(
        host,
        make_dispatch(
            "/米游社",
            "绑定 ltuid_v2=99887766; ltoken_v2=secret_donor_tok_xyz",
            kind="c2c",
            openid="donor-openid-999",
        ),
    )
    assert host.cards[-1].badge == "已绑定"
    assert host.kv[KV_USER_COOKIE_INDEX_KEY] == ["donor-openid-999"]

    # 3. 未绑定群友带 UID 查询 /名片 与 /友邻 -> 复用本地已登录账号成功，且绝不泄露借用账号信息
    await app._command_map["/名片"].handler(
        host,
        make_dispatch(
            "/名片",
            "101579547",
            openid="guest-openid-1",
            raw_text="<@!9999> /名片 101579547",
        ),
    )
    assert host.uploads[-1][1] == "planet-101579547.png"
    assert api_calls[-1][0] == "101579547"
    assert api_calls[-1][1] == "prod_gf_cn"
    assert "secret_donor_tok_xyz" in api_calls[-1][2]

    prof_md, prof_kb = host.raw_markdowns[-1]
    assert "目标旅人" in prof_md
    await app._command_map["/名片"].handler(
        host,
        make_dispatch(
            "/名片",
            "101579547",
            openid="guest-openid-1",
            raw_text="<@!9999> /友邻 101579547",
        ),
    )
    npc_card_txt = host.cards[-1].render_plain_text()
    assert "莫白" in npc_card_txt

    exposed = "\n".join(
        [prof_md, json.dumps(prof_kb, ensure_ascii=False), npc_card_txt, caplog.text]
    )
    for secret in ("donor-openid-999", "99887766", "88001122", "secret_donor_tok_xyz", "借号房主"):
        assert secret not in exposed

    # 4. 无参 /名片、无参 /友邻 与私密指令即使有本地其他账号及服务账号，本人未绑定也绝不借号：
    #    群聊静默不发未绑定/账号引导卡片，私聊仍正常提示未绑定
    monkeypatch.setenv("PETIT_MYS_SERVICE_COOKIE", "ltuid_v2=10001; ltoken_v2=svc_tok_unused")
    prev_calls = len(api_calls)
    cards_before_grp_silence = len(host.cards)
    for cmd, raw_txt in (
        ("/名片", "/名片"),
        ("/名片", "/友邻"),
        ("/便笺", "/便笺"),
    ):
        out = await app._command_map[cmd].handler(
            host,
            make_dispatch(cmd, "", kind="group", openid="guest-openid-1", raw_text=raw_txt),
        )
        assert out == DispatchOutcome.ignored()
    assert len(host.cards) == cards_before_grp_silence

    for cmd, raw_txt in (
        ("/名片", "/名片"),
        ("/名片", "/友邻"),
        ("/便笺", "/便笺"),
        ("/米游社", "/米游社 状态"),
        ("/米游社", "/米游社 签到"),
    ):
        args = raw_txt.split(maxsplit=1)[1] if " " in raw_txt else ""
        await app._command_map[cmd].handler(
            host, make_dispatch(cmd, args, kind="c2c", openid="guest-openid-1", raw_text=raw_txt)
        )
        assert host.cards[-1].badge == "未绑定"
    assert len(api_calls) == prev_calls


async def test_profile_uid_failover_across_expired_and_captcha_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """校验复用账号失效/风控时优雅切换下一候选、未公开即停、全部失效退回未绑定且不泄密。"""
    caplog.set_level(logging.INFO, logger="petit_planet")
    tried_tokens: list[str] = []
    behavior: dict[str, tuple[int, dict[str, object]]] = {
        "svc_expired_tok": (200, {"retcode": 10001, "message": "Please login"}),
        "shared_captcha_tok": (200, {"retcode": 1034, "message": "captcha required"}),
        "shared_401_tok": (401, {"retcode": -100, "message": "unauthorized"}),
        "shared_good_tok": (200, {"retcode": 0, "data": {"role": {"nickname": "星屿访客"}}}),
    }

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        cookie_hdr = req.headers.get("Cookie", "")
        if "hyg/index" in url:
            for tok, (status, body) in behavior.items():
                if tok in cookie_hdr:
                    tried_tokens.append(tok)
                    return httpx.Response(status, request=req, json=body)
            raise AssertionError(f"unexpected cookie in hyg/index: {cookie_hdr}")
        if "role/basicInfo" in url:
            return httpx.Response(
                200, json={"retcode": 0, "data": {"nickname": "星屿访客", "main_land_name": "浮光"}}
            )
        if "npc/basic" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"nap_list": []}})
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)

    # 按绑定顺序保存：最后保存的在索引最前 -> 依次尝试 svc -> captcha -> 401 -> good
    await save_user_cookie(
        host, box, "owner-good", "ltuid_v2=3003; ltoken_v2=shared_good_tok", region="prod_gf_cn"
    )
    await save_user_cookie(
        host, box, "owner-401", "ltuid_v2=2002; ltoken_v2=shared_401_tok", region="prod_gf_cn"
    )
    await save_user_cookie(
        host,
        box,
        "owner-captcha",
        "ltuid_v2=1001; ltoken_v2=shared_captcha_tok",
        region="prod_gf_cn",
    )
    monkeypatch.setenv("PETIT_MYS_SERVICE_COOKIE", "ltuid_v2=9000; ltoken_v2=svc_expired_tok")

    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-failover")
    )
    assert tried_tokens == [
        "svc_expired_tok",
        "shared_captcha_tok",
        "shared_401_tok",
        "shared_good_tok",
    ]
    assert host.uploads[-1][1] == "planet-101579547.png"
    assert "星屿访客" in host.raw_markdowns[-1][0]
    for secret in (
        "owner-good",
        "owner-401",
        "owner-captcha",
        "svc_expired_tok",
        "shared_captcha_tok",
        "shared_401_tok",
        "shared_good_tok",
    ):
        assert secret not in caplog.text

    # 目标玩家未公开（10102）应立即停止，不继续尝试其余账号
    tried_tokens.clear()
    behavior["svc_expired_tok"] = (200, {"retcode": 10102, "message": "not public"})
    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-failover")
    )
    assert tried_tokens == ["svc_expired_tok"]
    assert host.cards[-1].badge == "未公开"

    # 本人未绑定且全部候选均登录失效 -> 群聊静默不发卡片，私聊退回「未绑定」引导卡（不暴露解绑按钮）
    tried_tokens.clear()
    for tok in list(behavior):
        behavior[tok] = (200, {"retcode": 10001, "message": "login expired"})
    cards_before_all_exp = len(host.cards)
    out_all_exp_grp = await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-failover")
    )
    assert out_all_exp_grp == DispatchOutcome.ignored()
    assert len(tried_tokens) == 4
    assert len(host.cards) == cards_before_all_exp

    tried_tokens.clear()
    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", kind="c2c", openid="guest-failover")
    )
    assert len(tried_tokens) == 4
    assert host.cards[-1].badge == "未绑定"
    assert "解除绑定" not in host.cards[-1].render_plain_text()

    # QueryCookieCandidate repr 绝不暴露 Cookie
    cand = QueryCookieCandidate(cookie="ltoken_v2=repr_secret_777", source="shared")
    assert "repr_secret_777" not in repr(cand)


async def test_profile_uid_legacy_kv_discovery_and_index_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """校验历史无索引记录首次读取自动发现并补建索引，以及 kv_list 失败时回退全局索引与解绑清理。"""
    monkeypatch.delenv("PETIT_MYS_SERVICE_COOKIE", raising=False)

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "hyg/index" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"role": {"nickname": "旧库玩家"}}})
        if "role/basicInfo" in url:
            return httpx.Response(
                200, json={"retcode": 0, "data": {"nickname": "旧库玩家", "main_land_name": "古星"}}
            )
        if "npc/basic" in url:
            return httpx.Response(200, json={"retcode": 0, "data": {"nap_list": []}})
        raise AssertionError(f"unexpected url: {url}")

    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    app = build_app(mys_client=mock_mys_client(_handler), crypto_box=box)
    host = FakeHostClient(tmp_path)

    # 1. 历史已绑定账号（无 user_cookie_index）+ 一条损坏记录：应跳过损坏记录并自动补齐索引
    host.kv["user_cookie:legacy-corrupt"] = "not-a-dict"
    host.kv["user_cookie:legacy-owner-1"] = {
        "sealed": box.encrypt("ltuid_v2=5566; ltoken_v2=legacy_ok_tok", aad="legacy-owner-1"),
        "region": "prod_gf_cn",
        "updated_at": "2026-12-10 08:00 UTC",
    }
    assert KV_USER_COOKIE_INDEX_KEY not in host.kv

    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-legacy")
    )
    assert host.uploads[-1][1] == "planet-101579547.png"
    assert host.kv[KV_USER_COOKIE_INDEX_KEY] == ["legacy-owner-1"]

    # 2. 当宿主 kv_list 不可用（报 RpcError）时，回退全局索引仍可复用；解绑后同步清理索引不再复用
    async def _fail_kv_list(**_: object) -> object:
        raise RpcError(-32601, "kv.list unsupported")

    host.kv_list = _fail_kv_list  # type: ignore[method-assign]
    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-legacy")
    )
    assert len(host.uploads) == 2

    await app._command_map["/米游社"].handler(
        host, make_dispatch("/米游社", "解绑", kind="c2c", openid="legacy-owner-1")
    )
    assert host.kv[KV_USER_COOKIE_INDEX_KEY] == []
    assert "user_cookie:legacy-owner-1" not in host.kv

    cards_before_unavail = len(host.cards)
    out_unavail_grp = await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", openid="guest-legacy")
    )
    assert out_unavail_grp == DispatchOutcome.ignored()
    assert len(host.cards) == cards_before_unavail

    await app._command_map["/名片"].handler(
        host, make_dispatch("/名片", "101579547", kind="c2c", openid="guest-legacy")
    )
    assert host.cards[-1].badge == "未绑定"
