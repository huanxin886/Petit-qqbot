"""《星布谷地》基础能力单元测试：清单、加密安全、HTML 清洗、2x PNG 与免登查询。"""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tomllib
import types
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image

_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_SDK_SRC = _PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for _p in (str(_PLUGIN_DIR), str(_SDK_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hx_qqbot_sdk import (  # noqa: E402
    CardSpec,
    EventDispatchParams,
    EventEnvelope,
    KvEntry,
    KvGetResult,
    KvListResult,
    MediaRegisterFileResult,
    MessageTarget,
    QqSendResult,
    RenderMode,
    SessionAcquireResult,
)

from petit_planet_pkg.app import build_app  # noqa: E402
from petit_planet_pkg.card_painter import (  # noqa: E402
    render_codex_card_png,
    render_market_card_png,
    render_player_card_png,
    render_qr_card_png,
)
from petit_planet_pkg.crypto_box import (  # noqa: E402
    CookieCryptoBox,
    CryptoError,
    mask_cookie_summary,
    mask_id,
)
from petit_planet_pkg.mys_client import MysClient  # noqa: E402
from petit_planet_pkg.mys_models import (  # noqa: E402
    REDEEM_CODES_URL,
    WIKI_CHANNELS,
    MarketListing,
    MarketSnapshot,
    PlanetProfile,
    ShopCropPrice,
    WikiDetail,
    WikiEntry,
    strip_html_text,
)

FORBIDDEN_EN_BADGES = frozenset(
    {"ERROR", "USAGE", "DONE", "ONLINE", "OFFLINE", "NO PILLOW", "QUOTE", "NOT FOUND"}
)


class FakeHostClient:
    """内存伪宿主客户端，记录全部卡片、富媒体、KV 与主动推送调用。"""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.kv: dict[str, Any] = {}
        self.cards: list[CardSpec] = []
        self.proactive_cards: list[tuple[str, MessageTarget, CardSpec]] = []
        self.uploads: list[tuple[int, str, str, bytes]] = []
        self.media_replies: list[tuple[str, str | None]] = []
        self.raw_markdowns: list[tuple[str, dict[str, Any] | None]] = []
        self.public_url_base: str | None = "https://petit.example.test"
        self.acquired_sessions: list[str] = []
        self.released_sessions: list[str] = []
        self.reply_event = asyncio.Event()
        self.proactive_event = asyncio.Event()

    async def kv_get(self, key: str) -> KvGetResult:
        if key in self.kv:
            return KvGetResult(found=True, value=self.kv[key])
        return KvGetResult(found=False, value=None)

    async def kv_set(self, key: str, value: Any, *, ttl_seconds: int | None = None) -> bool:
        self.kv[key] = value
        return True

    async def kv_delete(self, key: str) -> bool:
        return self.kv.pop(key, None) is not None

    async def kv_list(
        self,
        *,
        prefix: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> KvListResult:
        pfx = prefix or ""
        page_size = max(1, min(int(limit or 50), 200))
        keys = sorted(k for k in self.kv if k.startswith(pfx) and (cursor is None or k > cursor))
        page_keys = keys[:page_size]
        next_cursor = page_keys[-1] if len(keys) > page_size else None
        return KvListResult(
            entries=[KvEntry(key=k, value=self.kv[k]) for k in page_keys],
            next_cursor=next_cursor,
        )

    async def acquire_session(
        self, session_key: str, ttl_seconds: int, *, metadata: Any = None
    ) -> SessionAcquireResult:
        self.acquired_sessions.append(session_key)
        return SessionAcquireResult(acquired=True, lease_token=f"lease:{session_key}")

    async def release_session(self, session_key: str, *, lease_token: str | None = None) -> bool:
        self.released_sessions.append(session_key)
        return True

    async def reply_card(self, envelope: EventEnvelope, card: CardSpec, **_: Any) -> QqSendResult:
        assert card.validate_enterprise() == []
        assert (card.badge or "") not in FORBIDDEN_EN_BADGES
        self.cards.append(card)
        self.reply_event.set()
        return QqSendResult(
            rendered_mode=RenderMode.PLAIN_TEXT,
            message_id=f"m-{len(self.cards)}",
        )

    async def send_proactive_card(
        self, bot_id: str, target: MessageTarget, card: CardSpec, **_: Any
    ) -> QqSendResult:
        assert card.validate_enterprise() == []
        assert (card.badge or "") not in FORBIDDEN_EN_BADGES
        self.proactive_cards.append((bot_id, target, card))
        self.proactive_event.set()
        return QqSendResult(
            rendered_mode=RenderMode.PLAIN_TEXT,
            message_id=f"p-{len(self.proactive_cards)}",
        )

    async def upload_media_bytes(
        self, file_type: int, filename: str, content_type: str, data: bytes
    ) -> MediaRegisterFileResult:
        assert content_type == "image/png"
        self.uploads.append((int(file_type), filename, content_type, data))
        return MediaRegisterFileResult(
            media_id=f"media-{len(self.uploads)}", size_bytes=len(data), sha256="deadbeef"
        )

    async def reply_media(
        self, envelope: EventEnvelope, media_id: str, *, caption: str | None = None, **_: Any
    ) -> QqSendResult:
        self.media_replies.append((media_id, caption))
        return QqSendResult(
            rendered_mode=RenderMode.AUTO,
            message_id=f"img-{len(self.media_replies)}",
        )

    async def media_public_url(
        self, media_id: str, *, ttl_seconds: int | None = None
    ) -> Any:
        from hx_qqbot_sdk import MediaPublicUrlResult, RpcError

        if not self.public_url_base:
            raise RpcError(-32005, "public_base_url not configured")
        exp = ttl_seconds or 600
        return MediaPublicUrlResult(
            url=f"{self.public_url_base}/media/{media_id}?exp={exp}&sig=testsig",
            expires_at="2026-12-09T00:00:00Z",
        )

    async def reply_raw_markdown(
        self,
        envelope: EventEnvelope,
        content: str,
        *,
        keyboard: dict[str, Any] | None = None,
        **_: Any,
    ) -> QqSendResult:
        self.raw_markdowns.append((content, keyboard))
        return QqSendResult(
            rendered_mode=RenderMode.NATIVE_MARKDOWN,
            message_id=f"md-{len(self.raw_markdowns)}",
        )


def make_dispatch(
    cmd: str,
    args: str = "",
    *,
    kind: str = "group",
    openid: str = "user-openid-1",
    is_admin: bool = False,
    actor_level: str = "user",
    raw_text: str | None = None,
) -> EventDispatchParams:
    target = (
        MessageTarget.c2c(openid)
        if kind == "c2c"
        else MessageTarget.group("grp-1001")
        if kind == "group"
        else MessageTarget.channel("ch-1001")
    )
    env = EventEnvelope(
        bot_id="bot-main",
        app_id="app-1",
        sandbox=True,
        event_id="ev-1",
        event_type="GROUP_AT_MESSAGE_CREATE",
        received_at="2026-12-08T00:00:00Z",
        event={},
        source_target=target,
        actor_openid=openid,
        actor_is_admin=is_admin,
        actor_level=actor_level,
        msg_id="msg-1",
        text_content=raw_text if raw_text is not None else f"{cmd} {args}".strip(),
    )
    return EventDispatchParams(route_kind="command", route_key=cmd, command_args=args, envelope=env)


def mock_mys_client(handler: Any) -> MysClient:
    return MysClient(http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def test_plugin_manifest_schema() -> None:
    manifest = tomllib.loads((_PLUGIN_DIR / "plugin.toml").read_text(encoding="utf-8"))
    assert manifest["id"] == "petit-planet"
    assert manifest["enabled"] is False
    assert manifest["command"] == "python"
    assert manifest["args"] == ["main.py"]
    assert set(manifest["capabilities"]) == {
        "qq:send_passive",
        "qq:send_proactive",
        "kv:rw",
        "media:upload",
        "media:public_url",
        "cron:register",
        "session:lock",
    }
    assert "PETIT_MYS_SERVICE_COOKIE" in manifest["env_allowlist"]
    assert "PETIT_COOKIE_ENC_KEY" in manifest["env_allowlist"]


def test_cookie_crypto_box_roundtrip_and_tamper(tmp_path: Path) -> None:
    box = CookieCryptoBox.from_env_or_dir(tmp_path)
    assert (tmp_path / ".cookie.key").is_file()
    assert "REDACTED" in repr(box)

    secret = "ltuid_v2=12345678; ltoken_v2=v2_super_secret_token; stoken=v2_stoken_abc"
    sealed = box.encrypt(secret, aad="openid-A")
    assert "super_secret_token" not in sealed
    assert "stoken_abc" not in sealed
    assert box.decrypt(sealed, aad="openid-A") == secret

    with pytest.raises(CryptoError):
        box.decrypt(sealed, aad="openid-B")

    tampered = sealed[:-2] + ("00" if not sealed.endswith("00") else "ff")
    with pytest.raises(CryptoError):
        box.decrypt(tampered, aad="openid-A")

    assert mask_id("12345678") == "12***78"
    summary = mask_cookie_summary(secret)
    assert "12***78" in summary and "super_secret_token" not in summary


def test_strip_html_and_structured_content() -> None:
    assert strip_html_text("<p>第一行<br/>第二行 &amp; <b>重点</b></p>") == "第一行\n第二行 & 重点"
    sc = json.dumps([{"insert": "星布谷地"}, {"insert": "\n公告正文"}])
    assert strip_html_text(sc) == "星布谷地\n公告正文"


def test_card_painters_png_and_segno_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    profile = PlanetProfile(
        role_id="10086001",
        server="cn_gf01",
        nickname="云舒",
        planet_name="微光星屿",
        level=24,
        active_days=42,
        stats=(("水生图鉴", "38"), ("作物收集", "26"), ("菜肴图鉴", "19")),
        npcs=(("云果", "好感 Lv.6"), ("莫白", "好感 Lv.5")),
    )
    p_png = render_player_card_png(profile, theme="dark")
    assert p_png is not None and p_png.startswith(b"\x89PNG\r\n\x1a\n")
    with Image.open(io.BytesIO(p_png)) as im:
        assert im.width >= 1400 and im.height >= 600

    snap = MarketSnapshot(
        own_shop_prices=(ShopCropPrice("星光番茄", 320), ShopCropPrice("月露草莓", 410)),
        refresh_hint="今日 18:00",
        listings=(
            MarketListing("星光番茄", 540, "STAR-8842", seller="阿岚"),
            MarketListing("月露草莓", 615, "STAR-9910", seller="小满"),
        ),
    )
    m_png = render_market_card_png(snap, crop_filter="番茄", theme="light")
    assert m_png is not None and m_png.startswith(b"\x89PNG\r\n\x1a\n")

    entry = WikiEntry(
        "901", "蓝鳍金枪鱼", "水生生物", "深海稀有鱼类。", tags=("品质/稀有", "水域/深海")
    )
    detail = WikiDetail("901", "蓝鳍金枪鱼", available=False, retcode=-2010)
    c_png = render_codex_card_png(entry, detail)
    assert c_png is not None and c_png.startswith(b"\x89PNG\r\n\x1a\n")

    monkeypatch.setitem(sys.modules, "segno", None)
    assert render_qr_card_png("https://user.mihoyo.com/qr_code_in_game.html?t=abc") is None

    qr_matrix = [
        [1, 0, 1, 0, 1],
        [0, 1, 0, 1, 0],
        [1, 1, 1, 0, 1],
        [0, 0, 1, 1, 0],
        [1, 0, 0, 1, 1],
    ]
    fake_segno = types.SimpleNamespace(
        make=lambda url, error="m": types.SimpleNamespace(matrix=qr_matrix)
    )
    monkeypatch.setitem(sys.modules, "segno", fake_segno)
    q_png = render_qr_card_png("https://user.mihoyo.com/qr_code_in_game.html?t=abc")
    assert q_png is not None and q_png.startswith(b"\x89PNG\r\n\x1a\n")


async def test_dual_galaxy_cards_stickers_and_ssrf_guard() -> None:
    from PIL import Image

    from petit_planet_pkg.image_assets import (
        fetch_safe_images,
        list_npc_sticker_variants,
        load_mascot_sticker,
        load_npc_sticker,
        load_planet_sticker,
    )
    from petit_planet_pkg.mys_models import CodexCategoryProgress, NpcEntry

    assert load_planet_sticker("塔法", 2) is not None
    assert load_planet_sticker("禾夏", 1) is not None
    assert load_mascot_sticker("profile") is not None
    assert load_mascot_sticker("market") is not None
    for npc_name in (
        "蛮蛮",
        "多杰朗",
        "鹤玉",
        "热贝尔",
        "热贝儿",
        "云果",
        "哈佩诺",
        "萨飞里",
        "萨菲里",
        "伊佐奇",
        "莫白",
        "幻雪",
        "绵朵莉",
        "棉朵莉",
        "格连",
        "缇卡",
        "媞卡",
    ):
        variants = list_npc_sticker_variants(npc_name)
        assert len(variants) == 4, f"expected 4 sticker variants for {npc_name}, got {variants}"
        assert load_npc_sticker(npc_name) is not None, f"missing sticker for {npc_name}"
        assert load_npc_sticker(npc_name, randomize=False) is not None
    assert load_npc_sticker("不存在的新友邻") is None

    # 非米游社域名头像必须被 SSRF 白名单拦截（返回空）
    blocked = await fetch_safe_images(
        ["http://127.0.0.1/secret.png", "https://evil.example.com/a.png"]
    )
    assert blocked == {}

    fake_avatar = Image.new("RGBA", (96, 96), (220, 140, 80, 255))
    hexia_profile = PlanetProfile(
        role_id="102033818",
        server="prod_gf_cn",
        nickname="星夏",
        planet_name="翠稻 · 禾夏星系",
        level=16,
        active_days=12,
        avatar_url="https://act-webstatic.mihoyo.com/fake-avatar.png",
        galaxy_name="禾夏",
        galaxy_type=1,
        main_land_name="翠稻",
        is_online=True,
        house_score=820,
        codex_cur=648,
        codex_total=2283,
        codex_percent=28.4,
        codex_score=9120,
        codex_categories=(
            CodexCategoryProgress("生物", 156, 269, 1),
            CodexCategoryProgress("植物", 88, 202, 2),
            CodexCategoryProgress("菜肴", 64, 157, 3),
            CodexCategoryProgress("家具", 210, 953, 4),
            CodexCategoryProgress("服饰", 114, 686, 5),
            CodexCategoryProgress("杂物", 16, 16, 6),
        ),
        npc_entries=(
            NpcEntry("云果", 6, "好感 Lv.6"),
            NpcEntry("伊佐奇", 5, "好感 Lv.5"),
            NpcEntry(
                "新友邻兜底",
                2,
                "好感 Lv.2",
                icon_url="https://act-webstatic.mihoyo.com/fake-avatar.png",
            ),
        ),
    )
    h_png = render_player_card_png(
        hexia_profile,
        remote_images={"https://act-webstatic.mihoyo.com/fake-avatar.png": fake_avatar},
    )
    assert h_png is not None and h_png.startswith(b"\x89PNG\r\n\x1a\n")
    with Image.open(io.BytesIO(h_png)) as im:
        assert im.width == 1520 and im.height >= 1600


async def test_wiki_cache_search_and_2010_fallback(tmp_path: Path) -> None:
    calls = {"list": 0, "detail": 0}

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "home/content/list" in url:
            calls["list"] += 1
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "list": [
                            {
                                "name": "作物",
                                "list": [
                                    {
                                        "content_id": "351",
                                        "title": "星光番茄",
                                        "ext": json.dumps({"filter_values": ["品质/优质"]}),
                                    }
                                ],
                            }
                        ]
                    },
                },
            )
        if "search/content" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "list": [
                            {
                                "content_id": "321",
                                "title": "蓝鳍金枪鱼",
                                "channel_name": "水生生物",
                                "summary": "出没于晴朗夜晚的深海。",
                            }
                        ]
                    },
                },
            )
        if "content/info" in url:
            calls["detail"] += 1
            return httpx.Response(200, json={"retcode": -2010, "message": "not open"})
        raise AssertionError(f"unexpected url: {url}")

    mys = mock_mys_client(_handler)
    app = build_app(
        mys_client=mys,
        crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path),
    )
    host = FakeHostClient(tmp_path)

    # 1. /图鉴 命令在内测期直接返回清晰暂未开放说明（零上游空请求）
    assert len(WIKI_CHANNELS) == 10
    await app._command_map["/图鉴"].handler(host, make_dispatch("/图鉴", "作物"))
    assert calls["list"] == 0
    assert host.cards[-1].badge == "内测暂未开放"
    assert "内测" in host.cards[-1].render_plain_text()

    # 2. 底层 MysClient 繁星档案馆缓存、搜索与 -2010 降级逻辑保持完好以便官服开放后一键恢复
    e1 = await mys.list_wiki_channel(WIKI_CHANNELS["作物"], channel_name="作物")
    e2 = await mys.list_wiki_channel(WIKI_CHANNELS["作物"], channel_name="作物")
    assert calls["list"] == 1
    assert e1[0].title == "星光番茄" and len(e2) == 1
    found = await mys.search_wiki("金枪鱼")
    assert found[0].content_id == "321"
    det = await mys.get_wiki_detail("321")
    assert calls["detail"] == 1 and det.available is False and det.retcode == -2010


async def test_news_post_and_redeem_codes_cache(tmp_path: Path) -> None:
    calls = {"codes": 0}

    def _handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "getNewsList" in url:
            ntype = req.url.params.get("type")
            post = {
                "post_id": f"900{ntype}",
                "subject": f"星布更新-{ntype}",
                "created_at": 1765000000,
            }
            return httpx.Response(200, json={"retcode": 0, "data": {"list": [{"post": post}]}})
        if "getPostFull" in url:
            return httpx.Response(
                200,
                json={
                    "retcode": 0,
                    "data": {
                        "post": {
                            "post": {
                                "post_id": "9001",
                                "subject": "版本维护说明",
                                "content": "<p>维护补偿 <b>300 碎星</b></p>",
                                "created_at": 1765000000,
                            },
                            "user": {"nickname": "星布谷地官方"},
                        }
                    },
                },
            )
        if url.startswith(REDEEM_CODES_URL):
            calls["codes"] += 1
            return httpx.Response(
                200,
                json={
                    "codes": [
                        {
                            "code": "PETIT2026GIFT",
                            "reward": "碎星 × 200",
                            "all_rewards": ["碎星 × 200", "肥料 × 5"],
                            "expires_at": "2026-12-31",
                        }
                    ]
                },
            )
        raise AssertionError(f"unexpected url: {url}")

    app = build_app(
        mys_client=mock_mys_client(_handler),
        crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path),
    )
    host = FakeHostClient(tmp_path)

    await app._command_map["/公告"].handler(host, make_dispatch("/公告", "", raw_text="/活动"))
    assert "星布更新-2" in (host.cards[-1].body_markdown or "")

    await app._command_map["/公告"].handler(host, make_dispatch("/公告", "9001"))
    assert "维护补偿 300 碎星" in (host.cards[-1].body_markdown or "")

    await app._command_map["/兑换码"].handler(host, make_dispatch("/兑换码"))
    await app._command_map["/兑换码"].handler(host, make_dispatch("/兑换码"))
    assert calls["codes"] == 1
    assert "`PETIT2026GIFT`" in (host.cards[-1].body_markdown or "")
    assert "碎星 × 200" in (host.cards[-1].body_markdown or "")
    assert host.cards[-1].escape_body is False


def test_main_delegates_to_run_forever_synchronously(monkeypatch: pytest.MonkeyPatch) -> None:
    import inspect

    from hx_qqbot_sdk import PluginApp

    from petit_planet_pkg import app as app_mod

    called = {"count": 0}

    def _fake_run_forever(self: PluginApp) -> None:
        called["count"] += 1

    monkeypatch.setattr(PluginApp, "run_forever", _fake_run_forever)
    result = app_mod.main()
    assert not inspect.iscoroutine(result)
    assert result is None
    assert called["count"] == 1


async def test_public_cards_interactive_buttons_constraints_and_no_disabled_refs(
    tmp_path: Path,
) -> None:
    """校验免登核心卡片的互动按钮结构、文案上限、Primary 数量且零引用已禁用指令。"""
    from hx_qqbot_sdk import ActionType, ButtonStyle

    from petit_planet_pkg.handlers_info import (
        build_news_list_card,
        build_post_detail_card,
        build_redeem_codes_card,
        build_wiki_entry_card,
    )
    from petit_planet_pkg.mys_models import NewsItem, PostDetail, RedeemCode

    forbidden_cmds = (
        "/米游社",
        "/名片",
        "/便笺",
        "/市集",
        "/星布登录",
        "/星布绑定",
        "/星布名片",
        "/星布便笺",
        "/星布市集",
    )

    def _assert_card_buttons(card: CardSpec) -> list[tuple[str, str, bool | None]]:
        assert card.validate_enterprise() == []
        assert len(card.actions) >= 1
        primary_count = 0
        flat: list[tuple[str, str, bool | None]] = []
        for row in card.actions:
            assert 1 <= len(row) <= 3
            for btn in row:
                assert btn.action_type == ActionType.COMMAND
                assert 1 <= len(btn.label) <= 16
                if btn.style == ButtonStyle.PRIMARY:
                    primary_count += 1
                combined = f"{btn.label} {btn.data} {btn.plain_hint or ''}"
                for bad in forbidden_cmds:
                    assert bad not in combined, f"button referenced disabled command {bad}"
                flat.append((btn.label, btn.data, btn.enter))
        assert primary_count <= 1
        return flat

    # 1. /图鉴 内测暂未开放说明卡（经命令处理器）与保留的条目卡构造器
    app = build_app(crypto_box=CookieCryptoBox.from_env_or_dir(tmp_path))
    host = FakeHostClient(tmp_path)
    await app._command_map["/图鉴"].handler(host, make_dispatch("/图鉴", ""))
    wiki_beta_btns = _assert_card_buttons(host.cards[-1])
    assert host.cards[-1].badge == "内测暂未开放"
    assert ("官方公告", "/公告", True) in wiki_beta_btns
    assert ("最新活动", "/活动", True) in wiki_beta_btns
    assert ("实时兑换码", "/兑换码", True) in wiki_beta_btns

    wiki_entry_card = build_wiki_entry_card(
        WikiEntry("901", "蓝鳍金枪鱼", "水生生物", "深海稀有鱼类。"),
        None,
        [],
    )
    wiki_entry_btns = _assert_card_buttons(wiki_entry_card)
    assert ("图鉴总览", "/图鉴", True) in wiki_entry_btns
    assert ("搜图鉴", "/图鉴 ", False) in wiki_entry_btns

    # 2. /公告 /活动 /资讯 列表卡与帖子详情卡
    news_card = build_news_list_card(1, [NewsItem("9001", "版本更新公告", 1, "2026-12-08")])
    news_btns = _assert_card_buttons(news_card)
    assert ("官方公告", "/公告", True) in news_btns
    assert ("最新活动", "/活动", True) in news_btns
    assert ("官方资讯", "/资讯", True) in news_btns
    assert ("查看兑换码", "/兑换码", True) in news_btns

    post_card = build_post_detail_card(
        PostDetail("9001", "版本更新公告", "2026-12-08", "星布谷地官方", "维护正文")
    )
    _assert_card_buttons(post_card)

    # 3. /兑换码（有效列表与空列表）
    codes_card = build_redeem_codes_card([RedeemCode("PETIT2026", "碎星 × 200", (), "2026-12-31")])
    codes_btns = _assert_card_buttons(codes_card)
    assert ("刷新兑换码", "/兑换码", True) in codes_btns
    assert ("最新活动", "/活动", True) in codes_btns
    assert ("繁星图鉴", "/图鉴", True) in codes_btns
    _assert_card_buttons(build_redeem_codes_card([]))
