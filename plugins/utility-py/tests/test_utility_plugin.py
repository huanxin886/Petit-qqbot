"""`utility-py` 示范插件单元测试：清单校验、双主题 SVG/PNG 渲染、XSS 转义、SSRF 防护与指令流。"""

from __future__ import annotations

import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx
import pytest

PLUGIN_DIR = Path(__file__).resolve().parents[1]
SDK_SRC = PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for p in (str(PLUGIN_DIR), str(SDK_SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)

from hx_qqbot_sdk import (  # noqa: E402
    CardSpec,
    CardTone,
    EventDispatchParams,
    EventEnvelope,
    InteractionAckCode,
    KvGetResult,
    MediaPublicUrlResult,
    MediaRegisterFileResult,
    MessageTarget,
    QqSendResult,
    RenderMode,
)

from api_client import (  # noqa: E402
    UnsafeUrlError,
    check_api_health,
    fetch_hitokoto,
    validate_api_base_url,
)
from card_renderer import (  # noqa: E402
    TONE_PALETTES,
    export_demo_samples,
    is_pillow_available,
    render_card_png,
    render_card_svg,
)
from main import create_app, parse_card_command_args  # noqa: E402


class FakeHostClient:
    """记录指令与互动回调对宿主 RPC / 媒体上传的全部调用。"""

    def __init__(self) -> None:
        self.kv: dict[str, Any] = {}
        self.sent_cards: list[CardSpec] = []
        self.sent_media: list[tuple[str, str | None]] = []
        self.uploads: list[dict[str, Any]] = []
        self.acks: list[tuple[str, str, int]] = []
        self.public_url_calls: list[tuple[str, int | None]] = []

    async def reply_card(
        self, _envelope: EventEnvelope, card: CardSpec, **_kw: Any
    ) -> QqSendResult:
        card.validate()
        self.sent_cards.append(card)
        return QqSendResult(message_id="msg_card", rendered_mode=RenderMode.NATIVE_MARKDOWN)

    async def reply_media(
        self, _envelope: EventEnvelope, media_id: str, *, caption: str | None = None, **_kw: Any
    ) -> QqSendResult:
        self.sent_media.append((media_id, caption))
        return QqSendResult(message_id="msg_media", rendered_mode=RenderMode.AUTO)

    async def ack_interaction(
        self, bot_id: str, interaction_id: str, code: InteractionAckCode | int = 0
    ) -> bool:
        self.acks.append((bot_id, interaction_id, int(code)))
        return True

    async def upload_media_bytes(
        self, file_type: int, filename: str, content_type: str, data: bytes
    ) -> MediaRegisterFileResult:
        idx = len(self.uploads) + 1
        self.uploads.append(
            {
                "file_type": int(file_type),
                "filename": filename,
                "content_type": content_type,
                "size": len(data),
                "data": data,
            }
        )
        return MediaRegisterFileResult(
            media_id=f"med_{idx:02d}",
            size_bytes=len(data),
            sha256="a" * 64,
            expires_at="2026-12-07T19:00:00Z",
        )

    async def media_public_url(
        self, media_id: str, *, ttl_seconds: int | None = None
    ) -> MediaPublicUrlResult:
        self.public_url_calls.append((media_id, ttl_seconds))
        return MediaPublicUrlResult(
            url=f"https://bot.example.com/media/{media_id}?sig=demo",
            expires_at="2026-12-07T18:40:00Z",
        )

    async def kv_get(self, key: str) -> KvGetResult:
        if key in self.kv:
            return KvGetResult(found=True, value=self.kv[key])
        return KvGetResult(found=False)

    async def kv_set(self, key: str, value: Any, *, ttl_seconds: int | None = None) -> bool:
        self.kv[key] = value
        return True


def _dispatch_params(
    route_kind: str,
    route_key: str,
    *,
    command_args: str | None = None,
    interaction_id: str | None = None,
    button_data: str | None = None,
    actor_is_admin: bool = False,
) -> EventDispatchParams:
    event_d: dict[str, Any] = {"id": "MSG_1"}
    if button_data is not None:
        event_d["data"] = {"resolved": {"button_data": button_data, "button_id": "btn"}}
    env = EventEnvelope(
        bot_id="main",
        app_id="10203040",
        sandbox=False,
        event_id="ev_1",
        event_type="INTERACTION_CREATE"
        if route_kind == "interaction"
        else "GROUP_AT_MESSAGE_CREATE",
        received_at="2026-12-07T18:00:00Z",
        source_target=MessageTarget.group("GRP_1"),
        actor_openid="MEM_1",
        actor_is_admin=actor_is_admin,
        msg_id=None if route_kind == "interaction" else "MSG_1",
        interaction_id=interaction_id,
        event={"t": "TEST", "d": event_d},
    )
    return EventDispatchParams(
        route_kind=route_kind,
        route_key=route_key,
        command_args=command_args,
        envelope=env,
    )


def test_plugin_toml_conforms_to_rust_manifest_schema() -> None:
    manifest = tomllib.loads((PLUGIN_DIR / "plugin.toml").read_text(encoding="utf-8"))
    assert manifest["id"] == "utility-py"
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", manifest["id"])
    assert ".." not in manifest["command"]
    assert "\n" not in manifest["command"] and manifest["command"].strip()
    assert manifest["capabilities"] == [
        "qq:send_passive",
        "media:upload",
        "media:public_url",
        "kv:rw",
    ]
    assert manifest["env_allowlist"] == ["HX_API_BASE_URL", "HITOKOTO_DATA_DIR"]
    assert "http_mount" not in manifest

    limits = manifest["limits"]
    assert limits["max_concurrent_dispatches"] > 0
    assert limits["rpc_timeout_ms"] > 0
    assert limits["heartbeat_interval_ms"] > 0
    assert limits["heartbeat_timeout_ms"] >= limits["heartbeat_interval_ms"]
    assert manifest["restart"]["max_backoff_ms"] >= manifest["restart"]["initial_backoff_ms"]

    # Pillow 必须为核心必装依赖（宿主媒体白名单禁止 SVG）
    pyproject = tomllib.loads((PLUGIN_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    assert any(d.lower().startswith("pillow") for d in deps)


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("tone", list(TONE_PALETTES.keys()))
def test_render_card_svg_all_tones_and_themes_valid_xml(theme: str, tone: str) -> None:
    spec = {
        "tone": tone,
        "eyebrow": f"TEST · {tone}",
        "title": f"卡片标题 {tone} with long English suffix for wrapping verification",
        "badge": tone.upper(),
        "summary_quote": "克制精密风引用条。\n第二行摘要内容。",
        "fields": [
            {
                "key": "Branch",
                "value": "feat/python-sdk-very-long-branch-name-to-truncate",
                "code": True,
            },
            {"key": "Latency", "value": "38 ms", "code": False},
            {"key": "SpanFull", "value": "奇数最后一项跨两列显示", "code": False},
        ],
        "body_markdown": "正文段落支持中英文混排折行与最大字符预算。",
        "footnote": "2026-12-07 18:30 UTC",
    }
    svg = render_card_svg(spec, theme=theme, ref_number="#r42")  # type: ignore[arg-type]
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert TONE_PALETTES[tone][f"accent_{theme}"] in svg
    expected_canvas = "#0B0C0E" if theme == "dark" else "#EFF1F4"
    assert expected_canvas in svg
    assert "#r42" in svg
    assert "…" in svg  # 超长 code field 被安全截断
    # 磨砂玻璃与去 AI 味护栏：无点阵网格、无顶栏洗色、无左侧 4px 彩色粗条，含模糊滤镜与云雾光斑
    assert "dot-grid" not in svg
    assert "tone-wash" not in svg
    assert 'width="4"' not in svg
    assert 'id="glass-blur"' in svg
    assert 'id="orb-0"' in svg
    assert 'r="3.5"' in svg


def test_render_card_minimal_without_eyebrow_omits_default_uppercase_label() -> None:
    svg = render_card_svg({"title": "简短状态", "tone": "success"}, theme="light")
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "NOTIFICATION" not in svg
    assert "简短状态" in svg
    assert 'r="3.8"' in svg  # 无 eyebrow/badge 时在标题前保留极简语义小圆点

    if is_pillow_available():
        raw = render_card_png({"title": "简短状态", "tone": "success"}, theme="light")
        assert raw.startswith(b"\x89PNG\r\n\x1a\n")


def test_render_card_svg_escapes_xss_and_xml_injection() -> None:
    evil = '<script>alert("xss")</script> & \'" onerror="alert(1)" ]]> \x00\x07'
    spec = {
        "tone": 'info" onload="alert(1)',  # 非法 tone 必须收敛到 neutral 白名单
        "eyebrow": evil,
        "title": evil,
        "badge": "<b>BAD</b>",
        "summary_quote": f"quote {evil}",
        "fields": [{"key": "<k>", "value": evil, "code": True}],
        "body_markdown": f"<foreignObject>{evil}</foreignObject>",
        "footnote": evil,
    }
    svg = render_card_svg(spec, theme="dark", brand="<svg/onload=alert(1)>")
    # 必须是严格合法的 XML，且不含任何注入标签
    root = ET.fromstring(svg)
    tag_names = {el.tag.rsplit("}", 1)[-1].lower() for el in root.iter()}
    assert "script" not in tag_names
    assert "foreignobject" not in tag_names
    assert "<script>" not in svg
    assert 'onload="alert(1)"' not in svg
    assert "\x00" not in svg
    assert "&lt;script&gt;" in svg


def test_render_card_validation_rejects_bad_theme_and_empty_title() -> None:
    with pytest.raises(ValueError, match="theme"):
        render_card_svg({"title": "ok"}, theme="neon")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="title"):
        render_card_svg({"title": "   "}, theme="dark")


def test_render_card_png_and_export_demo_samples(tmp_path: Path) -> None:
    written = export_demo_samples(tmp_path)
    svg_files = [p for p in written if p.suffix == ".svg"]
    assert len(svg_files) == 6  # 3 demo × 2 theme

    if is_pillow_available():
        from PIL import Image

        png_files = [p for p in written if p.suffix == ".png"]
        assert len(png_files) == 6
        raw = render_card_png(
            CardSpec(tone=CardTone.SUCCESS, title="Retina PNG 测试", badge="OK"),
            theme="dark",
            width=760,
            scale=2,
        )
        assert raw.startswith(b"\x89PNG\r\n\x1a\n")
        with Image.open(png_files[0]) as im:
            assert im.width == 1520
            assert im.height > 200


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://api.example.com",
        "http://localhost:8000",
        "http://0.0.0.0:8000",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1:8080",
        "http://192.168.1.1",
        "http://[::1]:8000",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.0.1",
        "https://169.254.169.254",
        "https://[::1]",
        "https://localhost",
        "https://metadata.google.internal",
        "https://svc.internal",
        "https://printer.local",
        "https://user:pass@api.example.com",
        "https://api.example.com?foo=1",
        "https://api.example.com#frag",
        "https://api.example.com/v1/../admin",
        "https://api.example.com\r\nX-Inject: 1",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://api.example.com",
    ],
)
def test_ssrf_url_validator_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_api_base_url(bad_url)


def test_ssrf_url_validator_allows_https_and_local_loopback() -> None:
    assert validate_api_base_url("https://api.example.com/") == "https://api.example.com"
    assert (
        validate_api_base_url("https://api.example.com/v1/") == "https://api.example.com/v1"
    )
    assert validate_api_base_url("http://127.0.0.1:18080/") == "http://127.0.0.1:18080"


async def test_api_client_mock_hitokoto_health_and_redirect_block() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hitokoto":
            return httpx.Response(
                200,
                json={
                    "id": 2048,
                    "hitokoto": "星光不问赶路人。",
                    "from": "时光笔记",
                    "from_who": "大冰",
                    "type": "i",
                },
            )
        if request.url.path == "/health":
            return httpx.Response(
                200, json={"status": "ok", "service": "hx-api", "version": "1.2.0"}
            )
        if request.url.path == "/redir/hitokoto":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        item = await fetch_hitokoto("https://api.example.com", http_client=http_client)
        assert item.content == "星光不问赶路人。"
        assert item.source == "时光笔记"
        assert item.author == "大冰"
        assert item.item_id == "2048"

        probe = await check_api_health("https://api.example.com", http_client=http_client)
        assert probe.ok is True
        assert probe.status_code == 200
        assert probe.service == "hx-api"
        assert probe.version == "1.2.0"

        with pytest.raises(UnsafeUrlError, match="redirect"):
            await fetch_hitokoto("https://api.example.com/redir", http_client=http_client)


async def test_utility_commands_and_interaction_callbacks() -> None:
    call_count = {"hitokoto": 0, "health": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hitokoto":
            call_count["hitokoto"] += 1
            return httpx.Response(
                200,
                json={"hitokoto": f"第 {call_count['hitokoto']} 条一言", "from": "测试集"},
            )
        if request.url.path == "/health":
            call_count["health"] += 1
            if call_count["health"] == 1:
                return httpx.Response(200, json={"status": "ok", "version": "2.0"})
            return httpx.Response(503, json={"status": "down", "message": "maintenance"})
        return httpx.Response(404)

    assert parse_card_command_args("light 标题 | 摘要") == ("light", "标题", "摘要", "both")
    assert parse_card_command_args("--mode url dark A | B") == ("dark", "A", "B", "url")

    fake = FakeHostClient()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        app = create_app(api_base_url="http://127.0.0.1:18080", http_client=http_client)

        # 1. /hitokoto（直查本地离线语料库，绝不发起外网 /hitokoto 请求）
        res = await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "command",
                "route_key": "/hitokoto",
                "envelope": _dispatch_params("command", "/hitokoto").envelope.to_dict(),
            },
        )
        assert res == {"outcome": {"kind": "handled"}}
        assert call_count["hitokoto"] == 0
        htk_card = fake.sent_cards[-1]
        assert htk_card.validate_enterprise() == []
        assert htk_card.eyebrow == "实用工具 · 一言"
        assert htk_card.badge == "一言"
        assert htk_card.summary_quote
        assert htk_card.footnote is not None
        assert "+08:00 · 本地一言库" in htk_card.footnote
        assert "UTC" not in htk_card.footnote
        assert "api.example.com" not in htk_card.footnote
        assert "延迟" not in {f.key for f in htk_card.fields}
        assert htk_card.actions[0][0].data == "util:hitokoto"

        # 2. 回调 util:hitokoto（先 ack_interaction 再本地换一条新卡片，零外网调用）
        await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "interaction",
                "route_key": "util:hitokoto",
                "envelope": _dispatch_params(
                    "interaction",
                    "util:hitokoto",
                    interaction_id="INT_HTK",
                    button_data="util:hitokoto",
                ).envelope.to_dict(),
            },
        )
        assert call_count["hitokoto"] == 0
        assert fake.acks[-1] == ("main", "INT_HTK", int(InteractionAckCode.SUCCESS))
        assert fake.sent_cards[-1].summary_quote
        assert fake.sent_cards[-1].summary_quote != htk_card.summary_quote

        # 3. /api-status（管理员两次调用验证 KV 上次检测对比）
        for _ in range(2):
            await app.dispatch_rpc(
                fake,  # type: ignore[arg-type]
                "event.dispatch",
                {
                    "route_kind": "command",
                    "route_key": "/api-status",
                    "envelope": _dispatch_params(
                        "command", "/api-status", actor_is_admin=True
                    ).envelope.to_dict(),
                },
            )
        first_status, second_status = fake.sent_cards[-2], fake.sent_cards[-1]
        assert first_status.tone == CardTone.SUCCESS
        assert first_status.eyebrow == "接口探活"
        assert first_status.badge == "在线"
        assert {f.key for f in first_status.fields} >= {
            "接口地址",
            "响应延迟",
            "状态码",
            "趋势对比",
        }
        assert second_status.tone == CardTone.WARNING
        assert any("上次" in f.value for f in second_status.fields)

        # 校验指令注册表 RBAC 标记、分组与别名不与宿主内置 /status 冲突
        reg_cmds = {c["name"]: c for c in app.registration_payload()["commands"]}
        assert "admin_only" not in reg_cmds["/hitokoto"]
        assert reg_cmds["/hitokoto"]["category"] == "娱乐与工具"
        api_status_cmd = reg_cmds["/api-status"]
        assert api_status_cmd["aliases"] == ["/ping-api", "/apistatus"]
        assert "/status" not in api_status_cmd["aliases"]
        assert api_status_cmd["admin_only"] is True
        assert api_status_cmd["category"] == "系统运维与调试"
        assert reg_cmds["/card"]["admin_only"] is True
        assert reg_cmds["/card"]["category"] == "系统运维与调试"

        # 4. /card 同时演示 upload_media_bytes 直传（强制 image/png）与 media_public_url 外链
        await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "command",
                "route_key": "/card",
                "command_args": "dark 部署完成 | v0.1.0 已上线",
                "envelope": _dispatch_params(
                    "command", "/card", actor_is_admin=True
                ).envelope.to_dict(),
            },
        )
        assert len(fake.uploads) == 1
        assert fake.uploads[0]["content_type"] == "image/png"
        assert fake.uploads[0]["filename"].endswith(".png")
        assert len(fake.sent_media) == 1
        assert fake.public_url_calls[-1][0] == "med_01"
        card_reply = fake.sent_cards[-1]
        assert card_reply.image is not None
        assert card_reply.image.url.startswith("https://bot.example.com/media/med_01")
        assert card_reply.actions[0][0].data == "util:card_theme:light"

        # 5. 管理员回调 util:card_theme:light 复用缓存标题并重新渲染亮色卡片
        await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "interaction",
                "route_key": "util:card_theme:light",
                "envelope": _dispatch_params(
                    "interaction",
                    "util:card_theme:light",
                    interaction_id="INT_THM",
                    button_data="util:card_theme:light",
                    actor_is_admin=True,
                ).envelope.to_dict(),
            },
        )
        assert fake.acks[-1] == ("main", "INT_THM", int(InteractionAckCode.SUCCESS))
        assert fake.sent_cards[-1].title == "部署完成"
        assert fake.sent_cards[-1].eyebrow == "磨砂卡片渲染"
        assert fake.sent_cards[-1].badge == "浅色"
        assert {f.key for f in fake.sent_cards[-1].fields} == {"格式", "媒体编号", "大小", "路径"}
        assert len(fake.uploads) == 2

        # 6. 管理员非法主题回调 ack FAILED
        await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "interaction",
                "route_key": "util:card_theme:neon",
                "envelope": _dispatch_params(
                    "interaction",
                    "util:card_theme:neon",
                    interaction_id="INT_BAD",
                    button_data="util:card_theme:neon",
                    actor_is_admin=True,
                ).envelope.to_dict(),
            },
        )
        assert fake.acks[-1] == ("main", "INT_BAD", int(InteractionAckCode.FAILED))


async def test_non_admin_denied_for_api_status_card_and_theme_callback() -> None:
    """纵深 RBAC：非管理员调用 `/api-status`、`/card` 与主题回调必须被拒绝且零副作用。"""
    http_hits = 0

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_hits
        http_hits += 1
        return httpx.Response(200, json={"status": "ok"})

    fake = FakeHostClient()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        app = create_app(api_base_url="http://127.0.0.1:18080", http_client=http_client)

        for cmd, args in [("/api-status", None), ("/card", "dark 标题 | 摘要")]:
            res = await app.dispatch_rpc(
                fake,  # type: ignore[arg-type]
                "event.dispatch",
                {
                    "route_kind": "command",
                    "route_key": cmd,
                    "command_args": args,
                    "envelope": _dispatch_params(
                        "command", cmd, actor_is_admin=False
                    ).envelope.to_dict(),
                },
            )
            assert res == {"outcome": {"kind": "handled"}}
            denied = fake.sent_cards[-1]
            assert denied.tone == CardTone.WARNING
            assert "权限不足" in denied.title

        cb_res = await app.dispatch_rpc(
            fake,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "interaction",
                "route_key": "util:card_theme:light",
                "envelope": _dispatch_params(
                    "interaction",
                    "util:card_theme:light",
                    interaction_id="INT_NO_ADMIN",
                    button_data="util:card_theme:light",
                    actor_is_admin=False,
                ).envelope.to_dict(),
            },
        )
        assert cb_res == {"outcome": {"kind": "ignored"}}
        assert fake.acks[-1] == ("main", "INT_NO_ADMIN", int(InteractionAckCode.ADMIN_ONLY))

    assert http_hits == 0
    assert fake.kv == {}
    assert fake.uploads == []
    assert fake.sent_media == []


async def test_card_command_degrades_without_uploading_svg_when_pillow_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """缺失 Pillow 时 `/card` 必须优雅降级为文本卡片，绝不向宿主上传 `image/svg+xml`。"""
    import main as main_mod

    monkeypatch.setattr(main_mod, "is_pillow_available", lambda: False)
    fake = FakeHostClient()
    app = create_app(api_base_url="http://127.0.0.1:18080")

    res = await app.dispatch_rpc(
        fake,  # type: ignore[arg-type]
        "event.dispatch",
        {
            "route_kind": "command",
            "route_key": "/card",
            "command_args": "dark 降级标题 | 降级摘要",
            "envelope": _dispatch_params(
                "command", "/card", actor_is_admin=True
            ).envelope.to_dict(),
        },
    )
    assert res == {"outcome": {"kind": "handled"}}
    assert fake.uploads == []
    assert fake.sent_media == []
    assert fake.public_url_calls == []
    assert len(fake.sent_cards) == 1
    degraded = fake.sent_cards[0]
    assert degraded.tone == CardTone.WARNING
    assert degraded.badge == "缺少图像库"
    assert degraded.title == "降级标题"
    assert degraded.summary_quote == "降级摘要"
    assert any("pillow" in f.value.lower() for f in degraded.fields)


class _CountingStream(httpx.AsyncByteStream):
    """分块输出字节并记录实际被消费的块数与关闭状态，验证流式提前中止。"""

    def __init__(self, chunk_size: int, total_chunks: int) -> None:
        self._chunk = b"x" * chunk_size
        self._total = total_chunks
        self.yielded = 0
        self.closed = False

    async def __aiter__(self) -> Any:
        for _ in range(self._total):
            self.yielded += 1
            yield self._chunk

    async def aclose(self) -> None:
        self.closed = True


async def test_api_client_streaming_aborts_and_closes_over_64kib() -> None:
    streams: list[_CountingStream] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/cl/hitokoto":
            s = _CountingStream(8192, 20)
            streams.append(s)
            return httpx.Response(200, headers={"content-length": str(20 * 8192)}, stream=s)
        s = _CountingStream(8192, 20)  # 160 KiB > 64 KiB (8 块刚好 64 KiB，第 9 块即中止)
        streams.append(s)
        return httpx.Response(200, stream=s)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http_client:
        with pytest.raises(ValueError, match="exceeds 65536 bytes"):
            await fetch_hitokoto("https://api.example.com", http_client=http_client)
        assert streams[-1].yielded == 9  # 绝未读完 20 块
        assert streams[-1].closed is True

        # Content-Length 声明超限时应 0 块提前中止
        with pytest.raises(ValueError, match="exceeds 65536 bytes"):
            await fetch_hitokoto("https://api.example.com/cl", http_client=http_client)
        assert streams[-1].yielded == 0
        assert streams[-1].closed is True

        probe = await check_api_health("https://api.example.com", http_client=http_client)
        assert probe.ok is False
        assert probe.detail is not None and "65536" in probe.detail
        assert streams[-1].yielded == 9
        assert streams[-1].closed is True


async def test_utility_command_min_levels_and_actor_level_guard() -> None:
    app = create_app(api_base_url="https://api.example.com")
    wire_by_name = {entry.name: entry.to_wire_dict() for entry in app.commands}
    assert wire_by_name["/hitokoto"]["min_level"] == "user"
    assert "admin_only" not in wire_by_name["/hitokoto"]
    assert wire_by_name["/api-status"]["min_level"] == "admin"
    assert wire_by_name["/api-status"]["admin_only"] is True
    assert wire_by_name["/card"]["min_level"] == "admin"
    assert wire_by_name["/card"]["admin_only"] is True

    fake = FakeHostClient()
    # 受信任成员（trusted）仍不能调用 admin 级指令
    res_trusted = await app.dispatch_rpc(
        fake,  # type: ignore[arg-type]
        "event.dispatch",
        {
            "route_kind": "command",
            "route_key": "/card",
            "command_args": "标题 | 摘要",
            "envelope": {
                "bot_id": "bot-main",
                "app_id": "app-1",
                "sandbox": True,
                "event_id": "ev-tr",
                "event_type": "GROUP_AT_MESSAGE_CREATE",
                "received_at": "2026-12-08T00:00:00Z",
                "source_target": {"kind": "group", "group_openid": "grp-1"},
                "actor_openid": "u-trusted",
                "actor_level": "trusted",
                "msg_id": "m-tr",
                "event": {},
            },
        },
    )
    assert res_trusted == {"outcome": {"kind": "handled"}}
    assert fake.sent_cards[-1].badge == "仅管理员"

    # 超级管理员（super_admin，未显式传 actor_is_admin）可通过 admin 级守卫
    res_super = await app.dispatch_rpc(
        fake,  # type: ignore[arg-type]
        "event.dispatch",
        {
            "route_kind": "command",
            "route_key": "/card",
            "command_args": "dark 标题 | 摘要",
            "envelope": {
                "bot_id": "bot-main",
                "app_id": "app-1",
                "sandbox": True,
                "event_id": "ev-sa",
                "event_type": "GROUP_AT_MESSAGE_CREATE",
                "received_at": "2026-12-08T00:00:00Z",
                "source_target": {"kind": "group", "group_openid": "grp-1"},
                "actor_openid": "u-super",
                "actor_level": "super_admin",
                "msg_id": "m-sa",
                "event": {},
            },
        },
    )
    assert res_super == {"outcome": {"kind": "handled"}}
    assert fake.sent_cards[-1].badge != "仅管理员"
