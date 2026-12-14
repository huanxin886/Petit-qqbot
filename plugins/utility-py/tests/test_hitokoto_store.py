"""本地离线一言 `.txt` 语料库加载器与零外网 `/hitokoto` 卡片单元测试。"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_SDK_SRC = _PLUGIN_DIR.parents[1] / "sdks" / "python" / "src"
for _p in (str(_PLUGIN_DIR), str(_SDK_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hx_qqbot_sdk import (  # noqa: E402
    ButtonStyle,
    CardSpec,
    InteractionAckCode,
    MessageTarget,
    QqSendResult,
    RenderMode,
)

from hitokoto_store import DEFAULT_HITOKOTO_DIR, HitokotoCorpus  # noqa: E402
from main import create_app  # noqa: E402


class _MiniHost:
    def __init__(self) -> None:
        self.cards: list[CardSpec] = []
        self.acks: list[tuple[str, str, int]] = []

    async def reply_card(self, _env: Any, card: CardSpec, **_: Any) -> QqSendResult:
        self.cards.append(card)
        return QqSendResult(rendered_mode=RenderMode.PLAIN_TEXT, message_id=f"m-{len(self.cards)}")

    async def ack_interaction(
        self, bot_id: str, interaction_id: str, code: InteractionAckCode | int = 0
    ) -> bool:
        self.acks.append((bot_id, interaction_id, int(code)))
        return True


def test_real_local_hitokoto_corpus_loads_all_12_categories() -> None:
    """加载仓库内置 `data/hitokoto/` 真实语料库，验证 12 分类与 >10000 句可读。"""
    corpus = HitokotoCorpus(DEFAULT_HITOKOTO_DIR, rng=random.Random(7))
    assert corpus.total_count >= 10000
    assert len(corpus.categories) == 12
    assert {"动画", "诗词", "文学", "游戏", "哲学", "网易云", "抖机灵"} <= set(corpus.categories)

    poetry = corpus.pick("诗词")
    assert poetry.category == "诗词"
    assert poetry.content

    anime_by_alias = corpus.pick("动漫")
    assert anime_by_alias.category == "动画"

    anime_by_code = corpus.pick("a")
    assert anime_by_code.category == "动画"

    # 未命中分类名时安全回退全库随机，不抛错
    fallback = corpus.pick("不存在的神秘分类")
    assert fallback.content
    assert fallback.category in corpus.categories


def test_custom_plain_txt_comments_env_override_and_empty_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. 空目录内置兜底不崩溃
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    empty_corpus = HitokotoCorpus(empty_dir)
    assert empty_corpus.total_count == 0
    default_item = empty_corpus.pick()
    assert default_item.content and default_item.category == "默认"

    # 2. 自定义纯文本单行 .txt（含 BOM、空行与注释）+ TSV 分类文件 + 环境变量覆盖
    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()
    (custom_dir / "我的收藏.txt").write_bytes(
        "# comment line\n\n测试纯文本一言一\n测试纯文本一言二\n".encode("utf-8-sig")
    )
    (custom_dir / "k_哲学.txt").write_text(
        "# 哲学语录\n凡是过往，皆为序章。\t暴风雨\t莎士比亚\t9001\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("HITOKOTO_DATA_DIR", str(custom_dir))
    corpus = HitokotoCorpus(rng=random.Random(1))
    assert corpus.total_count == 3
    assert set(corpus.categories) == {"我的收藏", "哲学"}

    p1 = corpus.pick("我的收藏")
    p2 = corpus.pick("我的收藏")
    assert p1.source == "本地一言库"
    assert p1.author is None and p1.item_id is None
    assert p1.content != p2.content  # 两条时绝不连续重复

    phil = corpus.pick("k")
    assert phil.content == "凡是过往，皆为序章。"
    assert phil.source == "暴风雨"
    assert phil.author == "莎士比亚"
    assert phil.category == "哲学"
    assert phil.item_id == "9001"


async def test_hitokoto_command_category_arg_and_zero_network_card_style() -> None:
    """`/hitokoto [分类]` 与 `util:hitokoto` 严禁发外网请求，且卡片格式精炼合规。"""

    def _forbid_network(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"hitokoto must not perform network call: {request.url}")

    host = _MiniHost()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_forbid_network)) as http_client:
        app = create_app(
            api_base_url="http://127.0.0.1:18080",
            http_client=http_client,
            hitokoto_dir=DEFAULT_HITOKOTO_DIR,
        )

        # 验证命令注册 usage 与中文说明
        reg = {c["name"]: c for c in app.registration_payload()["commands"]}
        assert reg["/hitokoto"]["usage"] == "/hitokoto [分类]"
        assert "本地离线" in reg["/hitokoto"]["description"]

        env = {
            "bot_id": "main",
            "app_id": "app-1",
            "sandbox": True,
            "event_id": "ev-htk-1",
            "event_type": "GROUP_AT_MESSAGE_CREATE",
            "received_at": "2026-12-08T00:00:00Z",
            "source_target": MessageTarget.group("grp-1").to_dict(),
            "actor_openid": "u-1",
            "msg_id": "m-1",
            "event": {},
        }

        await app.dispatch_rpc(
            host,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "command",
                "route_key": "/hitokoto",
                "command_args": "诗词",
                "envelope": env,
            },
        )
        card = host.cards[-1]
        assert card.validate_enterprise() == []
        assert card.title == "每日一言"
        assert card.summary_quote
        field_map = {f.key: f.value for f in card.fields}
        assert field_map["分类"] == "诗词"
        assert "延迟" not in field_map
        assert "编号" not in field_map
        assert card.footnote is not None
        assert "+08:00 · 本地一言库" in card.footnote
        assert "UTC" not in card.footnote
        assert "api.example.com" not in card.footnote

        # 按钮行校验：<=3 个按钮，<=1 Primary
        assert len(card.actions) == 1
        row = card.actions[0]
        assert len(row) == 3
        assert sum(1 for b in row if b.style == ButtonStyle.PRIMARY) == 1
        assert [(b.label, b.data) for b in row] == [
            ("换一条", "util:hitokoto"),
            ("诗词", "/一言 诗词"),
            ("动漫", "/一言 动漫"),
        ]

        # 回调 util:hitokoto 同样零外网请求
        await app.dispatch_rpc(
            host,  # type: ignore[arg-type]
            "event.dispatch",
            {
                "route_kind": "interaction",
                "route_key": "util:hitokoto",
                "envelope": {
                    **env,
                    "event_id": "ev-htk-2",
                    "interaction_id": "INT_LOCAL_1",
                    "event": {"d": {"data": {"resolved": {"button_data": "util:hitokoto"}}}},
                },
            },
        )
        assert host.acks[-1] == ("main", "INT_LOCAL_1", int(InteractionAckCode.SUCCESS))
        assert len(host.cards) == 2
        assert host.cards[-1].validate_enterprise() == []
