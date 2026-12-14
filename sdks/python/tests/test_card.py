"""`CardBuilder` / `CardSpec` 线格式一致性与 5×5 硬/软约束测试。"""

from __future__ import annotations

import pytest

from hx_qqbot_sdk import (
    NEUTRAL_PALETTE,
    ActionType,
    ButtonPermission,
    ButtonStyle,
    CardBuilder,
    CardButton,
    CardImage,
    CardSpec,
    CardTone,
    CommandSubroute,
    EventEnvelope,
    PermissionType,
    PluginApp,
    ValidationError,
    danger_card,
    escape_qq_markdown,
    info_card,
    merged_card,
    neutral_card,
    qq_cmd_input_tag,
    success_card,
    truncate_chars,
    warning_card,
)


def test_tone_palettes_match_design_system() -> None:
    expected = {
        CardTone.NEUTRAL: ("◆", "#52525B", "#F4F4F5", "#A1A1AA", "#27272A"),
        CardTone.INFO: ("●", "#2563EB", "#EFF6FF", "#60A5FA", "#172554"),
        CardTone.SUCCESS: ("✓", "#16A34A", "#F0FDF4", "#4ADE80", "#052E16"),
        CardTone.WARNING: ("△", "#D97706", "#FFFBEB", "#FBBF24", "#451A03"),
        CardTone.DANGER: ("✕", "#DC2626", "#FEF2F2", "#F87171", "#450A0A"),
        CardTone.MERGED: ("◈", "#7C3AED", "#F5F3FF", "#A78BFA", "#2E1065"),
    }
    for tone, (glyph, al, sl, ad, sd) in expected.items():
        pal = tone.palette()
        assert (
            pal.glyph,
            pal.accent_light,
            pal.surface_light,
            pal.accent_dark,
            pal.surface_dark,
        ) == (
            glyph,
            al,
            sl,
            ad,
            sd,
        )
        assert tone.accent_hex(dark=False) == al
        assert tone.accent_hex(dark=True) == ad
        assert tone.surface_hex(dark=False) == sl
        assert tone.surface_hex(dark=True) == sd

    assert NEUTRAL_PALETTE["light"]["bg_canvas"] == "#FAFAFA"
    assert NEUTRAL_PALETTE["dark"]["bg_canvas"] == "#09090B"


def test_card_spec_wire_format_matches_rust_schema_and_roundtrips() -> None:
    spec = (
        merged_card(
            "Fix race in TokenRefresher", eyebrow="GITHUB · org/repo · #r12", badge="MERGED"
        )
        .summary_quote("Singleflight mutex eliminates duplicate token fetches.")
        .code_field("Branch", "fix/token-singleflight")
        .field("Author", "@example-user")
        .body("已通过 **8 路** 并发测试")
        .body_max_chars(600)
        .image(
            CardImage(alt="ci", url="https://cdn.example.com/ci.png", width_px=640, height_px=320)
        )
        .footnote("2026-12-07 17:45 · #r12")
        .action_row(
            [
                CardButton.callback("approve", "批准", "gh:approve:#r12")
                .primary()
                .specify_users(["U_1"])
                .with_visited_label("已批准")
                .with_plain_hint("/gh approve #r12"),
                CardButton.link("view", "查看", "https://github.com/org/repo/pull/12"),
                CardButton.command("merge", "合并", "/gh merge #r12").danger().with_enter(True),
            ]
        )
        .try_build()
    )

    wire = spec.to_dict()
    assert wire == {
        "tone": "merged",
        "eyebrow": "GITHUB · org/repo · #r12",
        "title": "Fix race in TokenRefresher",
        "badge": "MERGED",
        "summary_quote": "Singleflight mutex eliminates duplicate token fetches.",
        "fields": [
            {"key": "Branch", "value": "fix/token-singleflight", "code": True},
            {"key": "Author", "value": "@example-user", "code": False},
        ],
        "body_markdown": "已通过 **8 路** 并发测试",
        "escape_body": True,
        "body_max_chars": 600,
        "image": {
            "alt": "ci",
            "url": "https://cdn.example.com/ci.png",
            "width_px": 640,
            "height_px": 320,
        },
        "footnote": "2026-12-07 17:45 · #r12",
        "actions": [
            [
                {
                    "id": "approve",
                    "label": "批准",
                    "visited_label": "已批准",
                    "style": 4,
                    "action_type": 1,
                    "data": "gh:approve:#r12",
                    "permission": {"type": 0, "specify_user_ids": ["U_1"]},
                    "plain_hint": "/gh approve #r12",
                },
                {
                    "id": "view",
                    "label": "查看",
                    "style": 1,
                    "action_type": 0,
                    "data": "https://github.com/org/repo/pull/12",
                    "permission": {"type": 2},
                },
                {
                    "id": "merge",
                    "label": "合并",
                    "style": 3,
                    "action_type": 2,
                    "data": "/gh merge #r12",
                    "permission": {"type": 2},
                    "enter": True,
                },
            ]
        ],
    }

    restored = CardSpec.from_dict(wire)
    assert restored.to_dict() == wire
    assert spec.validate_enterprise() == []


def test_minimal_card_omits_optional_fields() -> None:
    wire = CardBuilder("Ping").build().to_dict()
    assert wire == {"tone": "neutral", "title": "Ping", "escape_body": True}

    # 快捷 helper 均正确设置 tone
    assert neutral_card("a").build().tone == CardTone.NEUTRAL
    assert info_card("a").build().tone == CardTone.INFO
    assert success_card("a").build().tone == CardTone.SUCCESS
    assert warning_card("a").build().tone == CardTone.WARNING
    assert danger_card("a").build().tone == CardTone.DANGER
    assert merged_card("a").build().tone == CardTone.MERGED


def test_button_enums_match_qq_official_integers() -> None:
    assert [int(s) for s in ButtonStyle] == [0, 1, 3, 4]
    with pytest.raises(ValueError):
        ButtonStyle(2)  # QQ 官方协议不存在 style=2

    assert [int(a) for a in ActionType] == [0, 1, 2]
    assert [int(p) for p in PermissionType] == [0, 1, 2, 3]

    roles_perm = ButtonPermission.specify_roles(["R1", "R2"]).to_dict()
    assert roles_perm == {"type": 3, "specify_role_ids": ["R1", "R2"]}
    assert ButtonPermission.managers_only().to_dict() == {"type": 1}


def test_keyboard_5x5_hard_limits_rejected() -> None:
    # 空标题
    with pytest.raises(ValidationError, match="title"):
        CardBuilder("   ").try_build()

    # 5×5 边界值合法
    valid_5x5 = CardBuilder("Boundary")
    for r in range(5):
        valid_5x5.action_row(
            [CardButton.callback(f"b{r}_{c}", f"B{c}", f"d:{c}") for c in range(5)]
        )
    valid_5x5.try_build()

    # 6 行拒绝
    too_many_rows = CardBuilder("Too many rows")
    for r in range(6):
        too_many_rows.action_row([CardButton.callback(f"b{r}", "OK", "d")])
    with pytest.raises(ValidationError, match="6 rows"):
        too_many_rows.try_build()

    # 单行 6 键拒绝
    too_many_cols = CardBuilder("Too many cols").action_row(
        [CardButton.callback(f"b{c}", f"B{c}", "d") for c in range(6)]
    )
    with pytest.raises(ValidationError, match="6 buttons"):
        too_many_cols.try_build()

    # 空行拒绝
    with pytest.raises(ValidationError, match="must not be empty"):
        CardBuilder("Empty row").action_row([]).try_build()

    # 空按钮 id / label 拒绝
    with pytest.raises(ValidationError, match="`id`"):
        CardBuilder("Bad id").action_row([CardButton.callback("  ", "OK", "d")]).try_build()
    with pytest.raises(ValidationError, match="`label`"):
        CardBuilder("Bad label").action_row([CardButton.callback("ok", " ", "d")]).try_build()


def test_validate_enterprise_soft_warnings() -> None:
    builder = CardBuilder("Dense card")
    for i in range(9):
        builder.field(f"k{i}", f"v{i}")
    builder.action_row(
        [
            CardButton.callback("p1", "Primary One", "a").primary(),
            CardButton.callback("p2", "Primary Two Very Long Label!!", "b").primary(),
            CardButton.callback("s1", "Three", "c"),
            CardButton.callback("s2", "Four", "d"),
        ]
    )
    warnings = builder.build().validate_enterprise()
    kinds = {w.kind for w in warnings}
    assert kinds == {
        "row_exceeds_recommended_columns",
        "long_button_label",
        "multiple_primary_buttons",
        "too_many_fields",
    }


def test_render_native_markdown_and_plain_text_invariants() -> None:
    # 先截断再转义：避免截断恰好落在反斜杠中间
    spec = (
        info_card("Title [x]", eyebrow="SYS · CHECK", badge="OK`1")
        .summary_quote("Line 1\nLine *2*")
        .field("Env", "prod")
        .code_field("LongerKey", "sha`abc")
        .body("a*b*c*d*e")
        .body_max_chars(5)
        .image(CardImage(alt="pic", url="https://example.com/a.png", width_px=300, height_px=200))
        .footnote("2026-12-07")
        .action_row(
            [
                CardButton.callback("cb", "刷新", "u:ref").with_plain_hint("/refresh"),
                CardButton.command("cmd", "状态", "/status"),
                CardButton.link("lnk", "文档", "https://example.com"),
            ]
        )
        .build()
    )

    md, kb = spec.render_native_markdown()
    content = md["content"]
    assert "\u200b" in content
    assert "### ● Title [x]  `OK'1`" in content
    assert "**LongerKey**  `sha'abc`" in content
    # `truncate_chars("a*b*c*d*e", 5)` == "a*b*…" -> 转义后 "a\\*b\\*…"，尾部绝不能是孤立反斜杠
    assert "a\\*b\\*…" in content
    assert "![pic #300px #200px](https://example.com/a.png)" in content
    # 页脚 `***` 紧接内容并渲染为柔和引用块角标（与 Rust render.rs 对齐）
    assert content.endswith(")\n***\n> 2026-12-07")
    assert "\u200b\n***" not in content
    assert kb is not None
    assert len(kb["content"]["rows"][0]["buttons"]) == 3

    plain = spec.render_plain_text()
    assert "\u200b" not in plain
    assert "● Title [x]  [OK`1]" in plain
    assert "│ Line 1" in plain
    assert "Env       : prod" in plain
    assert "LongerKey : `sha`abc`" in plain
    assert "刷新 (/refresh)  |  状态 (/status)  |  文档: https://example.com" in plain

    assert truncate_chars("abcdef", 4) == "abc…"
    assert truncate_chars("abcdef", 1) == "…"
    assert truncate_chars("abcdef", 0) == ""
    assert escape_qq_markdown("[a](b)*c*") == "[a]\u200b(b)\\*c\\*"


def test_context_aware_escape_qq_markdown_clean_and_injection_safe() -> None:
    # 常见正常文本零反斜杠、零零宽空格
    assert escape_qq_markdown("[rbac].super_admins") == "[rbac].super_admins"
    assert (
        escape_qq_markdown("PR #42 >= 1 | 群聊 (short_code)")
        == "PR #42 >= 1 | 群聊 (short_code)"
    )
    assert escape_qq_markdown(r"C:\Users\alice\demo.py") == r"C:\Users\alice\demo.py"
    assert escape_qq_markdown("#tag 与 ####### seven") == "#tag 与 ####### seven"

    # 链接 / 引用定义 / 图片 / HTML & QQ 标签防注入（用 \u200b 打断而非 \）
    assert escape_qq_markdown("[click](https://evil.test)") == "[click]\u200b(https://evil.test)"
    assert escape_qq_markdown("[ref]: https://evil.test") == "[ref]\u200b: https://evil.test"
    assert escape_qq_markdown("![x](https://evil.test/1.png)") == (
        "!\u200b[x]\u200b(https://evil.test/1.png)"
    )
    assert escape_qq_markdown('<qqbot-cmd-enter text="/rm" />') == (
        '<\u200bqqbot-cmd-enter text="/rm" />'
    )

    # 仅行首块级语法打断（保留前导空白与换行符）
    assert escape_qq_markdown("  ### Heading\r\n> quote") == (
        "  ###\u200b Heading\r\n>\u200b quote"
    )
    assert escape_qq_markdown("---") == "-\u200b--"
    assert escape_qq_markdown("  - - -") == "  -\u200b - -"
    assert escape_qq_markdown("***") == "\\*\u200b\\*\\*"
    assert escape_qq_markdown("___") == "\\_\u200b\\_\\_"

    # 行内强调、代码与反斜杠边界
    assert escape_qq_markdown("_em_ foo_bar _lead trail_ a~b `c`") == (
        "\\_em\\_ foo_bar \\_lead trail\\_ a\\~b \\`c\\`"
    )
    # 末尾孤立 `\` 后无特殊字符不重复转义，与 Rust `render.rs:311-316` 逐字符一致
    assert escape_qq_markdown(r"\* \_ \~ \` \\") == r"\\\* \\\_ \\\~ \\\` \\" + "\\"


def test_card_image_url_encoding_and_qq_cmd_input_tag() -> None:
    img = CardImage(
        alt="demo [ok]",
        url="https://cdn.example.com/a (1)/b c.png",
        width_px=640,
        height_px=320,
    )
    assert img.to_qq_markdown() == (
        "![demo [ok] #640px #320px](https://cdn.example.com/a%20%281%29/b%20c.png)"
    )

    # 无宽高后缀且 alt 以 `]` 结尾时补 `\u200b` 防止与外层 `](url)` 粘连
    img_trailing_bracket = CardImage(alt="pic [1]", url="https://cdn.example.com/a.png")
    assert img_trailing_bracket.to_qq_markdown() == "![pic [1]\u200b](https://cdn.example.com/a.png)"

    tag = qq_cmd_input_tag(" /gh verify ", show='开始 100% "OK"', reference=True)
    assert tag == (
        '<qqbot-cmd-input text="%2Fgh%20verify" '
        'show="%E5%BC%80%E5%A7%8B%20100%25%20%22OK%22" reference="true" />'
    )
    assert "+" not in tag

    default_show = qq_cmd_input_tag("/ping", show="   ")
    assert default_show == '<qqbot-cmd-input text="%2Fping" show="%2Fping" reference="false" />'

    long_text = "a" * 150
    clipped_tag = qq_cmd_input_tag(long_text)
    assert f'text="{"a" * 100}"' in clipped_tag
    assert f'show="{"a" * 100}"' in clipped_tag


def test_command_route_rbac_wire_format_and_envelope_actor_is_admin() -> None:
    sub_pub = CommandSubroute(name="verify", description="发起验证")
    sub_adm = CommandSubroute(name="bind", description="绑定账号", admin_only=True)
    assert sub_pub.to_dict() == {"name": "verify", "description": "发起验证"}
    assert sub_adm.to_dict() == {"name": "bind", "description": "绑定账号", "admin_only": True}
    assert CommandSubroute.from_dict(sub_pub.to_dict()) == sub_pub
    assert CommandSubroute.from_dict(sub_adm.to_dict()) == sub_adm

    app = PluginApp()

    @app.command(
        "/gh",
        aliases=["/github"],
        description="GitHub 助手",
        usage="/gh <subcommand>",
        category="协作",
        admin_only=True,
        subcommands=[sub_pub, sub_adm],
    )
    async def _gh(_client: object, _params: object) -> None:
        pass

    @app.command("/ping", description="探活")
    async def _ping(_client: object, _params: object) -> None:
        pass

    cmds = app.registration_payload()["commands"]
    assert cmds[0] == {
        "name": "/gh",
        "aliases": ["/github"],
        "description": "GitHub 助手",
        "priority": 100,
        "admin_only": True,
        "usage": "/gh <subcommand>",
        "category": "协作",
        "subcommands": [
            {"name": "verify", "description": "发起验证"},
            {"name": "bind", "description": "绑定账号", "admin_only": True},
        ],
    }
    assert cmds[1] == {"name": "/ping", "description": "探活", "priority": 100}

    base_env = {
        "bot_id": "main",
        "app_id": "100",
        "sandbox": False,
        "event_id": "e1",
        "event_type": "GROUP_AT_MESSAGE_CREATE",
        "received_at": "2026-12-07T00:00:00Z",
        "event": {"t": "GROUP_AT_MESSAGE_CREATE", "d": {}},
    }
    member_env = EventEnvelope.from_dict(base_env)
    assert member_env.actor_is_admin is False
    assert "actor_is_admin" not in member_env.to_dict()

    admin_env = EventEnvelope.from_dict({**base_env, "actor_is_admin": True})
    assert admin_env.actor_is_admin is True
    assert admin_env.to_dict()["actor_is_admin"] is True
