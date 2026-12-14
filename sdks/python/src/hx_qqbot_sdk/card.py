"""大厂克制精密风 QQ 卡片模型与构造器（Linear / GitHub / Vercel 风格）。

线格式严格对齐 `crates/qq-official-types/src/card.rs` 与 `message.rs`，
色板常量严格对齐 `docs/design-system.md`。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any

from ._card_render import (
    DEFAULT_BODY_MAX_CHARS as DEFAULT_BODY_MAX_CHARS,
)
from ._card_render import (
    escape_qq_markdown as escape_qq_markdown,
)
from ._card_render import (
    escape_qq_markdown_url,
    render_card_native_markdown,
    render_card_plain_text,
)
from ._card_render import (
    qq_cmd_input_tag as qq_cmd_input_tag,
)
from ._card_render import (
    truncate_chars as truncate_chars,
)
from .errors import ValidationError

# QQ 官方协议 Inline Keyboard 硬上限：最多 5 行 × 每行 1~5 键
MAX_KEYBOARD_ROWS = 5
MAX_BUTTONS_PER_ROW = 5


@dataclass(frozen=True, slots=True)
class TonePalette:
    """单个语义色调对应的几何微标与亮/暗双主题色板。"""

    glyph: str
    accent_light: str
    accent_dark: str
    surface_light: str
    surface_dark: str


# `docs/design-system.md` 定义的中性基底色 token（供 Web / SVG / PNG 卡片复用）
NEUTRAL_PALETTE: dict[str, dict[str, str]] = {
    "light": {
        "bg_canvas": "#FAFAFA",
        "bg_surface": "#FFFFFF",
        "bg_subtle": "#F4F4F5",
        "border_hairline": "#E4E4E7",
        "text_primary": "#09090B",
        "text_secondary": "#52525B",
        "text_muted": "#71717A",
    },
    "dark": {
        "bg_canvas": "#09090B",
        "bg_surface": "#111113",
        "bg_subtle": "#18181B",
        "border_hairline": "#27272A",
        "text_primary": "#FAFAFA",
        "text_secondary": "#A1A1AA",
        "text_muted": "#71717A",
    },
}


class CardTone(StrEnum):
    """卡片语义色调，序列化为 snake_case 字符串。"""

    NEUTRAL = "neutral"
    INFO = "info"
    SUCCESS = "success"
    WARNING = "warning"
    DANGER = "danger"
    MERGED = "merged"

    def palette(self) -> TonePalette:
        return _TONE_PALETTES[self]

    @property
    def glyph(self) -> str:
        return self.palette().glyph

    def accent_hex(self, *, dark: bool = False) -> str:
        pal = self.palette()
        return pal.accent_dark if dark else pal.accent_light

    def surface_hex(self, *, dark: bool = False) -> str:
        pal = self.palette()
        return pal.surface_dark if dark else pal.surface_light


_TONE_PALETTES: dict[CardTone, TonePalette] = {
    CardTone.NEUTRAL: TonePalette("◆", "#52525B", "#A1A1AA", "#F4F4F5", "#27272A"),
    CardTone.INFO: TonePalette("●", "#2563EB", "#60A5FA", "#EFF6FF", "#172554"),
    CardTone.SUCCESS: TonePalette("✓", "#16A34A", "#4ADE80", "#F0FDF4", "#052E16"),
    CardTone.WARNING: TonePalette("△", "#D97706", "#FBBF24", "#FFFBEB", "#451A03"),
    CardTone.DANGER: TonePalette("✕", "#DC2626", "#F87171", "#FEF2F2", "#450A0A"),
    CardTone.MERGED: TonePalette("◈", "#7C3AED", "#A78BFA", "#F5F3FF", "#2E1065"),
}


class RenderMode(StrEnum):
    """卡片三级自动渲染降级模式。"""

    AUTO = "auto"
    NATIVE_MARKDOWN = "native_markdown"
    TEMPLATE_MARKDOWN = "template_markdown"
    PLAIN_TEXT = "plain_text"


class ButtonStyle(IntEnum):
    """QQ Inline Keyboard 按钮视觉风格（注意官方协议不含 2）。"""

    SECONDARY = 0  # 灰线框（次要/取消）
    OUTLINE = 1  # 蓝线框（强调/外链）
    DANGER = 3  # 白底红字（危险/不可逆）
    PRIMARY = 4  # 蓝底白字（核心主操作，单卡建议 ≤ 1）


class ActionType(IntEnum):
    """按钮点击后的行为类型。"""

    LINK = 0  # 跳转外链或小程序
    CALLBACK = 1  # 触发 INTERACTION_CREATE 回调
    COMMAND = 2  # 输入框填入或直接发送指令


class PermissionType(IntEnum):
    """按钮可点击权限范围。"""

    SPECIFY_USERS = 0
    MANAGERS_ONLY = 1
    EVERYONE = 2
    SPECIFY_ROLES = 3


@dataclass(slots=True)
class ButtonPermission:
    """按钮权限声明，线格式使用 `type` 字段名以匹配 Rust `#[serde(rename = "type")]`。"""

    permission_type: PermissionType = PermissionType.EVERYONE
    specify_role_ids: list[str] = field(default_factory=list)
    specify_user_ids: list[str] = field(default_factory=list)

    @classmethod
    def everyone(cls) -> ButtonPermission:
        return cls(permission_type=PermissionType.EVERYONE)

    @classmethod
    def managers_only(cls) -> ButtonPermission:
        return cls(permission_type=PermissionType.MANAGERS_ONLY)

    @classmethod
    def specify_users(cls, user_ids: Iterable[str]) -> ButtonPermission:
        return cls(
            permission_type=PermissionType.SPECIFY_USERS,
            specify_user_ids=list(user_ids),
        )

    @classmethod
    def specify_roles(cls, role_ids: Iterable[str]) -> ButtonPermission:
        return cls(
            permission_type=PermissionType.SPECIFY_ROLES,
            specify_role_ids=list(role_ids),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": int(PermissionType(self.permission_type))}
        if self.specify_role_ids:
            out["specify_role_ids"] = list(self.specify_role_ids)
        if self.specify_user_ids:
            out["specify_user_ids"] = list(self.specify_user_ids)
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ButtonPermission:
        return cls(
            permission_type=PermissionType(int(raw["type"])),
            specify_role_ids=list(raw.get("specify_role_ids", [])),
            specify_user_ids=list(raw.get("specify_user_ids", [])),
        )


@dataclass(slots=True)
class CardField:
    """精简 Key-Value 元数据字段。"""

    key: str
    value: str
    code: bool = False

    @classmethod
    def text(cls, key: str, value: str) -> CardField:
        return cls(key=key, value=value, code=False)

    @classmethod
    def inline_code(cls, key: str, value: str) -> CardField:
        return cls(key=key, value=value, code=True)

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "value": self.value, "code": self.code}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CardField:
        return cls(key=str(raw["key"]), value=str(raw["value"]), code=bool(raw.get("code", False)))


@dataclass(slots=True)
class CardImage:
    """卡片内嵌图片描述（显式宽高可避免 QQ 端布局抖动）。"""

    alt: str
    url: str
    width_px: int | None = None
    height_px: int | None = None

    def to_qq_markdown(self) -> str:
        alt = escape_qq_markdown(self.alt)
        url = escape_qq_markdown_url(self.url)
        if self.width_px is None and self.height_px is None and alt.endswith("]"):
            # 无尺寸后缀且 alt 以 `]` 结尾时追加零宽空格，避免与外层 `](url)` 粘连逃逸
            alt += "\u200b"
        if self.width_px is not None and self.height_px is not None:
            return f"![{alt} #{self.width_px}px #{self.height_px}px]({url})"
        if self.width_px is not None:
            return f"![{alt} #{self.width_px}px]({url})"
        if self.height_px is not None:
            return f"![{alt} #{self.height_px}px]({url})"
        return f"![{alt}]({url})"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"alt": self.alt, "url": self.url}
        if self.width_px is not None:
            out["width_px"] = int(self.width_px)
        if self.height_px is not None:
            out["height_px"] = int(self.height_px)
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CardImage:
        return cls(
            alt=str(raw["alt"]),
            url=str(raw["url"]),
            width_px=raw.get("width_px"),
            height_px=raw.get("height_px"),
        )


@dataclass(slots=True)
class CardButton:
    """卡片交互按钮定义（兼顾 Inline Keyboard 与纯文本降级指令提示）。"""

    id: str
    label: str
    action_type: ActionType
    data: str
    style: ButtonStyle = ButtonStyle.SECONDARY
    visited_label: str | None = None
    permission: ButtonPermission = field(default_factory=ButtonPermission.everyone)
    enter: bool | None = None
    reply: bool | None = None
    unsupport_tips: str | None = None
    plain_hint: str | None = None

    @classmethod
    def callback(cls, button_id: str, label: str, data: str) -> CardButton:
        return cls(
            id=button_id,
            label=label,
            style=ButtonStyle.SECONDARY,
            action_type=ActionType.CALLBACK,
            data=data,
        )

    @classmethod
    def command(cls, button_id: str, label: str, command: str) -> CardButton:
        return cls(
            id=button_id,
            label=label,
            style=ButtonStyle.SECONDARY,
            action_type=ActionType.COMMAND,
            data=command,
            enter=False,
        )

    @classmethod
    def link(cls, button_id: str, label: str, url: str) -> CardButton:
        return cls(
            id=button_id,
            label=label,
            style=ButtonStyle.OUTLINE,
            action_type=ActionType.LINK,
            data=url,
        )

    def with_style(self, style: ButtonStyle) -> CardButton:
        self.style = ButtonStyle(style)
        return self

    def primary(self) -> CardButton:
        return self.with_style(ButtonStyle.PRIMARY)

    def outline(self) -> CardButton:
        return self.with_style(ButtonStyle.OUTLINE)

    def danger(self) -> CardButton:
        return self.with_style(ButtonStyle.DANGER)

    def secondary(self) -> CardButton:
        return self.with_style(ButtonStyle.SECONDARY)

    def with_visited_label(self, label: str) -> CardButton:
        self.visited_label = label
        return self

    def with_permission(self, permission: ButtonPermission) -> CardButton:
        self.permission = permission
        return self

    def managers_only(self) -> CardButton:
        self.permission = ButtonPermission.managers_only()
        return self

    def specify_users(self, user_ids: Iterable[str]) -> CardButton:
        self.permission = ButtonPermission.specify_users(user_ids)
        return self

    def with_enter(self, enter: bool) -> CardButton:
        self.enter = enter
        return self

    def with_reply(self, reply: bool) -> CardButton:
        self.reply = reply
        return self

    def with_unsupport_tips(self, tips: str) -> CardButton:
        self.unsupport_tips = tips
        return self

    def with_plain_hint(self, hint: str) -> CardButton:
        self.plain_hint = hint
        return self

    def to_qq_button(self) -> dict[str, Any]:
        """转换为 QQ OpenAPI 原始 Button JSON 结构。"""
        action: dict[str, Any] = {
            "type": int(ActionType(self.action_type)),
            "permission": self.permission.to_dict(),
            "data": self.data,
        }
        if self.reply is not None:
            action["reply"] = self.reply
        if self.enter is not None:
            action["enter"] = self.enter
        if self.unsupport_tips is not None:
            action["unsupport_tips"] = self.unsupport_tips
        return {
            "id": self.id,
            "render_data": {
                "label": self.label,
                "visited_label": (
                    self.visited_label if self.visited_label is not None else self.label
                ),
                "style": int(ButtonStyle(self.style)),
            },
            "action": action,
        }

    def to_dict(self) -> dict[str, Any]:
        """序列化为与 Rust `qq_official_types::card::CardButton` 完全一致的字典。"""
        out: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "style": int(ButtonStyle(self.style)),
            "action_type": int(ActionType(self.action_type)),
            "data": self.data,
            "permission": self.permission.to_dict(),
        }
        if self.visited_label is not None:
            out["visited_label"] = self.visited_label
        if self.enter is not None:
            out["enter"] = self.enter
        if self.reply is not None:
            out["reply"] = self.reply
        if self.unsupport_tips is not None:
            out["unsupport_tips"] = self.unsupport_tips
        if self.plain_hint is not None:
            out["plain_hint"] = self.plain_hint
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CardButton:
        perm_raw = raw.get("permission")
        perm = ButtonPermission.from_dict(perm_raw) if perm_raw else ButtonPermission.everyone()
        return cls(
            id=str(raw["id"]),
            label=str(raw["label"]),
            visited_label=raw.get("visited_label"),
            style=ButtonStyle(int(raw.get("style", ButtonStyle.SECONDARY))),
            action_type=ActionType(int(raw["action_type"])),
            data=str(raw["data"]),
            permission=perm,
            enter=raw.get("enter"),
            reply=raw.get("reply"),
            unsupport_tips=raw.get("unsupport_tips"),
            plain_hint=raw.get("plain_hint"),
        )


@dataclass(frozen=True, slots=True)
class EnterpriseWarning:
    """大厂视觉克制规范软告警（不阻塞协议发送，用于审查与单测护栏）。"""

    kind: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class CardSpec:
    """可序列化的五段式大厂风卡片规范（与 Rust `CardSpec` 线格式 100% 对齐）。"""

    title: str
    tone: CardTone = CardTone.NEUTRAL
    eyebrow: str | None = None
    badge: str | None = None
    summary_quote: str | None = None
    fields: list[CardField] = field(default_factory=list)
    body_markdown: str | None = None
    escape_body: bool = True
    body_max_chars: int | None = None
    image: CardImage | None = None
    footnote: str | None = None
    actions: list[list[CardButton]] = field(default_factory=list)

    @classmethod
    def builder(cls, title: str) -> CardBuilder:
        return CardBuilder(title)

    def validate(self) -> None:
        """校验 QQ 官方硬性协议约束（非空标题、≤5 行、每行 1~5 键、非空按钮 id/label）。"""
        if not self.title or not self.title.strip():
            raise ValidationError("card field `title` must not be empty")

        # 触发枚举合法性检查，避免非法整数（如 style=2）泄漏到线格式
        CardTone(self.tone)

        if len(self.actions) > MAX_KEYBOARD_ROWS:
            raise ValidationError(
                f"keyboard has {len(self.actions)} rows, exceeding max {MAX_KEYBOARD_ROWS}"
            )

        for row_idx, row in enumerate(self.actions):
            if not row:
                raise ValidationError(f"keyboard row {row_idx} must not be empty")
            if len(row) > MAX_BUTTONS_PER_ROW:
                raise ValidationError(
                    f"keyboard row {row_idx} has {len(row)} buttons, "
                    f"exceeding max {MAX_BUTTONS_PER_ROW}"
                )
            for col_idx, btn in enumerate(row):
                if not btn.id or not btn.id.strip():
                    raise ValidationError(
                        f"keyboard button ({row_idx}, {col_idx}) field `id` must not be empty"
                    )
                if not btn.label or not btn.label.strip():
                    raise ValidationError(
                        f"keyboard button ({row_idx}, {col_idx}) field `label` must not be empty"
                    )
                try:
                    ButtonStyle(btn.style)
                    ActionType(btn.action_type)
                    PermissionType(btn.permission.permission_type)
                except ValueError as exc:
                    raise ValidationError(
                        f"keyboard button ({row_idx}, {col_idx}) has invalid enum value: {exc}"
                    ) from exc

    def validate_enterprise(self) -> list[EnterpriseWarning]:
        """先执行硬性校验，再收集大厂克制风软告警。"""
        self.validate()
        warnings: list[EnterpriseWarning] = []
        primary_count = 0

        for row_idx, row in enumerate(self.actions):
            if len(row) > 3:
                warnings.append(
                    EnterpriseWarning(
                        kind="row_exceeds_recommended_columns",
                        message=f"row {row_idx} has {len(row)} buttons (recommended <= 3)",
                        details={"row_index": row_idx, "count": len(row), "recommended_max": 3},
                    )
                )
            for btn in row:
                if btn.style == ButtonStyle.PRIMARY:
                    primary_count += 1
                if len(btn.label) > 16:
                    warnings.append(
                        EnterpriseWarning(
                            kind="long_button_label",
                            message=f"button `{btn.id}` label has {len(btn.label)} chars (> 16)",
                            details={
                                "row_index": row_idx,
                                "button_id": btn.id,
                                "chars": len(btn.label),
                            },
                        )
                    )

        if primary_count > 1:
            warnings.append(
                EnterpriseWarning(
                    kind="multiple_primary_buttons",
                    message=f"card has {primary_count} primary buttons (recommended <= 1)",
                    details={"count": primary_count},
                )
            )
        if len(self.fields) > 8:
            warnings.append(
                EnterpriseWarning(
                    kind="too_many_fields",
                    message=f"card has {len(self.fields)} fields (recommended <= 8)",
                    details={"count": len(self.fields), "recommended_max": 8},
                )
            )
        return warnings

    def build_keyboard(self) -> dict[str, Any] | None:
        """若包含交互按钮，生成 QQ Inline Keyboard 载荷字典。"""
        if not self.actions:
            return None
        return {
            "content": {
                "rows": [{"buttons": [btn.to_qq_button() for btn in row]} for row in self.actions]
            }
        }

    def render_native_markdown(self) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """渲染为原生 Markdown 载荷与可选 Inline Keyboard（与 Rust `card/render.rs` 对齐）。"""
        return render_card_native_markdown(self)

    def render_plain_text(self) -> str:
        """渲染为克制对齐的纯文本卡片（与 Rust `CardSpec::render_plain_text` 一致）。"""
        return render_card_plain_text(self)

    def to_dict(self) -> dict[str, Any]:
        """序列化为与 Rust `qq_official_types::card::CardSpec` 100% 一致的 JSON 字典。"""
        out: dict[str, Any] = {
            "tone": str(CardTone(self.tone)),
            "title": self.title,
            "escape_body": self.escape_body,
        }
        if self.eyebrow is not None:
            out["eyebrow"] = self.eyebrow
        if self.badge is not None:
            out["badge"] = self.badge
        if self.summary_quote is not None:
            out["summary_quote"] = self.summary_quote
        if self.fields:
            out["fields"] = [f.to_dict() for f in self.fields]
        if self.body_markdown is not None:
            out["body_markdown"] = self.body_markdown
        if self.body_max_chars is not None:
            out["body_max_chars"] = int(self.body_max_chars)
        if self.image is not None:
            out["image"] = self.image.to_dict()
        if self.footnote is not None:
            out["footnote"] = self.footnote
        if self.actions:
            out["actions"] = [[btn.to_dict() for btn in row] for row in self.actions]
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CardSpec:
        image_raw = raw.get("image")
        return cls(
            tone=CardTone(raw.get("tone", CardTone.NEUTRAL)),
            eyebrow=raw.get("eyebrow"),
            title=str(raw["title"]),
            badge=raw.get("badge"),
            summary_quote=raw.get("summary_quote"),
            fields=[CardField.from_dict(item) for item in raw.get("fields", [])],
            body_markdown=raw.get("body_markdown"),
            escape_body=bool(raw.get("escape_body", True)),
            body_max_chars=raw.get("body_max_chars"),
            image=CardImage.from_dict(image_raw) if image_raw is not None else None,
            footnote=raw.get("footnote"),
            actions=[[CardButton.from_dict(btn) for btn in row] for row in raw.get("actions", [])],
        )


class CardBuilder:
    """`CardSpec` 链式构造器。"""

    def __init__(self, title: str) -> None:
        self._spec = CardSpec(title=title)

    def tone(self, tone: CardTone) -> CardBuilder:
        self._spec.tone = CardTone(tone)
        return self

    def eyebrow(self, eyebrow: str) -> CardBuilder:
        self._spec.eyebrow = eyebrow
        return self

    def badge(self, badge: str) -> CardBuilder:
        self._spec.badge = badge
        return self

    def summary_quote(self, quote: str) -> CardBuilder:
        self._spec.summary_quote = quote
        return self

    def field(self, key: str, value: str) -> CardBuilder:
        self._spec.fields.append(CardField.text(key, value))
        return self

    def code_field(self, key: str, value: str) -> CardBuilder:
        self._spec.fields.append(CardField.inline_code(key, value))
        return self

    def body(self, body: str) -> CardBuilder:
        """设置正文并启用自动 QQ Markdown 转义。"""
        self._spec.body_markdown = body
        self._spec.escape_body = True
        return self

    def body_markdown_raw(self, body: str) -> CardBuilder:
        """设置已由调用方确保安全的原生 Markdown 正文。"""
        self._spec.body_markdown = body
        self._spec.escape_body = False
        return self

    def body_max_chars(self, max_chars: int) -> CardBuilder:
        self._spec.body_max_chars = int(max_chars)
        return self

    def image(self, image: CardImage) -> CardBuilder:
        self._spec.image = image
        return self

    def footnote(self, footnote: str) -> CardBuilder:
        self._spec.footnote = footnote
        return self

    def action_row(self, buttons: Sequence[CardButton]) -> CardBuilder:
        self._spec.actions.append(list(buttons))
        return self

    def build(self) -> CardSpec:
        return self._spec

    def try_build(self) -> CardSpec:
        """构造并立即执行硬性协议校验。"""
        self._spec.validate()
        return self._spec


# ---- 大厂风语义卡片快捷构造 helper ----


def neutral_card(
    title: str, *, eyebrow: str | None = None, badge: str | None = None
) -> CardBuilder:
    return _toned_card(CardTone.NEUTRAL, title, eyebrow=eyebrow, badge=badge)


def info_card(title: str, *, eyebrow: str | None = None, badge: str | None = None) -> CardBuilder:
    return _toned_card(CardTone.INFO, title, eyebrow=eyebrow, badge=badge)


def success_card(
    title: str, *, eyebrow: str | None = None, badge: str | None = None
) -> CardBuilder:
    return _toned_card(CardTone.SUCCESS, title, eyebrow=eyebrow, badge=badge)


def warning_card(
    title: str, *, eyebrow: str | None = None, badge: str | None = None
) -> CardBuilder:
    return _toned_card(CardTone.WARNING, title, eyebrow=eyebrow, badge=badge)


def danger_card(title: str, *, eyebrow: str | None = None, badge: str | None = None) -> CardBuilder:
    return _toned_card(CardTone.DANGER, title, eyebrow=eyebrow, badge=badge)


def merged_card(title: str, *, eyebrow: str | None = None, badge: str | None = None) -> CardBuilder:
    return _toned_card(CardTone.MERGED, title, eyebrow=eyebrow, badge=badge)


def _toned_card(
    tone: CardTone,
    title: str,
    *,
    eyebrow: str | None,
    badge: str | None,
) -> CardBuilder:
    builder = CardBuilder(title).tone(tone)
    if eyebrow is not None:
        builder.eyebrow(eyebrow)
    if badge is not None:
        builder.badge(badge)
    return builder
