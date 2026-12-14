"""`CardSpec` 原生 Markdown / 对齐纯文本渲染与上下文感知转义工具。

严格对齐 `crates/qq-official-types/src/card/render.rs`。
NTQQ 官方 Markdown 解析器不会反转义 `\\[` `\\]` `\\(` `\\)` `\\<` `\\>` `\\|` `\\#`，
因此采用零宽空格 `\\u200b` 打断危险语法，避免正常文本出现丑陋反斜杠。
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from .card import CardSpec

# 正文默认字符预算（按 Unicode 标量值计数，避免刷屏或触发 QQ 长度上限）
DEFAULT_BODY_MAX_CHARS = 1200
# QQ `<qqbot-cmd-input>` 单个属性最大字符上限
MAX_CMD_INPUT_CHARS = 100
# 零宽空格，用于 QQ 多端段间留白与上下文感知语法打断
_SPACER_LINE = "\u200b"
_ZWSP = "\u200b"
# 仅当反斜杠紧邻这些行内定界符或反斜杠自身时才转义为 `\\`
_INLINE_ESC_FOLLOW = frozenset("*_~`\\")


def _is_ascii_alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


def _leading_block_break_index(line: str) -> int | None:
    """计算行首块级 Markdown 语法（ATX 标题、引用、水平分割线）需要插入 `\\u200b` 的下标。"""
    n = len(line)
    pos = 0
    while pos < n and line[pos] in (" ", "\t"):
        pos += 1
    if pos >= n:
        return None

    first = line[pos]
    # 水平分割线：仅由 3+ 个相同的 `*` / `-` / `_` 及水平空白组成
    if first in ("*", "-", "_"):
        compact = line[pos:].replace(" ", "").replace("\t", "")
        if len(compact) >= 3 and all(c == first for c in compact):
            return pos

    # ATX 标题：1~6 个连续 `#` 后跟空白或行尾（句中 `PR #42` 或 `#tag` 不打断）
    if first == "#":
        run = 0
        while pos + run < n and line[pos + run] == "#":
            run += 1
        end = pos + run
        if 1 <= run <= 6 and (end == n or line[end] in (" ", "\t")):
            return end - 1

    # 引用块：行首 `>`（句中 `a >= 1` / `a > b` 不打断）
    if first == ">":
        return pos

    return None


def _escape_line(line: str) -> str:
    n = len(line)
    if n == 0:
        return ""
    break_after = _leading_block_break_index(line)
    out: list[str] = []

    for i, ch in enumerate(line):
        nxt = line[i + 1] if i + 1 < n else ""
        if ch == "<":
            # 打断 HTML / `<qqbot-cmd-*>` / `<https://...>` 自动链接注入
            out.append("<")
            out.append(_ZWSP)
        elif ch == "!" and nxt == "[":
            out.append("!")
            out.append(_ZWSP)
        elif ch == "]" and nxt in ("(", ":"):
            out.append("]")
            out.append(_ZWSP)
        elif ch == "\\":
            out.append("\\\\" if nxt in _INLINE_ESC_FOLLOW else "\\")
        elif ch in ("*", "~", "`"):
            out.append("\\")
            out.append(ch)
        elif ch == "_":
            prev = line[i - 1] if i > 0 else ""
            # 词内下划线（如 `super_admins`、`short_code`）不触发斜体，保持原样零反斜杠
            if prev and nxt and _is_ascii_alnum(prev) and _is_ascii_alnum(nxt):
                out.append("_")
            else:
                out.append("\\_")
        else:
            out.append(ch)

        if break_after is not None and i == break_after:
            out.append(_ZWSP)

    return "".join(out)


def escape_qq_markdown(text: str) -> str:
    """上下文感知 QQ Markdown 防注入转义（不给普通 `[]()|>` 及句中 `#` 加反斜杠）。"""
    if not text:
        return ""
    out: list[str] = []
    for raw_line in text.splitlines(keepends=True):
        if raw_line.endswith("\r\n"):
            body, ending = raw_line[:-2], "\r\n"
        elif raw_line.endswith(("\n", "\r")):
            body, ending = raw_line[:-1], raw_line[-1]
        else:
            body, ending = raw_line, ""
        out.append(_escape_line(body))
        out.append(ending)
    return "".join(out)


def escape_qq_markdown_url(url: str) -> str:
    """对 Markdown 图片/链接 URL 中的 `(` `)` 与空白做百分号编码，防止语法逃逸。"""
    out: list[str] = []
    for ch in url:
        if ch == "(":
            out.append("%28")
        elif ch == ")":
            out.append("%29")
        elif ch.isspace():
            out.append("%20")
        else:
            out.append(ch)
    return "".join(out)


def qq_cmd_input_tag(text: str, show: str | None = None, reference: bool = False) -> str:
    """生成 QQ 官方 Markdown `<qqbot-cmd-input>` 可点击指令标签。

    与 QQ 官方文档及 Rust `qq_official_types::card::qq_cmd_input_tag` 严格一致：
    - `text` 与 `show` 均去首尾空白、按标量字符截断至 100 字符，执行严格 RFC 3986 `%20`
      百分号编码（不使用 `+`，防止客户端 `URLDecode` 遇到 `%` / `"` / 特殊字符异常）；
    - `show` 缺省或纯空白时回退为截断后的 `text` 原文。
    - 兼容性提示：NTQQ 部分版本对 `text` 中带空格的 `%20` 解码存在差异，建议优先用于短指令。
    """
    clipped_text = text.strip()[:MAX_CMD_INPUT_CHARS]
    enc_text = quote(clipped_text, safe="-_.~")
    stripped_show = show.strip() if show is not None else ""
    raw_show = stripped_show[:MAX_CMD_INPUT_CHARS] if stripped_show else clipped_text
    enc_show = quote(raw_show, safe="-_.~")
    ref_flag = "true" if reference else "false"
    return f'<qqbot-cmd-input text="{enc_text}" show="{enc_show}" reference="{ref_flag}" />'


def truncate_chars(text: str, max_chars: int) -> str:
    """按 Unicode 标量字符安全截断文本，超出预算时以单字符 `…` 结尾。"""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars == 1:
        return "…"
    return f"{text[: max_chars - 1]}…"


def escape_inline_code(text: str) -> str:
    """QQ 客户端行内代码不支持反斜杠转义反引号，替换为单引号避免提前闭合。"""
    return text.replace("`", "'").replace("\r", " ").replace("\n", " ")


def non_blank(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def render_card_native_markdown(spec: CardSpec) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """渲染为原生 Markdown 载荷与可选 Inline Keyboard。"""
    from .card import CardTone

    sections: list[str] = []
    tone = CardTone(spec.tone)

    header_parts: list[str] = []
    eyebrow = non_blank(spec.eyebrow)
    if eyebrow is not None:
        header_parts.append(escape_qq_markdown(eyebrow))
    title_line = f"### {tone.glyph} {escape_qq_markdown(spec.title.strip())}"
    badge = non_blank(spec.badge)
    if badge is not None:
        title_line += f"  `{escape_inline_code(badge)}`"
    header_parts.append(title_line)
    sections.append("\n".join(header_parts))

    summary = non_blank(spec.summary_quote)
    if summary is not None:
        quoted = "\n".join(f"> {escape_qq_markdown(line.strip())}" for line in summary.splitlines())
        sections.append(quoted)

    if spec.fields:
        field_lines: list[str] = []
        for item in spec.fields:
            k = escape_qq_markdown(item.key)
            if item.code:
                field_lines.append(f"**{k}**  `{escape_inline_code(item.value)}`")
            else:
                field_lines.append(f"**{k}**  {escape_qq_markdown(item.value)}")
        sections.append("\n".join(field_lines))

    body = non_blank(spec.body_markdown)
    if body is not None:
        budget = spec.body_max_chars if spec.body_max_chars is not None else DEFAULT_BODY_MAX_CHARS
        # 先按标量字符截断再转义，防止截断点落在转义反斜杠中间
        truncated = truncate_chars(body, budget)
        sections.append(escape_qq_markdown(truncated) if spec.escape_body else truncated)

    if spec.image is not None:
        sections.append(spec.image.to_qq_markdown())

    # 与 Rust render.rs 对齐：引用块后用标准空行闭合，避免 NTQQ 吞并后续段落
    parts: list[str] = []
    for idx, sec in enumerate(sections):
        if idx > 0:
            prev_last = (
                sections[idx - 1].rstrip().splitlines()[-1] if sections[idx - 1].strip() else ""
            )
            parts.append("\n\n" if prev_last.lstrip().startswith(">") else f"\n{_SPACER_LINE}\n")
        parts.append(sec)
    content = "".join(parts)

    footnote = non_blank(spec.footnote)
    if footnote is not None:
        # 页脚统一渲染为柔和引用块角标（NTQQ 亮/暗主题均呈精致小号灰字）
        prev_last = content.rstrip().splitlines()[-1] if content.strip() else ""
        sep = "\n\n***\n" if prev_last.lstrip().startswith(">") else "\n***\n"
        quoted_fn = "\n".join(
            f"> {escape_qq_markdown(line.strip())}"
            for line in footnote.splitlines()
            if line.strip()
        )
        content = f"{content}{sep}{quoted_fn}"

    return {"content": content}, spec.build_keyboard()


def render_card_plain_text(spec: CardSpec) -> str:
    """渲染为克制对齐的纯文本卡片（无 Markdown 权限时的兜底格式，绝不含 `\\u200b`）。"""
    from .card import ActionType, CardTone

    lines: list[str] = []
    tone = CardTone(spec.tone)

    eyebrow = non_blank(spec.eyebrow)
    if eyebrow is not None:
        lines.append(eyebrow)

    title_line = f"{tone.glyph} {spec.title.strip()}"
    badge = non_blank(spec.badge)
    if badge is not None:
        title_line += f"  [{badge}]"
    lines.append(title_line)

    summary = non_blank(spec.summary_quote)
    if summary is not None:
        for s in summary.splitlines():
            lines.append(f"│ {s.strip()}")

    if spec.fields:
        lines.append("")
        key_width = min(max(len(f.key) for f in spec.fields), 16)
        for item in spec.fields:
            spaces = " " * max(0, key_width - len(item.key))
            if item.code:
                lines.append(f"{item.key}{spaces} : `{item.value}`")
            else:
                lines.append(f"{item.key}{spaces} : {item.value}")

    body = non_blank(spec.body_markdown)
    if body is not None:
        budget = spec.body_max_chars if spec.body_max_chars is not None else DEFAULT_BODY_MAX_CHARS
        lines.append("")
        lines.append(truncate_chars(body, budget))

    if spec.image is not None:
        lines.append(f"[图片: {spec.image.alt}] {spec.image.url}")

    hints: list[str] = []
    for row in spec.actions:
        for btn in row:
            hint = non_blank(btn.plain_hint)
            if hint is not None:
                hints.append(f"{btn.label} ({hint})")
                continue
            if btn.action_type == ActionType.COMMAND:
                hints.append(f"{btn.label} ({btn.data})")
            elif btn.action_type == ActionType.LINK:
                hints.append(f"{btn.label}: {btn.data}")

    if hints:
        lines.append("")
        lines.append(f"操作: {'  |  '.join(hints)}")

    footnote = non_blank(spec.footnote)
    if footnote is not None:
        lines.append("────────────────")
        lines.append(footnote)

    return "\n".join(lines).replace(_ZWSP, "")
