"""脱敏扫描底层原语：行级外围定界追踪器、引号/配对容器扫描与结构化边界判定。"""

from __future__ import annotations


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "-")


def _is_rfc6265_cookie_octet(ch: str) -> bool:
    """判断是否为 RFC 6265 cookie-octet（0x21..=0x7E 排除 `\"`, `,`, `;`, `\\`）。"""
    code = ord(ch)
    return 0x21 <= code <= 0x7E and ch not in ('"', ",", ";", "\\")


def _count_backslashes(text: str, start: int, limit: int) -> int:
    j = start
    while j < limit and text[j] == "\\":
        j += 1
    return j - start


def _scan_key_quoted(text: str, start: int, *, escaped: bool) -> tuple[str, int] | None:
    """扫描带引号或转义引号的键名（不支持跨行且长度 <= 96）。"""
    n = len(text)
    limit = min(n, start + 96)
    if escaped:
        j = start + 2
        while j < limit:
            if text[j : j + 2] == '\\"':
                return text[start + 2 : j], j + 2
            if text[j] in ("\r", "\n"):
                return None
            if text[j : j + 2] == "\\\\":
                j += 2
                continue
            j += 1
        return None

    quote = text[start]
    j = start + 1
    while j < limit:
        ch = text[j]
        if ch in ("\r", "\n"):
            return None
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return text[start + 1 : j], j + 1
        j += 1
    return None


def _scan_value_quoted_ex(text: str, start: int, *, escaped: bool) -> tuple[int, bool]:
    """扫描敏感键对应的引号字符串值，返回 `(结束下标, 是否真正闭合)`。"""
    n = len(text)
    if escaped:
        j = start + 2
        while j < n:
            ch = text[j]
            if ch in ("\r", "\n"):
                return j, False
            if ch == "\\":
                bs = _count_backslashes(text, j, n)
                if j + bs < n and text[j + bs] == '"':
                    if bs % 4 == 1:
                        return j + bs + 1, True
                    j += bs + 1
                    continue
                j += bs
                continue
            j += 1
        return n, False

    quote = text[start]
    j = start + 1
    while j < n:
        ch = text[j]
        if ch == "\\":
            j = min(n, j + 2)
            continue
        if ch == quote:
            return j + 1, True
        if ch in ("\r", "\n"):
            return j, False
        j += 1
    return n, False


def _scan_value_quoted(text: str, start: int, *, escaped: bool) -> int:
    """扫描敏感键对应的引号字符串值（未闭合时截断至行尾/末尾，绝不泄漏截断残片）。"""
    return _scan_value_quoted_ex(text, start, escaped=escaped)[0]


def _scan_balanced(
    text: str, start: int, open_ch: str, close_ch: str, *, escaped: bool
) -> tuple[int, bool]:
    """按配对深度扫描数组/对象，跳过引号内 `]`/`}` 与多行换行，返回 `(结束下标, 是否闭合)`。"""
    n = len(text)
    depth = 0
    j = start
    while j < n:
        if escaped and text[j : j + 2] == '\\"':
            j = _scan_value_quoted(text, j, escaped=True)
            continue
        if not escaped and text[j] in ('"', "'"):
            j = _scan_value_quoted(text, j, escaped=False)
            continue
        ch = text[j]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1, True
        j += 1
    return n, False


class _LineDelimiterTracker:
    """严格 O(N) 行级外围定界符追踪器（遇换行重置，单调前进到 `key_start`）。"""

    __slots__ = ("pos", "quote", "in_escaped_dquote", "stack")

    def __init__(self) -> None:
        self.pos: int = 0
        self.quote: str | None = None
        self.in_escaped_dquote: bool = False
        self.stack: list[str] = []

    def reset_line(self) -> None:
        self.quote = None
        self.in_escaped_dquote = False
        self.stack.clear()

    def advance_to(self, text: str, target: int) -> None:
        """单调前进至 `target`（不含 `target`），更新行内引号与 `{`/`[` 栈。"""
        while self.pos < target:
            ch = text[self.pos]
            if ch in ("\r", "\n"):
                self.reset_line()
                self.pos += 1
                continue
            if self.quote == '\\"':
                if ch == "\\":
                    bs = _count_backslashes(text, self.pos, target)
                    if self.pos + bs < target and text[self.pos + bs] == '"':
                        if bs % 4 == 1:
                            self.quote = None
                        self.pos += bs + 1
                        continue
                    self.pos += bs
                    continue
                self.pos += 1
                continue
            if self.quote is not None:
                if ch == "\\":
                    bs = _count_backslashes(text, self.pos, target)
                    if self.pos + bs < target and text[self.pos + bs] == '"':
                        if bs % 2 == 1:
                            if self.quote == '"' and bs % 4 == 1:
                                self.in_escaped_dquote = not self.in_escaped_dquote
                            self.pos += bs + 1
                            continue
                        self.pos += bs
                        continue
                    if bs % 2 == 1:
                        self.pos = min(target, self.pos + bs + 1)
                    else:
                        self.pos += bs
                    continue
                if ch == self.quote:
                    self.quote = None
                    self.in_escaped_dquote = False
                self.pos += 1
                continue
            if ch == "\\":
                bs = _count_backslashes(text, self.pos, target)
                if bs == 1 and self.pos + 1 < target and text[self.pos + 1] == '"':
                    self.quote = '\\"'
                    self.pos += 2
                    continue
                self.pos += bs
                continue
            if ch == '"':
                self.quote = '"'
                self.in_escaped_dquote = False
                self.pos += 1
                continue
            if ch == "'":
                # 英文缩写（如 can't、user's）前一位为字母数字，不视为开引号
                if self.pos == 0 or not text[self.pos - 1].isalnum():
                    self.quote = "'"
                    self.in_escaped_dquote = False
                self.pos += 1
                continue
            if ch in ("{", "["):
                self.stack.append(ch)
            elif self.stack and (
                (ch == "}" and self.stack[-1] == "{")
                or (ch == "]" and self.stack[-1] == "[")
            ):
                self.stack.pop()
            self.pos += 1

    def skip_to(self, text: str, new_pos: int) -> None:
        """跳过已脱敏片段，避免秘密内部的残缺引号或括号污染外围状态。"""
        if new_pos <= self.pos:
            return
        if "\n" in text[self.pos : new_pos] or "\r" in text[self.pos : new_pos]:
            self.reset_line()
        self.pos = new_pos

    def enclosure(self) -> tuple[str, str] | None:
        if self.quote == '"' and self.in_escaped_dquote:
            return ("escaped_in_dquote", '\\"')
        if self.quote is not None:
            return ("quote", self.quote)
        if self.stack:
            return ("container", self.stack[-1])
        return None


def _is_container_close_boundary(
    text: str, j: int, *, allow_semicolon_continuation: bool
) -> bool:
    """判断 `j` 处的闭合容器符 `}`/`]` 是否为外围容器边界（而非 Cookie 值内合法字符）。"""
    n = len(text)
    nxt = text[j + 1] if j + 1 < n else ""
    if nxt and _is_rfc6265_cookie_octet(nxt):
        return False
    if allow_semicolon_continuation:
        m = j + 1
        while m < n and text[m] in (" ", "\t"):
            m += 1
        if m < n and text[m] == ";":
            return False
    return True


def _closes_enclosure_quote(
    text: str, pos: int, enclosure: tuple[str, str] | None
) -> bool:
    if enclosure is None or pos >= len(text):
        return False
    kind, delim = enclosure
    if kind == "quote" and delim in ('"', "'"):
        return text[pos] == delim
    if kind in ("quote", "escaped_in_dquote") and delim == '\\"':
        if text[pos : pos + 2] == '\\"':
            return True
        if kind == "escaped_in_dquote" and text[pos] == '"':
            return True
    return False


def _advance_escaped_dquote(
    text: str, j: int, n: int, *, stop_plain_dquote: bool
) -> tuple[int, bool]:
    """在 `\\"` 外围引号内前进一步，返回 `(下一位置, 是否已达闭合边界)`。"""
    ch = text[j]
    if ch == "\\":
        bs = _count_backslashes(text, j, n)
        if j + bs < n and text[j + bs] == '"':
            if bs % 4 == 1:
                return j + bs - 1, True
            return j + bs + 1, False
        return j + bs, False
    if stop_plain_dquote and ch == '"':
        return j, True
    return j + 1, False


def _is_structured_value_boundary(
    text: str, end: int, enclosure: tuple[str, str] | None
) -> bool:
    """判断裸键结构化值闭合后的 `end` 处是否为合法边界（非紧邻 RFC 6265 cookie-octet）。"""
    if end >= len(text) or not _is_rfc6265_cookie_octet(text[end]):
        return True
    if _closes_enclosure_quote(text, end, enclosure):
        return True
    if enclosure is not None and enclosure[0] == "container":
        close_ch = "}" if enclosure[1] == "{" else "]"
        if text[end] == close_ch and _is_container_close_boundary(
            text, end, allow_semicolon_continuation=False
        ):
            return True
    return False


def _try_redact_structured_value(
    text: str,
    val_start: int,
    *,
    escaped: bool,
    key_quoted: bool = True,
    enclosure: tuple[str, str] | None = None,
) -> tuple[str, int] | None:
    """若 `val_start` 处为引号字符串、数组或对象，返回 `(脱敏替换串, 结束下标)`。"""
    n = len(text)
    if val_start >= n:
        return None
    if escaped and text[val_start : val_start + 2] == '\\"':
        end, _ = _scan_value_quoted_ex(text, val_start, escaped=True)
        return '\\"***\\"', end
    ch = text[val_start]
    if not escaped and ch in ('"', "'"):
        end, closed = _scan_value_quoted_ex(text, val_start, escaped=False)
        if not key_quoted:
            if ch == "'" and not closed:
                return None
            if closed and not _is_structured_value_boundary(text, end, enclosure):
                return None
        return f"{ch}***{ch}", end
    if ch == "[":
        end, closed = _scan_balanced(text, val_start, "[", "]", escaped=escaped)
        if not key_quoted and (
            not closed or not _is_structured_value_boundary(text, end, enclosure)
        ):
            return None
        return ('[\\"***\\"]' if escaped else '["***"]'), end
    if ch == "{":
        end, closed = _scan_balanced(text, val_start, "{", "}", escaped=escaped)
        if not key_quoted and (
            not closed or not _is_structured_value_boundary(text, end, enclosure)
        ):
            return None
        return ('\\"***\\"' if escaped else '"***"'), end
    return None
