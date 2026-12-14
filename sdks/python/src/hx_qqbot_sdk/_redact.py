"""结构化凭据脱敏引擎（按 UTF-8 字节硬上限截断 + 行级外围定界感知扫描）。"""

from __future__ import annotations

import re
from urllib.parse import unquote

from ._redact_scan import (
    _advance_escaped_dquote,
    _closes_enclosure_quote,
    _is_container_close_boundary,
    _is_word_char,
    _LineDelimiterTracker,
    _scan_key_quoted,
    _scan_value_quoted,
    _try_redact_structured_value,
)

_RAW_REDACT_MAX_BYTES = 16384

_SENSITIVE_KEY_SET = frozenset(
    {
        "stoken", "stoken_v2", "ltoken", "ltoken_v2", "cookie_token", "cookie_token_v2",
        "ltmid_v2", "account_mid_v2", "mid", "cookie", "set-cookie", "authorization",
        "access_token", "refresh_token", "plugin_token", "bot_plugin_token",
        "token", "secret", "api_key", "password", "passwd",
    }
)
_SENSITIVE_FIELD_NAMES = "|".join(sorted(_SENSITIVE_KEY_SET, key=len, reverse=True))

_UNICODE_ESC_RE = re.compile(r"\\+u([0-9a-fA-F]{4})")
_HEX_ESC_RE = re.compile(r"\\+x([0-9a-fA-F]{2})")
_HEADER_LINE_RE = re.compile(
    r"(?im)^([ \t]*[<>]?[ \t]*(?:authorization|cookie|set-cookie))\s*:\s*[^\r\n]+"
)
_BARE_HEADER_KEYS = frozenset({"cookie", "set-cookie", "authorization"})
_PASSWORD_KEYS = frozenset({"password", "passwd"})
_CJK_HEADER_STOPS = frozenset("，。；】》")
_CJK_SINGLE_STOPS = frozenset("，。；）】》、")
_QUOTED_AUTH_SCHEME_RE = re.compile(
    r'(?i)\b(Bearer|Basic)\s+(?:"(?:\\.|[^"\r\n])*"|\'(?:\\.|[^\'\r\n])*\')'
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]+")
_PLUGIN_TOKEN_RE = re.compile(r"\bhxpt_[A-Za-z0-9._\-]+")
# 多词密码在遇到换行、分号、引号或下一个空白分隔的 `key=val` / `key: val` 字段前停止
_NEXT_KV_LOOKAHEAD = r"(?:\s+|,\s*)[A-Za-z_][A-Za-z0-9_.\-]{0,31}\s*[:=]"
_PASSWORD_UNQUOTED_RE = re.compile(
    rf"(?i)(\b(?:password|passwd)\s*[:=]\s*)"
    rf"(?:(?!{_NEXT_KV_LOOKAHEAD})[^\r\n;\"'&}}\])])+"
)
_UNQUOTED_SENSITIVE_RE = re.compile(
    rf"(?i)(\b(?:{_SENSITIVE_FIELD_NAMES})\s*[:=]\s*)"
    r"(?!(?:\*\*\*|\[\\?\"\*\*\*\\?\"\])(?:$|[\s&;,\"'\]})<>#]))([^\s&;,\"'\]})<>#]+)"
)
_PCT_SEGMENT_RE = re.compile(r"[^\s\"'<>]*%[0-9A-Fa-f]{2}[^\s\"'<>]*")


def _truncate_chars(text: str, max_len: int) -> str:
    if max_len <= 0 or len(text) <= max_len:
        return text
    if max_len == 1:
        return text[:1]
    return f"{text[: max_len - 1]}…"


def _is_sensitive_key(raw_key: str) -> bool:
    decoded = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), raw_key)
    decoded = _HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
    cleaned = decoded.strip().strip("\\\"'").lower()
    return cleaned in _SENSITIVE_KEY_SET


def _scan_bare_header_value(
    text: str, start: int, enclosure: tuple[str, str] | None
) -> int:
    """按行级外围定界符扫描裸键 Cookie / Set-Cookie / Authorization 的完整值。"""
    n = len(text)
    j = start
    if enclosure is None:
        while j < n:
            ch = text[j]
            if ch in ("\r", "\n") or ch in _CJK_HEADER_STOPS:
                break
            if text[j : j + 2] == '\\"':
                j += 2
                continue
            if ch == '"' or (
                ch == "'" and (j == start or text[j - 1] in ("=", ":", " ", "\t", ";"))
            ):
                j = _scan_value_quoted(text, j, escaped=False)
                continue
            j += 1
        return j

    kind, delim = enclosure
    if kind in ("quote", "escaped_in_dquote") and delim == '\\"':
        stop_plain = kind == "escaped_in_dquote"
        while j < n and text[j] not in ("\r", "\n"):
            j, done = _advance_escaped_dquote(text, j, n, stop_plain_dquote=stop_plain)
            if done:
                return j
        return j

    if kind == "quote":
        while j < n:
            ch = text[j]
            if ch in ("\r", "\n"):
                break
            if ch == "\\":
                j = min(n, j + 2)
                continue
            if ch == delim:
                break
            j += 1
        return j

    close_ch = "}" if delim == "{" else "]"
    inner_depth = 0
    while j < n:
        ch = text[j]
        if ch in ("\r", "\n") or ch in _CJK_HEADER_STOPS:
            break
        if ch == "\\":
            j = min(n, j + 2)
            continue
        if ch == '"' or (
            ch == "'" and (j == start or text[j - 1] in ("=", ":", " ", "\t", ";"))
        ):
            j = _scan_value_quoted(text, j, escaped=False)
            continue
        if ch == delim:
            inner_depth += 1
            j += 1
            continue
        if ch == close_ch:
            if inner_depth > 0:
                inner_depth -= 1
                j += 1
                continue
            if _is_container_close_boundary(text, j, allow_semicolon_continuation=True):
                break
        j += 1
    return j


def _scan_bare_single_value(
    text: str,
    start: int,
    enclosure: tuple[str, str] | None,
    *,
    in_query_context: bool = False,
) -> int:
    """按行级外围定界符扫描普通裸敏感键值（仅在 URL 查询上下文于 `&`/`#`/`>` 停止）。"""
    n = len(text)
    j = start
    kind = enclosure[0] if enclosure is not None else None
    delim = enclosure[1] if enclosure is not None else ""
    close_ch = "}" if delim == "{" else ("]" if delim == "[" else "")
    inner_depth = 0

    while j < n:
        ch = text[j]
        if ch.isspace() or ch in (";", ",") or ch in _CJK_SINGLE_STOPS:
            break
        if in_query_context and ch in ("&", "#", ">"):
            break
        if kind in ("quote", "escaped_in_dquote") and delim == '\\"':
            j, done = _advance_escaped_dquote(
                text, j, n, stop_plain_dquote=kind == "escaped_in_dquote"
            )
            if done:
                return j
            continue
        if kind == "quote":
            if ch == "\\":
                j = min(n, j + 2)
                continue
            if ch == delim:
                break
            j += 1
            continue
        if ch == '"':
            j = _scan_value_quoted(text, j, escaped=False)
            continue
        if ch == "\\":
            break
        if kind == "container":
            if ch == delim:
                inner_depth += 1
                j += 1
                continue
            if ch == close_ch:
                if inner_depth > 0:
                    inner_depth -= 1
                    j += 1
                    continue
                if _is_container_close_boundary(
                    text, j, allow_semicolon_continuation=False
                ):
                    break
        j += 1
    return j


def _scan_structured_kv(text: str) -> str:
    """线性 O(N) 扫描 JSON/转义 JSON/Unicode 转义键/行级外围定界敏感键值与嵌套数组。"""
    n = len(text)
    out: list[str] = []
    tracker = _LineDelimiterTracker()
    i = 0

    while i < n:
        key_raw: str | None = None
        key_end = i
        escaped_mode = False
        key_quoted = False

        if text[i : i + 2] == '\\"':
            parsed = _scan_key_quoted(text, i, escaped=True)
            if parsed is not None:
                key_raw, key_end = parsed
                escaped_mode = True
                key_quoted = True
        elif text[i] in ('"', "'") and (i == 0 or text[i - 1] != "\\"):
            parsed = _scan_key_quoted(text, i, escaped=False)
            if parsed is not None:
                key_raw, key_end = parsed
                key_quoted = True
        elif _is_word_char(text[i]) and (i == 0 or not _is_word_char(text[i - 1])):
            j = i
            while j < n and _is_word_char(text[j]) and j - i <= 32:
                j += 1
            candidate = text[i:j]
            if candidate.lower() in _SENSITIVE_KEY_SET:
                key_raw, key_end = candidate, j

        if key_raw is not None and _is_sensitive_key(key_raw):
            k = key_end
            pre_ws = (" ", "\t", "\n", "\r") if key_quoted else (" ", "\t")
            while k < n and text[k] in pre_ws:
                k += 1
            if k < n and text[k] in (":", "="):
                sep_ch = text[k]
                k += 1
                post_ws = (" ", "\t", "\n", "\r") if key_quoted else (" ", "\t")
                while k < n and text[k] in post_ws:
                    k += 1
                tracker.advance_to(text, i)
                enclosure = tracker.enclosure()
                key_lower = key_raw.lower()
                in_query_context = (
                    (not key_quoted)
                    and sep_ch == "="
                    and i > 0
                    and text[i - 1] in ("?", "&")
                )

                if (
                    not key_quoted
                    and key_lower in _BARE_HEADER_KEYS
                    and k < n
                    and text[k] not in ("[", "{", "\r", "\n")
                ):
                    val_end = _scan_bare_header_value(text, k, enclosure)
                    out.append(text[i:k])
                    if val_end > k:
                        out.append("***")
                    tracker.skip_to(text, val_end)
                    i = val_end
                    continue

                if key_quoted or not _closes_enclosure_quote(text, k, enclosure):
                    val_escaped = escaped_mode or (
                        not key_quoted
                        and enclosure is not None
                        and enclosure[0] in ("quote", "escaped_in_dquote")
                        and text[k : k + 2] == '\\"'
                    )
                    val_res = _try_redact_structured_value(
                        text,
                        k,
                        escaped=val_escaped,
                        key_quoted=key_quoted,
                        enclosure=enclosure,
                    )
                    if val_res is not None:
                        replacement, val_end = val_res
                        out.append(text[i:k])
                        out.append(replacement)
                        tracker.skip_to(text, val_end)
                        i = val_end
                        continue

                if (
                    not key_quoted
                    and key_lower in _BARE_HEADER_KEYS
                    and k < n
                    and text[k] not in ("\r", "\n")
                ):
                    val_end = _scan_bare_header_value(text, k, enclosure)
                    out.append(text[i:k])
                    if val_end > k:
                        out.append("***")
                    tracker.skip_to(text, val_end)
                    i = val_end
                    continue

                if (
                    not key_quoted
                    and key_lower not in _BARE_HEADER_KEYS
                    and key_lower not in _PASSWORD_KEYS
                    and k < n
                ):
                    val_end = _scan_bare_single_value(
                        text, k, enclosure, in_query_context=in_query_context
                    )
                    if val_end > k:
                        out.append(text[i:k])
                        out.append("***")
                        tracker.skip_to(text, val_end)
                        i = val_end
                        continue

        out.append(text[i])
        i += 1
    return "".join(out)


def _apply_redaction_pass(text: str) -> str:
    cleaned = _scan_structured_kv(text)
    cleaned = _HEADER_LINE_RE.sub(r"\1: ***", cleaned)
    cleaned = _QUOTED_AUTH_SCHEME_RE.sub(r'\1 "***"', cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 ***", cleaned)
    cleaned = _PLUGIN_TOKEN_RE.sub("hxpt_***", cleaned)
    cleaned = _PASSWORD_UNQUOTED_RE.sub(r"\1***", cleaned)
    return _UNQUOTED_SENSITIVE_RE.sub(r"\1***", cleaned)


def _redact_percent_encoded(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        seg = match.group(0)
        decoded = seg
        for _ in range(2):
            nxt = unquote(decoded)
            if nxt == decoded:
                break
            decoded = nxt
        redacted = _apply_redaction_pass(decoded)
        return redacted if redacted != decoded else seg

    return _PCT_SEGMENT_RE.sub(_replace, text)


def redact_error_text(text: str, *, max_len: int = 1000) -> str:
    """强力脱敏异常文本中的 Cookie / SToken / Authorization / Bearer / JSON / 编码凭据。"""
    # 先按 UTF-8 字节硬截断并容错替换孤立代理字符（\ud800-\udfff），绝不抛 UnicodeEncodeError
    raw = (
        (text or "")
        .encode("utf-8", errors="replace")[:_RAW_REDACT_MAX_BYTES]
        .decode("utf-8", errors="ignore")
    )
    cleaned = raw.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _apply_redaction_pass(cleaned)
    cleaned = _redact_percent_encoded(cleaned).strip()
    return _truncate_chars(cleaned, max_len)
