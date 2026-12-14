/// 零依赖多格式诊断脱敏与 Unicode 字符安全截断引擎。
pub(crate) const REDACTED: &str = "[REDACTED]";
const MAX_SCAN_BYTES: usize = 16_384;
const MAX_REDACT_DEPTH: usize = 4;

use crate::error_redact_pct::redact_percent_encoded;
use crate::error_redact_scan::{
    EnclosingDelim, LineDelimiterTracker, is_rfc6265_cookie_octet, scan_bare_value,
    scan_header_inline_value_end,
};

const SENSITIVE_SUFFIXES: &[&str] = &[
    "_token",
    "_token_v2",
    "_secret",
    "_password",
    "_passwd",
    "_cookie",
    "_api_key",
    "_apikey",
];
const SENSITIVE_CONTAINS: &[&str] = &[
    "stoken",
    "ltoken",
    "cookie_token",
    "ltmid_v2",
    "account_mid_v2",
];

/// 对诊断文本执行多格式凭据脱敏并按 Unicode 字符安全截断（先限制输入上限防栈/CPU 耗尽）。
#[must_use]
pub fn redact_diagnostic_text(raw: &str, max_chars: usize) -> String {
    if raw.is_empty() || max_chars == 0 {
        return String::new();
    }
    let bounded = truncate_utf8_bytes(raw, MAX_SCAN_BYTES);
    let pass0 = redact_percent_encoded(bounded);
    let pass1 = redact_header_lines(&pass0);
    let pass2 = redact_inline_secrets(&pass1);
    truncate_chars(&pass2, max_chars)
}

pub(crate) fn decode_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = (hi as char).to_digit(16)?;
    let l = (lo as char).to_digit(16)?;
    u8::try_from((h << 4) | l).ok()
}

/// Pass 1：对独立成行的 `Cookie:` / `Set-Cookie:` / `Authorization:` HTTP 头整行脱敏。
fn redact_header_lines(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line_with_nl in raw.split_inclusive('\n') {
        let (line, nl) = if let Some(stripped) = line_with_nl.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = line_with_nl.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (line_with_nl, "")
        };

        if let Some(colon_pos) = match_header_line_colon(line) {
            let value_part = &line[colon_pos + 1..];
            if !value_part.trim().is_empty() {
                out.push_str(&line[..=colon_pos]);
                out.push(' ');
                out.push_str(REDACTED);
                out.push_str(nl);
                continue;
            }
        }
        out.push_str(line_with_nl);
    }
    out
}

fn match_header_line_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut idx = skip_hspaces(bytes, 0);
    // 兼容 curl / HTTP 调试日志常见的行首方向符（`> Authorization: ...` / `< Set-Cookie: ...`）
    if idx < bytes.len() && (bytes[idx] == b'>' || bytes[idx] == b'<') {
        idx = skip_hspaces(bytes, idx + 1);
    }
    let key_start = idx;
    while idx < bytes.len() && is_ident_byte(bytes[idx]) {
        idx += 1;
    }
    if idx == key_start {
        return None;
    }
    if !is_header_like_key(&line[key_start..idx]) {
        return None;
    }
    let colon = skip_hspaces(bytes, idx);
    if colon < bytes.len() && bytes[colon] == b':' && bytes.get(colon + 1) != Some(&b':') {
        Some(colon)
    } else {
        None
    }
}

/// Pass 2：单趟线性扫描脱敏 JSON、转义 JSON、`Bearer` 与裸 `key=val` / `key: val`。
fn redact_inline_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut tracker = LineDelimiterTracker::new();
    let mut i = 0;

    while i < len {
        // 分支 A：转义 JSON 键 `\"<key>\"` 后跟 `:`
        if bytes[i] == b'\\'
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && let Some(next_i) = {
                tracker.advance_to(bytes, i);
                try_redact_quoted_key_pair(input, i, true, tracker.enclosing(false), &mut out)
            }
        {
            tracker.skip_to(next_i);
            i = next_i;
            continue;
        }

        // 分支 B：JSON 或单引号键 `"<key>"` / `'<key>'` 后跟 `:` 或 `=`
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            tracker.advance_to(bytes, i);
            if let Some(next_i) =
                try_redact_quoted_key_pair(input, i, false, tracker.enclosing(false), &mut out)
            {
                tracker.skip_to(next_i);
                i = next_i;
                continue;
            }
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }

        // 分支 C：裸标识符边界上的 `Bearer <token>` 或 `key=val` / `key: val`
        if is_ident_start(bytes[i]) && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            let end = scan_ident_end(bytes, i);
            let ident = &input[i..end];
            if ident.eq_ignore_ascii_case("bearer") {
                tracker.advance_to(bytes, i);
                if let Some(next_i) =
                    try_redact_bearer(input, i, end, tracker.enclosing(false), &mut out)
                {
                    tracker.skip_to(next_i);
                    i = next_i;
                    continue;
                }
            }
            if is_sensitive_key(ident) {
                tracker.advance_to(bytes, i);
                let enclosing = tracker.enclosing(is_header_like_key(ident));
                if let Some(next_i) =
                    try_redact_bare_key_pair(input, i, end, ident, enclosing, &mut out)
                {
                    tracker.skip_to(next_i);
                    i = next_i;
                    continue;
                }
            }
            out.push_str(ident);
            i = end;
            continue;
        }

        let ch = input[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_redact_quoted_key_pair(
    input: &str,
    start: usize,
    escaped: bool,
    enclosing: EnclosingDelim,
    out: &mut String,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let quote = if escaped { b'"' } else { bytes[start] };
    let key_start = start + if escaped { 2 } else { 1 };
    let (decoded_key, key_end) = scan_quoted_ident_key(bytes, key_start)?;
    let after_key = if escaped {
        if key_end + 1 >= len || bytes[key_end] != b'\\' || bytes[key_end + 1] != b'"' {
            return None;
        }
        key_end + 2
    } else {
        if key_end >= len || bytes[key_end] != quote {
            return None;
        }
        key_end + 1
    };

    if !is_sensitive_key(&decoded_key) {
        return None;
    }
    let sep = skip_json_ws(bytes, after_key);
    let valid_sep = if escaped {
        sep < len && bytes[sep] == b':' && bytes.get(sep + 1) != Some(&b':')
    } else {
        sep < len && is_kv_separator(bytes, sep)
    };
    if !valid_sep {
        return None;
    }
    let val_start = skip_json_ws(bytes, sep + 1);
    out.push_str(&input[start..val_start]);
    let is_structured_val = val_start < len
        && (matches!(bytes[val_start], b'"' | b'\'' | b'[')
            || (bytes[val_start] == b'\\' && bytes.get(val_start + 1) == Some(&b'"')));
    let mode = if !is_structured_val && is_header_like_key(&decoded_key) {
        InlineScanMode::Header
    } else {
        InlineScanMode::Bare
    };
    Some(redact_value_at(
        input,
        val_start,
        ValueScanCtx {
            mode,
            enclosing,
            key_quoted: true,
            in_query_context: false,
        },
        out,
        0,
    ))
}

/// 扫描引号内的键名，同时解码 JSON ASCII `\u00XX`（及双重转义 `\\u00XX`）防键名逃逸。
fn scan_quoted_ident_key(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let len = bytes.len();
    let mut j = start;
    let mut key = String::new();
    while j < len && key.len() < 48 {
        if is_ident_byte(bytes[j]) {
            key.push(bytes[j] as char);
            j += 1;
            continue;
        }
        // 支持 `\u00XX` 与转义 JSON 中的 `\\u00XX`
        let u_off = if bytes[j] == b'\\' && j + 5 < len && bytes[j + 1] == b'u' {
            Some((j + 2, j + 6))
        } else if bytes[j] == b'\\' && j + 6 < len && bytes[j + 1] == b'\\' && bytes[j + 2] == b'u'
        {
            Some((j + 3, j + 7))
        } else {
            None
        };
        if let Some((hex_s, next_j)) = u_off
            && bytes[hex_s] == b'0'
            && bytes[hex_s + 1] == b'0'
            && let Some(b) = decode_hex_pair(bytes[hex_s + 2], bytes[hex_s + 3])
            && is_ident_byte(b)
        {
            key.push(b as char);
            j = next_j;
            continue;
        }
        break;
    }
    (!key.is_empty()).then_some((key, j))
}

fn try_redact_bearer(
    input: &str,
    ident_start: usize,
    ident_end: usize,
    enclosing: EnclosingDelim,
    out: &mut String,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let val_start = skip_hspaces(bytes, ident_end);
    if val_start == ident_end || val_start >= bytes.len() {
        return None;
    }
    if input[val_start..].starts_with(REDACTED) {
        out.push_str(&input[ident_start..val_start + REDACTED.len()]);
        return Some(val_start + REDACTED.len());
    }
    // 支持带引号/转义引号与裸值形式（如 `Bearer "secret"`、`Bearer 'secret'`、`Bearer xyz`）
    if matches!(bytes[val_start], b'"' | b'\'')
        || (bytes[val_start] == b'\\' && bytes.get(val_start + 1) == Some(&b'"'))
    {
        out.push_str(&input[ident_start..val_start]);
        return Some(redact_value_at(
            input,
            val_start,
            ValueScanCtx {
                mode: InlineScanMode::Bare,
                enclosing,
                key_quoted: false,
                in_query_context: false,
            },
            out,
            0,
        ));
    }
    let val_end = scan_bare_value(input, val_start, enclosing, false);
    if val_end == val_start {
        return None;
    }
    out.push_str(&input[ident_start..val_start]);
    out.push_str(REDACTED);
    Some(val_end)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InlineScanMode {
    Bare,
    Header,
    MultiWord,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ValueScanCtx {
    mode: InlineScanMode,
    enclosing: EnclosingDelim,
    key_quoted: bool,
    in_query_context: bool,
}

fn is_closed_at_token_boundary(
    bytes: &[u8],
    start: usize,
    end: usize,
    close: u8,
    enclosing: EnclosingDelim,
) -> bool {
    if end <= start || bytes[end - 1] != close {
        return false;
    }
    if end >= bytes.len() {
        return true;
    }
    let next = bytes[end];
    if !is_rfc6265_cookie_octet(next) {
        return true;
    }
    match enclosing {
        EnclosingDelim::Bracket {
            close: enc_close, ..
        } => {
            next == enc_close
                && (end + 1 >= bytes.len() || !is_rfc6265_cookie_octet(bytes[end + 1]))
        }
        EnclosingDelim::Quote(q) => next == q,
        _ => false,
    }
}

fn try_redact_bare_key_pair(
    input: &str,
    ident_start: usize,
    ident_end: usize,
    ident: &str,
    enclosing: EnclosingDelim,
    out: &mut String,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let sep = skip_hspaces(bytes, ident_end);
    if sep >= bytes.len() || !is_kv_separator(bytes, sep) {
        return None;
    }
    let norm = normalize_key_for_match(ident);
    let mode = if is_header_like_key(ident) {
        InlineScanMode::Header
    } else if bytes[sep] == b':' && matches!(norm.as_str(), "password" | "passwd" | "secret") {
        InlineScanMode::MultiWord
    } else {
        InlineScanMode::Bare
    };
    let in_query_context =
        bytes[sep] == b'=' && ident_start > 0 && matches!(bytes[ident_start - 1], b'?' | b'&');
    let val_start = skip_hspaces(bytes, sep + 1);
    out.push_str(&input[ident_start..val_start]);
    Some(redact_value_at(
        input,
        val_start,
        ValueScanCtx {
            mode,
            enclosing,
            key_quoted: false,
            in_query_context,
        },
        out,
        0,
    ))
}

fn redact_value_at(
    input: &str,
    val_start: usize,
    ctx: ValueScanCtx,
    out: &mut String,
    depth: usize,
) -> usize {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if val_start >= len {
        return val_start;
    }

    if input[val_start..].starts_with(REDACTED) {
        out.push_str(REDACTED);
        return val_start + REDACTED.len();
    }

    // 兼容 Rust Debug 风格的 `Some("...")` / `Some(val)`；仅当闭合 `)` 处于合法分隔边界时生效，
    // 防止普通裸 Cookie 值 `Some(abc)def` 在 `)` 处截断泄露尾部。
    if !ctx.key_quoted && depth < MAX_REDACT_DEPTH && input[val_start..].starts_with("Some(") {
        let inner_start = val_start + 5;
        let mut inner_buf = String::new();
        let next = redact_value_at(
            input,
            inner_start,
            ValueScanCtx {
                mode: ctx.mode,
                enclosing: EnclosingDelim::Bracket {
                    open: b'(',
                    close: b')',
                },
                key_quoted: false,
                in_query_context: false,
            },
            &mut inner_buf,
            depth + 1,
        );
        if next < len
            && bytes[next] == b')'
            && is_closed_at_token_boundary(bytes, val_start, next + 1, b')', ctx.enclosing)
        {
            out.push_str("Some(");
            out.push_str(&inner_buf);
            out.push(')');
            return next + 1;
        }
    }

    // JSON/结构化数组值（如 `"cookie": ["a=1", "b=2"]`）：裸键场景须校验闭合 `]` 后非 `cookie-octet`，
    // 防止普通裸凭据 `ltoken_v2=[abc]def` 被误判为数组而泄露尾部 `def`。
    if bytes[val_start] == b'[' {
        let end = scan_bracket_array_end(bytes, val_start);
        if ctx.key_quoted || is_closed_at_token_boundary(bytes, val_start, end, b']', ctx.enclosing)
        {
            out.push_str("[\"");
            out.push_str(REDACTED);
            out.push_str("\"]");
            return end;
        }
    }

    // 裸键 HTTP 头（按明确外围定界上下文消费完整多段值，RFC 6265 合法 `cookie-octet` 绝不误截断）
    if ctx.mode == InlineScanMode::Header {
        let end = scan_header_inline_value_end(input, val_start, ctx.enclosing);
        if input[val_start..end].trim().is_empty() {
            out.push_str(&input[val_start..end]);
        } else {
            out.push_str(REDACTED);
        }
        return end;
    }

    // 转义 JSON 字符串值 `\"...\"`
    if bytes[val_start] == b'\\' && val_start + 1 < len && bytes[val_start + 1] == b'"' {
        let end = scan_escaped_quoted_end(bytes, val_start);
        out.push_str("\\\"");
        out.push_str(REDACTED);
        out.push_str("\\\"");
        return end;
    }

    // 标准单/双引号字符串值 `"..."` / `'...'`：裸键遇 `'abc'def` 等紧接 `cookie-octet` 时退回裸值扫描防漏
    if bytes[val_start] == b'"' || bytes[val_start] == b'\'' {
        let quote = bytes[val_start];
        let end = scan_quoted_end(bytes, val_start, quote);
        if ctx.key_quoted
            || is_closed_at_token_boundary(bytes, val_start, end, quote, ctx.enclosing)
        {
            out.push(quote as char);
            out.push_str(REDACTED);
            out.push(quote as char);
            return end;
        }
        if quote == b'"' {
            let tail_end = scan_bare_value(input, end, ctx.enclosing, ctx.in_query_context);
            out.push_str(REDACTED);
            return tail_end;
        }
    }

    // 多词密码字段
    if ctx.mode == InlineScanMode::MultiWord {
        let end = scan_inline_value_end(input, val_start, true);
        if input[val_start..end].trim().is_empty() {
            out.push_str(&input[val_start..end]);
        } else {
            out.push_str(REDACTED);
        }
        return end;
    }

    // 普通裸值（URL query、Cookie 段、日志 `k=v` / `k: v`）
    let end = scan_bare_value(input, val_start, ctx.enclosing, ctx.in_query_context);
    let val = &input[val_start..end];
    if val.is_empty() {
        return val_start;
    }
    if val == "null" {
        out.push_str("null");
        return end;
    }
    out.push_str(REDACTED);
    end
}

fn is_kv_separator(bytes: &[u8], idx: usize) -> bool {
    match bytes[idx] {
        b'=' => bytes.get(idx + 1) != Some(&b'='),
        b':' => bytes.get(idx + 1) != Some(&b':'),
        _ => false,
    }
}

pub(crate) fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn scan_ident_end(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && is_ident_byte(bytes[idx]) {
        idx += 1;
    }
    idx
}

pub(crate) fn skip_hspaces(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
        idx += 1;
    }
    idx
}

fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    idx
}

pub(crate) fn scan_quoted_end(bytes: &[u8], start: usize, quote: u8) -> usize {
    let len = bytes.len();
    let mut j = start + 1;
    while j < len {
        if bytes[j] == b'\\' {
            j = (j + 2).min(len);
            continue;
        }
        if bytes[j] == quote {
            return j + 1;
        }
        j += 1;
    }
    len
}

pub(crate) fn scan_escaped_quoted_end(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut j = start + 2;
    while j < len {
        // 双重转义引号 `\\\"` 属于值内部字符，跳过继续向后寻找真正闭合 `\"`。
        if j + 3 < len && &bytes[j..j + 4] == b"\\\\\\\"" {
            j += 4;
            continue;
        }
        if j + 1 < len && bytes[j] == b'\\' && bytes[j + 1] == b'"' {
            return j + 2;
        }
        if j + 1 < len && bytes[j] == b'\\' && bytes[j + 1] == b'\\' {
            j += 2;
            continue;
        }
        j += 1;
    }
    len
}

fn scan_bracket_array_end(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut j = start + 1;
    let mut in_quote: Option<u8> = None;
    let mut depth: usize = 1;
    while j < len {
        let b = bytes[j];
        if let Some(q) = in_quote {
            if b == b'\\' {
                j = (j + 2).min(len);
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' => depth = depth.saturating_add(1),
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return j + 1;
                    }
                }
                _ => {}
            }
        }
        j += 1;
    }
    len
}

fn scan_inline_value_end(input: &str, start: usize, stop_on_sep: bool) -> usize {
    const CN_DELIMS: &str = "，。；）】》";
    let bytes = input.as_bytes();
    for (offset, ch) in input[start..].char_indices() {
        let pos = start + offset;
        if matches!(ch, '\r' | '\n' | '}' | ']' | ')' | '{' | '"' | '\'') || CN_DELIMS.contains(ch)
        {
            return pos;
        }
        if stop_on_sep && matches!(ch, ',' | ';') {
            return pos;
        }
        if stop_on_sep && matches!(ch, ' ' | '\t') {
            let next = skip_hspaces(bytes, pos);
            if next < bytes.len() && is_ident_start(bytes[next]) {
                let id_end = scan_ident_end(bytes, next);
                let sep = skip_hspaces(bytes, id_end);
                if sep < bytes.len() && is_kv_separator(bytes, sep) {
                    return pos;
                }
            }
        }
        if ch == '\\' && matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
            return pos;
        }
    }
    input.len()
}

fn normalize_key_for_match(raw_key: &str) -> String {
    raw_key
        .bytes()
        .map(|b| {
            if b == b'-' {
                '_'
            } else {
                b.to_ascii_lowercase() as char
            }
        })
        .collect()
}

pub(crate) fn is_header_like_key(raw_key: &str) -> bool {
    matches!(
        normalize_key_for_match(raw_key).as_str(),
        "cookie" | "set_cookie" | "authorization"
    )
}

pub(crate) fn is_sensitive_key(raw_key: &str) -> bool {
    let key = normalize_key_for_match(raw_key);
    const EXACT: &str = "|stoken|stoken_v2|ltoken|ltoken_v2|cookie_token|cookie_token_v2|\
        ltmid_v2|account_mid_v2|cookie|set_cookie|authorization|access_token|refresh_token|\
        id_token|secret|app_secret|client_secret|webhook_secret|password|passwd|token|\
        api_key|apikey|x_api_key|private_key|master_key|bot_token|auth_token|";
    (!key.is_empty() && !key.contains('|') && EXACT.contains(&format!("|{key}|")))
        || SENSITIVE_SUFFIXES.iter().any(|s| key.ends_with(s))
        || SENSITIVE_CONTAINS.iter().any(|s| key.contains(s))
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = text.chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars >= 2 {
        out.pop();
        out.push('…');
    }
    out
}
