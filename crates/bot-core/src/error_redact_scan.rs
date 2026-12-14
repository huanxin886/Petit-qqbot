//! 行级外围定界符追踪与 RFC 6265 Cookie / 裸字段边界扫描器。
//!
//! 严格 O(N) 单调前进扫描，按明确的外围结构边界消费完整 Cookie 或敏感字段，
//! 绝不将 RFC 6265 §4.1.1 合法 `cookie-octet`（如 `]`、`}`、`)`）误判为无条件终止符。

use crate::error_redact::{scan_escaped_quoted_end, scan_quoted_end, skip_hspaces};

/// 当前敏感键所在位置的外围未闭合定界上下文（按行隔离）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnclosingDelim {
    /// 行内无未闭合引号或容器括号。
    None,
    /// 位于未闭合普通单/双引号字符串内部（如 `{"error": "Cookie: ..."}`）。
    Quote(u8),
    /// 位于未闭合转义双引号字符串内部（如 `\"Cookie: ...\"`）。
    EscapedDoubleQuote,
    /// 位于未闭合容器括号内部（`{` / `[` / `(`）。
    Bracket { open: u8, close: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Quote(u8),
    EscapedDoubleQuote,
}

/// 严格 O(N) 行级外围定界符追踪器（游标 `pos` 只增不减，遇 `\r`/`\n` 自动重置）。
pub(crate) struct LineDelimiterTracker {
    pos: usize,
    quote: QuoteState,
    brackets: Vec<(u8, u8)>,
}

impl LineDelimiterTracker {
    pub(crate) fn new() -> Self {
        Self {
            pos: 0,
            quote: QuoteState::None,
            brackets: Vec::with_capacity(8),
        }
    }

    /// 跳过已由上层脱敏替换完毕的原子区间，保持游标单调递增。
    pub(crate) fn skip_to(&mut self, next_pos: usize) {
        if next_pos > self.pos {
            self.pos = next_pos;
        }
    }

    /// 单调推进追踪器至 `target_pos`（不含 `target_pos` 处字节）。
    pub(crate) fn advance_to(&mut self, bytes: &[u8], target_pos: usize) {
        let limit = target_pos.min(bytes.len());
        while self.pos < limit {
            let b = bytes[self.pos];
            if b == b'\r' || b == b'\n' {
                self.quote = QuoteState::None;
                self.brackets.clear();
                self.pos += 1;
                continue;
            }
            match self.quote {
                QuoteState::Quote(q) => {
                    if b == b'\\' {
                        self.pos = (self.pos + 2).min(limit);
                        continue;
                    }
                    if b == q {
                        self.quote = QuoteState::None;
                    }
                    self.pos += 1;
                }
                QuoteState::EscapedDoubleQuote => {
                    if self.pos + 3 < bytes.len() && &bytes[self.pos..self.pos + 4] == b"\\\\\\\"" {
                        self.pos = (self.pos + 4).min(limit);
                        continue;
                    }
                    if self.pos + 1 < bytes.len()
                        && bytes[self.pos] == b'\\'
                        && bytes[self.pos + 1] == b'\\'
                    {
                        self.pos = (self.pos + 2).min(limit);
                        continue;
                    }
                    if self.pos + 1 < bytes.len()
                        && bytes[self.pos] == b'\\'
                        && bytes[self.pos + 1] == b'"'
                    {
                        self.quote = QuoteState::None;
                        self.pos = (self.pos + 2).min(limit);
                        continue;
                    }
                    self.pos += 1;
                }
                QuoteState::None => {
                    if b == b'\\' && self.pos + 1 < limit && bytes[self.pos + 1] == b'"' {
                        self.quote = QuoteState::EscapedDoubleQuote;
                        self.pos += 2;
                        continue;
                    }
                    if b == b'"' {
                        self.quote = QuoteState::Quote(b'"');
                        self.pos += 1;
                        continue;
                    }
                    if b == b'\'' && !is_apostrophe(bytes, self.pos) {
                        self.quote = QuoteState::Quote(b'\'');
                        self.pos += 1;
                        continue;
                    }
                    match b {
                        b'{' => self.brackets.push((b'{', b'}')),
                        b'[' => self.brackets.push((b'[', b']')),
                        b'(' => self.brackets.push((b'(', b')')),
                        b'}' | b']' | b')'
                            if self.brackets.last().is_some_and(|&(_, close)| close == b) =>
                        {
                            self.brackets.pop();
                        }
                        _ => {}
                    }
                    self.pos += 1;
                }
            }
        }
    }

    /// 返回当前键位置的外围上下文（`for_header` 忽略 `(`，仅保留引号与 `{`/`[` 容器）。
    pub(crate) fn enclosing(&self, for_header: bool) -> EnclosingDelim {
        match self.quote {
            QuoteState::Quote(q) => EnclosingDelim::Quote(q),
            QuoteState::EscapedDoubleQuote => EnclosingDelim::EscapedDoubleQuote,
            QuoteState::None => {
                let pair = if for_header {
                    self.brackets
                        .iter()
                        .rev()
                        .copied()
                        .find(|&(open, _)| open == b'{' || open == b'[')
                } else {
                    self.brackets.last().copied()
                };
                match pair {
                    Some((open, close)) => EnclosingDelim::Bracket { open, close },
                    None => EnclosingDelim::None,
                }
            }
        }
    }
}

/// 英文缩写撇号判断（如 `can't`、`user's`），避免把普通文本撇号误判为单引号字符串开头。
fn is_apostrophe(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && bytes[idx - 1].is_ascii_alphanumeric()
}

/// RFC 6265 §4.1.1 `cookie-octet`：`%x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E`。
pub(crate) fn is_rfc6265_cookie_octet(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && !matches!(b, b'"' | b',' | b';' | b'\\')
}

/// 判断容器闭合符（`}`/`]`）是否真正结束外围容器，而非 RFC 6265 Cookie 值的一部分。
fn is_container_boundary_after_close(bytes: &[u8], close_pos: usize) -> bool {
    let next = close_pos + 1;
    if next >= bytes.len() {
        return true;
    }
    if is_rfc6265_cookie_octet(bytes[next]) {
        return false;
    }
    let after_ws = skip_hspaces(bytes, next);
    if after_ws < bytes.len() && bytes[after_ws] == b';' {
        return false;
    }
    true
}

/// 按明确外围字段边界扫描裸 HTTP 头（`Cookie` / `Set-Cookie` / `Authorization`）完整多段值。
pub(crate) fn scan_header_inline_value_end(
    input: &str,
    start: usize,
    enclosing: EnclosingDelim,
) -> usize {
    const CN_DELIMS: &str = "，。；】》";
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = start;
    let mut inner_depth: usize = 0;

    while pos < len {
        let b = bytes[pos];
        if b == b'\r' || b == b'\n' {
            return pos;
        }
        match enclosing {
            EnclosingDelim::Quote(q) => {
                if b == b'\\' {
                    pos = (pos + 2).min(len);
                    continue;
                }
                if b == q {
                    return pos;
                }
                if q == b'\'' && b == b'"' {
                    pos = scan_quoted_end(bytes, pos, b'"');
                    continue;
                }
            }
            EnclosingDelim::EscapedDoubleQuote => {
                if pos + 3 < len && &bytes[pos..pos + 4] == b"\\\\\\\"" {
                    pos += 4;
                    continue;
                }
                if pos + 1 < len && bytes[pos] == b'\\' && bytes[pos + 1] == b'\\' {
                    pos += 2;
                    continue;
                }
                if pos + 1 < len && bytes[pos] == b'\\' && bytes[pos + 1] == b'"' {
                    return pos;
                }
            }
            EnclosingDelim::Bracket { open, close } => {
                if b == b'\\' && matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
                    pos = scan_escaped_quoted_end(bytes, pos);
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    pos = scan_quoted_end(bytes, pos, b);
                    continue;
                }
                if b == open {
                    inner_depth = inner_depth.saturating_add(1);
                    pos += 1;
                    continue;
                }
                if b == close {
                    if inner_depth > 0 {
                        inner_depth -= 1;
                        pos += 1;
                        continue;
                    }
                    if is_container_boundary_after_close(bytes, pos) {
                        return pos;
                    }
                }
                let ch = input[pos..].chars().next().expect("valid UTF-8 boundary");
                if CN_DELIMS.contains(ch) {
                    return pos;
                }
                pos += ch.len_utf8();
                continue;
            }
            EnclosingDelim::None => {
                if b == b'\\' && matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
                    pos = scan_escaped_quoted_end(bytes, pos);
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    pos = scan_quoted_end(bytes, pos, b);
                    continue;
                }
                let ch = input[pos..].chars().next().expect("valid UTF-8 boundary");
                if CN_DELIMS.contains(ch) {
                    return pos;
                }
                pos += ch.len_utf8();
                continue;
            }
        }
        let ch = input[pos..].chars().next().expect("valid UTF-8 boundary");
        pos += ch.len_utf8();
    }
    len
}

/// 扫描裸单字段敏感值（如 `ltoken_v2=abc&def'ghi]j}k; ok=1`）。
///
/// 仅在明确的 URL 查询/表单上下文（`in_query_context == true`，键前紧邻 `?` 或 `&`）下将 `&`/`#`/`>` 视为参数分隔符；
/// 普通日志字段完整消费所有 RFC 6265 §4.1.1 合法 `cookie-octet`，仅按空白、`;`/`,`/`"`、`\` 或外围定界上下文终止。
pub(crate) fn scan_bare_value(
    input: &str,
    start: usize,
    enclosing: EnclosingDelim,
    in_query_context: bool,
) -> usize {
    const HARD_DELIMS: &str = ";,\"，。；）】》";
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut inner_depth: usize = 0;

    for (offset, ch) in input[start..].char_indices() {
        let pos = start + offset;
        if ch.is_whitespace() || HARD_DELIMS.contains(ch) {
            return pos;
        }
        if in_query_context && matches!(ch, '&' | '#' | '>') {
            return pos;
        }
        if ch == '\\' && matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
            return pos;
        }
        match enclosing {
            EnclosingDelim::Quote(q) if bytes[pos] == q => return pos,
            EnclosingDelim::EscapedDoubleQuote
                if bytes[pos] == b'\\' && bytes.get(pos + 1) == Some(&b'"') =>
            {
                return pos;
            }
            EnclosingDelim::Bracket { open, close } => {
                let b = bytes[pos];
                if b == open {
                    inner_depth = inner_depth.saturating_add(1);
                    continue;
                }
                if b == close {
                    if inner_depth > 0 {
                        inner_depth -= 1;
                        continue;
                    }
                    if pos + 1 >= len || !is_rfc6265_cookie_octet(bytes[pos + 1]) {
                        return pos;
                    }
                }
            }
            _ => {}
        }
    }
    len
}
