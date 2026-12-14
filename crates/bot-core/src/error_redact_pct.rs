//! Pass 0：零依赖百分号编码凭据扫描器（辅助 `error_redact`）。

use crate::error_redact::{
    REDACTED, decode_hex_pair, is_header_like_key, is_ident_byte, is_ident_start, is_sensitive_key,
};

/// 脱敏 URL 百分号编码形式的敏感参数（如 `stoken%3Dxxx`、`%73token%3Dxxx`、`cookie%3Da%3D1%3Bb%3D2`）。
pub(crate) fn redact_percent_encoded(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if is_encoded_key_start(bytes, i)
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some((key_decoded, sep_end)) = try_scan_encoded_key_sep(bytes, i)
            && is_sensitive_key(&key_decoded)
        {
            out.push_str(&raw[i..sep_end]);
            let val_end = scan_encoded_value_end(bytes, sep_end, is_header_like_key(&key_decoded));
            if val_end > sep_end {
                out.push_str(REDACTED);
            }
            i = val_end;
            continue;
        }
        let ch = raw[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_encoded_key_start(bytes: &[u8], idx: usize) -> bool {
    is_ident_start(bytes[idx])
        || (bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && decode_hex_pair(bytes[idx + 1], bytes[idx + 2]).is_some_and(is_ident_start))
}

fn try_scan_encoded_key_sep(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let len = bytes.len();
    let mut j = start;
    let mut decoded = String::new();
    let mut saw_pct = false;
    while j < len && decoded.len() < 48 {
        if bytes[j] == b'%' && j + 2 < len {
            let b = decode_hex_pair(bytes[j + 1], bytes[j + 2])?;
            if is_ident_byte(b) {
                saw_pct = true;
                decoded.push(b as char);
                j += 3;
                continue;
            }
            break;
        }
        if is_ident_byte(bytes[j]) {
            decoded.push(bytes[j] as char);
            j += 1;
        } else {
            break;
        }
    }
    if decoded.is_empty() || j >= len {
        return None;
    }
    if bytes[j] == b'%' && j + 2 < len {
        let sep_b = decode_hex_pair(bytes[j + 1], bytes[j + 2])?;
        if sep_b == b'=' || sep_b == b':' {
            return Some((decoded, j + 3));
        }
    } else if saw_pct && (bytes[j] == b'=' || bytes[j] == b':') {
        return Some((decoded, j + 1));
    }
    None
}

fn scan_encoded_value_end(bytes: &[u8], start: usize, allow_semicolon: bool) -> usize {
    let len = bytes.len();
    let mut j = start;
    while j < len {
        let b = bytes[j];
        if b.is_ascii_whitespace() || matches!(b, b'&' | b'"' | b'\'' | b')' | b']' | b'}' | b'<') {
            break;
        }
        if !allow_semicolon && (b == b';' || b == b',') {
            break;
        }
        if b == b'%'
            && j + 2 < len
            && let Some(dec) = decode_hex_pair(bytes[j + 1], bytes[j + 2])
        {
            if dec == b'&' || dec == b'\r' || dec == b'\n' || (!allow_semicolon && dec == b';') {
                break;
            }
            j += 3;
            continue;
        }
        j += 1;
    }
    j
}
