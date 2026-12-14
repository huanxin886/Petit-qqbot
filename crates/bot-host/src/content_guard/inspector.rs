//! 群聊消息线性 URL/域名提取与逐卡独立检测引擎（高准确、抗混淆、零误杀）。

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use qq_official_types::events::GroupMessageEvent;
use qq_official_types::{ArkData, Attachment};

use super::doc_scan::is_document_attachment;
use super::storage::{
    EffectiveContentGuardConfig, is_valid_domain_name, normalize_explicit_url_authority_dots,
};

/// JSON 递归遍历最大深度；超限直接视作不可信卡片拒绝，防止深嵌套逃逸。
const MAX_ARK_JSON_DEPTH: usize = 16;

/// 真实主流 TLD 白名单，用于裸域名提取同时避免版本号与源码文件名误报。
const KNOWN_TLDS: &[&str] = &[
    "com", "cn", "net", "org", "io", "app", "dev", "xyz", "top", "vip", "cc", "tv", "me", "site",
    "club", "shop", "store", "pro", "info", "biz", "fun", "online", "icu", "plus", "link", "live",
    "gg", "uk", "jp", "de", "ru", "hk", "tw", "mo", "sg", "co", "ai", "work", "tech", "cloud",
    "ltd", "wang", "xin", "pub", "ren", "ink", "wiki", "edu", "gov", "im", "so", "la", "ly", "to",
    "be", "gs", "pw", "tk", "ml", "ga", "cf", "gq",
];

/// 与常见代码/动态库/工程文件扩展名重合的 TLD：
/// 无路径、无端口的裸两段式（如 `foo.cc`、`libssl.so`、`demo.pro`）不按裸域名触发，
/// 但显式 `http(s)://`、`www.`、带 `/path` 或三段以上子域仍正常提取。
const FILE_EXT_AMBIGUOUS_TLDS: &[&str] = &["cc", "so", "pro"];

/// 纯图片卡片（`ark_type == "picture"`）中仅用于渲染缩略图/头像的字段名，不当跳转外链误杀。
const PICTURE_MEDIA_KEYS: &[&str] = &[
    "preview",
    "avatar",
    "icon",
    "tag_icon",
    "source_logo",
    "image",
    "img",
    "pic",
    "thumb",
    "thumbnail",
    "cover",
    "logo",
];

/// 纯图片卡片中需要严格核验的跳转链接字段名。
const PICTURE_JUMP_KEYS: &[&str] = &[
    "jump_url",
    "url",
    "target_url",
    "link",
    "href",
    "web_url",
    "action_url",
    "open_url",
    "qqdocurl",
];

/// 内容守卫命中原因（面向群提醒与审计日志，严禁包含违规链接原文防二次传播）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    ForeignLink,
    CardForeignLink,
    BlockedCard,
    DocForeignLink,
    UnscannableDoc,
}

impl ViolationKind {
    /// 面向群成员的脱敏中文原因短语。
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::ForeignLink => "陌生外链",
            Self::CardForeignLink => "卡片含陌生外链",
            Self::BlockedCard => "未放行卡片/小程序",
            Self::DocForeignLink => "文档含陌生外链",
            Self::UnscannableDoc => "无法安全核验的文档附件",
        }
    }

    /// 审计日志机器可读代码。
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ForeignLink => "foreign_link",
            Self::CardForeignLink => "card_foreign_link",
            Self::BlockedCard => "blocked_card",
            Self::DocForeignLink => "doc_foreign_link",
            Self::UnscannableDoc => "unscannable_doc",
        }
    }
}

/// 违规命中详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardViolation {
    pub kind: ViolationKind,
    /// 供审计定位的触发主机名或脱敏摘要（绝不向群聊回显）。
    pub matched_host: Option<String>,
}

/// 同步检测阶段输出（需要异步下载扫描文档附件时返回 `NeedDocScan`）。
#[derive(Debug, Clone)]
pub enum SyncInspectOutcome<'a> {
    Allow,
    Violation(GuardViolation),
    NeedDocScan(Vec<&'a Attachment>),
}

/// 元素内容是否只是一个纯 URL（图片/语音/文件/引用图片的平台 CDN 直链）。
fn is_bare_url(content: &str) -> bool {
    let t = content.trim();
    if t.is_empty() || t.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// 对群聊消息执行同步文本检测与**逐张卡片独立判定**；无违规且含文档附件时移交异步扫描。
#[must_use]
pub fn inspect_message_sync<'a>(
    ev: &'a GroupMessageEvent,
    cfg: &EffectiveContentGuardConfig,
) -> SyncInspectOutcome<'a> {
    // 1. 检查正文与复合文本元素中的所有外链主机名。
    let mut text_hosts = extract_hosts_from_text(&ev.content);
    for elem in &ev.msg_elements {
        if let Some(c) = elem.content.as_deref() {
            // 媒体元素（图片/语音/文件/引用图片）的 content 是平台 CDN 直链，不是用户输入的外链；
            // 引用一张图就判违规禁言属于误杀。用户手打的链接仍然在 `ev.content` 里被扫描。
            if elem.ark_data.is_none() && is_bare_url(c) {
                continue;
            }
            append_unique(&mut text_hosts, extract_hosts_from_text(c));
        }
    }
    if let Some(bad) = text_hosts.iter().find(|h| !cfg.is_host_allowed(h)) {
        return SyncInspectOutcome::Violation(GuardViolation {
            kind: ViolationKind::ForeignLink,
            matched_host: Some(bad.clone()),
        });
    }

    // 2. 逐张卡片独立判定：严禁跨卡片或借用正文/prompt 白名单域名放行未授权卡片或小程序。
    let mut saw_any_ark = false;
    if let Some(ark) = ev.ark_data.as_ref() {
        saw_any_ark = true;
        if let Some(v) = inspect_single_ark_card(ark, cfg) {
            return SyncInspectOutcome::Violation(v);
        }
    }
    for elem in &ev.msg_elements {
        if let Some(ark) = elem.ark_data.as_ref() {
            saw_any_ark = true;
            if let Some(v) = inspect_single_ark_card(ark, cfg) {
                return SyncInspectOutcome::Violation(v);
            }
        } else if cfg.block_cards && elem.message_type == Some(3) {
            return SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::BlockedCard,
                matched_host: None,
            });
        }
    }
    if cfg.block_cards && ev.message_type == Some(3) && !saw_any_ark {
        return SyncInspectOutcome::Violation(GuardViolation {
            kind: ViolationKind::BlockedCard,
            matched_host: None,
        });
    }

    // 3. 若开启文档外链检测且携带文档附件，交由异步安全下载扫描器判定。
    if cfg.block_doc_links {
        let docs: Vec<&Attachment> = ev
            .attachments
            .iter()
            .filter(|a| is_document_attachment(a))
            .collect();
        if !docs.is_empty() {
            return SyncInspectOutcome::NeedDocScan(docs);
        }
    }

    SyncInspectOutcome::Allow
}

/// 单张卡片独立判定规则：
/// - `miniapp` / `contact_card`：开启 `block_cards` 一律拦截，禁止借 `prompt` 夹带白名单绕过；
/// - `picture`：仅检查跳转链接字段，不误杀纯图预览/图标 CDN；
/// - 其他分享卡：必须本卡自身结构化字段解析出 `>=1` 个外链（不含纯 `prompt`）且全部合法才放行，
///   超深嵌套（`>16` 层）直接按不可信卡片拦截。
fn inspect_single_ark_card(
    ark: &ArkData,
    cfg: &EffectiveContentGuardConfig,
) -> Option<GuardViolation> {
    let ark_type = ark
        .ark_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let prompt_hosts = ark
        .prompt
        .as_deref()
        .map(extract_hosts_from_text)
        .unwrap_or_default();

    // 1. 纯图片卡片：只核验显式跳转链接字段与 prompt，避免把 preview/avatar/icon 等图床当外链误杀。
    if ark_type == "picture" {
        if let Some(bad) = prompt_hosts.iter().find(|h| !cfg.is_host_allowed(h)) {
            return Some(GuardViolation {
                kind: ViolationKind::CardForeignLink,
                matched_host: Some(bad.clone()),
            });
        }
        let mut jump_hosts = Vec::new();
        let mut exceeded = false;
        if let Some(fields) = ark.fields.as_ref() {
            extract_picture_jump_hosts(fields, None, &mut jump_hosts, &mut exceeded, 0);
        }
        for (k, v) in &ark.extra {
            extract_picture_jump_hosts(v, Some(k.as_str()), &mut jump_hosts, &mut exceeded, 0);
        }
        if let Some(bad) = jump_hosts.iter().find(|h| !cfg.is_host_allowed(h)) {
            return Some(GuardViolation {
                kind: ViolationKind::CardForeignLink,
                matched_host: Some(bad.clone()),
            });
        }
        if exceeded && cfg.block_cards {
            return Some(GuardViolation {
                kind: ViolationKind::BlockedCard,
                matched_host: Some("ark_depth_exceeded".to_owned()),
            });
        }
        return None;
    }

    // 2. 提取该卡片自身结构化字段（fields + extra）中的全部外链主机名。
    let mut struct_hosts = Vec::new();
    let mut exceeded = false;
    if let Some(fields) = ark.fields.as_ref() {
        extract_hosts_from_json_value(fields, &mut struct_hosts, &mut exceeded, 0);
    }
    for v in ark.extra.values() {
        extract_hosts_from_json_value(v, &mut struct_hosts, &mut exceeded, 0);
    }

    if let Some(bad) = struct_hosts
        .iter()
        .chain(prompt_hosts.iter())
        .find(|h| !cfg.is_host_allowed(h))
    {
        return Some(GuardViolation {
            kind: ViolationKind::CardForeignLink,
            matched_host: Some(bad.clone()),
        });
    }

    if !cfg.block_cards {
        return None;
    }

    // 3. 小程序 / 名片卡片一律拦截（同时识别字符串 `ark_type` 与中文/英文 `ark_name`），禁止任何白名单夹带绕过。
    let ark_name_lower = ark
        .ark_name
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let is_miniapp_or_contact = matches!(ark_type.as_str(), "miniapp" | "contact_card")
        || ark_name_lower.contains("小程序")
        || ark_name_lower.contains("miniapp")
        || ark_name_lower.contains("名片")
        || ark_name_lower.contains("contact");
    if is_miniapp_or_contact {
        return Some(GuardViolation {
            kind: ViolationKind::BlockedCard,
            matched_host: None,
        });
    }

    // 4. 异常超深嵌套直接拒绝。
    if exceeded {
        return Some(GuardViolation {
            kind: ViolationKind::BlockedCard,
            matched_host: Some("ark_depth_exceeded".to_owned()),
        });
    }

    // 5. 普通分享卡必须本卡结构化字段自身提取出 >=1 个白名单外链（绝不采信纯 prompt 伪造）。
    if struct_hosts.is_empty() {
        return Some(GuardViolation {
            kind: ViolationKind::BlockedCard,
            matched_host: None,
        });
    }

    None
}

fn extract_hosts_from_json_value(
    val: &serde_json::Value,
    out: &mut Vec<String>,
    exceeded: &mut bool,
    depth: usize,
) {
    if depth > MAX_ARK_JSON_DEPTH {
        *exceeded = true;
        return;
    }
    match val {
        serde_json::Value::String(s) => append_unique(out, extract_hosts_from_text(s)),
        serde_json::Value::Array(arr) => {
            for item in arr {
                extract_hosts_from_json_value(item, out, exceeded, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                extract_hosts_from_json_value(v, out, exceeded, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_picture_jump_hosts(
    val: &serde_json::Value,
    parent_key: Option<&str>,
    out: &mut Vec<String>,
    exceeded: &mut bool,
    depth: usize,
) {
    if depth > MAX_ARK_JSON_DEPTH {
        *exceeded = true;
        return;
    }
    if let Some(k) = parent_key {
        let lower = k.trim().to_ascii_lowercase();
        if PICTURE_MEDIA_KEYS.contains(&lower.as_str()) {
            return;
        }
        if PICTURE_JUMP_KEYS.contains(&lower.as_str())
            && let serde_json::Value::String(s) = val
        {
            append_unique(out, extract_hosts_from_text(s));
            return;
        }
    }
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                extract_picture_jump_hosts(item, parent_key, out, exceeded, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                extract_picture_jump_hosts(v, Some(k.as_str()), out, exceeded, depth + 1);
            }
        }
        _ => {}
    }
}

/// 从任意文本中 O(N) 线性提取显式 URL、`www.` 链接、带路径/端口裸 IPv4 与裸域名主机名（去重保序，全部小写）。
///
/// 显式 `http(s)://` 支持 Unicode/IDN 与全角点归一化（通过 WHATWG `url` 转 ASCII punycode）
/// 以及 IPv6 方括号主机（如 `https://[2001:db8::1]`）。
#[must_use]
pub fn extract_hosts_from_text(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let cleaned = strip_qq_mention_tags(raw);
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    let mut covered: Vec<(usize, usize)> = Vec::new();

    // 阶段 1：扫描全部显式 `http://` / `https://`（仅按 ASCII 字节前缀匹配，不依赖 `to_ascii_lowercase` 偏移等价假设）。
    let bytes = cleaned.as_bytes();
    let mut pos = 0usize;
    while pos + 7 <= bytes.len() {
        if starts_with_http_scheme(&bytes[pos..]) {
            let end = scan_url_end(&cleaned, pos);
            let candidate = trim_trailing_url_punct(&cleaned[pos..end]);
            if let Some(host) = parse_host_from_explicit_url(candidate)
                && seen.insert(host.clone())
            {
                hosts.push(host);
            }
            covered.push((pos, end));
            pos = end.max(pos + 7);
        } else {
            pos += 1;
        }
    }

    // 阶段 2 & 3：单调双指针 O(N) 跳过已覆盖区间，提取 `www.`、裸 IPv4(带路径/端口) 与裸域名。
    let mut idx = 0usize;
    let mut cov_idx = 0usize;
    while idx < bytes.len() {
        while cov_idx < covered.len() && covered[cov_idx].1 <= idx {
            cov_idx += 1;
        }
        if cov_idx < covered.len() && idx >= covered[cov_idx].0 {
            idx = covered[cov_idx].1;
            continue;
        }
        if !is_domain_char(bytes[idx]) {
            idx += 1;
            continue;
        }
        let seg_start = idx;
        while idx < bytes.len() && is_token_url_char(bytes[idx]) {
            idx += 1;
        }
        let seg_end = idx;
        if seg_start > 0 && bytes[seg_start - 1] == b'@' {
            continue;
        }
        let token = trim_trailing_url_punct(&cleaned[seg_start..seg_end]);
        if token.contains('@') {
            continue;
        }
        if let Some(host) = extract_bare_or_www_host(token)
            && seen.insert(host.clone())
        {
            hosts.push(host);
        }
    }

    hosts
}

/// 仅提取显式 `http(s)://` 与 `www.` 主机名（用于 PDF / 二进制字节扫描，避免内部符号误报）。
#[must_use]
pub fn extract_explicit_and_www_hosts(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let bytes = raw.as_bytes();
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();

    let mut pos = 0usize;
    while pos + 7 <= bytes.len() {
        if starts_with_http_scheme(&bytes[pos..]) {
            let end = scan_url_end(raw, pos);
            let candidate = trim_trailing_url_punct(&raw[pos..end]);
            if let Some(host) = parse_host_from_explicit_url(candidate)
                && seen.insert(host.clone())
            {
                hosts.push(host);
            }
            pos = end.max(pos + 7);
        } else {
            pos += 1;
        }
    }

    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        if bytes[pos..pos + 4].eq_ignore_ascii_case(b"www.") {
            let boundary_ok =
                pos == 0 || (!is_domain_char(bytes[pos - 1]) && bytes[pos - 1] != b'.');
            let end = scan_url_end(raw, pos);
            if boundary_ok {
                let candidate = trim_trailing_url_punct(&raw[pos..end]);
                if let Some(host) = extract_bare_or_www_host(candidate)
                    && seen.insert(host.clone())
                {
                    hosts.push(host);
                }
            }
            pos = end.max(pos + 4);
        } else {
            pos += 1;
        }
    }

    hosts
}

fn starts_with_http_scheme(slice: &[u8]) -> bool {
    (slice.len() >= 7 && slice[..7].eq_ignore_ascii_case(b"http://"))
        || (slice.len() >= 8 && slice[..8].eq_ignore_ascii_case(b"https://"))
}

fn strip_qq_mention_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('<') {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx..];
        let is_mention = tail.starts_with("<@") || tail.starts_with("<qqbot-at-");
        if is_mention && let Some(end) = tail.find('>') {
            out.push(' ');
            rest = &tail[end + 1..];
            continue;
        }
        out.push('<');
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

fn scan_url_end(s: &str, start: usize) -> usize {
    let mut end = start;
    let mut in_authority = true;
    let scheme_end = s[start..].find("://").map(|i| start + i + 3).unwrap_or(start);

    for (off, ch) in s[start..].char_indices() {
        let abs = start + off;
        if abs >= scheme_end && matches!(ch, '/' | '?' | '#') {
            in_authority = false;
        }
        if !is_allowed_url_char(ch, in_authority) {
            break;
        }
        end = abs + ch.len_utf8();
    }
    end
}

/// 允许 ASCII 合法 URL 字符，且在 authority 段放行 Unicode/IDN 字符与全角点（`．`/`。`）以防混淆绕过。
fn is_allowed_url_char(ch: char, in_authority: bool) -> bool {
    if ch.is_control() || ch.is_whitespace() {
        return false;
    }
    if ch.is_ascii() {
        return !matches!(ch, '<' | '>' | '"' | '\'' | '`' | '{' | '}' | '|' | '\\' | '^');
    }
    if in_authority {
        // 允许 IDN 字母/数字与全角点；遇到常见中文标点与括号立即截断。
        if matches!(ch, '\u{FF0E}' | '\u{3002}' | '\u{FF61}') {
            return true;
        }
        if is_cjk_or_fullwidth_punct(ch) {
            return false;
        }
        return ch.is_alphanumeric();
    }
    false
}

fn is_cjk_or_fullwidth_punct(ch: char) -> bool {
    matches!(
        ch,
        '，' | '。' | '；' | '：' | '！' | '？' | '、' | '“' | '”' | '‘' | '’' | '（' | '）'
            | '【' | '】' | '《' | '》' | '「' | '」' | '『' | '』' | '—' | '…'
    )
}

fn trim_trailing_url_punct(mut s: &str) -> &str {
    let open_cnt = s.bytes().filter(|&b| b == b'[').count();
    let mut close_cnt = if open_cnt > 0 {
        s.bytes().filter(|&b| b == b']').count()
    } else {
        0
    };
    while let Some(last) = s.chars().next_back() {
        // 保留成对 IPv6 字面量结尾的 `]`（如 `https://[2001:db8::1]`），O(N) 计数避免重复扫描。
        if last == ']' && open_cnt > 0 && close_cnt <= open_cnt {
            break;
        }
        let is_trail = matches!(
            last,
            '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '\'' | '"'
                | '，' | '。' | '；' | '：' | '！' | '？' | '、' | '”' | '’'
                | '）' | '】' | '》' | '\u{FF0E}' | '\u{FF61}'
        );
        if !is_trail {
            break;
        }
        if last == ']' && close_cnt > 0 {
            close_cnt -= 1;
        }
        s = &s[..s.len() - last.len_utf8()];
    }
    s
}

fn parse_host_from_explicit_url(raw: &str) -> Option<String> {
    let normalized = normalize_explicit_url_authority_dots(raw);
    let parsed = reqwest::Url::parse(&normalized).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let cleaned = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.parse::<IpAddr>().is_ok() || is_valid_domain_name(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn extract_bare_or_www_host(token: &str) -> Option<String> {
    if !token.contains('.') {
        return None;
    }
    let has_path_or_query = token.contains(['/', '?', '#']);
    let host_port = token.split(['/', '?', '#']).next().unwrap_or(token);
    let (host_raw, has_port) = match host_port.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (h, true)
        }
        Some(_) => return None,
        None => (host_port, false),
    };

    let host = host_raw.trim_matches('.').to_ascii_lowercase();

    // 裸 IPv4 带路径或端口（如 `1.2.3.4/ad`、`1.2.3.4:8080`）识别为陌生 IP 外链，
    // 无路径无端口的四段数字不误杀版本号。
    if (has_path_or_query || has_port) && host.parse::<Ipv4Addr>().is_ok() {
        return Some(host);
    }

    if !is_valid_domain_name(&host) {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let tld = *labels.last()?;

    if labels[0] == "www" && labels.len() >= 3 && tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Some(host);
    }

    if !KNOWN_TLDS.contains(&tld) {
        return None;
    }

    if labels.len() == 2
        && !has_path_or_query
        && !has_port
        && FILE_EXT_AMBIGUOUS_TLDS.contains(&tld)
    {
        return None;
    }

    Some(host)
}

const fn is_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

const fn is_token_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'-' | b'_' | b'/' | b':' | b'?' | b'&' | b'=' | b'#' | b'%' | b'~' | b'+'
                | b'@'
        )
}

fn append_unique(dst: &mut Vec<String>, src: Vec<String>) {
    for item in src {
        if !dst.iter().any(|x| x == &item) {
            dst.push(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_guard::storage::merge_effective_config;
    use qq_official_types::MsgElement;

    #[test]
    fn extracts_explicit_ipv6_idn_bare_ipv4_and_avoids_false_positives() {
        assert_eq!(
            extract_hosts_from_text("快看 https://B23.TV/abc123，太强了！"),
            vec!["b23.tv"]
        );
        assert_eq!(
            extract_hosts_from_text("IPv6 https://[2001:db8::1] 和 https://[2001:db8::2]:8443/ad"),
            vec!["2001:db8::1", "2001:db8::2"]
        );
        assert_eq!(
            extract_hosts_from_text("裸IP 1.2.3.4/ad 以及 5.6.7.8:8080 忽略纯数字 1.2.3.4 和 v0.2.3"),
            vec!["1.2.3.4", "5.6.7.8"]
        );
        assert_eq!(
            extract_hosts_from_text("IDN https://例子.测试/ad 与全角点 https://spam．evil。top/go"),
            vec!["xn--fsqu00a.xn--0zwm56d", "spam.evil.top"]
        );
        assert_eq!(
            extract_hosts_from_text("源码 foo.cc 但带路径广告 evil.cc/buy"),
            vec!["evil.cc"]
        );
        assert!(extract_hosts_from_text(
            "<@123456> 联系 admin@example.com 检查 v0.2.3 的 bot.toml main.rs app.apk foo.py foo.md foo.json foo.cc"
        )
        .is_empty());
    }

    #[test]
    fn per_card_isolation_prevents_prompt_and_mixed_card_bypass() {
        let cfg = merge_effective_config(&bot_core::ContentGuardConfig::default(), None, None);

        // 1. 小程序夹带白名单域名（prompt + fields）-> 仍必须拦截 BlockedCard！
        let miniapp_spoof = GroupMessageEvent {
            message_type: Some(3),
            content: "https://github.com/ok".to_owned(),
            ark_data: Some(ArkData {
                ark_type: Some("miniapp".to_owned()),
                prompt: Some("https://github.com/ok".to_owned()),
                fields: Some(serde_json::json!({ "url": "https://b23.tv/abc" })),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&miniapp_spoof, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::BlockedCard,
                ..
            })
        ));

        // 2. 分享卡仅在 prompt 伪造白名单域名、fields 无链接 -> 必须拦截 BlockedCard！
        let prompt_spoof = GroupMessageEvent {
            message_type: Some(3),
            ark_data: Some(ArkData {
                ark_type: Some("tuwen".to_owned()),
                prompt: Some("https://github.com/fake".to_owned()),
                fields: Some(serde_json::json!({ "title": "领福利加微" })),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&prompt_spoof, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::BlockedCard,
                ..
            })
        ));

        // 3. 混合卡片：第 1 张白名单 B站卡 + 第 2 张无链推广卡 -> 逐卡独立判定，必须拦截第 2 张！
        let mixed = GroupMessageEvent {
            msg_elements: vec![
                MsgElement {
                    message_type: Some(3),
                    ark_data: Some(ArkData {
                        ark_type: Some("video_share".to_owned()),
                        fields: Some(serde_json::json!({ "url": "https://b23.tv/BV123" })),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                MsgElement {
                    message_type: Some(3),
                    ark_data: Some(ArkData {
                        ark_type: Some("tuwen".to_owned()),
                        fields: Some(serde_json::json!({ "title": "无链接广告卡" })),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&mixed, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::BlockedCard,
                ..
            })
        ));

        // 4. 纯图片卡片带第三方图床 preview/icon 但无跳转外链 -> 放行；若带陌生 jump_url -> 拦截！
        let pic_ok = GroupMessageEvent {
            message_type: Some(3),
            ark_data: Some(ArkData {
                ark_type: Some("picture".to_owned()),
                fields: Some(serde_json::json!({
                    "preview": "https://p.qpic.cn/img.png",
                    "icon": "https://cdn.other.img/a.png"
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&pic_ok, &cfg),
            SyncInspectOutcome::Allow
        ));

        let pic_bad_jump = GroupMessageEvent {
            message_type: Some(3),
            ark_data: Some(ArkData {
                ark_type: Some("picture".to_owned()),
                fields: Some(serde_json::json!({
                    "preview": "https://p.qpic.cn/img.png",
                    "jump_url": "https://evil-ad.top/go"
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&pic_bad_jump, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::CardForeignLink,
                ..
            })
        ));

        // 5. 深嵌套 >16 层异常 JSON 卡片 -> 拒绝而非静默跳过
        let mut deep = serde_json::json!({ "url": "https://b23.tv/ok" });
        for _ in 0..20 {
            deep = serde_json::json!({ "nested": deep });
        }
        let deep_card = GroupMessageEvent {
            message_type: Some(3),
            ark_data: Some(ArkData {
                ark_type: Some("tuwen".to_owned()),
                fields: Some(deep),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&deep_card, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::BlockedCard,
                ..
            })
        ));
    }

    #[test]
    fn quoted_media_urls_are_not_treated_as_foreign_links() {
        let cfg = merge_effective_config(&bot_core::ContentGuardConfig::default(), None, None);

        // 引用/发送图片：平台 CDN 直链只出现在媒体元素里，正文没有外链 -> 必须放行。
        let quoted_image = GroupMessageEvent {
            content: "好看".to_owned(),
            msg_elements: vec![MsgElement {
                message_type: Some(1),
                content: Some(
                    "https://multimedia.nt.qq.com.cn/download?appid=1407&fileid=abc".to_owned(),
                ),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&quoted_image, &cfg),
            SyncInspectOutcome::Allow
        ));

        // 用户手打的外链仍然拦截。
        let typed_link = GroupMessageEvent {
            content: "看这个 https://evil-ad.top/go".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&typed_link, &cfg),
            SyncInspectOutcome::Violation(GuardViolation {
                kind: ViolationKind::ForeignLink,
                ..
            })
        ));

        // QQ 官方 CDN 域名本身在白名单里。
        let qq_cdn = GroupMessageEvent {
            content: "https://multimedia.nt.qq.com.cn/download?x=1".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            inspect_message_sync(&qq_cdn, &cfg),
            SyncInspectOutcome::Allow
        ));
    }
}
