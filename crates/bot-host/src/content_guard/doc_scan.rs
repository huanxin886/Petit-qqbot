//! 群文件文档附件安全沙箱下载与多格式外链扫描器。
//!
//! 安全与抗滥用防线（严格 `#![forbid(unsafe_code)]`）：
//! 1. 仅允许 `https://` 且端口锁定 `443`，显式 `.no_proxy()` 防止容器 `HTTPS_PROXY` 绕过 `resolve_to_addrs`；
//! 2. IPv4 阻断全部私网/回环/CGNAT/链路本地/保留段；IPv6 仅放行全球单播 `2000::/3` 且排除 Teredo/6to4/文档/基准段；
//! 3. 进程级全局并发信号量（上限 4）+ 单消息最多 4 附件 + 累计字节上限 + 整条消息总超时，防止慢附件拖垮分发器；
//! 4. OOXML ZIP 不完整/超限/加密一律返回错误（绝不静默返回空）；仅跳过 XML 命名空间声明属性，不全局放行任何域名；
//! 5. PDF 支持 `/URI (...)`（含八进制/反斜杠转义）、`/URI <...>`（hex/UTF-16BE）与 `/FlateDecode` 有界流解压扫描。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use qq_official_types::Attachment;
use tokio::sync::Semaphore;

use super::inspector::{extract_explicit_and_www_hosts, extract_hosts_from_text};

/// 进程级并发附件下载扫描许可上限（避免拖垮 64 槽事件分发器）。
const GLOBAL_DOC_SCAN_CONCURRENCY: usize = 4;
/// 获取全局扫描许可的等待上限。
const PERMIT_ACQUIRE_TIMEOUT_MS: u64 = 400;
/// 单条消息最多扫描的文档附件数。
pub const MAX_DOCS_PER_MESSAGE: usize = 4;
/// OOXML ZIP 最多遍历条目数上限。
const MAX_ZIP_ENTRIES: usize = 64;
/// 单个 `.xml` / `.rels` 条目或单个 PDF `/FlateDecode` 流解压上限（512 KiB）。
const MAX_ENTRY_UNCOMPRESSED: usize = 512 * 1024;
/// 单个文档累计解压上限（2 MiB）。
const MAX_TOTAL_UNCOMPRESSED: usize = 2 * 1024 * 1024;
/// 单个 PDF 最多尝试解压的 `/FlateDecode` 流数量。
const MAX_PDF_STREAMS: usize = 32;

/// 触发文档附件扫描的扩展名清单。
const DOC_EXTENSIONS: &[&str] = &[
    ".txt", ".md", ".html", ".htm", ".url", ".lnk", ".csv", ".json", ".xml", ".rtf", ".pdf",
    ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
];

static DOC_SCAN_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();

fn doc_scan_semaphore() -> &'static Semaphore {
    DOC_SCAN_SEMAPHORE.get_or_init(|| Semaphore::new(GLOBAL_DOC_SCAN_CONCURRENCY))
}

/// 文档下载/解析错误分类（供调用方按 `block_unscannable_docs` 决定放行或拦截）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocScanError {
    MissingUrl,
    UnsafeUrl(String),
    DownloadFailed(String),
    TooLarge,
    ConcurrencyLimited,
    Timeout,
    Unparseable(String),
}

impl DocScanError {
    #[must_use]
    pub const fn as_code(&self) -> &'static str {
        match self {
            Self::MissingUrl => "missing_url",
            Self::UnsafeUrl(_) => "unsafe_url",
            Self::DownloadFailed(_) => "download_failed",
            Self::TooLarge => "too_large",
            Self::ConcurrencyLimited => "concurrency_limited",
            Self::Timeout => "timeout",
            Self::Unparseable(_) => "unparseable",
        }
    }
}

impl std::fmt::Display for DocScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingUrl => write!(f, "attachment has no download url"),
            Self::UnsafeUrl(msg) => write!(f, "unsafe attachment url: {msg}"),
            Self::DownloadFailed(msg) => write!(f, "download failed: {msg}"),
            Self::TooLarge => write!(f, "attachment exceeds scan byte limit"),
            Self::ConcurrencyLimited => write!(f, "doc scan concurrency limit reached"),
            Self::Timeout => write!(f, "message doc scan budget timed out"),
            Self::Unparseable(msg) => write!(f, "document unparseable: {msg}"),
        }
    }
}

/// 单条消息文档扫描聚合结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageDocScanOutcome {
    /// 全部附件安全扫描完成且未发现非白名单外链。
    Clean,
    /// 命中非白名单外链（附触发主机名供审计）。
    ForeignHost(String),
    /// 未检出外链，但存在无法完整扫描的附件/超预算情况。
    Unscannable(DocScanError),
}

/// 判断附件是否属于需要检测外链的文档类型（不误扫普通图片/音视频附件）。
#[must_use]
pub fn is_document_attachment(att: &Attachment) -> bool {
    if let Some(ct) = att.content_type.as_deref() {
        let lower = ct.trim().to_ascii_lowercase();
        if lower.contains("file")
            || lower.starts_with("text/")
            || lower.contains("pdf")
            || lower.contains("word")
            || lower.contains("officedocument")
            || lower.contains("rtf")
        {
            return true;
        }
    }
    if let Some(name) = att.filename.as_deref() {
        let lower = name.trim().to_ascii_lowercase();
        if DOC_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
            return true;
        }
    }
    false
}

/// 判断 IP 是否属于禁止 SSRF 访问的地址段。
///
/// IPv6 采用白名单式严格过滤：仅放行全球单播 `2000::/3` 且排除 Teredo、Benchmarking、Documentation 与 6to4。
#[must_use]
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || o[0] == 0
        // 100.64.0.0/10 (Carrier-Grade NAT RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.88.99.0/24 (6to4 relay anycast)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || v4.is_documentation()
        // 198.18.0.0/15 (Benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (Reserved)
        || o[0] >= 240
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // 仅放行全球单播 2000::/3（自动拒绝 ::/128, ::1, ::ffff:0:0/96, 64:ff9b::/96,
    // 64:ff9b:1::/48, 100::/64, fc00::/7, fe80::/10, ff00::/8 等全部非公网特用段）。
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }
    // 2001::/32 (Teredo)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // 2001:2::/48 (Benchmarking)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return true;
    }
    // 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4)
    if segs[0] == 0x2002 {
        return true;
    }
    false
}

/// 在整条消息总超时、附件数上限、累计下载字节上限与全局并发信号量约束下扫描所有文档附件。
pub async fn scan_message_documents<F>(
    docs: &[&Attachment],
    max_file_bytes: usize,
    timeout_ms: u64,
    is_host_allowed: F,
) -> MessageDocScanOutcome
where
    F: Fn(&str) -> bool,
{
    let total_timeout = Duration::from_millis(timeout_ms.saturating_mul(2).clamp(1_000, 15_000));
    let deadline = Instant::now() + total_timeout;
    let mut remaining_bytes = max_file_bytes.saturating_mul(2).min(10 * 1024 * 1024);
    let mut first_unscannable: Option<DocScanError> = None;

    if docs.len() > MAX_DOCS_PER_MESSAGE {
        first_unscannable = Some(DocScanError::Unparseable(format!(
            "message contains {} docs exceeding limit {}",
            docs.len(),
            MAX_DOCS_PER_MESSAGE
        )));
    }

    let scan_future = async {
        for att in docs.iter().take(MAX_DOCS_PER_MESSAGE) {
            let Some(rem_time) = deadline.checked_duration_since(Instant::now()) else {
                first_unscannable.get_or_insert(DocScanError::Timeout);
                break;
            };
            if remaining_bytes == 0 {
                first_unscannable.get_or_insert(DocScanError::TooLarge);
                break;
            }
            let per_file_limit = max_file_bytes.min(remaining_bytes);
            let per_file_timeout_ms =
                u64::try_from(rem_time.as_millis()).unwrap_or(timeout_ms).min(timeout_ms);

            let max_u64 = u64::try_from(per_file_limit).unwrap_or(u64::MAX);
            if let Some(sz) = att.size
                && sz > max_u64
            {
                first_unscannable.get_or_insert(DocScanError::TooLarge);
                continue;
            }
            let Some(url) = att.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                first_unscannable.get_or_insert(DocScanError::MissingUrl);
                continue;
            };
            let data = match download_attachment_safely(url, per_file_limit, per_file_timeout_ms).await {
                Ok(bytes) => {
                    // 无论后续解析成功或失败，立刻扣减本消息累计下载字节预算。
                    remaining_bytes = remaining_bytes.saturating_sub(bytes.len());
                    bytes
                }
                Err(err) => {
                    first_unscannable.get_or_insert(err);
                    continue;
                }
            };
            let filename = att.filename.clone();
            let content_type = att.content_type.clone();
            let parsed = tokio::task::spawn_blocking(move || {
                scan_document_bytes(filename.as_deref(), content_type.as_deref(), &data)
            })
            .await;
            match parsed {
                Ok(Ok(hosts)) => {
                    if let Some(bad) = hosts.into_iter().find(|h| !is_host_allowed(h)) {
                        return MessageDocScanOutcome::ForeignHost(bad);
                    }
                }
                Ok(Err(err)) => {
                    first_unscannable.get_or_insert(err);
                }
                Err(_) => {
                    first_unscannable.get_or_insert(DocScanError::Unparseable(
                        "document scan task panicked or cancelled".to_owned(),
                    ));
                }
            }
        }
        match first_unscannable {
            Some(err) => MessageDocScanOutcome::Unscannable(err),
            None => MessageDocScanOutcome::Clean,
        }
    };

    match tokio::time::timeout(total_timeout, scan_future).await {
        Ok(outcome) => outcome,
        Err(_) => MessageDocScanOutcome::Unscannable(DocScanError::Timeout),
    }
}

/// 校验附件下载 URL 并通过禁用环境代理 + 锁定端口 443 + 锁定已校验 IP 的无重定向客户端限流下载。
pub async fn download_attachment_safely(
    raw_url: &str,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<Vec<u8>, DocScanError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(DocScanError::MissingUrl);
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| DocScanError::UnsafeUrl(format!("invalid url: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(DocScanError::UnsafeUrl(format!(
            "only https:// is permitted, got `{}`",
            parsed.scheme()
        )));
    }
    if parsed.port_or_known_default() != Some(443) {
        return Err(DocScanError::UnsafeUrl(format!(
            "only port 443 is permitted, got {:?}",
            parsed.port_or_known_default()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DocScanError::UnsafeUrl(
            "userinfo credentials in url are forbidden".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| DocScanError::UnsafeUrl("missing host".to_owned()))?
        .to_owned();
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>()
        && is_disallowed_ip(ip)
    {
        return Err(DocScanError::UnsafeUrl(format!(
            "disallowed literal IP `{ip}`"
        )));
    }

    let _permit = tokio::time::timeout(
        Duration::from_millis(PERMIT_ACQUIRE_TIMEOUT_MS),
        doc_scan_semaphore().acquire(),
    )
    .await
    .map_err(|_| DocScanError::ConcurrencyLimited)?
    .map_err(|_| DocScanError::ConcurrencyLimited)?;

    let timeout = Duration::from_millis(timeout_ms.clamp(200, 15_000));
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host_unbracketed, 443)))
            .await
            .map_err(|_| DocScanError::Timeout)?
            .map_err(|e| DocScanError::DownloadFailed(format!("DNS lookup failed: {e}")))?
            .collect();

    if resolved.is_empty() {
        return Err(DocScanError::UnsafeUrl(
            "DNS returned no addresses".to_owned(),
        ));
    }
    for addr in &resolved {
        if is_disallowed_ip(addr.ip()) {
            return Err(DocScanError::UnsafeUrl(format!(
                "resolved to disallowed IP `{}`",
                addr.ip()
            )));
        }
    }

    // 显式 `.no_proxy()` 防止容器 `HTTPS_PROXY` 绕过 `resolve_to_addrs`；同时禁用重定向杜绝 302 SSRF。
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .resolve_to_addrs(host_unbracketed, &resolved)
        .build()
        .map_err(|e| DocScanError::DownloadFailed(format!("client build failed: {e}")))?;

    let mut resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| DocScanError::DownloadFailed(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(DocScanError::DownloadFailed(format!(
            "unexpected HTTP status {}",
            resp.status()
        )));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if let Some(len) = resp.content_length()
        && len > max_u64
    {
        return Err(DocScanError::TooLarge);
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DocScanError::DownloadFailed(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DocScanError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// 下载并扫描单个文档附件，返回 `(实际读取字节数, 提取的主机名列表)`。
pub async fn fetch_and_scan_attachment(
    att: &Attachment,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<(usize, Vec<String>), DocScanError> {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if let Some(sz) = att.size
        && sz > max_u64
    {
        return Err(DocScanError::TooLarge);
    }
    let Some(url) = att.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(DocScanError::MissingUrl);
    };
    let data = download_attachment_safely(url, max_bytes, timeout_ms).await?;
    let bytes_read = data.len();
    let filename = att.filename.clone();
    let content_type = att.content_type.clone();
    let hosts = tokio::task::spawn_blocking(move || {
        scan_document_bytes(filename.as_deref(), content_type.as_deref(), &data)
    })
    .await
    .map_err(|_| DocScanError::Unparseable("document scan task failed".to_owned()))??;
    Ok((bytes_read, hosts))
}

/// 按魔数与扩展名扫描文档字节并提取全部外链主机名。
pub fn scan_document_bytes(
    filename: Option<&str>,
    content_type: Option<&str>,
    data: &[u8],
) -> Result<Vec<String>, DocScanError> {
    let ext = filename
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.trim().to_ascii_lowercase());
    let ct = content_type.unwrap_or("").to_ascii_lowercase();

    // 1. OOXML (.docx / .xlsx / .pptx) 或 ZIP 魔数 `PK\x03\x04`
    if data.starts_with(b"PK\x03\x04")
        || matches!(ext.as_deref(), Some("docx" | "xlsx" | "pptx"))
        || ct.contains("officedocument")
    {
        if !data.starts_with(b"PK\x03\x04") {
            return Err(DocScanError::Unparseable(
                "OOXML file missing PK ZIP header".to_owned(),
            ));
        }
        let xml_texts = extract_ooxml_xml_texts(data)?;
        let mut hosts = Vec::new();
        for xml in xml_texts {
            // 仅剥离 XML 命名空间声明属性与关系 Type 声明，绝不按主机名全局豁免任何真实 External Target。
            let stripped = strip_xml_namespace_declarations(&xml);
            let decoded = decode_xml_entities(&stripped);
            for h in extract_hosts_from_text(&decoded) {
                if !hosts.iter().any(|x| x == &h) {
                    hosts.push(h);
                }
            }
        }
        return Ok(hosts);
    }

    // 2. PDF 魔数 `%PDF-` 或 `.pdf`
    if data.starts_with(b"%PDF-") || ext.as_deref() == Some("pdf") || ct.contains("pdf") {
        if !data.starts_with(b"%PDF-") {
            return Err(DocScanError::Unparseable("invalid PDF header".to_owned()));
        }
        return scan_pdf_hosts(data);
    }

    // 3. 老式二进制 Office (.doc / .xls / .ppt)
    if matches!(ext.as_deref(), Some("doc" | "xls" | "ppt")) {
        let mut hosts = extract_explicit_and_www_hosts(&String::from_utf8_lossy(data));
        let utf16_ascii = extract_utf16le_ascii_runs(data);
        for h in extract_explicit_and_www_hosts(&utf16_ascii) {
            if !hosts.iter().any(|x| x == &h) {
                hosts.push(h);
            }
        }
        return Ok(hosts);
    }

    // 4. 文本类文档（兼容 UTF-16 BOM / UTF-8 BOM）
    let text = decode_text_with_bom(data);
    Ok(extract_hosts_from_text(&text))
}

// ============================================================================
// PDF 扫描：支持 `/URI (...)`、`/URI <...>` 与 `/FlateDecode` 有界流解压
// ============================================================================

fn scan_pdf_hosts(data: &[u8]) -> Result<Vec<String>, DocScanError> {
    let mut hosts = Vec::new();
    let raw_latin1 = bytes_to_latin1(data);
    scan_pdf_text_segment(&raw_latin1, &mut hosts);

    // 扫描压缩 `/FlateDecode` 流（Office/Chrome 导出的 PDF 常将页内容与链接对象压缩存储）。
    let mut total_uncompressed = 0usize;
    let mut streams_checked = 0usize;
    let mut had_incomplete_flate = false;
    let mut pos = 0usize;
    while pos + 6 < data.len() {
        let Some(rel) = find_bytes(&data[pos..], b"stream") else {
            break;
        };
        let stream_kw = pos + rel;
        let dict_start = stream_kw.saturating_sub(512);
        let dict_slice = &data[dict_start..stream_kw];
        let mut content_start = stream_kw + 6;
        if data.get(content_start) == Some(&b'\r') && data.get(content_start + 1) == Some(&b'\n') {
            content_start += 2;
        } else if data.get(content_start) == Some(&b'\n') {
            content_start += 1;
        } else {
            pos = stream_kw + 6;
            continue;
        }

        let Some(end_rel) = find_bytes(&data[content_start..], b"endstream") else {
            break;
        };
        let mut content_end = content_start + end_rel;
        while content_end > content_start
            && matches!(data[content_end - 1], b'\r' | b'\n')
        {
            content_end -= 1;
        }

        let is_flate = find_bytes(dict_slice, b"/FlateDecode").is_some()
            || find_bytes(dict_slice, b"/Fl").is_some();
        if is_flate && content_end > content_start {
            streams_checked += 1;
            if streams_checked > MAX_PDF_STREAMS {
                had_incomplete_flate = true;
                break;
            }
            let compressed = &data[content_start..content_end];
            match decompress_pdf_flate(compressed) {
                Ok(decompressed) => {
                    total_uncompressed = total_uncompressed.saturating_add(decompressed.len());
                    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED {
                        return Err(DocScanError::TooLarge);
                    }
                    let seg = bytes_to_latin1(&decompressed);
                    scan_pdf_text_segment(&seg, &mut hosts);
                }
                Err(_) => {
                    had_incomplete_flate = true;
                }
            }
        }
        pos = content_start + end_rel + 9;
    }

    if hosts.is_empty() && had_incomplete_flate {
        return Err(DocScanError::Unparseable(
            "PDF compressed stream exceeded limit or failed to inflate".to_owned(),
        ));
    }

    Ok(hosts)
}

fn decompress_pdf_flate(compressed: &[u8]) -> Result<Vec<u8>, DocScanError> {
    if let Ok(v) =
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, MAX_ENTRY_UNCOMPRESSED)
    {
        return Ok(v);
    }
    miniz_oxide::inflate::decompress_to_vec_with_limit(compressed, MAX_ENTRY_UNCOMPRESSED)
        .map_err(|_| DocScanError::Unparseable("PDF FlateDecode stream inflate failed".to_owned()))
}

fn scan_pdf_text_segment(text: &str, hosts: &mut Vec<String>) {
    for h in extract_explicit_and_www_hosts(text) {
        if !hosts.iter().any(|x| x == &h) {
            hosts.push(h);
        }
    }

    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("/URI") {
        let mut i = pos + rel + 4;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let (uri, next_i) = parse_pdf_literal_string(bytes, i);
            for h in extract_hosts_from_text(&uri) {
                if !hosts.iter().any(|x| x == &h) {
                    hosts.push(h);
                }
            }
            pos = next_i.max(pos + rel + 4);
            continue;
        }
        if i < bytes.len() && bytes[i] == b'<' && bytes.get(i + 1) != Some(&b'<') {
            let (uri, next_i) = parse_pdf_hex_string(bytes, i);
            for h in extract_hosts_from_text(&uri) {
                if !hosts.iter().any(|x| x == &h) {
                    hosts.push(h);
                }
            }
            pos = next_i.max(pos + rel + 4);
            continue;
        }
        pos = i.max(pos + rel + 4);
    }
}

fn parse_pdf_literal_string(bytes: &[u8], open_idx: usize) -> (String, usize) {
    let mut i = open_idx + 1;
    let mut raw_out: Vec<u8> = Vec::new();
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 && raw_out.len() < 4096 {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'n' => {
                    raw_out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    raw_out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    raw_out.push(b'\t');
                    i += 2;
                }
                b'b' => {
                    raw_out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    raw_out.push(0x0c);
                    i += 2;
                }
                b'\r' => {
                    i += if bytes.get(i + 2) == Some(&b'\n') { 3 } else { 2 };
                }
                b'\n' => {
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut val: u16 = 0;
                    let mut k = 0;
                    while k < 3 && i + 1 + k < bytes.len() {
                        let d = bytes[i + 1 + k];
                        if (b'0'..=b'7').contains(&d) {
                            val = (val * 8) + u16::from(d - b'0');
                            k += 1;
                        } else {
                            break;
                        }
                    }
                    raw_out.push((val & 0xff) as u8);
                    i += 1 + k;
                }
                other => {
                    raw_out.push(other);
                    i += 2;
                }
            }
            continue;
        }
        if b == b'(' {
            depth += 1;
            raw_out.push(b);
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                i += 1;
                break;
            }
            raw_out.push(b);
        } else {
            raw_out.push(b);
        }
        i += 1;
    }
    (decode_text_with_bom(&raw_out), i)
}

fn parse_pdf_hex_string(bytes: &[u8], open_idx: usize) -> (String, usize) {
    let mut i = open_idx + 1;
    let mut hex_nibbles: Vec<u8> = Vec::new();
    while i < bytes.len() && hex_nibbles.len() < 8192 {
        let b = bytes[i];
        i += 1;
        if b == b'>' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        if let Some(n) = hex_val(b) {
            hex_nibbles.push(n);
        }
    }
    let mut decoded = Vec::with_capacity(hex_nibbles.len().div_ceil(2));
    let mut j = 0;
    while j < hex_nibbles.len() {
        let hi = hex_nibbles[j];
        let lo = if j + 1 < hex_nibbles.len() {
            hex_nibbles[j + 1]
        } else {
            0
        };
        decoded.push((hi << 4) | lo);
        j += 2;
    }
    (decode_text_with_bom(&decoded), i)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn bytes_to_latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_text_with_bom(raw: &[u8]) -> String {
    if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn extract_utf16le_ascii_runs(data: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            out.push(lo as char);
        } else {
            out.push(' ');
        }
        i += 2;
    }
    out
}

// ============================================================================
// XML 声明精准剥离与实体解码（不按主机名全局豁免任何真实链接）
// ============================================================================

/// 精准移除 XML 中的 `xmlns`、`xmlns:*`、`xsi:schemaLocation` 以及
/// `<Relationship ... Type="http(s)://schemas..."` 的声明属性值，保留所有真实 `Target` 与正文内容。
fn strip_xml_namespace_declarations(xml: &str) -> String {
    let bytes = xml.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // 识别属性名边界（前导空白或 `<`）
        let at_attr_start = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'<';
        if at_attr_start && let Some(skip_end) = try_skip_xml_ns_attr(xml, i) {
            out.push(' ');
            i = skip_end;
            continue;
        }
        let ch = xml[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn try_skip_xml_ns_attr(xml: &str, start: usize) -> Option<usize> {
    let tail = &xml[start..];
    let bytes = tail.as_bytes();

    // 读取属性名 `[A-Za-z0-9_:-]+`
    let mut name_end = 0;
    while name_end < bytes.len()
        && (bytes[name_end].is_ascii_alphanumeric()
            || matches!(bytes[name_end], b':' | b'_' | b'-' | b'.'))
    {
        name_end += 1;
    }
    if name_end == 0 {
        return None;
    }
    let attr_name = &tail[..name_end];
    let lower_name = attr_name.to_ascii_lowercase();

    let is_ns_attr = lower_name == "xmlns"
        || lower_name.starts_with("xmlns:")
        || lower_name == "xsi:schemalocation"
        || lower_name == "schemalocation";
    let is_rel_type = lower_name == "type";
    if !is_ns_attr && !is_rel_type {
        return None;
    }

    let mut pos = name_end;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'=') {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let quote = *bytes.get(pos)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let val_start = pos + 1;
    let rel_end = tail[val_start..].find(quote as char)?;
    let val_str = &tail[val_start..val_start + rel_end];

    if is_rel_type {
        let vlow = val_str.trim().to_ascii_lowercase();
        if !(vlow.starts_with("http://schemas.") || vlow.starts_with("https://schemas.")) {
            return None;
        }
    }

    Some(start + val_start + rel_end + 1)
}

/// 解码 XML 命名与数字字符实体（`&amp;`、`&quot;`、`&apos;`、`&lt;`、`&gt;`、`&#DEC;`、`&#xHEX;`）。
fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        // 仅在最多 13 字节窗口内查找 `;`，保证严格 O(N) 线性时间（防 `&` 重复串触发二次复杂度）。
        if let Some(semi) = after
            .as_bytes()
            .iter()
            .take(13)
            .position(|&b| b == b';')
            .filter(|&n| n > 0)
        {
            let entity = &after[..semi];
            let decoded_char = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                s if s.starts_with("#x") || s.starts_with("#X") => {
                    u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32)
                }
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded_char {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

// ============================================================================
// OOXML ZIP 严格完整性解析（不完整/超限一律返回 Err，绝不静默返回空）
// ============================================================================

fn extract_ooxml_xml_texts(data: &[u8]) -> Result<Vec<String>, DocScanError> {
    if let Some(entries) = parse_zip_via_central_directory(data)? {
        return decompress_xml_entries(data, &entries);
    }
    let entries = parse_zip_via_local_headers(data)?;
    decompress_xml_entries(data, &entries)
}

#[derive(Debug)]
struct ZipEntrySlice {
    name: String,
    method: u16,
    data_offset: usize,
    compressed_size: usize,
}

fn parse_zip_via_central_directory(data: &[u8]) -> Result<Option<Vec<ZipEntrySlice>>, DocScanError> {
    if data.len() < 22 {
        return Ok(None);
    }
    let min_start = data.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
        if i == min_start {
            break;
        }
        i -= 1;
    }
    let Some(eocd) = eocd_pos else {
        return Ok(None);
    };
    let total_entries_raw = read_u16_le(data, eocd + 10);
    let cd_size_raw = read_u32_le(data, eocd + 12);
    let cd_offset_raw = read_u32_le(data, eocd + 16);
    if total_entries_raw == u16::MAX || cd_size_raw == u32::MAX || cd_offset_raw == u32::MAX {
        return Err(DocScanError::Unparseable(
            "ZIP64 archive cannot be completely scanned".to_owned(),
        ));
    }
    let total_entries = total_entries_raw as usize;
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(DocScanError::Unparseable(format!(
            "ZIP entry count {total_entries} exceeds max {MAX_ZIP_ENTRIES}"
        )));
    }
    let cd_size = cd_size_raw as usize;
    let cd_offset = cd_offset_raw as usize;
    if cd_offset.saturating_add(cd_size) > eocd {
        return Err(DocScanError::Unparseable(
            "ZIP central directory out of bounds".to_owned(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;
    while pos < cd_end && entries.len() < total_entries {
        if pos + 46 > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(DocScanError::Unparseable(
                "ZIP central directory entry malformed or truncated".to_owned(),
            ));
        }
        let flags = read_u16_le(data, pos + 8);
        if (flags & 0x0001) != 0 {
            return Err(DocScanError::Unparseable(
                "encrypted ZIP entry cannot be scanned".to_owned(),
            ));
        }
        let method = read_u16_le(data, pos + 10);
        let comp_size_raw = read_u32_le(data, pos + 20);
        let local_off_raw = read_u32_le(data, pos + 42);
        if comp_size_raw == u32::MAX || local_off_raw == u32::MAX {
            return Err(DocScanError::Unparseable(
                "ZIP64 entry unsupported".to_owned(),
            ));
        }
        let comp_size = comp_size_raw as usize;
        let name_len = read_u16_le(data, pos + 28) as usize;
        let extra_len = read_u16_le(data, pos + 30) as usize;
        let comment_len = read_u16_le(data, pos + 32) as usize;
        let local_off = local_off_raw as usize;

        let name_start = pos + 46;
        let name_end = name_start.saturating_add(name_len);
        let next_pos = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next_pos > cd_end {
            return Err(DocScanError::Unparseable(
                "ZIP central directory entry truncated".to_owned(),
            ));
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();

        if local_off.saturating_add(30) > data.len()
            || &data[local_off..local_off + 4] != b"PK\x03\x04"
        {
            return Err(DocScanError::Unparseable(
                "ZIP local header invalid".to_owned(),
            ));
        }
        let lh_name_len = read_u16_le(data, local_off + 26) as usize;
        let lh_extra_len = read_u16_le(data, local_off + 28) as usize;
        let data_offset = local_off
            .saturating_add(30)
            .saturating_add(lh_name_len)
            .saturating_add(lh_extra_len);
        if data_offset.saturating_add(comp_size) > data.len() {
            return Err(DocScanError::Unparseable(
                "ZIP entry payload out of bounds".to_owned(),
            ));
        }

        entries.push(ZipEntrySlice {
            name,
            method,
            data_offset,
            compressed_size: comp_size,
        });
        pos = next_pos;
    }

    if entries.len() != total_entries || pos != cd_end {
        return Err(DocScanError::Unparseable(
            "ZIP central directory entry count mismatch".to_owned(),
        ));
    }
    Ok(Some(entries))
}

fn parse_zip_via_local_headers(data: &[u8]) -> Result<Vec<ZipEntrySlice>, DocScanError> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 30 <= data.len() {
        if &data[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        if entries.len() >= MAX_ZIP_ENTRIES {
            return Err(DocScanError::Unparseable(format!(
                "ZIP local entries exceed max {MAX_ZIP_ENTRIES}"
            )));
        }
        let flags = read_u16_le(data, pos + 6);
        if (flags & 0x0001) != 0 {
            return Err(DocScanError::Unparseable(
                "encrypted ZIP entry cannot be scanned".to_owned(),
            ));
        }
        let method = read_u16_le(data, pos + 8);
        let comp_size = read_u32_le(data, pos + 18) as usize;
        if (flags & 0x0008) != 0 && comp_size == 0 {
            return Err(DocScanError::Unparseable(
                "streaming ZIP missing central directory".to_owned(),
            ));
        }
        let name_len = read_u16_le(data, pos + 26) as usize;
        let extra_len = read_u16_le(data, pos + 28) as usize;
        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        let data_offset = name_end.saturating_add(extra_len);
        let data_end = data_offset.saturating_add(comp_size);
        if data_end > data.len() {
            return Err(DocScanError::Unparseable(
                "ZIP local entry truncated".to_owned(),
            ));
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        entries.push(ZipEntrySlice {
            name,
            method,
            data_offset,
            compressed_size: comp_size,
        });
        pos = data_end;
    }
    if entries.is_empty() {
        return Err(DocScanError::Unparseable(
            "no valid ZIP entries found".to_owned(),
        ));
    }
    Ok(entries)
}

fn decompress_xml_entries(
    data: &[u8],
    entries: &[ZipEntrySlice],
) -> Result<Vec<String>, DocScanError> {
    let mut texts = Vec::new();
    let mut total_uncompressed = 0usize;

    for entry in entries {
        let lower = entry.name.to_ascii_lowercase();
        if !(lower.ends_with(".xml") || lower.ends_with(".rels")) {
            continue;
        }
        let slice = &data[entry.data_offset..entry.data_offset + entry.compressed_size];
        let raw_bytes = match entry.method {
            0 => {
                if slice.len() > MAX_ENTRY_UNCOMPRESSED {
                    return Err(DocScanError::TooLarge);
                }
                slice.to_vec()
            }
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(slice, MAX_ENTRY_UNCOMPRESSED)
                .map_err(|_| DocScanError::TooLarge)?,
            other => {
                return Err(DocScanError::Unparseable(format!(
                    "unsupported ZIP compression method {other}"
                )));
            }
        };

        total_uncompressed = total_uncompressed.saturating_add(raw_bytes.len());
        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED {
            return Err(DocScanError::TooLarge);
        }
        texts.push(decode_text_with_bom(&raw_bytes));
    }
    Ok(texts)
}

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, content, deflate) in entries {
            let local_offset = out.len() as u32;
            let (method, payload): (u16, Vec<u8>) = if deflate {
                (8, miniz_oxide::deflate::compress_to_vec(content, 6))
            } else {
                (0, content.to_vec())
            };
            let name_bytes = name.as_bytes();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(content.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(content.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn scans_ooxml_entities_exact_ns_stripping_and_rejects_oversized_entry_count() {
        // 1. 真实 Word 命名空间被精准跳过，但 Target 指向 www.w3.org 或实体编码的外链仍 100% 检出！
        let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://www.w3.org/phish" TargetMode="External"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://&#x65;vil-entity.top/go" TargetMode="External"/>
</Relationships>"#;
        let docx = build_minimal_zip(&[("word/_rels/document.xml.rels", rels_xml, true)]);
        let found = scan_document_bytes(Some("a.docx"), None, &docx).unwrap();
        assert!(found.iter().any(|h| h == "www.w3.org"));
        assert!(found.iter().any(|h| h == "evil-entity.top"));
        assert!(!found.iter().any(|h| h == "schemas.openxmlformats.org"));

        // 2. 纯净带标准 Word XML 命名空间与关系声明（无外部链接）-> 零误报
        let clean_rels = br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"#;
        let clean_doc = br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>Log v0.2.3</w:p></w:body></w:document>"#;
        let docx_clean = build_minimal_zip(&[
            ("word/_rels/document.xml.rels", clean_rels, true),
            ("word/document.xml", clean_doc, true),
        ]);
        assert!(
            scan_document_bytes(Some("clean.docx"), None, &docx_clean)
                .unwrap()
                .is_empty()
        );

        // 3. 超过 MAX_ZIP_ENTRIES (64) 的 ZIP 必须报错而非静默放过
        let names: Vec<String> = (0..70).map(|i| format!("entry_{i}.xml")).collect();
        let pairs: Vec<(&str, &[u8], bool)> = names
            .iter()
            .map(|n| (n.as_str(), b"<a/>".as_slice(), false))
            .collect();
        let huge_zip = build_minimal_zip(&pairs);
        assert!(matches!(
            scan_document_bytes(Some("many.docx"), None, &huge_zip),
            Err(DocScanError::Unparseable(_))
        ));
    }

    #[test]
    fn scans_pdf_hex_uri_octal_escape_and_flate_compressed_streams() {
        // 1. 十六进制 `/URI <...>`（`https://hex-ad.xyz/go`）与八进制转义 `/URI (https://\157ct-ad.top)`
        let hex_url = hex::encode("https://hex-ad.xyz/go");
        let pdf_raw = format!(
            "%PDF-1.5\n1 0 obj << /S /URI /URI <{hex_url}> >> endobj\n\
             2 0 obj << /S /URI /URI (https://\\157ct-ad.top/a) >> endobj\n%%EOF"
        );
        let hosts = scan_document_bytes(Some("p.pdf"), None, pdf_raw.as_bytes()).unwrap();
        assert!(hosts.iter().any(|h| h == "hex-ad.xyz"));
        assert!(hosts.iter().any(|h| h == "oct-ad.top"));

        // 2. `/FlateDecode` 压缩流内的外链检出
        let inner = b"<< /S /URI /URI (https://flate-hidden.vip/claim) >>";
        let z = miniz_oxide::deflate::compress_to_vec_zlib(inner, 6);
        let mut pdf_flate = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length 99 >>\nstream\n".to_vec();
        pdf_flate.extend_from_slice(&z);
        pdf_flate.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let hosts2 = scan_document_bytes(Some("compressed.pdf"), None, &pdf_flate).unwrap();
        assert!(hosts2.iter().any(|h| h == "flate-hidden.vip"));
    }

    #[test]
    fn ssrf_guard_blocks_all_non_global_ipv6_and_special_ranges() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "192.88.99.1",
            "0.0.0.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::1.2.3.4",
            "64:ff9b:1::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:c0a8:0101::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_disallowed_ip(ip), "{blocked} must be blocked");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "140.82.121.4", "2606:4700:4700::1111", "240e::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_disallowed_ip(ip), "{allowed} should be allowed");
        }
    }

    #[tokio::test]
    async fn download_rejects_http_non_443_port_and_loopback() {
        assert!(matches!(
            download_attachment_safely("http://example.com/a.txt", 1024, 1000).await,
            Err(DocScanError::UnsafeUrl(_))
        ));
        assert!(matches!(
            download_attachment_safely("https://example.com:8443/a.txt", 1024, 1000).await,
            Err(DocScanError::UnsafeUrl(_))
        ));
        assert!(matches!(
            download_attachment_safely("https://127.0.0.1/a.txt", 1024, 1000).await,
            Err(DocScanError::UnsafeUrl(_))
        ));
    }
}
