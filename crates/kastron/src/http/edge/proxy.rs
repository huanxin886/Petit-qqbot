use std::net::{IpAddr, Ipv6Addr};

use http::{HeaderMap, HeaderName};

use crate::core::spec::TrustedProxyConfig;
use crate::core::types::{ClientIp, ClientPeerAddr, ForwardedHost, ForwardedProto};
use crate::http::edge::validation::{trim_http_ows, validate_and_canonicalize_authority};

const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// 经 Edge 可信代理策略校验提取出的请求代理上下文。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxyContext {
    pub client_ip: Option<ClientIp>,
    pub forwarded_host: Option<ForwardedHost>,
    pub forwarded_proto: Option<ForwardedProto>,
}

/// 将双栈套接字或代理头中的 IPv4-mapped IPv6（`::ffff:a.b.c.d`）统一折叠为标准 IPv4。
///
/// 避免同一客户端因双栈 accept 地址或不同代理序列化格式而生成两个不同的 IP 字符串，
/// 导致下游限流桶与 IP 封禁键发生分裂。
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
    }
}

/// 在 Edge 剥离转发头之前，基于内核对端地址与 [`TrustedProxyConfig`] 提取可信代理上下文。
///
/// 安全不变量：
/// 1. 未配置 `trusted_cidrs`、缺少 `peer` 或 `peer` 不在可信 CIDR 内时，绝不信任任何转发头，
///    仅在 `peer` 存在时回退注入归一化后的 `ClientIp(normalize_ip(peer.ip()))`。
/// 2. 单值候选头若出现同名多头冲突，立即 fail-closed 回退 `peer_ip`，绝不顺延至后续候选头。
/// 3. `X-Forwarded-For` 按原始字节从右向左跳过命中 `trusted_cidrs` 的代理跳，遇到首个非可信合法 IP
///    即停止并返回；若右端遇到非法字节或非法条目则信任链断裂并中止解析，防止左侧客户端伪造。
pub fn extract_trusted_proxy_context(
    headers: &HeaderMap,
    peer: Option<ClientPeerAddr>,
    cfg: &TrustedProxyConfig,
) -> TrustedProxyContext {
    let Some(peer_addr) = peer else {
        return TrustedProxyContext::default();
    };
    let peer_ip = normalize_ip(peer_addr.ip());
    if cfg.is_empty() || !cfg.is_trusted(peer_ip) {
        return TrustedProxyContext {
            client_ip: Some(ClientIp(peer_ip)),
            forwarded_host: None,
            forwarded_proto: None,
        };
    }

    let resolved_ip = resolve_client_ip_from_headers(headers, cfg).unwrap_or(peer_ip);
    let forwarded_host = if cfg.trust_forwarded_host {
        extract_forwarded_host(headers)
    } else {
        None
    };
    let forwarded_proto = if cfg.trust_forwarded_proto {
        extract_forwarded_proto(headers)
    } else {
        None
    };

    TrustedProxyContext {
        client_ip: Some(ClientIp(resolved_ip)),
        forwarded_host,
        forwarded_proto,
    }
}

enum SingleHeaderLookup {
    Found(IpAddr),
    Skip,
    AmbiguousMultiple,
}

fn resolve_client_ip_from_headers(headers: &HeaderMap, cfg: &TrustedProxyConfig) -> Option<IpAddr> {
    for raw_name in &cfg.prefer_headers {
        let lower = raw_name.trim().to_ascii_lowercase();
        let Ok(header_name) = HeaderName::from_bytes(lower.as_bytes()) else {
            continue;
        };
        if header_name.as_str() == "x-forwarded-for" {
            if let Some(ip) = extract_ip_from_xff(headers, &header_name, cfg) {
                return Some(ip);
            }
        } else {
            match extract_ip_from_single_header(headers, &header_name) {
                SingleHeaderLookup::Found(ip) => return Some(ip),
                SingleHeaderLookup::Skip => {}
                // 单值头同名多头属于走私或链路歧义，直接中止解析回退 peer_ip，禁止顺延降级。
                SingleHeaderLookup::AmbiguousMultiple => return None,
            }
        }
    }
    None
}

fn extract_ip_from_single_header(headers: &HeaderMap, name: &HeaderName) -> SingleHeaderLookup {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return SingleHeaderLookup::Skip;
    };
    // 同名多头可能源于客户端与反代各自写入同名头，不能任选其一，也不能顺延尝试低优先级头。
    if iter.next().is_some() {
        return SingleHeaderLookup::AmbiguousMultiple;
    }
    match first.to_str().ok().and_then(parse_ip_token) {
        Some(ip) => SingleHeaderLookup::Found(ip),
        None => SingleHeaderLookup::Skip,
    }
}

fn extract_ip_from_xff(
    headers: &HeaderMap,
    name: &HeaderName,
    cfg: &TrustedProxyConfig,
) -> Option<IpAddr> {
    // 直接按原始字节从右向左逐跳解析：可信反代追加的跳段位于右侧，
    // 即使客户端在左侧注入非 UTF-8 垃圾字节，也不会提前污染右侧合法跳的提取。
    for val in headers.get_all(name).iter().rev() {
        for raw_seg in val.as_bytes().rsplit(|&b| b == b',') {
            // 信任链从最近的可信代理向左逐跳验证；一旦在右侧遇到非 UTF-8 或非法 IP，
            // 说明信任链断裂，必须立刻中止返回 None（由调用方回退 peer_ip），不得越过损坏段。
            let raw_hop = std::str::from_utf8(raw_seg).ok()?;
            let ip = parse_ip_token(raw_hop)?;
            if cfg.is_trusted(ip) {
                continue;
            }
            return Some(ip);
        }
    }
    None
}

fn parse_ip_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<Ipv6Addr>()
            .ok()
            .map(|v6| normalize_ip(IpAddr::V6(v6)));
    }
    trimmed.parse::<IpAddr>().ok().map(normalize_ip)
}

fn extract_forwarded_host(headers: &HeaderMap) -> Option<ForwardedHost> {
    let mut iter = headers.get_all(&X_FORWARDED_HOST).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let trimmed = trim_http_ows(first.as_bytes());
    // 逗号在 RFC 3986 中属于 sub-delim，但 `X-Forwarded-Host` 含逗号代表多跳拼接走私，必须显式拒收。
    if trimmed.is_empty() || trimmed.contains(&b',') {
        return None;
    }
    let canonical = validate_and_canonicalize_authority(trimmed).ok()?;
    Some(ForwardedHost(canonical))
}

fn extract_forwarded_proto(headers: &HeaderMap) -> Option<ForwardedProto> {
    let mut iter = headers.get_all(&X_FORWARDED_PROTO).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let trimmed = trim_http_ows(first.as_bytes());
    if trimmed.eq_ignore_ascii_case(b"http") {
        Some(ForwardedProto::Http)
    } else if trimmed.eq_ignore_ascii_case(b"https") {
        Some(ForwardedProto::Https)
    } else {
        None
    }
}
