use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// 命中可信代理时默认的客户端真实 IP 请求头解析优先级。
///
/// 默认仅信任标准多跳链式的 `x-forwarded-for`，不默认采信 `cf-connecting-ip`、
/// `true-client-ip`、`x-real-ip` 等特定 CDN / 反代单值头：在普通反向代理拓扑下，
/// 代理通常不会剥离或覆写这些专有头，默认采信会导致客户端直接注入伪造 IP。
/// 若前置确为 Cloudflare / Akamai 等受管边缘，应由业务通过 `prefer_headers` 显式声明。
pub const DEFAULT_PROXY_IP_HEADERS: &[&str] = &["x-forwarded-for"];

/// 轻量级 IPv4 / IPv6 CIDR 网段匹配器（零第三方依赖）。
///
/// 构造时自动清零主机位，避免同一网段不同主机位表示导致比较歧义；
/// 匹配时自动兼容双栈套接字产生的 IPv4-mapped IPv6 地址（`::ffff:a.b.c.d`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// 从 IP 地址与前缀长度构造 CIDR，非法前缀长度（IPv4 > 32 或 IPv6 > 128）返回错误。
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, String> {
        match addr {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(format!(
                        "IPv4 CIDR prefix length {prefix_len} exceeds maximum 32"
                    ));
                }
                let mask = ipv4_mask(prefix_len);
                let normalized = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self {
                    network: IpAddr::V4(normalized),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(format!(
                        "IPv6 CIDR prefix length {prefix_len} exceeds maximum 128"
                    ));
                }
                let mask = ipv6_mask(prefix_len);
                let normalized = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(Self {
                    network: IpAddr::V6(normalized),
                    prefix_len,
                })
            }
        }
    }

    /// 构造精确匹配单个 IP 地址的 CIDR（IPv4 `/32`，IPv6 `/128`）。
    pub fn from_ip(addr: IpAddr) -> Self {
        let prefix_len = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self {
            network: addr,
            prefix_len,
        }
    }

    /// 解析形如 `"127.0.0.1/32"`、`"::1/128"`、`"172.16.0.0/12"` 的标准 CIDR 字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((addr_str, prefix_str)) = trimmed.split_once('/') else {
            return Err(format!("invalid CIDR '{trimmed}': missing '/prefix'"));
        };
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid CIDR '{trimmed}': prefix length must be an unsigned integer"
            ));
        }
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid CIDR '{trimmed}': malformed IP address"))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| format!("invalid CIDR '{trimmed}': prefix length out of range"))?;
        Self::new(addr, prefix_len)
    }

    #[inline]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    #[inline]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// 判断目标 IP 是否落入当前 CIDR 网段内。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(candidate) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(candidate)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(candidate) & mask) == u128::from(net)
            }
            (IpAddr::V4(net), IpAddr::V6(candidate)) => {
                // 双栈监听 `[::]` 时 IPv4 连接会呈现为 `::ffff:a.b.c.d`，映射回 IPv4 再比对。
                let Some(mapped) = candidate.to_ipv4_mapped() else {
                    return false;
                };
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(mapped) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V4(candidate)) => {
                let mapped = candidate.to_ipv6_mapped();
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(mapped) & mask) == u128::from(net)
            }
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

#[inline]
const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline]
const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// 反向代理信任边界配置。
///
/// 默认 `trusted_cidrs` 为空（禁用），所有代理转发头均按不可信输入直接剥离；
/// 仅当内核 TCP 对端 IP 命中 `trusted_cidrs` 时，才在剥离前解析可信客户端 IP 与转发 Host/Proto。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedProxyConfig {
    pub trusted_cidrs: Vec<IpCidr>,
    pub prefer_headers: Vec<String>,
    pub trust_forwarded_host: bool,
    pub trust_forwarded_proto: bool,
}

impl Default for TrustedProxyConfig {
    fn default() -> Self {
        Self {
            trusted_cidrs: Vec::new(),
            prefer_headers: DEFAULT_PROXY_IP_HEADERS
                .iter()
                .map(|h| (*h).to_owned())
                .collect(),
            trust_forwarded_host: true,
            trust_forwarded_proto: true,
        }
    }
}

impl TrustedProxyConfig {
    pub fn new(trusted_cidrs: Vec<IpCidr>) -> Self {
        Self {
            trusted_cidrs,
            ..Self::default()
        }
    }

    pub fn from_cidrs<I, S>(cidrs: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parsed = cidrs
            .into_iter()
            .map(|c| IpCidr::parse(c.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(parsed))
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.trusted_cidrs.is_empty()
    }

    #[inline]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted_cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    pub fn prefer_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.prefer_headers = headers.into_iter().map(Into::into).collect();
        self
    }

    pub fn trust_forwarded_host(mut self, trust: bool) -> Self {
        self.trust_forwarded_host = trust;
        self
    }

    pub fn trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.trust_forwarded_proto = trust;
        self
    }
}
