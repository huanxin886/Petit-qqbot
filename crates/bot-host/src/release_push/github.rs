//! GitHub Releases 拉取、版本过滤与资产安全下载。
//!
//! 安全边界：
//! - 下载只允许 `https://github.com/` 与 `*.githubusercontent.com`（GitHub 资产 302 跳转目标），
//!   外加配置的 `github.api_base_url` 同源（便于本地 mock）；重定向手动逐跳校验，最多 5 跳。
//! - 资产流式写入临时文件并同步算哈希，先按 Release 元数据里的 `size` 拒绝超限，流式过程中再硬限，
//!   防止元数据与实际内容不一致时被灌爆磁盘。
//! - 代理：reqwest 默认读取 `HTTPS_PROXY` 等环境变量，容器里的 mihomo 代理因此自动生效。

use std::path::Path;
use std::time::Duration;

use reqwest::header::{ACCEPT, ETAG, IF_NONE_MATCH, LOCATION, USER_AGENT};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use super::digest::{DigestState, FileDigests};

const GITHUB_UA: &str = "hx-qqbot-release-push";
const API_TIMEOUT: Duration = Duration::from_secs(20);
/// 单个资产下载总超时：200 MiB 在慢速代理下也应在 15 分钟内完成。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_REDIRECTS: usize = 5;
/// `.sha256` / `SHA256SUMS.txt` 文本上限。
const CHECKSUM_MAX_BYTES: u64 = 64 * 1024;
/// 轮询与 `latest` 解析拉取的 Release 数量。
const RELEASE_PAGE_SIZE: u32 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubAuthor {
    pub login: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubRelease {
    pub id: u64,
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub target_commitish: Option<String>,
    #[serde(default)]
    pub author: Option<GithubAuthor>,
    #[serde(default)]
    pub assets: Vec<GithubAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubAsset {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub size: u64,
    /// GitHub Releases API 自带的摘要字段（例如 `"sha256:abcdef..."`）。
    #[serde(default)]
    pub digest: Option<String>,
    pub browser_download_url: String,
}

/// 解析资产自带的 `digest: "sha256:..."`；若存在但格式非法返回 `Err`。
pub(crate) fn parse_asset_sha256_digest(asset: &GithubAsset) -> Result<Option<String>, String> {
    let Some(raw) = asset
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Some((algo, hex)) = raw.split_once(':') else {
        return Ok(None);
    };
    if !algo.eq_ignore_ascii_case("sha256") {
        return Ok(None);
    }
    let hex = hex.trim();
    if is_sha256_hex(hex) {
        Ok(Some(hex.to_ascii_lowercase()))
    } else {
        Err(format!(
            "asset `{}` has invalid sha256 digest field",
            asset.name
        ))
    }
}

/// `GET /releases` 结果（带 ETag 条件请求）。
pub(crate) enum ReleaseList {
    NotModified,
    Fresh {
        releases: Vec<GithubRelease>,
        etag: Option<String>,
    },
}

/// GitHub 访问失败（只含可公开的诊断信息，不含任何凭据）。
#[derive(Debug, thiserror::Error)]
pub(crate) enum GithubError {
    #[error("GitHub HTTP {status} for {what}")]
    Status { status: u16, what: String },
    #[error("GitHub request failed for {what}: {source}")]
    Transport {
        what: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("invalid GitHub response for {what}: {message}")]
    Decode { what: String, message: String },
    #[error("download rejected: {0}")]
    Rejected(String),
    #[error("local IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// 只做 GitHub 公共 API 读取的轻量客户端。
#[derive(Clone)]
pub(crate) struct GithubReleaseClient {
    http: Client,
    api_base: Url,
}

impl GithubReleaseClient {
    pub(crate) fn new(api_base: &str) -> Result<Self, GithubError> {
        let api_base =
            Url::parse(api_base.trim_end_matches('/')).map_err(|e| GithubError::Decode {
                what: "github.api_base_url".to_owned(),
                message: e.to_string(),
            })?;
        // 关闭自动重定向：每一跳都要过白名单校验。
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|source| GithubError::Transport {
                what: "client build".to_owned(),
                source,
            })?;
        Ok(Self { http, api_base })
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{path}", self.api_base.as_str().trim_end_matches('/'))
    }

    /// `GET /repos/{repo}/releases?per_page=10`（`releases/latest` 会漏掉 beta 等 prerelease）。
    pub(crate) async fn list_releases(
        &self,
        repo: &str,
        etag: Option<&str>,
    ) -> Result<ReleaseList, GithubError> {
        let what = format!("releases of {repo}");
        let url = self.api_url(&format!(
            "/repos/{repo}/releases?per_page={RELEASE_PAGE_SIZE}"
        ));
        let mut req = self.api_get(&url);
        if let Some(tag) = etag {
            req = req.header(IF_NONE_MATCH, tag);
        }
        let resp = req.send().await.map_err(|e| transport(&what, e))?;
        if resp.status() == StatusCode::NOT_MODIFIED {
            return Ok(ReleaseList::NotModified);
        }
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let releases = decode_json(resp, &what).await?;
        Ok(ReleaseList::Fresh { releases, etag })
    }

    /// `GET /repos/{repo}/releases/tags/{tag}`。
    pub(crate) async fn release_by_tag(
        &self,
        repo: &str,
        tag: &str,
    ) -> Result<GithubRelease, GithubError> {
        let what = format!("release {repo}@{tag}");
        let mut url =
            Url::parse(&self.api_url(&format!("/repos/{repo}/releases/tags/"))).map_err(|e| {
                GithubError::Decode {
                    what: what.clone(),
                    message: e.to_string(),
                }
            })?;
        // tag 来自外部输入，按路径段编码，避免 `../` 之类穿越到其他 API。
        url.path_segments_mut()
            .map_err(|()| GithubError::Rejected("api base cannot be a base".to_owned()))?
            .pop_if_empty()
            .push(tag);
        let resp = self
            .api_get(url.as_str())
            .send()
            .await
            .map_err(|e| transport(&what, e))?;
        decode_json(resp, &what).await
    }

    fn api_get(&self, url: &str) -> reqwest::RequestBuilder {
        self.http
            .get(url)
            .timeout(API_TIMEOUT)
            .header(USER_AGENT, GITHUB_UA)
            .header(ACCEPT, "application/vnd.github+json")
    }

    /// 流式下载资产到 `dest`，返回摘要；超过 `max_bytes` 立即中止。
    pub(crate) async fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        max_bytes: u64,
    ) -> Result<FileDigests, GithubError> {
        let mut resp = self.get_following_allowed_redirects(url).await?;
        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(GithubError::Rejected(format!(
                "content-length {len} exceeds limit {max_bytes}"
            )));
        }
        let mut file = tokio::fs::File::create(dest).await?;
        let mut digests = DigestState::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| transport("asset body", e))? {
            if digests.size() + chunk.len() as u64 > max_bytes {
                return Err(GithubError::Rejected(format!(
                    "asset body exceeds limit {max_bytes}"
                )));
            }
            digests.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        file.sync_all().await?;
        Ok(digests.finish())
    }

    /// 下载小体积校验文本（`.sha256` / `SHA256SUMS.txt`）。
    pub(crate) async fn download_text(&self, url: &str) -> Result<String, GithubError> {
        let mut resp = self.get_following_allowed_redirects(url).await?;
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| transport("checksum body", e))?
        {
            if (buf.len() + chunk.len()) as u64 > CHECKSUM_MAX_BYTES {
                return Err(GithubError::Rejected("checksum file too large".to_owned()));
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| GithubError::Decode {
            what: "checksum file".to_owned(),
            message: "not UTF-8".to_owned(),
        })
    }

    async fn get_following_allowed_redirects(
        &self,
        url: &str,
    ) -> Result<reqwest::Response, GithubError> {
        let mut current = Url::parse(url)
            .map_err(|_| GithubError::Rejected("invalid download URL".to_owned()))?;
        for _ in 0..=MAX_REDIRECTS {
            if !is_allowed_download_url(&current, &self.api_base) {
                return Err(GithubError::Rejected(format!(
                    "download host `{}` is not allowed",
                    current.host_str().unwrap_or("")
                )));
            }
            let host = current.host_str().unwrap_or("").to_owned();
            let resp = self
                .http
                .get(current.clone())
                .timeout(DOWNLOAD_TIMEOUT)
                .header(USER_AGENT, GITHUB_UA)
                .header(ACCEPT, "application/octet-stream")
                .send()
                .await
                // 跳转后的 URL 带有临时签名，错误信息中剥离。
                .map_err(|e| transport(&format!("download from {host}"), e.without_url()))?;
            let status = resp.status();
            if status.is_redirection() {
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| GithubError::Rejected("redirect without Location".to_owned()))?;
                current = current
                    .join(loc)
                    .map_err(|_| GithubError::Rejected("invalid redirect Location".to_owned()))?;
                continue;
            }
            if !status.is_success() {
                return Err(GithubError::Status {
                    status: status.as_u16(),
                    what: format!("download from {host}"),
                });
            }
            return Ok(resp);
        }
        Err(GithubError::Rejected(format!(
            "too many redirects (> {MAX_REDIRECTS})"
        )))
    }
}

async fn decode_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    what: &str,
) -> Result<T, GithubError> {
    let status = resp.status();
    if !status.is_success() {
        return Err(GithubError::Status {
            status: status.as_u16(),
            what: what.to_owned(),
        });
    }
    let bytes = resp.bytes().await.map_err(|e| transport(what, e))?;
    serde_json::from_slice(&bytes).map_err(|e| GithubError::Decode {
        what: what.to_owned(),
        message: e.to_string(),
    })
}

fn transport(what: &str, source: reqwest::Error) -> GithubError {
    GithubError::Transport {
        what: what.to_owned(),
        source,
    }
}

/// 下载地址白名单：GitHub 主站与资产 CDN（HTTPS），或与配置的 API 基地址完全同源。
pub(crate) fn is_allowed_download_url(url: &Url, api_base: &Url) -> bool {
    if url.origin() == api_base.origin() {
        return true;
    }
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    host == "github.com" || host.ends_with(".githubusercontent.com")
}

/// tag 是否命中跳过子串（预览版）。
pub(crate) fn is_skipped_tag(tag: &str, skip_substrings: &[String]) -> bool {
    skip_substrings.iter().any(|s| tag.contains(s.as_str()))
}

/// 从列表中取「按 `published_at` 最新且通过过滤」的 Release（与轮询、`latest` 关键字同一规则）。
pub(crate) fn select_latest<'a>(
    releases: &'a [GithubRelease],
    skip_substrings: &[String],
    skip_drafts: bool,
) -> Option<&'a GithubRelease> {
    releases
        .iter()
        .filter(|r| !(skip_drafts && r.draft))
        .filter(|r| !is_skipped_tag(&r.tag_name, skip_substrings))
        // RFC3339 UTC 字符串字典序即时间序；缺失发布时间（草稿）排最后。
        .max_by(|a, b| {
            a.published_at
                .as_deref()
                .unwrap_or("")
                .cmp(b.published_at.as_deref().unwrap_or(""))
                .then(a.id.cmp(&b.id))
        })
}

/// 仅支持 `*` 的文件名通配匹配。
pub(crate) fn glob_match(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || name.len() < first.len() + last.len() || !name.ends_with(last) {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(pos) => rest = &rest[pos + mid.len()..],
            None => return false,
        }
    }
    true
}

/// 在 Release 资产中找 APK 与可用的 SHA-256 校验文件（优先 `<apk>.sha256`，其次 `SHA256SUMS.txt`）。
pub(crate) fn find_assets<'a>(
    release: &'a GithubRelease,
    glob: &str,
) -> (Option<&'a GithubAsset>, Option<&'a GithubAsset>) {
    let Some(apk) = release.assets.iter().find(|a| glob_match(glob, &a.name)) else {
        return (None, None);
    };
    let sidecar = format!("{}.sha256", apk.name);
    let checksum = release
        .assets
        .iter()
        .find(|a| a.name == sidecar)
        .or_else(|| {
            release
                .assets
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        });
    (Some(apk), checksum)
}

/// 解析校验文件：支持 `<hex>  <filename>` / `<hex> *<filename>` 多行格式，或整份只有一个 hex。
pub(crate) fn parse_sha256_for(text: &str, file_name: &str) -> Option<String> {
    let mut lone: Option<String> = None;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut it = line.split_whitespace();
        let Some(hash) = it.next().filter(|h| is_sha256_hex(h)) else {
            continue;
        };
        match it.next() {
            Some(name) => {
                let name = name.trim_start_matches('*');
                let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
                if base == file_name {
                    return Some(hash.to_ascii_lowercase());
                }
            }
            None => lone = Some(hash.to_ascii_lowercase()),
        }
    }
    lone
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_digest_parses_sha256_and_rejects_corrupt_hex() {
        let ok = GithubAsset {
            id: 1,
            name: "app.apk".to_owned(),
            size: 10,
            digest: Some(format!("SHA256:{}", "A".repeat(64))),
            browser_download_url: String::new(),
        };
        assert_eq!(
            parse_asset_sha256_digest(&ok).unwrap().as_deref(),
            Some("a".repeat(64).as_str())
        );
        let bad = GithubAsset {
            digest: Some("sha256:not-hex".to_owned()),
            ..ok
        };
        assert!(parse_asset_sha256_digest(&bad).is_err());
    }

    fn rel(id: u64, tag: &str, published: &str, draft: bool) -> GithubRelease {
        GithubRelease {
            id,
            tag_name: tag.to_owned(),
            name: None,
            body: None,
            html_url: String::new(),
            draft,
            prerelease: false,
            published_at: (!published.is_empty()).then(|| published.to_owned()),
            target_commitish: None,
            author: None,
            assets: Vec::new(),
        }
    }

    #[test]
    fn tag_filter_and_latest_selection() {
        let skip = vec!["-preview.".to_owned(), ".preview.".to_owned()];
        assert!(is_skipped_tag("v0.3.1-preview.20261208.574", &skip));
        assert!(is_skipped_tag("v0.3.1.preview.1", &skip));
        assert!(!is_skipped_tag("v0.3.1-beta.1", &skip));
        assert!(!is_skipped_tag("v0.3.0", &skip));

        let list = vec![
            rel(1, "v0.3.0", "2026-12-01T00:00:00Z", false),
            rel(2, "v0.3.1-beta.1", "2026-12-05T00:00:00Z", false),
            rel(
                3,
                "v0.3.1-preview.20261208.574",
                "2026-12-08T00:00:00Z",
                false,
            ),
            rel(4, "v0.4.0", "", true),
        ];
        assert_eq!(
            select_latest(&list, &skip, true).unwrap().tag_name,
            "v0.3.1-beta.1"
        );
        assert_eq!(select_latest(&list, &[], true).unwrap().id, 3);
        assert_eq!(select_latest(&list[..0], &skip, true).map(|r| r.id), None);
    }

    #[test]
    fn glob_and_asset_lookup() {
        let g = "ExampleApp-*-arm64-v8a.apk";
        assert!(glob_match(g, "ExampleApp-0.3.0-arm64-v8a.apk"));
        assert!(!glob_match(g, "ExampleApp-0.3.0-arm64-v8a.apk.sha256"));
        assert!(!glob_match(g, "ExampleApp-0.3.0-x86_64.apk"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "ac"));
        assert!(glob_match("exact.apk", "exact.apk"));

        let mut r = rel(1, "v1", "2026-01-01T00:00:00Z", false);
        let asset = |n: &str| GithubAsset {
            id: 1,
            name: n.to_owned(),
            size: 1,
            digest: None,
            browser_download_url: format!("https://github.com/x/{n}"),
        };
        r.assets = vec![
            asset("SHA256SUMS.txt"),
            asset("ExampleApp-0.3.0-arm64-v8a.apk.sha256"),
            asset("ExampleApp-0.3.0-arm64-v8a.apk"),
        ];
        let (apk, sum) = find_assets(&r, g);
        assert_eq!(apk.unwrap().name, "ExampleApp-0.3.0-arm64-v8a.apk");
        assert_eq!(sum.unwrap().name, "ExampleApp-0.3.0-arm64-v8a.apk.sha256");
        r.assets.remove(1);
        assert_eq!(find_assets(&r, g).1.unwrap().name, "SHA256SUMS.txt");
    }

    #[test]
    fn sha256sums_parsing() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let text = format!("{h1}  other.apk\n{h2} *dist/ExampleApp-0.3.0-arm64-v8a.apk\n");
        assert_eq!(
            parse_sha256_for(&text, "ExampleApp-0.3.0-arm64-v8a.apk"),
            Some("b".repeat(64))
        );
        assert_eq!(parse_sha256_for(&text, "missing.apk"), None);
        assert_eq!(
            parse_sha256_for(&format!("{h1}\n"), "x.apk"),
            Some(h1.clone())
        );
        assert_eq!(parse_sha256_for("not-a-hash  x.apk", "x.apk"), None);
    }

    #[test]
    fn download_host_allowlist() {
        let api = Url::parse("https://api.github.com").unwrap();
        let ok = |u: &str| is_allowed_download_url(&Url::parse(u).unwrap(), &api);
        assert!(ok(
            "https://github.com/example-org/example-app/releases/download/v1/a.apk"
        ));
        assert!(ok("https://objects.githubusercontent.com/x"));
        assert!(ok("https://release-assets.githubusercontent.com/x?sig=1"));
        assert!(ok("https://api.github.com/repos/x/y/releases/assets/1"));
        assert!(!ok("http://github.com/x"));
        assert!(!ok("https://evil.com/x"));
        assert!(!ok("https://githubusercontent.com.evil.com/x"));
        assert!(!ok("https://user:pw@github.com/x"));
        let mock = Url::parse("http://127.0.0.1:9000").unwrap();
        assert!(is_allowed_download_url(
            &Url::parse("http://127.0.0.1:9000/dl/a.apk").unwrap(),
            &mock
        ));
        assert!(!is_allowed_download_url(
            &Url::parse("http://127.0.0.1:9001/dl/a.apk").unwrap(),
            &mock
        ));
    }
}
