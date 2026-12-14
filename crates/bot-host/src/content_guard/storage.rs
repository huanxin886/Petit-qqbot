//! 群聊内容守卫默认白名单、域名规范化（含 IDN punycode 与全角点）与 SQLite `plugin_kv` 两级热生效配置存储。
//!
//! 并发与一致性保证：
//! - 使用进程级异步互斥锁串行化同进程读改写操作，防止高并发 Admin API / 群指令 / 按钮更新丢写；
//! - KV 读取失败或存储 JSON 损坏向上显式报错，绝不静默折叠为空记录覆写历史配置。

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use bot_core::{CoreError, MAX_CONTENT_GUARD_MUTE_SECS};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::state::HostState;

/// `plugin_kv` 保留命名空间。
pub const CONTENT_GUARD_NAMESPACE: &str = "__host_content_guard__";

/// 群聊 / 频道 ID 最大允许字符长度（按钮载荷与 Admin API 共用校验）。
pub const MAX_GROUP_ID_LEN: usize = 128;

/// 进程级内容守卫写锁，避免并发 read-modify-write 丢失更新。
static WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn write_lock() -> &'static Mutex<()> {
    WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// 内置默认白名单域名表（全部小写根域名；严禁放入 `url.cn`、`t.cn`、`c.pc.qq.com` 等开放短链/跳转站）。
pub const DEFAULT_ALLOWED_DOMAINS: &[&str] = &[
    // MAA 生态与开源工具站
    "maa.plus",
    "maafw.com",
    "maafw.xyz",
    "maa.xyz",
    "m9a.plus",
    "maaend.com",
    "maazzz.com",
    "maaassistantarknights.github.io",
    "maaxyz.github.io",
    // GitHub
    "github.com",
    "github.io",
    "githubusercontent.com",
    "githubassets.com",
    "github.dev",
    // Shizuku
    "rikka.app",
    // Mirror酱
    "mirrorchyan.com",
    // B站
    "bilibili.com",
    "b23.tv",
    "bili2233.cn",
    "hdslb.com",
    // 米游社与官方
    "miyoushe.com",
    "mihoyo.com",
    "hoyolab.com",
    "hoyoverse.com",
    "yuanshen.com",
    "bh3.com",
    // 小黑盒
    "xiaoheihe.cn",
    "heybox.cn",
    "max-c.com",
    // TapTap
    "taptap.cn",
    "taptap.com",
    "taptap.io",
    // NGA
    "nga.cn",
    "ngabbs.com",
    "178.com",
    // QQ 官方媒体与静态资源（头像、图片、语音、附件下载、引用图片）。
    // 严禁加 `qq.com` 根域：`c.pc.qq.com` 等开放跳转站必须保持拦截。
    "qpic.cn",
    "qlogo.cn",
    "gtimg.cn",
    "qq.com.cn",
    "multimedia.nt.qq.com",
    "ugcimg.cn",
    // QQ 收藏与腾讯文档
    "sharechain.qq.com",
    "fav.qq.com",
    "docs.qq.com",
    // 网易云音乐
    "music.163.com",
    "163cn.tv",
    "music.126.net",
    // 常见网盘与文件分享（仅放行网盘专用域/子域，不放行 baidu.com/google.com 等泛根域）
    "pan.quark.cn",
    "drive.quark.cn",
    "pan.baidu.com",
    "yun.baidu.com",
    "alipan.com",
    "aliyundrive.com",
    "123pan.com",
    "123pan.cn",
    "123684.com",
    "123865.com",
    "123912.com",
    "lanzou.com",
    "lanzoub.com",
    "lanzouc.com",
    "lanzoue.com",
    "lanzouf.com",
    "lanzoug.com",
    "lanzouh.com",
    "lanzoui.com",
    "lanzouj.com",
    "lanzouk.com",
    "lanzoul.com",
    "lanzoum.com",
    "lanzoun.com",
    "lanzouo.com",
    "lanzoup.com",
    "lanzouq.com",
    "lanzour.com",
    "lanzous.com",
    "lanzout.com",
    "lanzouv.com",
    "lanzouw.com",
    "lanzoux.com",
    "lanzouy.com",
    "lanzouz.com",
    "lanzn.com",
    "cloud.189.cn",
    "caiyun.139.com",
    "yun.139.com",
    "pan.xunlei.com",
    "drive.uc.cn",
    "weiyun.com",
    "pan.qq.com",
    "cloud.tencent.com",
    "myqcloud.com",
    "jianguoyun.com",
    "mypikpak.com",
    "cowtransfer.com",
    "wenshushu.cn",
    "drive.google.com",
    "onedrive.live.com",
    "1drv.ms",
    "dropbox.com",
    "mega.nz",
    "mediafire.com",
    // 常用工具与技术文档站
    "gitee.com",
    "gitcode.com",
    "gitlab.com",
    "stackoverflow.com",
    "stackexchange.com",
    "mozilla.org",
    "rust-lang.org",
    "docs.rs",
    "crates.io",
    "pypi.org",
    "npmjs.com",
    "python.org",
    "wikipedia.org",
    "moegirl.org.cn",
    "prts.wiki",
    "biligame.com",
    "f-droid.org",
    "apkmirror.com",
    "play.google.com",
    "developer.android.com",
    "adb.dev",
    "json.cn",
    "regex101.com",
    "pastebin.com",
    "greasyfork.org",
];

/// 存储于 SQLite `plugin_kv` 的全局或单群实时配置覆写。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentGuardOverride {
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub mute_secs: Option<u64>,
    #[serde(default)]
    pub block_cards: Option<bool>,
    #[serde(default)]
    pub block_doc_links: Option<bool>,
    #[serde(default)]
    pub block_unscannable_docs: Option<bool>,
    #[serde(default)]
    pub notify_on_action: Option<bool>,
    #[serde(default)]
    pub added_allowed_domains: Vec<String>,
    #[serde(default)]
    pub removed_allowed_domains: Vec<String>,
    #[serde(default)]
    pub added_blocked_domains: Vec<String>,
    #[serde(default)]
    pub removed_blocked_domains: Vec<String>,
    #[serde(default)]
    pub updated_by: String,
    #[serde(default)]
    pub updated_at: String,
}

impl ContentGuardOverride {
    /// 判断该层级覆写是否全部为空（为空时清理 KV 键，完全继承上层）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active.is_none()
            && self.mute_secs.is_none()
            && self.block_cards.is_none()
            && self.block_doc_links.is_none()
            && self.block_unscannable_docs.is_none()
            && self.notify_on_action.is_none()
            && self.added_allowed_domains.is_empty()
            && self.removed_allowed_domains.is_empty()
            && self.added_blocked_domains.is_empty()
            && self.removed_blocked_domains.is_empty()
    }
}

/// 增量修改描述（外层 `Option` 表示是否更新，内层 `Option` 为 `None` 表示清除该层级覆写）。
#[derive(Debug, Clone, Default)]
pub struct ContentGuardPatch {
    pub active: Option<Option<bool>>,
    pub mute_secs: Option<Option<u64>>,
    pub block_cards: Option<Option<bool>>,
    pub block_doc_links: Option<Option<bool>>,
    pub block_unscannable_docs: Option<Option<bool>>,
    pub notify_on_action: Option<Option<bool>>,
    pub add_allowed_domains: Vec<String>,
    pub remove_allowed_domains: Vec<String>,
    pub add_blocked_domains: Vec<String>,
    pub remove_blocked_domains: Vec<String>,
    pub reset: bool,
}

/// 合并静态配置、全局动态覆写与单群动态覆写后的最终生效策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveContentGuardConfig {
    pub enabled: bool,
    pub active: bool,
    pub global_active: bool,
    pub mute_secs: u64,
    pub block_cards: bool,
    pub block_doc_links: bool,
    pub block_unscannable_docs: bool,
    pub notify_on_action: bool,
    pub doc_scan_max_bytes: usize,
    pub doc_scan_timeout_ms: u64,
    pub allowed_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub global_override: Option<ContentGuardOverride>,
    pub group_override: Option<ContentGuardOverride>,
}

impl EffectiveContentGuardConfig {
    /// 判断目标主机名是否被放行（黑名单恒优先于白名单；纯 IP 直连一律拒绝）。
    #[must_use]
    pub fn is_host_allowed(&self, raw_host: &str) -> bool {
        let host = raw_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return false;
        }
        if self
            .blocked_domains
            .iter()
            .any(|rule| domain_matches(&host, rule))
        {
            return false;
        }
        self.allowed_domains
            .iter()
            .any(|rule| domain_matches(&host, rule))
    }
}

/// 精确子域匹配：`host == rule || host.ends_with(".{rule}")`，防 `evil-github.com` 绕过。
#[must_use]
pub fn domain_matches(host: &str, rule: &str) -> bool {
    if host == rule {
        return true;
    }
    host.len() > rule.len()
        && host.ends_with(rule)
        && host.as_bytes()[host.len() - rule.len() - 1] == b'.'
}

/// 校验群聊 / 频道 ID 合法性（按钮回调与 HTTP Admin API 统一约束）。
#[must_use]
pub fn is_valid_group_id(gid: &str) -> bool {
    !gid.is_empty()
        && gid.len() <= MAX_GROUP_ID_LEN
        && !gid.chars().any(|c| c.is_whitespace() || c.is_control() || c == ':')
}

/// 归一化域名或 URL 主机段中的全角点（`．`、`。`、`｡`）为 ASCII `.`。
#[must_use]
pub(crate) fn normalize_unicode_dots(s: &str) -> String {
    s.replace(['\u{FF0E}', '\u{3002}', '\u{FF61}'], ".")
}

/// 规范化用户输入或配置中的域名 / URL 条目（与 URL 提取器共用 IDNA punycode 规则）。
///
/// 支持 `https://docs.maa.plus/zh/`、`*.example.com`、`Example.COM:443`、IDN 国际化域名及全角点。
#[must_use]
pub fn normalize_domain_entry(input: &str) -> Option<String> {
    let raw = input.trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }

    let ascii_host = if raw.contains("://") {
        let normalized_url = normalize_explicit_url_authority_dots(raw);
        let parsed = reqwest::Url::parse(&normalized_url).ok()?;
        parsed.host_str()?.to_owned()
    } else {
        let no_path = raw.split(['/', '?', '#']).next().unwrap_or(raw);
        let no_userinfo = no_path.rsplit('@').next().unwrap_or(no_path);
        if no_userinfo.starts_with('[') || no_userinfo.contains(']') {
            return None;
        }
        let host_no_port = match no_userinfo.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => no_userinfo,
        };
        let mut cleaned = normalize_unicode_dots(host_no_port);
        while let Some(stripped) = cleaned.strip_prefix("*.") {
            cleaned = stripped.to_owned();
        }
        cleaned = cleaned.trim_matches('.').to_owned();
        if cleaned.is_empty() {
            return None;
        }
        // 交由 WHATWG `url` 执行标准 UTS-46 IDNA punycode 规范化，确保与 URL 提取器同源。
        let parsed = reqwest::Url::parse(&format!("https://{cleaned}")).ok()?;
        parsed.host_str()?.to_owned()
    };

    let mut normalized = ascii_host.trim().to_ascii_lowercase();
    while let Some(stripped) = normalized.strip_prefix("*.") {
        normalized = stripped.to_owned();
    }
    normalized = normalized.trim_matches('.').to_owned();

    if !is_valid_domain_name(&normalized) {
        return None;
    }
    Some(normalized)
}

/// 仅对显式 URL 的 authority 段执行全角点归一化（不改动路径与查询参数）。
#[must_use]
pub(crate) fn normalize_explicit_url_authority_dots(raw: &str) -> String {
    let Some(scheme_pos) = raw.find("://") else {
        return raw.to_owned();
    };
    let auth_start = scheme_pos + 3;
    let rest = &raw[auth_start..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth_norm = normalize_unicode_dots(&rest[..auth_end]);
    format!("{}{}{}", &raw[..auth_start], auth_norm, &rest[auth_end..])
}

/// 校验规范化后的 ASCII 域名格式合法（至少两段、纯 ASCII 标签、TLD 合法、非纯 IP）。
#[must_use]
pub(crate) fn is_valid_domain_name(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    if domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    last_label.len() >= 2 && last_label.bytes().any(|b| b.is_ascii_lowercase())
}

fn global_key(bot_id: &str) -> String {
    format!("{bot_id}:global")
}

fn group_key(bot_id: &str, group_id: &str) -> String {
    format!("{bot_id}:group:{group_id}")
}

/// 读路径（仅用于事件判定与只读展示）：读取失败时记告警回退 `None` 避免阻断主消息流。
async fn load_override_best_effort(state: &HostState, key: &str) -> Option<ContentGuardOverride> {
    match load_override_checked(state, key).await {
        Ok(ov) => ov,
        Err(err) => {
            tracing::warn!(key, error = %err, "failed to load content_guard override; falling back to defaults");
            None
        }
    }
}

/// 写路径严格读取：存储异常或 JSON 损坏直接报错，绝不静默折叠为空配置导致丢写。
async fn load_override_checked(
    state: &HostState,
    key: &str,
) -> Result<Option<ContentGuardOverride>, CoreError> {
    let now_unix = Utc::now().timestamp();
    let Some(rec) = state
        .store
        .kv_get(CONTENT_GUARD_NAMESPACE, key, now_unix)
        .await?
    else {
        return Ok(None);
    };
    serde_json::from_value::<ContentGuardOverride>(rec.value)
        .map(Some)
        .map_err(|err| {
            CoreError::Validation(format!("corrupt content_guard override JSON for `{key}`: {err}"))
        })
}

/// 解析合并后的最终生效内容守卫配置。
pub async fn resolve_effective_config(
    state: &HostState,
    bot_id: &str,
    group_id: Option<&str>,
) -> EffectiveContentGuardConfig {
    let global_override = load_override_best_effort(state, &global_key(bot_id)).await;
    let group_override = match group_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(gid) => load_override_best_effort(state, &group_key(bot_id, gid)).await,
        None => None,
    };

    let cfg = &state.config.content_guard;
    merge_effective_config(cfg, global_override, group_override)
}

/// 纯函数合并静态配置与两级覆写，便于单测独立验证合并优先级。
#[must_use]
pub fn merge_effective_config(
    static_cfg: &bot_core::ContentGuardConfig,
    global_override: Option<ContentGuardOverride>,
    group_override: Option<ContentGuardOverride>,
) -> EffectiveContentGuardConfig {
    let g = global_override.as_ref();
    let grp = group_override.as_ref();

    let global_active = g.and_then(|o| o.active).unwrap_or(static_cfg.active);
    let active = grp.and_then(|o| o.active).unwrap_or(global_active);

    let mute_secs = grp
        .and_then(|o| o.mute_secs)
        .or_else(|| g.and_then(|o| o.mute_secs))
        .unwrap_or(static_cfg.mute_secs)
        .min(MAX_CONTENT_GUARD_MUTE_SECS);
    let block_cards = grp
        .and_then(|o| o.block_cards)
        .or_else(|| g.and_then(|o| o.block_cards))
        .unwrap_or(static_cfg.block_cards);
    let block_doc_links = grp
        .and_then(|o| o.block_doc_links)
        .or_else(|| g.and_then(|o| o.block_doc_links))
        .unwrap_or(static_cfg.block_doc_links);
    let block_unscannable_docs = grp
        .and_then(|o| o.block_unscannable_docs)
        .or_else(|| g.and_then(|o| o.block_unscannable_docs))
        .unwrap_or(static_cfg.block_unscannable_docs);
    let notify_on_action = grp
        .and_then(|o| o.notify_on_action)
        .or_else(|| g.and_then(|o| o.notify_on_action))
        .unwrap_or(static_cfg.notify_on_action);

    let mut allowed: BTreeSet<String> = DEFAULT_ALLOWED_DOMAINS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for raw in &static_cfg.extra_allowed_domains {
        if let Some(d) = normalize_domain_entry(raw) {
            allowed.insert(d);
        }
    }
    if let Some(ov) = g {
        apply_domain_delta(
            &mut allowed,
            &ov.added_allowed_domains,
            &ov.removed_allowed_domains,
        );
    }
    if let Some(ov) = grp {
        apply_domain_delta(
            &mut allowed,
            &ov.added_allowed_domains,
            &ov.removed_allowed_domains,
        );
    }

    let mut blocked: BTreeSet<String> = BTreeSet::new();
    for raw in &static_cfg.blocked_domains {
        if let Some(d) = normalize_domain_entry(raw) {
            blocked.insert(d);
        }
    }
    if let Some(ov) = g {
        apply_domain_delta(
            &mut blocked,
            &ov.added_blocked_domains,
            &ov.removed_blocked_domains,
        );
    }
    if let Some(ov) = grp {
        apply_domain_delta(
            &mut blocked,
            &ov.added_blocked_domains,
            &ov.removed_blocked_domains,
        );
    }

    EffectiveContentGuardConfig {
        enabled: static_cfg.enabled,
        active,
        global_active,
        mute_secs,
        block_cards,
        block_doc_links,
        block_unscannable_docs,
        notify_on_action,
        doc_scan_max_bytes: static_cfg.doc_scan_max_bytes,
        doc_scan_timeout_ms: static_cfg.doc_scan_timeout_ms,
        allowed_domains: allowed.into_iter().collect(),
        blocked_domains: blocked.into_iter().collect(),
        global_override,
        group_override,
    }
}

fn apply_domain_delta(target: &mut BTreeSet<String>, added: &[String], removed: &[String]) {
    for raw in added {
        if let Some(d) = normalize_domain_entry(raw) {
            target.insert(d);
        }
    }
    for raw in removed {
        if let Some(d) = normalize_domain_entry(raw) {
            target.remove(&d);
        }
    }
}

/// 更新全局动态覆写并返回保存后的覆写记录（带进程内互斥写锁）。
pub async fn update_global_override(
    state: &HostState,
    bot_id: &str,
    patch: ContentGuardPatch,
    actor: &str,
) -> Result<ContentGuardOverride, CoreError> {
    update_override_by_key(state, &global_key(bot_id), patch, actor).await
}

/// 更新单群动态覆写并返回保存后的覆写记录（带进程内互斥写锁）。
pub async fn update_group_override(
    state: &HostState,
    bot_id: &str,
    group_id: &str,
    patch: ContentGuardPatch,
    actor: &str,
) -> Result<ContentGuardOverride, CoreError> {
    let gid = group_id.trim();
    if !is_valid_group_id(gid) {
        return Err(CoreError::Validation(format!("invalid group_id `{gid}`")));
    }
    update_override_by_key(state, &group_key(bot_id, gid), patch, actor).await
}

async fn update_override_by_key(
    state: &HostState,
    key: &str,
    patch: ContentGuardPatch,
    actor: &str,
) -> Result<ContentGuardOverride, CoreError> {
    if let Some(Some(secs)) = patch.mute_secs
        && secs > MAX_CONTENT_GUARD_MUTE_SECS
    {
        return Err(CoreError::Validation(format!(
            "mute_secs ({secs}) exceeds max {MAX_CONTENT_GUARD_MUTE_SECS}"
        )));
    }

    let _guard = write_lock().lock().await;

    let mut current = if patch.reset {
        ContentGuardOverride::default()
    } else {
        load_override_checked(state, key).await?.unwrap_or_default()
    };

    if let Some(v) = patch.active {
        current.active = v;
    }
    if let Some(v) = patch.mute_secs {
        current.mute_secs = v;
    }
    if let Some(v) = patch.block_cards {
        current.block_cards = v;
    }
    if let Some(v) = patch.block_doc_links {
        current.block_doc_links = v;
    }
    if let Some(v) = patch.block_unscannable_docs {
        current.block_unscannable_docs = v;
    }
    if let Some(v) = patch.notify_on_action {
        current.notify_on_action = v;
    }

    for raw in patch.add_allowed_domains {
        let Some(d) = normalize_domain_entry(&raw) else {
            return Err(CoreError::Validation(format!("invalid domain: `{raw}`")));
        };
        remove_vec_item(&mut current.removed_allowed_domains, &d);
        remove_vec_item(&mut current.added_blocked_domains, &d);
        insert_vec_sorted(&mut current.added_allowed_domains, d);
    }
    for raw in patch.remove_allowed_domains {
        let Some(d) = normalize_domain_entry(&raw) else {
            return Err(CoreError::Validation(format!("invalid domain: `{raw}`")));
        };
        remove_vec_item(&mut current.added_allowed_domains, &d);
        insert_vec_sorted(&mut current.removed_allowed_domains, d);
    }
    for raw in patch.add_blocked_domains {
        let Some(d) = normalize_domain_entry(&raw) else {
            return Err(CoreError::Validation(format!("invalid domain: `{raw}`")));
        };
        remove_vec_item(&mut current.removed_blocked_domains, &d);
        remove_vec_item(&mut current.added_allowed_domains, &d);
        insert_vec_sorted(&mut current.added_blocked_domains, d);
    }
    for raw in patch.remove_blocked_domains {
        let Some(d) = normalize_domain_entry(&raw) else {
            return Err(CoreError::Validation(format!("invalid domain: `{raw}`")));
        };
        remove_vec_item(&mut current.added_blocked_domains, &d);
        insert_vec_sorted(&mut current.removed_blocked_domains, d);
    }

    let now = Utc::now();
    current.updated_by = actor.to_owned();
    current.updated_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);

    if current.is_empty() {
        let _ = state.store.kv_delete(CONTENT_GUARD_NAMESPACE, key).await?;
    } else {
        let val =
            serde_json::to_value(&current).map_err(|e| CoreError::Validation(e.to_string()))?;
        state
            .store
            .kv_set(CONTENT_GUARD_NAMESPACE, key, &val, now.timestamp(), None)
            .await?;
    }
    Ok(current)
}

fn insert_vec_sorted(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|x| x == &item) {
        vec.push(item);
        vec.sort();
    }
}

fn remove_vec_item(vec: &mut Vec<String>, item: &str) {
    vec.retain(|x| x != item);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_wildcards_ports_idn_and_rejects_bad_inputs() {
        assert_eq!(
            normalize_domain_entry("https://docs.maa.plus/zh/?q=1").as_deref(),
            Some("docs.maa.plus")
        );
        assert_eq!(
            normalize_domain_entry("*.Example.COM:443").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain_entry(".example.com.").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain_entry("https://docs．maa。plus/test").as_deref(),
            Some("docs.maa.plus")
        );
        assert_eq!(
            normalize_domain_entry("例子.测试").as_deref(),
            Some("xn--fsqu00a.xn--0zwm56d")
        );
        assert_eq!(normalize_domain_entry("localhost"), None);
        assert_eq!(normalize_domain_entry("1.2.3.4"), None);
        assert_eq!(normalize_domain_entry("bad domain.com"), None);
        assert_eq!(normalize_domain_entry(""), None);
    }

    #[test]
    fn default_whitelist_coverage_and_spoof_protection() {
        let eff = merge_effective_config(&bot_core::ContentGuardConfig::default(), None, None);
        for ok in [
            "qqbot.ugcimg.cn",
            "maa.plus",
            "maafw.com",
            "maafw.xyz",
            "maa.xyz",
            "m9a.plus",
            "maaend.com",
            "maazzz.com",
            "github.com",
            "raw.githubusercontent.com",
            "rikka.app",
            "mirrorchyan.com",
            "bilibili.com",
            "b23.tv",
            "miyoushe.com",
            "xiaoheihe.cn",
            "taptap.cn",
            "nga.cn",
            "sharechain.qq.com",
            "fav.qq.com",
            "docs.qq.com",
            "music.163.com",
            "y.music.163.com",
            "163cn.tv",
            "p1.music.126.net",
            "pan.quark.cn",
            "drive.quark.cn",
            "pan.baidu.com",
            "www.alipan.com",
            "www.aliyundrive.com",
            "www.123pan.com",
            "www.123865.com",
            "wwi.lanzoul.com",
            "cloud.189.cn",
            "caiyun.139.com",
            "pan.xunlei.com",
            "drive.uc.cn",
            "share.weiyun.com",
            "pan.qq.com",
            "cloud.tencent.com",
            "bucket.cos.ap-shanghai.myqcloud.com",
            "drive.google.com",
            "mega.nz",
            "prts.wiki",
            "docs.rs",
        ] {
            assert!(eff.is_host_allowed(ok), "{ok} should be allowed by default");
        }
        for bad in [
            "url.cn",
            "t.cn",
            "c.pc.qq.com",
            "baidu.com",
            "evil-quark.cn",
            "evil-github.com",
            "github.com.evil.xyz",
            "feishu.cn",
            "1.2.3.4",
            "2001:db8::1",
            "spam-ad.top",
        ] {
            assert!(!eff.is_host_allowed(bad), "{bad} must be rejected");
        }
    }

    #[test]
    fn blacklist_always_overrides_whitelist_and_group_overrides_global() {
        let static_cfg = bot_core::ContentGuardConfig {
            blocked_domains: vec!["b23.tv".to_owned()],
            ..Default::default()
        };
        let global_ov = ContentGuardOverride {
            added_allowed_domains: vec!["custom.example".to_owned(), "b23.tv".to_owned()],
            removed_allowed_domains: vec!["github.com".to_owned()],
            ..Default::default()
        };
        let group_ov = ContentGuardOverride {
            added_allowed_domains: vec!["github.com".to_owned()],
            removed_blocked_domains: vec!["b23.tv".to_owned()],
            ..Default::default()
        };
        let eff_global = merge_effective_config(&static_cfg, Some(global_ov.clone()), None);
        assert!(!eff_global.is_host_allowed("b23.tv"));
        assert!(!eff_global.is_host_allowed("github.com"));
        assert!(eff_global.is_host_allowed("custom.example"));

        let eff_group = merge_effective_config(&static_cfg, Some(global_ov), Some(group_ov));
        assert!(eff_group.is_host_allowed("b23.tv"));
        assert!(eff_group.is_host_allowed("github.com"));
        assert!(eff_group.is_host_allowed("custom.example"));
    }
}
