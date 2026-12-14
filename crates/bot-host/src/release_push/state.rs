//! 发版推送幂等记录与轮询种子（持久化在 `plugin_kv` 的宿主保留命名空间）。

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::state::HostState;

/// KV 命名空间（`__host_*__` 前缀为宿主保留，插件无法读写）。
pub const RELEASE_PUSH_NAMESPACE: &str = "__host_release_push__";

/// 单群单版本的总览投递状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// 文字与文件都已送达（或文件送达不确定不再重发）。
    Delivered,
    /// 只送达了文字（文件尚未成功，仍可能按退避或次日补发）。
    TextOnly,
}

/// 文字通知投递进度：先落库 `Sending` 占位，崩溃重启后自动升级为 `Uncertain` 不重发。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TextProgress {
    #[default]
    None,
    Sending,
    Sent,
    Uncertain,
}

impl TextProgress {
    #[must_use]
    pub const fn is_done(self) -> bool {
        matches!(self, Self::Sent | Self::Uncertain)
    }
}

/// 文件上传与推送进度，独立于文字进度持久化和重试。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FileProgress {
    #[default]
    None,
    Sent,
    Uncertain,
    Failed,
    AssetMissing,
    QuotaExhausted,
}

impl FileProgress {
    #[must_use]
    pub const fn is_done(self) -> bool {
        matches!(self, Self::Sent | Self::Uncertain)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub release_id: u64,
    pub tag: String,
    pub group_openid: String,
    pub status: DeliveryStatus,
    pub trigger: String,
    #[serde(default)]
    pub file_name: Option<String>,
    pub updated_at: String,
    #[serde(default)]
    pub text: TextProgress,
    #[serde(default)]
    pub text_msg_id: Option<String>,
    #[serde(default)]
    pub file: FileProgress,
    #[serde(default)]
    pub file_msg_id: Option<String>,
    #[serde(default)]
    pub file_attempts: u32,
    #[serde(default)]
    pub next_file_retry_at: Option<String>,
    #[serde(default)]
    pub last_file_error: Option<String>,
}

/// 轮询水位线（完全独立于测试群与正式群的投递记录）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PollBaseline {
    pub initialized: bool,
    #[serde(default)]
    pub last_tag: Option<String>,
    #[serde(default)]
    pub last_release_id: Option<u64>,
    #[serde(default)]
    pub last_published_at: Option<String>,
    /// 尚未全部送达（例如部分群配额/资产未齐）需继续补扫的近期标签，最多保留 5 个。
    #[serde(default)]
    pub pending_tags: Vec<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacySeedRecord {
    pub tag: String,
    pub release_id: u64,
    pub seeded_at: String,
}

/// 幂等键 `{bot_id}:{repo小写}:{group_openid}:{tag}`。
#[must_use]
pub fn delivery_key(bot_id: &str, repo: &str, group_openid: &str, tag: &str) -> String {
    format!(
        "{bot_id}:{}:{group_openid}:{tag}",
        repo.to_ascii_lowercase()
    )
}

fn repo_prefix(bot_id: &str, repo: &str) -> String {
    format!("{bot_id}:{}:", repo.to_ascii_lowercase())
}

/// 水位键放在独立前缀下，绝不会被投递记录前驱覆盖，也不受测试群推送干扰。
fn baseline_key(bot_id: &str, repo: &str) -> String {
    format!("baseline|{bot_id}|{}", repo.to_ascii_lowercase())
}

fn legacy_seed_key(bot_id: &str, repo: &str) -> String {
    format!("seed|{bot_id}|{}", repo.to_ascii_lowercase())
}

pub(crate) fn normalize_record(mut rec: DeliveryRecord) -> DeliveryRecord {
    if rec.text == TextProgress::None && rec.file == FileProgress::None {
        match rec.status {
            DeliveryStatus::Delivered => {
                rec.text = TextProgress::Sent;
                rec.file = FileProgress::Sent;
            }
            DeliveryStatus::TextOnly => {
                rec.text = TextProgress::Sent;
            }
        }
    }
    rec
}

pub(crate) async fn load_delivery(state: &HostState, key: &str) -> Option<DeliveryRecord> {
    let rec = state
        .store
        .kv_get(RELEASE_PUSH_NAMESPACE, key, Utc::now().timestamp())
        .await
        .map_err(
            |err| tracing::warn!(key, error = %err, "release_push: failed to read delivery record"),
        )
        .ok()??;
    serde_json::from_value::<DeliveryRecord>(rec.value)
        .ok()
        .map(normalize_record)
}

pub(crate) async fn save_delivery(state: &HostState, key: &str, record: &DeliveryRecord) {
    save_json(state, key, record).await;
}

pub(crate) async fn load_baseline(
    state: &HostState,
    bot_id: &str,
    repo: &str,
) -> Option<PollBaseline> {
    let now = Utc::now().timestamp();
    if let Ok(Some(rec)) = state
        .store
        .kv_get(RELEASE_PUSH_NAMESPACE, &baseline_key(bot_id, repo), now)
        .await
        && let Ok(b) = serde_json::from_value::<PollBaseline>(rec.value)
    {
        return Some(b);
    }
    // 兼容迁移旧版 seed 记录。
    if let Ok(Some(rec)) = state
        .store
        .kv_get(RELEASE_PUSH_NAMESPACE, &legacy_seed_key(bot_id, repo), now)
        .await
        && let Ok(seed) = serde_json::from_value::<LegacySeedRecord>(rec.value)
    {
        return Some(PollBaseline {
            initialized: true,
            last_tag: Some(seed.tag),
            last_release_id: Some(seed.release_id),
            last_published_at: None,
            pending_tags: Vec::new(),
            updated_at: seed.seeded_at,
        });
    }
    None
}

pub(crate) async fn save_baseline(
    state: &HostState,
    bot_id: &str,
    repo: &str,
    baseline: &PollBaseline,
) {
    save_json(state, &baseline_key(bot_id, repo), baseline).await;
}

/// 最近的投递记录（按更新时间倒序，最多 `limit` 条）。
pub(crate) async fn recent_deliveries(
    state: &HostState,
    bot_id: &str,
    repo: &str,
    limit: usize,
) -> Vec<DeliveryRecord> {
    let prefix = repo_prefix(bot_id, repo);
    let mut out: Vec<DeliveryRecord> = Vec::new();
    let mut cursor: Option<String> = None;
    // 每个版本 × 每个群一条记录，量级很小；最多翻 5 页防御异常数据。
    for _ in 0..5 {
        let Ok((items, next)) = state
            .store
            .kv_list(
                RELEASE_PUSH_NAMESPACE,
                Some(&prefix),
                cursor.as_deref(),
                200,
                Utc::now().timestamp(),
            )
            .await
        else {
            break;
        };
        out.extend(
            items
                .into_iter()
                .filter_map(|r| serde_json::from_value::<DeliveryRecord>(r.value).ok()),
        );
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    out.truncate(limit);
    out
}

async fn save_json<T: Serialize>(state: &HostState, key: &str, value: &T) {
    let Ok(json) = serde_json::to_value(value) else {
        return;
    };
    if let Err(err) = state
        .store
        .kv_set(
            RELEASE_PUSH_NAMESPACE,
            key,
            &json,
            Utc::now().timestamp(),
            None,
        )
        .await
    {
        tracing::warn!(key, error = %err, "release_push: failed to persist KV record");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_key_is_stable_and_repo_case_insensitive() {
        assert_eq!(
            delivery_key("main", "Example-User/ExampleApp", "G1", "v0.3.2"),
            "main:example-user/exampleapp:G1:v0.3.2"
        );
        assert_eq!(
            delivery_key("main", "example-user/exampleapp", "G1", "v0.3.2"),
            delivery_key("main", "EXAMPLE-USER/EXAMPLEAPP", "G1", "v0.3.2")
        );
        assert!(delivery_key("main", "a/b", "G", "t").starts_with(&repo_prefix("main", "A/B")));
        assert!(!baseline_key("main", "a/b").starts_with(&repo_prefix("main", "a/b")));
    }
}
