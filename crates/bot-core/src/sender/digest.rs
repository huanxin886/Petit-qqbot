//! 按 (bot_id, target_key, plugin_id) 合并主动通知的时间窗摘要缓冲区。

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use qq_official_types::{CardSpec, CardTone, MessageTarget};

/// 单条待聚合摘要条目。
#[derive(Debug, Clone)]
pub struct DigestNotice {
    pub title: String,
    pub summary: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct DigestBucket {
    bot_id: String,
    target: MessageTarget,
    plugin_id: String,
    window_started_at: DateTime<Utc>,
    items: Vec<DigestNotice>,
}

/// 按 `(bot_id, target_key, plugin_id)` 聚合的时间窗摘要缓冲区。
#[derive(Debug, Default)]
pub struct DigestBuffer {
    buckets: Mutex<HashMap<(String, String, String), DigestBucket>>,
}

impl DigestBuffer {
    /// 创建空缓冲区。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 推入一条待聚合通知，返回当前桶内累计条数。
    pub fn push(
        &self,
        bot_id: &str,
        target: MessageTarget,
        plugin_id: &str,
        title: impl Into<String>,
        summary: impl Into<String>,
        now: DateTime<Utc>,
    ) -> usize {
        let key = (bot_id.to_owned(), target.target_key(), plugin_id.to_owned());
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard.entry(key).or_insert_with(|| DigestBucket {
            bot_id: bot_id.to_owned(),
            target,
            plugin_id: plugin_id.to_owned(),
            window_started_at: now,
            items: Vec::new(),
        });
        bucket.items.push(DigestNotice {
            title: title.into(),
            summary: summary.into(),
            created_at: now,
        });
        bucket.items.len()
    }

    /// 取出已到达时间窗（`now - window_started_at >= window_secs`）的聚合卡片任务。
    pub fn drain_ready(
        &self,
        window_secs: u64,
        now: DateTime<Utc>,
    ) -> Vec<(String, String, MessageTarget, CardSpec)> {
        let window = Duration::seconds(i64::try_from(window_secs).unwrap_or(60));
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ready_keys: Vec<_> = guard
            .iter()
            .filter(|(_, b)| now.signed_duration_since(b.window_started_at) >= window)
            .map(|(k, _)| k.clone())
            .collect();
        ready_keys
            .into_iter()
            .filter_map(|k| guard.remove(&k))
            .map(build_digest_card)
            .collect()
    }

    /// 立即取出全部缓冲桶（用于优雅停机前刷盘）。
    pub fn drain_all(&self) -> Vec<(String, String, MessageTarget, CardSpec)> {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drain().map(|(_, b)| build_digest_card(b)).collect()
    }
}

fn build_digest_card(bucket: DigestBucket) -> (String, String, MessageTarget, CardSpec) {
    let count = bucket.items.len();
    let lines: Vec<String> = bucket
        .items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            if item.summary.trim().is_empty() {
                format!("{}. {}", idx + 1, item.title.trim())
            } else {
                format!(
                    "{}. {} — {}",
                    idx + 1,
                    item.title.trim(),
                    item.summary.trim()
                )
            }
        })
        .collect();

    let card = CardSpec::builder(format!("{count} 条聚合通知摘要"))
        .tone(CardTone::Info)
        .eyebrow(format!("{} · 消息汇总", bucket.plugin_id))
        .badge(format!("{count} 条"))
        .summary_quote("为节省 QQ 主动消息配额，宿主已合并时间窗内的多条通知。")
        .body(lines.join("\n"))
        .footnote(format!(
            "来源 {} · 窗口起始 {}",
            bucket.plugin_id,
            bucket.window_started_at.format("%Y-%m-%d %H:%M UTC")
        ))
        .build();

    (bucket.plugin_id, bucket.bot_id, bucket.target, card)
}
