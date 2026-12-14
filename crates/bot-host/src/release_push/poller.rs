//! 轮询兜底：webhook 丢失或宿主停机期间发布的版本，靠定时拉 `releases?per_page=10` 补推。
//!
//! 首次上线且 KV 无任何记录时，默认只把当前最新版记为种子（已见），不推送，
//! 防止新部署把几天前的旧版本刷到群里。

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use tokio::task::JoinHandle;

use super::github::{GithubRelease, GithubReleaseClient, ReleaseList, is_skipped_tag, select_latest};
use super::state::{PollBaseline, load_baseline, save_baseline};
use super::{
    PushOptions, PushTarget, ReleasePushReport, ReleaseRef, TEMP_FILE_PREFIX, log_report,
    run_release_push,
};
use crate::state::HostState;

/// 启动后首轮轮询延迟：让宿主先完成插件拉起与网络就绪。
const FIRST_POLL_DELAY: Duration = Duration::from_secs(30);
/// 残留临时文件最短保留时长：只清理超过 1 小时且匹配 `rp_` 前缀的文件。
const STALE_TEMP_MAX_AGE: Duration = Duration::from_secs(3600);
/// `pending_tags` 上限：保留最近几个待补发版本即可，避免老版本无限积压。
const MAX_PENDING_TAGS: usize = 5;

/// 单轮轮询结果（供测试与日志）。
#[derive(Debug)]
pub enum PollOutcome {
    Disabled,
    NotModified,
    NoEligibleRelease,
    /// 首次运行仅记种子。
    Seeded {
        tag: String,
    },
    /// 最新版就是种子版本，无需推送。
    SeedIsLatest {
        tag: String,
    },
    Pushed(Box<ReleasePushReport>),
    Error(String),
}

/// 模块启用时启动后台任务：清理残留临时文件，并按间隔轮询（间隔为 0 时只做清理）。
pub fn spawn_background(state: HostState) -> Option<JoinHandle<()>> {
    let cfg = &state.config.release_push;
    if !cfg.enabled {
        return None;
    }
    let temp_dir = cfg.resolved_temp_dir(&state.config.storage.db_path);
    let interval = cfg.poll_interval_secs;
    Some(tokio::spawn(async move {
        cleanup_temp_dir(&temp_dir).await;
        if interval == 0 {
            return;
        }
        tokio::time::sleep(FIRST_POLL_DELAY).await;
        let mut etag: Option<String> = None;
        loop {
            match poll_once(&state, &mut etag).await {
                PollOutcome::Pushed(report) => log_report(&report),
                PollOutcome::Error(err) => {
                    tracing::warn!(error = %err, "release_push: poll failed");
                }
                PollOutcome::Seeded { tag } => {
                    tracing::info!(
                        tag,
                        "release_push: first run, seeded latest release without pushing"
                    );
                }
                other => tracing::debug!(outcome = ?other, "release_push: poll finished"),
            }
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    }))
}

/// 执行一轮轮询：独立维护发版水位线，支持首轮空基线安全初始化、停机多版本逐版补扫与仅文字群补发文件。
pub async fn poll_once(state: &HostState, etag: &mut Option<String>) -> PollOutcome {
    let cfg = &state.config.release_push;
    if !cfg.enabled {
        return PollOutcome::Disabled;
    }
    let gh = match GithubReleaseClient::new(&state.config.github.api_base_url) {
        Ok(c) => c,
        Err(err) => return PollOutcome::Error(err.to_string()),
    };
    let (releases, new_etag) = match gh.list_releases(&cfg.repo, etag.as_deref()).await {
        Ok(ReleaseList::NotModified) => return PollOutcome::NotModified,
        Ok(ReleaseList::Fresh { releases, etag }) => (releases, etag),
        Err(err) => return PollOutcome::Error(err.to_string()),
    };

    let latest = select_latest(&releases, &cfg.skip_tag_substrings, cfg.skip_drafts).cloned();
    let baseline = load_baseline(state, &cfg.bot_id, &cfg.repo).await;

    // 首次启动且不推送存量版本：无论当前列表是否为空，都必须初始化基线（且绝不看测试群记录）。
    if baseline.is_none() && !cfg.push_existing_on_first_run {
        let base = PollBaseline {
            initialized: true,
            last_tag: latest.as_ref().map(|r| r.tag_name.clone()),
            last_release_id: latest.as_ref().map(|r| r.id),
            last_published_at: latest.as_ref().and_then(|r| r.published_at.clone()),
            pending_tags: Vec::new(),
            updated_at: Utc::now().to_rfc3339(),
        };
        save_baseline(state, &cfg.bot_id, &cfg.repo, &base).await;
        *etag = new_etag;
        return match base.last_tag {
            Some(tag) => PollOutcome::Seeded { tag },
            None => PollOutcome::NoEligibleRelease,
        };
    }

    let mut base = baseline.unwrap_or_else(|| PollBaseline {
        initialized: true,
        updated_at: Utc::now().to_rfc3339(),
        ..Default::default()
    });

    // 收集比水位更新的合格版本（从旧到新顺序逐版补推，避免停机期间发多个正式版时漏掉中间版）。
    let mut newer: Vec<GithubRelease> = releases
        .iter()
        .filter(|r| !(cfg.skip_drafts && r.draft))
        .filter(|r| !is_skipped_tag(&r.tag_name, &cfg.skip_tag_substrings))
        .filter(|r| is_release_newer_than(&base, r))
        .cloned()
        .collect();
    newer.sort_by(|a, b| {
        a.published_at
            .as_deref()
            .unwrap_or("")
            .cmp(b.published_at.as_deref().unwrap_or(""))
            .then(a.id.cmp(&b.id))
    });

    let newer_tags: BTreeSet<String> = newer.iter().map(|r| r.tag_name.clone()).collect();
    let retry_tags: Vec<String> = base
        .pending_tags
        .iter()
        .filter(|t| !newer_tags.contains(*t))
        .cloned()
        .collect();

    if retry_tags.is_empty() && newer.is_empty() {
        *etag = new_etag;
        return match latest {
            Some(r) => PollOutcome::SeedIsLatest { tag: r.tag_name },
            None => PollOutcome::NoEligibleRelease,
        };
    }

    let mut all_settled = true;
    let mut next_pending: Vec<String> = Vec::new();
    let mut last_report: Option<ReleasePushReport> = None;

    for tag in retry_tags {
        let rep = run_release_push(
            state,
            ReleaseRef::Tag(tag.clone()),
            PushTarget::All,
            PushOptions::trigger("poll"),
        )
        .await;
        if !is_settled(&rep) {
            all_settled = false;
        }
        if needs_followup(&rep) {
            next_pending.push(tag);
        }
        last_report = Some(rep);
    }

    for rel in newer {
        let tag = rel.tag_name.clone();
        let rel_id = rel.id;
        let pub_at = rel.published_at.clone();
        let rep = run_release_push(
            state,
            ReleaseRef::Release(Box::new(rel)),
            PushTarget::All,
            PushOptions::trigger("poll"),
        )
        .await;
        if is_settled(&rep) {
            base.last_tag = Some(tag.clone());
            base.last_release_id = Some(rel_id);
            base.last_published_at = pub_at;
        } else {
            all_settled = false;
        }
        if needs_followup(&rep) {
            next_pending.push(tag);
        }
        last_report = Some(rep);
    }

    if next_pending.len() > MAX_PENDING_TAGS {
        let drop_n = next_pending.len() - MAX_PENDING_TAGS;
        next_pending.drain(..drop_n);
    }
    base.pending_tags = next_pending;
    base.updated_at = Utc::now().to_rfc3339();
    save_baseline(state, &cfg.bot_id, &cfg.repo, &base).await;

    if all_settled {
        *etag = new_etag;
    }
    match last_report {
        Some(rep) => PollOutcome::Pushed(Box::new(rep)),
        None => PollOutcome::NoEligibleRelease,
    }
}

fn is_release_newer_than(base: &PollBaseline, r: &GithubRelease) -> bool {
    if base.last_tag.as_deref() == Some(r.tag_name.as_str())
        || base.last_release_id == Some(r.id)
    {
        return false;
    }
    match (base.last_published_at.as_deref(), r.published_at.as_deref()) {
        (Some(bp), Some(rp)) => (rp, r.id) > (bp, base.last_release_id.unwrap_or(0)),
        (None, Some(_)) => true,
        _ => base.last_release_id.is_none_or(|bid| r.id > bid),
    }
}

/// 版本在部分群仍处于仅文字（配额冷却/缺失资产/待文件重试）时保留到下一轮轮询继续补发。
fn needs_followup(report: &ReleasePushReport) -> bool {
    if report.error.is_some() {
        return true;
    }
    report.groups.iter().any(|g| {
        matches!(g.skipped.as_deref(), Some("file_quota_cooldown"))
            || matches!(g.status, Some(super::state::DeliveryStatus::TextOnly))
                && !matches!(
                    g.skipped.as_deref(),
                    Some("file_retries_exhausted" | "already_delivered")
                )
    })
}

/// 本轮是否已落定：无版本级错误，且每个群都有结论（跳过或已记账）。
fn is_settled(report: &ReleasePushReport) -> bool {
    report.error.is_none() && report.groups.iter().all(|g| g.status.is_some())
}

/// 启动清理：只删除 `rp_` 前缀且修改时间超过 `STALE_TEMP_MAX_AGE` 的残留文件，绝不误伤目录中其它文件。
pub(crate) async fn cleanup_temp_dir(dir: &Path) {
    cleanup_temp_dir_with_age(dir, STALE_TEMP_MAX_AGE).await;
}

pub async fn cleanup_temp_dir_with_age(dir: &Path, max_age: Duration) {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return;
    };
    let now = SystemTime::now();
    let mut removed = 0u32;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if !name.starts_with(TEMP_FILE_PREFIX) {
            continue;
        }
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let expired = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if expired && tokio::fs::remove_file(entry.path()).await.is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(dir = %dir.display(), removed, "release_push: cleaned stale temp files");
    }
}
