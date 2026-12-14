//! GitHub Release 新版本 APK 自动推送到 QQ 群。
//!
//! 流程：解析版本（webhook 载荷 / tag / `latest`）→ 过滤（草稿、预览 tag）→ 逐群幂等预检 →
//! 流式下载 APK 并校验 SHA-256 → 每群先发文字（失败改发链接去活化版本）→ 分片上传拿 `file_info`
//! → 发 `msg_type = 7` 文件消息；`.apk` 被拒时降级为不压缩 ZIP 再传一次；文件环节任何失败都不影响文字。
//!
//! 并发：全局互斥串行化，webhook 与轮询同时命中同一版本时，后到者会在幂等预检阶段被拦下。

pub mod admin_api;
pub mod command;
mod digest;
pub mod github;
mod notify;
pub mod poller;
pub mod report;
pub mod state;
mod upload;
mod zip_store;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bot_core::{ReleasePushConfig, is_valid_release_push_group_openid};
use chrono::{DateTime, Duration, FixedOffset, TimeZone, Utc};
use serde_json::Value;

use self::digest::{FileDigests, digest_file};
use self::github::{
    GithubAsset, GithubRelease, GithubReleaseClient, ReleaseList, find_assets, glob_match,
    is_skipped_tag, parse_asset_sha256_digest, parse_sha256_for, select_latest,
};
use self::notify::{PreparedReleaseNotice, prepare_release_notice, send_file_message, send_release_text};
pub use self::report::{AssetReport, ErrorReport, GroupReport, ReleasePushReport, UploadReport};
use self::state::{
    DeliveryRecord, DeliveryStatus, FileProgress, TextProgress, delivery_key, load_delivery,
    save_delivery,
};
use crate::state::HostState;

/// 单群文件上传/推送最大自动重试次数，避免永久权限错误在轮询中无限重试。
pub(crate) const MAX_FILE_RETRY_ATTEMPTS: u32 = 5;
/// 临时文件前缀：启动清理只删除带有此前缀的过期残余，绝不误伤目录中其他文件。
pub(crate) const TEMP_FILE_PREFIX: &str = "rp_";

/// 要推送的版本。
#[derive(Debug, Clone)]
pub enum ReleaseRef {
    /// 与轮询同规则：最近 10 个 Release 中按发布时间最新且通过过滤的那个。
    Latest,
    Tag(String),
    /// webhook 已携带的 Release 载荷。
    Release(Box<GithubRelease>),
}

impl ReleaseRef {
    /// 手动触发入口统一解析：省略或 `latest`（忽略大小写）表示最新版。
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Self::Latest,
            Some(s) if s.eq_ignore_ascii_case("latest") => Self::Latest,
            Some(s) => Self::Tag(s.to_owned()),
        }
    }
}

/// 推送目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushTarget {
    All,
    Test,
    Group(String),
}

/// 推送选项。
#[derive(Debug, Clone, Default)]
pub struct PushOptions {
    /// 越过预览 tag 过滤与幂等拦截。
    pub force: bool,
    /// 只解析版本与目标、预检幂等，不下载不发送。
    pub dry_run: bool,
    /// 触发来源（`webhook` / `poll` / `admin` / `command`），写入报告与幂等记录。
    pub trigger: String,
}

impl PushOptions {
    #[must_use]
    pub fn trigger(trigger: &str) -> Self {
        Self {
            trigger: trigger.to_owned(),
            ..Default::default()
        }
    }
}

/// 已下载并校验的待上传文件。
struct PreparedFile {
    temp: TempFile,
    file_name: String,
    digests: FileDigests,
}

/// 临时文件 RAII：任何分支（含 panic 展开）离开作用域都删除。
struct TempFile(PathBuf);

impl TempFile {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %self.0.display(), error = %err, "release_push: failed to remove temp file");
        }
    }
}

fn push_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// 执行一次发版推送并返回结构化报告（不会 panic，也不向上抛错，所有失败都写进报告）。
pub async fn run_release_push(
    state: &HostState,
    release_ref: ReleaseRef,
    target: PushTarget,
    opts: PushOptions,
) -> ReleasePushReport {
    let cfg = &state.config.release_push;
    let mut report = ReleasePushReport {
        bot_id: cfg.bot_id.clone(),
        repo: cfg.repo.clone(),
        trigger: opts.trigger.clone(),
        force: opts.force,
        dry_run: opts.dry_run,
        ..Default::default()
    };
    if !cfg.enabled {
        report.skipped = Some("module_disabled".to_owned());
        return report;
    }
    let _guard = push_lock().lock().await;

    let gh = match GithubReleaseClient::new(&state.config.github.api_base_url) {
        Ok(c) => c,
        Err(err) => {
            report.error = Some(err.to_string());
            return report;
        }
    };
    let release = match resolve_release(&gh, cfg, release_ref).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            report.skipped = Some("no_release".to_owned());
            return report;
        }
        Err(msg) => {
            report.error = Some(msg);
            return report;
        }
    };
    report.tag = Some(release.tag_name.clone());
    report.release_id = Some(release.id);
    report.release_name.clone_from(&release.name);

    if cfg.skip_drafts && release.draft {
        report.skipped = Some("draft".to_owned());
        return report;
    }
    if !opts.force && is_skipped_tag(&release.tag_name, &cfg.skip_tag_substrings) {
        report.skipped = Some("preview_tag".to_owned());
        return report;
    }
    let groups = match resolve_targets(cfg, &target) {
        Ok(g) => g,
        Err(msg) => {
            report.error = Some(msg);
            return report;
        }
    };

    let (apk, checksum) = find_assets(&release, &cfg.asset_glob);
    if apk.is_none() {
        let msg = format!("no asset matches `{}`; sending text only", cfg.asset_glob);
        tracing::warn!(tag = %release.tag_name, "release_push: {msg}");
        report.warnings.push(msg);
    }

    let now_utc = Utc::now();
    struct PendingGroup {
        gid: String,
        skip_text: bool,
        existing: Option<DeliveryRecord>,
    }
    let mut pending: Vec<PendingGroup> = Vec::new();
    for gid in groups {
        let key = delivery_key(&cfg.bot_id, &cfg.repo, &gid, &release.tag_name);
        if !opts.force
            && let Some(mut rec) = load_delivery(state, &key).await
        {
            // 若上次发送文字写完 `Sending` 占位后宿主即重启，按送达不确定落账且不再重发文字。
            if rec.text == TextProgress::Sending {
                rec.text = TextProgress::Uncertain;
                rec.updated_at = now_utc.to_rfc3339();
                save_delivery(state, &key, &rec).await;
            }
            if rec.file.is_done() {
                report.groups.push(GroupReport {
                    group_openid: gid,
                    skipped: Some("already_delivered".to_owned()),
                    status: Some(rec.status),
                    ..Default::default()
                });
                continue;
            }
            if rec.text.is_done() {
                let skip_reason = match rec.file {
                    FileProgress::AssetMissing if apk.is_none() => Some("already_text_only"),
                    FileProgress::QuotaExhausted
                        if rec
                            .next_file_retry_at
                            .as_deref()
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .is_some_and(|dt| now_utc < dt.with_timezone(&Utc)) =>
                    {
                        Some("file_quota_cooldown")
                    }
                    FileProgress::Failed if rec.file_attempts >= MAX_FILE_RETRY_ATTEMPTS => {
                        Some("file_retries_exhausted")
                    }
                    _ => None,
                };
                if let Some(reason) = skip_reason {
                    report.groups.push(GroupReport {
                        group_openid: gid,
                        skipped: Some(reason.to_owned()),
                        status: Some(rec.status),
                        ..Default::default()
                    });
                    continue;
                }
                pending.push(PendingGroup {
                    gid,
                    skip_text: true,
                    existing: Some(rec),
                });
                continue;
            }
            pending.push(PendingGroup {
                gid,
                skip_text: false,
                existing: Some(rec),
            });
            continue;
        }
        pending.push(PendingGroup {
            gid,
            skip_text: false,
            existing: None,
        });
    }
    if pending.is_empty() {
        report.skipped = Some("all_groups_done".to_owned());
        return report;
    }

    if opts.dry_run {
        report.asset = apk.map(|a| AssetReport {
            name: a.name.clone(),
            size: a.size,
            sha256: None,
            checksum: "not_downloaded".to_owned(),
        });
        report.groups.extend(pending.into_iter().map(|p| GroupReport {
            group_openid: p.gid,
            text_skipped_already_sent: p.skip_text,
            ..Default::default()
        }));
        return report;
    }

    let temp_dir = cfg.resolved_temp_dir(&state.config.storage.db_path);
    let prepared = match apk {
        Some(asset) => {
            match prepare_file(&gh, cfg, asset, checksum, &temp_dir, &mut report).await {
                Ok(p) => p,
                Err(()) => return report,
            }
        }
        None => None,
    };

    let notice = prepare_release_notice(
        state,
        &release,
        &cfg.repo,
        &cfg.mirror_url,
        apk.is_none(),
        cfg.summary_max_chars,
    )
    .await;
    let mut zip_cache: Option<Result<PreparedFile, ErrorReport>> = None;
    for p in pending {
        let ctx = GroupCtx {
            state,
            cfg,
            release: &release,
            notice: &notice,
            temp_dir: &temp_dir,
            trigger: &opts.trigger,
        };
        let gr = push_to_group(
            &ctx,
            p.gid,
            p.skip_text,
            p.existing,
            prepared.as_ref(),
            &mut zip_cache,
        )
        .await;
        report.groups.push(gr);
    }
    report
}

async fn resolve_release(
    gh: &GithubReleaseClient,
    cfg: &ReleasePushConfig,
    release_ref: ReleaseRef,
) -> Result<Option<GithubRelease>, String> {
    match release_ref {
        ReleaseRef::Release(rel) => {
            // webhook 在 `published` 瞬间可能还没挂上全部资产，缺 APK 时按 tag 再拉一次最新状态。
            if rel
                .assets
                .iter()
                .any(|a| glob_match(&cfg.asset_glob, &a.name))
            {
                return Ok(Some(*rel));
            }
            match gh.release_by_tag(&cfg.repo, &rel.tag_name).await {
                Ok(fresh) => Ok(Some(fresh)),
                Err(err) => {
                    tracing::warn!(tag = %rel.tag_name, error = %err, "release_push: refetch release failed; using webhook payload");
                    Ok(Some(*rel))
                }
            }
        }
        ReleaseRef::Tag(tag) => gh
            .release_by_tag(&cfg.repo, &tag)
            .await
            .map(Some)
            .map_err(|e| e.to_string()),
        ReleaseRef::Latest => match gh.list_releases(&cfg.repo, None).await {
            Ok(ReleaseList::Fresh { releases, .. }) => {
                Ok(select_latest(&releases, &cfg.skip_tag_substrings, cfg.skip_drafts).cloned())
            }
            Ok(ReleaseList::NotModified) => Err("unexpected 304 without If-None-Match".to_owned()),
            Err(err) => Err(err.to_string()),
        },
    }
}

fn resolve_targets(cfg: &ReleasePushConfig, target: &PushTarget) -> Result<Vec<String>, String> {
    let mut groups = match target {
        PushTarget::All => cfg.target_group_openids.clone(),
        PushTarget::Test => cfg.test_group_openid.iter().cloned().collect(),
        PushTarget::Group(gid) => vec![gid.trim().to_owned()],
    };
    groups.sort();
    groups.dedup();
    if groups.is_empty() {
        return Err(match target {
            PushTarget::All => "release_push.target_group_openids is empty",
            PushTarget::Test => "release_push.test_group_openid is not configured",
            PushTarget::Group(_) => "group_openid is empty",
        }
        .to_owned());
    }
    if let Some(bad) = groups
        .iter()
        .find(|g| !is_valid_release_push_group_openid(g))
    {
        return Err(format!("invalid group_openid `{bad}`"));
    }
    Ok(groups)
}

/// 下载 APK 并校验；返回 `Err(())` 表示版本级中止（已写入 `report.error`），
/// `Ok(None)` 表示文件不可用但文字照发。
async fn prepare_file(
    gh: &GithubReleaseClient,
    cfg: &ReleasePushConfig,
    asset: &GithubAsset,
    checksum: Option<&GithubAsset>,
    temp_dir: &Path,
    report: &mut ReleasePushReport,
) -> Result<Option<PreparedFile>, ()> {
    let mut asset_rep = AssetReport {
        name: asset.name.clone(),
        size: asset.size,
        sha256: None,
        checksum: "not_downloaded".to_owned(),
    };
    if asset.size > cfg.max_file_bytes {
        report.warnings.push(format!(
            "asset size {} exceeds max_file_bytes {}; sending text only",
            asset.size, cfg.max_file_bytes
        ));
        report.asset = Some(asset_rep);
        return Ok(None);
    }
    if let Err(err) = tokio::fs::create_dir_all(temp_dir).await {
        report
            .warnings
            .push(format!("cannot create temp dir: {err}; sending text only"));
        report.asset = Some(asset_rep);
        return Ok(None);
    }
    let temp = TempFile(temp_dir.join(format!(
        "{TEMP_FILE_PREFIX}{}.apk.part",
        uuid::Uuid::new_v4().simple()
    )));
    let digests = match gh
        .download_to_file(&asset.browser_download_url, temp.path(), cfg.max_file_bytes)
        .await
    {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!(asset = %asset.name, error = %err, "release_push: asset download failed; sending text only");
            report
                .warnings
                .push(format!("asset download failed: {err}; sending text only"));
            report.asset = Some(asset_rep);
            return Ok(None);
        }
    };
    asset_rep.size = digests.size;
    asset_rep.sha256 = Some(digests.sha256.clone());

    match verify_checksum(gh, asset, checksum, &digests.sha256).await {
        Ok(true) => asset_rep.checksum = "verified".to_owned(),
        Ok(false) => {
            asset_rep.checksum = "unavailable".to_owned();
            report
                .warnings
                .push("no checksum asset or digest published; integrity not verified".to_owned());
        }
        Err(msg) => {
            // 校验失败：整版中止，不推文字也不记幂等，等人工排查或下次重试。
            tracing::error!(asset = %asset.name, reason = %msg, "release_push: checksum verification failed; aborting release");
            asset_rep.checksum = "mismatch".to_owned();
            report.error = Some(format!("checksum_mismatch: {msg}"));
            report.asset = Some(asset_rep);
            return Err(());
        }
    }
    report.asset = Some(asset_rep);
    Ok(Some(PreparedFile {
        temp,
        file_name: asset.name.clone(),
        digests,
    }))
}

/// 校验资产完整性：同时核对 GitHub API 自带 `asset.digest` 与旁路 `.sha256`/`SHA256SUMS.txt`；
/// 任一存在且不一致即整版中止，两者都缺失才返回 `Ok(false)`。
async fn verify_checksum(
    gh: &GithubReleaseClient,
    asset: &GithubAsset,
    checksum: Option<&GithubAsset>,
    actual: &str,
) -> Result<bool, String> {
    let mut verified = false;
    if let Some(expected_digest) = parse_asset_sha256_digest(asset)? {
        if !expected_digest.eq_ignore_ascii_case(actual) {
            return Err(format!(
                "asset digest mismatch: expected {expected_digest}, got {actual}"
            ));
        }
        verified = true;
    }
    if let Some(sum_asset) = checksum {
        let text = gh
            .download_text(&sum_asset.browser_download_url)
            .await
            .map_err(|e| format!("cannot fetch `{}`: {e}", sum_asset.name))?;
        let expected = parse_sha256_for(&text, &asset.name)
            .ok_or_else(|| format!("`{}` has no entry for `{}`", sum_asset.name, asset.name))?;
        if !expected.eq_ignore_ascii_case(actual) {
            return Err(format!(
                "{} mismatch: expected {expected}, got {actual}",
                sum_asset.name
            ));
        }
        verified = true;
    }
    Ok(verified)
}

struct GroupCtx<'a> {
    state: &'a HostState,
    cfg: &'a ReleasePushConfig,
    release: &'a GithubRelease,
    notice: &'a PreparedReleaseNotice,
    temp_dir: &'a Path,
    trigger: &'a str,
}

async fn push_to_group(
    ctx: &GroupCtx<'_>,
    gid: String,
    skip_text: bool,
    existing: Option<DeliveryRecord>,
    prepared: Option<&PreparedFile>,
    zip_cache: &mut Option<Result<PreparedFile, ErrorReport>>,
) -> GroupReport {
    let bot_id = ctx.cfg.bot_id.as_str();
    let key = delivery_key(bot_id, &ctx.cfg.repo, &gid, &ctx.release.tag_name);
    let mut gr = GroupReport {
        group_openid: gid.clone(),
        text_skipped_already_sent: skip_text,
        ..Default::default()
    };

    let mut rec = existing.unwrap_or_else(|| DeliveryRecord {
        release_id: ctx.release.id,
        tag: ctx.release.tag_name.clone(),
        group_openid: gid.clone(),
        status: DeliveryStatus::TextOnly,
        trigger: ctx.trigger.to_owned(),
        file_name: None,
        updated_at: Utc::now().to_rfc3339(),
        text: TextProgress::None,
        text_msg_id: None,
        file: FileProgress::None,
        file_msg_id: None,
        file_attempts: 0,
        next_file_retry_at: None,
        last_file_error: None,
    });
    rec.trigger = ctx.trigger.to_owned();

    if !skip_text {
        // 先写 `Sending` 占位，保证发信过程中重启不会重发文字并二次消耗配额。
        rec.text = TextProgress::Sending;
        rec.updated_at = Utc::now().to_rfc3339();
        save_delivery(ctx.state, &key, &rec).await;

        let text = send_release_text(ctx.state, bot_id, &gid, ctx.notice).await;
        gr.text_sent = text.sent;
        gr.text_uncertain = text.uncertain;
        gr.text_msg_id = text.msg_id.clone();
        gr.text_defanged = text.defanged && text.sent;
        gr.text_errors = text.errors;

        rec.text = if text.sent {
            rec.text_msg_id = text.msg_id;
            TextProgress::Sent
        } else if text.uncertain {
            TextProgress::Uncertain
        } else {
            TextProgress::None
        };
        rec.updated_at = Utc::now().to_rfc3339();
        save_delivery(ctx.state, &key, &rec).await;
    }

    if let Some(file) = prepared {
        if let Some((info, name)) = upload_with_fallback(ctx, &gid, file, zip_cache, &mut gr).await
        {
            gr.file_info_obtained = true;
            match send_file_message(ctx.state, bot_id, &gid, &info).await {
                Ok(id) => {
                    gr.file_sent = true;
                    gr.file_msg_id = id.clone();
                    rec.file = FileProgress::Sent;
                    rec.file_msg_id = id;
                    rec.file_name = Some(name);
                    rec.last_file_error = None;
                    rec.next_file_retry_at = None;
                }
                Err((err, uncertain)) => {
                    log_file_failure(bot_id, &gid, &err);
                    if err.is_daily_capacity_limit() {
                        rec.file = FileProgress::QuotaExhausted;
                        rec.next_file_retry_at =
                            Some(next_beijing_midnight_utc(Utc::now()).to_rfc3339());
                    } else if uncertain {
                        rec.file = FileProgress::Uncertain;
                    } else {
                        rec.file = FileProgress::Failed;
                        rec.file_attempts = rec.file_attempts.saturating_add(1);
                    }
                    rec.last_file_error = Some(err.message.clone());
                    gr.file_error = Some(err);
                }
            }
        } else if let Some(err) = gr.file_error.as_ref() {
            if err.is_daily_capacity_limit() {
                rec.file = FileProgress::QuotaExhausted;
                rec.next_file_retry_at = Some(next_beijing_midnight_utc(Utc::now()).to_rfc3339());
            } else {
                rec.file = FileProgress::Failed;
                rec.file_attempts = rec.file_attempts.saturating_add(1);
            }
            rec.last_file_error = Some(err.message.clone());
        }
    } else if !rec.file.is_done() {
        rec.file = FileProgress::AssetMissing;
    }

    if rec.file.is_done() {
        rec.status = DeliveryStatus::Delivered;
        gr.status = Some(DeliveryStatus::Delivered);
    } else if rec.text.is_done() {
        rec.status = DeliveryStatus::TextOnly;
        gr.status = Some(DeliveryStatus::TextOnly);
    } else {
        gr.status = None;
    }

    if gr.status.is_some() || rec.file != FileProgress::None {
        rec.updated_at = Utc::now().to_rfc3339();
        save_delivery(ctx.state, &key, &rec).await;
    }
    gr
}

fn next_beijing_midnight_utc(now_utc: DateTime<Utc>) -> DateTime<Utc> {
    let cst = FixedOffset::east_opt(8 * 3600).expect("UTC+8 valid");
    let local_date = now_utc.with_timezone(&cst).date_naive();
    let next_midnight_local = local_date
        .succ_opt()
        .unwrap_or(local_date)
        .and_hms_opt(0, 0, 5)
        .expect("00:00:05 valid");
    cst.from_local_datetime(&next_midnight_local)
        .single()
        .map_or_else(|| now_utc + Duration::hours(24), |dt| dt.with_timezone(&Utc))
}

/// 先传原 APK；被 QQ 以格式/风控拒收且允许降级时改传 ZIP。成功返回 `(file_info, 文件名)`。
async fn upload_with_fallback(
    ctx: &GroupCtx<'_>,
    gid: &str,
    file: &PreparedFile,
    zip_cache: &mut Option<Result<PreparedFile, ErrorReport>>,
    gr: &mut GroupReport,
) -> Option<(String, String)> {
    let bot_id = ctx.cfg.bot_id.as_str();
    let client = match ctx.state.sender.client(bot_id) {
        Ok(c) => c,
        Err(err) => {
            gr.file_error = Some(ErrorReport::local("upload", err.to_string()));
            return None;
        }
    };
    let first = upload::upload_file_to_group(
        client,
        gid,
        file.temp.path(),
        &file.file_name,
        &file.digests,
    )
    .await;
    let err = match first {
        Ok(up) => {
            gr.uploads.push(UploadReport {
                file_name: file.file_name.clone(),
                zipped: false,
                file_info_obtained: true,
                error: None,
            });
            return Some((up.file_info, file.file_name.clone()));
        }
        Err(err) => err,
    };
    log_file_failure(bot_id, gid, &err);
    gr.uploads.push(UploadReport {
        file_name: file.file_name.clone(),
        zipped: false,
        file_info_obtained: false,
        error: Some(err.clone()),
    });
    if !(ctx.cfg.zip_fallback && err.is_format_rejection()) {
        gr.file_error = Some(err);
        return None;
    }

    gr.zip_fallback_used = true;
    if zip_cache.is_none() {
        *zip_cache = Some(build_zip(file, ctx.temp_dir, ctx.cfg.max_file_bytes).await);
    }
    let zip = match zip_cache.as_ref() {
        Some(Ok(z)) => z,
        Some(Err(e)) => {
            gr.file_error = Some(e.clone());
            return None;
        }
        None => return None,
    };
    match upload::upload_file_to_group(client, gid, zip.temp.path(), &zip.file_name, &zip.digests)
        .await
    {
        Ok(up) => {
            gr.uploads.push(UploadReport {
                file_name: zip.file_name.clone(),
                zipped: true,
                file_info_obtained: true,
                error: None,
            });
            Some((up.file_info, zip.file_name.clone()))
        }
        Err(err) => {
            log_file_failure(bot_id, gid, &err);
            gr.uploads.push(UploadReport {
                file_name: zip.file_name.clone(),
                zipped: true,
                file_info_obtained: false,
                error: Some(err.clone()),
            });
            gr.file_error = Some(err);
            None
        }
    }
}

async fn build_zip(
    file: &PreparedFile,
    temp_dir: &Path,
    max_bytes: u64,
) -> Result<PreparedFile, ErrorReport> {
    let zip_name = format!("{}.zip", file.file_name);
    let expected = zip_store::stored_zip_size(file.digests.size, &file.file_name);
    if expected > max_bytes {
        return Err(ErrorReport::local(
            "zip_fallback",
            format!("zip size {expected} exceeds max_file_bytes {max_bytes}"),
        ));
    }
    let temp = TempFile(temp_dir.join(format!(
        "{TEMP_FILE_PREFIX}{}.zip.part",
        uuid::Uuid::new_v4().simple()
    )));
    zip_store::write_stored_zip(file.temp.path(), &file.file_name, temp.path())
        .await
        .map_err(|e| ErrorReport::local("zip_fallback", format!("write zip failed: {e}")))?;
    let digests = digest_file(temp.path())
        .await
        .map_err(|e| ErrorReport::local("zip_fallback", format!("hash zip failed: {e}")))?;
    Ok(PreparedFile {
        temp,
        file_name: zip_name,
        digests,
    })
}

fn log_file_failure(bot_id: &str, gid: &str, err: &ErrorReport) {
    tracing::warn!(
        bot_id,
        group_openid = gid,
        stage = %err.stage,
        http_status = ?err.http_status,
        code = ?err.code,
        err_code = ?err.err_code,
        trace_id = ?err.trace_id,
        error = %err.message,
        "release_push: file delivery failed; text notice is unaffected"
    );
}

/// 记录一次推送结果（报告不含任何凭据，可整份输出）。
pub(crate) fn log_report(report: &ReleasePushReport) {
    let json = serde_json::to_string(report).unwrap_or_default();
    if report.error.is_some() {
        tracing::warn!(report = %json, "release_push finished with error");
    } else {
        tracing::info!(report = %json, "release_push finished");
    }
}

/// webhook 钩子：`release` + `published` 且仓库匹配时异步推送，不阻塞 webhook 200 返回。
pub(crate) fn on_github_webhook(state: &HostState, event: &str, payload: &Value) {
    let cfg = &state.config.release_push;
    if !cfg.enabled || event != "release" {
        return;
    }
    if payload.get("action").and_then(Value::as_str) != Some("published") {
        return;
    }
    let repo = payload
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !repo.eq_ignore_ascii_case(&cfg.repo) {
        return;
    }
    let release = match payload
        .get("release")
        .cloned()
        .map(serde_json::from_value::<GithubRelease>)
    {
        Some(Ok(r)) => r,
        Some(Err(err)) => {
            tracing::warn!(repo, error = %err, "release_push: cannot parse webhook release payload");
            return;
        }
        None => return,
    };
    tracing::info!(repo, tag = %release.tag_name, "release_push: release published webhook received");
    let state = state.clone();
    tokio::spawn(async move {
        let report = run_release_push(
            &state,
            ReleaseRef::Release(Box::new(release)),
            PushTarget::All,
            PushOptions::trigger("webhook"),
        )
        .await;
        log_report(&report);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_ref_parsing() {
        assert!(matches!(ReleaseRef::parse(None), ReleaseRef::Latest));
        assert!(matches!(ReleaseRef::parse(Some("  ")), ReleaseRef::Latest));
        assert!(matches!(
            ReleaseRef::parse(Some("LATEST")),
            ReleaseRef::Latest
        ));
        assert!(matches!(ReleaseRef::parse(Some("v0.3.2")), ReleaseRef::Tag(t) if t == "v0.3.2"));
    }

    #[test]
    fn target_resolution() {
        let cfg = ReleasePushConfig {
            target_group_openids: vec!["B".to_owned(), "A".to_owned(), "B".to_owned()],
            test_group_openid: Some("T".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            resolve_targets(&cfg, &PushTarget::All).unwrap(),
            vec!["A", "B"]
        );
        assert_eq!(resolve_targets(&cfg, &PushTarget::Test).unwrap(), vec!["T"]);
        assert!(resolve_targets(&cfg, &PushTarget::Group("../x".to_owned())).is_err());
        let empty = ReleasePushConfig::default();
        assert!(resolve_targets(&empty, &PushTarget::All).is_err());
        assert!(resolve_targets(&empty, &PushTarget::Test).is_err());
    }
}
