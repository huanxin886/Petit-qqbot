//! 发版推送受保护 Admin API：`POST /admin/release-push/trigger`、`GET /admin/release-push/status`。
//!
//! 走现有 `admin` Bearer 常量时间鉴权；触发接口同步执行完整流水线并返回报告，
//! 大文件上传可能耗时数分钟，调用方（`scripts/release-push-test.sh`）需放宽超时。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use kastron::{
    AccessPolicy, ApiOk, KastronAppBuilder, KastronError, KastronQuery, KastronResult, RawRequest,
    RouteSpec, State,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::state::{load_baseline, recent_deliveries};
use super::{PushOptions, PushTarget, ReleasePushReport, ReleaseRef, log_report, run_release_push};
use crate::admin_access_routes::{read_json_body, record_audit, require_bot_id};
use crate::state::HostState;

#[derive(Debug, Clone, Serialize)]
struct AsyncPushJob {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<ReleasePushReport>,
}

fn async_jobs() -> &'static Mutex<HashMap<String, AsyncPushJob>> {
    static JOBS: OnceLock<Mutex<HashMap<String, AsyncPushJob>>> = OnceLock::new();
    JOBS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 挂载发版推送 Admin 路由。
pub fn mount_release_push_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    builder
        .route(
            RouteSpec::post(
                "admin.release_push.trigger",
                "/admin/release-push/trigger",
                admin.clone(),
            ),
            post_trigger,
        )
        .route(
            RouteSpec::get(
                "admin.release_push.status",
                "/admin/release-push/status",
                admin,
            ),
            get_status,
        )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerBody {
    #[serde(default)]
    bot_id: Option<String>,
    /// 省略或 `latest` 表示按轮询规则取最新版。
    #[serde(default)]
    tag: Option<String>,
    /// `test`（默认，最安全）/ `all` / `group`。
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    group_openid: Option<String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    dry_run: bool,
    /// 大包下载 + 分片上传可能超过网关 30s 响应头期限；置 true 立即返回 `job_id`，通过 `/status?job_id=...` 轮询报告。
    #[serde(default)]
    async_run: bool,
}

async fn post_trigger(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let cfg = &state.config.release_push;
    if !cfg.enabled {
        return Err(KastronError::conflict(
            "release_push module is disabled in host config",
        ));
    }
    let body: TriggerBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = require_bot_id(&state, body.bot_id.as_deref())?;
    if bot_id != cfg.bot_id {
        return Err(KastronError::bad_request(format!(
            "bot_id `{bot_id}` is not the release_push bot (`{}`)",
            cfg.bot_id
        )));
    }
    let target = match body
        .target
        .as_deref()
        .map(str::trim)
        .unwrap_or("test")
        .to_ascii_lowercase()
        .as_str()
    {
        "test" => PushTarget::Test,
        "all" => PushTarget::All,
        "group" => {
            let gid = body
                .group_openid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    KastronError::bad_request("`group_openid` is required when target = group")
                })?;
            PushTarget::Group(gid.to_owned())
        }
        other => {
            return Err(KastronError::bad_request(format!(
                "invalid target `{other}`: expected test|all|group"
            )));
        }
    };
    let opts = PushOptions {
        force: body.force,
        dry_run: body.dry_run,
        trigger: "admin".to_owned(),
    };
    let release_ref = ReleaseRef::parse(body.tag.as_deref());
    if body.async_run {
        let job_id = uuid::Uuid::new_v4().simple().to_string();
        {
            let mut map = async_jobs().lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 32 {
                map.retain(|_, v| v.status == "running");
            }
            map.insert(
                job_id.clone(),
                AsyncPushJob {
                    status: "running",
                    report: None,
                },
            );
        }
        let state_bg = state.clone();
        let bot_bg = bot_id.clone();
        let target_bg = target.clone();
        let jid = job_id.clone();
        tokio::spawn(async move {
            let report = run_release_push(&state_bg, release_ref, target_bg.clone(), opts).await;
            log_report(&report);
            record_audit(
                &state_bg,
                &bot_bg,
                "admin.release_push.trigger",
                report.tag.as_deref().unwrap_or("latest"),
                if report.error.is_some() { "error" } else { "ok" },
                json!({
                    "job_id": jid,
                    "target": format!("{target_bg:?}"),
                    "force": report.force,
                    "dry_run": report.dry_run,
                    "skipped": report.skipped,
                    "error": report.error,
                }),
            )
            .await;
            let mut map = async_jobs().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get_mut(&jid) {
                slot.status = "done";
                slot.report = Some(report);
            }
        });
        return Ok(ApiOk::new(json!({
            "accepted": true,
            "status": "running",
            "job_id": job_id,
        })));
    }

    let report = run_release_push(&state, release_ref, target.clone(), opts).await;
    log_report(&report);
    record_audit(
        &state,
        &bot_id,
        "admin.release_push.trigger",
        report.tag.as_deref().unwrap_or("latest"),
        if report.error.is_some() {
            "error"
        } else {
            "ok"
        },
        json!({
            "target": format!("{target:?}"),
            "force": report.force,
            "dry_run": report.dry_run,
            "skipped": report.skipped,
            "error": report.error,
        }),
    )
    .await;
    let value = serde_json::to_value(&report)
        .map_err(|e| KastronError::internal(format!("failed to encode report: {e}")))?;
    Ok(ApiOk::new(value))
}

#[derive(Debug, Default, Deserialize)]
struct StatusQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    job_id: Option<String>,
}

async fn get_status(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<StatusQuery>,
) -> KastronResult<ApiOk<Value>> {
    let cfg = &state.config.release_push;
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let job = q.job_id.as_deref().and_then(|id| {
        async_jobs()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    });
    let baseline = load_baseline(&state, &bot_id, &cfg.repo).await;
    let recent = recent_deliveries(&state, &bot_id, &cfg.repo, 20).await;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "job": job,
        "config": {
            "enabled": cfg.enabled,
            "bot_id": cfg.bot_id,
            "repo": cfg.repo,
            "asset_glob": cfg.asset_glob,
            "skip_tag_substrings": cfg.skip_tag_substrings,
            "skip_drafts": cfg.skip_drafts,
            "target_group_openids": cfg.target_group_openids,
            "test_group_openid": cfg.test_group_openid,
            "poll_interval_secs": cfg.poll_interval_secs,
            "push_existing_on_first_run": cfg.push_existing_on_first_run,
            "max_file_bytes": cfg.max_file_bytes,
            "zip_fallback": cfg.zip_fallback,
            "mirror_url": cfg.mirror_url,
        },
        "baseline": baseline,
        "recent": recent,
    })))
}
