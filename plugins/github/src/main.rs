//! `hx-plugin-github` Sidecar 进程入口。

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use bot_plugin_sdk::PluginRuntime;
use hx_plugin_github::build_plugin_app;
use hx_plugin_github::handlers::PluginContext;
use hx_plugin_github::poller::{
    DEFAULT_GITHUB_API_BASE, build_poller_http_client, validate_api_base_url,
};
use hx_plugin_github::store::GithubStore;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    match run().await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            // 意外断连返回非零退出码，确保触发宿主 Supervisor 的 `on_failure` 退避重启策略。
            warn!("hx-plugin-github disconnected without host.shutdown; exiting non-zero");
            ExitCode::FAILURE
        }
        Err(err) => {
            error!(error = %err, "hx-plugin-github exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let runtime = PluginRuntime::from_env()?;
    let db_path = runtime.config().data_dir.join("github.db");
    let store = GithubStore::open(&db_path)?;

    let raw_api_base = std::env::var("GITHUB_API_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_owned());
    let api_base = validate_api_base_url(&raw_api_base)?;

    let http = build_poller_http_client(Duration::from_secs(15))?;
    let ctx = PluginContext::new(store, http, api_base);
    let app = build_plugin_app(ctx.clone());

    info!(plugin_id = %runtime.config().plugin_id, db = %db_path.display(), "starting hx-plugin-github");
    let summary = runtime.run(app).await?;
    ctx.report_unflushed_workflow_batches();
    info!(graceful = summary.graceful, reason = ?summary.reason, "hx-plugin-github stopped");
    Ok(summary.graceful)
}
