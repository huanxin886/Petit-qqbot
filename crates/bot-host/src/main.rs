//! `hx-qqbot-host` 宿主可执行入口：加载配置、初始化日志、拉起 Sidecar 插件并运行 Kastron 网关。

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use bot_core::HostConfig;
use bot_host::{HOST_VERSION, HostRuntime, build_kastron_app};
use clap::Parser;
use kastron::{KastronServer, LevelFilter, LoggingConfig, try_init_logging};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(name = "hx-qqbot-host", version = HOST_VERSION, about = "Hx-qqbot QQ Official Bot Host Gateway")]
struct Args {
    /// 宿主 TOML 配置文件路径（默认 `config/bot.toml`）。
    #[arg(short, long, default_value = "config/bot.toml")]
    config: PathBuf,
    /// 启动时跳过自动拉起 `plugins/` 下的 Sidecar 子进程（便于纯网关调试）。
    #[arg(long)]
    no_plugins: bool,
    /// 初始日志级别（`trace|debug|info|warn|error|off`；未传时兼容读取环境变量 `RUST_LOG`）。
    #[arg(long)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();
    let raw_level = args
        .log_level
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("RUST_LOG")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "info".to_owned());
    let level = parse_level(&raw_level);
    let log_handle = try_init_logging(LoggingConfig::compact().with_level(level)).ok();

    let config = HostConfig::load_from_file(&args.config)?;
    let bind_addr: SocketAddr = config.server.bind_addr.parse()?;
    let master_key = config.storage.resolve_master_key()?;
    let media_secret = std::env::var(&config.media.signing_secret_env)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(String::into_bytes);

    let runtime = HostRuntime::bootstrap(config, *master_key, media_secret, log_handle).await?;
    tracing::info!(
        version = HOST_VERSION,
        public_bind = %bind_addr,
        internal_rpc = %runtime.state.rpc_ws_url,
        internal_media = %runtime.state.media_http_url,
        bots = runtime.state.bots.len(),
        "Hx-qqbot host runtime initialized"
    );

    if !args.no_plugins {
        let manifests = runtime.state.supervisor.discover_and_load()?;
        tracing::info!(
            count = manifests.len(),
            "discovered enabled sidecar plugins"
        );
        let results = runtime.state.supervisor.start_all().await;
        for (id, res) in results {
            if let Err(err) = res {
                tracing::error!(plugin_id = %id, error = %err, "failed to start sidecar plugin");
            }
        }
    }

    let app = build_kastron_app(runtime.state.clone())?;
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "Kastron public HTTP gateway listening");

    KastronServer::new(listener, app)
        .drain_timeout(Duration::from_secs(10))
        .run_with_graceful_shutdown(shutdown_signal())
        .await?;

    tracing::info!("public HTTP gateway drained; shutting down sidecars and store");
    runtime.shutdown("host_shutdown").await;
    Ok(())
}

fn parse_level(raw: &str) -> LevelFilter {
    // 兼容单级别（`debug`）及 `RUST_LOG` 风格指令（如 `bot_host=debug,warn`）。
    let trimmed = raw.trim();
    if let Some(direct) = parse_level_token(trimmed) {
        return direct;
    }
    for part in trimmed.split(',').rev() {
        let token = part.trim().rsplit('=').next().unwrap_or("").trim();
        if let Some(parsed) = parse_level_token(token) {
            return parsed;
        }
    }
    LevelFilter::INFO
}

fn parse_level_token(token: &str) -> Option<LevelFilter> {
    match token.to_ascii_lowercase().as_str() {
        "trace" => Some(LevelFilter::TRACE),
        "debug" => Some(LevelFilter::DEBUG),
        "info" => Some(LevelFilter::INFO),
        "warn" | "warning" => Some(LevelFilter::WARN),
        "error" => Some(LevelFilter::ERROR),
        "off" => Some(LevelFilter::OFF),
        _ => None,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_level_supports_plain_and_rust_log_directives() {
        assert_eq!(parse_level("debug"), LevelFilter::DEBUG);
        assert_eq!(parse_level("WARN"), LevelFilter::WARN);
        assert_eq!(parse_level("bot_host=trace"), LevelFilter::TRACE);
        assert_eq!(parse_level("hyper=warn,bot_host=debug"), LevelFilter::DEBUG);
        assert_eq!(parse_level("unknown"), LevelFilter::INFO);
    }
}
