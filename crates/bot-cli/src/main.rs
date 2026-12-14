//! `hx-qqbot-cli` 本地调试与运维 CLI：Ed25519 Webhook 签名回放、配置校验、HTML 离线预览导出、
//! 主密钥生成与 Admin API 远程控制。

#![forbid(unsafe_code)]

mod preview;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bot_core::{HostConfig, SecretCipher};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use qq_official_client::{
    HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_webhook_request,
};
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "hx-qqbot-cli",
    version = env!("CARGO_PKG_VERSION"),
    about = "Hx-qqbot local debugging & operations CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 使用 Ed25519 签名向宿主 `/webhook/qq/{bot_id}` 回放本地测试事件。
    Replay {
        /// 目标 Webhook 完整 URL（如 `http://127.0.0.1:8080/webhook/qq/main`）。
        #[arg(long)]
        url: String,
        /// Bot `app_secret`（仅在本地签名使用，绝不打印；`--unsigned` 或无签名的 `--kind verify` 可省略）。
        #[arg(long)]
        secret: Option<String>,
        /// Bot `app_id`（写入 `X-Bot-Appid` 请求头）。
        #[arg(long)]
        app_id: String,
        /// 构造的模拟载荷类型。
        #[arg(long, value_enum, default_value = "group-at")]
        kind: ReplayKind,
        /// 不附带 `X-Signature-Ed25519` / `X-Signature-Timestamp` 请求头（用于测试 QQ 官方无签名头 `op=13` 样例或负向验签测试）。
        #[arg(long)]
        unsigned: bool,
        /// 强制附带 Ed25519 签名头（对 `--kind verify` 默认无签名行为显式开启签名）。
        #[arg(long, conflicts_with = "unsigned")]
        signed: bool,
        /// 文本消息内容（`group-at` / `c2c` / `channel-at`）。
        #[arg(long, default_value = "/status")]
        text: String,
        /// 互动回调 `button_data`（`interaction`）。
        #[arg(long, default_value = "gh:approve:#r1")]
        data: String,
        /// 群 `group_openid` 或子频道 ID。
        #[arg(long, default_value = "GRP_DEMO_001")]
        group: String,
        /// 触发用户 `openid`。
        #[arg(long, default_value = "USER_DEMO_001")]
        user: String,
        /// 自定义事件 ID（默认自动生成 UUID）。
        #[arg(long)]
        event_id: Option<String>,
        /// 当 `--kind raw` 时读取的原始 JSON 文件路径。
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// 加载并校验宿主 TOML 配置，输出脱敏摘要。
    ValidateConfig {
        #[arg(short, long, default_value = "config/bot.toml")]
        config: PathBuf,
    },
    /// 离线导出 5 个大厂风 HTML 预览页与 `index.html` 导航页。
    ExportPreview {
        #[arg(short, long, default_value = "preview")]
        out: PathBuf,
    },
    /// 使用操作系统 CSPRNG 生成 32 字节（64 位 hex）AEAD 主密钥。
    GenKey,
    /// 调用受保护的宿主 `/admin/*` 管理接口。
    Admin {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        base_url: String,
        /// Admin Bearer 令牌（未传时自动读取环境变量 `HX_QQBOT__ADMIN_TOKEN`）。
        #[arg(long)]
        token: Option<String>,
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReplayKind {
    Verify,
    GroupAt,
    C2c,
    ChannelAt,
    Interaction,
    Raw,
}

#[derive(Debug, Subcommand)]
enum AdminAction {
    /// 列举所有托管插件状态。
    Plugins,
    /// 启动指定插件。
    Start { id: String },
    /// 停止指定插件。
    Stop { id: String },
    /// 重载指定插件。
    Reload { id: String },
    /// 查看插件最近诊断日志。
    Logs {
        id: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// 查询默认配额或指定目标配额用量。
    Quota {
        #[arg(long)]
        bot_id: Option<String>,
        #[arg(long)]
        target_kind: Option<String>,
        #[arg(long)]
        target_id: Option<String>,
    },
    /// 查询指定目标超额待读收件箱。
    Inbox {
        #[arg(long)]
        bot_id: String,
        #[arg(long)]
        target_kind: String,
        #[arg(long)]
        target_id: String,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// 列举最近审计日志。
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: u32,
    },
    /// 运行期动态调整宿主日志级别（`trace|debug|info|warn|error|off`）。
    LogLevel { level: String },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::GenKey => {
            let key = SecretCipher::generate_key_hex()?;
            println!("{}", key.as_str());
            eprintln!("# export HX_QQBOT_MASTER_KEY=<above_hex>  (keep secret, never commit)");
            Ok(())
        }
        Commands::ValidateConfig { config } => {
            let cfg = HostConfig::load_from_file(&config)?;
            let summary = json!({
                "valid": true,
                "config_path": config.display().to_string(),
                "bind_addr": cfg.server.bind_addr,
                "public_base_url": cfg.server.public_base_url,
                "oauth_ui_base_url": cfg.server.oauth_ui_base_url,
                "enable_openapi": cfg.server.enable_openapi,
                "admin_tokens_configured": cfg.server.admin_tokens.len(),
                "bots": cfg.bots.iter().map(|b| json!({
                    "id": b.id,
                    "app_id": b.app_id,
                    "sandbox": b.sandbox,
                    "enabled": b.enabled,
                    "default_render_mode": b.default_render_mode,
                    "has_inline_secret": b.app_secret.is_some(),
                    "app_secret_env": b.app_secret_env,
                })).collect::<Vec<_>>(),
                "quota": {
                    "group_monthly_limit": cfg.quota.group_monthly_limit,
                    "c2c_monthly_limit": cfg.quota.c2c_monthly_limit,
                    "channel_daily_limit": cfg.quota.channel_daily_limit,
                    "digest_window_secs": cfg.quota.digest_window_secs,
                    "overrides": cfg.quota.overrides.len(),
                },
                "routing": {
                    "guard_timeout_ms": cfg.routing.guard_timeout_ms,
                    "guard_fail_policy": cfg.routing.guard_fail_policy,
                    "default_session_ttl_secs": cfg.routing.default_session_ttl_secs,
                    "command_prefixes": cfg.routing.command_prefixes,
                    "respond_without_at": cfg.routing.respond_without_at,
                    "allow_bare_command": cfg.routing.allow_bare_command,
                },
                "github": {
                    "enabled": cfg.github.enabled,
                    "api_base_url": cfg.github.api_base_url,
                    "oauth_scopes": cfg.github.oauth_scopes,
                },
                "github_verify": {
                    "enabled": cfg.github_verify.enabled,
                    "api_base_url": cfg.github_verify.api_base_url,
                    "oauth_scopes": cfg.github_verify.oauth_scopes,
                    "public_repos_min": cfg.github_verify.public_repos_min,
                    "recent_days": cfg.github_verify.recent_days,
                    "recent_activity_min": cfg.github_verify.recent_activity_min,
                    "target_repos": cfg.github_verify.target_repos,
                    "include_dynamic_repos": cfg.github_verify.include_dynamic_repos,
                    "max_checked_repos": cfg.github_verify.max_checked_repos,
                },
                "super_admins_count": cfg.rbac.super_admins.len(),
                "rbac": {
                    "super_admins_count": cfg.rbac.super_admins.len(),
                    "admins_count": cfg.rbac.admins.len(),
                    "trusted_users_count": cfg.rbac.trusted_users.len(),
                },
                "access_control": {
                    "disabled_commands": cfg.access_control.disabled_commands,
                    "disabled_command_mode": cfg.access_control.disabled_command_mode,
                    "disabled_users_count": cfg.access_control.disabled_users.len(),
                    "disabled_groups_count": cfg.access_control.disabled_groups.len(),
                    "rules_count": cfg.access_control.rules.len(),
                },
                "rate_limit": {
                    "enabled": cfg.rate_limit.enabled,
                    "default_user_limit": cfg.rate_limit.default_user_limit,
                    "default_user_window_secs": cfg.rate_limit.default_user_window_secs,
                    "default_group_limit": cfg.rate_limit.default_group_limit,
                    "default_group_window_secs": cfg.rate_limit.default_group_window_secs,
                    "trusted_multiplier": cfg.rate_limit.trusted_multiplier,
                    "admin_multiplier": cfg.rate_limit.admin_multiplier,
                    "exempt_super_admin": cfg.rate_limit.exempt_super_admin,
                    "violation_ban_threshold": cfg.rate_limit.violation_ban_threshold,
                    "violation_ban_secs": cfg.rate_limit.violation_ban_secs,
                    "commands_count": cfg.rate_limit.commands.len(),
                },
                "master_key_env": cfg.storage.master_key_env,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::ExportPreview { out } => {
            let files = preview::export_all_previews(&out)?;
            println!(
                "Exported {} HTML preview files to `{}`:",
                files.len(),
                out.display()
            );
            for f in files {
                println!("  - {}", out.join(f).display());
            }
            Ok(())
        }
        Commands::Replay {
            url,
            secret,
            app_id,
            kind,
            unsigned,
            signed,
            text,
            data,
            group,
            user,
            event_id,
            file,
        } => {
            let now = Utc::now();
            let ts = now.timestamp().to_string();
            let ev_id = event_id.unwrap_or_else(|| format!("ev_{}", Uuid::new_v4().simple()));
            let raw_body = build_replay_body(kind, &ts, &ev_id, &text, &data, &group, &user, file)?;

            // `--kind verify` 默认按 QQ 官方无签名头样例发送；若显式传 `--signed` 或提供 `--secret` 且未传 `--unsigned` 则附签名头。
            let send_unsigned =
                unsigned || (matches!(kind, ReplayKind::Verify) && !signed && secret.is_none());

            let client = Client::builder().timeout(Duration::from_secs(15)).build()?;
            let t0 = Instant::now();
            let mut req = client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(HEADER_BOT_APPID, &app_id);

            if !send_unsigned {
                let sec = secret.as_deref().filter(|s| !s.is_empty()).ok_or(
                    "missing `--secret` (required unless `--unsigned` or unsigned `--kind verify`)",
                )?;
                let sig = sign_webhook_request(sec, &ts, &raw_body);
                req = req
                    .header(HEADER_TIMESTAMP, &ts)
                    .header(HEADER_SIGNATURE, &sig);
            }

            let resp = req.body(raw_body).send().await?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let status = resp.status();
            let resp_text = resp.text().await?;

            println!("HTTP {}  ({elapsed_ms:.1} ms)  event_id={ev_id}", status);
            if let Ok(parsed) = serde_json::from_str::<Value>(&resp_text) {
                println!("{}", serde_json::to_string_pretty(&parsed)?);
            } else {
                println!("{resp_text}");
            }
            if !status.is_success() {
                return Err(format!("webhook replay failed with status {status}").into());
            }
            Ok(())
        }
        Commands::Admin {
            base_url,
            token,
            action,
        } => {
            let resolved_token = token
                .or_else(|| std::env::var("HX_QQBOT__ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or("missing `--token` or environment variable `HX_QQBOT__ADMIN_TOKEN`")?;
            run_admin(&base_url, &resolved_token, action).await
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_replay_body(
    kind: ReplayKind,
    ts: &str,
    ev_id: &str,
    text: &str,
    data: &str,
    group: &str,
    user: &str,
    file: Option<PathBuf>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if matches!(kind, ReplayKind::Raw) {
        let path = file.ok_or("`--kind raw` requires `--file <path>`")?;
        return Ok(std::fs::read(path)?);
    }

    let rfc_ts = Utc::now().to_rfc3339();
    let msg_id = format!("msg_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let val = match kind {
        ReplayKind::Verify => json!({
            "op": 13,
            "d": {
                "plain_token": format!("pt_{}", &Uuid::new_v4().simple().to_string()[..12]),
                "event_ts": ts,
            }
        }),
        ReplayKind::GroupAt => json!({
            "op": 0,
            "id": ev_id,
            "t": "GROUP_AT_MESSAGE_CREATE",
            "d": {
                "id": msg_id,
                "content": text,
                "timestamp": rfc_ts,
                "group_openid": group,
                "author": { "member_openid": user }
            }
        }),
        ReplayKind::C2c => json!({
            "op": 0,
            "id": ev_id,
            "t": "C2C_MESSAGE_CREATE",
            "d": {
                "id": msg_id,
                "content": text,
                "timestamp": rfc_ts,
                "author": { "user_openid": user }
            }
        }),
        ReplayKind::ChannelAt => json!({
            "op": 0,
            "id": ev_id,
            "t": "AT_MESSAGE_CREATE",
            "d": {
                "id": msg_id,
                "channel_id": group,
                "guild_id": "GUILD_DEMO_001",
                "content": text,
                "timestamp": rfc_ts,
                "author": { "id": user, "username": "demo_user" }
            }
        }),
        ReplayKind::Interaction => json!({
            "op": 0,
            "id": ev_id,
            "t": "INTERACTION_CREATE",
            "d": {
                "id": format!("int_{}", &Uuid::new_v4().simple().to_string()[..12]),
                "type": 11,
                "scene": "group",
                "chat_type": 1,
                "timestamp": ts,
                "group_openid": group,
                "group_member_openid": user,
                "data": {
                    "type": 11,
                    "resolved": {
                        "button_id": "btn_demo",
                        "button_data": data,
                        "user_id": user
                    }
                }
            }
        }),
        ReplayKind::Raw => unreachable!(),
    };
    Ok(serde_json::to_vec(&val)?)
}

async fn run_admin(
    base_url: &str,
    token: &str,
    action: AdminAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let base = base_url.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(15)).build()?;

    let req = match action {
        AdminAction::Plugins => client.get(format!("{base}/admin/plugins")),
        AdminAction::Start { id } => client.post(format!("{base}/admin/plugins/{id}/start")),
        AdminAction::Stop { id } => client.post(format!("{base}/admin/plugins/{id}/stop")),
        AdminAction::Reload { id } => client.post(format!("{base}/admin/plugins/{id}/reload")),
        AdminAction::Logs { id, limit } => client
            .get(format!("{base}/admin/plugins/{id}/logs"))
            .query(&[("limit", limit)]),
        AdminAction::Quota {
            bot_id,
            target_kind,
            target_id,
        } => {
            let mut q = Vec::new();
            if let Some(b) = bot_id {
                q.push(("bot_id", b));
            }
            if let Some(k) = target_kind {
                q.push(("target_kind", k));
            }
            if let Some(t) = target_id {
                q.push(("target_id", t));
            }
            client.get(format!("{base}/admin/quota")).query(&q)
        }
        AdminAction::Inbox {
            bot_id,
            target_kind,
            target_id,
            limit,
        } => client.get(format!("{base}/admin/inbox")).query(&[
            ("bot_id", bot_id),
            ("target_kind", target_kind),
            ("target_id", target_id),
            ("limit", limit.to_string()),
        ]),
        AdminAction::Audit { limit } => client
            .get(format!("{base}/admin/audit"))
            .query(&[("limit", limit)]),
        AdminAction::LogLevel { level } => client
            .put(format!("{base}/admin/log-level"))
            .json(&json!({ "level": level })),
    };

    let resp = req.bearer_auth(token).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        println!("{}", serde_json::to_string_pretty(&parsed)?);
    } else {
        println!("{text}");
    }
    if !status.is_success() {
        return Err(format!("admin API returned HTTP {status}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_verify_supports_unsigned_default_and_explicit_flags() {
        // 官方无签名头 op=13 样例：省略 --secret 也能通过 CLI 解析
        let cli = Cli::try_parse_from([
            "hx-qqbot-cli",
            "replay",
            "--url",
            "http://127.0.0.1:8080/webhook/qq/main",
            "--app-id",
            "10203040",
            "--kind",
            "verify",
        ])
        .expect("parse verify without secret");
        match cli.command {
            Commands::Replay {
                kind,
                secret,
                unsigned,
                signed,
                ..
            } => {
                assert!(matches!(kind, ReplayKind::Verify));
                assert!(secret.is_none());
                assert!(!unsigned);
                assert!(!signed);
            }
            _ => panic!("expected replay"),
        }

        // 显式 --unsigned 允许与 --secret 共存（强制不附签名头）
        let cli_u = Cli::try_parse_from([
            "hx-qqbot-cli",
            "replay",
            "--url",
            "http://127.0.0.1:8080/webhook/qq/main",
            "--app-id",
            "10203040",
            "--secret",
            "s",
            "--kind",
            "verify",
            "--unsigned",
        ])
        .expect("parse explicit --unsigned");
        assert!(matches!(
            cli_u.command,
            Commands::Replay { unsigned: true, .. }
        ));

        // --unsigned 与 --signed 互斥
        assert!(
            Cli::try_parse_from([
                "hx-qqbot-cli",
                "replay",
                "--url",
                "http://127.0.0.1:8080/webhook/qq/main",
                "--app-id",
                "10203040",
                "--kind",
                "verify",
                "--unsigned",
                "--signed",
            ])
            .is_err()
        );
    }
}
