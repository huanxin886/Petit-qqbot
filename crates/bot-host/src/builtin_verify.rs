//! 宿主内置 `/ping` 指令卡片与 `/gh` 只读 GitHub 校验兜底子命令。

use std::time::{Duration, Instant};

use bot_identity_github::{GithubIdentityError, user_short_code_scope};
use bot_rpc_schema::{EventEnvelope, GithubVerifyRecord, VerifyPassReason};
use chrono::{DateTime, FixedOffset, Utc};
use qq_official_client::TokenStatus;
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget};

use crate::state::{HOST_VERSION, HostState};

/// `/ping` 实时探测 QQ OpenAPI 的超时上限（超时优雅降级，绝不阻断回复）。
const PING_API_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// `/ping` 实时探测结果（含 QQ OpenAPI RTT 与 `AccessToken` 缓存健康度）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingProbeResult {
    /// 实测 `GET /users/@me` 往返延迟（毫秒）。
    pub api_rtt_ms: Option<u64>,
    /// 探测失败或超时时的中文降级说明（如 `"探测超时"` / `"不可达"`）。
    pub api_probe_note: Option<String>,
    /// 当前 Bot 的 `AccessToken` 缓存只读状态。
    pub token_status: Option<TokenStatus>,
}

/// 对当前 `bot_id` 的 `QqClient` 执行带 3 秒超时的轻量只读 `GET /users/@me` 探活，
/// 采集真实 QQ 接口 RTT 与 `AccessToken` 缓存健康状态。
pub async fn probe_qq_ping(state: &HostState, bot_id: &str) -> PingProbeResult {
    let Ok(client) = state.sender.client(bot_id) else {
        return PingProbeResult {
            api_rtt_ms: None,
            api_probe_note: Some("不可达".to_owned()),
            token_status: None,
        };
    };

    let started = Instant::now();
    let probe = tokio::time::timeout(PING_API_PROBE_TIMEOUT, client.get_me()).await;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let token_status = Some(client.token_status());

    match probe {
        Ok(Ok(_)) => PingProbeResult {
            api_rtt_ms: Some(elapsed_ms),
            api_probe_note: None,
            token_status,
        },
        Ok(Err(err)) => {
            tracing::debug!(bot_id, error = %err, "ping get_me probe failed");
            PingProbeResult {
                api_rtt_ms: None,
                api_probe_note: Some("不可达".to_owned()),
                token_status,
            }
        }
        Err(_) => {
            tracing::debug!(bot_id, "ping get_me probe timed out");
            PingProbeResult {
                api_rtt_ms: None,
                api_probe_note: Some("探测超时".to_owned()),
                token_status,
            }
        }
    }
}

/// 构造内置 `/ping` 卡片（无外部实时探测数据的同步版本，兼容纯单元测试调用）。
#[must_use]
pub fn build_ping_card(envelope: &EventEnvelope, now: DateTime<Utc>) -> CardSpec {
    build_ping_card_with_probe(envelope, now, None)
}

/// 构造增强版 `/ping` 卡片（包含微秒级处理耗时、真实 QQ 接口延迟、凭证缓存状态与中文视图）。
#[must_use]
pub fn build_ping_card_with_probe(
    envelope: &EventEnvelope,
    now: DateTime<Utc>,
    probe: Option<&PingProbeResult>,
) -> CardSpec {
    let user_id = envelope
        .actor_openid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");

    let shanghai = FixedOffset::east_opt(8 * 3600).expect("UTC+8 fixed offset is always valid");
    let local_time = now
        .with_timezone(&shanghai)
        .format("%Y-%m-%d %H:%M:%S +08:00")
        .to_string();

    let proc_us = DateTime::parse_from_rfc3339(envelope.received_at.trim())
        .ok()
        .and_then(|rx| {
            now.signed_duration_since(rx.with_timezone(&Utc))
                .num_microseconds()
        })
        .map(|us| us.max(0))
        .unwrap_or(0);
    let proc_label = format_latency_us(proc_us);

    let badge = probe
        .and_then(|p| p.api_rtt_ms)
        .map(|ms| format!("{ms} ms"))
        .unwrap_or_else(|| proc_label.clone());

    let mut builder = CardSpec::builder("Pong · 服务在线")
        .tone(CardTone::Success)
        .badge(badge)
        .code_field("处理耗时", proc_label);

    if let Some(p) = probe {
        let api_label = match p.api_rtt_ms {
            Some(ms) => format!("{ms} ms"),
            None => p
                .api_probe_note
                .clone()
                .unwrap_or_else(|| "不可达".to_owned()),
        };
        builder = builder
            .code_field("QQ 接口延迟", api_label)
            .code_field("凭证缓存", format_token_status(p.token_status));
    }

    builder = builder.code_field("用户 ID", user_id);

    let eff_level = envelope.effective_actor_level();
    if eff_level.is_admin() {
        builder = builder
            .code_field("当前身份", eff_level.display_zh())
            .footnote(format!(
                "{local_time} · 已拥有管理员权限 · /help 查看完整菜单"
            ));
    } else {
        builder = builder.footnote(format!("{local_time} · 发送 /help 查看可用指令"));
    }

    builder = builder.action_row(vec![
        CardButton::callback("ping_retry", "再次测速", "host:ping").primary(),
        CardButton::callback("ping_status", "运行状态", "host:status"),
        CardButton::callback("ping_help", "帮助菜单", "host:help"),
    ]);

    builder.build()
}

/// 构造全中文 `/status` 运行状态卡片（区分普通成员精简视图与管理员完整统计视图）。
pub async fn build_status_card(state: &HostState, bot_id: &str, is_admin: bool) -> CardSpec {
    let statuses = state.supervisor.list_statuses();
    let total = statuses.len();
    let running = statuses
        .iter()
        .filter(|s| matches!(s.state, bot_supervisor::PluginState::Running))
        .count();
    let failed = statuses
        .iter()
        .filter(|s| matches!(s.state, bot_supervisor::PluginState::Failed))
        .count();
    let uptime = format_duration_zh(state.started_at.elapsed().as_secs());

    let (tone, badge) = if failed > 0 {
        (CardTone::Warning, "降级")
    } else {
        (CardTone::Success, "正常")
    };

    let shanghai = FixedOffset::east_opt(8 * 3600).expect("UTC+8 fixed offset is always valid");
    let now_cn = Utc::now()
        .with_timezone(&shanghai)
        .format("%Y-%m-%d %H:%M:%S +08:00");

    if !is_admin {
        let health = if failed > 0 {
            "部分异常"
        } else {
            "运行正常"
        };
        return CardSpec::builder("运行状态")
            .tone(tone)
            .badge(badge)
            .code_field("状态", health)
            .code_field("运行时长", uptime)
            .code_field("在线插件", format!("{running} / {total}"))
            .action_row(vec![
                CardButton::callback("st_refresh", "刷新状态", "host:status").primary(),
                CardButton::callback("st_ping", "延迟探测", "host:ping"),
                CardButton::callback("st_help", "帮助菜单", "host:help"),
            ])
            .footnote(format!("{now_cn} · 发送 /help 查看可用指令"))
            .build();
    }

    let metrics = state
        .store
        .get_host_metrics_summary(Some(bot_id))
        .await
        .unwrap_or_default();
    let rtt_text = state
        .sender
        .client(bot_id)
        .ok()
        .and_then(|c| c.last_api_rtt_ms())
        .map_or_else(|| "暂无记录".to_owned(), |ms| format!("{ms} ms"));

    CardSpec::builder("运行状态")
        .tone(tone)
        .badge(badge)
        .code_field("版本", format!("v{HOST_VERSION}"))
        .code_field("运行时长", uptime)
        .code_field(
            "在线插件",
            format!("运行 {running} · 异常 {failed} · 总计 {total}"),
        )
        .code_field(
            "收发消息",
            format!(
                "收 {} 条 · 发 {} 条",
                metrics.msg_received, metrics.msg_sent
            ),
        )
        .code_field(
            "运行统计",
            format!(
                "报错 {} · 跳过 {} · 警告 {}",
                metrics.errors, metrics.skipped, metrics.warnings
            ),
        )
        .code_field(
            "安装规模",
            format!(
                "用户 {} · 群聊 {}",
                metrics.installed_users, metrics.installed_groups
            ),
        )
        .code_field("接口延迟", rtt_text)
        .action_row(vec![
            CardButton::callback("st_refresh", "刷新状态", "host:status").primary(),
            CardButton::callback("st_ping", "延迟探测", "host:ping"),
            CardButton::callback("st_stats", "今日统计", "host:stats:today"),
        ])
        .action_row(vec![
            CardButton::callback("st_rl", "速率限制", "host:rl:list"),
            CardButton::callback("st_cmd", "禁用规则", "host:cmd:list"),
            CardButton::callback("st_bans", "封禁列表", "host:ban:list"),
        ])
        .footnote(format!("{now_cn} · 管理员完整视图"))
        .build()
}

fn format_duration_zh(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        format!("{days}天 {hours}小时 {mins}分")
    } else if hours > 0 {
        format!("{hours}小时 {mins}分 {secs}秒")
    } else if mins > 0 {
        format!("{mins}分 {secs}秒")
    } else {
        format!("{secs}秒")
    }
}

fn format_latency_us(micros: i64) -> String {
    let clamped = micros.max(0);
    if clamped < 10_000 {
        let tenths = clamped / 100;
        format!("{}.{} ms", tenths / 10, tenths % 10)
    } else {
        format!("{} ms", clamped / 1000)
    }
}

fn format_token_status(status: Option<TokenStatus>) -> String {
    match status {
        Some(TokenStatus {
            cached: true,
            expires_in_secs: Some(secs),
        }) if secs >= 60 => format!("有效 · 余 {} 分", secs / 60),
        Some(TokenStatus {
            cached: true,
            expires_in_secs: Some(secs),
        }) => format!("有效 · 余 {secs} 秒"),
        Some(TokenStatus { cached: true, .. }) => "有效".to_owned(),
        _ => "未缓存".to_owned(),
    }
}

/// 尝试处理 `/gh`（`/github`）下的只读校验兜底子命令（`verify` / `verify-confirm` / `check` / `verify-repo`）。
///
/// 独立于主 `[github].enabled`，仅依赖 `[github_verify]` 开关。
pub(crate) async fn try_handle_builtin_verify_subcmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: &MessageTarget,
    sub: &str,
    rest_args: Vec<&str>,
) -> Option<CardSpec> {
    match sub {
        "verify" => Some(cmd_verify(state, bot_id, actor, target).await),
        "verify-confirm" | "vconfirm" => {
            Some(cmd_verify_confirm(state, bot_id, actor, rest_args.first().copied()).await)
        }
        "check" => Some(cmd_verify_check(state, bot_id, actor, rest_args.first().copied()).await),
        "verify-repo" | "verify-repos" | "vrepo" => {
            Some(cmd_verify_repo(state, bot_id, actor, &rest_args).await)
        }
        _ => None,
    }
}

async fn cmd_verify(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: &MessageTarget,
) -> CardSpec {
    if !state.github_verify.is_enabled() {
        return err_card("宿主未启用只读 GitHub 校验通道（请在配置中启用 [github_verify]）。");
    }
    let is_group = !matches!(target, MessageTarget::C2c { .. });
    let scope = if is_group {
        user_short_code_scope(actor)
    } else {
        format!("c2c:{actor}")
    };
    match state
        .github_verify
        .start_verify(bot_id, actor, is_group, Some(&scope), &[])
        .await
    {
        Ok(out) => {
            let hint = if out.require_short_code {
                "群聊验证模式：完成只读授权且核验通过后，复制 6 位短码发送 /gh verify-confirm <短码>。"
            } else {
                "私聊验证模式：打开链接完成只读授权后将自动保存校验状态。"
            };
            CardSpec::builder("验证 GitHub 身份")
                .tone(CardTone::Info)
                .badge(if out.require_short_code {
                    "短码确认"
                } else {
                    "私聊直连"
                })
                .summary_quote(hint)
                .code_field("待检仓库数", out.target_repos_count.to_string())
                .code_field("过期时间", out.expires_at)
                .action_row(vec![
                    CardButton::link("gh_verify_go", "前往验证", out.authorize_url).primary(),
                ])
                .footnote("仅申请只读权限，令牌核验后立即销毁不落盘")
                .build()
        }
        Err(e) => err_card(&format!("发起只读校验失败：{e}")),
    }
}

async fn cmd_verify_confirm(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    code: Option<&str>,
) -> CardSpec {
    if !state.github_verify.is_enabled() {
        return err_card("宿主未启用只读 GitHub 校验通道（[github_verify]）。");
    }
    let Some(code) = code else {
        return usage_card("/gh verify-confirm <6位短码>");
    };
    match state
        .github_verify
        .confirm_verify_code(bot_id, actor, code)
        .await
    {
        Ok(rec) => render_verify_record_card(&rec),
        Err(GithubIdentityError::InvalidShortCode { remaining_attempts }) => {
            let hint = remaining_attempts
                .map(|r| format!("（剩余尝试次数：{r}）"))
                .unwrap_or_default();
            err_card(&format!("校验短码无效、格式错误或已过期{hint}"))
        }
        Err(GithubIdentityError::ShortCodeLocked) => {
            err_card("连续输错次数超限，当前校验短码已作废，请重新发送 /gh verify。")
        }
        Err(e) => err_card(&format!("确认校验短码失败：{e}")),
    }
}

async fn cmd_verify_check(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target_openid: Option<&str>,
) -> CardSpec {
    let query_id = target_openid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(actor);
    if query_id != actor && !state.is_admin(bot_id, actor).await {
        return denied_card("/gh check");
    }
    match state.github_verify.verify_status(bot_id, query_id).await {
        Ok(st) => match st.record {
            Some(rec) => render_verify_record_card(&rec),
            None => CardSpec::builder("尚未完成 GitHub 校验")
                .tone(CardTone::Neutral)
                .badge("未校验")
                .summary_quote("当前账号还没有只读 GitHub 身份校验记录。")
                .action_row(vec![
                    CardButton::command("gh_verify_cmd", "开始校验", "/gh verify").primary(),
                ])
                .footnote("仅申请只读权限，令牌校验后即销毁")
                .build(),
        },
        Err(e) => err_card(&format!("查询校验状态失败：{e}")),
    }
}

async fn cmd_verify_repo(state: &HostState, bot_id: &str, actor: &str, args: &[&str]) -> CardSpec {
    let action = args.first().copied().unwrap_or("list").to_ascii_lowercase();
    match action.as_str() {
        "list" | "ls" => match state.github_verify.list_repos().await {
            Ok(list) => {
                let body = if list.effective_repos.is_empty() {
                    "当前未配置任何绑定校验仓库。".to_owned()
                } else {
                    list.effective_repos
                        .iter()
                        .enumerate()
                        .map(|(i, r)| format!("{}. {r}", i + 1))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                CardSpec::builder("校验绑定仓库白名单")
                    .tone(CardTone::Info)
                    .badge(format!("{} 个", list.effective_repos.len()))
                    .body(body)
                    .code_field("静态配置", list.static_repos.len().to_string())
                    .code_field("动态表", list.dynamic_repos.len().to_string())
                    .footnote("管理员可用 /gh verify-repo add|remove <owner/repo>")
                    .build()
            }
            Err(e) => err_card(&format!("查询校验仓库失败：{e}")),
        },
        "add" => {
            if !state.is_admin(bot_id, actor).await {
                return denied_card("/gh verify-repo add");
            }
            let Some(repo) = args.get(1).copied() else {
                return usage_card("/gh verify-repo add <owner/repo>");
            };
            match state
                .github_verify
                .add_repo(repo, Some("manual"), Some(actor))
                .await
            {
                Ok(res) => CardSpec::builder(if res.changed {
                    "已添加校验仓库"
                } else {
                    "仓库已在白名单中"
                })
                .tone(CardTone::Success)
                .badge(format!("{} 个", res.effective_repos.len()))
                .code_field("仓库", repo.trim().to_ascii_lowercase())
                .build(),
                Err(e) => err_card(&format!("添加失败：{e}")),
            }
        }
        "remove" | "rm" | "del" => {
            if !state.is_admin(bot_id, actor).await {
                return denied_card("/gh verify-repo remove");
            }
            let Some(repo) = args.get(1).copied() else {
                return usage_card("/gh verify-repo remove <owner/repo>");
            };
            match state
                .github_verify
                .remove_repo(repo, Some("manual"), Some(actor))
                .await
            {
                Ok(res) => CardSpec::builder(if res.changed {
                    "已移除校验仓库"
                } else {
                    "动态表中未找到该仓库"
                })
                .tone(if res.changed {
                    CardTone::Success
                } else {
                    CardTone::Neutral
                })
                .badge(format!("{} 个", res.effective_repos.len()))
                .code_field("仓库", repo.trim().to_ascii_lowercase())
                .footnote("静态 bot.toml 中声明的仓库需修改配置文件")
                .build(),
                Err(e) => err_card(&format!("移除失败：{e}")),
            }
        }
        _ => usage_card("/gh verify-repo list|add <owner/repo>|remove <owner/repo>"),
    }
}

fn render_verify_record_card(rec: &GithubVerifyRecord) -> CardSpec {
    let reason_label = match rec.pass_reason {
        VerifyPassReason::Both => "活跃开发者 + 绑定仓库",
        VerifyPassReason::ActiveDeveloper => "活跃开发者",
        VerifyPassReason::BoundRepoContributor => "绑定仓库贡献",
        VerifyPassReason::None => "未达标",
    };
    let mut b = CardSpec::builder(format!(
        "{} · @{}",
        if rec.passed {
            "校验通过"
        } else {
            "暂未通过"
        },
        rec.github_login
    ))
    .tone(if rec.passed {
        CardTone::Success
    } else {
        CardTone::Warning
    })
    .badge(if rec.passed { "通过" } else { "未达标" })
    .code_field("通过路径", reason_label)
    .code_field("公开仓库", rec.public_repos.to_string())
    .code_field(
        format!("近 {} 天 PR/Issue", rec.recent_days),
        format!(
            "{} PR / {} Issue",
            rec.recent_pr_count, rec.recent_issue_count
        ),
    );

    if !rec.matched_repos.is_empty() {
        let lines: Vec<String> = rec
            .matched_repos
            .iter()
            .map(|m| {
                let star = if m.starred { "Star " } else { "" };
                format!(
                    "- {} ({}{} PR / {} Issue)",
                    m.repo, star, m.pr_count, m.issue_count
                )
            })
            .collect();
        b = b.body(lines.join("\n"));
    }

    b.footnote(format!("核验时间 {}", rec.verified_at)).build()
}

fn err_card(msg: &str) -> CardSpec {
    CardSpec::builder("操作未完成")
        .tone(CardTone::Danger)
        .badge("失败")
        .summary_quote(msg)
        .build()
}

fn usage_card(usage: &str) -> CardSpec {
    CardSpec::builder("参数格式提示")
        .tone(CardTone::Warning)
        .badge("用法")
        .code_field("用法", usage)
        .build()
}

fn denied_card(cmd: &str) -> CardSpec {
    CardSpec::builder("权限不足")
        .tone(CardTone::Danger)
        .badge("仅管理员")
        .summary_quote(format!(
            "指令 {cmd} 仅限已授权管理员使用，发送 /help 查看可用指令。"
        ))
        .build()
}
