//! 内置指令 `/发版推送`（别名 `/releasepush`），仅超级管理员可用。
//!
//! - `/发版推送 测试 [tag|latest] [强制]`：推到**当前群**，免去先查测试群 openid；
//! - `/发版推送 状态`：查看配置摘要与最近推送记录。
//!
//! 模块未启用时指令名整体让出（不抢占插件、从 `/help` 隐藏），见 `builtin_cmds`。

use bot_rpc_schema::PermissionLevel;
use qq_official_types::{CardSpec, CardTone, MessageTarget};

use super::state::{DeliveryStatus, recent_deliveries};
use super::{PushOptions, PushTarget, ReleaseRef, log_report, run_release_push};
use crate::access_policy::build_level_denied_card;
use crate::builtin_access::BuiltinCmdOutput;
use crate::state::HostState;

/// 是否为发版推送指令名（已小写）。
pub(crate) fn is_release_push_command_token(cmd_lower: &str) -> bool {
    matches!(cmd_lower, "发版推送" | "releasepush")
}

pub(crate) async fn handle_release_push_cmd(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/发版推送",
            PermissionLevel::SuperAdmin,
        ));
    }
    let cfg = &state.config.release_push;
    if bot_id != cfg.bot_id {
        return BuiltinCmdOutput::warning(notice_card(
            "发版推送未绑定当前 Bot",
            format!("配置的发信 Bot 为 `{}`，请在对应 Bot 下使用。", cfg.bot_id),
        ));
    }
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let sub = tokens.first().map_or("状态", |s| *s).to_ascii_lowercase();
    match sub.as_str() {
        "状态" | "status" => BuiltinCmdOutput::ok(build_status_card(state, bot_id).await),
        "测试" | "test" => start_test_push(state, target, &tokens[1..]),
        _ => BuiltinCmdOutput::warning(notice_card(
            "用法",
            "`/发版推送 测试 [tag|latest] [强制]` 推到当前群\n`/发版推送 状态` 查看配置与最近记录",
        )),
    }
}

fn start_test_push(state: &HostState, target: &MessageTarget, rest: &[&str]) -> BuiltinCmdOutput {
    let MessageTarget::Group { group_openid } = target else {
        return BuiltinCmdOutput::warning(notice_card(
            "请在群聊中使用",
            "`/发版推送 测试` 会推送到当前群，私聊/频道下不可用。",
        ));
    };
    let is_force = |t: &&str| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "强制" | "force" | "--force"
        )
    };
    let force = rest.iter().any(is_force);
    let tag = rest.iter().find(|t| !is_force(t)).copied();
    let release_ref = ReleaseRef::parse(tag);
    let tag_desc = match &release_ref {
        ReleaseRef::Tag(t) => t.clone(),
        _ => "latest".to_owned(),
    };

    let state = state.clone();
    let gid = group_openid.clone();
    // 下载 + 分片上传可能持续数分钟，远超被动回复窗口，所以后台执行，结果直接出现在本群。
    tokio::spawn(async move {
        let opts = PushOptions {
            force,
            dry_run: false,
            trigger: "command".to_owned(),
        };
        let report = run_release_push(&state, release_ref, PushTarget::Group(gid), opts).await;
        log_report(&report);
    });
    BuiltinCmdOutput::ok(notice_card(
        "发版推送已开始",
        format!(
            "版本：`{tag_desc}` → 当前群（强制：{}）\n文字与安装包将直接发到本群；重复触发会被幂等拦截，结果可用 `/发版推送 状态` 查看。",
            if force { "是" } else { "否" }
        ),
    ))
}

async fn build_status_card(state: &HostState, bot_id: &str) -> CardSpec {
    let cfg = &state.config.release_push;
    let recent = recent_deliveries(state, bot_id, &cfg.repo, 5).await;
    let recent_desc = if recent.is_empty() {
        "（暂无）".to_owned()
    } else {
        recent
            .iter()
            .map(|r| {
                let status = match r.status {
                    DeliveryStatus::Delivered => "已送达",
                    DeliveryStatus::TextOnly => "仅文字",
                };
                format!("{} · {} · {}", r.tag, mask_openid(&r.group_openid), status)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    CardSpec::builder("发版推送状态")
        .tone(CardTone::Info)
        .code_field("仓库", cfg.repo.clone())
        .code_field("安装包匹配", cfg.asset_glob.clone())
        .code_field(
            "目标群",
            format!(
                "正式 {} 个 · 测试群{}",
                cfg.target_group_openids.len(),
                if cfg.test_group_openid.is_some() {
                    "已配置"
                } else {
                    "未配置"
                }
            ),
        )
        .code_field(
            "轮询",
            if cfg.poll_interval_secs == 0 {
                "关闭".to_owned()
            } else {
                format!("每 {} 秒", cfg.poll_interval_secs)
            },
        )
        .body(format!("**最近记录**\n{recent_desc}"))
        .build()
}

fn notice_card(title: &str, body: impl Into<String>) -> CardSpec {
    CardSpec::builder(title)
        .tone(CardTone::Info)
        .body(body.into())
        .build()
}

/// 群 openid 只露前 6 位，状态卡片会出现在群里。
fn mask_openid(gid: &str) -> String {
    let head: String = gid.chars().take(6).collect();
    format!("{head}…")
}
