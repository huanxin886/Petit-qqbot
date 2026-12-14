//! `hx-plugin-github`：GitHub 三通道监控与无 token 双向交互托管 Sidecar 插件。

#![forbid(unsafe_code)]

pub mod cards;
pub mod command;
pub mod diffstat;
pub mod handlers;
pub mod image_render;
pub mod poller;
pub mod store;
pub mod target_filter;
pub mod webhook;

use bot_plugin_sdk::{CommandRouteBuilder, PermissionLevel, PluginApp, PluginBuilder};
use bot_rpc_schema::{CommandSubroute, CronRegistration};

use crate::handlers::PluginContext;
use crate::webhook::DEFAULT_GITHUB_EVENTS;

/// 组装完整的 [`PluginApp`] 路由表，供二进制入口与回环集成测试复用。
#[must_use]
pub fn build_plugin_app(ctx: PluginContext) -> PluginApp {
    let cmd_ctx = ctx.clone();
    let verify_ctx = ctx.clone();
    let confirm_ctx = ctx.clone();
    let check_ctx = ctx.clone();
    let repos_ctx = ctx.clone();
    let int_ctx = ctx.clone();
    let fb_ctx = ctx.clone();
    let poll_ctx = ctx.clone();
    let digest_ctx = ctx.clone();
    let http_ctx = ctx.clone();
    let wh_ctx = ctx.clone();
    let ready_ctx = ctx;

    PluginBuilder::new()
        .plugin_version(env!("CARGO_PKG_VERSION"))
        .command(
            CommandRouteBuilder::new("/gh")
                .alias("/github")
                .description("GitHub 只读验证、仓库订阅与协作交互")
                .priority(50)
                .min_level(PermissionLevel::User)
                .usage("<子命令>")
                .category("GitHub 验证")
                .subcommands(github_subcommands()),
            move |client, params| {
                let c = cmd_ctx.clone();
                async move { c.handle_command(client, params).await }
            },
        )
        .command(
            CommandRouteBuilder::new("/gh-verify")
                .description("发起只读 GitHub 活跃度校验（零令牌落盘）")
                .priority(50)
                .min_level(PermissionLevel::User)
                .category("GitHub 验证"),
            move |client, params| {
                let c = verify_ctx.clone();
                async move {
                    c.handle_shortcut_command(client, params, "verify", false)
                        .await
                }
            },
        )
        .command(
            CommandRouteBuilder::new("/gh-confirm")
                .description("回填 6 位短码完成 GitHub 验证")
                .priority(50)
                .min_level(PermissionLevel::User)
                .usage("<短码>")
                .category("GitHub 验证"),
            move |client, params| {
                let c = confirm_ctx.clone();
                async move {
                    c.handle_shortcut_command(client, params, "verify-confirm", true)
                        .await
                }
            },
        )
        .command(
            CommandRouteBuilder::new("/gh-check")
                .description("查询本人 GitHub 校验状态")
                .priority(50)
                .min_level(PermissionLevel::User)
                .category("GitHub 验证"),
            move |client, params| {
                let c = check_ctx.clone();
                async move {
                    c.handle_shortcut_command(client, params, "check", true)
                        .await
                }
            },
        )
        .command(
            CommandRouteBuilder::new("/gh-repos")
                .description("查看指定验证仓库列表")
                .priority(50)
                .min_level(PermissionLevel::User)
                .category("GitHub 验证"),
            move |client, params| {
                let c = repos_ctx.clone();
                async move {
                    c.handle_shortcut_command(client, params, "verify-repo list", false)
                        .await
                }
            },
        )
        .interaction_prefix(
            "gh:",
            "GitHub 卡片按钮回调与高危二次确认",
            move |client, params| {
                let c = int_ctx.clone();
                async move { c.handle_interaction(client, params).await }
            },
        )
        .fallback(move |client, params| {
            let c = fb_ctx.clone();
            async move { c.handle_fallback(client, params).await }
        })
        .cron(
            CronRegistration {
                id: "poll_public".to_owned(),
                schedule: "*/5 * * * *".to_owned(),
                description: "第三方公开仓 ETag 轮询".to_owned(),
            },
            move |client, params| {
                let c = poll_ctx.clone();
                async move { c.handle_cron(client, params).await }
            },
        )
        .cron(
            CronRegistration {
                id: "flush_digests".to_owned(),
                schedule: "*/5 * * * *".to_owned(),
                description: "聚合摘要定时合并推送".to_owned(),
            },
            move |client, params| {
                let c = digest_ctx.clone();
                async move { c.handle_cron(client, params).await }
            },
        )
        .http_handler(move |client, params| {
            let c = http_ctx.clone();
            async move { c.handle_http_forward(client, params).await }
        })
        .github_webhook(
            DEFAULT_GITHUB_EVENTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            move |client, params| {
                let c = wh_ctx.clone();
                async move { c.handle_app_webhook(client, params).await }
            },
        )
        .on_ready(move |client| {
            let c = ready_ctx.clone();
            async move {
                c.sync_all_subscriptions_to_verify_whitelist(&client).await;
                c.resume_pending_workflow_batches(&client);
            }
        })
        .build()
}

fn sub(name: &str, description: &str, min_level: PermissionLevel) -> CommandSubroute {
    CommandSubroute::with_min_level(name, description, min_level)
}

/// `/gh` 结构化子命令元数据（供宿主 `/help` 按调用者四级权限动态分组渲染）。
fn github_subcommands() -> Vec<CommandSubroute> {
    vec![
        // 公开只读验证子命令
        sub(
            "verify",
            "发起只读 GitHub 活跃度验证",
            PermissionLevel::User,
        ),
        sub(
            "verify-confirm <短码>",
            "群聊回填 6 位验证短码",
            PermissionLevel::User,
        ),
        sub("check", "查看本人验证状态", PermissionLevel::User),
        sub(
            "verify-repo list",
            "查看指定验证仓库列表",
            PermissionLevel::User,
        ),
        // 管理员专属子命令
        sub("bind", "绑定管理员 GitHub 账号", PermissionLevel::Admin),
        sub("confirm <短码>", "群聊回填绑定短码", PermissionLevel::Admin),
        sub("whoami", "查看当前绑定状态", PermissionLevel::Admin),
        sub("unbind", "解除账号绑定", PermissionLevel::Admin),
        sub("watch <owner/repo>", "订阅仓库动态", PermissionLevel::Admin),
        sub(
            "unwatch <owner/repo>",
            "取消仓库订阅",
            PermissionLevel::Admin,
        ),
        sub("list", "查看当前会话订阅", PermissionLevel::Admin),
        sub(
            "verify-repo add|remove <owner/repo>",
            "增删指定验证仓库",
            PermissionLevel::Admin,
        ),
        sub(
            "check <用户ID>",
            "查询指定用户验证状态",
            PermissionLevel::Admin,
        ),
        sub(
            "pr / issue",
            "查看 PR 或 Issue 详情",
            PermissionLevel::Admin,
        ),
        sub(
            "reply / label / approve",
            "评论、标签与审批",
            PermissionLevel::Admin,
        ),
        sub(
            "merge / close",
            "合并或关闭，需二次确认",
            PermissionLevel::Admin,
        ),
        sub("inbox", "拉取待读主动通知", PermissionLevel::Admin),
    ]
}
