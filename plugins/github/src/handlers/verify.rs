//! 只读 GitHub 身份与活跃度校验命令及订阅仓库白名单自动联动。

use std::collections::HashSet;

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::{Capability, EventEnvelope, error_codes};
use qq_official_types::{CardSpec, CardTone, MessageTarget};
use tracing::{debug, warn};

use crate::cards::{
    build_notice_card, build_verify_record_card, build_verify_repos_card, build_verify_start_card,
    build_verify_unchecked_card,
};
use crate::command::VerifyRepoAction;
use crate::handlers::{PluginContext, format_rpc_error_card};
use crate::image_render::GithubImageCardPayload;

const SOURCE_MANUAL: &str = "manual";
const SOURCE_SUBSCRIPTION: &str = "subscription";

impl PluginContext {
    /// `/gh verify`：发起只读身份与活跃度校验。
    ///
    /// 严格仅 `MessageTarget::C2c` 传 `display_hint = "c2c"`；群聊、频道与频道私信一律传 `"group"`
    /// 强制走 6 位短码防抢绑。
    pub(super) async fn cmd_verify(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        target: &MessageTarget,
        actor: &str,
    ) -> Result<CardSpec, SdkError> {
        let is_c2c = matches!(target, MessageTarget::C2c { .. });
        let display_hint = Some(if is_c2c { "c2c" } else { "group" }.to_owned());
        let scope_id = Some(target.target_key());

        match client
            .github_verify_start(&env.bot_id, actor, display_hint, scope_id, Vec::new())
            .await
        {
            Ok(res) => Ok(build_verify_start_card(&res, res.require_short_code)),
            Err(err) => Ok(format_rpc_error_card("发起只读校验失败", err)),
        }
    }

    /// `/gh verify-confirm <6位短码>`（别名 `vconfirm`）。
    pub(super) async fn cmd_verify_confirm(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        code: &str,
    ) -> Result<CardSpec, SdkError> {
        match client.github_verify_confirm(&env.bot_id, actor, code).await {
            Ok(record) => Ok(build_verify_record_card(&record)),
            Err(err) => Ok(format_rpc_error_card("校验短码确认失败", err)),
        }
    }

    /// `/gh check [openid]`：查看自己或指定用户的最新只读校验状态（有记录时附带 GitHub 风格资料卡图片）。
    pub(super) async fn cmd_check(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        target_openid: Option<String>,
    ) -> Result<(CardSpec, Option<GithubImageCardPayload>), SdkError> {
        let query_openid = target_openid.as_deref().unwrap_or(actor);
        let is_self = query_openid == actor;
        match client.github_verify_status(&env.bot_id, query_openid).await {
            Ok(res) => match res.record {
                Some(record) => Ok((
                    build_verify_record_card(&record),
                    Some(GithubImageCardPayload::from_verify_record(&record)),
                )),
                None => Ok((build_verify_unchecked_card(is_self, query_openid), None)),
            },
            Err(err) => Ok((format_rpc_error_card("查询校验状态失败", err), None)),
        }
    }

    /// `/gh verify-repo list | add <owner/repo> | remove <owner/repo>`。
    pub(super) async fn cmd_verify_repo(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        action: VerifyRepoAction,
    ) -> Result<CardSpec, SdkError> {
        match action {
            VerifyRepoAction::List => match client.github_verify_repos_list().await {
                Ok(res) => Ok(build_verify_repos_card(
                    CardTone::Info,
                    "白名单",
                    "只读校验仓库白名单",
                    &res.static_repos,
                    &res.dynamic_repos,
                    &res.effective_repos,
                )),
                Err(err) => Ok(format_rpc_error_card("查询校验白名单失败", err)),
            },
            VerifyRepoAction::Add { repo } => {
                match client
                    .github_verify_repos_add(
                        &repo,
                        Some(SOURCE_MANUAL.to_owned()),
                        non_empty_owned(&env.bot_id),
                        non_empty_owned(actor),
                    )
                    .await
                {
                    Ok(res) => {
                        let (tone, badge, title) = if res.changed {
                            (
                                CardTone::Success,
                                "已添加",
                                format!("已加入校验白名单：{repo}"),
                            )
                        } else {
                            (
                                CardTone::Neutral,
                                "已存在",
                                format!("仓库已在白名单中：{repo}"),
                            )
                        };
                        Ok(build_verify_repos_card(
                            tone,
                            badge,
                            title,
                            &[],
                            &[],
                            &res.effective_repos,
                        ))
                    }
                    Err(err) => Ok(format_verify_repo_mutate_error("添加校验白名单失败", err)),
                }
            }
            VerifyRepoAction::Remove { repo } => {
                match client
                    .github_verify_repos_remove(
                        &repo,
                        Some(SOURCE_MANUAL.to_owned()),
                        non_empty_owned(&env.bot_id),
                        non_empty_owned(actor),
                    )
                    .await
                {
                    Ok(res) => {
                        let (tone, badge, title) = if res.changed {
                            (
                                CardTone::Neutral,
                                "已移除",
                                format!("已移出校验白名单：{repo}"),
                            )
                        } else {
                            (
                                CardTone::Neutral,
                                "未找到",
                                format!("动态白名单中无此仓库：{repo}"),
                            )
                        };
                        Ok(build_verify_repos_card(
                            tone,
                            badge,
                            title,
                            &[],
                            &[],
                            &res.effective_repos,
                        ))
                    }
                    Err(err) => Ok(format_verify_repo_mutate_error("移除校验白名单失败", err)),
                }
            }
        }
    }

    /// `/gh watch` 成功后联动同步到宿主只读校验白名单（非管理员被拒或失败仅记日志，绝不阻断 watch）。
    pub(super) async fn sync_subscription_repo_added(
        &self,
        client: &HostClient,
        bot_id: &str,
        repo: &str,
        actor: &str,
    ) {
        if !has_verify_capability(client).await {
            return;
        }
        let (Some(bot_id), Some(added_by)) = (non_empty_owned(bot_id), non_empty_owned(actor))
        else {
            debug!(repo = %repo, "skipping verify whitelist sync due to empty bot_id or actor");
            return;
        };
        if let Err(err) = client
            .github_verify_repos_add(
                repo,
                Some(SOURCE_SUBSCRIPTION.to_owned()),
                Some(bot_id.clone()),
                Some(added_by.clone()),
            )
            .await
        {
            if is_admin_permission_denied(&err) {
                debug!(
                    bot_id = %bot_id,
                    repo = %repo,
                    actor = %added_by,
                    "skipped verify whitelist sync for non-admin watch"
                );
            } else {
                warn!(
                    bot_id = %bot_id,
                    repo = %repo,
                    error = %err,
                    "failed to sync watched repo to verify whitelist"
                );
            }
        }
    }

    /// `/gh unwatch` 后若全库已无该仓库启用订阅，联动从校验白名单移除 `subscription` 来源条目。
    pub(super) async fn sync_subscription_repo_removed(
        &self,
        client: &HostClient,
        bot_id: &str,
        repo: &str,
        actor: &str,
    ) {
        if !has_verify_capability(client).await {
            return;
        }
        let (Some(bot_id), Some(added_by)) = (non_empty_owned(bot_id), non_empty_owned(actor))
        else {
            debug!(repo = %repo, "skipping verify whitelist remove due to empty bot_id or actor");
            return;
        };
        match self.store.count_enabled_subscriptions_for_repo(repo) {
            Ok(0) => {
                if let Err(err) = client
                    .github_verify_repos_remove(
                        repo,
                        Some(SOURCE_SUBSCRIPTION.to_owned()),
                        Some(bot_id.clone()),
                        Some(added_by.clone()),
                    )
                    .await
                {
                    if is_admin_permission_denied(&err) {
                        debug!(
                            bot_id = %bot_id,
                            repo = %repo,
                            actor = %added_by,
                            "skipped verify whitelist remove for non-admin unwatch"
                        );
                    } else {
                        warn!(
                            bot_id = %bot_id,
                            repo = %repo,
                            error = %err,
                            "failed to remove unwatched repo from verify whitelist"
                        );
                    }
                }
            }
            Ok(remaining) => {
                debug!(repo = %repo, remaining, "keeping repo in verify whitelist due to other active subscriptions");
            }
            Err(err) => {
                warn!(repo = %repo, error = %err, "failed to count remaining subscriptions for verify sync");
            }
        }
    }

    /// 插件 `plugin.register` 完成后，按 `(repo_full_name, bot_id, created_by)` 同步本地启用订阅至宿主校验白名单。
    ///
    /// 同一仓库若同时存在普通用户与管理员订阅，普通用户记录被宿主拒绝后会继续尝试管理员记录；
    /// 任一记录同步成功后即跳过该仓库后续重复调用。
    pub async fn sync_all_subscriptions_to_verify_whitelist(&self, client: &HostClient) {
        if !has_verify_capability(client).await {
            return;
        }
        let entries = match self.store.list_distinct_enabled_repo_owners() {
            Ok(r) if !r.is_empty() => r,
            Ok(_) => return,
            Err(err) => {
                warn!(error = %err, "failed to load local subscriptions for startup verify sync");
                return;
            }
        };
        let mut synced_repos: HashSet<String> = HashSet::new();
        for (repo, bot_id, created_by) in entries {
            if synced_repos.contains(&repo) {
                continue;
            }
            match client
                .github_verify_repos_add(
                    &repo,
                    Some(SOURCE_SUBSCRIPTION.to_owned()),
                    Some(bot_id.clone()),
                    Some(created_by.clone()),
                )
                .await
            {
                Ok(_) => {
                    synced_repos.insert(repo);
                }
                Err(err) if is_admin_permission_denied(&err) => {
                    debug!(
                        bot_id = %bot_id,
                        repo = %repo,
                        created_by = %created_by,
                        "startup verify whitelist sync skipped non-admin subscription"
                    );
                }
                Err(err) => {
                    warn!(
                        bot_id = %bot_id,
                        repo = %repo,
                        error = %err,
                        "startup verify whitelist sync failed for repo"
                    );
                }
            }
        }
    }
}

fn is_admin_permission_denied(err: &SdkError) -> bool {
    let SdkError::Rpc(rpc) = err else {
        return false;
    };
    if rpc.code == error_codes::CAPABILITY_DENIED
        && rpc.message.starts_with("missing required capability:")
    {
        return false;
    }
    matches!(
        rpc.code,
        error_codes::CAPABILITY_DENIED | error_codes::UNAUTHORIZED
    )
}

fn format_verify_repo_mutate_error(title: &str, err: SdkError) -> CardSpec {
    if is_admin_permission_denied(&err) {
        return build_notice_card(
            CardTone::Warning,
            "仅管理员",
            "权限不足",
            "仅管理员可修改校验仓库白名单。",
            Some("如需调整，请联系机器人管理员操作。"),
        );
    }
    format_rpc_error_card(title, err)
}

async fn has_verify_capability(client: &HostClient) -> bool {
    client
        .granted_capabilities()
        .await
        .contains(&Capability::GithubVerify)
}

fn non_empty_owned(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}
