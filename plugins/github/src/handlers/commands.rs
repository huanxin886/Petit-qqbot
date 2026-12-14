//! `/gh`（别名 `/github`）全部子命令处理器。

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::{
    DispatchOutcome, EventDispatchParams, EventEnvelope, GithubUserAction, MergeMethod,
    MessageBody, PrReviewEvent,
};
use chrono::Utc;
use qq_official_types::{
    Attachment, CardButton, CardSpec, CardTone, FileType, MessageTarget, QqEvent, truncate_chars,
};
use serde_json::Value;
use tracing::warn;

use crate::cards::{
    IssueCardData, PrCardData, build_confirmation_card, build_help_card, build_issue_card,
    build_notice_card, build_pr_card, build_subscription_list_card,
};
use crate::command::{
    GhCommand, TargetRef, VerifyRepoAction, parse_gh_args_with_attachments,
};
use crate::handlers::{
    PluginContext, extract_confirmation_challenge, format_action_done_card, format_rpc_error_card,
};
use crate::image_render::{GithubImageCardPayload, reply_github_image_or_card};
use crate::store::{
    DeliveryMode, NewSubscription, PendingConfirmation, ShortRefKind, SubscriptionSource,
    generate_webhook_secret,
};
use crate::webhook::extract_label_names;

impl PluginContext {
    /// 处理 `/gh`（别名 `/github`）文本指令。
    pub async fn handle_command(
        &self,
        client: HostClient,
        params: EventDispatchParams,
    ) -> Result<DispatchOutcome, SdkError> {
        let env = &params.envelope;
        let Some(target) = env.source_target.clone() else {
            return Ok(DispatchOutcome::Ignored);
        };
        let actor = env.actor_openid.as_deref().unwrap_or("");
        let is_admin = env.effective_actor_level().is_admin();
        let raw_args = params.command_args.as_deref().unwrap_or("");

        // 纵深 RBAC：参数解析前先拦截非管理员调用管理员子命令（避免参数报错泄露管理员用法）。
        if !is_admin && !raw_args_start_with_public_subcommand(raw_args) {
            client.reply_card(env, build_admin_only_card()).await?;
            return Ok(DispatchOutcome::Handled);
        }

        let has_images = !extract_image_attachments(&env.event).is_empty();
        let cmd = match parse_gh_args_with_attachments(raw_args, has_images) {
            Ok(c) => c,
            Err(err) => {
                let card = CardSpec::builder("指令参数错误")
                    .tone(CardTone::Warning)
                    .eyebrow("GitHub")
                    .badge("用法")
                    .summary_quote(err.to_string())
                    .action_row(vec![
                        CardButton::command("gh_help", "查看 /gh 帮助", "/gh help")
                            .primary()
                            .enter(true),
                    ])
                    .footnote("点击下方按钮查看完整可用指令")
                    .build();
                client.reply_card(env, card).await?;
                return Ok(DispatchOutcome::Handled);
            }
        };

        if !is_admin && !is_public_gh_command(&cmd, actor) {
            client.reply_card(env, build_admin_only_card()).await?;
            return Ok(DispatchOutcome::Handled);
        }

        let card = match cmd {
            GhCommand::Help => build_help_card(is_admin),
            GhCommand::Bind => self.cmd_bind(&client, env, &target, actor).await?,
            GhCommand::Confirm { code } => self.cmd_confirm(&client, env, actor, &code).await?,
            GhCommand::Status => self.cmd_status(&client, env, actor).await?,
            GhCommand::Unbind => self.cmd_unbind(&client, env, actor).await?,
            GhCommand::Verify => self.cmd_verify(&client, env, &target, actor).await?,
            GhCommand::VerifyConfirm { code } => {
                self.cmd_verify_confirm(&client, env, actor, &code).await?
            }
            GhCommand::Check { openid } => {
                let (card, img) = self.cmd_check(&client, env, actor, openid).await?;
                if let Some(payload) = img {
                    reply_github_image_or_card(&client, env, &payload, card).await?;
                    return Ok(DispatchOutcome::Handled);
                }
                card
            }
            GhCommand::VerifyRepo { action } => {
                self.cmd_verify_repo(&client, env, actor, action).await?
            }
            GhCommand::Watch {
                repo,
                mode,
                source,
                events,
            } => {
                self.cmd_watch(&client, env, &target, actor, repo, mode, source, events)
                    .await
            }
            GhCommand::Unwatch { repo } => {
                self.cmd_unwatch(&client, env, &target, actor, &repo).await
            }
            GhCommand::List => self.cmd_list(env, &target),
            GhCommand::Pr { target: tref } => {
                let (card, img) = self.cmd_view_pr(&client, env, actor, tref).await?;
                if let Some(payload) = img {
                    reply_github_image_or_card(&client, env, &payload, card).await?;
                    return Ok(DispatchOutcome::Handled);
                }
                card
            }
            GhCommand::Issue { target: tref } => {
                let (card, img) = self.cmd_view_issue(&client, env, actor, tref).await?;
                if let Some(payload) = img {
                    reply_github_image_or_card(&client, env, &payload, card).await?;
                    return Ok(DispatchOutcome::Handled);
                }
                card
            }
            GhCommand::Reply { target: tref, body } => {
                let (card, img) = self.cmd_reply(&client, env, actor, tref, body).await?;
                if let Some(payload) = img {
                    reply_github_image_or_card(&client, env, &payload, card).await?;
                    return Ok(DispatchOutcome::Handled);
                }
                card
            }
            GhCommand::Label {
                target: tref,
                add,
                remove,
            } => {
                self.cmd_label(&client, env, actor, tref, add, remove)
                    .await?
            }
            GhCommand::Approve { target: tref, body } => {
                self.cmd_approve(&client, env, actor, tref, body).await?
            }
            GhCommand::Merge {
                target: tref,
                method,
            } => self.cmd_merge(&client, env, actor, tref, method).await?,
            GhCommand::Close { target: tref } => self.cmd_close(&client, env, actor, tref).await?,
            GhCommand::Inbox { limit } => self.cmd_inbox(&client, env, target, limit).await?,
        };

        client.reply_card(env, card).await?;
        Ok(DispatchOutcome::Handled)
    }

    #[allow(clippy::too_many_arguments)]
    async fn cmd_watch(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        target: &MessageTarget,
        actor: &str,
        repo: String,
        mode: Option<DeliveryMode>,
        source: SubscriptionSource,
        events: Vec<String>,
    ) -> CardSpec {
        let delivery_mode = mode.unwrap_or_else(|| DeliveryMode::default_for_target(target));
        let generated_secret = if source == SubscriptionSource::ManualWebhook {
            Some(generate_webhook_secret())
        } else {
            None
        };

        let sub = match self.store.upsert_subscription(&NewSubscription {
            bot_id: env.bot_id.clone(),
            target: target.clone(),
            repo_full_name: repo,
            source,
            events,
            delivery_mode,
            webhook_secret: generated_secret.clone(),
            created_by: actor.to_owned(),
        }) {
            Ok(s) => s,
            Err(err) => {
                return build_notice_card(
                    CardTone::Danger,
                    "存储异常",
                    "保存订阅失败",
                    err.to_string(),
                    None,
                );
            }
        };

        // 联动同步到只读校验仓库白名单（非管理员被拒或失败仅记日志，不阻断订阅本身）。
        self.sync_subscription_repo_added(client, &env.bot_id, &sub.repo_full_name, actor)
            .await;

        let mut b = CardSpec::builder(format!("已订阅 {}", sub.repo_full_name))
            .tone(CardTone::Success)
            .eyebrow("GitHub 订阅")
            .badge("已启用")
            .code_field("来源", sub.source.as_str())
            .code_field("投递方式", sub.delivery_mode.as_str())
            .code_field("订阅编号", sub.id.to_string());

        if sub.source == SubscriptionSource::ManualWebhook {
            b = b.code_field("回调路径", format!("/ext/github/webhook/{}", sub.id));
            if matches!(target, MessageTarget::C2c { .. }) {
                if let Some(sec) = generated_secret {
                    b = b.code_field("密钥", sec).summary_quote(
                        "请在 GitHub 仓库 Webhook 中填入上述一次性 HMAC-SHA256 密钥（仅展示一次）。",
                    );
                }
            } else {
                // 群聊/频道绝不回显明文 Webhook secret，仅显示 SHA-256 指纹前缀防泄露。
                let fp = sub
                    .webhook_secret_hash
                    .as_deref()
                    .map(|h| format!("sha256:{}…", &h[..12.min(h.len())]))
                    .unwrap_or_default();
                b = b.code_field("密钥指纹", fp).summary_quote(
                    "出于安全考虑，群聊不回显明文 Webhook 密钥；请在私聊配置或由管理员从宿主安全读取。",
                );
            }
        }

        b.footnote("查看列表: /gh list · 取消: /gh unwatch <owner/repo>")
            .build()
    }

    async fn cmd_unwatch(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        target: &MessageTarget,
        actor: &str,
        repo: &str,
    ) -> CardSpec {
        match self.store.remove_subscription(&env.bot_id, target, repo) {
            Ok(0) => build_notice_card(
                CardTone::Neutral,
                "未找到",
                format!("未找到 {repo} 的订阅"),
                "发送 /gh list 查看当前会话已订阅仓库。",
                None,
            ),
            Ok(n) => {
                self.sync_subscription_repo_removed(client, &env.bot_id, repo, actor)
                    .await;
                build_notice_card(
                    CardTone::Neutral,
                    "已移除",
                    format!("已取消订阅 {repo}"),
                    format!("共移除 {n} 条订阅记录。"),
                    None,
                )
            }
            Err(err) => build_notice_card(
                CardTone::Danger,
                "存储异常",
                "取消订阅失败",
                err.to_string(),
                None,
            ),
        }
    }

    fn cmd_list(&self, env: &EventEnvelope, target: &MessageTarget) -> CardSpec {
        match self
            .store
            .list_subscriptions_for_target(&env.bot_id, target)
        {
            Ok(subs) => build_subscription_list_card(&subs),
            Err(err) => build_notice_card(
                CardTone::Danger,
                "存储异常",
                "读取订阅失败",
                err.to_string(),
                None,
            ),
        }
    }

    async fn cmd_view_pr(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
    ) -> Result<(CardSpec, Option<GithubImageCardPayload>), SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Pr) {
            Ok(r) => r,
            Err(card) => return Ok((*card, None)),
        };
        let action = GithubUserAction::GetPullRequest {
            owner: resolved.owner.clone(),
            repo: resolved.repo.clone(),
            number: resolved.number,
        };
        let res = match client
            .github_as_user_action(&env.bot_id, actor, action, None)
            .await
        {
            Ok(r) => r,
            Err(err) => return Ok((format_rpc_error_card("获取 PR 详情失败", err), None)),
        };

        let pr = &res.data;
        let repo_full = format!("{}/{}", resolved.owner, resolved.repo);
        let title = pr
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("（无标题）")
            .to_owned();
        let html_url = pr
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
        let state = pr.get("state").and_then(Value::as_str).unwrap_or("open");
        let (tone, label, is_open) = if merged {
            (CardTone::Merged, "已合并", false)
        } else if state.eq_ignore_ascii_case("closed") {
            (CardTone::Neutral, "已关闭", false)
        } else {
            (CardTone::Info, "开启", true)
        };
        let sref = self
            .store
            .get_or_create_short_ref(
                &repo_full,
                ShortRefKind::Pr,
                resolved.number,
                None,
                &html_url,
                &title,
            )
            .map_err(|e| SdkError::Handler(e.to_string()))?;

        let pr_data = PrCardData {
            repo: repo_full,
            number: resolved.number,
            short_id: sref.short_id,
            title,
            state_label: label.to_owned(),
            tone,
            is_open,
            author: pr
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            head_ref: pr
                .pointer("/head/ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            base_ref: pr
                .pointer("/base/ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            additions: pr.get("additions").and_then(Value::as_u64),
            deletions: pr.get("deletions").and_then(Value::as_u64),
            changed_files: pr.get("changed_files").and_then(Value::as_u64),
            summary: None,
            body: pr
                .get("body")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            html_url,
            timestamp: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        };
        let img = GithubImageCardPayload::from_pr(&pr_data);
        Ok((build_pr_card(&pr_data), Some(img)))
    }

    async fn cmd_view_issue(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
    ) -> Result<(CardSpec, Option<GithubImageCardPayload>), SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Issue) {
            Ok(r) => r,
            Err(card) => return Ok((*card, None)),
        };
        let action = GithubUserAction::GetIssue {
            owner: resolved.owner.clone(),
            repo: resolved.repo.clone(),
            number: resolved.number,
        };
        let res = match client
            .github_as_user_action(&env.bot_id, actor, action, None)
            .await
        {
            Ok(r) => r,
            Err(err) => return Ok((format_rpc_error_card("获取 Issue 详情失败", err), None)),
        };

        let issue = &res.data;
        let repo_full = format!("{}/{}", resolved.owner, resolved.repo);
        let title = issue
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("（无标题）")
            .to_owned();
        let html_url = issue
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let state = issue.get("state").and_then(Value::as_str).unwrap_or("open");
        let is_open = !state.eq_ignore_ascii_case("closed");
        let sref = self
            .store
            .get_or_create_short_ref(
                &repo_full,
                ShortRefKind::Issue,
                resolved.number,
                None,
                &html_url,
                &title,
            )
            .map_err(|e| SdkError::Handler(e.to_string()))?;

        let issue_data = IssueCardData {
            repo: repo_full,
            number: resolved.number,
            short_id: sref.short_id,
            title,
            state_label: if is_open { "开启" } else { "已关闭" }.to_owned(),
            tone: if is_open {
                CardTone::Info
            } else {
                CardTone::Neutral
            },
            is_open,
            author: issue
                .pointer("/user/login")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            labels: extract_label_names(issue.get("labels")),
            body: issue
                .get("body")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            html_url,
            timestamp: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        };
        let img = GithubImageCardPayload::from_issue(&issue_data);
        Ok((build_issue_card(&issue_data), Some(img)))
    }

    pub(super) async fn cmd_reply(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
        body: String,
    ) -> Result<(CardSpec, Option<GithubImageCardPayload>), SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Issue) {
            Ok(r) => r,
            Err(card) => return Ok((*card, None)),
        };

        let text_body = crate::command::strip_qq_attachment_tags(&body);
        let image_attachments = extract_image_attachments(&env.event);
        let (image_md_lines, image_err) = if image_attachments.is_empty() {
            (Vec::new(), None)
        } else {
            match self.mirror_reply_images(client, &image_attachments).await {
                Ok(lines) => (lines, None),
                Err(err) => (Vec::new(), Some(err)),
            }
        };

        let final_body = match (text_body.is_empty(), image_md_lines.is_empty()) {
            (true, true) => {
                let reason = image_err.unwrap_or_else(|| {
                    "回复内容不能为空，请提供文字或附带图片。".to_owned()
                });
                return Ok((
                    build_notice_card(
                        CardTone::Warning,
                        "发送失败",
                        "回复图片处理失败",
                        reason,
                        resolved.short_tag().as_deref(),
                    ),
                    None,
                ));
            }
            (false, true) => text_body.clone(),
            (true, false) => image_md_lines.join("\n"),
            (false, false) => format!("{text_body}\n\n{}", image_md_lines.join("\n")),
        };

        let image_count = image_md_lines.len();
        let display_body = match (text_body.is_empty(), image_count) {
            (true, n) => format!("[已附带 {n} 张图片]"),
            (false, 0) => text_body.clone(),
            (false, n) => format!("{text_body}\n\n[已附带 {n} 张图片]"),
        };

        let action = match (resolved.kind, resolved.comment_id) {
            (ShortRefKind::ReviewComment, Some(comment_id)) => {
                GithubUserAction::ReplyReviewComment {
                    owner: resolved.owner.clone(),
                    repo: resolved.repo.clone(),
                    pull_number: resolved.number,
                    comment_id,
                    body: final_body.clone(),
                }
            }
            _ => GithubUserAction::CreateIssueComment {
                owner: resolved.owner.clone(),
                repo: resolved.repo.clone(),
                number: resolved.number,
                body: final_body.clone(),
            },
        };

        let repo_full = format!("{}/{}", resolved.owner, resolved.repo);
        let preflight_keys: Vec<String> = env
            .source_target
            .as_ref()
            .map(|t| {
                vec![crate::handlers::bot_reply_body_key(
                    t,
                    &repo_full,
                    resolved.number,
                    &final_body,
                )]
            })
            .unwrap_or_default();
        self.mark_bot_reply_keys(&preflight_keys);

        match client
            .github_as_user_action(&env.bot_id, actor, action, None)
            .await
        {
            Ok(res) => {
                let html_url = res
                    .data
                    .get("html_url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                if let (Some(target), Some(url)) = (env.source_target.as_ref(), html_url.as_deref())
                {
                    self.mark_bot_reply_keys(&[crate::handlers::bot_reply_url_key(target, url)]);
                }
                let who = res.actor_login.as_deref().unwrap_or("本人");
                let mut img = GithubImageCardPayload::from_reply(
                    repo_full.clone(),
                    resolved.number,
                    resolved.short_id.unwrap_or(0),
                    who.to_owned(),
                    display_body.clone(),
                    Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
                );
                img.url = html_url;
                let card = build_notice_card(
                    CardTone::Success,
                    "回复成功",
                    format!("已以 @{who} 身份回复 {repo_full}#{}", resolved.number),
                    truncate_chars(&display_body, 140),
                    resolved.short_tag().as_deref(),
                );
                Ok((card, Some(img)))
            }
            Err(err) => {
                self.unmark_bot_reply_keys(&preflight_keys);
                Ok((format_rpc_error_card("发送回复失败", err), None))
            }
        }
    }

    /// 将 QQ 消息中的图片附件转存为宿主永久媒体并签发长效公网 URL，拼装为 GitHub Markdown 图片行。
    async fn mirror_reply_images(
        &self,
        client: &HostClient,
        attachments: &[&Attachment],
    ) -> Result<Vec<String>, String> {
        const MAX_REPLY_IMAGES: usize = 6;
        const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
        const PERMANENT_SIGNED_TTL_SECS: u64 = 315_360_000; // 10 年

        let mut lines = Vec::new();
        let mut last_err: Option<String> = None;

        for (idx, att) in attachments.iter().take(MAX_REPLY_IMAGES).enumerate() {
            let Some(url) = normalize_attachment_url(att.url.as_deref()) else {
                continue;
            };
            let resp = match self
                .http
                .get(&url)
                .timeout(std::time::Duration::from_secs(15))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    let msg = format!("下载 QQ 图片失败（HTTP {}）", r.status().as_u16());
                    warn!(url = %url, error = %msg, "reply image download failed");
                    last_err = Some(msg);
                    continue;
                }
                Err(err) => {
                    let msg = format!("下载 QQ 图片失败：{err}");
                    warn!(url = %url, error = %msg, "reply image download error");
                    last_err = Some(msg);
                    continue;
                }
            };
            let header_ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let bytes = match resp.bytes().await {
                Ok(b) if !b.is_empty() && b.len() <= MAX_IMAGE_BYTES => b,
                Ok(b) if b.len() > MAX_IMAGE_BYTES => {
                    last_err = Some("图片超过 8 MiB 上限".to_owned());
                    continue;
                }
                Ok(_) => {
                    last_err = Some("QQ 返回空图片内容".to_owned());
                    continue;
                }
                Err(err) => {
                    last_err = Some(format!("读取 QQ 图片失败：{err}"));
                    continue;
                }
            };

            let content_type = detect_image_content_type(
                &bytes,
                att.content_type.as_deref(),
                header_ct.as_deref(),
            );
            let ext = match content_type {
                "image/png" => "png",
                "image/gif" => "gif",
                "image/webp" => "webp",
                _ => "jpg",
            };
            let filename = att
                .filename
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("qq_reply_{}.{ext}", idx + 1));

            let uploaded = match client
                .upload_media_bytes_with_ttl(
                    FileType::Image,
                    &filename,
                    content_type,
                    bytes,
                    Some(0),
                )
                .await
            {
                Ok(u) => u,
                Err(err) => {
                    let msg = format!("转存回复图片失败：{err}");
                    warn!(error = %msg, "reply image upload to host media failed");
                    last_err = Some(msg);
                    continue;
                }
            };

            let public = match client
                .media_public_url(uploaded.media_id, Some(PERMANENT_SIGNED_TTL_SECS))
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("签发图片公网链接失败：{err}");
                    warn!(error = %msg, "reply image public url failed");
                    last_err = Some(msg);
                    continue;
                }
            };

            lines.push(format!("![image]({})", public.url));
        }

        if lines.is_empty() {
            Err(last_err.unwrap_or_else(|| "未能解析出有效的图片附件".to_owned()))
        } else {
            Ok(lines)
        }
    }

    async fn cmd_label(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<CardSpec, SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Issue) {
            Ok(r) => r,
            Err(card) => return Ok(*card),
        };
        if !add.is_empty() {
            let act = GithubUserAction::AddLabels {
                owner: resolved.owner.clone(),
                repo: resolved.repo.clone(),
                number: resolved.number,
                labels: add.clone(),
            };
            if let Err(err) = client
                .github_as_user_action(&env.bot_id, actor, act, None)
                .await
            {
                return Ok(format_rpc_error_card("添加标签失败", err));
            }
        }
        for name in &remove {
            let act = GithubUserAction::RemoveLabel {
                owner: resolved.owner.clone(),
                repo: resolved.repo.clone(),
                number: resolved.number,
                name: name.clone(),
            };
            if let Err(err) = client
                .github_as_user_action(&env.bot_id, actor, act, None)
                .await
            {
                return Ok(format_rpc_error_card("移除标签失败", err));
            }
        }

        let mut parts = Vec::new();
        if !add.is_empty() {
            parts.push(format!("+{}", add.join(" +")));
        }
        if !remove.is_empty() {
            parts.push(format!("-{}", remove.join(" -")));
        }
        Ok(build_notice_card(
            CardTone::Success,
            "已设标签",
            format!(
                "已更新 {}/{}#{} 标签",
                resolved.owner, resolved.repo, resolved.number
            ),
            parts.join("  "),
            resolved.short_tag().as_deref(),
        ))
    }

    pub(super) async fn cmd_approve(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
        body: Option<String>,
    ) -> Result<CardSpec, SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Pr) {
            Ok(r) => r,
            Err(card) => return Ok(*card),
        };
        let action = GithubUserAction::SubmitPrReview {
            owner: resolved.owner.clone(),
            repo: resolved.repo.clone(),
            number: resolved.number,
            event: PrReviewEvent::Approve,
            body,
            commit_id: None,
        };
        match client
            .github_as_user_action(&env.bot_id, actor, action, None)
            .await
        {
            Ok(res) => {
                let who = res.actor_login.as_deref().unwrap_or("本人");
                Ok(build_notice_card(
                    CardTone::Success,
                    "已批准",
                    format!(
                        "已以 @{who} 身份批准 PR {}/{}#{}",
                        resolved.owner, resolved.repo, resolved.number
                    ),
                    "评审操作：批准",
                    resolved.short_tag().as_deref(),
                ))
            }
            Err(err) => Ok(format_rpc_error_card("批准 PR 失败", err)),
        }
    }

    pub(super) async fn cmd_merge(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
        method: Option<MergeMethod>,
    ) -> Result<CardSpec, SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Pr) {
            Ok(r) => r,
            Err(card) => return Ok(*card),
        };
        let repo_full = format!("{}/{}", resolved.owner, resolved.repo);
        let fallback_summary = format!("合并 PR {repo_full}#{}", resolved.number);
        let action = GithubUserAction::MergePullRequest {
            owner: resolved.owner,
            repo: resolved.repo,
            number: resolved.number,
            commit_title: None,
            commit_message: None,
            merge_method: method,
            sha: None,
        };
        self.execute_high_risk(
            client,
            &env.bot_id,
            actor,
            &repo_full,
            resolved.short_id,
            action,
            &fallback_summary,
        )
        .await
    }

    pub(super) async fn cmd_close(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        tref: TargetRef,
    ) -> Result<CardSpec, SdkError> {
        let resolved = match self.resolve_ref(&tref, ShortRefKind::Issue) {
            Ok(r) => r,
            Err(card) => return Ok(*card),
        };
        let repo_full = format!("{}/{}", resolved.owner, resolved.repo);
        let (action, summary) = match resolved.kind {
            ShortRefKind::Pr | ShortRefKind::ReviewComment => (
                GithubUserAction::ClosePullRequest {
                    owner: resolved.owner,
                    repo: resolved.repo,
                    number: resolved.number,
                },
                format!("关闭 PR {repo_full}#{}", resolved.number),
            ),
            ShortRefKind::Issue => (
                GithubUserAction::CloseIssue {
                    owner: resolved.owner,
                    repo: resolved.repo,
                    number: resolved.number,
                    state_reason: None,
                },
                format!("关闭 Issue {repo_full}#{}", resolved.number),
            ),
        };
        self.execute_high_risk(
            client,
            &env.bot_id,
            actor,
            &repo_full,
            resolved.short_id,
            action,
            &summary,
        )
        .await
    }

    async fn cmd_inbox(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        target: MessageTarget,
        limit: Option<u32>,
    ) -> Result<CardSpec, SdkError> {
        let res = match client
            .inbox_drain(&env.bot_id, target, Some(limit.unwrap_or(5)))
            .await
        {
            Ok(r) => r,
            Err(err) => return Ok(format_rpc_error_card("拉取待读通知失败", err)),
        };
        if res.items.is_empty() {
            return Ok(build_notice_card(
                CardTone::Neutral,
                "暂无",
                "待读收件箱为空",
                "当前没有因主动配额超限暂存的通知。",
                None,
            ));
        }
        let lines: Vec<String> = res
            .items
            .iter()
            .map(|item| {
                let text = match &item.body {
                    MessageBody::Text(t) => t.clone(),
                    MessageBody::Card(c) => format!("{} {}", c.tone.glyph(), c.title),
                    MessageBody::Media { media_id, caption } => caption
                        .clone()
                        .unwrap_or_else(|| format!("（媒体 {media_id}）")),
                    MessageBody::RawMarkdown { .. } => "（富文本消息）".to_owned(),
                };
                format!("• {} · {}", item.plugin_id, truncate_chars(&text, 84))
            })
            .collect();
        Ok(
            CardSpec::builder(format!("已取出 {} 条待读通知", res.items.len()))
                .tone(CardTone::Info)
                .eyebrow("GitHub 待读")
                .badge(format!("剩余 {}", res.remaining))
                .body(lines.join("\n"))
                .footnote("剩余条目可再次发送 /gh inbox 拉取")
                .build(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_high_risk(
        &self,
        client: &HostClient,
        bot_id: &str,
        actor: &str,
        repo_full: &str,
        short_id: Option<i64>,
        action: GithubUserAction,
        fallback_summary: &str,
    ) -> Result<CardSpec, SdkError> {
        let rpc_res = client
            .github_as_user_action(bot_id, actor, action.clone(), None)
            .await;
        if let Some(challenge) = extract_confirmation_challenge(&rpc_res, fallback_summary) {
            let expires_at_unix = Utc::now().timestamp() + challenge.ttl_secs;
            let cfm = PendingConfirmation {
                token: challenge.token.clone(),
                bot_id: bot_id.to_owned(),
                actor_openid: actor.to_owned(),
                repo_full_name: repo_full.to_owned(),
                short_id,
                action,
                summary: challenge.summary.clone(),
                expires_at_unix,
            };
            self.store
                .save_confirmation(&cfm)
                .map_err(|e| SdkError::Handler(e.to_string()))?;
            return Ok(build_confirmation_card(
                repo_full,
                short_id,
                actor,
                &challenge.summary,
                &challenge.token,
                &challenge.expires_hint,
            ));
        }

        match rpc_res {
            Ok(res) => Ok(format_action_done_card(fallback_summary, &res)),
            Err(err) => Ok(format_rpc_error_card("高危操作执行失败", err)),
        }
    }
}

/// 仅对普通成员开放的 `/gh` 子命令前缀预检（防参数错误文案泄露管理员子命令用法）。
fn raw_args_start_with_public_subcommand(raw: &str) -> bool {
    let mut tokens = raw.split_whitespace();
    let Some(first) = tokens.next() else {
        return true;
    };
    match first.to_ascii_lowercase().as_str() {
        "help" | "-h" | "--help" | "verify" | "verify-confirm" | "vconfirm" | "check" => true,
        "verify-repo" | "verify-repos" | "vrepo" => match tokens.next() {
            None => true,
            Some(sub) => matches!(sub.to_ascii_lowercase().as_str(), "list" | "ls"),
        },
        _ => false,
    }
}

/// 纵深 RBAC：判断解析后的 `/gh` 指令是否允许普通成员执行。
fn is_public_gh_command(cmd: &GhCommand, actor: &str) -> bool {
    match cmd {
        GhCommand::Help | GhCommand::Verify | GhCommand::VerifyConfirm { .. } => true,
        GhCommand::Check { openid: None } => true,
        GhCommand::Check {
            openid: Some(target),
        } => !actor.trim().is_empty() && target.trim() == actor.trim(),
        GhCommand::VerifyRepo {
            action: VerifyRepoAction::List,
        } => true,
        _ => false,
    }
}

fn build_admin_only_card() -> CardSpec {
    build_notice_card(
        CardTone::Warning,
        "仅管理员",
        "权限不足",
        "该指令仅限管理员使用，发送 /gh help 查看可用指令。",
        None,
    )
}

/// 从 QQ 消息事件中提取全部图片附件（支持群聊、单聊、频道及私信）。
pub(super) fn extract_image_attachments(event: &QqEvent) -> Vec<&Attachment> {
    let slice: &[Attachment] = match event {
        QqEvent::GroupAtMessageCreate(ev) | QqEvent::GroupMessageCreate(ev) => &ev.attachments,
        QqEvent::C2cMessageCreate(ev) => &ev.attachments,
        QqEvent::AtMessageCreate(ev)
        | QqEvent::MessageCreate(ev)
        | QqEvent::DirectMessageCreate(ev) => &ev.attachments,
        _ => &[],
    };
    slice
        .iter()
        .filter(|att| is_image_attachment(att))
        .collect()
}

fn is_image_attachment(att: &Attachment) -> bool {
    let Some(url) = normalize_attachment_url(att.url.as_deref()) else {
        return false;
    };
    if let Some(ct) = att.content_type.as_deref() {
        let lower = ct.trim().to_ascii_lowercase();
        if lower.starts_with("image/") {
            return true;
        }
        if !lower.is_empty() && lower != "application/octet-stream" {
            return false;
        }
    }
    let name_or_url = att
        .filename
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&url);
    let path_part = name_or_url
        .split('?')
        .next()
        .unwrap_or(name_or_url)
        .to_ascii_lowercase();
    path_part.ends_with(".png")
        || path_part.ends_with(".jpg")
        || path_part.ends_with(".jpeg")
        || path_part.ends_with(".gif")
        || path_part.ends_with(".webp")
        || att.width.unwrap_or(0) > 0
        || att.height.unwrap_or(0) > 0
}

fn normalize_attachment_url(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("//") {
        Some(format!("https:{s}"))
    } else if s.starts_with("https://") || s.starts_with("http://") {
        Some(s.to_owned())
    } else {
        None
    }
}

/// 优先按文件魔数识别常见图片 MIME，避免 QQ 返回 `application/octet-stream` 导致宿主拒绝。
fn detect_image_content_type(
    bytes: &[u8],
    att_ct: Option<&str>,
    header_ct: Option<&str>,
) -> &'static str {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return "image/png";
    }
    if bytes.len() >= 3 && &bytes[..3] == b"\xFF\xD8\xFF" {
        return "image/jpeg";
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return "image/gif";
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    for cand in [att_ct, header_ct].into_iter().flatten() {
        let base = cand
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match base.as_str() {
            "image/png" => return "image/png",
            "image/jpeg" | "image/jpg" => return "image/jpeg",
            "image/gif" => return "image/gif",
            "image/webp" => return "image/webp",
            _ => {}
        }
    }
    "image/jpeg"
}
