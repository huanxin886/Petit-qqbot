//! `gh:` 互动按钮回调、二次确认防他人抢点与快速回复会话锁处理器。

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::{DispatchOutcome, EventDispatchParams, EventEnvelope};
use chrono::Utc;
use qq_official_types::{CardTone, InteractionAckCode, QqEvent};
use serde_json::json;

use crate::cards::build_notice_card;
use crate::command::{TargetRef, parse_target_ref};
use crate::handlers::{
    PluginContext, QUICK_REPLY_TTL_SECS, format_action_done_card, format_rpc_error_card,
    reply_if_target, reply_session_key,
};
use crate::image_render::reply_github_image_or_card;
use crate::store::ReplySession;

impl PluginContext {
    /// 处理 `gh:` 前缀互动按钮回调（严格先 `ack_interaction`，并对二次确认做发起者本人校验）。
    pub async fn handle_interaction(
        &self,
        client: HostClient,
        params: EventDispatchParams,
    ) -> Result<DispatchOutcome, SdkError> {
        let env = &params.envelope;
        let Some(interaction_id) = env.interaction_id.as_deref() else {
            return Ok(DispatchOutcome::Ignored);
        };
        let button_data = extract_button_data(&env.event)
            .or(params.route_key.as_deref())
            .unwrap_or("")
            .to_owned();
        let Some(actor) = env.actor_openid.as_deref().filter(|s| !s.is_empty()) else {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
                .await;
            return Ok(DispatchOutcome::Handled);
        };
        if !env.effective_actor_level().is_admin() {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::AdminOnly)
                .await;
            return Ok(DispatchOutcome::Handled);
        }

        if let Some(token) = button_data.strip_prefix("gh:confirm:") {
            return self
                .on_confirm_click(&client, env, interaction_id, actor, token)
                .await;
        }
        if let Some(token) = button_data.strip_prefix("gh:cancel:") {
            return self
                .on_cancel_click(&client, env, interaction_id, actor, token)
                .await;
        }
        if let Some(ref_str) = button_data.strip_prefix("gh:approve:") {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
                .await;
            let card = match parse_target_ref(ref_str) {
                Ok(tref) => self.cmd_approve(&client, env, actor, tref, None).await?,
                Err(e) => build_notice_card(
                    CardTone::Warning,
                    "无效",
                    "无效按钮引用",
                    e.to_string(),
                    None,
                ),
            };
            reply_if_target(&client, env, card).await?;
            return Ok(DispatchOutcome::Handled);
        }
        if let Some(ref_str) = button_data.strip_prefix("gh:reply:") {
            return self
                .on_quick_reply_click(&client, env, interaction_id, actor, ref_str)
                .await;
        }
        if let Some(ref_str) = button_data.strip_prefix("gh:merge:") {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
                .await;
            let card = match parse_target_ref(ref_str) {
                Ok(tref) => self.cmd_merge(&client, env, actor, tref, None).await?,
                Err(e) => build_notice_card(
                    CardTone::Warning,
                    "无效",
                    "无效按钮引用",
                    e.to_string(),
                    None,
                ),
            };
            reply_if_target(&client, env, card).await?;
            return Ok(DispatchOutcome::Handled);
        }
        if let Some(ref_str) = button_data.strip_prefix("gh:close:") {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
                .await;
            let card = match parse_target_ref(ref_str) {
                Ok(tref) => self.cmd_close(&client, env, actor, tref).await?,
                Err(e) => build_notice_card(
                    CardTone::Warning,
                    "无效",
                    "无效按钮引用",
                    e.to_string(),
                    None,
                ),
            };
            reply_if_target(&client, env, card).await?;
            return Ok(DispatchOutcome::Handled);
        }

        let _ = client
            .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
            .await;
        Ok(DispatchOutcome::Ignored)
    }

    /// 兜底/会话处理器：承接 `gh:reply:#rID` 触发的 120s 快速回复会话。
    pub async fn handle_fallback(
        &self,
        client: HostClient,
        params: EventDispatchParams,
    ) -> Result<DispatchOutcome, SdkError> {
        let env = &params.envelope;
        if !env.effective_actor_level().is_admin() {
            if let (Some(target), Some(actor)) =
                (env.source_target.as_ref(), env.actor_openid.as_deref())
            {
                let key = reply_session_key(&env.bot_id, target, actor);
                let now = Utc::now().timestamp();
                if let Ok(Some(session)) = self.store.take_active_reply_session(&key, now) {
                    let _ = client.release_session(&key, session.lease_token).await;
                }
            }
            return Ok(DispatchOutcome::Ignored);
        }
        let (Some(target), Some(actor)) = (
            env.source_target.as_ref(),
            env.actor_openid.as_deref(),
        ) else {
            return Ok(DispatchOutcome::Ignored);
        };
        let has_images = !crate::handlers::commands::extract_image_attachments(&env.event).is_empty();
        let cleaned = crate::command::strip_qq_attachment_tags(
            env.text_content.as_deref().unwrap_or(""),
        );
        let trimmed = cleaned.as_str();
        if trimmed.is_empty() && !has_images {
            return Ok(DispatchOutcome::Ignored);
        }

        let key = reply_session_key(&env.bot_id, target, actor);
        let now = Utc::now().timestamp();
        let Ok(Some(session)) = self.store.take_active_reply_session(&key, now) else {
            return Ok(DispatchOutcome::Ignored);
        };

        let _ = client.release_session(&key, session.lease_token).await;
        if (!has_images && trimmed.is_empty())
            || trimmed == "取消"
            || trimmed.eq_ignore_ascii_case("/cancel")
        {
            let card = build_notice_card(
                CardTone::Neutral,
                "已取消",
                format!("已取消对 #r{} 的快速回复", session.short_id),
                "会话锁已释放。",
                None,
            );
            client.reply_card(env, card).await?;
            return Ok(DispatchOutcome::Handled);
        }

        let (card, img) = self
            .cmd_reply(
                &client,
                env,
                actor,
                TargetRef::ShortId(session.short_id),
                trimmed.to_owned(),
            )
            .await?;
        if let Some(payload) = img {
            reply_github_image_or_card(&client, env, &payload, card).await?;
        } else {
            client.reply_card(env, card).await?;
        }
        Ok(DispatchOutcome::Handled)
    }

    async fn on_confirm_click(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        interaction_id: &str,
        actor: &str,
        token: &str,
    ) -> Result<DispatchOutcome, SdkError> {
        let cfm = match self.store.get_confirmation(token) {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = client
                    .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Duplicate)
                    .await;
                return Ok(DispatchOutcome::Handled);
            }
            Err(err) => return Err(SdkError::Handler(err.to_string())),
        };

        // 服务端强制校验发起者本人，不单靠 QQ 客户端按钮 `SpecifyUsers` 过滤。
        if cfm.actor_openid != actor || cfm.bot_id != env.bot_id {
            let _ = client
                .ack_interaction(
                    &env.bot_id,
                    interaction_id,
                    InteractionAckCode::NoPermission,
                )
                .await;
            return Ok(DispatchOutcome::Handled);
        }

        if Utc::now().timestamp() > cfm.expires_at_unix {
            let _ = self.store.consume_confirmation(token, actor);
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
                .await;
            reply_if_target(
                client,
                env,
                build_notice_card(
                    CardTone::Warning,
                    "已过期",
                    "二次确认已过期",
                    "请重新发送指令生成新的确认卡片。",
                    None,
                ),
            )
            .await?;
            return Ok(DispatchOutcome::Handled);
        }

        let consumed = self
            .store
            .consume_confirmation(token, actor)
            .map_err(|e| SdkError::Handler(e.to_string()))?;
        if !consumed {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Duplicate)
                .await;
            return Ok(DispatchOutcome::Handled);
        }

        let _ = client
            .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
            .await;

        let card = match client
            .github_as_user_action(&cfm.bot_id, actor, cfm.action, Some(token.to_owned()))
            .await
        {
            Ok(res) => format_action_done_card(&cfm.summary, &res),
            Err(err) => format_rpc_error_card("确认执行失败", err),
        };
        reply_if_target(client, env, card).await?;
        Ok(DispatchOutcome::Handled)
    }

    async fn on_cancel_click(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        interaction_id: &str,
        actor: &str,
        token: &str,
    ) -> Result<DispatchOutcome, SdkError> {
        let cfm = match self.store.get_confirmation(token) {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = client
                    .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Duplicate)
                    .await;
                return Ok(DispatchOutcome::Handled);
            }
            Err(err) => return Err(SdkError::Handler(err.to_string())),
        };

        if cfm.actor_openid != actor || cfm.bot_id != env.bot_id {
            let _ = client
                .ack_interaction(
                    &env.bot_id,
                    interaction_id,
                    InteractionAckCode::NoPermission,
                )
                .await;
            return Ok(DispatchOutcome::Handled);
        }

        let _ = self.store.consume_confirmation(token, actor);
        let _ = client
            .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
            .await;
        reply_if_target(
            client,
            env,
            build_notice_card(
                CardTone::Neutral,
                "已取消",
                format!("已取消：{}", cfm.summary),
                "未对 GitHub 执行任何写操作。",
                None,
            ),
        )
        .await?;
        Ok(DispatchOutcome::Handled)
    }

    async fn on_quick_reply_click(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        interaction_id: &str,
        actor: &str,
        ref_str: &str,
    ) -> Result<DispatchOutcome, SdkError> {
        let Ok(TargetRef::ShortId(short_id)) = parse_target_ref(ref_str) else {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
                .await;
            return Ok(DispatchOutcome::Handled);
        };
        let Some(target) = env.source_target.as_ref() else {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
                .await;
            return Ok(DispatchOutcome::Handled);
        };
        let sref = match self.store.get_short_ref(short_id) {
            Ok(Some(r)) => r,
            _ => {
                let _ = client
                    .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Failed)
                    .await;
                return Ok(DispatchOutcome::Handled);
            }
        };

        let key = reply_session_key(&env.bot_id, target, actor);
        let lease = client
            .acquire_session(
                &key,
                QUICK_REPLY_TTL_SECS,
                Some(json!({ "short_id": short_id, "actor_openid": actor })),
            )
            .await?;

        if !lease.acquired {
            let _ = client
                .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::TooFrequent)
                .await;
            return Ok(DispatchOutcome::Handled);
        }

        let session = ReplySession {
            session_key: key,
            bot_id: env.bot_id.clone(),
            actor_openid: actor.to_owned(),
            short_id,
            lease_token: lease.lease_token,
            expires_at_unix: Utc::now().timestamp() + QUICK_REPLY_TTL_SECS as i64,
        };
        self.store
            .save_reply_session(&session)
            .map_err(|e| SdkError::Handler(e.to_string()))?;
        let _ = client
            .ack_interaction(&env.bot_id, interaction_id, InteractionAckCode::Success)
            .await;

        reply_if_target(
            client,
            env,
            build_notice_card(
                CardTone::Info,
                "回复",
                format!("正在回复 {}#{} (#r{short_id})", sref.repo_full_name, sref.number),
                format!(
                    "请直接发送下一条消息作为评论内容（支持文字、图文或仅发图片，{QUICK_REPLY_TTL_SECS} 秒内有效，发送“取消”退出）。"
                ),
                None,
            ),
        )
        .await?;
        Ok(DispatchOutcome::Handled)
    }
}

fn extract_button_data(event: &QqEvent) -> Option<&str> {
    match event {
        QqEvent::InteractionCreate(ev) => ev.button_data(),
        _ => None,
    }
}
