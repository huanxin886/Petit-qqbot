//! 新成员入群自动 GitHub 开发者身份守卫（禁言 → 发专属直连验证链接 → 通过自动解禁+欢迎 → 超时核验仍禁言则移出）。
//!
//! 安全不变量：
//! - **绝不误踢**：超时巡检前必须实查 `GET /v2/groups/{group_openid}/restrict_chat_setting`；
//!   接口报错时仅退避重试（最多 5 次）绝不移出成员；若管理员已人工解除禁言或成员已验证/退群，绝不移出。
//! - **免确认码直通**：入群守卫签发的 `scope_id = join_gate:<group_openid>` 强制走免短码直通流程，
//!   网页完成只读授权并通过规则校验后立即原子落库、自动解除禁言并在群内发送欢迎语。
//! - **权限保护**：对管理员与超级管理员永不自动禁言或移出。

use bot_core::{
    GroupJoinVerificationRecord, MAX_JOIN_GATE_MUTE_SECS, NewAuditLog, NewGroupJoinVerification,
    redact_diagnostic_text,
};
use bot_identity_github::{JOIN_GATE_SCOPE_PREFIX, VerifyCallbackOutcome};
use bot_rpc_schema::{EventEnvelope, MessageBody, PermissionLevel, QqSendParams};
use chrono::{DateTime, Duration as ChronoDuration, FixedOffset, SecondsFormat, Utc};
use qq_official_types::{
    ButtonRow, CardButton, CardSpec, CardTone, GroupMemberEvent, GroupRestrictChatSetting,
    KeyboardPayload, MarkdownPayload, MessageTarget, RenderMode,
};
use serde_json::json;

use crate::builtin_access::BuiltinCmdOutput;
use crate::state::HostState;

/// 退避重试最大次数（超过后置为 `check_failed` / `kick_failed` 并记告警，绝不静默误踢）。
const MAX_JOIN_GATE_RETRY_ATTEMPTS: u32 = 5;
/// QQ 被动 `event_id` 回复保守有效窗口（官方为 300s，留 30s 余量）。
const PASSIVE_EVENT_REPLY_SAFE_SECS: i64 = 270;
/// 每次后台超时巡检最多处理的到期记录条数。
const SWEEP_BATCH_LIMIT: u32 = 50;

/// 判断指定 `(bot_id, group_openid)` 当前是否启用入群守卫（动态 SQLite 覆写优先级高于静态配置）。
pub async fn is_group_join_gate_active(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
) -> bool {
    if !state.github_verify.is_enabled() {
        return false;
    }
    let gid = group_openid.trim();
    if gid.is_empty() {
        return false;
    }
    if let Ok(Some(ov)) = state.store.get_group_join_gate_override(bot_id, gid).await {
        return ov.enabled;
    }
    state
        .config
        .github_verify
        .join_gate
        .matches_static_group(gid)
}

/// 处理 `GROUP_MEMBER_ADD` 新成员入群事件：自动禁言约 30 天 + 发送免确认码直连验证链接。
pub async fn handle_group_member_add(
    state: &HostState,
    envelope: &EventEnvelope,
    ev: &GroupMemberEvent,
) {
    let bot_id = envelope.bot_id.as_str();
    let group_openid = ev.group_openid.trim();
    let member_openid = ev.member_openid.trim();
    if group_openid.is_empty() || member_openid.is_empty() {
        return;
    }
    if !is_group_join_gate_active(state, bot_id, group_openid).await {
        return;
    }

    // 管理员 / 超级管理员永不自动禁言。
    if state.is_admin(bot_id, member_openid).await {
        tracing::info!(
            bot_id,
            group_openid,
            member_openid,
            "join_gate: skipping admin/super_admin newcomer"
        );
        return;
    }

    let gate_cfg = &state.config.github_verify.join_gate;
    let group_name = resolve_group_display_name(gate_cfg.group_display_name.as_str());
    let target = MessageTarget::Group {
        group_openid: group_openid.to_owned(),
    };
    let join_event_id = (!envelope.event_id.trim().is_empty()).then(|| envelope.event_id.clone());

    // 若已通过本 Bot 的 GitHub 校验且开启老成员直通，则免禁言直接欢迎。
    if gate_cfg.skip_if_already_verified
        && let Ok(Some(existing)) = state
            .store
            .get_github_verify_record(bot_id, member_openid)
            .await
        && existing.passed
    {
        let md_text = format!(
            "<qqbot-at-user id=\"{member_openid}\" /> 欢迎加入 {group_name}！检测到你的 GitHub 账号 @{} 已通过开发者身份校验，已为你免禁言直接放行。",
            existing.github_login
        );
        let plain_text = format!(
            "欢迎 @{} 加入 {group_name}！检测到你的 GitHub 账号已通过开发者身份校验，已为你免禁言直接放行。",
            existing.github_login
        );
        send_group_mention_resilient(
            state,
            bot_id,
            &target,
            &md_text,
            &plain_text,
            None,
            None,
            join_event_id.as_deref(),
        )
        .await;
        record_join_gate_audit(
            state,
            bot_id,
            member_openid,
            "join_gate.bypass_verified",
            group_openid,
            "ok",
            Some(json!({ "github_login": existing.github_login })),
        )
        .await;
        return;
    }

    let now = Utc::now();
    let now_unix = now.timestamp();
    let mute_secs = gate_cfg
        .mute_duration_secs
        .clamp(60, MAX_JOIN_GATE_MUTE_SECS);
    let timeout_secs = gate_cfg.verify_timeout_secs.clamp(60, 86_400);
    let mute_expire_dt =
        now + ChronoDuration::seconds(i64::try_from(mute_secs).unwrap_or(2_591_400));
    let mute_expire_rfc3339 = mute_expire_dt.to_rfc3339_opts(SecondsFormat::Secs, true);
    let deadline_unix = now_unix.saturating_add(i64::try_from(timeout_secs).unwrap_or(3_600));

    // 1. 立即执行 QQ API v2 成员禁言（约 30 天）。
    let mut mute_error: Option<String> = None;
    match state.sender.client(bot_id) {
        Ok(client) => {
            if let Err(err) = client
                .restrict_group_member_mute(group_openid, member_openid, &mute_expire_rfc3339)
                .await
            {
                let safe = redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    bot_id,
                    group_openid,
                    member_openid,
                    error = %safe,
                    "join_gate: restrict_group_member_mute failed"
                );
                mute_error = Some(safe);
            }
        }
        Err(err) => {
            let safe = redact_diagnostic_text(&err.to_string(), 240);
            tracing::warn!(bot_id, error = %safe, "join_gate: bot client unavailable for mute");
            mute_error = Some(safe);
        }
    }

    // 2. 签发 1 小时有效、强制免确认码的专属 GitHub 校验链接。
    let scope_id = format!("{JOIN_GATE_SCOPE_PREFIX}{group_openid}");
    let (started, verify_state) = match state
        .github_verify
        .start_verify_with_options(
            bot_id,
            member_openid,
            true,
            Some(&scope_id),
            &[],
            Some(timeout_secs),
            true,
        )
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let safe = redact_diagnostic_text(&err.to_string(), 240);
            tracing::error!(
                bot_id,
                group_openid,
                member_openid,
                error = %safe,
                "join_gate: failed to mint verify link for newcomer"
            );
            return;
        }
    };

    // 记录本次签发的完整授权地址：成员反馈 404 时可与 GitHub 侧逐字节比对（state 一次性、不含密钥）。
    tracing::info!(
        bot_id,
        group_openid,
        member_openid,
        authorize_url = %started.authorize_url,
        "join_gate: minted verify link"
    );

    // 3. 写入 SQLite V10 `group_join_verifications`，供 OAuth 回调自动解禁与 1 小时超时巡检使用。
    if let Err(err) = state
        .store
        .create_group_join_verification(NewGroupJoinVerification {
            bot_id: bot_id.to_owned(),
            group_openid: group_openid.to_owned(),
            member_openid: member_openid.to_owned(),
            verify_state,
            join_event_id: join_event_id.clone(),
            muted_until_rfc3339: mute_expire_rfc3339.clone(),
            deadline_unix,
            created_at_unix: now_unix,
        })
        .await
    {
        let safe = redact_diagnostic_text(&err.to_string(), 240);
        tracing::error!(
            bot_id,
            group_openid,
            member_openid,
            error = %safe,
            "join_gate: failed to persist group_join_verification"
        );
        return;
    }

    // 4. 紧凑 Markdown 入群卡片 + 底部验证大按钮（优先 QQ 群 Markdown `<qqbot-at-user id="..." />` 渲染真实蓝色 @昵称；
    //    若无原生 Markdown 权限则降级为排版清爽的纯文本，尝试读取禁言列表昵称，绝不暴露原始 member_openid）。
    let timeout_label = format_timeout_zh(timeout_secs);
    let deadline_hm = format_bjt_hhmm(deadline_unix);
    let fallback_hint = gate_cfg.fallback_group_hint.trim();
    let footnote_line = if fallback_hint.is_empty() {
        "※ 仅申请 GitHub 公开资料只读权限，令牌核验后立即销毁。".to_owned()
    } else {
        format!("※ 仅申请 GitHub 公开资料只读权限；{fallback_hint}")
    };
    let md_fallback_item = if fallback_hint.is_empty() {
        String::new()
    } else {
        format!("\n- **日常交流**：{fallback_hint}")
    };
    let md_text = format!(
        "### ✨ 欢迎加入 {group_name}\n\n\
<qqbot-at-user id=\"{member_openid}\" />\n\n\
> 新成员入群先临时禁言，**验证通过后自动解除**。请在 **{timeout_label}**（{deadline_hm} 前）点击下方按钮完成 GitHub 开发者验证。\n\n\
- **免确认码**：点击下方按钮或 [前往验证]({})，授权通过即自动解禁\n\
- **仅只读权限**：只读取公开资料，令牌核验后立即销毁{md_fallback_item}",
        started.authorize_url
    );
    let verify_keyboard = KeyboardPayload::inline(vec![ButtonRow {
        buttons: vec![
            CardButton::link(
                "join_gate_verify",
                "前往 GitHub 验证",
                started.authorize_url.clone(),
            )
            .primary()
            .to_qq_button(),
        ],
    }]);
    let member_nickname = if mute_error.is_none() {
        fetch_muted_member_nickname(state, bot_id, group_openid, member_openid).await
    } else {
        None
    };
    let plain_greeting = match member_nickname.as_deref() {
        Some(nick) => format!("@{nick}"),
        None => "新成员你好".to_owned(),
    };
    let plain_text = format!(
        "✨ 欢迎加入 {group_name}\n\
{plain_greeting}\n\
────────────────────\n\
新成员入群先临时禁言，验证通过后自动解除。请在 {timeout_label}（{deadline_hm} 前）完成 GitHub 开发者验证。\n\n\
▸ 专属验证链接（免确认码）：\n\
{}\n\n\
{footnote_line}",
        started.authorize_url
    );
    let fallback_card = CardSpec::builder(format!("欢迎加入 {group_name}"))
        .tone(CardTone::Info)
        .eyebrow("开发者入群验证")
        .badge("限时验证")
        .summary_quote(format!(
            "新成员入群先临时禁言，验证通过后自动解除。请在 {timeout_label}（{deadline_hm} 前）完成 GitHub 开发者验证。"
        ))
        .code_field("验证截止", format!("{deadline_hm}（{timeout_label}）"))
        .code_field("验证方式", "免确认码 · 仅只读公开资料")
        .action_row(vec![
            CardButton::link(
                "join_gate_verify",
                "前往 GitHub 验证",
                started.authorize_url.clone(),
            )
            .primary(),
        ])
        .footnote(footnote_line)
        .build();

    send_group_mention_resilient(
        state,
        bot_id,
        &target,
        &md_text,
        &plain_text,
        Some(&verify_keyboard),
        Some(&fallback_card),
        join_event_id.as_deref(),
    )
    .await;

    record_join_gate_audit(
        state,
        bot_id,
        member_openid,
        "join_gate.member_added",
        group_openid,
        if mute_error.is_none() {
            "muted"
        } else {
            "mute_failed"
        },
        Some(json!({
            "mute_until": mute_expire_rfc3339,
            "deadline_unix": deadline_unix,
            "mute_error": mute_error,
        })),
    )
    .await;
}

/// 处理 `GROUP_MEMBER_QUIT` / `GROUP_MEMBER_REMOVE` 退群事件：取消该成员挂起的入群验证任务。
pub async fn handle_group_member_quit(state: &HostState, bot_id: &str, ev: &GroupMemberEvent) {
    let group_openid = ev.group_openid.trim();
    let member_openid = ev.member_openid.trim();
    if group_openid.is_empty() || member_openid.is_empty() {
        return;
    }
    let now_unix = Utc::now().timestamp();
    if let Ok(cnt) = state
        .store
        .mark_join_gate_member_left(bot_id, group_openid, member_openid, now_unix)
        .await
        && cnt > 0
    {
        tracing::info!(
            bot_id,
            group_openid,
            member_openid,
            count = cnt,
            "join_gate: marked pending verification as left"
        );
    }
}

/// 在 GitHub 只读校验通过回调中触发：原子关闭挂起守卫、解除禁言并在群内发送欢迎语。
///
/// 返回 `true` 表示至少命中并处理了 1 条入群守卫记录（供验证前端渲染「已自动解除禁言」提示）。
pub async fn on_github_verify_passed(state: &HostState, outcome: &VerifyCallbackOutcome) -> bool {
    if !outcome.record.passed {
        return false;
    }
    let bot_id = outcome.record.bot_id.as_str();
    let member_openid = outcome.record.qq_openid.as_str();
    let github_login = outcome.record.github_login.as_str();

    let pending = match state
        .store
        .list_pending_join_gates_for_member(bot_id, member_openid)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            let safe = redact_diagnostic_text(&err.to_string(), 240);
            tracing::warn!(bot_id, member_openid, error = %safe, "join_gate: failed to query pending rows on verify");
            return false;
        }
    };
    if pending.is_empty() {
        return false;
    }

    let now_unix = Utc::now().timestamp();
    let mut handled_any = false;
    for row in pending {
        let claimed = match state
            .store
            .mark_join_gate_verified(row.id, github_login, now_unix)
            .await
        {
            Ok(ok) => ok,
            Err(err) => {
                let safe = redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(id = row.id, error = %safe, "join_gate: failed to mark verified");
                continue;
            }
        };
        if !claimed {
            continue;
        }
        handled_any = true;
        unmute_and_welcome_member(
            state,
            bot_id,
            &row.group_openid,
            member_openid,
            github_login,
            row.join_event_id.as_deref(),
            row.created_at_unix,
            now_unix,
        )
        .await;
    }
    handled_any
}

/// 后台定时巡检到期未验证记录：实查禁言状态，若仍在禁言中则移出群聊；已人工解禁或已验证则安全豁免。
pub async fn sweep_expired_join_gates(state: &HostState, now: DateTime<Utc>) {
    let now_unix = now.timestamp();
    let due_rows = match state
        .store
        .list_due_group_join_verifications(now_unix, SWEEP_BATCH_LIMIT)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            let safe = redact_diagnostic_text(&err.to_string(), 240);
            tracing::warn!(error = %safe, "join_gate: sweep query failed");
            return;
        }
    };

    for row in due_rows {
        // 1. 兜底复核：若成员在到期前已通过校验，立即解禁欢迎而不踢人。
        if let Ok(Some(rec)) = state
            .store
            .get_github_verify_record(&row.bot_id, &row.member_openid)
            .await
            && rec.passed
        {
            if state
                .store
                .mark_join_gate_verified(row.id, &rec.github_login, now_unix)
                .await
                .unwrap_or(false)
            {
                unmute_and_welcome_member(
                    state,
                    &row.bot_id,
                    &row.group_openid,
                    &row.member_openid,
                    &rec.github_login,
                    row.join_event_id.as_deref(),
                    row.created_at_unix,
                    now_unix,
                )
                .await;
            }
            continue;
        }

        // 管理员兜底保护。
        if state.is_admin(&row.bot_id, &row.member_openid).await {
            let _ = state
                .store
                .resolve_join_gate_pending(
                    row.id,
                    "exempted_unmuted",
                    Some("admin_exempt"),
                    now_unix,
                )
                .await;
            continue;
        }

        let Ok(client) = state.sender.client(&row.bot_id) else {
            schedule_or_fail_check(
                state,
                &row,
                row.check_attempts,
                "check_failed",
                "bot client unavailable",
                now_unix,
            )
            .await;
            continue;
        };

        // 2. 实查当前群禁言设置：查询失败绝不盲踢，退避重试！
        let setting = match client
            .get_group_restrict_chat_setting(&row.group_openid)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let safe = redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    id = row.id,
                    bot_id = %row.bot_id,
                    group_openid = %row.group_openid,
                    member_openid = %row.member_openid,
                    attempts = row.check_attempts,
                    error = %safe,
                    "join_gate: restrict_chat_setting query failed; deferring without kicking"
                );
                schedule_or_fail_check(
                    state,
                    &row,
                    row.check_attempts,
                    "check_failed",
                    &safe,
                    now_unix,
                )
                .await;
                continue;
            }
        };

        // 3. 若对方已不在禁言名单（如管理员已人工解禁或已退群），安全豁免绝不踢人。
        if !is_member_currently_muted(&setting, &row.member_openid, now) {
            let _ = state
                .store
                .resolve_join_gate_pending(row.id, "exempted_unmuted", None, now_unix)
                .await;
            record_join_gate_audit(
                state,
                &row.bot_id,
                &row.member_openid,
                "join_gate.exempted_unmuted",
                &row.group_openid,
                "ok",
                None,
            )
            .await;
            continue;
        }

        // 4. 确认超时未验证且仍处于禁言状态 -> 调用官方移出成员接口。
        let member_nickname = setting
            .members
            .iter()
            .find(|m| m.member_openid.trim() == row.member_openid.trim())
            .and_then(|m| m.username.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        match client
            .batch_remove_group_members(&row.group_openid, std::slice::from_ref(&row.member_openid))
            .await
        {
            Ok(_) => {
                let _ = state
                    .store
                    .resolve_join_gate_pending(row.id, "kicked", None, now_unix)
                    .await;
                let timeout_secs = row
                    .deadline_unix
                    .saturating_sub(row.created_at_unix)
                    .max(0) as u64;
                let timeout_label = format_timeout_zh(if timeout_secs > 0 {
                    timeout_secs
                } else {
                    state.config.github_verify.join_gate.verify_timeout_secs.max(60)
                });
                let (kick_md, kick_plain) = match member_nickname.as_deref() {
                    Some(nick) => (
                        format!(
                            "新成员 **{nick}** 因超时（{timeout_label}）未完成 GitHub 入群验证，已自动移出群聊。"
                        ),
                        format!(
                            "新成员 {nick} 因超时（{timeout_label}）未完成 GitHub 入群验证，已自动移出群聊。"
                        ),
                    ),
                    None => (
                        format!(
                            "有新成员因超时（{timeout_label}）未完成 GitHub 入群验证，已自动移出群聊。"
                        ),
                        format!(
                            "有新成员因超时（{timeout_label}）未完成 GitHub 入群验证，已自动移出群聊。"
                        ),
                    ),
                };
                let target = MessageTarget::Group {
                    group_openid: row.group_openid.clone(),
                };
                let usable_event_id = row.join_event_id.as_deref().filter(|_| {
                    now_unix.saturating_sub(row.created_at_unix) <= PASSIVE_EVENT_REPLY_SAFE_SECS
                });
                send_group_mention_resilient(
                    state,
                    &row.bot_id,
                    &target,
                    &kick_md,
                    &kick_plain,
                    None,
                    None,
                    usable_event_id,
                )
                .await;
                record_join_gate_audit(
                    state,
                    &row.bot_id,
                    &row.member_openid,
                    "join_gate.timeout_kicked",
                    &row.group_openid,
                    "kicked",
                    Some(json!({ "deadline_unix": row.deadline_unix })),
                )
                .await;
                tracing::info!(
                    bot_id = %row.bot_id,
                    group_openid = %row.group_openid,
                    member_openid = %row.member_openid,
                    "join_gate: removed unverified muted newcomer after timeout"
                );
            }
            Err(err) => {
                let safe = redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    id = row.id,
                    bot_id = %row.bot_id,
                    group_openid = %row.group_openid,
                    member_openid = %row.member_openid,
                    attempts = row.check_attempts,
                    error = %safe,
                    "join_gate: batch_remove_group_members failed"
                );
                schedule_or_fail_check(
                    state,
                    &row,
                    row.check_attempts,
                    "kick_failed",
                    &safe,
                    now_unix,
                )
                .await;
            }
        }
    }
}

/// 判断成员在 `GET /v2/groups/{group_openid}/restrict_chat_setting` 响应中当前是否仍处于有效禁言中。
#[must_use]
pub fn is_member_currently_muted(
    setting: &GroupRestrictChatSetting,
    member_openid: &str,
    now: DateTime<Utc>,
) -> bool {
    let target = member_openid.trim();
    if target.is_empty() {
        return false;
    }
    let Some(entry) = setting
        .members
        .iter()
        .find(|m| m.member_openid.trim() == target)
    else {
        return false;
    };
    let raw = entry.mute_expire_at.as_deref().map(str::trim).unwrap_or("");
    if raw.is_empty() || raw == "0" {
        return false;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return dt.with_timezone(&Utc) > now;
    }
    if let Ok(ts) = raw.parse::<i64>() {
        return ts > now.timestamp();
    }
    tracing::warn!(
        member_openid = target,
        mute_expire_at = raw,
        "join_gate: unrecognized mute_expire_at format; treating as not muted to avoid false kick"
    );
    false
}

/// 宿主管理员内置指令 `/入群验证`（别名 `/join-gate`、`/进群验证`）。
pub async fn handle_join_gate_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    _actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    let MessageTarget::Group { group_openid } = target else {
        return BuiltinCmdOutput::warning(
            CardSpec::builder("请在目标群聊内执行")
                .tone(CardTone::Warning)
                .badge("群聊专用")
                .summary_quote("入群 GitHub 验证守卫按群生效，请在需要管理的 QQ 群中发送 /入群验证 [状态|开启|关闭|自检]。")
                .build(),
        );
    };

    let sub = args
        .split_whitespace()
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "status".to_owned());
    let now_unix = Utc::now().timestamp();

    match sub.as_str() {
        "开启" | "开" | "on" | "enable" => {
            if !state.github_verify.is_enabled() {
                return BuiltinCmdOutput::error(
                    CardSpec::builder("无法开启入群验证")
                        .tone(CardTone::Danger)
                        .badge("未配置")
                        .summary_quote(
                            "请先在 bot.toml 中启用 [github_verify] 并配置只读 GitHub App 凭据。",
                        )
                        .build(),
                );
            }
            if let Err(err) = state
                .store
                .set_group_join_gate_override(bot_id, group_openid, true, actor, now_unix)
                .await
            {
                return BuiltinCmdOutput::error(
                    CardSpec::builder("开启失败")
                        .tone(CardTone::Danger)
                        .badge("存储异常")
                        .summary_quote(redact_diagnostic_text(&err.to_string(), 180))
                        .build(),
                );
            }
            let probe = probe_group_moderation_permission(state, bot_id, group_openid).await;
            let cfg = &state.config.github_verify.join_gate;
            let tone = if probe.is_ok() {
                CardTone::Success
            } else {
                CardTone::Warning
            };
            let mut b = CardSpec::builder("本群已开启入群 GitHub 验证守卫")
                .tone(tone)
                .badge(if probe.is_ok() {
                    "已生效"
                } else {
                    "缺群管权限"
                })
                .code_field("群 OpenID", group_openid.clone())
                .code_field("自动禁言", format_duration_zh(cfg.mute_duration_secs))
                .code_field("超时移出", format_timeout_zh(cfg.verify_timeout_secs))
                .code_field("确认方式", "免确认码 · 验证通过自动解禁并欢迎");
            match probe {
                Ok(muted_cnt) => {
                    b = b
                        .summary_quote("群管禁言查询权限自检通过，新成员入群将自动禁言并发送专属直连验证链接。")
                        .code_field("当前群禁言数", format!("{muted_cnt} 人"));
                }
                Err(msg) => {
                    b = b.summary_quote(format!(
                        "开关已保存，但群管 API 权限自检未通过：{msg}。请先将本机器人设为本群管理员并在 QQ 开放平台勾选群成员入群事件与群管禁言/踢人权限。"
                    ));
                }
            }
            BuiltinCmdOutput::ok(b.footnote("发送 /入群验证 自检 可随时复测群管权限").build())
        }
        "关闭" | "关" | "off" | "disable" => {
            if let Err(err) = state
                .store
                .set_group_join_gate_override(bot_id, group_openid, false, actor, now_unix)
                .await
            {
                return BuiltinCmdOutput::error(
                    CardSpec::builder("关闭失败")
                        .tone(CardTone::Danger)
                        .badge("存储异常")
                        .summary_quote(redact_diagnostic_text(&err.to_string(), 180))
                        .build(),
                );
            }
            BuiltinCmdOutput::ok(
                CardSpec::builder("本群已关闭入群 GitHub 验证守卫")
                    .tone(CardTone::Neutral)
                    .badge("已关闭")
                    .code_field("群 OpenID", group_openid.clone())
                    .summary_quote("后续新成员加入本群将不再触发自动禁言与验证链接。")
                    .footnote("发送 /入群验证 开启 可随时重新启用")
                    .build(),
            )
        }
        "自检" | "check" | "probe" => {
            let active = is_group_join_gate_active(state, bot_id, group_openid).await;
            let probe = probe_group_moderation_permission(state, bot_id, group_openid).await;
            match probe {
                Ok(muted_cnt) => BuiltinCmdOutput::ok(
                    CardSpec::builder("入群验证权限自检通过")
                        .tone(CardTone::Success)
                        .badge("权限正常")
                        .code_field("守卫状态", if active { "已开启" } else { "未开启" })
                        .code_field("群管接口", "GET restrict_chat_setting 正常")
                        .code_field("当前群禁言数", format!("{muted_cnt} 人"))
                        .code_field("群 OpenID", group_openid.clone())
                        .summary_quote("已确认本机器人具备本群禁言查询接口权限；请同时确保开放平台已订阅 GROUP_MEMBER_ADD / GROUP_MEMBER_QUIT 事件并勾选移出成员权限。")
                        .build(),
                ),
                Err(msg) => BuiltinCmdOutput::warning(
                    CardSpec::builder("入群验证权限自检未通过")
                        .tone(CardTone::Warning)
                        .badge("需授权")
                        .code_field("守卫状态", if active { "已开启" } else { "未开启" })
                        .code_field("群 OpenID", group_openid.clone())
                        .summary_quote(format!(
                            "调用官方群禁言查询接口失败：{msg}。请将本机器人设为本群管理员并在 QQ 开放平台开通群管理权限。"
                        ))
                        .build(),
                ),
            }
        }
        "放行" | "pass" | "exempt" => {
            let target_arg = args.split_whitespace().nth(1).unwrap_or("").trim();
            handle_join_gate_pass(state, bot_id, actor, group_openid, target_arg, now_unix).await
        }
        _ => {
            let active = is_group_join_gate_active(state, bot_id, group_openid).await;
            let ov = state
                .store
                .get_group_join_gate_override(bot_id, group_openid)
                .await
                .ok()
                .flatten();
            let pending_cnt = state
                .store
                .count_pending_join_gates_in_group(bot_id, group_openid)
                .await
                .unwrap_or(0);
            let cfg = &state.config.github_verify.join_gate;
            let source = match ov {
                Some(ref o) => format!("本群动态开关（{}）", if o.enabled { "开" } else { "关" }),
                None if cfg.matches_static_group(group_openid) => "静态配置生效".to_owned(),
                None => "默认关闭".to_owned(),
            };
            BuiltinCmdOutput::ok(
                CardSpec::builder("入群 GitHub 验证守卫状态")
                    .tone(if active {
                        CardTone::Success
                    } else {
                        CardTone::Neutral
                    })
                    .badge(if active { "运行中" } else { "未开启" })
                    .code_field("当前状态", if active { "已开启" } else { "未开启" })
                    .code_field("生效来源", source)
                    .code_field("待验证人数", format!("{pending_cnt} 人"))
                    .code_field("自动禁言", format_duration_zh(cfg.mute_duration_secs))
                    .code_field("超时移出", format_timeout_zh(cfg.verify_timeout_secs))
                    .code_field("群 OpenID", group_openid.clone())
                    .footnote("可用子命令：/入群验证 开启 | 关闭 | 自检 | 状态 | 放行 [序号|all]")
                    .build(),
            )
        }
    }
}

async fn probe_group_moderation_permission(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
) -> Result<usize, String> {
    let client = state
        .sender
        .client(bot_id)
        .map_err(|e| redact_diagnostic_text(&e.to_string(), 160))?;
    let setting = client
        .get_group_restrict_chat_setting(group_openid)
        .await
        .map_err(|e| redact_diagnostic_text(&e.to_string(), 160))?;
    Ok(setting.members.len())
}

#[allow(clippy::too_many_arguments)]
async fn unmute_and_welcome_member(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    member_openid: &str,
    github_login: &str,
    join_event_id: Option<&str>,
    created_at_unix: i64,
    now_unix: i64,
) {
    let mut unmute_err: Option<String> = None;
    match state.sender.client(bot_id) {
        Ok(client) => {
            if let Err(err) = client
                .unmute_group_member_v2(group_openid, member_openid)
                .await
            {
                let safe = redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    bot_id,
                    group_openid,
                    member_openid,
                    github_login,
                    error = %safe,
                    "join_gate: unmute_group_member_v2 failed"
                );
                unmute_err = Some(safe);
            }
        }
        Err(err) => {
            let safe = redact_diagnostic_text(&err.to_string(), 240);
            unmute_err = Some(safe);
        }
    }

    let gate_cfg = &state.config.github_verify.join_gate;
    let group_name = resolve_group_display_name(gate_cfg.group_display_name.as_str());
    let md_mention = format!("<qqbot-at-user id=\"{member_openid}\" />");
    let plain_mention = format!("@{github_login}");
    let (welcome_md, welcome_plain) = match gate_cfg
        .welcome_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(tpl) => (
            tpl.replace("{mention}", &md_mention)
                .replace("{github_login}", github_login)
                .replace("{group_name}", group_name),
            tpl.replace("{mention}", &plain_mention)
                .replace("{github_login}", github_login)
                .replace("{group_name}", group_name),
        ),
        None => (
            format!(
                "{md_mention} 验证通过！欢迎 @{github_login} 加入 {group_name}，已为你自动解除禁言，祝开发交流愉快！"
            ),
            format!(
                "验证通过！欢迎 @{github_login} 加入 {group_name}，已为你自动解除禁言，祝开发交流愉快！"
            ),
        ),
    };

    let target = MessageTarget::Group {
        group_openid: group_openid.to_owned(),
    };
    let usable_event_id = join_event_id
        .filter(|_| now_unix.saturating_sub(created_at_unix) <= PASSIVE_EVENT_REPLY_SAFE_SECS);

    send_group_mention_resilient(
        state,
        bot_id,
        &target,
        &welcome_md,
        &welcome_plain,
        None,
        None,
        usable_event_id,
    )
    .await;

    record_join_gate_audit(
        state,
        bot_id,
        member_openid,
        "join_gate.verified_unmuted",
        group_openid,
        if unmute_err.is_none() {
            "ok"
        } else {
            "unmute_failed"
        },
        Some(json!({
            "github_login": github_login,
            "unmute_error": unmute_err,
        })),
    )
    .await;
}

/// 尝试从 `GET restrict_chat_setting` 响应中读取刚被禁言成员的群昵称（仅用于无 Markdown 权限降级纯文本时的友好称呼）。
async fn fetch_muted_member_nickname(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    member_openid: &str,
) -> Option<String> {
    let client = state.sender.client(bot_id).ok()?;
    let setting = client
        .get_group_restrict_chat_setting(group_openid)
        .await
        .ok()?;
    let target = member_openid.trim();
    setting.members.into_iter().find_map(|m| {
        if m.member_openid.trim() == target {
            m.username
                .map(|u| u.trim().to_owned())
                .filter(|u| !u.is_empty())
        } else {
            None
        }
    })
}

/// 弹性群发辅助：优先尝试 QQ 官方 Markdown（`<qqbot-at-user id="..." />` 可渲染真实蓝色 @昵称，可附底部按钮），
/// 无原生 Markdown 权限时依次降级为无原始 ID 的纯文本与按钮卡片（被动 `event_id` 优先，超时再走主动）。
#[allow(clippy::too_many_arguments)]
async fn send_group_mention_resilient(
    state: &HostState,
    bot_id: &str,
    target: &MessageTarget,
    markdown_text: &str,
    plain_text: &str,
    keyboard: Option<&KeyboardPayload>,
    fallback_card: Option<&CardSpec>,
    passive_event_id: Option<&str>,
) {
    let passive_id = passive_event_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ev_id) = passive_id {
        if try_send_body(
            state,
            bot_id,
            target,
            MessageBody::RawMarkdown {
                markdown: MarkdownPayload::native(markdown_text),
                keyboard: keyboard.cloned(),
            },
            RenderMode::NativeMarkdown,
            Some(ev_id.clone()),
            false,
        )
        .await
        {
            return;
        }
        if try_send_body(
            state,
            bot_id,
            target,
            MessageBody::Text(plain_text.to_owned()),
            RenderMode::PlainText,
            Some(ev_id.clone()),
            false,
        )
        .await
        {
            return;
        }
        if let Some(card) = fallback_card
            && try_send_body(
                state,
                bot_id,
                target,
                MessageBody::Card(card.clone()),
                RenderMode::Auto,
                Some(ev_id),
                false,
            )
            .await
        {
            return;
        }
    }

    // 主动兜底（适用于被动 event_id 已超 5 分钟窗口或未提供时）。
    if try_send_body(
        state,
        bot_id,
        target,
        MessageBody::RawMarkdown {
            markdown: MarkdownPayload::native(markdown_text),
            keyboard: keyboard.cloned(),
        },
        RenderMode::NativeMarkdown,
        None,
        true,
    )
    .await
    {
        return;
    }
    if try_send_body(
        state,
        bot_id,
        target,
        MessageBody::Text(plain_text.to_owned()),
        RenderMode::PlainText,
        None,
        true,
    )
    .await
    {
        return;
    }
    if let Some(card) = fallback_card
        && try_send_body(
            state,
            bot_id,
            target,
            MessageBody::Card(card.clone()),
            RenderMode::Auto,
            None,
            true,
        )
        .await
    {
        return;
    }
    tracing::warn!(
        bot_id,
        "join_gate: all delivery modes failed for group notice"
    );
}

async fn try_send_body(
    state: &HostState,
    bot_id: &str,
    target: &MessageTarget,
    body: MessageBody,
    render_mode: RenderMode,
    reply_to_event_id: Option<String>,
    proactive: bool,
) -> bool {
    let params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target: target.clone(),
        body,
        render_mode,
        reply_to_msg_id: None,
        reply_to_event_id,
        proactive,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    state.sender.send("__join_gate__", &params).await.is_ok()
}

async fn schedule_or_fail_check(
    state: &HostState,
    row: &GroupJoinVerificationRecord,
    attempts: u32,
    terminal_status: &str,
    err_msg: &str,
    now_unix: i64,
) {
    let next_attempt = attempts.saturating_add(1);
    if next_attempt >= MAX_JOIN_GATE_RETRY_ATTEMPTS {
        // 终结态多为 QQ 侧权限缺失（例如 40103012「群主已经关闭操作权限」）：只写 warn 日志
        // 会让管理员根本不知道超时移出没生效，因此这里必须补 error 日志与审计留痕。
        tracing::error!(
            id = row.id,
            bot_id = %row.bot_id,
            group_openid = %row.group_openid,
            member_openid = %row.member_openid,
            attempts = next_attempt,
            terminal_status,
            error = err_msg,
            "join_gate: giving up after max retry attempts"
        );
        let _ = state
            .store
            .resolve_join_gate_pending(row.id, terminal_status, Some(err_msg), now_unix)
            .await;
        record_join_gate_audit(
            state,
            &row.bot_id,
            &row.member_openid,
            &format!("join_gate.{terminal_status}"),
            &row.group_openid,
            "failed",
            Some(json!({ "attempts": next_attempt, "error": err_msg })),
        )
        .await;
        return;
    }
    let backoff_secs = i64::from(next_attempt).saturating_mul(60);
    let _ = state
        .store
        .bump_join_gate_check_retry(
            row.id,
            now_unix.saturating_add(backoff_secs),
            err_msg,
            now_unix,
        )
        .await;
}

async fn record_join_gate_audit(
    state: &HostState,
    bot_id: &str,
    member_openid: &str,
    action: &str,
    group_openid: &str,
    result: &str,
    detail: Option<serde_json::Value>,
) {
    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "join_gate".to_owned(),
            actor_id: member_openid.to_owned(),
            bot_id: Some(bot_id.to_owned()),
            action: action.to_owned(),
            target: group_openid.to_owned(),
            result: result.to_owned(),
            detail_json: detail.and_then(|v| serde_json::to_string(&v).ok()),
        })
        .await;
}

fn resolve_group_display_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "开发群"
    } else {
        trimmed
    }
}

fn format_timeout_zh(secs: u64) -> String {
    if secs >= 3_600 && secs % 3_600 == 0 {
        format!("{} 小时", secs / 3_600)
    } else if secs >= 60 {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{secs} 秒")
    }
}

fn format_duration_zh(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时 {mins} 分")
    } else if hours > 0 {
        format!("{hours} 小时 {mins} 分")
    } else {
        format!("{mins} 分钟")
    }
}

/// 将 Unix 秒级时间戳格式化为北京时间（UTC+8）`HH:MM`。
fn format_bjt_hhmm(unix_secs: i64) -> String {
    let bjt = FixedOffset::east_opt(8 * 3600).expect("UTC+8 offset is valid");
    DateTime::<Utc>::from_timestamp(unix_secs, 0)
        .map(|dt| dt.with_timezone(&bjt).format("%H:%M").to_string())
        .unwrap_or_else(|| "到期".to_owned())
}

/// 管理员手动放行待验证新成员：`/入群验证 放行`（列举）| `/入群验证 放行 <序号|all|OpenID前缀>`。
async fn handle_join_gate_pass(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    group_openid: &str,
    target_arg: &str,
    now_unix: i64,
) -> BuiltinCmdOutput {
    let pending = match state
        .store
        .list_pending_join_gates_in_group(bot_id, group_openid, 20)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            return BuiltinCmdOutput::error(
                CardSpec::builder("查询待验证成员失败")
                    .tone(CardTone::Danger)
                    .badge("存储异常")
                    .summary_quote(redact_diagnostic_text(&err.to_string(), 180))
                    .build(),
            );
        }
    };

    if pending.is_empty() {
        return BuiltinCmdOutput::ok(
            CardSpec::builder("当前没有待验证新成员")
                .tone(CardTone::Neutral)
                .badge("空闲")
                .summary_quote("本群目前没有处于入群验证禁言中的新成员。")
                .build(),
        );
    }

    if target_arg.is_empty() || target_arg.eq_ignore_ascii_case("list") || target_arg == "列表" {
        let mut lines = Vec::with_capacity(pending.len());
        for (idx, row) in pending.iter().enumerate() {
            let remain_secs = row.deadline_unix.saturating_sub(now_unix).max(0) as u64;
            let short_id: String = row.member_openid.chars().take(8).collect();
            let nick = fetch_muted_member_nickname(state, bot_id, group_openid, &row.member_openid)
                .await
                .unwrap_or_else(|| format!("成员 {short_id}…"));
            lines.push(format!(
                "{}. {}（截止 {}，剩余 {}）",
                idx + 1,
                nick,
                format_bjt_hhmm(row.deadline_unix),
                format_timeout_zh(remain_secs)
            ));
        }
        return BuiltinCmdOutput::ok(
            CardSpec::builder(format!("本群待验证成员（{} 人）", pending.len()))
                .tone(CardTone::Info)
                .badge("待验证")
                .body(lines.join("\n"))
                .action_row(vec![
                    CardButton::command("pass_1", "放行第 1 位", "/入群验证 放行 1")
                        .primary()
                        .enter(true),
                    CardButton::command("pass_all", "全部放行", "/入群验证 放行 all")
                        .secondary()
                        .enter(true),
                ])
                .footnote("也可发送 /入群验证 放行 <序号 | all | OpenID前缀>")
                .build(),
        );
    }

    let targets: Vec<&GroupJoinVerificationRecord> =
        if target_arg.eq_ignore_ascii_case("all") || target_arg == "全部" {
            pending.iter().collect()
        } else if let Ok(idx) = target_arg.parse::<usize>()
            && idx >= 1
            && idx <= pending.len()
        {
            vec![&pending[idx - 1]]
        } else {
            let needle = target_arg.to_ascii_uppercase();
            pending
                .iter()
                .filter(|r| r.member_openid.to_ascii_uppercase().starts_with(&needle))
                .collect()
        };

    if targets.is_empty() {
        return BuiltinCmdOutput::warning(
            CardSpec::builder("未匹配到待验证成员")
                .tone(CardTone::Warning)
                .badge("未命中")
                .summary_quote(format!(
                    "未找到与「{target_arg}」匹配的待验证记录，请先发送 /入群验证 放行 查看当前序号。"
                ))
                .build(),
        );
    }

    let client = state.sender.client(bot_id).ok();
    let group_name =
        resolve_group_display_name(state.config.github_verify.join_gate.group_display_name.as_str());
    let group_target = MessageTarget::Group {
        group_openid: group_openid.to_owned(),
    };
    let mut passed_count = 0usize;
    let mut unmute_failed = 0usize;

    for row in targets {
        let mut unmute_err: Option<String> = None;
        if let Some(ref c) = client {
            if let Err(err) = c
                .unmute_group_member_v2(group_openid, &row.member_openid)
                .await
            {
                unmute_err = Some(redact_diagnostic_text(&err.to_string(), 160));
                unmute_failed += 1;
            }
        } else {
            unmute_err = Some("bot client unavailable".to_owned());
            unmute_failed += 1;
        }
        let _ = state
            .store
            .resolve_join_gate_pending(row.id, "exempted_manual", Some("admin_pass"), now_unix)
            .await;
        record_join_gate_audit(
            state,
            bot_id,
            &row.member_openid,
            "join_gate.manual_pass",
            group_openid,
            if unmute_err.is_none() {
                "ok"
            } else {
                "unmute_failed"
            },
            Some(json!({ "actor": actor, "unmute_error": unmute_err })),
        )
        .await;
        let md_text = format!(
            "<qqbot-at-user id=\"{}\" /> 已由管理员手动放行并解除禁言，欢迎加入 {group_name}！",
            row.member_openid
        );
        let plain_text = format!("新成员已由管理员手动放行并解除禁言，欢迎加入 {group_name}！");
        send_group_mention_resilient(
            state,
            bot_id,
            &group_target,
            &md_text,
            &plain_text,
            None,
            None,
            None,
        )
        .await;
        passed_count += 1;
    }

    let summary = if unmute_failed == 0 {
        format!("已手动放行并解除禁言 {passed_count} 位新成员，不会再触发超时移出。")
    } else {
        format!(
            "已放行 {passed_count} 位新成员（其中 {unmute_failed} 位调用解禁接口失败，请顺手检查群禁言列表）。"
        )
    };
    BuiltinCmdOutput::ok(
        CardSpec::builder("手动放行完成")
            .tone(if unmute_failed == 0 {
                CardTone::Success
            } else {
                CardTone::Warning
            })
            .badge(format!("放行 {passed_count} 人"))
            .summary_quote(summary)
            .build(),
    )
}
