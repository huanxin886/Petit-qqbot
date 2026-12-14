//! 全部 29 个 Sidecar → Host JSON-RPC 2.0 方法分发与 `Capability` 白名单强制校验。

use std::collections::HashSet;

use bot_core::{
    CronScheduler, EventRouter, PendingNotificationRecord, unix_to_rfc3339, with_active_command_ctx,
};
use bot_identity_github::user_short_code_scope;
use bot_rpc_schema::{
    Capability, GithubAsUserActionParams, GithubBindingStatusParams, GithubConfirmCodeParams,
    GithubInstallationRequestParams, GithubStartBindParams, GithubUnbindParams,
    GithubVerifyConfirmParams, GithubVerifyRepoMutateParams, GithubVerifyReposListParams,
    GithubVerifyStartParams, GithubVerifyStatusParams, InboxDrainParams, InboxDrainResult,
    InboxItem, InboxListParams, InboxListResult, KvDeleteParams, KvDeleteResult, KvEntry,
    KvGetParams, KvGetResult, KvListParams, KvListResult, KvSetParams, KvSetResult,
    MediaPublicUrlParams, MediaRegisterFileParams, MessageBody, PluginHeartbeatParams,
    PluginHeartbeatResult, PluginManifest, PluginRegisterParams, PluginRegisterResult,
    QqInteractionAckParams, QqModerateParams, QqRecallParams, QqSendParams, RpcError, RpcRequest,
    SessionAcquireParams, SessionReleaseParams, SessionReleaseResult, error_codes, methods,
};
use chrono::Utc;
use qq_official_types::MessageTarget;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::state::HostState;

/// 分发单条已通过 `plugin.hello` 握手的 Sidecar → Host RPC 请求。
pub(super) async fn dispatch_sidecar_rpc(
    state: &HostState,
    plugin_id: &str,
    generation: u64,
    manifest: &PluginManifest,
    caps: &HashSet<Capability>,
    req: RpcRequest,
) -> Result<Value, RpcError> {
    if !state.broker.is_current_generation(plugin_id, generation) {
        return Err(RpcError::new(
            error_codes::UNAUTHORIZED,
            "stale plugin WS session superseded by newer connection",
        ));
    }
    if let Some(base_cap) = methods::baseline_capability(&req.method) {
        require_cap(caps, base_cap)?;
    }

    match req.method.as_str() {
        methods::PLUGIN_HELLO => Err(RpcError::invalid_params("plugin.hello already completed")),

        methods::PLUGIN_REGISTER => {
            let params: PluginRegisterParams = parse_params(req.params)?;
            if !params.crons.is_empty() {
                require_cap(caps, Capability::CronRegister)?;
            }
            if params.http_enabled {
                require_cap(caps, Capability::HttpMount)?;
                if manifest.http_mount.is_none() {
                    return Err(RpcError::invalid_params(
                        "http_enabled = true requires `[http_mount]` in plugin.toml",
                    ));
                }
            }

            // 两阶段提交：先只读预校验 Cron 表达式（不修改旧表）→ 再校验并提交路由 → 路由成功后再替换 Cron，
            // 防止 `-32016 ROUTE_CONFLICT` 破坏既有 Cron 或留下半更新态。
            let cron_entries: Vec<(String, String)> = params
                .crons
                .iter()
                .map(|c| (c.id.clone(), c.schedule.clone()))
                .collect();
            let parsed_crons = CronScheduler::parse_plugin_jobs(plugin_id, cron_entries)
                .map_err(|e| e.to_rpc_error())?;

            if !state.broker.is_current_generation(plugin_id, generation) {
                return Err(RpcError::new(
                    error_codes::UNAUTHORIZED,
                    "stale plugin WS session superseded by newer connection",
                ));
            }

            let http_enabled = params.http_enabled;
            let warnings = state
                .router
                .register_plugin(plugin_id, manifest.bot_filter.clone(), params)
                .map_err(|e| e.to_rpc_error())?;

            {
                let mut cron = state
                    .cron
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cron.apply_parsed_jobs(plugin_id, parsed_crons);
            }
            state
                .broker
                .set_http_enabled_if_current(plugin_id, generation, http_enabled);
            // 仅在 `plugin.register` 成功提交路由与 Cron 后才清零重启熔断计数。
            state.supervisor.mark_registered(plugin_id);

            to_json(PluginRegisterResult {
                registered: true,
                warnings,
            })
        }

        methods::PLUGIN_HEARTBEAT => {
            let params: PluginHeartbeatParams = if req.params.is_null() {
                PluginHeartbeatParams::default()
            } else {
                parse_params(req.params)?
            };
            state
                .supervisor
                .record_heartbeat(plugin_id, params.in_flight);
            to_json(PluginHeartbeatResult {
                host_time_unix_ms: Utc::now().timestamp_millis(),
            })
        }

        // ---- QQ 发信与群管 ----
        methods::QQ_SEND => {
            let params: QqSendParams = parse_params(req.params)?;
            super::error_rpc::require_bot_authorized(state, plugin_id, manifest, &params.bot_id)?;
            let is_proactive = params.proactive
                || (params
                    .reply_to_msg_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    && params
                        .reply_to_event_id
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty()));
            require_cap(caps, methods::qq_send_capability(is_proactive))?;
            let active_cmd = params
                .reply_to_event_id
                .as_deref()
                .and_then(|eid| state.lookup_active_command(&params.bot_id, eid));
            let res = match active_cmd {
                Some(cmd) => with_active_command_ctx(
                    params.bot_id.clone(),
                    cmd,
                    state.sender.send(plugin_id, &params),
                )
                .await
                .map_err(|e| e.to_rpc_error())?,
                None => state
                    .sender
                    .send(plugin_id, &params)
                    .await
                    .map_err(|e| e.to_rpc_error())?,
            };
            to_json(res)
        }

        methods::QQ_INTERACTION_ACK => {
            let params: QqInteractionAckParams = parse_params(req.params)?;
            super::error_rpc::require_bot_authorized(state, plugin_id, manifest, &params.bot_id)?;
            let res = state
                .sender
                .ack_interaction(&params)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::QQ_RECALL => {
            let params: QqRecallParams = parse_params(req.params)?;
            super::error_rpc::require_bot_authorized(state, plugin_id, manifest, &params.bot_id)?;
            let res = state
                .sender
                .recall(&params)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::QQ_MODERATE => {
            let params: QqModerateParams = parse_params(req.params)?;
            super::error_rpc::require_bot_authorized(state, plugin_id, manifest, &params.bot_id)?;
            require_cap(caps, methods::qq_moderate_capability(&params.action))?;
            let res = state
                .sender
                .moderate(&params)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        // ---- 富媒体 ----
        methods::MEDIA_REGISTER_FILE => {
            let params: MediaRegisterFileParams = parse_params(req.params)?;
            let data_dir = state.config.storage.plugins_data_dir.join(plugin_id);
            let tmp_dir = data_dir.join("tmp");
            let res = state
                .media
                .register_local_file_with_limit(
                    plugin_id,
                    &data_dir,
                    &tmp_dir,
                    &params,
                    Some(manifest.limits.max_media_bytes),
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::MEDIA_PUBLIC_URL => {
            let params: MediaPublicUrlParams = parse_params(req.params)?;
            let res = state
                .media
                .create_signed_url_for_plugin(plugin_id, &params.media_id, params.ttl_seconds)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        // ---- KV（按 plugin_id 严格隔离）----
        methods::KV_GET => {
            let params: KvGetParams = parse_params(req.params)?;
            let rec = state
                .store
                .kv_get(plugin_id, &params.key, Utc::now().timestamp())
                .await
                .map_err(|e| e.to_rpc_error())?;
            match rec {
                Some(r) => to_json(KvGetResult {
                    found: true,
                    value: Some(r.value),
                    expires_at: r.expires_at.map(unix_to_rfc3339),
                }),
                None => to_json(KvGetResult {
                    found: false,
                    value: None,
                    expires_at: None,
                }),
            }
        }

        methods::KV_SET => {
            let params: KvSetParams = parse_params(req.params)?;
            let now = Utc::now().timestamp();
            let serialized_len = serde_json::to_vec(&params.value)
                .map(|v| v.len())
                .unwrap_or(0);
            if u64::try_from(serialized_len).unwrap_or(u64::MAX) > manifest.limits.max_kv_bytes {
                return Err(RpcError::invalid_params(
                    "kv value exceeds plugin max_kv_bytes limit",
                ));
            }
            let expires_at = params
                .ttl_seconds
                .filter(|&t| t > 0)
                .map(|t| now.saturating_add(i64::try_from(t).unwrap_or(i64::MAX)));
            state
                .store
                .kv_set(plugin_id, &params.key, &params.value, now, expires_at)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(KvSetResult { ok: true })
        }

        methods::KV_DELETE => {
            let params: KvDeleteParams = parse_params(req.params)?;
            let deleted = state
                .store
                .kv_delete(plugin_id, &params.key)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(KvDeleteResult { deleted })
        }

        methods::KV_LIST => {
            let params: KvListParams = if req.params.is_null() {
                KvListParams::default()
            } else {
                parse_params(req.params)?
            };
            let (rows, next_cursor) = state
                .store
                .kv_list(
                    plugin_id,
                    params.prefix.as_deref(),
                    params.cursor.as_deref(),
                    params.limit.unwrap_or(50),
                    Utc::now().timestamp(),
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            let entries = rows
                .into_iter()
                .map(|r| KvEntry {
                    key: r.key,
                    value: r.value,
                    expires_at: r.expires_at.map(unix_to_rfc3339),
                })
                .collect();
            to_json(KvListResult {
                entries,
                next_cursor,
            })
        }

        // ---- 会话锁 ----
        methods::SESSION_ACQUIRE => {
            let params: SessionAcquireParams = parse_params(req.params)?;
            validate_session_key_for_manifest(&params.session_key, manifest)?;
            let res = state.router.acquire_session(
                plugin_id,
                &params.session_key,
                Some(params.ttl_seconds),
                params.metadata,
                Utc::now(),
            );
            to_json(res)
        }

        methods::SESSION_RELEASE => {
            let params: SessionReleaseParams = parse_params(req.params)?;
            validate_session_key_for_manifest(&params.session_key, manifest)?;
            let released = state.router.release_session(
                plugin_id,
                &params.session_key,
                params.lease_token.as_deref(),
            );
            to_json(SessionReleaseResult { released })
        }

        // ---- 超额待读收件箱 ----
        methods::INBOX_LIST => {
            let params: InboxListParams = parse_params(req.params)?;
            let target_json = serde_json::to_string(&params.target)
                .map_err(|e| RpcError::internal(e.to_string()))?;
            let (rows, total) = state
                .store
                .list_pending_notifications(
                    &params.bot_id,
                    &target_json,
                    params.limit.unwrap_or(10),
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            let items = rows.into_iter().filter_map(record_to_inbox_item).collect();
            to_json(InboxListResult { items, total })
        }

        methods::INBOX_DRAIN => {
            let params: InboxDrainParams = parse_params(req.params)?;
            let target_json = serde_json::to_string(&params.target)
                .map_err(|e| RpcError::internal(e.to_string()))?;
            let (rows, remaining) = state
                .store
                .drain_pending_notifications(
                    &params.bot_id,
                    &target_json,
                    params.limit.unwrap_or(5),
                    Utc::now().timestamp(),
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            let items = rows.into_iter().filter_map(record_to_inbox_item).collect();
            to_json(InboxDrainResult { items, remaining })
        }

        // ---- GitHub 无 Token 身份代理 ----
        methods::GITHUB_BINDING_STATUS => {
            let params: GithubBindingStatusParams = parse_params(req.params)?;
            let res = state
                .github
                .binding_status(&params.bot_id, &params.qq_openid)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_START_BIND => {
            let params: GithubStartBindParams = parse_params(req.params)?;
            let (is_group, scope_id) = infer_bind_scope(&params);
            let out = state
                .github
                .start_bind(&params.bot_id, &params.qq_openid, is_group, &scope_id)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(out.into_rpc_result())
        }

        methods::GITHUB_CONFIRM_CODE => {
            let params: GithubConfirmCodeParams = parse_params(req.params)?;
            let user_scope = user_short_code_scope(&params.qq_openid);
            let res = state
                .github
                .confirm_short_code(
                    &params.bot_id,
                    &params.qq_openid,
                    Some(&user_scope),
                    &params.code,
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_UNBIND => {
            let params: GithubUnbindParams = parse_params(req.params)?;
            let res = state
                .github
                .unbind(&params.bot_id, &params.qq_openid)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_AS_USER_ACTION => {
            let params: GithubAsUserActionParams = parse_params(req.params)?;
            require_cap(caps, params.action.required_capability())?;
            let res = state
                .github
                .execute_as_user_action_rpc(
                    plugin_id,
                    &params.bot_id,
                    &params.qq_openid,
                    &params.action,
                    params.confirmation_id.as_deref(),
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_INSTALLATION_REQUEST => {
            let params: GithubInstallationRequestParams = parse_params(req.params)?;
            // 该代理会借宿主 App 私钥换取 installation token，必须限定给显式声明
            // `github:read` 的插件，避免任何插件借道读私有仓库。
            require_cap(caps, Capability::GithubRead)?;
            let res = state
                .github
                .installation_request(&params, None, None)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res.into_rpc_result())
        }

        // ---- 独立只读 GitHub 身份与活跃度校验通道（零 token 落盘）----
        methods::GITHUB_VERIFY_START => {
            let params: GithubVerifyStartParams = parse_params(req.params)?;
            let is_group = !params
                .display_hint
                .as_deref()
                .map(str::trim)
                .is_some_and(|h| h.eq_ignore_ascii_case("c2c"));
            let default_scope = if is_group {
                user_short_code_scope(&params.qq_openid)
            } else {
                format!("c2c:{}", params.qq_openid)
            };
            let scope = params
                .scope_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_scope.as_str());
            let res = state
                .github_verify
                .start_verify(
                    &params.bot_id,
                    &params.qq_openid,
                    is_group,
                    Some(scope),
                    &params.target_repos,
                )
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_VERIFY_CONFIRM => {
            let params: GithubVerifyConfirmParams = parse_params(req.params)?;
            // 协议约定直接返回 `GithubVerifyRecord`（无外层包装）。
            let record = state
                .github_verify
                .confirm_verify_code(&params.bot_id, &params.qq_openid, &params.code)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(record)
        }

        methods::GITHUB_VERIFY_STATUS => {
            let params: GithubVerifyStatusParams = parse_params(req.params)?;
            let res = state
                .github_verify
                .verify_status(&params.bot_id, &params.qq_openid)
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_VERIFY_REPOS_LIST => {
            let _params: GithubVerifyReposListParams = if req.params.is_null() {
                GithubVerifyReposListParams::default()
            } else {
                parse_params(req.params)?
            };
            let res = state
                .github_verify
                .list_repos()
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_VERIFY_REPOS_ADD => {
            let params: GithubVerifyRepoMutateParams = parse_params(req.params)?;
            let actor = require_verify_repo_admin(state, manifest, &params).await?;
            let res = state
                .github_verify
                .add_repo(&params.repo, params.source.as_deref(), Some(actor))
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::GITHUB_VERIFY_REPOS_REMOVE => {
            let params: GithubVerifyRepoMutateParams = parse_params(req.params)?;
            let actor = require_verify_repo_admin(state, manifest, &params).await?;
            let res = state
                .github_verify
                .remove_repo(&params.repo, params.source.as_deref(), Some(actor))
                .await
                .map_err(|e| e.to_rpc_error())?;
            to_json(res)
        }

        methods::ERROR_REPORT => {
            super::error_rpc::handle_error_report_rpc(
                state, plugin_id, generation, manifest, caps, req.params,
            )
            .await
        }

        other => Err(RpcError::method_not_found(other)),
    }
}

/// 推断 `github.start_bind` 是否需要 6 位短码防抢绑：
/// **严格仅在 `display_hint` 精确为 `"c2c"`（忽略大小写与首尾空白）时允许直绑（`is_group = false`）**；
/// 其余所有场景（`channel` / `dm` / `group` / `None` / 其他文本）一律强制 `is_group = true` 走短码。
fn infer_bind_scope(params: &GithubStartBindParams) -> (bool, String) {
    let is_c2c = params
        .display_hint
        .as_deref()
        .map(str::trim)
        .is_some_and(|h| h.eq_ignore_ascii_case("c2c"));
    if is_c2c {
        (false, format!("c2c:{}", params.qq_openid))
    } else {
        (true, user_short_code_scope(&params.qq_openid))
    }
}

fn validate_session_key_for_manifest(
    session_key: &str,
    manifest: &PluginManifest,
) -> Result<(), RpcError> {
    let bot_id = EventRouter::extract_session_bot_id(session_key).ok_or_else(|| {
        RpcError::invalid_params(
            "session_key must include `<bot_id>:<scope_id>:<user_openid>` prefix",
        )
    })?;
    if !manifest.bot_filter.is_empty() && !manifest.bot_filter.iter().any(|b| b == bot_id) {
        return Err(RpcError::invalid_params(format!(
            "plugin `{}` is not allowed to lock session for bot `{bot_id}`",
            manifest.id
        )));
    }
    Ok(())
}

/// 强制校验 `github.verify_repos_{add,remove}` 的宿主管理员 RBAC 权限。
///
/// 必须同时提供非空 `bot_id`（已配置启用且在插件 `bot_filter` 允许范围内）与非空 `added_by`，
/// 并通过 `state.is_admin(bot_id, actor)` 校验；绝不回退 `plugin_id` 绕过鉴权。
async fn require_verify_repo_admin<'a>(
    state: &HostState,
    manifest: &PluginManifest,
    params: &'a GithubVerifyRepoMutateParams,
) -> Result<&'a str, RpcError> {
    let deny = |detail: &str| RpcError::new(error_codes::CAPABILITY_DENIED, detail);
    let Some(bot_id) = params
        .bot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(deny("仅管理员可修改只读校验仓库白名单（缺少 bot_id）"));
    };
    let Some(actor) = params
        .added_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(deny("仅管理员可修改只读校验仓库白名单（缺少 added_by）"));
    };
    if !state.bots.contains_key(bot_id) {
        return Err(deny("仅管理员可修改只读校验仓库白名单（未知 bot_id）"));
    }
    if !manifest.bot_filter.is_empty() && !manifest.bot_filter.iter().any(|b| b == bot_id) {
        return Err(deny(
            "仅管理员可修改只读校验仓库白名单（插件无权操作该 bot_id）",
        ));
    }
    if !state.is_admin(bot_id, actor).await {
        tracing::warn!(
            plugin_id = %manifest.id,
            bot_id = %bot_id,
            repo = %params.repo,
            "rejected non-admin github.verify_repos mutation"
        );
        return Err(deny("仅管理员可修改只读校验仓库白名单"));
    }
    Ok(actor)
}

fn require_cap(caps: &HashSet<Capability>, needed: Capability) -> Result<(), RpcError> {
    if caps.contains(&needed) {
        Ok(())
    } else {
        Err(RpcError::capability_denied(needed.as_str()))
    }
}

fn parse_params<T: DeserializeOwned>(val: Value) -> Result<T, RpcError> {
    serde_json::from_value(val)
        .map_err(|e| RpcError::invalid_params(format!("invalid params: {e}")))
}

fn to_json<T: Serialize>(val: T) -> Result<Value, RpcError> {
    serde_json::to_value(val).map_err(|e| RpcError::internal(e.to_string()))
}

fn record_to_inbox_item(rec: PendingNotificationRecord) -> Option<InboxItem> {
    let target: MessageTarget = serde_json::from_str(&rec.target_json).ok()?;
    let body: MessageBody = serde_json::from_str(&rec.body_json).ok()?;
    Some(InboxItem {
        id: rec.id,
        bot_id: rec.bot_id,
        target,
        plugin_id: rec.plugin_id,
        body,
        created_at: unix_to_rfc3339(rec.created_at),
    })
}
