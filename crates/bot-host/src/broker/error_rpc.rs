//! Sidecar `error.report` JSON-RPC 2.0 处理器（强校验 `bot_filter`、发卡 Capability 与单插件权威事件绑定）。

use std::collections::HashSet;

use bot_rpc_schema::{Capability, ErrorReportParams, PluginManifest, RpcError, error_codes};
use serde_json::Value;

use crate::error_handler::ErrorHandler;
use crate::state::HostState;

/// 统一校验插件请求的 `bot_id` 是否存在且被 `manifest.bot_filter` 授权（供 `qq.*` 与 `error.report` 复用）。
pub(super) fn require_bot_authorized(
    state: &HostState,
    plugin_id: &str,
    manifest: &PluginManifest,
    raw_bot_id: &str,
) -> Result<String, RpcError> {
    let bot_id = raw_bot_id.trim();
    if !state.bots.contains_key(bot_id) {
        return Err(RpcError::invalid_params("unknown bot_id"));
    }
    if !manifest.bot_filter.is_empty() && !manifest.bot_filter.iter().any(|b| b == bot_id) {
        return Err(RpcError::new(
            error_codes::CAPABILITY_DENIED,
            format!("plugin '{plugin_id}' is not authorized for bot '{bot_id}'"),
        ));
    }
    Ok(bot_id.to_owned())
}

/// 校验插件 Bot 授权、发信 Capability 与本插件当前 WS 连接代际已入队事件上下文后转交 [`ErrorHandler::handle_plugin_report`]。
pub(super) async fn handle_error_report_rpc(
    state: &HostState,
    plugin_id: &str,
    generation: u64,
    manifest: &PluginManifest,
    caps: &HashSet<Capability>,
    raw_params: Value,
) -> Result<Value, RpcError> {
    let mut params: ErrorReportParams =
        serde_json::from_value(raw_params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
    let bot_id = require_bot_authorized(state, plugin_id, manifest, &params.bot_id)?;
    params.bot_id = bot_id.clone();

    let has_passive_ctx = params
        .reply_msg_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || params
            .reply_event_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let mut allow_proactive_fallback = if params.send_card {
        let needed = if has_passive_ctx {
            Capability::QqSendPassive
        } else {
            Capability::QqSendProactive
        };
        if !caps.contains(&needed) {
            return Err(RpcError::new(
                error_codes::CAPABILITY_DENIED,
                format!("missing required capability: {}", needed.as_str()),
            ));
        }
        caps.contains(&Capability::QqSendProactive)
    } else {
        false
    };

    // 仅绑定实际入队至当前 `plugin_id` 与当前连接 `generation` 的同一宿主事件；未命中时降级为纯匿名收集。
    let trusted_actor_identity = if let Some(meta) = state.lookup_plugin_event(
        &bot_id,
        plugin_id,
        generation,
        params.reply_event_id.as_deref(),
        params.reply_msg_id.as_deref(),
    ) {
        params.actor_openid = meta.actor_openid;
        params.source_target = meta.source_target;
        params.reply_event_id = (!meta.event_id.is_empty()).then_some(meta.event_id);
        params.reply_msg_id = meta.msg_id;
        if let Some(cmd) = meta.canonical_command {
            params.command = cmd;
        }
        true
    } else {
        params.actor_openid.clear();
        params.source_target = None;
        params.reply_msg_id = None;
        params.reply_event_id = None;
        params.send_card = false;
        allow_proactive_fallback = false;
        false
    };

    let res = ErrorHandler::handle_plugin_report(
        state,
        plugin_id,
        params,
        trusted_actor_identity,
        allow_proactive_fallback,
    )
    .await
    .map_err(|e| e.to_rpc_error())?;
    serde_json::to_value(res).map_err(|e| RpcError::internal(e.to_string()))
}
