//! 受 `AccessPolicy::protected("admin")` 保护的内容守卫 Admin HTTP API 处理器。
//!
//! 端点由 `admin_v7_routes::mount_admin_v7_routes` 挂载至 `GET/PUT /admin/content-guard`。

use bot_core::CoreError;
use kastron::{ApiOk, KastronError, KastronQuery, KastronResult, RawRequest, State};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin_access_routes::{read_json_body, record_audit, require_bot_id};
use crate::state::HostState;

use super::storage::{
    ContentGuardPatch, is_valid_group_id, resolve_effective_config, update_global_override,
    update_group_override,
};

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ContentGuardQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
}

/// `GET /admin/content-guard?bot_id=main[&group_id=...]`
pub(crate) async fn get_content_guard(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<ContentGuardQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let group_id = q
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let eff = resolve_effective_config(&state, &bot_id, group_id).await;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "group_id": group_id,
        "static_config": &state.config.content_guard,
        "effective": eff,
    })))
}

#[derive(Debug, Deserialize)]
struct PutContentGuardBody {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    active: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mute_secs: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    block_cards: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    block_doc_links: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    block_unscannable_docs: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    notify_on_action: Option<Option<bool>>,
    #[serde(default)]
    add_allowed_domains: Vec<String>,
    #[serde(default)]
    remove_allowed_domains: Vec<String>,
    #[serde(default)]
    add_blocked_domains: Vec<String>,
    #[serde(default)]
    remove_blocked_domains: Vec<String>,
    #[serde(default)]
    reset: bool,
}

fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `PUT /admin/content-guard`
pub(crate) async fn put_content_guard(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    if !state.config.content_guard.enabled {
        return Err(KastronError::conflict(
            "content_guard module is disabled in host config",
        ));
    }

    let body: PutContentGuardBody = read_json_body(req, 64 * 1024).await?;
    let bot_id = require_bot_id(&state, body.bot_id.as_deref())?;

    let group_id = body
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_scope = body
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let scope_raw = explicit_scope
        .unwrap_or_else(|| if group_id.is_some() { "group" } else { "global" });

    let is_group = match scope_raw.to_ascii_lowercase().as_str() {
        "global" | "全局" => {
            if group_id.is_some() {
                return Err(KastronError::bad_request(
                    "conflicting parameters: `group_id` must not be set when `scope` is `global`",
                ));
            }
            false
        }
        "group" | "channel" | "群" | "群聊" | "频道" => true,
        other => {
            return Err(KastronError::bad_request(format!(
                "invalid scope `{other}`: expected global|group"
            )));
        }
    };

    if let Some(gid) = group_id
        && !is_valid_group_id(gid)
    {
        return Err(KastronError::bad_request(format!(
            "invalid `group_id` `{gid}`"
        )));
    }

    let patch = ContentGuardPatch {
        active: body.active,
        mute_secs: body.mute_secs,
        block_cards: body.block_cards,
        block_doc_links: body.block_doc_links,
        block_unscannable_docs: body.block_unscannable_docs,
        notify_on_action: body.notify_on_action,
        add_allowed_domains: body.add_allowed_domains,
        remove_allowed_domains: body.remove_allowed_domains,
        add_blocked_domains: body.add_blocked_domains,
        remove_blocked_domains: body.remove_blocked_domains,
        reset: body.reset,
    };

    let saved = if is_group {
        let Some(gid) = group_id else {
            return Err(KastronError::bad_request(
                "missing `group_id` for scope `group`",
            ));
        };
        update_group_override(&state, &bot_id, gid, patch, "admin_api").await
    } else {
        update_global_override(&state, &bot_id, patch, "admin_api").await
    }
    .map_err(|err| match err {
        CoreError::Validation(msg) => KastronError::bad_request(msg),
        other => KastronError::internal(other.to_string()),
    })?;

    let eff = resolve_effective_config(&state, &bot_id, if is_group { group_id } else { None }).await;
    record_audit(
        &state,
        &bot_id,
        "admin.content_guard.update",
        if is_group {
            group_id.unwrap_or("group")
        } else {
            "global"
        },
        "ok",
        json!({
            "reset": body.reset,
            "active": saved.active,
            "mute_secs": saved.mute_secs,
            "allowed_count": eff.allowed_domains.len(),
            "blocked_count": eff.blocked_domains.len(),
        }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "saved": true,
        "bot_id": bot_id,
        "scope": if is_group { "group" } else { "global" },
        "group_id": if is_group { group_id } else { None },
        "override": saved,
        "effective": eff,
    })))
}
