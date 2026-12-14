//! 异步任务级当前指令上下文（`tokio::task_local!`），用于将发信管线的失败与降级/转存告警
//! 自动归因到对应 `(bot_id, canonical_command)` 的当日指令统计行。

use std::future::Future;

use chrono::{DateTime, Utc};

use crate::store::{HostStore, METRIC_ERRORS, METRIC_WARNINGS, beijing_date_str};

tokio::task_local! {
    static ACTIVE_COMMAND_CTX: (String, String);
}

/// 在异步任务作用域内绑定当前执行的 `(bot_id, canonical_command)`，供 [`crate::SendPipeline`] 归因。
pub async fn with_active_command_ctx<Fut>(
    bot_id: impl Into<String>,
    command: impl Into<String>,
    fut: Fut,
) -> Fut::Output
where
    Fut: Future,
{
    ACTIVE_COMMAND_CTX
        .scope((bot_id.into(), command.into()), fut)
        .await
}

/// 读取当前 Tokio 任务绑定的 `(bot_id, canonical_command)`（未绑定返回 `None`）。
#[must_use]
pub fn current_active_command() -> Option<(String, String)> {
    ACTIVE_COMMAND_CTX.try_with(Clone::clone).ok()
}

/// 若当前任务绑定了与 `bot_id` 匹配的活跃指令，将发信 `errors` / `warnings` 归因到当日指令统计。
pub(super) fn attribute_sender_metric(
    store: &HostStore,
    bot_id: &str,
    metric_key: &str,
    now: DateTime<Utc>,
) {
    let (err_delta, warn_delta) = match metric_key {
        METRIC_ERRORS => (1, 0),
        METRIC_WARNINGS => (0, 1),
        _ => return,
    };
    if let Some((ctx_bot, ctx_cmd)) = current_active_command()
        && ctx_bot == bot_id
    {
        let _ = store.try_record_command_stat(
            bot_id,
            &beijing_date_str(now),
            &ctx_cmd,
            0,
            err_delta,
            warn_delta,
            0,
        );
    }
}
