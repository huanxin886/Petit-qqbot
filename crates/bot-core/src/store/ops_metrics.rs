//! 宿主持久化运行指标（收发消息/报错/跳过/警告）与安装用户/群聊规模存储（`MIGRATION_V5`）。

use std::collections::HashMap;

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::config::normalize_command_name;
use crate::error::CoreError;
use crate::store::{HostStore, map_sql_err};

/// 北京时间固定偏移（`UTC+8`）。
const BEIJING_OFFSET_SECS: i32 = 8 * 3600;

/// 将指定 UTC 时刻格式化为北京时间（`UTC+8`）日期字符串 `YYYY-MM-DD`。
#[must_use]
pub fn beijing_date_str(now: DateTime<Utc>) -> String {
    let offset = FixedOffset::east_opt(BEIJING_OFFSET_SECS).expect("UTC+8 offset is always valid");
    now.with_timezone(&offset).format("%Y-%m-%d").to_string()
}

/// 返回当前北京时间（`UTC+8`）日期字符串 `YYYY-MM-DD`。
#[must_use]
pub fn beijing_today_str() -> String {
    beijing_date_str(Utc::now())
}

/// 单指令单日统计明细行（对应 `command_daily_stats`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandDailyStatRow {
    pub stat_date: String,
    pub command: String,
    pub calls: u64,
    pub errors: u64,
    pub warnings: u64,
    pub skipped: u64,
}

/// 区间内按指令汇总的使用与异常统计（按 `calls DESC, command ASC` 排序）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandUsageAggregate {
    pub command: String,
    pub calls: u64,
    pub errors: u64,
    pub warnings: u64,
    pub skipped: u64,
}

/// 指令按日明细与汇总查询结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandDailyStatsReport {
    pub start_date: String,
    pub end_date: String,
    pub daily: Vec<CommandDailyStatRow>,
    pub aggregates: Vec<CommandUsageAggregate>,
}

/// 累计入站接收消息/事件数指标键。
pub const METRIC_MSG_RECEIVED: &str = "msg_received";
/// 累计成功发信数指标键。
pub const METRIC_MSG_SENT: &str = "msg_sent";
/// 累计报错数指标键。
pub const METRIC_ERRORS: &str = "errors";
/// 累计跳过/去重/拦截数指标键。
pub const METRIC_SKIPPED: &str = "skipped";
/// 累计警告/降级/转存数指标键。
pub const METRIC_WARNINGS: &str = "warnings";

/// 宿主持久化运行统计与安装规模快照（供 `/status` 管理员视图展示）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMetricsSummary {
    pub msg_received: u64,
    pub msg_sent: u64,
    pub errors: u64,
    pub skipped: u64,
    pub warnings: u64,
    pub installed_users: u64,
    pub installed_groups: u64,
}

fn execute_increment_metric(
    conn: &mut Connection,
    bot_id: &str,
    metric_key: &str,
    delta: i64,
    now_iso: &str,
) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO host_metrics (bot_id, metric_key, value, updated_at)
         VALUES (?1, ?2, MAX(0, ?3), ?4)
         ON CONFLICT(bot_id, metric_key)
         DO UPDATE SET value = MAX(0, value + ?3), updated_at = excluded.updated_at",
        params![bot_id, metric_key, delta, now_iso],
    )
    .map_err(|e| map_sql_err("increment_metric", e))?;
    Ok(())
}

impl HostStore {
    /// 原子累加指定 `(bot_id, metric_key)` 的持久化计数器（正/负增量均钳制下限为 0）。
    pub async fn increment_metric(
        &self,
        bot_id: &str,
        metric_key: &str,
        delta: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.trim();
        let metric_key = metric_key.trim();
        if bot_id.is_empty() || metric_key.is_empty() || delta == 0 {
            return Ok(());
        }
        let bot_owned = bot_id.to_owned();
        let key_owned = metric_key.to_owned();
        let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        self.write(move |conn| {
            execute_increment_metric(conn, &bot_owned, &key_owned, delta, &now_iso)
        })
        .await
    }

    /// 非阻塞“发后即忘”累加 `(bot_id, metric_key)` 持久化计数器。
    ///
    /// 直接对单写者通道调用 `try_send`，不等待 `oneshot` 落盘回执；当写队列满、通道关闭
    /// 或参数为空/零增量时静默忽略并返回 `false`，确保绝不阻塞公网 Webhook 3s ACK 热路径。
    #[must_use]
    pub fn try_increment_metric(&self, bot_id: &str, metric_key: &str, delta: i64) -> bool {
        let bot_id = bot_id.trim();
        let metric_key = metric_key.trim();
        if bot_id.is_empty() || metric_key.is_empty() || delta == 0 {
            return false;
        }
        let bot_owned = bot_id.to_owned();
        let key_owned = metric_key.to_owned();
        let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        self.try_write_fire_and_forget(move |conn| {
            if let Err(err) =
                execute_increment_metric(conn, &bot_owned, &key_owned, delta, &now_iso)
            {
                tracing::debug!(
                    bot_id = %bot_owned,
                    metric_key = %key_owned,
                    error = %err,
                    "try_increment_metric write failed"
                );
            }
        })
    }

    /// 幂等登记或更新安装目标活跃状态（`target_kind` 为 `"c2c"` 或 `"group"`；`active = false` 表示退群/删好友）。
    pub async fn upsert_install_target(
        &self,
        bot_id: &str,
        target_kind: &str,
        target_id: &str,
        active: bool,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.trim();
        let target_id = target_id.trim();
        let normalized_kind = match target_kind.trim().to_ascii_lowercase().as_str() {
            "c2c" => "c2c",
            "group" => "group",
            other => {
                return Err(CoreError::Validation(format!(
                    "unsupported install target_kind `{other}`: expected `c2c` or `group`"
                )));
            }
        };
        if bot_id.is_empty() || target_id.is_empty() {
            return Ok(());
        }

        let bot_owned = bot_id.to_owned();
        let kind_owned = normalized_kind.to_owned();
        let id_owned = target_id.to_owned();
        let active_int = i64::from(active);
        let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        self.write(move |conn| {
            conn.execute(
                "INSERT INTO bot_install_targets
                     (bot_id, target_kind, target_id, active, first_seen_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)
                 ON CONFLICT(bot_id, target_kind, target_id)
                 DO UPDATE SET active = excluded.active, updated_at = excluded.updated_at",
                params![bot_owned, kind_owned, id_owned, active_int, now_iso],
            )
            .map_err(|e| map_sql_err("upsert_install_target", e))?;
            Ok(())
        })
        .await
    }

    /// 查询单 Bot 或全宿主汇总的持久化指标与活跃安装用户/群聊规模。
    pub async fn get_host_metrics_summary(
        &self,
        bot_id: Option<&str>,
    ) -> Result<HostMetricsSummary, CoreError> {
        let bot_filter = bot_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        self.read(move |conn| {
            let mut summary = HostMetricsSummary::default();

            if let Some(ref bid) = bot_filter {
                let mut stmt = conn
                    .prepare("SELECT metric_key, value FROM host_metrics WHERE bot_id = ?1")
                    .map_err(|e| map_sql_err("get_host_metrics_summary metrics prepare", e))?;
                let rows = stmt
                    .query_map(params![bid], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(|e| map_sql_err("get_host_metrics_summary metrics query", e))?;
                for row in rows {
                    let (key, val) =
                        row.map_err(|e| map_sql_err("get_host_metrics_summary metrics row", e))?;
                    apply_metric_value(&mut summary, &key, val);
                }

                let mut t_stmt = conn
                    .prepare(
                        "SELECT target_kind, COUNT(*)
                         FROM bot_install_targets
                         WHERE bot_id = ?1 AND active = 1
                         GROUP BY target_kind",
                    )
                    .map_err(|e| map_sql_err("get_host_metrics_summary targets prepare", e))?;
                let t_rows = t_stmt
                    .query_map(params![bid], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(|e| map_sql_err("get_host_metrics_summary targets query", e))?;
                for row in t_rows {
                    let (kind, cnt) =
                        row.map_err(|e| map_sql_err("get_host_metrics_summary targets row", e))?;
                    apply_target_count(&mut summary, &kind, cnt);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT metric_key, COALESCE(SUM(value), 0)
                         FROM host_metrics
                         GROUP BY metric_key",
                    )
                    .map_err(|e| map_sql_err("get_host_metrics_summary all metrics prepare", e))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                    .map_err(|e| map_sql_err("get_host_metrics_summary all metrics query", e))?;
                for row in rows {
                    let (key, val) = row
                        .map_err(|e| map_sql_err("get_host_metrics_summary all metrics row", e))?;
                    apply_metric_value(&mut summary, &key, val);
                }

                let mut t_stmt = conn
                    .prepare(
                        "SELECT target_kind, COUNT(*)
                         FROM bot_install_targets
                         WHERE active = 1
                         GROUP BY target_kind",
                    )
                    .map_err(|e| map_sql_err("get_host_metrics_summary all targets prepare", e))?;
                let t_rows = t_stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                    .map_err(|e| map_sql_err("get_host_metrics_summary all targets query", e))?;
                for row in t_rows {
                    let (kind, cnt) = row
                        .map_err(|e| map_sql_err("get_host_metrics_summary all targets row", e))?;
                    apply_target_count(&mut summary, &kind, cnt);
                }
            }

            Ok(summary)
        })
        .await
    }

    // ========================================================================
    // 单指令按北京时间日期统计（`command_daily_stats`，MIGRATION_V6）
    // ========================================================================

    /// 原子累加指定 `(bot_id, stat_date, command)` 的调用/报错/警告/跳过计数。
    #[allow(clippy::too_many_arguments)]
    pub async fn record_command_stat(
        &self,
        bot_id: &str,
        stat_date: &str,
        command: &str,
        calls: i64,
        errors: i64,
        warnings: i64,
        skipped: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.trim();
        let stat_date = stat_date.trim();
        let norm_cmd = normalize_command_name(command);
        if bot_id.is_empty()
            || stat_date.is_empty()
            || norm_cmd.is_empty()
            || (calls == 0 && errors == 0 && warnings == 0 && skipped == 0)
        {
            return Ok(());
        }
        let bot_owned = bot_id.to_owned();
        let date_owned = stat_date.to_owned();
        let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        self.write(move |conn| {
            execute_record_command_stat(
                conn,
                &bot_owned,
                &date_owned,
                &norm_cmd,
                calls,
                errors,
                warnings,
                skipped,
                &now_iso,
            )
        })
        .await
    }

    /// 非阻塞“发后即忘”累加单指令按日统计（走 `try_write_fire_and_forget`，零热路径反压）。
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn try_record_command_stat(
        &self,
        bot_id: &str,
        stat_date: &str,
        command: &str,
        calls: i64,
        errors: i64,
        warnings: i64,
        skipped: i64,
    ) -> bool {
        let bot_id = bot_id.trim();
        let stat_date = stat_date.trim();
        let norm_cmd = normalize_command_name(command);
        if bot_id.is_empty()
            || stat_date.is_empty()
            || norm_cmd.is_empty()
            || (calls == 0 && errors == 0 && warnings == 0 && skipped == 0)
        {
            return false;
        }
        let bot_owned = bot_id.to_owned();
        let date_owned = stat_date.to_owned();
        let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        self.try_write_fire_and_forget(move |conn| {
            if let Err(err) = execute_record_command_stat(
                conn,
                &bot_owned,
                &date_owned,
                &norm_cmd,
                calls,
                errors,
                warnings,
                skipped,
                &now_iso,
            ) {
                tracing::debug!(
                    bot_id = %bot_owned,
                    stat_date = %date_owned,
                    command = %norm_cmd,
                    error = %err,
                    "try_record_command_stat write failed"
                );
            }
        })
    }

    /// 按日期区间（闭区间 `[start_date, end_date]`）与可选指令过滤查询按日明细及按指令汇总。
    pub async fn query_command_daily_stats(
        &self,
        bot_id: &str,
        start_date: &str,
        end_date: &str,
        command_filter: Option<&str>,
    ) -> Result<CommandDailyStatsReport, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        let start_owned = start_date.trim().to_owned();
        let end_owned = end_date.trim().to_owned();
        let cmd_filter = command_filter
            .map(normalize_command_name)
            .filter(|s| !s.is_empty() && s != "*");

        if bot_owned.is_empty() || start_owned.is_empty() || end_owned.is_empty() {
            return Ok(CommandDailyStatsReport {
                start_date: start_owned,
                end_date: end_owned,
                daily: Vec::new(),
                aggregates: Vec::new(),
            });
        }

        let start_ret = start_owned.clone();
        let end_ret = end_owned.clone();

        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT stat_date, command, calls, errors, warnings, skipped
                     FROM command_daily_stats
                     WHERE bot_id = ?1
                       AND stat_date >= ?2
                       AND stat_date <= ?3
                       AND (?4 IS NULL OR command = ?4)
                     ORDER BY stat_date DESC, calls DESC, command ASC",
                )
                .map_err(|e| map_sql_err("query_command_daily_stats prepare", e))?;
            let rows = stmt
                .query_map(
                    params![bot_owned, start_owned, end_owned, cmd_filter],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .map_err(|e| map_sql_err("query_command_daily_stats query", e))?;

            let mut daily = Vec::new();
            let mut agg_map: HashMap<String, CommandUsageAggregate> = HashMap::new();
            for row in rows {
                let (stat_date, command, calls_i, errors_i, warnings_i, skipped_i) =
                    row.map_err(|e| map_sql_err("query_command_daily_stats row", e))?;
                let calls = u64::try_from(calls_i.max(0)).unwrap_or(0);
                let errors = u64::try_from(errors_i.max(0)).unwrap_or(0);
                let warnings = u64::try_from(warnings_i.max(0)).unwrap_or(0);
                let skipped = u64::try_from(skipped_i.max(0)).unwrap_or(0);

                let entry =
                    agg_map
                        .entry(command.clone())
                        .or_insert_with(|| CommandUsageAggregate {
                            command: command.clone(),
                            ..Default::default()
                        });
                entry.calls = entry.calls.saturating_add(calls);
                entry.errors = entry.errors.saturating_add(errors);
                entry.warnings = entry.warnings.saturating_add(warnings);
                entry.skipped = entry.skipped.saturating_add(skipped);

                daily.push(CommandDailyStatRow {
                    stat_date,
                    command,
                    calls,
                    errors,
                    warnings,
                    skipped,
                });
            }

            let mut aggregates: Vec<CommandUsageAggregate> = agg_map.into_values().collect();
            aggregates.sort_by(|a, b| {
                b.calls
                    .cmp(&a.calls)
                    .then_with(|| a.command.cmp(&b.command))
            });

            Ok(CommandDailyStatsReport {
                start_date: start_ret,
                end_date: end_ret,
                daily,
                aggregates,
            })
        })
        .await
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_record_command_stat(
    conn: &mut Connection,
    bot_id: &str,
    stat_date: &str,
    command: &str,
    calls: i64,
    errors: i64,
    warnings: i64,
    skipped: i64,
    now_iso: &str,
) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO command_daily_stats
             (bot_id, stat_date, command, calls, errors, warnings, skipped, updated_at)
         VALUES (?1, ?2, ?3, MAX(0, ?4), MAX(0, ?5), MAX(0, ?6), MAX(0, ?7), ?8)
         ON CONFLICT(bot_id, stat_date, command)
         DO UPDATE SET calls = MAX(0, calls + ?4),
                       errors = MAX(0, errors + ?5),
                       warnings = MAX(0, warnings + ?6),
                       skipped = MAX(0, skipped + ?7),
                       updated_at = excluded.updated_at",
        params![
            bot_id, stat_date, command, calls, errors, warnings, skipped, now_iso
        ],
    )
    .map_err(|e| map_sql_err("record_command_stat", e))?;
    Ok(())
}

fn apply_metric_value(summary: &mut HostMetricsSummary, key: &str, raw: i64) {
    let val = u64::try_from(raw.max(0)).unwrap_or(0);
    match key {
        METRIC_MSG_RECEIVED => summary.msg_received = val,
        METRIC_MSG_SENT => summary.msg_sent = val,
        METRIC_ERRORS => summary.errors = val,
        METRIC_SKIPPED => summary.skipped = val,
        METRIC_WARNINGS => summary.warnings = val,
        _ => {}
    }
}

fn apply_target_count(summary: &mut HostMetricsSummary, kind: &str, raw: i64) {
    let cnt = u64::try_from(raw.max(0)).unwrap_or(0);
    match kind {
        "c2c" => summary.installed_users = cnt,
        "group" => summary.installed_groups = cnt,
        _ => {}
    }
}
