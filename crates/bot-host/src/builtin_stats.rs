//! 宿主内置管理员指令 `/stats`（别名 `/统计`、`/cmd-stats`）：按北京时间日期查询指令调用、报错、警告与跳过统计。

use bot_core::beijing_date_str;
use bot_rpc_schema::PermissionLevel;
use chrono::{Duration, FixedOffset, NaiveDate, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone};

use crate::access_policy::{build_level_denied_card, canonicalize_command};
use crate::builtin_access::BuiltinCmdOutput;
use crate::state::HostState;

/// 单次统计查询允许的最大跨度（天）。
pub const MAX_STATS_SPAN_DAYS: i64 = 366;

/// 解析后的统计查询参数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct StatsQuerySpec {
    start_date: String,
    end_date: String,
    label: String,
    command_filter: Option<String>,
}

/// 返回当前北京时间（`UTC+8`）的 `NaiveDate`。
#[must_use]
pub fn beijing_today_date() -> NaiveDate {
    let shanghai = FixedOffset::east_opt(8 * 3600).expect("UTC+8 fixed offset is always valid");
    Utc::now().with_timezone(&shanghai).date_naive()
}

/// 校验并解析 `YYYY-MM-DD` 日期字符串。
pub fn parse_yyyy_mm_dd(raw: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d").ok()
}

/// 校验日期区间 `[start, end]` 合法性（格式正确、`start <= end` 且跨度不超过 366 天）。
pub fn validate_date_range(start: &str, end: &str) -> Result<(String, String), String> {
    let s = parse_yyyy_mm_dd(start)
        .ok_or_else(|| format!("无效开始日期 `{start}`，请使用 YYYY-MM-DD 格式"))?;
    let e = parse_yyyy_mm_dd(end)
        .ok_or_else(|| format!("无效结束日期 `{end}`，请使用 YYYY-MM-DD 格式"))?;
    if s > e {
        return Err(format!("开始日期 {s} 不能晚于结束日期 {e}"));
    }
    if (e - s).num_days() > MAX_STATS_SPAN_DAYS {
        return Err(format!("查询跨度不能超过 {MAX_STATS_SPAN_DAYS} 天"));
    }
    Ok((
        s.format("%Y-%m-%d").to_string(),
        e.format("%Y-%m-%d").to_string(),
    ))
}

/// 处理内置 `/stats`（`/统计`、`/cmd-stats`）指令（`Admin` 及以上可用）。
pub async fn handle_stats_cmd(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/stats",
            PermissionLevel::Admin,
        ));
    }

    let today = beijing_today_date();
    let spec = match parse_stats_args(state, bot_id, args, today) {
        Ok(s) => s,
        Err(msg) => {
            return BuiltinCmdOutput::warning(
                CardSpec::builder("统计查询参数提示")
                    .tone(CardTone::Warning)
                    .badge("用法")
                    .summary_quote(msg)
                    .code_field(
                        "用法",
                        "/stats [today|yesterday|7d|30d|YYYY-MM-DD [YYYY-MM-DD]|<指令名> [时间范围]]",
                    )
                    .build(),
            );
        }
    };

    let report = match state
        .store
        .query_command_daily_stats(
            bot_id,
            &spec.start_date,
            &spec.end_date,
            spec.command_filter.as_deref(),
        )
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return BuiltinCmdOutput::error(
                CardSpec::builder("读取指令统计失败")
                    .tone(CardTone::Danger)
                    .badge("错误")
                    .summary_quote(err.to_string())
                    .build(),
            );
        }
    };

    let total_calls: u64 = report.aggregates.iter().map(|a| a.calls).sum();
    let total_errors: u64 = report.aggregates.iter().map(|a| a.errors).sum();
    let total_warnings: u64 = report.aggregates.iter().map(|a| a.warnings).sum();
    let total_skipped: u64 = report.aggregates.iter().map(|a| a.skipped).sum();

    if let Some(cmd) = &spec.command_filter {
        let body = if report.daily.is_empty() {
            format!(
                "区间 {} ~ {} 内暂无指令 {cmd} 的统计记录。",
                spec.start_date, spec.end_date
            )
        } else {
            report
                .daily
                .iter()
                .take(31)
                .map(|r| {
                    format!(
                        "- {}：调用 {} · 报错 {} · 警告 {} · 跳过 {}",
                        r.stat_date, r.calls, r.errors, r.warnings, r.skipped
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let card = CardSpec::builder(format!("指令趋势 · {cmd}"))
            .tone(CardTone::Info)
            .badge(spec.label)
            .code_field("统计区间", format!("{} ~ {}", spec.start_date, spec.end_date))
            .code_field(
                "累计汇总",
                format!(
                    "调用 {total_calls} · 报错 {total_errors} · 警告 {total_warnings} · 跳过 {total_skipped}"
                ),
            )
            .body(body)
            .action_row(vec![
                CardButton::callback("st_today", "今日", "host:stats:today").primary(),
                CardButton::callback("st_yest", "昨日", "host:stats:yesterday"),
                CardButton::callback("st_7d", "近7天", "host:stats:7d"),
            ])
            .action_row(vec![
                CardButton::callback("st_30d", "近30天", "host:stats:30d"),
                CardButton::callback("st_status", "运行状态", "host:status"),
            ])
            .footnote("按北京时间 (UTC+8) 记账 · 支持指令别名自动归一")
            .build();
        return BuiltinCmdOutput::ok(card);
    }

    let body = if report.aggregates.is_empty() {
        format!(
            "区间 {} ~ {} 内暂无指令执行记录。",
            spec.start_date, spec.end_date
        )
    } else {
        let mut lines: Vec<String> = report
            .aggregates
            .iter()
            .take(20)
            .enumerate()
            .map(|(idx, a)| {
                format!(
                    "{}. {}：调用 {} · 报错 {} · 警告 {} · 跳过 {}",
                    idx + 1,
                    a.command,
                    a.calls,
                    a.errors,
                    a.warnings,
                    a.skipped
                )
            })
            .collect();
        if report.aggregates.len() > 20 {
            lines.push(format!("... 共统计 {} 个指令", report.aggregates.len()));
        }
        lines.join("\n")
    };

    let card = CardSpec::builder("指令使用统计")
        .tone(CardTone::Info)
        .badge(spec.label)
        .code_field("统计区间", format!("{} ~ {}", spec.start_date, spec.end_date))
        .code_field("涉及指令", format!("{} 个", report.aggregates.len()))
        .code_field(
            "汇总计数",
            format!(
                "调用 {total_calls} · 报错 {total_errors} · 警告 {total_warnings} · 跳过 {total_skipped}"
            ),
        )
        .body(body)
        .action_row(vec![
            CardButton::callback("st_today", "今日", "host:stats:today").primary(),
            CardButton::callback("st_yest", "昨日", "host:stats:yesterday"),
            CardButton::callback("st_7d", "近7天", "host:stats:7d"),
        ])
        .action_row(vec![
            CardButton::callback("st_30d", "近30天", "host:stats:30d"),
            CardButton::callback("st_status", "运行状态", "host:status"),
        ])
        .footnote(format!(
            "北京时间 {} · 发送 /stats <指令> [7d|30d] 查看单指令趋势",
            beijing_date_str(Utc::now())
        ))
        .build();
    BuiltinCmdOutput::ok(card)
}

fn parse_stats_args(
    state: &HostState,
    bot_id: &str,
    args: &str,
    today: NaiveDate,
) -> Result<StatsQuerySpec, String> {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    if tokens.is_empty() {
        let d = today.format("%Y-%m-%d").to_string();
        return Ok(StatsQuerySpec {
            start_date: d.clone(),
            end_date: d,
            label: "今日".to_owned(),
            command_filter: None,
        });
    }

    // 1. 两个 YYYY-MM-DD：自定义日期区间汇总
    if tokens.len() >= 2
        && parse_yyyy_mm_dd(tokens[0]).is_some()
        && parse_yyyy_mm_dd(tokens[1]).is_some()
    {
        let (start_date, end_date) = validate_date_range(tokens[0], tokens[1])?;
        return Ok(StatsQuerySpec {
            start_date,
            end_date,
            label: "区间汇总".to_owned(),
            command_filter: None,
        });
    }

    // 2. 首参数为时间范围关键字或单日 YYYY-MM-DD
    if let Some((start_date, end_date, label)) = parse_period_token(tokens[0], today) {
        return Ok(StatsQuerySpec {
            start_date,
            end_date,
            label,
            command_filter: None,
        });
    }

    // 3. 首参数视为指令名（支持别名自动归一），可选跟第二个时间范围参数（默认近 7 天）
    let canonical = canonicalize_command(state, bot_id, tokens[0]);
    if canonical.is_empty() || canonical == "*" {
        return Err(format!("无法识别的参数 `{}`", tokens[0]));
    }
    let (start_date, end_date, label) = match tokens.get(1).copied() {
        None => parse_period_token("7d", today).expect("7d is always valid"),
        Some(second) => {
            if let Some(third) = tokens.get(2).copied() {
                let (s, e) = validate_date_range(second, third)?;
                (s, e, "区间趋势".to_owned())
            } else {
                parse_period_token(second, today).ok_or_else(|| {
                    format!(
                        "无法识别时间范围 `{second}`，支持 today / yesterday / 7d / 30d / YYYY-MM-DD"
                    )
                })?
            }
        }
    };

    Ok(StatsQuerySpec {
        start_date,
        end_date,
        label,
        command_filter: Some(canonical),
    })
}

fn parse_period_token(token: &str, today: NaiveDate) -> Option<(String, String, String)> {
    let lower = token.trim().to_ascii_lowercase();
    match lower.as_str() {
        "today" | "今日" | "今天" => {
            let d = today.format("%Y-%m-%d").to_string();
            Some((d.clone(), d, "今日".to_owned()))
        }
        "yesterday" | "昨日" | "昨天" => {
            let y = (today - Duration::days(1)).format("%Y-%m-%d").to_string();
            Some((y.clone(), y, "昨日".to_owned()))
        }
        "7d" | "7天" | "近7天" => {
            let s = (today - Duration::days(6)).format("%Y-%m-%d").to_string();
            let e = today.format("%Y-%m-%d").to_string();
            Some((s, e, "近 7 天".to_owned()))
        }
        "30d" | "30天" | "近30天" => {
            let s = (today - Duration::days(29)).format("%Y-%m-%d").to_string();
            let e = today.format("%Y-%m-%d").to_string();
            Some((s, e, "近 30 天".to_owned()))
        }
        _ => parse_yyyy_mm_dd(&lower).map(|d| {
            let ds = d.format("%Y-%m-%d").to_string();
            (ds.clone(), ds.clone(), ds)
        }),
    }
}
