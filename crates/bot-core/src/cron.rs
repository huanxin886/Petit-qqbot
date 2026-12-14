//! 零依赖标准 5 字段 Cron 调度器（`min hour dom month dow`）。
//!
//! 支持 `*`、`*/n`、`a`、`a-b`、`a-b/n`、`a/n` 与逗号列表 `a,b,c`，`dow` 将 `7` 视为 `0`（周日）。
//! 遵循经典 Vixie Cron 语义：当 `dom` 与 `dow` 同时受限（非 `*`）时满足其一即触发。

use chrono::{DateTime, Datelike, Timelike, Utc};

use crate::error::CoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CronField {
    min: u32,
    max: u32,
    wildcard: bool,
    /// 使用 `u64` 位掩码（`0..=59` 完整装入单字），匹配为 O(1) 位运算。
    bits: u64,
}

impl CronField {
    fn parse(
        raw: &str,
        min: u32,
        max: u32,
        map_seven_to_zero: bool,
        expr: &str,
    ) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Cron {
                expr: expr.to_owned(),
                reason: "empty cron field".to_owned(),
            });
        }
        let wildcard = trimmed == "*";
        let mut bits = 0u64;

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(CoreError::Cron {
                    expr: expr.to_owned(),
                    reason: format!("empty list item in `{trimmed}`"),
                });
            }
            let (range_str, step) = match part.split_once('/') {
                Some((left, step_str)) => {
                    if step_str.contains('/') {
                        return Err(CoreError::Cron {
                            expr: expr.to_owned(),
                            reason: format!("multiple `/` in `{part}`"),
                        });
                    }
                    let step = step_str.parse::<u32>().map_err(|_| CoreError::Cron {
                        expr: expr.to_owned(),
                        reason: format!("invalid step `{step_str}`"),
                    })?;
                    if step == 0 {
                        return Err(CoreError::Cron {
                            expr: expr.to_owned(),
                            reason: "cron step must be > 0".to_owned(),
                        });
                    }
                    (left, Some(step))
                }
                None => (part, None),
            };

            let (start, end) = if range_str == "*" {
                (min, max)
            } else if let Some((a_str, b_str)) = range_str.split_once('-') {
                let a = parse_val(a_str, min, max, map_seven_to_zero, expr)?;
                let b = parse_val(b_str, min, max, map_seven_to_zero, expr)?;
                // 支持 `5-7`（周五到周日，当 b 原值为 7 且 a <= 6 时展开为 a..=6 加上 0）。
                if map_seven_to_zero && b_str.trim() == "7" && a <= 6 {
                    let s = step.unwrap_or(1);
                    let mut v = a;
                    while v <= 7 {
                        let mapped = if v == 7 { 0 } else { v };
                        bits |= 1u64 << mapped;
                        v = v.saturating_add(s);
                    }
                    continue;
                }
                if a > b {
                    return Err(CoreError::Cron {
                        expr: expr.to_owned(),
                        reason: format!("range start {a} > end {b} in `{part}`"),
                    });
                }
                (a, b)
            } else {
                let single = parse_val(range_str, min, max, map_seven_to_zero, expr)?;
                if step.is_some() {
                    (single, max)
                } else {
                    (single, single)
                }
            };

            let step_val = step.unwrap_or(1);
            let mut v = start;
            while v <= end {
                bits |= 1u64 << v;
                v = v.saturating_add(step_val);
            }
        }

        if bits == 0 {
            return Err(CoreError::Cron {
                expr: expr.to_owned(),
                reason: format!("field `{trimmed}` matches no values"),
            });
        }

        Ok(Self {
            min,
            max,
            wildcard,
            bits,
        })
    }

    #[must_use]
    const fn matches(&self, value: u32) -> bool {
        value >= self.min && value <= self.max && (self.bits & (1u64 << value)) != 0
    }
}

fn parse_val(
    raw: &str,
    min: u32,
    max: u32,
    map_seven_to_zero: bool,
    expr: &str,
) -> Result<u32, CoreError> {
    let val = raw.trim().parse::<u32>().map_err(|_| CoreError::Cron {
        expr: expr.to_owned(),
        reason: format!("invalid integer `{raw}`"),
    })?;
    if map_seven_to_zero && val == 7 {
        return Ok(0);
    }
    if val < min || val > max {
        return Err(CoreError::Cron {
            expr: expr.to_owned(),
            reason: format!("value {val} out of range {min}..={max}"),
        });
    }
    Ok(val)
}

/// 已解析的 5 字段 Cron 表达式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    raw: String,
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

impl CronSchedule {
    /// 解析标准 5 字段 Cron 表达式（`min hour dom month dow`）。
    pub fn parse(expr: &str) -> Result<Self, CoreError> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CoreError::Cron {
                expr: expr.to_owned(),
                reason: format!("expected exactly 5 fields, got {}", fields.len()),
            });
        }
        Ok(Self {
            raw: expr.trim().to_owned(),
            minute: CronField::parse(fields[0], 0, 59, false, expr)?,
            hour: CronField::parse(fields[1], 0, 23, false, expr)?,
            dom: CronField::parse(fields[2], 1, 31, false, expr)?,
            month: CronField::parse(fields[3], 1, 12, false, expr)?,
            dow: CronField::parse(fields[4], 0, 6, true, expr)?,
        })
    }

    /// 返回原始表达式文本。
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// 判断给定 UTC 时间点（精确到分钟）是否命中该 Cron 计划。
    #[must_use]
    pub fn matches(&self, dt: &DateTime<Utc>) -> bool {
        if !self.minute.matches(dt.minute())
            || !self.hour.matches(dt.hour())
            || !self.month.matches(dt.month())
        {
            return false;
        }
        let dom_match = self.dom.matches(dt.day());
        let dow_num = dt.weekday().num_days_from_sunday();
        let dow_match = self.dow.matches(dow_num);

        match (self.dom.wildcard, self.dow.wildcard) {
            (false, false) => dom_match || dow_match,
            _ => dom_match && dow_match,
        }
    }
}

/// 已注册的定时任务条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledCronJob {
    pub plugin_id: String,
    pub cron_id: String,
    pub schedule: CronSchedule,
}

/// 按分钟去重触发的轻量 Cron 调度器。
#[derive(Debug, Default, Clone)]
pub struct CronScheduler {
    jobs: Vec<ScheduledCronJob>,
    last_minute_bucket: Option<i64>,
}

impl CronScheduler {
    /// 创建空调度器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 只读预解析并校验插件声明的全部 Cron 表达式（不修改调度表，供 `plugin.register` 事务提交前检查）。
    pub fn parse_plugin_jobs<I>(
        plugin_id: &str,
        entries: I,
    ) -> Result<Vec<ScheduledCronJob>, CoreError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut parsed = Vec::new();
        for (cron_id, expr) in entries {
            if cron_id.trim().is_empty() {
                return Err(CoreError::Validation(format!(
                    "plugin `{plugin_id}` declared empty cron id"
                )));
            }
            let schedule = CronSchedule::parse(&expr)?;
            parsed.push(ScheduledCronJob {
                plugin_id: plugin_id.to_owned(),
                cron_id,
                schedule,
            });
        }
        Ok(parsed)
    }

    /// 原子应用已预校验通过的插件 Cron 列表（零失败，适用于路由提交成功后的第二阶段提交）。
    pub fn apply_parsed_jobs(&mut self, plugin_id: &str, parsed: Vec<ScheduledCronJob>) {
        self.jobs.retain(|j| j.plugin_id != plugin_id);
        self.jobs.extend(parsed);
    }

    /// 原子替换指定插件的全部 Cron 订阅（用于 `plugin.register` 与重载）。
    pub fn replace_plugin_jobs<I>(&mut self, plugin_id: &str, entries: I) -> Result<(), CoreError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let parsed = Self::parse_plugin_jobs(plugin_id, entries)?;
        self.apply_parsed_jobs(plugin_id, parsed);
        Ok(())
    }

    /// 移除指定插件的全部 Cron 任务。
    pub fn remove_plugin_jobs(&mut self, plugin_id: &str) {
        self.jobs.retain(|j| j.plugin_id != plugin_id);
    }

    /// 返回当前已注册的全部任务。
    #[must_use]
    pub fn jobs(&self) -> &[ScheduledCronJob] {
        &self.jobs
    }

    /// 推进到 `now` 所属分钟并返回到期任务；同一分钟内重复调用返回空，避免重复触发。
    pub fn tick(&mut self, now: DateTime<Utc>) -> Vec<ScheduledCronJob> {
        let bucket = now.timestamp().div_euclid(60);
        if self.last_minute_bucket == Some(bucket) {
            return Vec::new();
        }
        self.last_minute_bucket = Some(bucket);
        self.jobs
            .iter()
            .filter(|job| job.schedule.matches(&now))
            .cloned()
            .collect()
    }
}
