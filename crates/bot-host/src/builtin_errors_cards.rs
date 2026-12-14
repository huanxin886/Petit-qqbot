//! `/报错` 管理员报错队列、工单详情与通用错误卡片渲染（纯读视图与群聊防泄密脱敏）。

use bot_core::{
    CoreError, ErrorConsentStatus, ErrorIncident, ErrorIncidentFilter, ErrorResolutionStatus,
};
use bot_rpc_schema::PermissionLevel;
use chrono::{DateTime, FixedOffset};
use qq_official_types::{CardButton, CardSpec, CardTone, escape_qq_markdown, truncate_chars};

use crate::state::HostState;

/// 仅加载当前 `bot_id` 下用户已同意上报（`Reported`）的工单；数据库异常向上透传以便显式提示。
pub(crate) async fn load_reported_bot_incident(
    state: &HostState,
    bot_id: &str,
    incident_id: &str,
) -> Result<Option<ErrorIncident>, CoreError> {
    let inc = state.error_collector.get(incident_id).await?;
    Ok(inc.filter(|i| i.bot_id == bot_id && i.consent_status == ErrorConsentStatus::Reported))
}

/// 构造报错工单列表卡片（仅展示已同意上报的工单，群聊自动脱敏隐藏错误码与摘要）。
pub async fn build_errors_list_card(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
    is_private: bool,
    filter_key: &str,
) -> CardSpec {
    let (res_filter, badge_label) = match filter_key {
        "resolved" => (Some(ErrorResolutionStatus::Resolved), "已修复"),
        "ignored" => (Some(ErrorResolutionStatus::Ignored), "已忽略"),
        "all" => (None, "全部上报"),
        _ => (Some(ErrorResolutionStatus::Open), "待处理"),
    };

    let Ok(counts) = state.error_collector.counts(bot_id).await else {
        return db_error_card("读取报错统计失败");
    };
    let Ok(incidents) = state
        .error_collector
        .list(&ErrorIncidentFilter {
            bot_id: bot_id.to_owned(),
            consent_status: Some(ErrorConsentStatus::Reported),
            resolution_status: res_filter,
            limit: 8,
        })
        .await
    else {
        return db_error_card("读取报错队列失败");
    };

    let mut builder = CardSpec::builder("报错收集与工单队列")
        .tone(if counts.open_reported > 0 {
            CardTone::Warning
        } else {
            CardTone::Info
        })
        .eyebrow(if is_private {
            "系统运维 · 报错收集中心"
        } else {
            "系统运维 · 群聊脱敏视图"
        })
        .badge(badge_label)
        .field(
            "已上报统计",
            format!(
                "待处理 {} · 已修复 {} · 已忽略 {}",
                counts.open_reported, counts.resolved, counts.ignored
            ),
        );

    if incidents.is_empty() {
        builder = builder.summary_quote("当前筛选条件下暂无已上报的报错工单。");
    } else {
        let mut lines = Vec::with_capacity(incidents.len());
        for (idx, inc) in incidents.iter().enumerate() {
            let status_tag = match inc.resolution_status {
                ErrorResolutionStatus::Open => "待处理",
                ErrorResolutionStatus::Resolved if inc.notified_user => "已修复·已通知",
                ErrorResolutionStatus::Resolved if inc.notify_unconfirmed => "已修复·待核对",
                ErrorResolutionStatus::Resolved => "已修复",
                ErrorResolutionStatus::Ignored => "已忽略",
            };
            let ts = format_beijing_ts(inc.created_at);
            let safe_id = sanitize_inline_code(&inc.incident_id);
            let safe_cmd = sanitize_inline_code(&inc.command);
            if is_private {
                let safe_code = escape_qq_markdown(&truncate_chars(&inc.error_code, 18));
                let safe_sum = escape_qq_markdown(&truncate_chars(&inc.error_summary, 42));
                lines.push(format!(
                    "{}. `{safe_id}` · `{safe_cmd}` · {safe_code}（{status_tag}）\n   {safe_sum} · {ts}",
                    idx + 1,
                ));
            } else {
                lines.push(format!(
                    "{}. `{safe_id}` · `{safe_cmd}`（{status_tag}） · {ts}",
                    idx + 1,
                ));
            }
        }
        builder = builder.body_markdown_raw(lines.join("\n"));
    }

    let mut row1 = vec![
        CardButton::callback("err_flt_open", "待处理", "host:err:list:open").primary(),
        CardButton::callback("err_flt_res", "已修复", "host:err:list:resolved").outline(),
        CardButton::callback("err_flt_all", "全部上报", "host:err:list:all").secondary(),
    ];
    if filter_key == "resolved" {
        row1[0] = CardButton::callback("err_flt_open", "待处理", "host:err:list:open").outline();
        row1[1] = CardButton::callback("err_flt_res", "已修复", "host:err:list:resolved").primary();
    } else if filter_key == "all" {
        row1[0] = CardButton::callback("err_flt_open", "待处理", "host:err:list:open").outline();
        row1[2] = CardButton::callback("err_flt_all", "全部上报", "host:err:list:all").primary();
    }
    builder = builder.action_row(row1);

    if let Some(first) = incidents.first() {
        builder = builder.action_row(vec![
            CardButton::callback(
                "err_first_det",
                "查看首条详情",
                format!("host:err:detail:{}", first.incident_id),
            )
            .secondary(),
            CardButton::command("err_cmd_detail", "查指定工单", "/报错 详情 ")
                .enter(false)
                .secondary(),
        ]);
    }

    let foot = if !is_private {
        "群聊列表已脱敏隐藏摘要 · 请私聊机器人发送 /报错 查看完整诊断"
    } else if actor_level >= PermissionLevel::SuperAdmin {
        "发送 /报错 详情 <工单号> 查看诊断并处置 · 超管支持 /报错 清理 [天数]"
    } else {
        "发送 /报错 详情 <工单号> 查看诊断并处置 · 修复后可选择通知上报用户"
    };
    builder.footnote(foot).build()
}

/// 构造单个已上报报错工单详情卡片（仅限 `Reported`；群聊自动隐藏诊断详情防泄密）。
pub async fn build_error_detail_card(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
    is_private: bool,
    incident_id: &str,
) -> CardSpec {
    let id = incident_id.trim();
    let inc = match load_reported_bot_incident(state, bot_id, id).await {
        Ok(Some(inc)) => inc,
        Ok(None) => return not_found_card(id),
        Err(_) => return db_error_card("读取报错工单详情失败"),
    };

    let status_zh = match inc.resolution_status {
        ErrorResolutionStatus::Open => "待处理",
        ErrorResolutionStatus::Resolved => "已修复",
        ErrorResolutionStatus::Ignored => "已忽略",
    };
    let mut builder = CardSpec::builder(format!("报错详情 · {}", inc.incident_id))
        .tone(match inc.resolution_status {
            ErrorResolutionStatus::Open => CardTone::Danger,
            ErrorResolutionStatus::Resolved => CardTone::Success,
            ErrorResolutionStatus::Ignored => CardTone::Neutral,
        })
        .eyebrow(if is_private {
            "报错收集中心 · 诊断详情"
        } else {
            "报错收集中心 · 群聊防泄密模式"
        })
        .badge(status_zh)
        .code_field(
            "指令 / 模块",
            format!("{} · {}", inc.command, inc.plugin_id),
        )
        .field("发生时间", format_beijing_ts(inc.created_at));

    if !is_private {
        builder = builder
            .summary_quote(
                "当前为群聊/频道环境，为避免泄露诊断信息已隐藏错误码、摘要、详情及触发者；请私聊机器人执行 `/报错 详情 <工单号>` 查看完整脱敏诊断。",
            )
            .field("上报用户", mask_openid(&inc.actor_openid));
    } else {
        let is_super = actor_level >= PermissionLevel::SuperAdmin;
        let reporter_text = if is_super {
            if inc.actor_openid.is_empty() {
                "—".to_owned()
            } else {
                inc.actor_openid.clone()
            }
        } else {
            mask_openid(&inc.actor_openid)
        };
        builder = builder
            .code_field("错误码", &inc.error_code)
            .field("错误摘要", &inc.error_summary)
            .field(
                "上报用户",
                format!("已同意上报 · {reporter_text}（{}）", inc.actor_level),
            );
        if !inc.error_detail.is_empty() {
            let cap = if is_super { 600 } else { 280 };
            builder = builder.field("脱敏诊断详情", truncate_chars(&inc.error_detail, cap));
        }
        if let Some(note) = inc.resolution_note.as_deref().filter(|s| !s.is_empty()) {
            builder = builder.field("处理说明", note);
        }
    }

    if let Some(handler) = inc.handled_by.as_deref().filter(|s| !s.is_empty()) {
        let notify_flag = if inc.notified_user {
            "已通知用户"
        } else if inc.notify_unconfirmed {
            "送达待核对"
        } else {
            "未通知用户"
        };
        builder = builder.field(
            "处理记录",
            format!("{} · {notify_flag}", mask_openid(handler)),
        );
    }

    if inc.resolution_status == ErrorResolutionStatus::Open {
        let mut row1 = vec![
            CardButton::callback(
                "err_det_res",
                "标记已修复",
                format!("host:err:resolve:{}", inc.incident_id),
            )
            .primary(),
        ];
        if !inc.notified_user && !inc.notify_unconfirmed {
            row1.push(
                CardButton::callback(
                    "err_det_res_n",
                    "修复并通知用户",
                    format!("host:err:resolve_notify:{}", inc.incident_id),
                )
                .outline(),
            );
        }
        row1.push(
            CardButton::callback(
                "err_det_ign",
                "忽略关闭",
                format!("host:err:ignore:{}", inc.incident_id),
            )
            .secondary(),
        );
        builder = builder.action_row(row1).action_row(vec![
            CardButton::callback("err_det_back", "返回工单列表", "host:err:list:open").secondary(),
        ]);
    } else {
        let mut row1 = Vec::new();
        if inc.resolution_status == ErrorResolutionStatus::Resolved
            && !inc.notified_user
            && !inc.notify_unconfirmed
        {
            row1.push(
                CardButton::callback(
                    "err_det_notify",
                    "发送修复通知",
                    format!("host:err:notify:{}", inc.incident_id),
                )
                .primary(),
            );
        }
        row1.push(
            CardButton::callback("err_det_back", "返回工单列表", "host:err:list:open").secondary(),
        );
        builder = builder.action_row(row1);
    }

    builder
        .footnote("可带自定义修复文案发送：/报错 通知 <工单号> <修复说明>")
        .build()
}

pub(crate) fn not_found_card(id: &str) -> CardSpec {
    CardSpec::builder("未找到已上报工单")
        .tone(CardTone::Warning)
        .eyebrow("报错收集中心")
        .badge("不可见")
        .summary_quote(format!(
            "未找到当前机器人下已同意上报的工单 `{}`（可能不存在或用户尚未同意上报）。",
            truncate_chars(id, 32)
        ))
        .action_row(vec![
            CardButton::callback("err_nf_list", "查看待处理队列", "host:err:list:open").primary(),
        ])
        .build()
}

pub(crate) fn db_error_card(title: &str) -> CardSpec {
    CardSpec::builder(title)
        .tone(CardTone::Danger)
        .eyebrow("报错收集中心")
        .badge("存储异常")
        .summary_quote("读取或写入本地报错数据库失败，请稍后重试并排查宿主日志。")
        .build()
}

pub(crate) fn build_errors_usage_card(actor_level: PermissionLevel) -> CardSpec {
    let mut b = CardSpec::builder("报错工单管理用法")
        .tone(CardTone::Info)
        .eyebrow("系统运维 · /报错")
        .badge("用法")
        .code_field("查看列表", "/报错 列表 [待处理|已修复|已忽略|全部]")
        .code_field("查看详情", "/报错 详情 <工单号>")
        .code_field("标记已修复", "/报错 处理 <工单号> [说明]")
        .code_field("修复并通知", "/报错 通知 <工单号> [修复说明]")
        .code_field("忽略关闭", "/报错 忽略 <工单号> [原因]");
    if actor_level >= PermissionLevel::SuperAdmin {
        b = b.code_field("超管清理", "/报错 清理 [天数，默认7]");
    }
    b.action_row(vec![
        CardButton::callback("err_u_open", "查看待处理队列", "host:err:list:open").primary(),
    ])
    .build()
}

fn sanitize_inline_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '`' { '\'' } else { c })
        .take(48)
        .collect()
}

fn format_beijing_ts(ts: i64) -> String {
    let offset = FixedOffset::east_opt(8 * 3600).expect("UTC+8 valid");
    DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&offset).format("%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "—".to_owned())
}

fn mask_openid(openid: &str) -> String {
    let chars: Vec<char> = openid.trim().chars().collect();
    if chars.is_empty() {
        return "—".to_owned();
    }
    if chars.len() <= 8 {
        return "****".to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}***{tail}")
}
