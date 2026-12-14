//! 报错处理分级卡片渲染与安全指令按钮辅助（由 `error_handler` 重导出）。

use bot_core::ErrorIncident;
use bot_rpc_schema::PermissionLevel;
use qq_official_types::{CardButton, CardSpec, CardTone, truncate_chars};

/// 按调用者四级权限与会话私密性构建差异化失败卡片：
/// - 普通 / 受信任用户：简洁提示「出了点小问题」+「同意上报 / 暂不上报」按钮与纯文本等价指令，零技术细节；
/// - 管理员 / 超级管理员（公共群聊/频道）：防向同群普通成员泄密，仅回传工单号并引导私聊查看详情；
/// - 管理员（私聊）：展示错误码、来源模块、脱敏摘要与精简诊断详情 + 队列/处理按钮；
/// - 超级管理员（私聊）：展示更长脱敏诊断详情与触发用户/Bot 标识。
#[must_use]
pub fn build_tiered_error_card(
    incident: &ErrorIncident,
    actor_level: PermissionLevel,
    is_private: bool,
) -> CardSpec {
    if !actor_level.is_admin() {
        let mut row = Vec::new();
        if !incident.actor_openid.trim().is_empty() {
            row.push(
                CardButton::callback(
                    "err_consent",
                    "同意上报给管理员",
                    format!("host:err:consent:{}", incident.incident_id),
                )
                .primary(),
            );
            row.push(
                CardButton::callback(
                    "err_decline",
                    "暂不上报",
                    format!("host:err:decline:{}", incident.incident_id),
                )
                .secondary(),
            );
        }
        if is_safe_single_command(&incident.command) {
            row.push(
                CardButton::command("err_retry", "重试指令", &incident.command)
                    .enter(true)
                    .outline(),
            );
        }
        let mut builder = CardSpec::builder("出了点小问题")
            .tone(CardTone::Warning)
            .eyebrow("指令执行异常")
            .badge("临时异常")
            .summary_quote(format!(
                "执行 `{}` 时出了点小问题，当前暂时未能完成请求。是否同意将本次报错的脱敏信息上报给管理员排查？",
                incident.command
            ))
            .code_field("工单编号", &incident.incident_id);
        if !row.is_empty() {
            builder = builder.action_row(row);
        }
        let foot = if !incident.actor_openid.trim().is_empty() {
            format!(
                "已自动脱敏 · 如未显示按钮可发送 /上报 同意 {} 或 /上报 拒绝 {}",
                incident.incident_id, incident.incident_id
            )
        } else {
            "所有诊断信息已自动脱敏 · 请稍后重试".to_owned()
        };
        return builder.footnote(foot).build();
    }

    if !is_private {
        return CardSpec::builder(format!("{} 执行失败", incident.command))
            .tone(CardTone::Danger)
            .eyebrow("系统排障 · 群聊防泄密模式")
            .badge("已归档")
            .summary_quote(
                "本次指令异常已自动归档至管理员队列。为避免在公共群聊/频道暴露内部诊断详情，请私聊机器人或登录管理面查看完整诊断。",
            )
            .code_field("工单编号", &incident.incident_id)
            .field("来源模块", &incident.plugin_id)
            .action_row(vec![
                CardButton::command(
                    "err_grp_det",
                    "复制详情指令",
                    format!("/报错 详情 {}", incident.incident_id),
                )
                .enter(false)
                .primary(),
                CardButton::callback(
                    "err_adm_res",
                    "标记已修复",
                    format!("host:err:resolve:{}", incident.incident_id),
                )
                .outline(),
                CardButton::callback(
                    "err_adm_ign",
                    "忽略关闭",
                    format!("host:err:ignore:{}", incident.incident_id),
                )
                .secondary(),
            ])
            .footnote("请私聊机器人发送 /报错 详情 <工单号> 查看完整脱敏诊断")
            .build();
    }

    let is_super = actor_level >= PermissionLevel::SuperAdmin;
    let badge_text = truncate_chars(&incident.error_code, 16);
    let mut builder = CardSpec::builder(format!("{} 执行失败", incident.command))
        .tone(CardTone::Danger)
        .eyebrow(if is_super {
            "系统排障 · 超管全量诊断"
        } else {
            "系统排障 · 管理员诊断"
        })
        .badge(if badge_text.is_empty() {
            "异常".to_owned()
        } else {
            badge_text
        })
        .code_field("工单编号", &incident.incident_id)
        .field("来源模块", &incident.plugin_id)
        .field("错误摘要", truncate_chars(&incident.error_summary, 200));

    if !incident.error_detail.is_empty() {
        let detail_cap = if is_super { 520 } else { 240 };
        builder = builder.field(
            "诊断详情",
            truncate_chars(&incident.error_detail, detail_cap),
        );
    }
    if is_super {
        let actor_str = if incident.actor_openid.is_empty() {
            "—".to_owned()
        } else {
            incident.actor_openid.clone()
        };
        builder = builder.code_field("触发者 / Bot", format!("{actor_str} · {}", incident.bot_id));
    }

    builder
        .action_row(vec![
            CardButton::callback("err_adm_list", "查看报错队列", "host:err:list:open").primary(),
            CardButton::callback(
                "err_adm_res",
                "标记已修复",
                format!("host:err:resolve:{}", incident.incident_id),
            )
            .outline(),
            CardButton::callback(
                "err_adm_ign",
                "忽略关闭",
                format!("host:err:ignore:{}", incident.incident_id),
            )
            .secondary(),
        ])
        .footnote("管理员报错已自动归档 · 发送 /报错 详情 <工单号> 查看更多操作")
        .build()
}

pub(crate) fn consent_notice_card(title: &str, badge: &str, quote: &str) -> CardSpec {
    CardSpec::builder(title)
        .tone(CardTone::Warning)
        .eyebrow("报错上报")
        .badge(badge)
        .summary_quote(quote)
        .build()
}

/// 判断指令字符串是否适合作为无参数一键重试按钮。
#[must_use]
pub(crate) fn is_safe_single_command(cmd: &str) -> bool {
    let s = cmd.trim();
    s.starts_with('/')
        && s.len() > 1
        && s.chars().count() <= 24
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}
