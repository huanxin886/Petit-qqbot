//! `/gh bind`、`confirm`、`status`、`unbind` 主读写身份绑定子命令处理器。

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::EventEnvelope;
use qq_official_types::{CardSpec, CardTone, MessageTarget};

use crate::cards::{build_binding_status_card, build_notice_card, build_start_bind_card};
use crate::handlers::{PluginContext, format_rpc_error_card};

impl PluginContext {
    pub(super) async fn cmd_bind(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        target: &MessageTarget,
        actor: &str,
    ) -> Result<CardSpec, SdkError> {
        // 仅 C2C 私聊允许直绑；群聊、频道与频道私信统一传 "group" 强制走 6 位短码防公开会话抢绑。
        let is_c2c = matches!(target, MessageTarget::C2c { .. });
        let require_short_code = !is_c2c;
        let hint = Some(if is_c2c { "c2c" } else { "group" }.to_owned());
        match client.github_start_bind(&env.bot_id, actor, hint).await {
            Ok(res) => Ok(build_start_bind_card(
                &res.authorize_url,
                &res.expires_at,
                require_short_code,
                res.requires_confirm_code,
            )),
            Err(err) => Ok(format_rpc_error_card("发起绑定失败", err)),
        }
    }

    pub(super) async fn cmd_confirm(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
        code: &str,
    ) -> Result<CardSpec, SdkError> {
        match client.github_confirm_code(&env.bot_id, actor, code).await {
            Ok(res) if res.bound => Ok(build_notice_card(
                CardTone::Success,
                "已绑定",
                format!("绑定成功：@{}", res.github_login),
                format!(
                    "GitHub 用户编号：{}，现在可以本人身份交互。",
                    res.github_user_id
                ),
                Some("查看状态: /gh status · 解绑: /gh unbind"),
            )),
            Ok(_) => Ok(build_notice_card(
                CardTone::Warning,
                "失败",
                "短码确认未完成",
                "请检查短码是否过期或重新运行 /gh bind。",
                None,
            )),
            Err(err) => Ok(format_rpc_error_card("短码校验失败", err)),
        }
    }

    pub(super) async fn cmd_status(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
    ) -> Result<CardSpec, SdkError> {
        match client.github_binding_status(&env.bot_id, actor).await {
            Ok(status) => Ok(build_binding_status_card(&status)),
            Err(err) => Ok(format_rpc_error_card("查询绑定状态失败", err)),
        }
    }

    pub(super) async fn cmd_unbind(
        &self,
        client: &HostClient,
        env: &EventEnvelope,
        actor: &str,
    ) -> Result<CardSpec, SdkError> {
        match client.github_unbind(&env.bot_id, actor).await {
            Ok(res) if res.unbound => Ok(build_notice_card(
                CardTone::Neutral,
                "已解绑",
                "已解除 GitHub 绑定",
                "宿主已移除关联记录与加密令牌。",
                Some("随时可发送 /gh bind 重新绑定"),
            )),
            Ok(_) => Ok(build_notice_card(
                CardTone::Neutral,
                "已解绑",
                "当前未绑定 GitHub 账号",
                "无需解绑。",
                None,
            )),
            Err(err) => Ok(format_rpc_error_card("解绑失败", err)),
        }
    }
}
