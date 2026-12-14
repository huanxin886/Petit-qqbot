//! JSON-RPC 2.0 全部方法名常量与能力映射辅助函数。

use crate::manifest::Capability;
use crate::protocol::ModerateAction;

// ---- Sidecar → Host ----
pub const PLUGIN_HELLO: &str = "plugin.hello";
pub const PLUGIN_REGISTER: &str = "plugin.register";
pub const PLUGIN_HEARTBEAT: &str = "plugin.heartbeat";

pub const QQ_SEND: &str = "qq.send";
pub const QQ_INTERACTION_ACK: &str = "qq.interaction_ack";
pub const QQ_RECALL: &str = "qq.recall";
pub const QQ_MODERATE: &str = "qq.moderate";

pub const MEDIA_REGISTER_FILE: &str = "media.register_file";
pub const MEDIA_PUBLIC_URL: &str = "media.public_url";

pub const KV_GET: &str = "kv.get";
pub const KV_SET: &str = "kv.set";
pub const KV_DELETE: &str = "kv.delete";
pub const KV_LIST: &str = "kv.list";

pub const SESSION_ACQUIRE: &str = "session.acquire";
pub const SESSION_RELEASE: &str = "session.release";

pub const INBOX_LIST: &str = "inbox.list";
pub const INBOX_DRAIN: &str = "inbox.drain";

pub const GITHUB_BINDING_STATUS: &str = "github.binding_status";
pub const GITHUB_START_BIND: &str = "github.start_bind";
pub const GITHUB_CONFIRM_CODE: &str = "github.confirm_code";
pub const GITHUB_UNBIND: &str = "github.unbind";
pub const GITHUB_AS_USER_ACTION: &str = "github.as_user_action";
pub const GITHUB_INSTALLATION_REQUEST: &str = "github.installation_request";
pub const GITHUB_VERIFY_START: &str = "github.verify_start";
pub const GITHUB_VERIFY_CONFIRM: &str = "github.verify_confirm";
pub const GITHUB_VERIFY_STATUS: &str = "github.verify_status";
pub const GITHUB_VERIFY_REPOS_LIST: &str = "github.verify_repos_list";
pub const GITHUB_VERIFY_REPOS_ADD: &str = "github.verify_repos_add";
pub const GITHUB_VERIFY_REPOS_REMOVE: &str = "github.verify_repos_remove";

pub const ERROR_REPORT: &str = "error.report";

// ---- Host → Sidecar ----
pub const EVENT_GUARD: &str = "event.guard";
pub const EVENT_DISPATCH: &str = "event.dispatch";
pub const CRON_TRIGGER: &str = "cron.trigger";
pub const HTTP_FORWARD: &str = "http.forward";
pub const WEBHOOK_GITHUB: &str = "webhook.github";
pub const HOST_SHUTDOWN: &str = "host.shutdown";

/// 返回静态方法所需的基准 [`Capability`]；动态依赖参数的方法（如 `qq.send`、
/// `qq.moderate`、`github.as_user_action`）请结合对应专用辅助函数判定。
#[must_use]
pub fn baseline_capability(method: &str) -> Option<Capability> {
    match method {
        QQ_INTERACTION_ACK => Some(Capability::QqSendPassive),
        QQ_RECALL => Some(Capability::QqModeration),
        MEDIA_REGISTER_FILE => Some(Capability::MediaUpload),
        MEDIA_PUBLIC_URL => Some(Capability::MediaPublicUrl),
        KV_GET | KV_SET | KV_DELETE | KV_LIST => Some(Capability::KvRw),
        SESSION_ACQUIRE | SESSION_RELEASE => Some(Capability::SessionLock),
        INBOX_LIST | INBOX_DRAIN => Some(Capability::InboxRead),
        GITHUB_BINDING_STATUS | GITHUB_START_BIND | GITHUB_CONFIRM_CODE | GITHUB_UNBIND => {
            Some(Capability::GithubRead)
        }
        GITHUB_INSTALLATION_REQUEST => Some(Capability::GithubRead),
        GITHUB_VERIFY_START
        | GITHUB_VERIFY_CONFIRM
        | GITHUB_VERIFY_STATUS
        | GITHUB_VERIFY_REPOS_LIST
        | GITHUB_VERIFY_REPOS_ADD
        | GITHUB_VERIFY_REPOS_REMOVE => Some(Capability::GithubVerify),
        _ => None,
    }
}

/// 根据是否为主动推送判定 `qq.send` 所需能力。
#[must_use]
pub const fn qq_send_capability(proactive: bool) -> Capability {
    if proactive {
        Capability::QqSendProactive
    } else {
        Capability::QqSendPassive
    }
}

/// 根据具体管理动作判定 `qq.moderate` 所需能力。
#[must_use]
pub const fn qq_moderate_capability(action: &ModerateAction) -> Capability {
    match action {
        ModerateAction::MuteGuildMember { .. } | ModerateAction::MuteGuildAll { .. } => {
            Capability::QqGuildManage
        }
        ModerateAction::MuteGroupMember { .. }
        | ModerateAction::MuteGroupAll { .. }
        | ModerateAction::HandleGroupJoinRequest { .. } => Capability::QqModeration,
    }
}
