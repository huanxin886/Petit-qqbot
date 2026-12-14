//! 声明式五层事件路由表（`RwLock<Arc<RouteSnapshot>>` 无锁快照）与独占会话锁。
//!
//! 路由分层顺序：
//! 1. **Guard**：按 `priority` 升序执行的拦截守卫。
//! 2. **SessionLease**：`(bot_id, scope_id, user_openid)` 多轮对话独占锁，内置 `/cancel` 逃生命令。
//! 3. **Exact Match**：`InteractionPrefix`（按钮回调，最长前缀优先）或精确 `Command`（含别名与 `bot_filter`）。
//! 4. **Fallback**：未命中精确路由时的兜底处理器。
//! 5. **Observer**：只读旁路观察者（由宿主并发投递，不互斥）。

mod compile;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use bot_rpc_schema::{
    CommandSubroute, EventEnvelope, GuardRegistration, ObserverRegistration, PermissionLevel,
    PluginRegisterParams, RouteScope, SessionAcquireResult,
};
use chrono::{DateTime, Duration, Utc};
use qq_official_types::QqEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::config::normalize_command_name;
use crate::error::CoreError;
use crate::store::models::unix_to_rfc3339;
use compile::{
    compile_snapshot, is_cancel_command, matches_bot_filter, matches_event_type, matches_scope,
    parse_prefixed_command, strip_leading_mentions, target_to_scope,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelpEntry {
    pub plugin_id: String,
    pub command: String,
    pub aliases: Vec<String>,
    pub description: String,
    pub scopes: Vec<RouteScope>,
    pub bot_filter: Vec<String>,
    pub priority: i32,
    #[serde(default)]
    pub admin_only: bool,
    #[serde(default)]
    pub min_level: PermissionLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcommands: Vec<CommandSubroute>,
}

/// 已匹配的 Guard 守卫。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedGuard {
    pub plugin_id: String,
    pub guard_id: String,
    pub priority: i32,
}

/// 已匹配的旁路观察者。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedObserver {
    pub plugin_id: String,
    pub observer_id: String,
}

/// 第 2~4 层互斥主路由决策结果。
#[derive(Debug, Clone, PartialEq)]
pub enum PrimaryRoute {
    /// 用户发送 `/cancel` 主动释放了当前独占会话锁。
    SessionCancelled {
        plugin_id: String,
        session_key: String,
    },
    /// 命中有效多轮对话会话锁。
    Session {
        plugin_id: String,
        session_key: String,
        lease_token: String,
        metadata: Option<Value>,
    },
    /// 命中 Inline Keyboard 互动回调前缀。
    Interaction {
        plugin_id: String,
        prefix: String,
        button_data: String,
    },
    /// 命中精确文本指令或别名。
    Command {
        plugin_id: String,
        command: String,
        matched_token: String,
        args: String,
        admin_only: bool,
        min_level: PermissionLevel,
    },
    /// 命中兜底处理器。
    Fallback { plugin_id: String },
    /// 无任何主处理器命中。
    None,
}

/// 针对单条 [`EventEnvelope`] 的完整五层路由计划。
#[derive(Debug, Clone, PartialEq)]
pub struct RoutePlan {
    pub guards: Vec<MatchedGuard>,
    pub primary: PrimaryRoute,
    pub observers: Vec<MatchedObserver>,
}

/// 单个插件的注册声明原始记录。
#[derive(Debug, Clone)]
struct PluginRegistration {
    plugin_id: String,
    bot_filter: Vec<String>,
    params: PluginRegisterParams,
}

#[derive(Debug, Clone)]
struct CompiledCommand {
    plugin_id: String,
    canonical_name: String,
    /// 归一化后的匹配键（去除前导指令前缀并 ASCII 小写）。
    key: String,
    scopes: Vec<RouteScope>,
    bot_filter: Vec<String>,
    priority: i32,
    admin_only: bool,
    min_level: PermissionLevel,
}

#[derive(Debug, Clone)]
struct CompiledInteraction {
    plugin_id: String,
    prefix: String,
    bot_filter: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledGuard {
    plugin_id: String,
    guard: GuardRegistration,
    bot_filter: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledObserver {
    plugin_id: String,
    observer: ObserverRegistration,
    bot_filter: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledFallback {
    plugin_id: String,
    bot_filter: Vec<String>,
}

/// 不可变路由表内存快照，读路径仅需克隆 `Arc`。
#[derive(Debug, Clone, Default)]
pub struct RouteSnapshot {
    commands: Vec<CompiledCommand>,
    interactions: Vec<CompiledInteraction>,
    guards: Vec<CompiledGuard>,
    fallbacks: Vec<CompiledFallback>,
    observers: Vec<CompiledObserver>,
    help_entries: Vec<HelpEntry>,
    github_webhook_subscribers: HashMap<String, Vec<String>>,
}

impl RouteSnapshot {
    /// 返回所有自动生成的帮助条目。
    #[must_use]
    pub fn help_entries(&self) -> &[HelpEntry] {
        &self.help_entries
    }

    /// 返回订阅了指定 GitHub Webhook 事件名（或通配 `*`）的插件 ID 列表。
    #[must_use]
    pub fn github_webhook_plugins(&self, event: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(list) = self.github_webhook_subscribers.get(event) {
            out.extend(list.iter().cloned());
        }
        if let Some(wild) = self.github_webhook_subscribers.get("*") {
            for id in wild {
                if !out.contains(id) {
                    out.push(id.clone());
                }
            }
        }
        out
    }
}

/// 内存独占会话租约。
#[derive(Debug, Clone)]
pub struct SessionLease {
    pub session_key: String,
    pub plugin_id: String,
    pub lease_token: String,
    pub metadata: Option<Value>,
    pub expires_at: DateTime<Utc>,
}

/// 声明式五层事件路由器（线程安全，可 `Clone` 跨请求共享）。
#[derive(Clone)]
pub struct EventRouter {
    command_prefixes: Arc<Vec<String>>,
    default_session_ttl_secs: u64,
    registrations: Arc<RwLock<BTreeMap<String, PluginRegistration>>>,
    snapshot: Arc<RwLock<Arc<RouteSnapshot>>>,
    sessions: Arc<RwLock<HashMap<String, SessionLease>>>,
}

impl std::fmt::Debug for EventRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventRouter")
            .field("command_prefixes", &self.command_prefixes)
            .field("default_session_ttl_secs", &self.default_session_ttl_secs)
            .finish()
    }
}

impl EventRouter {
    /// 使用指令前缀列表与默认会话锁 TTL 创建路由器。
    #[must_use]
    pub fn new(mut command_prefixes: Vec<String>, default_session_ttl_secs: u64) -> Self {
        if command_prefixes.is_empty() {
            command_prefixes.push("/".to_owned());
        }
        // 按字节长度降序排列，避免短前缀（如 `/`）遮蔽长前缀（如 `//`）。
        command_prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        command_prefixes.dedup();

        Self {
            command_prefixes: Arc::new(command_prefixes),
            default_session_ttl_secs: default_session_ttl_secs.max(1),
            registrations: Arc::new(RwLock::new(BTreeMap::new())),
            snapshot: Arc::new(RwLock::new(Arc::new(RouteSnapshot::default()))),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// 构造规范会话锁键：`<bot_id>:<scope_id>:<user_openid>`。
    #[must_use]
    pub fn canonical_session_key(bot_id: &str, scope_id: &str, user_openid: &str) -> String {
        format!("{bot_id}:{scope_id}:{user_openid}")
    }

    /// 校验并提取规范会话锁键中的 `bot_id` 前缀（必须形如 `<bot_id>:<target_kind>:<target_id>:<actor>` 或至少三段 `<bot_id>:<scope>:<actor>`）。
    #[must_use]
    pub fn extract_session_bot_id(session_key: &str) -> Option<&str> {
        let key = session_key.trim();
        if key.is_empty() || key != session_key || key.chars().any(char::is_control) {
            return None;
        }
        let (bot_id, rest) = key.split_once(':')?;
        let (scope_part, actor_part) = rest.rsplit_once(':')?;
        let looks_like_unscoped_target =
            matches!(bot_id, "group" | "c2c" | "channel" | "dm") && !scope_part.contains(':');
        if bot_id.trim().is_empty()
            || scope_part.trim().is_empty()
            || actor_part.trim().is_empty()
            || looks_like_unscoped_target
        {
            // 显式拒绝省略 `bot_id` 的旧式 `<target_key>:<actor>`（如 `group:G1:U1`），防多 Bot 串会话。
            return None;
        }
        Some(bot_id)
    }

    /// 获取当前不可变路由快照。
    #[must_use]
    pub fn snapshot(&self) -> Arc<RouteSnapshot> {
        self.snapshot
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()))
    }

    /// 将用户输入指令或别名按当前快照解析为规范主指令名（前导 `/` + 小写，例如 `/星布登录` -> `/米游社`）。
    ///
    /// 若在已注册插件命令表中命中匹配 `bot_id` 的指令/别名则返回对应规范主指令名，未命中返回 `None`。
    #[must_use]
    pub fn resolve_canonical_command(&self, bot_id: &str, raw_cmd: &str) -> Option<String> {
        let mut s = raw_cmd.trim();
        for p in self.command_prefixes.iter() {
            if let Some(stripped) = s.strip_prefix(p.as_str()) {
                s = stripped;
                break;
            }
        }
        if let Some(stripped) = s.strip_prefix('/') {
            s = stripped;
        }
        let key = s.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let snap = self.snapshot();
        snap.commands
            .iter()
            .find(|c| c.key == key && matches_bot_filter(&c.bot_filter, bot_id))
            .map(|c| normalize_command_name(&c.canonical_name))
    }

    /// 原子注册或替换单个插件的全部路由；若与其他插件存在指令/按钮前缀冲突则返回 `ROUTE_CONFLICT`。
    pub fn register_plugin(
        &self,
        plugin_id: impl Into<String>,
        bot_filter: Vec<String>,
        params: PluginRegisterParams,
    ) -> Result<Vec<String>, CoreError> {
        let plugin_id = plugin_id.into();
        if plugin_id.trim().is_empty() {
            return Err(CoreError::InvalidRoute(
                "plugin_id must not be empty".to_owned(),
            ));
        }

        let mut regs = self
            .registrations
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut candidate = regs.clone();
        candidate.insert(
            plugin_id,
            PluginRegistration {
                plugin_id: String::new(),
                bot_filter,
                params,
            },
        );
        // 统一从 map key 回填 `plugin_id` 避免冗余克隆。
        for (k, v) in &mut candidate {
            v.plugin_id.clone_from(k);
        }

        let (compiled, warnings) = compile_snapshot(&candidate, &self.command_prefixes)?;
        *regs = candidate;

        let mut snap_guard = self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *snap_guard = Arc::new(compiled);

        Ok(warnings)
    }

    /// 原子注销插件路由，并清理该插件持有的全部活跃会话锁。
    pub fn unregister_plugin(&self, plugin_id: &str) -> bool {
        let mut regs = self
            .registrations
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = regs.remove(plugin_id).is_some();
        if removed {
            if let Ok((compiled, _)) = compile_snapshot(&regs, &self.command_prefixes) {
                let mut snap_guard = self
                    .snapshot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *snap_guard = Arc::new(compiled);
            }
        }
        drop(regs);

        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, lease| lease.plugin_id != plugin_id);
        removed
    }

    /// 按可选 `bot_id` 与 `RouteScope` 过滤返回帮助条目。
    #[must_use]
    pub fn help_entries(&self, bot_id: Option<&str>, scope: Option<RouteScope>) -> Vec<HelpEntry> {
        let snap = self.snapshot();
        snap.help_entries
            .iter()
            .filter(|entry| {
                let bot_ok = bot_id.is_none_or(|b| matches_bot_filter(&entry.bot_filter, b));
                let scope_ok = scope.is_none_or(|s| matches_scope(&entry.scopes, s));
                bot_ok && scope_ok
            })
            .cloned()
            .collect()
    }

    /// 申请或续期独占会话锁；强制要求 `session_key` 带有效 `bot_id:` 前缀并校验插件 `bot_filter`。
    /// 同一插件重复申请同一键时允许续期并轮换 `lease_token`。
    #[must_use]
    pub fn acquire_session(
        &self,
        plugin_id: &str,
        session_key: &str,
        ttl_seconds: Option<u64>,
        metadata: Option<Value>,
        now: DateTime<Utc>,
    ) -> SessionAcquireResult {
        let Some(bot_id) = Self::extract_session_bot_id(session_key) else {
            return SessionAcquireResult {
                acquired: false,
                lease_token: None,
                owner_plugin_id: None,
                expires_at: None,
            };
        };
        if !self.plugin_allows_bot(plugin_id, bot_id) {
            return SessionAcquireResult {
                acquired: false,
                lease_token: None,
                owner_plugin_id: None,
                expires_at: None,
            };
        }

        let ttl = ttl_seconds
            .filter(|&v| v > 0)
            .unwrap_or(self.default_session_ttl_secs);
        let expires_at = now + Duration::seconds(i64::try_from(ttl).unwrap_or(120));

        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, lease| lease.expires_at > now);

        if let Some(existing) = sessions.get(session_key) {
            if existing.plugin_id != plugin_id {
                return SessionAcquireResult {
                    acquired: false,
                    lease_token: None,
                    owner_plugin_id: Some(existing.plugin_id.clone()),
                    expires_at: Some(unix_to_rfc3339(existing.expires_at.timestamp())),
                };
            }
        }

        let lease_token = format!("lease_{}", Uuid::new_v4().simple());
        sessions.insert(
            session_key.to_owned(),
            SessionLease {
                session_key: session_key.to_owned(),
                plugin_id: plugin_id.to_owned(),
                lease_token: lease_token.clone(),
                metadata,
                expires_at,
            },
        );

        SessionAcquireResult {
            acquired: true,
            lease_token: Some(lease_token),
            owner_plugin_id: Some(plugin_id.to_owned()),
            expires_at: Some(unix_to_rfc3339(expires_at.timestamp())),
        }
    }

    /// 释放独占会话锁；仅允许锁持有者插件释放（若传入 `lease_token` 则额外校验一致性）。
    #[must_use]
    pub fn release_session(
        &self,
        plugin_id: &str,
        session_key: &str,
        lease_token: Option<&str>,
    ) -> bool {
        if Self::extract_session_bot_id(session_key).is_none() {
            return false;
        }
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let can_release = sessions.get(session_key).is_some_and(|lease| {
            lease.plugin_id == plugin_id && lease_token.is_none_or(|tok| lease.lease_token == tok)
        });
        if can_release {
            sessions.remove(session_key);
            true
        } else {
            false
        }
    }

    /// 供宿主在 Layer 1 `Guard` 全部放行后真正执行 `/cancel` 会话锁删除（避免被 Guard 拦截时误清锁）。
    #[must_use]
    pub fn cancel_session(
        &self,
        session_key: &str,
        expected_plugin_id: Option<&str>,
    ) -> Option<SessionLease> {
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matches_owner = sessions.get(session_key).is_some_and(|lease| {
            expected_plugin_id.is_none_or(|expected| lease.plugin_id == expected)
        });
        if matches_owner {
            sessions.remove(session_key)
        } else {
            None
        }
    }

    fn plugin_allows_bot(&self, plugin_id: &str, bot_id: &str) -> bool {
        let regs = self
            .registrations
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        regs.get(plugin_id)
            .is_none_or(|reg| matches_bot_filter(&reg.bot_filter, bot_id))
    }

    /// 清理所有已过期的会话锁并返回清理数量。
    pub fn purge_expired_sessions(&self, now: DateTime<Utc>) -> usize {
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = sessions.len();
        sessions.retain(|_, lease| lease.expires_at > now);
        before.saturating_sub(sessions.len())
    }

    /// 对单条标准事件执行五层路由解析（无 I/O，纯内存快照）。
    #[must_use]
    pub fn resolve(&self, envelope: &EventEnvelope, now: DateTime<Utc>) -> RoutePlan {
        let snap = self.snapshot();
        let bot_id = envelope.bot_id.as_str();
        let event_type = envelope.event_type.as_str();

        // Layer 1: Guards（按 priority 升序）
        let guards: Vec<MatchedGuard> = snap
            .guards
            .iter()
            .filter(|g| {
                matches_bot_filter(&g.bot_filter, bot_id)
                    && matches_event_type(&g.guard.event_types, event_type)
            })
            .map(|g| MatchedGuard {
                plugin_id: g.plugin_id.clone(),
                guard_id: g.guard.id.clone(),
                priority: g.guard.priority,
            })
            .collect();

        // Layer 5: Observers（旁路并发，先收集供宿主统一调度）
        let observers: Vec<MatchedObserver> = snap
            .observers
            .iter()
            .filter(|o| {
                matches_bot_filter(&o.bot_filter, bot_id)
                    && matches_event_type(&o.observer.event_types, event_type)
            })
            .map(|o| MatchedObserver {
                plugin_id: o.plugin_id.clone(),
                observer_id: o.observer.id.clone(),
            })
            .collect();

        let cleaned_text = envelope.text_content.as_deref().map(strip_leading_mentions);

        // Layer 2: SessionLease（含 `/cancel` 逃生）
        if let Some(session_route) =
            self.match_or_cancel_session(envelope, cleaned_text.as_deref(), now)
        {
            return RoutePlan {
                guards,
                primary: session_route,
                observers,
            };
        }

        // Layer 3a: Interaction 回调前缀匹配（最长前缀优先）
        if let QqEvent::InteractionCreate(ref ev) = envelope.event {
            if let Some(data) = ev.button_data() {
                if let Some(found) = snap.interactions.iter().find(|it| {
                    matches_bot_filter(&it.bot_filter, bot_id) && data.starts_with(&it.prefix)
                }) {
                    return RoutePlan {
                        guards,
                        primary: PrimaryRoute::Interaction {
                            plugin_id: found.plugin_id.clone(),
                            prefix: found.prefix.clone(),
                            button_data: data.to_owned(),
                        },
                        observers,
                    };
                }
            }
        }

        // Layer 3b: 精确 Command / Alias 匹配
        let scope = envelope.source_target.as_ref().map(target_to_scope);
        if let Some(text) = cleaned_text.as_deref() {
            if let Some((token_lower, raw_token, args)) =
                parse_prefixed_command(text, &self.command_prefixes)
            {
                if let Some(cmd) = snap.commands.iter().find(|c| {
                    c.key == token_lower
                        && matches_bot_filter(&c.bot_filter, bot_id)
                        && scope.is_none_or(|s| matches_scope(&c.scopes, s))
                }) {
                    return RoutePlan {
                        guards,
                        primary: PrimaryRoute::Command {
                            plugin_id: cmd.plugin_id.clone(),
                            command: cmd.canonical_name.clone(),
                            matched_token: raw_token,
                            args,
                            admin_only: cmd.admin_only,
                            min_level: cmd.min_level,
                        },
                        observers,
                    };
                }
            }
        }

        // Layer 4: Fallback 兜底处理器
        if let Some(fb) = snap
            .fallbacks
            .iter()
            .find(|f| matches_bot_filter(&f.bot_filter, bot_id))
        {
            return RoutePlan {
                guards,
                primary: PrimaryRoute::Fallback {
                    plugin_id: fb.plugin_id.clone(),
                },
                observers,
            };
        }

        RoutePlan {
            guards,
            primary: PrimaryRoute::None,
            observers,
        }
    }

    fn match_or_cancel_session(
        &self,
        envelope: &EventEnvelope,
        cleaned_text: Option<&str>,
        now: DateTime<Utc>,
    ) -> Option<PrimaryRoute> {
        // 仅对带文本内容的普通消息事件触发会话锁，避免按钮回调或生命周期事件误消费对话状态。
        let text = cleaned_text?;
        let target = envelope.source_target.as_ref()?;
        let actor = envelope.actor_openid.as_deref()?;
        if actor.is_empty() {
            return None;
        }

        let target_key = target.target_key();
        // 强制使用带 `bot_id` 前缀的规范会话键，禁止跨 Bot 共享无前缀简写键。
        let scoped_key = Self::canonical_session_key(&envelope.bot_id, &target_key, actor);
        let is_cancel = is_cancel_command(text, &self.command_prefixes);

        let lease = {
            let sessions = self
                .sessions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .get(&scoped_key)
                .filter(|lease| lease.expires_at > now)
                .cloned()
        }?;

        if !self.plugin_allows_bot(&lease.plugin_id, &envelope.bot_id) {
            return None;
        }

        if is_cancel {
            // 纯只读解析：仅标记命中 `/cancel`，延后至宿主 Layer 1 `Guard` 放行后再调用 `cancel_session` 删锁。
            return Some(PrimaryRoute::SessionCancelled {
                plugin_id: lease.plugin_id,
                session_key: lease.session_key,
            });
        }

        Some(PrimaryRoute::Session {
            plugin_id: lease.plugin_id,
            session_key: lease.session_key,
            lease_token: lease.lease_token,
            metadata: lease.metadata,
        })
    }
}
