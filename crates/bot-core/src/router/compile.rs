//! 路由快照编译、指令/按钮前缀冲突检测（ROUTE_CONFLICT）与文本解析辅助函数。

use std::collections::{BTreeMap, HashMap};

use bot_rpc_schema::{CommandRoute, InteractionRoute, RouteScope};
use qq_official_types::MessageTarget;

use super::{
    CompiledCommand, CompiledFallback, CompiledGuard, CompiledInteraction, CompiledObserver,
    HelpEntry, PluginRegistration, RouteSnapshot,
};
use crate::error::CoreError;

pub(super) fn compile_snapshot(
    regs: &BTreeMap<String, PluginRegistration>,
    prefixes: &[String],
) -> Result<(RouteSnapshot, Vec<String>), CoreError> {
    let mut commands: Vec<CompiledCommand> = Vec::new();
    let mut interactions: Vec<CompiledInteraction> = Vec::new();
    let mut guards: Vec<CompiledGuard> = Vec::new();
    let mut fallbacks: Vec<CompiledFallback> = Vec::new();
    let mut observers: Vec<CompiledObserver> = Vec::new();
    let mut help_entries: Vec<HelpEntry> = Vec::new();
    let mut github_webhook_subscribers: HashMap<String, Vec<String>> = HashMap::new();
    let mut warnings: Vec<String> = Vec::new();

    for reg in regs.values() {
        for cmd in &reg.params.commands {
            register_command_with_conflict_check(
                &mut commands,
                &mut help_entries,
                &reg.plugin_id,
                &reg.bot_filter,
                cmd,
                prefixes,
            )?;
        }

        for inter in &reg.params.interactions {
            register_interaction_with_conflict_check(
                &mut interactions,
                &reg.plugin_id,
                &reg.bot_filter,
                inter,
            )?;
        }

        for g in &reg.params.guards {
            if g.id.trim().is_empty() {
                return Err(CoreError::InvalidRoute(format!(
                    "plugin `{}` declared empty guard id",
                    reg.plugin_id
                )));
            }
            guards.push(CompiledGuard {
                plugin_id: reg.plugin_id.clone(),
                guard: g.clone(),
                bot_filter: reg.bot_filter.clone(),
            });
        }

        if reg.params.fallback {
            if fallbacks
                .iter()
                .any(|f| bot_filters_overlap(&f.bot_filter, &reg.bot_filter))
            {
                warnings.push(format!(
                    "multiple fallback plugins overlap on bot_filter; deterministic lexicographical order applies (`{}`)",
                    reg.plugin_id
                ));
            }
            fallbacks.push(CompiledFallback {
                plugin_id: reg.plugin_id.clone(),
                bot_filter: reg.bot_filter.clone(),
            });
        }

        for obs in &reg.params.observers {
            if obs.id.trim().is_empty() {
                return Err(CoreError::InvalidRoute(format!(
                    "plugin `{}` declared empty observer id",
                    reg.plugin_id
                )));
            }
            observers.push(CompiledObserver {
                plugin_id: reg.plugin_id.clone(),
                observer: obs.clone(),
                bot_filter: reg.bot_filter.clone(),
            });
        }

        for ev in &reg.params.github_webhook_events {
            let trimmed = ev.trim();
            if !trimmed.is_empty() {
                let list = github_webhook_subscribers
                    .entry(trimmed.to_owned())
                    .or_default();
                if !list.contains(&reg.plugin_id) {
                    list.push(reg.plugin_id.clone());
                }
            }
        }
    }

    commands.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.key.cmp(&b.key))
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
    });
    // 互动回调按前缀长度降序匹配，确保同一插件内更具体的前缀优先命中。
    interactions.sort_by(|a, b| {
        b.prefix
            .len()
            .cmp(&a.prefix.len())
            .then_with(|| a.prefix.cmp(&b.prefix))
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
    });
    guards.sort_by(|a, b| {
        a.guard
            .priority
            .cmp(&b.guard.priority)
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
            .then_with(|| a.guard.id.cmp(&b.guard.id))
    });
    help_entries.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.command.cmp(&b.command))
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
    });

    Ok((
        RouteSnapshot {
            commands,
            interactions,
            guards,
            fallbacks,
            observers,
            help_entries,
            github_webhook_subscribers,
        },
        warnings,
    ))
}

fn register_command_with_conflict_check(
    commands: &mut Vec<CompiledCommand>,
    help_entries: &mut Vec<HelpEntry>,
    plugin_id: &str,
    bot_filter: &[String],
    cmd: &CommandRoute,
    prefixes: &[String],
) -> Result<(), CoreError> {
    let primary_key = normalize_command_key(&cmd.name, prefixes)?;
    let display_prefix = prefixes.last().map_or("/", String::as_str);
    let canonical_name = format!("{display_prefix}{primary_key}");

    let mut keys = vec![primary_key];
    let mut normalized_aliases = Vec::with_capacity(cmd.aliases.len());
    for alias in &cmd.aliases {
        let alias_key = normalize_command_key(alias, prefixes)?;
        normalized_aliases.push(format!("{display_prefix}{alias_key}"));
        if !keys.contains(&alias_key) {
            keys.push(alias_key);
        }
    }

    let effective_min_level = cmd.effective_min_level();
    let effective_admin_only = effective_min_level.is_admin();

    for key in keys {
        if let Some(existing) = commands.iter().find(|c| {
            c.plugin_id != plugin_id
                && c.key == key
                && bot_filters_overlap(&c.bot_filter, bot_filter)
                && scopes_overlap(&c.scopes, &cmd.scopes)
        }) {
            return Err(CoreError::RouteConflict {
                kind: "command",
                key: format!("{display_prefix}{key}"),
                existing_plugin: existing.plugin_id.clone(),
            });
        }
        commands.push(CompiledCommand {
            plugin_id: plugin_id.to_owned(),
            canonical_name: canonical_name.clone(),
            key,
            scopes: cmd.scopes.clone(),
            bot_filter: bot_filter.to_vec(),
            priority: cmd.priority,
            admin_only: effective_admin_only,
            min_level: effective_min_level,
        });
    }

    help_entries.push(HelpEntry {
        plugin_id: plugin_id.to_owned(),
        command: canonical_name,
        aliases: normalized_aliases,
        description: cmd.description.clone(),
        scopes: cmd.scopes.clone(),
        bot_filter: bot_filter.to_vec(),
        priority: cmd.priority,
        admin_only: effective_admin_only,
        min_level: effective_min_level,
        usage: cmd.usage.clone(),
        category: cmd.category.clone(),
        subcommands: cmd.subcommands.clone(),
    });
    Ok(())
}

fn register_interaction_with_conflict_check(
    interactions: &mut Vec<CompiledInteraction>,
    plugin_id: &str,
    bot_filter: &[String],
    inter: &InteractionRoute,
) -> Result<(), CoreError> {
    let prefix = inter.prefix.trim();
    if prefix.is_empty() {
        return Err(CoreError::InvalidRoute(format!(
            "plugin `{plugin_id}` declared empty interaction prefix"
        )));
    }
    // 禁止不同插件注册相同或互相包含的互动前缀（如 `gh:` 与 `gh:merge:`），防止跨插件劫持按钮回调。
    if let Some(existing) = interactions.iter().find(|it| {
        it.plugin_id != plugin_id
            && bot_filters_overlap(&it.bot_filter, bot_filter)
            && (it.prefix.starts_with(prefix) || prefix.starts_with(&it.prefix))
    }) {
        return Err(CoreError::RouteConflict {
            kind: "interaction",
            key: prefix.to_owned(),
            existing_plugin: existing.plugin_id.clone(),
        });
    }
    interactions.push(CompiledInteraction {
        plugin_id: plugin_id.to_owned(),
        prefix: prefix.to_owned(),
        bot_filter: bot_filter.to_vec(),
    });
    Ok(())
}

fn normalize_command_key(raw: &str, prefixes: &[String]) -> Result<String, CoreError> {
    let mut s = raw.trim();
    for p in prefixes {
        if let Some(stripped) = s.strip_prefix(p.as_str()) {
            s = stripped;
            break;
        }
    }
    // 若插件使用标准 `/` 声明指令而宿主配置了其他前缀（如 `!`），同样剥离前导 `/`。
    if let Some(stripped) = s.strip_prefix('/') {
        s = stripped;
    }
    let normalized = s.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidRoute(format!(
            "invalid command name `{raw}`"
        )));
    }
    Ok(normalized)
}

pub(super) fn strip_leading_mentions(raw: &str) -> String {
    let mut s = raw.trim_start();
    while s.starts_with("<@") {
        let Some(end) = s.find('>') else {
            break;
        };
        s = s[end + 1..].trim_start();
    }
    s.trim_end().to_owned()
}

pub(super) fn parse_prefixed_command(
    text: &str,
    prefixes: &[String],
) -> Option<(String, String, String)> {
    for p in prefixes {
        if let Some(rest) = text.strip_prefix(p.as_str()) {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                return None;
            }
            let (raw_cmd, tail) = match trimmed.find(char::is_whitespace) {
                Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
                None => (trimmed, ""),
            };
            return Some((
                raw_cmd.to_ascii_lowercase(),
                format!("{p}{raw_cmd}"),
                tail.to_owned(),
            ));
        }
    }
    None
}

pub(super) fn is_cancel_command(text: &str, prefixes: &[String]) -> bool {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("/cancel") {
        return true;
    }
    prefixes.iter().any(|p| {
        trimmed
            .strip_prefix(p.as_str())
            .is_some_and(|rest| rest.trim().eq_ignore_ascii_case("cancel"))
    })
}

pub(super) fn target_to_scope(target: &MessageTarget) -> RouteScope {
    match target {
        MessageTarget::Group { .. } => RouteScope::Group,
        MessageTarget::C2c { .. } => RouteScope::C2c,
        MessageTarget::Channel { .. } => RouteScope::Guild,
        MessageTarget::DirectMessage { .. } => RouteScope::DirectMessage,
    }
}

pub(super) fn matches_bot_filter(filter: &[String], bot_id: &str) -> bool {
    filter.is_empty() || filter.iter().any(|b| b == bot_id)
}

pub(super) fn matches_scope(scopes: &[RouteScope], scope: RouteScope) -> bool {
    scopes.is_empty() || scopes.contains(&scope)
}

pub(super) fn matches_event_type(types: &[String], event_type: &str) -> bool {
    types.is_empty() || types.iter().any(|t| t == event_type || t == "*")
}

fn bot_filters_overlap(a: &[String], b: &[String]) -> bool {
    a.is_empty() || b.is_empty() || a.iter().any(|id| b.contains(id))
}

fn scopes_overlap(a: &[RouteScope], b: &[RouteScope]) -> bool {
    a.is_empty() || b.is_empty() || a.iter().any(|s| b.contains(s))
}
