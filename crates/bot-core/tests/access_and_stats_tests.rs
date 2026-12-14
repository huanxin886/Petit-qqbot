//! Wave 2 核心层测试：四级静态/动态 RBAC、`[access_control]` 配置校验、`MIGRATION_V6`、
//! 路由 `min_level` / 别名规范化、按北京时间日期指令统计与 `SendPipeline` 任务级归因。

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bot_core::{
    AccessControlConfig, AccessPolicyRuleRecord, AccessScope, AdminIdentity, BanRecord, BotRuntime,
    CommandRateLimitRecord, DisableActionMode, EventRouter, HostConfig, HostStore, PrimaryRoute,
    QuotaConfig, RateLimitConfig, RbacConfig, SendPipeline, StaticAccessRule,
    StaticCommandRateLimit, beijing_date_str, is_protected_admin_command, random_hex,
    with_active_command_ctx,
};
use bot_rpc_schema::{
    CommandRoute, MessageBody, PermissionLevel, PluginRegisterParams, QqSendParams,
};
use chrono::{TimeZone, Utc};
use qq_official_client::{QqClient, QqClientConfig};
use qq_official_types::{CardSpec, MessageTarget, RenderMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "hx_w2_core_{prefix}_{}",
            random_hex(6).expect("rand")
        ));
        std::fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rbac_config_static_level_and_access_control_validation() {
    let rbac = RbacConfig {
        super_admins: vec![AdminIdentity {
            bot_id: "main".to_owned(),
            openid: "U_SUPER".to_owned(),
        }],
        admins: vec![
            AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "U_SUPER".to_owned(), // 重复声明时取最高等级
            },
            AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "U_ADMIN".to_owned(),
            },
        ],
        trusted_users: vec![AdminIdentity {
            bot_id: "main".to_owned(),
            openid: "U_TRUSTED".to_owned(),
        }],
    };
    assert_eq!(
        rbac.static_level("main", "U_SUPER"),
        PermissionLevel::SuperAdmin
    );
    assert_eq!(rbac.static_level("main", "U_ADMIN"), PermissionLevel::Admin);
    assert_eq!(
        rbac.static_level("main", "U_TRUSTED"),
        PermissionLevel::Trusted
    );
    assert_eq!(rbac.static_level("main", "U_OTHER"), PermissionLevel::User);
    assert_eq!(rbac.static_level("other", "U_SUPER"), PermissionLevel::User);

    let ok_toml = r#"
[rbac]
super_admins = [{ bot_id = "main", openid = "S1" }]
admins = [{ bot_id = "main", openid = "A1" }]
trusted_users = [{ bot_id = "main", openid = "T1" }]

[access_control]
disabled_commands = ["/米游社", "/市集"]
disabled_command_mode = "ignore"
disabled_users = ["BAD_U"]
disabled_groups = ["BAD_G"]

[[access_control.rules]]
scope = "group"
target = "G_1"
command = "/图鉴"
mode = "deny"
reason = "群内维护中"
"#;
    let cfg = HostConfig::load_from_toml_with_env(ok_toml, |_| None).expect("valid config");
    assert_eq!(cfg.rbac.admins.len(), 1);
    assert_eq!(cfg.rbac.trusted_users.len(), 1);
    assert_eq!(cfg.access_control.disabled_commands.len(), 2);
    assert_eq!(
        cfg.access_control.disabled_command_mode,
        DisableActionMode::Ignore
    );
    assert_eq!(cfg.access_control.rules.len(), 1);

    // 严禁全局禁用保命管理指令 /cmd /perm 及其中文别名
    for forbidden in ["/cmd", "/perm", "/禁用", "/权限", "/role"] {
        let bad_toml = format!(
            r#"
[access_control]
disabled_commands = ["{forbidden}"]
"#
        );
        assert!(
            HostConfig::load_from_toml_with_env(&bad_toml, |_| None).is_err(),
            "expected config rejection for global disable `{forbidden}`"
        );
    }

    // group/user 规则缺 target 拒绝；global 规则带非空 target 拒绝
    let missing_target = r#"
[[access_control.rules]]
scope = "group"
command = "/ping"
"#;
    assert!(HostConfig::load_from_toml_with_env(missing_target, |_| None).is_err());

    let bad_global_target = r#"
[[access_control.rules]]
scope = "global"
target = "G1"
command = "/ping"
"#;
    assert!(HostConfig::load_from_toml_with_env(bad_global_target, |_| None).is_err());
}

#[tokio::test]
async fn migration_v6_rbac_levels_access_rules_and_command_daily_stats() {
    let dir = TempDir::new("v6");
    let store = HostStore::open(dir.0.join("host.db")).expect("open v6");

    // 1. 四级动态 RBAC：禁止 DB 授予 SuperAdmin；Trusted -> Admin 原子替换；User 清空
    assert!(
        store
            .rbac_set_user_level("main", "U1", PermissionLevel::SuperAdmin, "root")
            .await
            .is_err()
    );
    assert_eq!(
        store.rbac_get_dynamic_level("main", "U1").await.unwrap(),
        PermissionLevel::User
    );

    store
        .rbac_set_user_level("main", "U1", PermissionLevel::Trusted, "adm")
        .await
        .unwrap();
    assert_eq!(
        store.rbac_get_dynamic_level("main", "U1").await.unwrap(),
        PermissionLevel::Trusted
    );

    store
        .rbac_set_user_level("main", "U1", PermissionLevel::Admin, "root")
        .await
        .unwrap();
    assert_eq!(
        store.rbac_get_dynamic_level("main", "U1").await.unwrap(),
        PermissionLevel::Admin
    );
    let all_bindings = store.rbac_list_all_bindings("main").await.unwrap();
    assert_eq!(all_bindings.len(), 1);
    assert_eq!(all_bindings[0].role, "admin");

    store
        .rbac_set_user_level("main", "U1", PermissionLevel::User, "root")
        .await
        .unwrap();
    assert_eq!(
        store.rbac_get_dynamic_level("main", "U1").await.unwrap(),
        PermissionLevel::User
    );
    assert!(
        store
            .rbac_list_all_bindings("main")
            .await
            .unwrap()
            .is_empty()
    );

    // 纵深防御：旧 rbac_grant 拒绝 super_admin；且即使 DB 手动注入脏行 super_admin，读取时最高钳制为 Admin
    assert!(
        store
            .rbac_grant(bot_core::RbacBinding {
                bot_id: "main".to_owned(),
                openid: "U_TRY_SUPER".to_owned(),
                role: "super_admin".to_owned(),
                granted_by: "attacker".to_owned(),
                granted_at: 100,
            })
            .await
            .is_err()
    );
    {
        let raw_conn = rusqlite::Connection::open(store.db_path()).expect("raw sqlite");
        raw_conn
            .execute(
                "INSERT INTO rbac_bindings (bot_id, openid, role, granted_by, granted_at)
                 VALUES ('main', 'DIRTY_SUPER', 'super_admin', 'legacy_dirty', 100)",
                [],
            )
            .expect("inject dirty super_admin row");
    }
    assert_eq!(
        store
            .rbac_get_dynamic_level("main", "DIRTY_SUPER")
            .await
            .unwrap(),
        PermissionLevel::Admin,
        "legacy/dirty super_admin DB row must be clamped to Admin"
    );

    // 2. 动态访问控制规则 CRUD 与保命指令防护
    assert!(
        store
            .upsert_access_rule(AccessPolicyRuleRecord {
                bot_id: "main".to_owned(),
                scope_type: AccessScope::Global,
                scope_id: String::new(),
                command: "/perm".to_owned(),
                mode: DisableActionMode::Ignore,
                reason: None,
                updated_by: "root".to_owned(),
                updated_at: String::new(),
            })
            .await
            .is_err()
    );

    let saved = store
        .upsert_access_rule(AccessPolicyRuleRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::Group,
            scope_id: "G_100".to_owned(),
            command: "Ping".to_owned(),
            mode: DisableActionMode::Deny,
            reason: Some("维护".to_owned()),
            updated_by: "adm".to_owned(),
            updated_at: String::new(),
        })
        .await
        .unwrap();
    assert_eq!(saved.command, "/ping");
    assert_eq!(store.list_access_rules("main").await.unwrap().len(), 1);
    assert!(
        store
            .delete_access_rule("main", AccessScope::Group, "G_100", "/PING")
            .await
            .unwrap()
    );
    assert!(store.list_access_rules("main").await.unwrap().is_empty());

    // 3. 按北京时间日期指令统计 + 跨 UTC 午夜边界校验
    let utc_evening = Utc.with_ymd_and_hms(2026, 12, 7, 16, 30, 0).unwrap();
    assert_eq!(beijing_date_str(utc_evening), "2026-12-08");

    store
        .record_command_stat("main", "2026-12-07", "/图鉴", 5, 1, 0, 2)
        .await
        .unwrap();
    store
        .record_command_stat("main", "2026-12-08", "/图鉴", 3, 0, 1, 0)
        .await
        .unwrap();
    assert!(store.try_record_command_stat("main", "2026-12-08", "Ping", 10, 0, 0, 1));
    assert!(!store.try_record_command_stat("main", "2026-12-08", "/ping", 0, 0, 0, 0));

    // FIFO 屏障确保非阻塞写入落盘
    store
        .record_event_if_new("main", "__w2_stats_barrier__", Utc::now().timestamp())
        .await
        .unwrap();

    let all = store
        .query_command_daily_stats("main", "2026-12-07", "2026-12-08", None)
        .await
        .unwrap();
    assert_eq!(all.aggregates.len(), 2);
    // 按 calls DESC 排序：/ping (10) > /图鉴 (8)
    assert_eq!(all.aggregates[0].command, "/ping");
    assert_eq!(all.aggregates[0].calls, 10);
    assert_eq!(all.aggregates[0].skipped, 1);
    assert_eq!(all.aggregates[1].command, "/图鉴");
    assert_eq!(all.aggregates[1].calls, 8);
    assert_eq!(all.aggregates[1].errors, 1);
    assert_eq!(all.aggregates[1].warnings, 1);
    assert_eq!(all.aggregates[1].skipped, 2);

    let single = store
        .query_command_daily_stats("main", "2026-12-07", "2026-12-08", Some("图鉴"))
        .await
        .unwrap();
    assert_eq!(single.daily.len(), 2);
    assert_eq!(single.daily[0].stat_date, "2026-12-08");
    assert_eq!(single.daily[1].stat_date, "2026-12-07");
}

#[tokio::test]
async fn sender_active_command_ctx_attributes_warning_and_error_and_router_canonicalizes() {
    // 1. 路由表 min_level 传递与别名规范化
    let router = EventRouter::new(vec!["/".to_owned()], 120);
    router
        .register_plugin(
            "petit-planet",
            vec!["main".to_owned()],
            PluginRegisterParams {
                commands: vec![
                    CommandRoute {
                        name: "/米游社".to_owned(),
                        aliases: vec!["/星布登录".to_owned()],
                        description: "账号管理".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: false,
                        min_level: Some(PermissionLevel::Trusted),
                        usage: None,
                        category: Some("星布谷地".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/超管调试".to_owned(),
                        aliases: vec![],
                        description: "仅超管".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: true,
                        min_level: Some(PermissionLevel::SuperAdmin),
                        usage: None,
                        category: None,
                        subcommands: vec![],
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        router
            .resolve_canonical_command("main", "/星布登录")
            .as_deref(),
        Some("/米游社")
    );
    let entries = router.help_entries(Some("main"), None);
    assert_eq!(entries[0].min_level, PermissionLevel::Trusted);
    assert_eq!(entries[1].min_level, PermissionLevel::SuperAdmin);

    let env = bot_rpc_schema::EventEnvelope::from_event(
        "main",
        "100",
        true,
        "ev_1",
        Utc::now().to_rfc3339(),
        qq_official_types::QqEvent::GroupAtMessageCreate(
            qq_official_types::events::group::GroupMessageEvent {
                id: "m1".to_owned(),
                content: "/星布登录 状态".to_owned(),
                timestamp: Utc::now().to_rfc3339(),
                group_id: None,
                group_openid: "G1".to_owned(),
                author: qq_official_types::events::group::GroupAuthor {
                    member_openid: Some("U1".to_owned()),
                    ..Default::default()
                },
                ..Default::default()
            },
        ),
    );
    let plan = router.resolve(&env, Utc::now());
    assert!(matches!(
        plan.primary,
        PrimaryRoute::Command {
            ref command,
            min_level: PermissionLevel::Trusted,
            ..
        } if command == "/米游社"
    ));

    // 2. SendPipeline 在 ACTIVE_COMMAND_CTX 下自动将降级警告与发信报错归因到当日规范指令
    let dir = TempDir::new("sender_ctx");
    let store = HostStore::open(dir.0.join("host.db")).unwrap();
    let step = Arc::new(AtomicUsize::new(0));
    let step_ref = Arc::clone(&step);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&step_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (code, body) = if first.contains("/token") {
                    (200, r#"{"access_token":"tok_ctx","expires_in":3600}"#)
                } else {
                    match st.fetch_add(1, Ordering::SeqCst) {
                        0 => (400, r#"{"code":40054005,"message":"markdown not allowed"}"#),
                        1 => (200, r#"{"id":"m_ok","timestamp":"2026-12-08T00:00:00Z"}"#),
                        _ => (500, r#"{"code":50000,"message":"internal error"}"#),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let qq_client = QqClient::new(
        QqClientConfig::custom("10203040", "sec_ctx", format!("http://{addr}"))
            .token_url(format!("http://{addr}/token")),
    )
    .unwrap();
    let pipeline = SendPipeline::new(
        store.clone(),
        QuotaConfig::default(),
        vec![BotRuntime {
            id: "main".to_owned(),
            client: qq_client,
            default_render_mode: RenderMode::Auto,
            markdown_template_id: None,
            template_param_mapping: Default::default(),
        }],
        None,
    );

    let t = Utc.with_ymd_and_hms(2026, 12, 8, 2, 0, 0).unwrap();
    let bj_day = beijing_date_str(t);

    // 卡片 Markdown 降级 -> /图鉴 warnings += 1
    let r1 = with_active_command_ctx(
        "main",
        "/图鉴",
        pipeline.send_at(
            "petit-planet",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G1"),
                body: MessageBody::Card(CardSpec::builder("测试图鉴").build()),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: Some("m_1".to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
            t,
        ),
    )
    .await
    .unwrap();
    assert_eq!(r1.rendered_mode, RenderMode::PlainText);

    // 上游 500 发信失败 -> /图鉴 errors += 1
    let r2 = with_active_command_ctx(
        "main",
        "/图鉴",
        pipeline.send_at(
            "petit-planet",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G1"),
                body: MessageBody::Text("fail".to_owned()),
                render_mode: RenderMode::PlainText,
                reply_to_msg_id: Some("m_1".to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
            t,
        ),
    )
    .await;
    assert!(r2.is_err());

    store
        .record_event_if_new("main", "__ctx_barrier__", t.timestamp())
        .await
        .unwrap();
    let report = store
        .query_command_daily_stats("main", &bj_day, &bj_day, Some("/图鉴"))
        .await
        .unwrap();
    assert_eq!(report.aggregates.len(), 1);
    assert_eq!(report.aggregates[0].warnings, 1);
    assert_eq!(report.aggregates[0].errors, 1);
}

#[test]
fn v7_config_validation_rejects_invalid_rate_limit_and_static_allow_mode() {
    // 静态 [access_control] 禁止配置 mode = "allow" 与禁用 /unban
    let bad_ac_mode = AccessControlConfig {
        disabled_command_mode: DisableActionMode::Allow,
        ..Default::default()
    };
    assert!(bad_ac_mode.validate().is_err());

    let bad_ac_rule = AccessControlConfig {
        rules: vec![StaticAccessRule {
            scope: AccessScope::Global,
            target: String::new(),
            command: "/图鉴".to_owned(),
            mode: DisableActionMode::Allow,
            reason: None,
        }],
        ..Default::default()
    };
    assert!(bad_ac_rule.validate().is_err());

    assert!(is_protected_admin_command("/unban"));
    assert!(is_protected_admin_command("/解封"));
    let bad_unban = AccessControlConfig {
        disabled_commands: vec!["/unban".to_owned()],
        ..Default::default()
    };
    assert!(bad_unban.validate().is_err());

    // [rate_limit] 校验：合法默认通过；非法倍率/零窗口/allow 模式拒绝
    assert!(RateLimitConfig::default().validate().is_ok());

    let bad_mult = RateLimitConfig {
        trusted_multiplier: 0,
        ..Default::default()
    };
    assert!(bad_mult.validate().is_err());

    let bad_win = RateLimitConfig {
        default_user_limit: 5,
        default_user_window_secs: 0,
        ..Default::default()
    };
    assert!(bad_win.validate().is_err());

    let bad_cmd_mode = RateLimitConfig {
        commands: vec![StaticCommandRateLimit {
            command: "/ping".to_owned(),
            user_limit: 3,
            user_window_secs: 30,
            group_limit: 10,
            group_window_secs: 60,
            mode: DisableActionMode::Allow,
        }],
        ..Default::default()
    };
    assert!(bad_cmd_mode.validate().is_err());

    // deny_unknown_fields 校验
    let raw = r#"
[rate_limit]
enabled = true
unknown_flag = 1
"#;
    assert!(HostConfig::load_from_toml_str(raw).is_err());
}

#[tokio::test]
async fn v7_sqlite_bans_allow_override_and_rate_limits_crud() {
    let dir = TempDir::new("v7_crud");
    let store = HostStore::open(dir.0.join("host.db")).unwrap();

    // 1. ban_records：限时未来、已过期、永久封禁与过期清理
    let now = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let future_iso = "2026-12-08T13:00:00Z".to_owned();
    let past_iso = "2026-12-08T11:00:00Z".to_owned();

    store
        .upsert_ban(BanRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::User,
            scope_id: "U_ACTIVE".to_owned(),
            mode: DisableActionMode::Deny,
            reason: "刷屏".to_owned(),
            banned_by: "SUPER_1".to_owned(),
            expires_at: Some(future_iso.clone()),
            updated_at: "2026-12-08T12:00:00Z".to_owned(),
        })
        .await
        .unwrap();
    store
        .upsert_ban(BanRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::User,
            scope_id: "U_EXPIRED".to_owned(),
            mode: DisableActionMode::Ignore,
            reason: "历史短封".to_owned(),
            banned_by: "SUPER_1".to_owned(),
            expires_at: Some(past_iso),
            updated_at: "2026-12-08T10:00:00Z".to_owned(),
        })
        .await
        .unwrap();
    store
        .upsert_ban(BanRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::Group,
            scope_id: "G_PERM".to_owned(),
            mode: DisableActionMode::Ignore,
            reason: "永久封群".to_owned(),
            banned_by: "SUPER_1".to_owned(),
            expires_at: None,
            updated_at: "2026-12-08T12:00:00Z".to_owned(),
        })
        .await
        .unwrap();

    let active = store.list_active_bans("main", now).await.unwrap();
    assert_eq!(active.len(), 2);
    assert!(active.iter().any(|b| b.scope_id == "U_ACTIVE"));
    assert!(active.iter().any(|b| b.scope_id == "G_PERM"));

    let all = store.list_all_bans("main").await.unwrap();
    assert_eq!(all.len(), 3);

    let cleaned = store
        .cleanup_expired_bans("2026-12-08T12:00:00Z")
        .await
        .unwrap();
    assert_eq!(cleaned, 1);
    assert_eq!(store.list_all_bans("main").await.unwrap().len(), 2);

    assert!(
        store
            .delete_ban("main", AccessScope::Group, "G_PERM")
            .await
            .unwrap()
    );
    assert_eq!(store.list_active_bans("main", now).await.unwrap().len(), 1);

    // 2. access_policy_rules 允许写入 DisableActionMode::Allow 覆写，仍阻止非 Allow 禁用保命命令
    let saved_allow = store
        .upsert_access_rule(AccessPolicyRuleRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::Global,
            scope_id: String::new(),
            command: "/米游社".to_owned(),
            mode: DisableActionMode::Allow,
            reason: Some("超管解禁".to_owned()),
            updated_by: "SUPER_1".to_owned(),
            updated_at: "2026-12-08T12:00:00Z".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(saved_allow.mode, DisableActionMode::Allow);

    assert!(
        store
            .upsert_access_rule(AccessPolicyRuleRecord {
                bot_id: "main".to_owned(),
                scope_type: AccessScope::Global,
                scope_id: String::new(),
                command: "/unban".to_owned(),
                mode: DisableActionMode::Ignore,
                reason: None,
                updated_by: "SUPER_1".to_owned(),
                updated_at: "2026-12-08T12:00:00Z".to_owned(),
            })
            .await
            .is_err()
    );

    // 3. command_rate_limits CRUD 与 mode 约束
    let saved_rl = store
        .upsert_command_rate_limit(CommandRateLimitRecord {
            bot_id: "main".to_owned(),
            command: "/图鉴".to_owned(),
            user_limit: 3,
            user_window_secs: 30,
            group_limit: 15,
            group_window_secs: 60,
            mode: DisableActionMode::Deny,
            updated_by: "SUPER_1".to_owned(),
            updated_at: "2026-12-08T12:00:00Z".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(saved_rl.user_limit, 3);
    assert_eq!(
        store.list_command_rate_limits("main").await.unwrap().len(),
        1
    );
    assert!(
        store
            .upsert_command_rate_limit(CommandRateLimitRecord {
                mode: DisableActionMode::Allow,
                ..saved_rl
            })
            .await
            .is_err()
    );
    assert!(
        store
            .delete_command_rate_limit("main", "/图鉴")
            .await
            .unwrap()
    );
    assert!(
        store
            .list_command_rate_limits("main")
            .await
            .unwrap()
            .is_empty()
    );
}
