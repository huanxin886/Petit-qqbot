//! ot-core 基础能力单元测试：配置脱敏、AEAD 篡改拒绝、SQLite WAL 存储与 Cron 调度。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;

use bot_core::{
    CoreError, CronSchedule, CronScheduler, GuardFailPolicy, HmacSigner, HostConfig, HostStore,
    NewAuditLog, NewPendingNotification, QuotaConsumeOutcome, RbacBinding, SecretCipher,
};
use chrono::{TimeZone, Utc};
use qq_official_types::MessageTarget;
use serde_json::json;
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hx-qqbot-{prefix}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn config_env_overrides_validation_and_redacted_debug() {
    let toml_str = r#"
[server]
public_base_url = "https://bot.example.com"
trusted_proxy_cidrs = ["127.0.0.1/32", "10.0.0.0/8"]
admin_tokens = ["SUPER_ADMIN_SECRET_XYZ"]

[[bots]]
id = "main"
app_id = "10203040"
app_secret = "BOT_SECRET_SHOULD_NOT_LEAK"
sandbox = true

[quota]
group_monthly_limit = 4
[[quota.overrides]]
target_kind = "group"
limit = 10
[[quota.overrides]]
bot_id = "main"
target_kind = "group"
target_id = "VIP_GRP"
limit = 25

[github]
enabled = true
client_id = "gh_client_1"
client_secret = "GH_CLIENT_SECRET_123"
webhook_secret = "GH_WEBHOOK_SECRET_456"
webhook_secret_previous = "GH_WEBHOOK_PREV_789"
app_private_key_pem = "-----BEGIN RSA PRIVATE KEY-----\nSECRET_KEY_BODY"
"#;

    let mut env_map = HashMap::new();
    env_map.insert("HX_QQBOT__ADMIN_TOKEN", "ENV_ADMIN_TOKEN_999".to_owned());
    env_map.insert("HX_QQBOT__ROUTING__GUARD_FAIL_POLICY", "closed".to_owned());
    env_map.insert("HX_QQBOT__QUOTA__C2C_MONTHLY_LIMIT", "8".to_owned());
    let key_hex = SecretCipher::generate_key_hex().expect("gen key");
    env_map.insert("HX_QQBOT_MASTER_KEY", key_hex.as_str().to_owned());

    let cfg = HostConfig::load_from_toml_with_env(toml_str, |k| env_map.get(k).cloned())
        .expect("load valid config");

    assert_eq!(cfg.routing.guard_fail_policy, GuardFailPolicy::Closed);
    assert_eq!(cfg.quota.c2c_monthly_limit, 8);
    assert_eq!(
        cfg.server.admin_tokens[0].expose_secret(),
        "ENV_ADMIN_TOKEN_999"
    );

    // 验证配额覆盖优先级（最精确规则胜出）
    assert_eq!(
        cfg.quota
            .effective_limit("main", &MessageTarget::group("VIP_GRP")),
        25
    );
    assert_eq!(
        cfg.quota
            .effective_limit("main", &MessageTarget::group("OTHER_GRP")),
        10
    );
    assert_eq!(
        cfg.quota.effective_limit("main", &MessageTarget::c2c("U1")),
        8
    );

    // 验证 Debug 与 Serialize 严格脱敏
    let dbg = format!("{cfg:?}");
    let json_out = serde_json::to_string(&cfg).expect("serialize redacted");
    for secret in [
        "BOT_SECRET_SHOULD_NOT_LEAK",
        "ENV_ADMIN_TOKEN_999",
        "SUPER_ADMIN_SECRET_XYZ",
        "GH_CLIENT_SECRET_123",
        "GH_WEBHOOK_SECRET_456",
        "GH_WEBHOOK_PREV_789",
        "SECRET_KEY_BODY",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked secret: {secret}");
        assert!(
            !json_out.contains(secret),
            "Serialize leaked secret: {secret}"
        );
    }

    // 校验主密钥解析（hex 与缺失 dev 提示）
    let resolved = cfg
        .storage
        .resolve_master_key_with(|k| env_map.get(k).cloned())
        .expect("decode hex master key");
    assert_eq!(resolved.len(), 32);
    let err = cfg.storage.resolve_master_key_with(|_| None).unwrap_err();
    assert!(err.to_string().contains("openssl rand -hex 32"));

    // deny_unknown_fields 拒绝未知字段
    assert!(HostConfig::load_from_toml_with_env("unknown_field = 1", |_| None).is_err());

    // 重复 bot_id / 非法 URL 拒绝
    let dup_bot = r#"
[[bots]]
id = "dup"
app_id = "1"
app_secret = "s1"
[[bots]]
id = "dup"
app_id = "2"
app_secret = "s2"
"#;
    assert!(HostConfig::load_from_toml_with_env(dup_bot, |_| None).is_err());

    let bad_url = r#"
[server]
public_base_url = "ftp://invalid.example.com"
"#;
    assert!(HostConfig::load_from_toml_with_env(bad_url, |_| None).is_err());
}

#[test]
fn aead_cipher_rejects_tampering_and_wrong_key() {
    let key1 = SecretCipher::generate_key().expect("key1");
    let key2 = SecretCipher::generate_key().expect("key2");
    let c1 = SecretCipher::new(*key1);
    let c2 = SecretCipher::new(*key2);

    let enc_a = c1.encrypt_str("gho_super_secret_token").expect("enc a");
    let enc_b = c1.encrypt_str("gho_super_secret_token").expect("enc b");
    assert!(enc_a.starts_with("enc:v1:"));
    assert_ne!(
        enc_a, enc_b,
        "random 12B nonce must produce distinct ciphertexts"
    );
    assert_eq!(
        c1.decrypt_str(&enc_a).expect("dec a").as_str(),
        "gho_super_secret_token"
    );

    // 密钥不匹配必须失败
    assert!(c2.decrypt_str(&enc_a).is_err());

    // 篡改密文最后 1 个 hex 字符必须拒绝
    let mut tampered = enc_a.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    assert!(c1.decrypt_str(&tampered).is_err());

    // 篡改前缀必须拒绝
    assert!(
        c1.decrypt_str(&enc_a.replacen("enc:v1:", "enc:v2:", 1))
            .is_err()
    );

    // Base64 密钥解码
    use base64::Engine as _;
    let b64_key = base64::engine::general_purpose::STANDARD.encode(key1.as_ref());
    let c1_b64 = SecretCipher::from_encoded_key(&b64_key).expect("b64 key");
    assert_eq!(
        c1_b64.decrypt_str(&enc_a).expect("dec b64").as_str(),
        "gho_super_secret_token"
    );

    // Debug 脱敏
    assert!(format!("{c1:?}").contains("[REDACTED]"));

    // HmacSigner 常量时间验签与过期校验
    let signer = HmacSigner::new(b"media-hmac-secret".to_vec()).expect("signer");
    let sig = signer.sign_media_url("med_123", 2000);
    assert!(signer.verify_media_url("med_123", 2000, &sig, 1999));
    assert!(!signer.verify_media_url("med_123", 2000, &sig, 2001));
    assert!(!signer.verify_media_url("med_456", 2000, &sig, 1999));
}

#[tokio::test]
async fn sqlite_wal_store_covers_dedup_seq_quota_inbox_kv_and_rbac() {
    let dir = TempDir::new("store");
    let store = HostStore::open(dir.path().join("host.db")).expect("open WAL store");

    // 1. event_dedup
    assert!(
        store
            .record_event_if_new("main", "ev_1", 1000)
            .await
            .unwrap()
    );
    assert!(
        !store
            .record_event_if_new("main", "ev_1", 1001)
            .await
            .unwrap()
    );
    assert!(
        store
            .record_event_if_new("bot2", "ev_1", 1001)
            .await
            .unwrap()
    );
    assert_eq!(store.cleanup_expired_events(1001).await.unwrap(), 1);
    assert!(
        store
            .record_event_if_new("main", "ev_1", 1002)
            .await
            .unwrap()
    );

    // 2. msg_seq_counters 原子递增 + 5min TTL
    assert_eq!(
        store.next_msg_seq("main", "m1", 300, 1000).await.unwrap(),
        1
    );
    assert_eq!(
        store.next_msg_seq("main", "m1", 300, 1100).await.unwrap(),
        2
    );
    assert_eq!(
        store.next_msg_seq("main", "m1", 300, 1299).await.unwrap(),
        3
    );
    let expired = store
        .next_msg_seq("main", "m1", 300, 1300)
        .await
        .unwrap_err();
    assert!(matches!(expired, CoreError::PassiveReplyExpired { .. }));

    // 3. proactive_quota_ledger
    assert_eq!(
        store
            .try_consume_quota("main", "group:G1", "month:2026-12", 2, 1000)
            .await
            .unwrap(),
        QuotaConsumeOutcome::Allowed {
            used_count: 1,
            limit: 2
        }
    );
    assert_eq!(
        store
            .try_consume_quota("main", "group:G1", "month:2026-12", 2, 1001)
            .await
            .unwrap(),
        QuotaConsumeOutcome::Allowed {
            used_count: 2,
            limit: 2
        }
    );
    assert_eq!(
        store
            .try_consume_quota("main", "group:G1", "month:2026-12", 2, 1002)
            .await
            .unwrap(),
        QuotaConsumeOutcome::Exceeded {
            used_count: 2,
            limit: 2
        }
    );
    store
        .refund_quota("main", "group:G1", "month:2026-12", 1003)
        .await
        .unwrap();
    assert_eq!(
        store
            .get_quota_used("main", "group:G1", "month:2026-12")
            .await
            .unwrap(),
        1
    );

    // 4. pending_notifications 去重 + 原子 drain
    let id1 = store
        .enqueue_pending_notification(NewPendingNotification {
            id: "inb_1".to_owned(),
            bot_id: "main".to_owned(),
            target_json: r#"{"kind":"group","group_openid":"G1"}"#.to_owned(),
            plugin_id: "github".to_owned(),
            priority: "realtime".to_owned(),
            title: "PR #1".to_owned(),
            body_json: r#"{"kind":"text","data":"hi"}"#.to_owned(),
            dedup_key: Some("k1".to_owned()),
            created_at: 100,
        })
        .await
        .unwrap();
    let id1_dup = store
        .enqueue_pending_notification(NewPendingNotification {
            id: "inb_dup".to_owned(),
            bot_id: "main".to_owned(),
            target_json: r#"{"kind":"group","group_openid":"G1"}"#.to_owned(),
            plugin_id: "github".to_owned(),
            priority: "realtime".to_owned(),
            title: "PR #1".to_owned(),
            body_json: r#"{"kind":"text","data":"hi"}"#.to_owned(),
            dedup_key: Some("k1".to_owned()),
            created_at: 101,
        })
        .await
        .unwrap();
    assert_eq!(id1, id1_dup);
    store
        .enqueue_pending_notification(NewPendingNotification {
            id: "inb_2".to_owned(),
            bot_id: "main".to_owned(),
            target_json: r#"{"kind":"group","group_openid":"G1"}"#.to_owned(),
            plugin_id: "github".to_owned(),
            priority: "digest".to_owned(),
            title: "PR #2".to_owned(),
            body_json: r#"{"kind":"text","data":"hi2"}"#.to_owned(),
            dedup_key: None,
            created_at: 102,
        })
        .await
        .unwrap();

    let (listed, total) = store
        .list_pending_notifications("main", r#"{"kind":"group","group_openid":"G1"}"#, 10)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(listed.len(), 2);

    let (drained, remaining) = store
        .drain_pending_notifications("main", r#"{"kind":"group","group_openid":"G1"}"#, 1, 200)
        .await
        .unwrap();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].id, "inb_1");
    assert_eq!(remaining, 1);

    // 5. plugin_kv 严格跨插件隔离 + TTL + LIKE 通配符安全转义
    store
        .kv_set("plugin_a", "100%_key", &json!({"v": 1}), 100, None)
        .await
        .unwrap();
    store
        .kv_set("plugin_a", "100x_key", &json!({"v": 2}), 100, None)
        .await
        .unwrap();
    store
        .kv_set("plugin_a", "temp", &json!("gone"), 100, Some(150))
        .await
        .unwrap();
    store
        .kv_set("plugin_b", "100%_key", &json!({"v": 99}), 100, None)
        .await
        .unwrap();

    assert_eq!(
        store
            .kv_get("plugin_a", "100%_key", 120)
            .await
            .unwrap()
            .unwrap()
            .value,
        json!({"v": 1})
    );
    assert_eq!(
        store
            .kv_get("plugin_b", "100%_key", 120)
            .await
            .unwrap()
            .unwrap()
            .value,
        json!({"v": 99})
    );
    assert!(
        store
            .kv_get("plugin_a", "temp", 160)
            .await
            .unwrap()
            .is_none()
    );

    let (prefixed, _) = store
        .kv_list("plugin_a", Some("100%_"), None, 10, 120)
        .await
        .unwrap();
    assert_eq!(prefixed.len(), 1);
    assert_eq!(prefixed[0].key, "100%_key");

    // 6. RBAC & audit_logs
    store
        .rbac_grant(RbacBinding {
            bot_id: "main".to_owned(),
            openid: "U1".to_owned(),
            role: "operator".to_owned(),
            granted_by: "admin".to_owned(),
            granted_at: 100,
        })
        .await
        .unwrap();
    assert_eq!(
        store.rbac_list_roles("main", "U1").await.unwrap(),
        vec!["operator"]
    );
    assert!(store.rbac_revoke("main", "U1", "operator").await.unwrap());

    let log_id = store
        .insert_audit_log(NewAuditLog {
            ts: 100,
            actor_kind: "admin".to_owned(),
            actor_id: "root".to_owned(),
            bot_id: Some("main".to_owned()),
            action: "test".to_owned(),
            target: "t1".to_owned(),
            result: "ok".to_owned(),
            detail_json: None,
        })
        .await
        .unwrap();
    assert!(log_id > 0);
    assert_eq!(store.list_audit_logs(5).await.unwrap().len(), 1);
}

#[test]
fn cron_schedule_parsing_matching_and_dedup_tick() {
    let sched = CronSchedule::parse("*/15 9-17 * 12 1,7").expect("valid cron");
    // 2026-12-07 是星期一（dow=1）
    let mon_0930 = Utc.with_ymd_and_hms(2026, 12, 7, 9, 30, 12).unwrap();
    let mon_0931 = Utc.with_ymd_and_hms(2026, 12, 7, 9, 31, 0).unwrap();
    // 2026-12-06 是星期日（dow=0，由 7 映射）
    let sun_1745 = Utc.with_ymd_and_hms(2026, 12, 6, 17, 45, 0).unwrap();
    assert!(sched.matches(&mon_0930));
    assert!(!sched.matches(&mon_0931));
    assert!(sched.matches(&sun_1745));

    assert!(CronSchedule::parse("*/0 * * * *").is_err());
    assert!(CronSchedule::parse("* * * *").is_err());
    assert!(CronSchedule::parse("60 * * * *").is_err());

    let mut scheduler = CronScheduler::new();
    scheduler
        .replace_plugin_jobs(
            "github",
            vec![("poll".to_owned(), "*/15 * * * *".to_owned())],
        )
        .unwrap();
    assert_eq!(scheduler.tick(mon_0930).len(), 1);
    // 同一分钟再次 tick 不重复触发
    let mon_0930_later = Utc.with_ymd_and_hms(2026, 12, 7, 9, 30, 55).unwrap();
    assert!(scheduler.tick(mon_0930_later).is_empty());
}

#[tokio::test]
async fn inbox_dedup_includes_target_and_mark_drained_and_github_url_guard() {
    let dir = TempDir::new("inbox_v2");
    let store = HostStore::open(dir.path().join("host.db")).expect("open WAL store");

    let t1 = r#"{"kind":"group","group_openid":"G1"}"#;
    let t2 = r#"{"kind":"group","group_openid":"G2"}"#;

    let id_g1 = store
        .enqueue_pending_notification(NewPendingNotification {
            id: "n_g1".to_owned(),
            bot_id: "main".to_owned(),
            target_json: t1.to_owned(),
            plugin_id: "github".to_owned(),
            priority: "realtime".to_owned(),
            title: "Release v1".to_owned(),
            body_json: r#"{"kind":"text","data":"v1"}"#.to_owned(),
            dedup_key: Some("rel_v1".to_owned()),
            created_at: 100,
        })
        .await
        .unwrap();
    let id_g2 = store
        .enqueue_pending_notification(NewPendingNotification {
            id: "n_g2".to_owned(),
            bot_id: "main".to_owned(),
            target_json: t2.to_owned(),
            plugin_id: "github".to_owned(),
            priority: "realtime".to_owned(),
            title: "Release v1".to_owned(),
            body_json: r#"{"kind":"text","data":"v1"}"#.to_owned(),
            dedup_key: Some("rel_v1".to_owned()),
            created_at: 101,
        })
        .await
        .unwrap();
    // 同一 dedup_key 在不同群目标下必须独立保留，不能互相覆盖/吞掉。
    assert_eq!(id_g1, "n_g1");
    assert_eq!(id_g2, "n_g2");

    let (items_g1, total_g1) = store
        .list_pending_notifications("main", t1, 10)
        .await
        .unwrap();
    assert_eq!(total_g1, 1);
    assert_eq!(items_g1[0].id, "n_g1");

    // 仅标记 G1 的 ID，G2 不受影响。
    let marked = store
        .mark_pending_notifications_drained("main", t1, &[id_g1], 200)
        .await
        .unwrap();
    assert_eq!(marked, 1);
    assert_eq!(
        store
            .list_pending_notifications("main", t1, 10)
            .await
            .unwrap()
            .1,
        0
    );
    assert_eq!(
        store
            .list_pending_notifications("main", t2, 10)
            .await
            .unwrap()
            .1,
        1
    );

    // 非本机回环禁止明文 http:// GitHub API/OAuth 基地址
    assert!(
        bot_core::validate_https_or_loopback_url("github.api_base_url", "https://api.github.com")
            .is_ok()
    );
    assert!(
        bot_core::validate_https_or_loopback_url("github.api_base_url", "http://127.0.0.1:9999")
            .is_ok()
    );
    assert!(
        bot_core::validate_https_or_loopback_url("github.api_base_url", "http://localhost:9999")
            .is_ok()
    );
    assert!(
        bot_core::validate_https_or_loopback_url("github.api_base_url", "http://[::1]:9999")
            .is_ok()
    );
    assert!(
        bot_core::validate_https_or_loopback_url("github.api_base_url", "http://api.github.com")
            .is_err()
    );
    assert!(
        bot_core::validate_https_or_loopback_url(
            "github.oauth_base_url",
            "http://127.0.0.1@evil.com"
        )
        .is_err()
    );
    assert!(
        bot_core::validate_https_or_loopback_url(
            "github.oauth_base_url",
            "http://localhost.evil.com"
        )
        .is_err()
    );
}
