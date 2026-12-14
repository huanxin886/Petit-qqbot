//! SQLite V8 报错工单存储与 `ErrorCollector` 端到端测试。

#![forbid(unsafe_code)]

use std::path::PathBuf;

use bot_core::{
    CollectErrorInput, ConsentUpdateOutcome, ErrorCollector, ErrorConsentStatus, ErrorIncident,
    ErrorIncidentCounts, ErrorIncidentFilter, ErrorResolutionStatus, HostStore,
    MAX_ERROR_DETAIL_CHARS, MAX_ERROR_INCIDENT_LIMIT, MAX_ERROR_SUMMARY_CHARS, random_hex,
    redact_diagnostic_text,
};
use bot_rpc_schema::PermissionLevel;
use chrono::{FixedOffset, Utc};
use qq_official_types::MessageTarget;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "hx_v8_err_{prefix}_{}",
            random_hex(6).expect("rand")
        ));
        std::fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_input(actor_openid: &str, actor_level: PermissionLevel) -> CollectErrorInput {
    CollectErrorInput {
        bot_id: "main".to_owned(),
        command: "/mys".to_owned(),
        plugin_id: "mys-plugin".to_owned(),
        actor_openid: actor_openid.to_owned(),
        actor_level,
        source_target: Some(MessageTarget::group("G_100")),
        source_msg_id: Some("msg_999".to_owned()),
        error_code: "UPSTREAM_AUTH_FAIL".to_owned(),
        error_summary: "请求失败 stoken_v2=v2_secret_sum 触发异常".to_owned(),
        error_detail: "Cookie: stoken_v2=v2_abc; ltoken_v2=v2_def\n{\"access_token\":\"gho_xyz\"}"
            .to_owned(),
    }
}

fn assert_valid_incident_id_format(id: &str) {
    let parts: Vec<&str> = id.split('-').collect();
    assert_eq!(parts.len(), 3, "unexpected incident_id format: {id}");
    assert_eq!(parts[0], "ERR");
    assert_eq!(parts[1].len(), 6);
    assert!(parts[1].bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(parts[2].len(), 4);
    assert!(
        parts[2]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)),
        "expected uppercase hex suffix, got: {id}"
    );
    let bj = FixedOffset::east_opt(8 * 3600).unwrap();
    let expected_date = Utc::now().with_timezone(&bj).format("%y%m%d").to_string();
    assert_eq!(parts[1], expected_date);
}

#[tokio::test]
async fn migration_v8_is_idempotent_and_creates_table_and_indexes() {
    let dir = TempDir::new("mig_v8");
    let db_path = dir.0.join("host.db");

    // 连续两次打开同一数据库，验证 V8 迁移严格幂等
    let store1 = HostStore::open(&db_path).expect("first open");
    drop(store1);
    let store2 = HostStore::open(&db_path).expect("second open");

    let collector = ErrorCollector::new(store2.clone());
    let created = collector
        .collect(sample_input("U_MIG", PermissionLevel::Admin))
        .await
        .expect("collect after idempotent open");
    assert_eq!(
        collector.get(&created.incident_id).await.unwrap(),
        Some(created)
    );

    // 直接使用只读 rusqlite 核验 schema_migrations=8 及两条索引存在
    let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
    let v8: i64 = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 8",
            [],
            |r| r.get(0),
        )
        .expect("v8 migration row");
    assert_eq!(v8, 8);

    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'index' AND tbl_name = 'error_incidents'",
        )
        .unwrap();
    let idx_names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(
        idx_names
            .iter()
            .any(|n| n == "idx_error_incidents_bot_status")
    );
    assert!(idx_names.iter().any(|n| n == "idx_error_incidents_actor"));
}

#[tokio::test]
async fn migration_v9_upgrades_existing_v8_database_with_send_idempotency() {
    let dir = TempDir::new("mig_v8_to_v9");
    let db_path = dir.0.join("host.db");

    // 模拟既有旧 V8 数据库：仅包含 schema_migrations 1..=8 与 error_incidents，不含 send_idempotency
    let store_init = HostStore::open(&db_path).expect("init open");
    drop(store_init);
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
        conn.execute_batch(
            "DROP TABLE IF EXISTS send_idempotency;
             DELETE FROM schema_migrations WHERE version >= 9;",
        )
        .expect("simulate legacy v8 db");
        let max_v: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(max_v, 8);
    }

    // 重新打开应自动执行 V9 迁移并创建 send_idempotency 表
    let upgraded = HostStore::open(&db_path).expect("upgrade v8->v9");
    let res = upgraded
        .reserve_send_idempotency(
            "main",
            "__host__",
            "c2c:U1",
            "err-resolved:E1",
            1_700_000_000,
        )
        .await
        .expect("reserve_send_idempotency after v9 upgrade");
    assert_eq!(res, bot_core::SendIdempotencyReserve::Acquired);

    let conn = rusqlite::Connection::open(&db_path).expect("verify v9");
    let v9: i64 = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 9",
            [],
            |r| r.get(0),
        )
        .expect("v9 row recorded");
    assert_eq!(v9, 9);
}

#[test]
fn redact_diagnostic_text_covers_all_formats_and_unicode_truncation() {
    // 1. 米游社 Cookie / URL query key=val 格式
    let mys_cookie = "stoken=s1; stoken_v2=v2_aaa+bbb==; ltoken=l1; ltoken_v2=v2_ccc; \
                      cookie_token=ct1; cookie_token_v2=v2_ddd; ltmid_v2=123_hy; \
                      account_mid_v2=456_hy; ltuid_v2=998877";
    let redacted_mys = redact_diagnostic_text(mys_cookie, 1000);
    for secret in [
        "s1", "v2_aaa", "l1", "v2_ccc", "ct1", "v2_ddd", "123_hy", "456_hy",
    ] {
        assert!(
            !redacted_mys.contains(secret),
            "secret `{secret}` leaked in: {redacted_mys}"
        );
    }
    assert!(redacted_mys.contains("ltuid_v2=998877"));
    assert!(redacted_mys.contains("stoken_v2=[REDACTED]"));
    assert!(redacted_mys.contains("account_mid_v2=[REDACTED]"));

    // 2. 整行 HTTP Header（Cookie / Set-Cookie / Authorization）
    let http_log = "POST /v1/check\n\
                    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n\
                    Cookie: stoken_v2=abc; ltuid=100; extra=secret_val\n\
                    > Set-Cookie: sid=topsecret; HttpOnly\n\
                    X-Trace-Id: trace-7788";
    let redacted_http = redact_diagnostic_text(http_log, 1000);
    assert!(redacted_http.contains("Authorization: [REDACTED]"));
    assert!(redacted_http.contains("Cookie: [REDACTED]"));
    assert!(redacted_http.contains("> Set-Cookie: [REDACTED]"));
    assert!(redacted_http.contains("X-Trace-Id: trace-7788"));
    assert!(!redacted_http.contains("eyJhbGciOi"));
    assert!(!redacted_http.contains("secret_val"));
    assert!(!redacted_http.contains("topsecret"));

    // 3. JSON 与嵌套转义 JSON + 单引号 + Rust Debug Some(...)
    let json_log = r#"{"access_token":"gho_999","secret":"my\"sec","password": "p@ssword","token":"tok_1","nested":"{\"cookie\":\"a=1; b=2\",\"stoken_v2\":\"v2_in_nested\"}","error_code":"TOKEN_EXPIRED","ok":true}"#;
    let redacted_json = redact_diagnostic_text(json_log, 1000);
    for secret in [
        "gho_999",
        "my\\\"sec",
        "p@ssword",
        "tok_1",
        "v2_in_nested",
        "a=1; b=2",
    ] {
        assert!(
            !redacted_json.contains(secret),
            "json secret `{secret}` leaked in: {redacted_json}"
        );
    }
    assert!(redacted_json.contains("\"error_code\":\"TOKEN_EXPIRED\""));
    assert!(redacted_json.contains("\"ok\":true"));

    // 4. key: val、行内 Bearer、URL query 与中文标点边界
    let mixed = "请求 https://api.test/cb?access_token=ghp_abc123&page=2 失败，\
                 header Bearer eyJ_inline_jwt，password: MyPwd!123, \
                 Config { app_secret: Some(\"super_secret\") }";
    let redacted_mixed = redact_diagnostic_text(mixed, 1000);
    for secret in ["ghp_abc123", "eyJ_inline_jwt", "MyPwd!123", "super_secret"] {
        assert!(
            !redacted_mixed.contains(secret),
            "mixed secret `{secret}` leaked in: {redacted_mixed}"
        );
    }
    assert!(redacted_mixed.contains("page=2"));
    assert!(redacted_mixed.contains("Bearer [REDACTED]"));
    assert!(redacted_mixed.contains("Some(\"[REDACTED]\")"));

    // 5. 普通无值自然语言不被误伤，且二次脱敏保持幂等
    let normal = "invalid token format in request; missing cookie header";
    assert_eq!(redact_diagnostic_text(normal, 200), normal);
    assert_eq!(
        redact_diagnostic_text(&redacted_mixed, 1000),
        redacted_mixed
    );

    // 6. Unicode 多字节中文与 Emoji 安全截断
    let unicode_raw = "故障🔥🚀：stoken=secret_123456 触发了超长中文异常描述文本";
    assert_eq!(redact_diagnostic_text(unicode_raw, 0), "");
    assert_eq!(redact_diagnostic_text(unicode_raw, 1), "故");
    let trunc_5 = redact_diagnostic_text(unicode_raw, 5);
    assert_eq!(trunc_5.chars().count(), 5);
    assert!(trunc_5.ends_with('…'));
    let trunc_20 = redact_diagnostic_text(unicode_raw, 20);
    assert_eq!(trunc_20.chars().count(), 20);
    assert!(!trunc_20.contains("secret_123456"));
}

#[tokio::test]
async fn collect_consent_ownership_and_decline_clears_detail() {
    let dir = TempDir::new("consent");
    let store = HostStore::open(dir.0.join("host.db")).expect("open");
    let collector = ErrorCollector::new(store);

    // 普通用户 -> Pending；受信任用户 -> Pending
    let user_inc = collector
        .collect(sample_input("U_NORMAL", PermissionLevel::User))
        .await
        .expect("collect user");
    assert_valid_incident_id_format(&user_inc.incident_id);
    assert_eq!(user_inc.consent_status, ErrorConsentStatus::Pending);
    assert_eq!(user_inc.resolution_status, ErrorResolutionStatus::Open);
    assert_eq!(user_inc.actor_level, "user");
    assert_eq!(
        user_inc.source_target(),
        Some(MessageTarget::group("G_100"))
    );
    assert!(!user_inc.error_summary.contains("v2_secret_sum"));
    assert!(!user_inc.error_detail.contains("v2_abc"));
    assert!(!user_inc.error_detail.contains("gho_xyz"));

    let trusted_inc = collector
        .collect(sample_input("U_TRUSTED", PermissionLevel::Trusted))
        .await
        .expect("collect trusted");
    assert_eq!(trusted_inc.consent_status, ErrorConsentStatus::Pending);

    // 管理员与超管 -> 自动 Reported
    let admin_inc = collector
        .collect(sample_input("U_ADMIN", PermissionLevel::Admin))
        .await
        .expect("collect admin");
    assert_eq!(admin_inc.consent_status, ErrorConsentStatus::Reported);

    let super_inc = collector
        .collect(sample_input("U_SUPER", PermissionLevel::SuperAdmin))
        .await
        .expect("collect super");
    assert_eq!(super_inc.consent_status, ErrorConsentStatus::Reported);

    // 长度强制截断：summary <= 240, detail <= 2000
    let mut long_input = sample_input("U_LONG", PermissionLevel::User);
    long_input.error_summary = "中".repeat(500);
    long_input.error_detail = "错".repeat(3500);
    let long_inc = collector.collect(long_input).await.expect("collect long");
    assert_eq!(
        long_inc.error_summary.chars().count(),
        MAX_ERROR_SUMMARY_CHARS
    );
    assert_eq!(
        long_inc.error_detail.chars().count(),
        MAX_ERROR_DETAIL_CHARS
    );

    // 他人或空 openid 无权点同意或拒绝
    assert_eq!(
        collector
            .approve_consent(&user_inc.incident_id, "U_INTRUDER")
            .await
            .unwrap(),
        ConsentUpdateOutcome::NotOwner
    );
    assert_eq!(
        collector
            .decline_consent(&user_inc.incident_id, "U_INTRUDER")
            .await
            .unwrap(),
        ConsentUpdateOutcome::NotOwner
    );
    assert_eq!(
        collector
            .approve_consent(&user_inc.incident_id, "")
            .await
            .unwrap(),
        ConsentUpdateOutcome::NotOwner
    );
    assert_eq!(
        collector
            .approve_consent("ERR-999999-0000", "U_NORMAL")
            .await
            .unwrap(),
        ConsentUpdateOutcome::NotFound
    );

    // 确认状态未被越权修改
    let unchanged = collector.get(&user_inc.incident_id).await.unwrap().unwrap();
    assert_eq!(unchanged.consent_status, ErrorConsentStatus::Pending);
    assert!(!unchanged.error_detail.is_empty());

    // 原触发者同意 -> Reported 且保留脱敏后的 error_detail；二次操作返回 AlreadyDecided
    let approved = collector
        .approve_consent(&user_inc.incident_id, "U_NORMAL")
        .await
        .unwrap();
    match approved {
        ConsentUpdateOutcome::Updated(inc) => {
            assert_eq!(inc.consent_status, ErrorConsentStatus::Reported);
            assert!(!inc.error_detail.is_empty());
        }
        other => panic!("expected Updated, got {other:?}"),
    }
    assert_eq!(
        collector
            .decline_consent(&user_inc.incident_id, "U_NORMAL")
            .await
            .unwrap(),
        ConsentUpdateOutcome::AlreadyDecided(ErrorConsentStatus::Reported)
    );

    // 原触发者拒绝 -> Declined 且彻底清空 error_detail
    let declined = collector
        .decline_consent(&trusted_inc.incident_id, "U_TRUSTED")
        .await
        .unwrap();
    match declined {
        ConsentUpdateOutcome::Updated(inc) => {
            assert_eq!(inc.consent_status, ErrorConsentStatus::Declined);
            assert_eq!(inc.error_detail, "");
        }
        other => panic!("expected Updated, got {other:?}"),
    }
    let persisted_declined = collector
        .get(&trusted_inc.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        persisted_declined.consent_status,
        ErrorConsentStatus::Declined
    );
    assert_eq!(persisted_declined.error_detail, "");
    assert_eq!(
        collector
            .approve_consent(&trusted_inc.incident_id, "U_TRUSTED")
            .await
            .unwrap(),
        ConsentUpdateOutcome::AlreadyDecided(ErrorConsentStatus::Declined)
    );
}

#[tokio::test]
async fn resolve_notify_once_counts_and_list_limits() {
    let dir = TempDir::new("resolve_notify");
    let store = HostStore::open(dir.0.join("host.db")).expect("open");
    let collector = ErrorCollector::new(store);

    let inc_open = collector
        .collect(sample_input("U_A1", PermissionLevel::Admin))
        .await
        .unwrap();
    let inc_resolved = collector
        .collect(sample_input("U_A2", PermissionLevel::Admin))
        .await
        .unwrap();
    let inc_ignored = collector
        .collect(sample_input("U_A3", PermissionLevel::Admin))
        .await
        .unwrap();
    let inc_pending = collector
        .collect(sample_input("U_U1", PermissionLevel::User))
        .await
        .unwrap();
    let inc_declined = collector
        .collect(sample_input("U_U2", PermissionLevel::User))
        .await
        .unwrap();
    let _ = collector
        .decline_consent(&inc_declined.incident_id, "U_U2")
        .await
        .unwrap();

    // 处置备注同步脱敏且写入 resolved_at
    let res = collector
        .resolve(
            &inc_resolved.incident_id,
            ErrorResolutionStatus::Resolved,
            "ADMIN_1",
            Some("已修复，清理了 token=secret_note_val 缓存"),
        )
        .await
        .unwrap()
        .expect("resolved incident");
    assert_eq!(res.resolution_status, ErrorResolutionStatus::Resolved);
    assert_eq!(res.handled_by.as_deref(), Some("ADMIN_1"));
    assert!(res.resolved_at.is_some());
    assert!(
        !res.resolution_note
            .as_deref()
            .unwrap()
            .contains("secret_note_val")
    );

    let ign = collector
        .resolve(
            &inc_ignored.incident_id,
            ErrorResolutionStatus::Ignored,
            "ADMIN_2",
            None,
        )
        .await
        .unwrap()
        .expect("ignored incident");
    assert_eq!(ign.resolution_status, ErrorResolutionStatus::Ignored);
    assert!(ign.resolved_at.is_some());

    // 核验 5 项状态计数
    assert_eq!(
        collector.counts("main").await.unwrap(),
        ErrorIncidentCounts {
            open_reported: 1,
            resolved: 1,
            ignored: 1,
            pending_consent: 1,
            declined: 1,
        }
    );

    // 并发多次标记通知，必须恰好只有 1 次成功返回 true
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = collector.clone();
        let id = inc_resolved.incident_id.clone();
        handles.push(tokio::spawn(
            async move { c.mark_notified(&id).await.unwrap() },
        ));
    }
    let mut winners = 0usize;
    for h in handles {
        if h.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    assert!(
        !collector
            .mark_notified(&inc_resolved.incident_id)
            .await
            .unwrap()
    );
    assert!(
        collector
            .get(&inc_resolved.incident_id)
            .await
            .unwrap()
            .unwrap()
            .notified_user
    );

    // 重开工单时 resolved_at 清空
    let reopened = collector
        .resolve(
            &inc_ignored.incident_id,
            ErrorResolutionStatus::Open,
            "ADMIN_1",
            Some("复现重开"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reopened.resolution_status, ErrorResolutionStatus::Open);
    assert!(reopened.resolved_at.is_none());

    // 列表过滤与上限钳位（55 条只返回 MAX=50，limit=0 回退 15）
    for i in 0..55 {
        let mut inp = sample_input(&format!("U_BULK_{i}"), PermissionLevel::Admin);
        inp.bot_id = "bulk_bot".to_owned();
        collector.collect(inp).await.unwrap();
    }
    let default_list = collector
        .list(&ErrorIncidentFilter {
            bot_id: "bulk_bot".to_owned(),
            consent_status: None,
            resolution_status: None,
            limit: 0,
        })
        .await
        .unwrap();
    assert_eq!(default_list.len(), 15);

    let clamped_list = collector
        .list(&ErrorIncidentFilter {
            bot_id: "bulk_bot".to_owned(),
            consent_status: Some(ErrorConsentStatus::Reported),
            resolution_status: Some(ErrorResolutionStatus::Open),
            limit: 200,
        })
        .await
        .unwrap();
    assert_eq!(clamped_list.len(), MAX_ERROR_INCIDENT_LIMIT);

    // 确认未改动无关工单
    assert_eq!(
        collector
            .get(&inc_open.incident_id)
            .await
            .unwrap()
            .unwrap()
            .resolution_status,
        ErrorResolutionStatus::Open
    );
    assert_eq!(
        collector
            .get(&inc_pending.incident_id)
            .await
            .unwrap()
            .unwrap()
            .consent_status,
        ErrorConsentStatus::Pending
    );
}

#[tokio::test]
async fn prune_preserves_active_reported_open_and_recent_incidents() {
    let dir = TempDir::new("prune");
    let store = HostStore::open(dir.0.join("host.db")).expect("open");
    let collector = ErrorCollector::new(store.clone());

    let cutoff = 1_700_000_000_i64;
    let old_ts = cutoff - 86_400;
    let new_ts = cutoff + 60;

    let make_row = |id: &str,
                    consent: ErrorConsentStatus,
                    resolution: ErrorResolutionStatus,
                    created_at: i64| ErrorIncident {
        incident_id: id.to_owned(),
        bot_id: "main".to_owned(),
        command: "/test".to_owned(),
        plugin_id: "p1".to_owned(),
        actor_openid: "U_1".to_owned(),
        actor_level: "user".to_owned(),
        source_target_json: String::new(),
        source_msg_id: None,
        error_code: "ERR".to_owned(),
        error_summary: "summary".to_owned(),
        error_detail: "detail".to_owned(),
        consent_status: consent,
        resolution_status: resolution,
        handled_by: None,
        resolution_note: None,
        notified_user: false,
        notify_unconfirmed: false,
        created_at,
        updated_at: created_at,
        resolved_at: None,
    };

    let rows = [
        // 活跃未处理上报工单（虽早于 cutoff，严禁清理）
        make_row(
            "ERR-231101-AAAA",
            ErrorConsentStatus::Reported,
            ErrorResolutionStatus::Open,
            old_ts,
        ),
        // 应被清理的 4 类历史工单
        make_row(
            "ERR-231101-BBBB",
            ErrorConsentStatus::Reported,
            ErrorResolutionStatus::Resolved,
            old_ts,
        ),
        make_row(
            "ERR-231101-CCCC",
            ErrorConsentStatus::Reported,
            ErrorResolutionStatus::Ignored,
            old_ts,
        ),
        make_row(
            "ERR-231101-DDDD",
            ErrorConsentStatus::Pending,
            ErrorResolutionStatus::Open,
            old_ts,
        ),
        make_row(
            "ERR-231101-EEEE",
            ErrorConsentStatus::Declined,
            ErrorResolutionStatus::Open,
            old_ts,
        ),
        // 新于 cutoff 的待同意工单（必须保留）
        make_row(
            "ERR-231115-FFFF",
            ErrorConsentStatus::Pending,
            ErrorResolutionStatus::Open,
            new_ts,
        ),
    ];

    for row in &rows {
        store.insert_error_incident(row).await.expect("insert row");
    }

    let deleted = collector.prune(cutoff).await.expect("prune");
    assert_eq!(deleted, 4);

    assert!(collector.get("ERR-231101-AAAA").await.unwrap().is_some());
    assert!(collector.get("ERR-231115-FFFF").await.unwrap().is_some());
    for gone in [
        "ERR-231101-BBBB",
        "ERR-231101-CCCC",
        "ERR-231101-DDDD",
        "ERR-231101-EEEE",
    ] {
        assert!(
            collector.get(gone).await.unwrap().is_none(),
            "{gone} should be pruned"
        );
    }
}
