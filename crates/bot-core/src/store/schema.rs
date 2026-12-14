//! SQLite WAL 模式初始化与版本化 Schema 迁移。

use rusqlite::Connection;

use crate::error::CoreError;

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS event_dedup (
    bot_id      TEXT    NOT NULL,
    event_id    TEXT    NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_event_dedup_received_at
    ON event_dedup (received_at);

CREATE TABLE IF NOT EXISTS msg_seq_counters (
    bot_id     TEXT    NOT NULL,
    msg_id     TEXT    NOT NULL,
    next_seq   INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, msg_id)
);
CREATE INDEX IF NOT EXISTS idx_msg_seq_expires_at
    ON msg_seq_counters (expires_at);

CREATE TABLE IF NOT EXISTS proactive_quota_ledger (
    bot_id     TEXT    NOT NULL,
    target_key TEXT    NOT NULL,
    period_key TEXT    NOT NULL,
    used_count INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, target_key, period_key)
);

CREATE TABLE IF NOT EXISTS pending_notifications (
    id          TEXT    NOT NULL PRIMARY KEY,
    bot_id      TEXT    NOT NULL,
    target_json TEXT    NOT NULL,
    plugin_id   TEXT    NOT NULL,
    priority    TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    body_json   TEXT    NOT NULL,
    dedup_key   TEXT,
    created_at  INTEGER NOT NULL,
    drained_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pending_notifications_lookup
    ON pending_notifications (bot_id, target_json, drained_at, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_notifications_dedup
    ON pending_notifications (bot_id, plugin_id, dedup_key)
    WHERE dedup_key IS NOT NULL AND drained_at IS NULL;

CREATE TABLE IF NOT EXISTS media_objects (
    media_id     TEXT    NOT NULL PRIMARY KEY,
    plugin_id    TEXT    NOT NULL,
    sha256       TEXT    NOT NULL,
    filename     TEXT    NOT NULL,
    content_type TEXT    NOT NULL,
    file_type    INTEGER NOT NULL,
    size_bytes   INTEGER NOT NULL,
    local_path   TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_media_objects_plugin_sha
    ON media_objects (plugin_id, sha256);
CREATE INDEX IF NOT EXISTS idx_media_objects_expires_at
    ON media_objects (expires_at);

CREATE TABLE IF NOT EXISTS media_file_info_cache (
    bot_id     TEXT    NOT NULL,
    target_key TEXT    NOT NULL,
    sha256     TEXT    NOT NULL,
    file_type  INTEGER NOT NULL,
    file_info  TEXT    NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, target_key, sha256, file_type)
);
CREATE INDEX IF NOT EXISTS idx_media_file_info_expires_at
    ON media_file_info_cache (expires_at);

CREATE TABLE IF NOT EXISTS plugin_kv (
    plugin_id  TEXT    NOT NULL,
    key        TEXT    NOT NULL,
    value_json TEXT    NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (plugin_id, key)
);
CREATE INDEX IF NOT EXISTS idx_plugin_kv_expires_at
    ON plugin_kv (expires_at);

CREATE TABLE IF NOT EXISTS rbac_bindings (
    bot_id     TEXT    NOT NULL,
    openid     TEXT    NOT NULL,
    role       TEXT    NOT NULL,
    granted_by TEXT    NOT NULL,
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, openid, role)
);

CREATE TABLE IF NOT EXISTS github_accounts (
    github_id         INTEGER NOT NULL PRIMARY KEY,
    github_login      TEXT    NOT NULL,
    avatar_url        TEXT,
    scopes            TEXT    NOT NULL,
    access_token_enc  TEXT    NOT NULL,
    refresh_token_enc TEXT,
    expires_at        INTEGER,
    updated_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS github_qq_links (
    bot_id      TEXT    NOT NULL,
    user_openid TEXT    NOT NULL,
    github_id   INTEGER NOT NULL,
    linked_at   INTEGER NOT NULL,
    PRIMARY KEY (bot_id, user_openid),
    FOREIGN KEY (github_id) REFERENCES github_accounts (github_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_github_qq_links_github_id
    ON github_qq_links (github_id);

CREATE TABLE IF NOT EXISTS github_oauth_states (
    state       TEXT    NOT NULL PRIMARY KEY,
    bot_id      TEXT    NOT NULL,
    user_openid TEXT    NOT NULL,
    scope_id    TEXT    NOT NULL,
    is_group    INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_github_oauth_states_expires
    ON github_oauth_states (expires_at);

CREATE TABLE IF NOT EXISTS github_short_codes (
    code_hash       TEXT    NOT NULL PRIMARY KEY,
    github_id       INTEGER NOT NULL,
    bot_id          TEXT    NOT NULL,
    target_scope_id TEXT    NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 5,
    expires_at      INTEGER NOT NULL,
    consumed_at     INTEGER,
    FOREIGN KEY (github_id) REFERENCES github_accounts (github_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_github_short_codes_active
    ON github_short_codes (bot_id, consumed_at, expires_at);

CREATE TABLE IF NOT EXISTS github_action_confirmations (
    token_hash   TEXT    NOT NULL PRIMARY KEY,
    bot_id       TEXT    NOT NULL,
    actor_openid TEXT    NOT NULL,
    plugin_id    TEXT    NOT NULL,
    action_json  TEXT    NOT NULL,
    summary      TEXT    NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_github_confirmations_expires
    ON github_action_confirmations (expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    actor_kind  TEXT    NOT NULL,
    actor_id    TEXT    NOT NULL,
    bot_id      TEXT,
    action      TEXT    NOT NULL,
    target      TEXT    NOT NULL,
    result      TEXT    NOT NULL,
    detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts
    ON audit_logs (ts DESC);
"#;

const MIGRATION_V2_DEDUP: &str = r#"
DROP INDEX IF EXISTS idx_pending_notifications_dedup;
CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_notifications_dedup
    ON pending_notifications (bot_id, target_json, plugin_id, dedup_key)
    WHERE dedup_key IS NOT NULL AND drained_at IS NULL;
"#;

const MIGRATION_V3_GITHUB_VERIFY: &str = r#"
CREATE TABLE IF NOT EXISTS github_verify_repos (
    repo       TEXT NOT NULL PRIMARY KEY,
    source     TEXT NOT NULL,
    added_by   TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS github_verify_states (
    state             TEXT    NOT NULL PRIMARY KEY,
    bot_id            TEXT    NOT NULL,
    qq_openid         TEXT    NOT NULL,
    scope_id          TEXT,
    is_group          INTEGER NOT NULL,
    target_repos_json TEXT    NOT NULL,
    expires_at        TEXT    NOT NULL,
    consumed_at       TEXT
);
CREATE INDEX IF NOT EXISTS idx_github_verify_states_expires
    ON github_verify_states (expires_at);

CREATE TABLE IF NOT EXISTS github_verify_codes (
    code_hash       TEXT    NOT NULL PRIMARY KEY,
    bot_id          TEXT    NOT NULL,
    target_scope_id TEXT    NOT NULL,
    record_json     TEXT    NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 5,
    expires_at      TEXT    NOT NULL,
    consumed_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_github_verify_codes_active
    ON github_verify_codes (bot_id, target_scope_id, consumed_at, expires_at);

CREATE TABLE IF NOT EXISTS github_verify_records (
    bot_id             TEXT    NOT NULL,
    qq_openid          TEXT    NOT NULL,
    github_id          INTEGER NOT NULL,
    github_login       TEXT    NOT NULL,
    avatar_url         TEXT,
    public_repos       INTEGER NOT NULL,
    recent_days        INTEGER NOT NULL,
    recent_pr_count    INTEGER NOT NULL,
    recent_issue_count INTEGER NOT NULL,
    path_a_passed      INTEGER NOT NULL,
    path_b_passed      INTEGER NOT NULL,
    passed             INTEGER NOT NULL,
    pass_reason        TEXT    NOT NULL,
    checked_repos_json TEXT    NOT NULL,
    matched_repos_json TEXT    NOT NULL,
    verified_at        TEXT    NOT NULL,
    PRIMARY KEY (bot_id, qq_openid)
);
CREATE INDEX IF NOT EXISTS idx_github_verify_records_verified_at
    ON github_verify_records (verified_at DESC);
"#;

const MIGRATION_V4_OAUTH_UI_TICKETS: &str = r#"
CREATE TABLE IF NOT EXISTS oauth_ui_tickets (
    ticket_hash  TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    consumed_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_oauth_ui_tickets_expires
    ON oauth_ui_tickets (expires_at);
"#;

const MIGRATION_V5_HOST_METRICS: &str = r#"
CREATE TABLE IF NOT EXISTS host_metrics (
    bot_id     TEXT    NOT NULL,
    metric_key TEXT    NOT NULL,
    value      INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT    NOT NULL,
    PRIMARY KEY (bot_id, metric_key)
);

CREATE TABLE IF NOT EXISTS bot_install_targets (
    bot_id        TEXT    NOT NULL,
    target_kind   TEXT    NOT NULL,
    target_id     TEXT    NOT NULL,
    active        INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL,
    PRIMARY KEY (bot_id, target_kind, target_id)
);
CREATE INDEX IF NOT EXISTS idx_bot_install_targets_active
    ON bot_install_targets (bot_id, active, target_kind);
"#;

const MIGRATION_V6_ACCESS_AND_CMD_STATS: &str = r#"
CREATE TABLE IF NOT EXISTS access_policy_rules (
    bot_id     TEXT NOT NULL,
    scope_type TEXT NOT NULL,
    scope_id   TEXT NOT NULL,
    command    TEXT NOT NULL,
    mode       TEXT NOT NULL,
    reason     TEXT,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (bot_id, scope_type, scope_id, command)
);

CREATE TABLE IF NOT EXISTS command_daily_stats (
    bot_id     TEXT    NOT NULL,
    stat_date  TEXT    NOT NULL,
    command    TEXT    NOT NULL,
    calls      INTEGER NOT NULL DEFAULT 0,
    errors     INTEGER NOT NULL DEFAULT 0,
    warnings   INTEGER NOT NULL DEFAULT 0,
    skipped    INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT    NOT NULL,
    PRIMARY KEY (bot_id, stat_date, command)
);
CREATE INDEX IF NOT EXISTS idx_cmd_daily_stats_date
    ON command_daily_stats (bot_id, stat_date);
"#;

const MIGRATION_V7_RATE_LIMIT_AND_BANS: &str = r#"
CREATE TABLE IF NOT EXISTS ban_records (
    bot_id     TEXT NOT NULL,
    scope_type TEXT NOT NULL,
    scope_id   TEXT NOT NULL,
    mode       TEXT NOT NULL DEFAULT 'ignore',
    reason     TEXT NOT NULL DEFAULT '',
    banned_by  TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (bot_id, scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS command_rate_limits (
    bot_id            TEXT    NOT NULL,
    command           TEXT    NOT NULL,
    user_limit        INTEGER NOT NULL,
    user_window_secs  INTEGER NOT NULL,
    group_limit       INTEGER NOT NULL,
    group_window_secs INTEGER NOT NULL,
    mode              TEXT    NOT NULL DEFAULT 'deny',
    updated_by        TEXT    NOT NULL DEFAULT '',
    updated_at        TEXT    NOT NULL,
    PRIMARY KEY (bot_id, command)
);
"#;

const MIGRATION_V8_ERROR_INCIDENTS: &str = r#"
CREATE TABLE IF NOT EXISTS error_incidents (
    incident_id        TEXT    PRIMARY KEY,
    bot_id             TEXT    NOT NULL,
    command            TEXT    NOT NULL,
    plugin_id          TEXT    NOT NULL,
    actor_openid       TEXT    NOT NULL,
    actor_level        TEXT    NOT NULL,
    source_target_json TEXT    NOT NULL,
    source_msg_id      TEXT,
    error_code         TEXT    NOT NULL,
    error_summary      TEXT    NOT NULL,
    error_detail       TEXT    NOT NULL,
    consent_status     TEXT    NOT NULL,
    resolution_status  TEXT    NOT NULL,
    handled_by         TEXT,
    resolution_note    TEXT,
    notified_user      INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    resolved_at        INTEGER
);
CREATE INDEX IF NOT EXISTS idx_error_incidents_bot_status
    ON error_incidents (bot_id, consent_status, resolution_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_error_incidents_actor
    ON error_incidents (bot_id, actor_openid, created_at DESC);
"#;

const MIGRATION_V9_SEND_IDEMPOTENCY: &str = r#"
CREATE TABLE IF NOT EXISTS send_idempotency (
    bot_id          TEXT    NOT NULL,
    plugin_id       TEXT    NOT NULL,
    target_key      TEXT    NOT NULL,
    idempotency_key TEXT    NOT NULL,
    status          TEXT    NOT NULL,
    message_id      TEXT,
    timestamp       TEXT,
    rendered_mode   TEXT    NOT NULL DEFAULT 'plain_text',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (bot_id, plugin_id, target_key, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_send_idempotency_updated
    ON send_idempotency (updated_at);
"#;

const MIGRATION_V10_GROUP_JOIN_GATE: &str = r#"
CREATE TABLE IF NOT EXISTS group_join_verifications (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    bot_id              TEXT    NOT NULL,
    group_openid        TEXT    NOT NULL,
    member_openid       TEXT    NOT NULL,
    verify_state        TEXT    NOT NULL UNIQUE,
    join_event_id       TEXT,
    status              TEXT    NOT NULL DEFAULT 'pending',
    muted_until_rfc3339 TEXT    NOT NULL,
    deadline_unix       INTEGER NOT NULL,
    next_check_unix     INTEGER NOT NULL,
    check_attempts      INTEGER NOT NULL DEFAULT 0,
    github_login        TEXT,
    last_error          TEXT,
    created_at_unix     INTEGER NOT NULL,
    updated_at_unix     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_group_join_verif_pending_due
    ON group_join_verifications (status, next_check_unix);
CREATE INDEX IF NOT EXISTS idx_group_join_verif_member
    ON group_join_verifications (bot_id, member_openid, status);
CREATE INDEX IF NOT EXISTS idx_group_join_verif_group_member
    ON group_join_verifications (bot_id, group_openid, member_openid, status);

CREATE TABLE IF NOT EXISTS group_join_gate_groups (
    bot_id       TEXT    NOT NULL,
    group_openid TEXT    NOT NULL,
    enabled      INTEGER NOT NULL,
    updated_by   TEXT    NOT NULL DEFAULT '',
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (bot_id, group_openid)
);
"#;

/// 配置写连接 PRAGMA 并按版本号顺序执行 DDL 迁移。
pub(crate) fn configure_and_migrate_writer(conn: &mut Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|err| CoreError::Store(format!("failed to configure writer PRAGMAs: {err}")))?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version    INTEGER NOT NULL PRIMARY KEY,
             applied_at INTEGER NOT NULL
         );",
    )
    .map_err(|err| CoreError::Store(format!("failed to create schema_migrations: {err}")))?;

    let applied_v1: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 1",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v1.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v1 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V1)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v1: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v1: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v1: {err}")))?;
    }

    let applied_v2: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 2",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v2.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v2 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V2_DEDUP).map_err(|err| {
            CoreError::Store(format!("failed to apply migration v2 index: {err}"))
        })?;

        let has_github_id: bool = {
            let mut stmt = tx
                .prepare("PRAGMA table_info(github_action_confirmations)")
                .map_err(|err| {
                    CoreError::Store(format!("failed to inspect confirmations table: {err}"))
                })?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|err| CoreError::Store(format!("failed to read table_info: {err}")))?;
            let mut found = false;
            for col in names {
                if col.map_err(|e| CoreError::Store(e.to_string()))? == "github_id" {
                    found = true;
                }
            }
            found
        };
        if !has_github_id {
            tx.execute(
                "ALTER TABLE github_action_confirmations ADD COLUMN github_id INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|err| {
                CoreError::Store(format!("failed to add github_id column in migration v2: {err}"))
            })?;
        }

        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v2: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v2: {err}")))?;
    }

    let applied_v3: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 3",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v3.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v3 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V3_GITHUB_VERIFY)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v3: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (3, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v3: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v3: {err}")))?;
    }

    let applied_v4: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 4",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v4.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v4 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V4_OAUTH_UI_TICKETS)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v4: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (4, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v4: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v4: {err}")))?;
    }

    let applied_v5: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 5",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v5.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v5 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V5_HOST_METRICS)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v5: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (5, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v5: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v5: {err}")))?;
    }

    let applied_v6: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 6",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v6.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v6 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V6_ACCESS_AND_CMD_STATS)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v6: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (6, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v6: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v6: {err}")))?;
    }

    let applied_v7: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 7",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v7.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v7 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V7_RATE_LIMIT_AND_BANS)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v7: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (7, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v7: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v7: {err}")))?;
    }

    let applied_v8: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 8",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v8.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v8 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V8_ERROR_INCIDENTS)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v8: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (8, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v8: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v8: {err}")))?;
    }

    let applied_v9: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 9",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v9.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v9 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V9_SEND_IDEMPOTENCY)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v9: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (9, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v9: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v9: {err}")))?;
    }

    let applied_v10: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 10",
            [],
            |row| row.get(0),
        )
        .ok();

    if applied_v10.is_none() {
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Store(format!("failed to start migration v10 tx: {err}")))?;
        tx.execute_batch(MIGRATION_V10_GROUP_JOIN_GATE)
            .map_err(|err| CoreError::Store(format!("failed to apply migration v10: {err}")))?;
        let now = chrono::Utc::now().timestamp();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (10, ?1)",
            [now],
        )
        .map_err(|err| CoreError::Store(format!("failed to record migration v10: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Store(format!("failed to commit migration v10: {err}")))?;
    }

    Ok(())
}

/// 配置只读连接 PRAGMA，强制内核层 `query_only = ON` 防止读池误写。
pub(crate) fn configure_reader(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|err| CoreError::Store(format!("failed to configure reader PRAGMAs: {err}")))
}
