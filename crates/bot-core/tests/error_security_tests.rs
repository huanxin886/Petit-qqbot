//! V8 报错脱敏与收集器安全回归测试（覆盖 Codex 审计全部绕过样例与隐私/隔离边界）。

#![forbid(unsafe_code)]

use std::path::PathBuf;

use bot_core::{
    CollectErrorInput, ConsentUpdateOutcome, ErrorCollector, ErrorConsentStatus,
    ErrorResolutionStatus, HostStore, ReserveNotifyOutcome, random_hex, redact_diagnostic_text,
};
use bot_rpc_schema::PermissionLevel;
use qq_official_types::MessageTarget;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "hx_v8_sec_{prefix}_{}",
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

#[test]
fn redact_blocks_percent_encoded_quoted_bearer_arrays_multiword_and_deep_nesting() {
    let payload = concat!(
        "url=https://api.example/cb?%73token%3Dv2_pct_1&stoken_v2%3Dv2_pct_2&page=1\n",
        "auth=Bearer \"quoted_jwt_tok_123\" and Bearer 'sq_jwt_456'\n",
        "inline Cookie=sid=alpha123; ltoken_v2=beta456; extra=gamma789\n",
        "quoted Cookie=\"q_val=1\"; trailing_cookie=trail_sec_777\n",
        "midquote Cookie: a=\"1;2\"; b=mid_sec_888\n",
        "paren Cookie=a=foo)bar; b=paren_sec_999\n",
        "rbracket Cookie: a=foo]bar; b=rbracket_sec_111\n",
        "rbrace Cookie: a=foo}bar; b=rbrace_sec_222\n",
        "semi_rb Cookie=a=foo]; b=semi_rb_sec_333\n",
        "semi_rc Cookie=a=foo}; b=semi_rc_sec_444\n",
        "prefix [tag] Cookie: a=foo]bar; b=tag_rb_sec_555\n",
        "{\"error\": \"Cookie: a=foo}bar; b=json_ck_sec_666\", \"code\": 500}\n",
        "{Cookie=a=foo}bar; b=brace_ck_sec_777} keep_outside=ok\n",
        "{Cookie=a=foo}; b=brace_semi_sec_888} keep_outside2=ok\n",
        "bare ltoken_v2=abc]def}ghi; keep_bare_tail=1\n",
        "bare_amp ltoken_v2=amp_left&amp_right'sq_part<tag>tail; keep_amp_tail=1\n",
        "bare_brk ltoken_v2=[brk_head]brk_tail; keep_brk=1\n",
        "bare_brk_open ltoken_v2=[brk_unclosed; keep_brk_open=1\n",
        "bare_brc ltoken_v2={brc_head}brc_tail; keep_brc=1\n",
        "bare_sq ltoken_v2='sq_head'sq_tail; keep_sq_marker=1\n",
        "bare_some ltoken_v2=Some(some_head)some_tail; keep_some_marker=1\n",
        "{ltoken_v2=[outer_brk]outer_tail} keep_outer_marker=1\n",
        "query https://api.example/x?stoken=q_sec_a&ltoken_v2=[q_brk]q_tail&page=9\n",
        "{'msg': 'ltoken_v2=sq_left&sq_right', 'ok': True}\n",
        "escquote Cookie: \\\"esc1\\\"; b=esc_sec_555\n",
        "password: my multi word secret pass next_field=keep_me token=after_pwd_sec\n",
        "{\"cookie\":[\n  \"a]1; secretA=foo\",\n  \"b=2; secretB=bar\"\n],\"\\u0073token\":\n  \"uni_sec_1\",\"ok\":true}\n",
        "deep=",
    );
    let deep = format!(
        "{payload}{}",
        "Some(".repeat(30) + "secret_deep" + &")".repeat(30)
    );
    let out = redact_diagnostic_text(&deep, 2000);
    for secret in [
        "v2_pct_1",
        "v2_pct_2",
        "quoted_jwt_tok_123",
        "sq_jwt_456",
        "alpha123",
        "beta456",
        "gamma789",
        "q_val=1",
        "trail_sec_777",
        "mid_sec_888",
        "foo)bar",
        "paren_sec_999",
        "foo]bar",
        "rbracket_sec_111",
        "foo}bar",
        "rbrace_sec_222",
        "semi_rb_sec_333",
        "semi_rc_sec_444",
        "tag_rb_sec_555",
        "json_ck_sec_666",
        "brace_ck_sec_777",
        "brace_semi_sec_888",
        "abc]def}ghi",
        "def}ghi",
        "amp_left",
        "amp_right",
        "sq_part",
        "<tag>tail",
        "brk_head",
        "brk_tail",
        "brk_unclosed",
        "brc_head",
        "brc_tail",
        "sq_head",
        "sq_tail",
        "some_head",
        "some_tail",
        "outer_brk",
        "outer_tail",
        "q_sec_a",
        "q_brk",
        "q_tail",
        "sq_left",
        "sq_right",
        "esc_sec_555",
        "my multi word secret pass",
        "after_pwd_sec",
        "secretA=foo",
        "secretB=bar",
        "uni_sec_1",
    ] {
        assert!(!out.contains(secret), "secret `{secret}` leaked in: {out}");
    }
    assert!(out.contains("page=1"));
    assert!(out.contains("next_field=keep_me"));
    assert!(out.contains("\"ok\":true"));
    assert!(out.contains("\"code\": 500"));
    assert!(out.contains("keep_outside=ok"));
    assert!(out.contains("keep_outside2=ok"));
    assert!(out.contains("keep_bare_tail=1"));
    assert!(out.contains("keep_amp_tail=1"));
    assert!(out.contains("keep_brk=1"));
    assert!(out.contains("keep_brk_open=1"));
    assert!(out.contains("keep_brc=1"));
    assert!(out.contains("keep_sq_marker=1"));
    assert!(out.contains("keep_some_marker=1"));
    assert!(out.contains("keep_outer_marker=1"));
    assert!(out.contains("&page=9"));
    assert!(out.contains("'ok': True"));

    // 超长多字节 UTF-8 输入（>16 KiB 字节）在扫描前按字节边界安全截断
    let huge = format!("{}stoken=tail_secret", "中".repeat(7_000));
    let out_huge = redact_diagnostic_text(&huge, 64);
    assert_eq!(out_huge.chars().count(), 64);
    assert!(!out_huge.contains("tail_secret"));
}

#[tokio::test]
async fn collector_sanitizes_metadata_clears_summary_on_decline_and_resets_notified() {
    let dir = TempDir::new("meta_reset");
    let store = HostStore::open(dir.0.join("host.db")).expect("open");
    let collector = ErrorCollector::new(store.clone());

    let inc = collector
        .collect(CollectErrorInput {
            bot_id: "bot_a".to_owned(),
            command: "/绑定 stoken=leaked_arg_999 **md**".to_owned(),
            plugin_id: "petit-planet\n<evil>".to_owned(),
            actor_openid: "U_A".to_owned(),
            actor_level: PermissionLevel::User,
            source_target: Some(MessageTarget::group("G_1")),
            source_msg_id: Some("m1".to_owned()),
            error_code: "ERR_CODE!@# $%^".to_owned(),
            error_summary: "raw summary with secret".to_owned(),
            error_detail: "raw detail".to_owned(),
        })
        .await
        .unwrap();

    assert_eq!(inc.command, "/绑定");
    assert!(!inc.command.contains("leaked_arg_999"));
    assert_eq!(inc.error_code, "PLUGIN_ERROR");
    assert_eq!(
        bot_core::sanitize_command_token("/cmd?stoken=secret_inline"),
        "/unknown"
    );
    assert!(!inc.plugin_id.contains('\n'));
    assert!(!inc.plugin_id.contains('<'));

    // 拒绝上报同步清空 summary 与 detail 为空串
    match collector
        .decline_consent(&inc.incident_id, "U_A")
        .await
        .unwrap()
    {
        ConsentUpdateOutcome::Updated(declined) => {
            assert_eq!(declined.consent_status, ErrorConsentStatus::Declined);
            assert!(declined.error_detail.is_empty());
            assert!(declined.error_summary.is_empty());
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // reserve_notify 强约束 bot_id + Reported + Resolved + notified_user=0
    let adm = collector
        .collect(CollectErrorInput {
            bot_id: "bot_a".to_owned(),
            command: "/市集".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "U_ADM".to_owned(),
            actor_level: PermissionLevel::Admin,
            source_target: Some(MessageTarget::c2c("U_ADM")),
            source_msg_id: None,
            error_code: "NET_ERR".to_owned(),
            error_summary: "超时".to_owned(),
            error_detail: "detail".to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(
        collector
            .reserve_notify("bot_a", &adm.incident_id)
            .await
            .unwrap(),
        ReserveNotifyOutcome::NotEligible
    );
    let _ = collector
        .resolve(
            &adm.incident_id,
            ErrorResolutionStatus::Resolved,
            "SUPER",
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        collector
            .reserve_notify("wrong_bot", &adm.incident_id)
            .await
            .unwrap(),
        ReserveNotifyOutcome::NotEligible
    );
    let ReserveNotifyOutcome::Reserved(tok1) = collector
        .reserve_notify("bot_a", &adm.incident_id)
        .await
        .unwrap()
    else {
        panic!("expected Reserved(tok1)");
    };
    assert!(tok1 >= 2);
    // 已处于进行中/待核对状态（notified_user >= 2），二次抢占必须返回 DeliveryUnconfirmed 绝不重发
    assert_eq!(
        collector
            .reserve_notify("bot_a", &adm.incident_id)
            .await
            .unwrap(),
        ReserveNotifyOutcome::DeliveryUnconfirmed
    );
    let mid_inc = collector.get(&adm.incident_id).await.unwrap().unwrap();
    assert!(!mid_inc.notified_user);
    assert!(mid_inc.notify_unconfirmed);
    // 通知发送中（attempt token >= 2）严禁被并发改为 Ignored
    assert!(
        collector
            .resolve(
                &adm.incident_id,
                ErrorResolutionStatus::Ignored,
                "SUPER",
                None
            )
            .await
            .unwrap()
            .is_none()
    );
    // 错令牌不能确认或回滚，仅持本令牌可回滚
    assert!(
        !collector
            .reset_notify_attempt(&adm.incident_id, tok1 + 999)
            .await
            .unwrap()
    );
    assert!(
        collector
            .reset_notify_attempt(&adm.incident_id, tok1)
            .await
            .unwrap()
    );
    let ReserveNotifyOutcome::Reserved(tok2) = collector
        .reserve_notify("bot_a", &adm.incident_id)
        .await
        .unwrap()
    else {
        panic!("expected Reserved(tok2)");
    };
    assert!(tok2 > tok1);
    assert!(
        collector
            .confirm_notified(&adm.incident_id, tok2)
            .await
            .unwrap()
    );
    // 已确认送达后再次抢占必须返回 AlreadyNotified
    assert_eq!(
        collector
            .reserve_notify("bot_a", &adm.incident_id)
            .await
            .unwrap(),
        ReserveNotifyOutcome::AlreadyNotified
    );
    // 旧令牌回滚绝不能把新尝试已送达（1）清回 0
    assert!(
        !collector
            .reset_notify_attempt(&adm.incident_id, tok1)
            .await
            .unwrap()
    );
    let done_inc = collector.get(&adm.incident_id).await.unwrap().unwrap();
    assert!(done_inc.notified_user);
    assert!(!done_inc.notify_unconfirmed);

    // prune_for_bot 严格按 bot_id 隔离，不误删其他 Bot 的历史记录
    let other_bot = collector
        .collect(CollectErrorInput {
            bot_id: "bot_b".to_owned(),
            command: "/ping".to_owned(),
            plugin_id: "util".to_owned(),
            actor_openid: "U_B".to_owned(),
            actor_level: PermissionLevel::User,
            source_target: None,
            source_msg_id: None,
            error_code: "E1".to_owned(),
            error_summary: "s".to_owned(),
            error_detail: "d".to_owned(),
        })
        .await
        .unwrap();
    let _ = collector
        .resolve(
            &adm.incident_id,
            ErrorResolutionStatus::Resolved,
            "SUPER",
            None,
        )
        .await
        .unwrap();
    let future_cutoff = chrono::Utc::now().timestamp() + 3600;
    let deleted_a = collector
        .prune_for_bot("bot_a", future_cutoff)
        .await
        .unwrap();
    assert_eq!(deleted_a, 2);
    assert!(
        collector
            .get(&other_bot.incident_id)
            .await
            .unwrap()
            .is_some()
    );
}
