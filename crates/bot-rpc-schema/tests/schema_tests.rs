//! `bot-rpc-schema` 单元测试（JSON-RPC 2.0 帧解析、manifest 路径穿越/ID 校验、能力映射、GitHub 高危动作）。

use bot_rpc_schema::{
    Capability, EventEnvelope, GithubUserAction, ManifestError, MergeMethod, MessageBody,
    PROTOCOL_VERSION, PluginManifest, PrReviewEvent, QqSendParams, RpcError, RpcFrame, RpcId,
    RpcRequest, RpcResponse, env_keys, error_codes, is_valid_plugin_id, methods,
};
use qq_official_types::{CardSpec, MessageTarget, QqEvent, RenderMode};
use serde_json::json;

#[test]
fn rpc_frame_request_notification_response_roundtrip() {
    assert_eq!(PROTOCOL_VERSION, "1.0");
    assert_eq!(env_keys::BOT_PLUGIN_TOKEN, "BOT_PLUGIN_TOKEN");
    assert_eq!(error_codes::CAPABILITY_DENIED, -32010);
    assert_eq!(error_codes::ROUTE_CONFLICT, -32016);

    let req = RpcFrame::Request(RpcRequest::request(
        "req-1",
        methods::PLUGIN_HELLO,
        json!({"a": 1}),
    ));
    let req_json = serde_json::to_string(&req).unwrap();
    assert_eq!(serde_json::from_str::<RpcFrame>(&req_json).unwrap(), req);

    let notif = RpcFrame::Notification(RpcRequest::notification(
        methods::PLUGIN_HEARTBEAT,
        json!({}),
    ));
    let notif_json = serde_json::to_string(&notif).unwrap();
    assert!(matches!(
        serde_json::from_str::<RpcFrame>(&notif_json).unwrap(),
        RpcFrame::Notification(_)
    ));

    // result: null 也必须合法反序列化为 Response
    let ok_null = RpcFrame::Response(RpcResponse::ok(RpcId::Number(7), serde_json::Value::Null));
    let ok_json = serde_json::to_string(&ok_null).unwrap();
    assert!(ok_json.contains("\"result\":null"));
    assert_eq!(serde_json::from_str::<RpcFrame>(&ok_json).unwrap(), ok_null);

    let err_resp = RpcFrame::Response(RpcResponse::err(
        RpcId::from("e1"),
        RpcError::capability_denied("kv:rw"),
    ));
    let err_json = serde_json::to_string(&err_resp).unwrap();
    let parsed_err = serde_json::from_str::<RpcFrame>(&err_json).unwrap();
    assert_eq!(parsed_err, err_resp);

    // result 与 error 同时出现必须拒绝
    let bad = r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}"#;
    assert!(serde_json::from_str::<RpcFrame>(bad).is_err());

    // 错误 jsonrpc 版本必须拒绝
    let bad_ver = r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#;
    assert!(serde_json::from_str::<RpcFrame>(bad_ver).is_err());
}

#[test]
fn manifest_validation_blocks_traversal_and_bad_ids() {
    assert!(is_valid_plugin_id("github"));
    assert!(is_valid_plugin_id("mod_guard-01"));
    assert!(!is_valid_plugin_id(""));
    assert!(!is_valid_plugin_id("-bad"));
    assert!(!is_valid_plugin_id("BadUpper"));
    assert!(!is_valid_plugin_id("has/slash"));
    assert!(!is_valid_plugin_id(&"a".repeat(49)));

    let valid_toml = r#"
id = "github"
name = "GitHub Bridge"
version = "0.1.0"
command = "./bin/github-plugin"
args = ["--stdio=false"]
cwd = "work"
capabilities = ["qq:send_passive", "github:read", "http:mount"]
env_allowlist = ["RUST_LOG", "HTTP_PROXY"]

[http_mount]
prefix = "/plugins/github"
max_body_bytes = 65536
"#;
    let m = PluginManifest::from_toml_str(valid_toml).unwrap();
    assert!(m.has_capability(Capability::GithubRead));
    assert_eq!(
        serde_json::to_value(Capability::QqSendPassive).unwrap(),
        json!("qq:send_passive")
    );

    // cwd 路径穿越
    let traversal_cwd = valid_toml.replace("cwd = \"work\"", "cwd = \"../../etc\"");
    assert!(matches!(
        PluginManifest::from_toml_str(&traversal_cwd),
        Err(ManifestError::UnsafePath { field: "cwd", .. })
    ));

    // Windows 绝对路径 cwd
    let abs_cwd = valid_toml.replace("cwd = \"work\"", "cwd = \"C:\\\\Windows\"");
    assert!(matches!(
        PluginManifest::from_toml_str(&abs_cwd),
        Err(ManifestError::UnsafePath { field: "cwd", .. })
    ));

    // command 路径穿越
    let traversal_cmd = valid_toml.replace(
        "command = \"./bin/github-plugin\"",
        "command = \"../escape\"",
    );
    assert!(matches!(
        PluginManifest::from_toml_str(&traversal_cmd),
        Err(ManifestError::UnsafePath {
            field: "command",
            ..
        })
    ));

    // 声明 http_mount 但缺少 http:mount 能力
    let missing_cap = valid_toml.replace(", \"http:mount\"", "");
    assert_eq!(
        PluginManifest::from_toml_str(&missing_cap),
        Err(ManifestError::MissingHttpMountCapability)
    );

    // 非法 env_allowlist
    let bad_env = valid_toml.replace("\"RUST_LOG\"", "\"BAD=ENV\"");
    assert!(matches!(
        PluginManifest::from_toml_str(&bad_env),
        Err(ManifestError::InvalidEnvName(_))
    ));

    // 非法 http_mount prefix
    let bad_prefix = valid_toml.replace("/plugins/github", "/plugins/../secret");
    assert!(matches!(
        PluginManifest::from_toml_str(&bad_prefix),
        Err(ManifestError::InvalidHttpMountPrefix(_))
    ));
}

#[test]
fn github_action_risk_capability_and_envelope_serialization() {
    let read_act = GithubUserAction::GetViewer;
    assert!(!read_act.is_high_risk());
    assert!(!read_act.is_write());
    assert_eq!(read_act.required_capability(), Capability::GithubRead);

    let review_act = GithubUserAction::SubmitPrReview {
        owner: "example-user".to_owned(),
        repo: "kastron".to_owned(),
        number: 12,
        event: PrReviewEvent::Approve,
        body: Some("LGTM".to_owned()),
        commit_id: None,
    };
    assert!(!review_act.is_high_risk());
    assert!(review_act.is_write());
    assert_eq!(
        review_act.required_capability(),
        Capability::GithubWriteAsUser
    );

    let high_risk = vec![
        GithubUserAction::MergePullRequest {
            owner: "example-user".to_owned(),
            repo: "kastron".to_owned(),
            number: 12,
            commit_title: None,
            commit_message: None,
            merge_method: Some(MergeMethod::Squash),
            sha: None,
        },
        GithubUserAction::CloseIssue {
            owner: "example-user".to_owned(),
            repo: "kastron".to_owned(),
            number: 3,
            state_reason: None,
        },
        GithubUserAction::ClosePullRequest {
            owner: "example-user".to_owned(),
            repo: "kastron".to_owned(),
            number: 12,
        },
    ];
    for act in high_risk {
        assert!(act.is_high_risk());
        let v = serde_json::to_value(&act).unwrap();
        assert!(v.get("token").is_none());
        assert!(v.get("access_token").is_none());
    }

    let ev = QqEvent::from_dispatch(
        "GROUP_AT_MESSAGE_CREATE",
        json!({
            "id": "m_10",
            "content": "/ping",
            "group_openid": "G_10",
            "author": { "member_openid": "U_10" }
        }),
    );
    let env =
        EventEnvelope::from_event("main", "10001", false, "ev_10", "2026-12-07T09:45:00Z", ev);
    assert_eq!(env.source_target, Some(MessageTarget::group("G_10")));
    assert_eq!(env.actor_openid.as_deref(), Some("U_10"));
    assert_eq!(env.msg_id.as_deref(), Some("m_10"));
    assert_eq!(env.text_content.as_deref(), Some("/ping"));

    let send = QqSendParams {
        bot_id: "main".to_owned(),
        target: MessageTarget::group("G_10"),
        body: MessageBody::Card(CardSpec::builder("Hello").build()),
        render_mode: RenderMode::Auto,
        reply_to_msg_id: Some("m_10".to_owned()),
        reply_to_event_id: None,
        proactive: false,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    let send_val = serde_json::to_value(&send).unwrap();
    assert_eq!(send_val["body"]["kind"], "card");
}

#[test]
fn github_verify_schema_capability_and_rule_evaluation() {
    use std::str::FromStr;

    use bot_rpc_schema::{
        DEFAULT_VERIFY_PUBLIC_REPOS_MIN, DEFAULT_VERIFY_RECENT_ACTIVITY_MIN,
        DEFAULT_VERIFY_RECENT_DAYS, GithubVerifyRecord, GithubVerifyRepoMatch,
        GithubVerifyStartParams, VerifyPassReason,
    };

    assert_eq!(
        serde_json::to_value(Capability::GithubVerify).unwrap(),
        json!("github:verify")
    );
    assert_eq!(
        Capability::from_str("github:verify").unwrap(),
        Capability::GithubVerify
    );
    for m in [
        methods::GITHUB_VERIFY_START,
        methods::GITHUB_VERIFY_CONFIRM,
        methods::GITHUB_VERIFY_STATUS,
        methods::GITHUB_VERIFY_REPOS_LIST,
        methods::GITHUB_VERIFY_REPOS_ADD,
        methods::GITHUB_VERIFY_REPOS_REMOVE,
    ] {
        assert_eq!(
            methods::baseline_capability(m),
            Some(Capability::GithubVerify)
        );
    }

    assert_eq!(
        serde_json::to_value(VerifyPassReason::ActiveDeveloper).unwrap(),
        json!("active_developer")
    );
    assert_eq!(
        serde_json::to_value(VerifyPassReason::BoundRepoContributor).unwrap(),
        json!("bound_repo_contributor")
    );
    assert_eq!(
        serde_json::to_value(VerifyPassReason::Both).unwrap(),
        json!("both")
    );
    assert_eq!(
        serde_json::to_value(VerifyPassReason::None).unwrap(),
        json!("none")
    );

    // 路径 A 边界：pr + issue == 1 不通过，>= 2 且 public_repos >= 1 通过
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(
            1,
            1,
            0,
            &[],
            DEFAULT_VERIFY_PUBLIC_REPOS_MIN,
            DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
        ),
        (false, false, false, VerifyPassReason::None)
    );
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(
            1,
            1,
            1,
            &[],
            DEFAULT_VERIFY_PUBLIC_REPOS_MIN,
            DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
        ),
        (true, false, true, VerifyPassReason::ActiveDeveloper)
    );
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(
            0,
            3,
            2,
            &[],
            DEFAULT_VERIFY_PUBLIC_REPOS_MIN,
            DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
        ),
        (false, false, false, VerifyPassReason::None)
    );

    // 路径 B 边界与双重通过
    let star_match = GithubVerifyRepoMatch {
        repo: "example-org/example-repo".to_owned(),
        starred: true,
        pr_count: 0,
        issue_count: 0,
    };
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(
            0,
            0,
            0,
            std::slice::from_ref(&star_match),
            DEFAULT_VERIFY_PUBLIC_REPOS_MIN,
            DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
        ),
        (false, true, true, VerifyPassReason::BoundRepoContributor)
    );
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(
            2,
            2,
            0,
            std::slice::from_ref(&star_match),
            DEFAULT_VERIFY_PUBLIC_REPOS_MIN,
            DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
        ),
        (true, true, true, VerifyPassReason::Both)
    );

    let start = GithubVerifyStartParams {
        bot_id: "main".to_owned(),
        qq_openid: "U1".to_owned(),
        display_hint: Some("group".to_owned()),
        scope_id: Some("group:G1".to_owned()),
        target_repos: vec![],
    };
    let start_val = serde_json::to_value(&start).unwrap();
    assert!(start_val.get("token").is_none());
    assert!(start_val.get("target_repos").is_none());

    let rec = GithubVerifyRecord {
        bot_id: "main".to_owned(),
        qq_openid: "U1".to_owned(),
        github_id: 42,
        github_login: "alice".to_owned(),
        avatar_url: None,
        public_repos: 2,
        recent_days: DEFAULT_VERIFY_RECENT_DAYS,
        recent_pr_count: 2,
        recent_issue_count: 0,
        path_a_passed: true,
        path_b_passed: true,
        passed: true,
        pass_reason: VerifyPassReason::Both,
        checked_repos: vec!["example-org/example-repo".to_owned()],
        matched_repos: vec![star_match],
        verified_at: "2026-12-07T13:10:00Z".to_owned(),
    };
    let rec_val = serde_json::to_value(&rec).unwrap();
    assert!(rec_val.get("access_token").is_none());
    assert_eq!(
        serde_json::from_value::<GithubVerifyRecord>(rec_val).unwrap(),
        rec
    );
}

#[test]
fn permission_level_codec_ordering_and_effective_fallback() {
    use bot_rpc_schema::{CommandRoute, CommandSubroute, PermissionLevel};

    assert_eq!(PermissionLevel::default(), PermissionLevel::User);
    assert!(PermissionLevel::User < PermissionLevel::Trusted);
    assert!(PermissionLevel::Trusted < PermissionLevel::Admin);
    assert!(PermissionLevel::Admin < PermissionLevel::SuperAdmin);

    let cases = [
        (PermissionLevel::User, 0u8, "user", "普通成员", false),
        (
            PermissionLevel::Trusted,
            1u8,
            "trusted",
            "受信任成员",
            false,
        ),
        (PermissionLevel::Admin, 2u8, "admin", "管理员", true),
        (
            PermissionLevel::SuperAdmin,
            3u8,
            "super_admin",
            "超级管理员",
            true,
        ),
    ];
    for (level, num, wire, zh, is_admin) in cases {
        assert_eq!(level.numeric(), num);
        assert_eq!(level.as_str(), wire);
        assert_eq!(level.to_string(), wire);
        assert_eq!(level.display_zh(), zh);
        assert_eq!(level.is_admin(), is_admin);
        let v = serde_json::to_value(level).unwrap();
        assert_eq!(v, json!(wire));
        assert_eq!(serde_json::from_value::<PermissionLevel>(v).unwrap(), level);
    }

    for raw in ["user", " USER ", "普通", "普通成员", "0"] {
        assert_eq!(
            PermissionLevel::from_str_loose(raw),
            Some(PermissionLevel::User)
        );
    }
    for raw in ["trusted", "Trusted", "受信任", "受信任成员", "进阶", "1"] {
        assert_eq!(
            PermissionLevel::from_str_loose(raw),
            Some(PermissionLevel::Trusted)
        );
    }
    for raw in ["admin", "ADMIN", "管理员", "2"] {
        assert_eq!(
            PermissionLevel::from_str_loose(raw),
            Some(PermissionLevel::Admin)
        );
    }
    for raw in ["super_admin", "SUPER_ADMIN", "超管", "超级管理员", "3"] {
        assert_eq!(
            PermissionLevel::from_str_loose(raw),
            Some(PermissionLevel::SuperAdmin)
        );
    }
    for bad in ["", "   ", "root", "4", "owner"] {
        assert_eq!(PermissionLevel::from_str_loose(bad), None);
    }

    // CommandRoute / CommandSubroute effective_min_level 兼容与优先级
    let legacy_user = CommandRoute {
        name: "/ping".to_owned(),
        aliases: vec![],
        description: String::new(),
        scopes: vec![],
        priority: 100,
        admin_only: false,
        min_level: None,
        usage: None,
        category: None,
        subcommands: vec![],
    };
    assert_eq!(legacy_user.effective_min_level(), PermissionLevel::User);
    assert!(
        serde_json::to_value(&legacy_user)
            .unwrap()
            .get("min_level")
            .is_none()
    );

    let legacy_admin = CommandRoute {
        admin_only: true,
        ..legacy_user.clone()
    };
    assert_eq!(legacy_admin.effective_min_level(), PermissionLevel::Admin);

    let explicit_trusted = CommandRoute {
        admin_only: false,
        min_level: Some(PermissionLevel::Trusted),
        ..legacy_user.clone()
    };
    assert_eq!(
        explicit_trusted.effective_min_level(),
        PermissionLevel::Trusted
    );
    assert_eq!(
        serde_json::to_value(&explicit_trusted).unwrap()["min_level"],
        json!("trusted")
    );

    let sub_legacy_admin = CommandSubroute {
        name: "bind".to_owned(),
        description: "绑定".to_owned(),
        admin_only: true,
        min_level: None,
    };
    assert_eq!(
        sub_legacy_admin.effective_min_level(),
        PermissionLevel::Admin
    );

    let sub_super = CommandSubroute::with_min_level("nuke", "高危", PermissionLevel::SuperAdmin);
    assert!(sub_super.admin_only);
    assert_eq!(sub_super.min_level, Some(PermissionLevel::SuperAdmin));
    assert_eq!(sub_super.effective_min_level(), PermissionLevel::SuperAdmin);

    let sub_trusted = CommandSubroute::with_min_level("beta", "进阶", PermissionLevel::Trusted);
    assert!(!sub_trusted.admin_only);
    assert_eq!(sub_trusted.effective_min_level(), PermissionLevel::Trusted);

    // EventEnvelope actor_level 与旧 actor_is_admin 向后兼容回退
    let ev = QqEvent::from_dispatch(
        "GROUP_AT_MESSAGE_CREATE",
        json!({
            "id": "m_perm",
            "content": "/gh check",
            "group_openid": "G_1",
            "author": { "member_openid": "U_1" }
        }),
    );
    let mut env = EventEnvelope::from_event(
        "main",
        "10001",
        false,
        "ev_perm",
        "2026-12-08T00:00:00Z",
        ev,
    );
    assert_eq!(env.actor_level, PermissionLevel::User);
    assert_eq!(env.effective_actor_level(), PermissionLevel::User);
    assert!(!env.has_level(PermissionLevel::Trusted));

    // 模拟老宿主下发的 JSON（不含 actor_level，仅有 actor_is_admin: true）
    let mut legacy_json = serde_json::to_value(&env).unwrap();
    legacy_json.as_object_mut().unwrap().remove("actor_level");
    legacy_json["actor_is_admin"] = json!(true);
    let parsed_legacy: EventEnvelope = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(parsed_legacy.actor_level, PermissionLevel::User);
    assert!(parsed_legacy.actor_is_admin);
    assert_eq!(
        parsed_legacy.effective_actor_level(),
        PermissionLevel::Admin
    );
    assert!(parsed_legacy.has_level(PermissionLevel::Admin));
    assert!(!parsed_legacy.has_level(PermissionLevel::SuperAdmin));

    // 显式 SuperAdmin / Trusted 均原样生效
    env.actor_level = PermissionLevel::SuperAdmin;
    env.actor_is_admin = false;
    assert_eq!(env.effective_actor_level(), PermissionLevel::SuperAdmin);
    assert!(env.has_level(PermissionLevel::SuperAdmin));
}

#[test]
fn error_report_schema_defaults_and_roundtrip() {
    use bot_rpc_schema::{ErrorReportParams, ErrorReportResult};

    assert_eq!(methods::ERROR_REPORT, "error.report");
    assert_eq!(methods::baseline_capability(methods::ERROR_REPORT), None);

    // 仅提供必填字段时，默认值必须自动补齐
    let minimal_json = json!({
        "bot_id": "main",
        "command": "/mys",
        "error_summary": "上游请求超时"
    });
    let parsed_min: ErrorReportParams = serde_json::from_value(minimal_json).unwrap();
    assert_eq!(parsed_min.bot_id, "main");
    assert_eq!(parsed_min.command, "/mys");
    assert_eq!(parsed_min.error_code, "PLUGIN_ERROR");
    assert_eq!(parsed_min.error_summary, "上游请求超时");
    assert_eq!(parsed_min.error_detail, "");
    assert_eq!(parsed_min.actor_openid, "");
    assert_eq!(parsed_min.source_target, None);
    assert_eq!(parsed_min.reply_msg_id, None);
    assert_eq!(parsed_min.reply_event_id, None);
    assert!(parsed_min.send_card);

    // None 可选字段序列化时必须跳过
    let min_serialized = serde_json::to_value(&parsed_min).unwrap();
    assert!(min_serialized.get("source_target").is_none());
    assert!(min_serialized.get("reply_msg_id").is_none());
    assert!(min_serialized.get("reply_event_id").is_none());
    assert_eq!(min_serialized["error_code"], json!("PLUGIN_ERROR"));
    assert_eq!(min_serialized["send_card"], json!(true));

    // 完整字段往返序列化
    let full = ErrorReportParams {
        bot_id: "main".to_owned(),
        command: "/gh".to_owned(),
        error_code: "UPSTREAM_502".to_owned(),
        error_summary: "GitHub API 返回 502".to_owned(),
        error_detail: "status=502 body=bad gateway".to_owned(),
        actor_openid: "U_OPENID_1".to_owned(),
        source_target: Some(MessageTarget::group("G_OPENID_1")),
        reply_msg_id: Some("msg_123".to_owned()),
        reply_event_id: Some("evt_456".to_owned()),
        send_card: false,
    };
    let full_json = serde_json::to_string(&full).unwrap();
    let full_back: ErrorReportParams = serde_json::from_str(&full_json).unwrap();
    assert_eq!(full_back, full);

    let res = ErrorReportResult {
        incident_id: "ERR-261208-A3F9".to_owned(),
        consent_status: "pending".to_owned(),
        card_sent: true,
        consent_allowed: true,
        diagnostic_level: "user".to_owned(),
    };
    let res_json = serde_json::to_string(&res).unwrap();
    let res_back: ErrorReportResult = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res_back, res);
}
