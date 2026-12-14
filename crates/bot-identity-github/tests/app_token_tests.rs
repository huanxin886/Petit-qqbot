//! GitHub App 安装令牌签发的端到端测试：RS256 App JWT → installation token → 鉴权只读代理。
//!
//! 私钥在测试运行时用 `openssl` 临时生成（不落库、不提交任何密钥）；环境里没有
//! `openssl` 时整组测试直接跳过，避免把密钥写进仓库换取可移植性。

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bot_core::{GithubConfig, HostStore, SecretCipher, SecretString};
use bot_identity_github::GithubIdentityService;
use bot_rpc_schema::GithubInstallationRequestParams;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    line: String,
    headers: Vec<(String, String)>,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn path(&self) -> &str {
        self.line.split_whitespace().nth(1).unwrap_or("")
    }
}

async fn spawn_mock_github(
    log: Arc<Mutex<Vec<RecordedRequest>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let line = lines.next().unwrap_or("").to_owned();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                    .collect();
                log.lock().unwrap().push(RecordedRequest {
                    line: line.clone(),
                    headers,
                });

                let (status, body) = if line.contains("/repos/acme/demo/installation") {
                    (200, r#"{"id":42,"account":{"login":"acme"}}"#.to_owned())
                } else if line.contains("/app/installations/42/access_tokens") {
                    (
                        201,
                        r#"{"token":"ghs_test_token","expires_at":"2099-01-01T00:00:00Z"}"#
                            .to_owned(),
                    )
                } else if line.contains("/repos/acme/demo/compare/a...b") {
                    (
                        200,
                        r#"{"status":"ahead","files":[{"filename":"a.rs","additions":7,"deletions":2},{"filename":"b.rs","additions":1,"deletions":0}]}"#
                            .to_owned(),
                    )
                } else {
                    (404, "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    format!("http://{addr}")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).expect("rnd");
        let path = std::env::temp_dir().join(format!("hx-gh-app-{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 用 openssl 生成 2048 位 RSA 私钥（PKCS#1 与 PKCS#8 各一份）；不可用时返回 `None`。
fn generate_test_keys(dir: &Path) -> Option<(String, String)> {
    let pkcs1 = dir.join("app-pkcs1.pem");
    let pkcs8 = dir.join("app-pkcs8.pem");
    let gen_rsa = std::process::Command::new("openssl")
        .args(["genrsa", "-traditional", "-out"])
        .arg(&pkcs1)
        .arg("2048")
        .output()
        .ok()?;
    if !gen_rsa.status.success() {
        return None;
    }
    let convert = std::process::Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
        .arg(&pkcs1)
        .arg("-out")
        .arg(&pkcs8)
        .output()
        .ok()?;
    if !convert.status.success() {
        return None;
    }
    Some((
        std::fs::read_to_string(pkcs1).ok()?,
        std::fs::read_to_string(pkcs8).ok()?,
    ))
}

fn build_service(
    dir: &TempDir,
    api_base: &str,
    private_key: &str,
    app_id: Option<u64>,
) -> GithubIdentityService {
    let store = HostStore::open(dir.0.join("host.db")).unwrap();
    let cipher = SecretCipher::new(*SecretCipher::generate_key().unwrap());
    let cfg = GithubConfig {
        enabled: true,
        app_id,
        client_id: Some("Iv1.testclient".to_owned()),
        api_base_url: api_base.to_owned(),
        oauth_base_url: api_base.to_owned(),
        app_private_key_pem: Some(SecretString::new(private_key)),
        ..Default::default()
    };
    GithubIdentityService::new(store, cipher, cfg, None).unwrap()
}

fn decode_jwt_claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).expect("payload segment");
    let raw = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    serde_json::from_slice(&raw).expect("claims json")
}

#[tokio::test]
async fn app_jwt_mints_installation_token_and_signs_proxy_requests() {
    let dir = TempDir::new("keys");
    let Some((pkcs1, pkcs8)) = generate_test_keys(&dir.0) else {
        eprintln!("skip: openssl unavailable, cannot generate a throwaway RSA key");
        return;
    };

    let log = Arc::new(Mutex::new(Vec::new()));
    let api_base = spawn_mock_github(Arc::clone(&log)).await;
    let db_dir = TempDir::new("db");
    let svc = build_service(&db_dir, &api_base, &pkcs1, Some(123_456));
    let params = GithubInstallationRequestParams {
        owner: "acme".to_owned(),
        repo: Some("demo".to_owned()),
        method: "GET".to_owned(),
        path: "/repos/acme/demo/compare/a...b".to_owned(),
        query: None,
        body: None,
    };

    let first = svc.installation_request(&params, None, None).await.unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(first.data["files"].as_array().unwrap().len(), 2);

    // 第二次调用必须命中缓存：不再重复换 installation token
    let second = svc.installation_request(&params, None, None).await.unwrap();
    assert_eq!(second.status, 200);

    let requests = log.lock().unwrap().clone();
    let installation: Vec<_> = requests
        .iter()
        .filter(|r| r.path().starts_with("/repos/acme/demo/installation"))
        .collect();
    let mints: Vec<_> = requests
        .iter()
        .filter(|r| r.path().starts_with("/app/installations/42/access_tokens"))
        .collect();
    let compares: Vec<_> = requests
        .iter()
        .filter(|r| r.path().starts_with("/repos/acme/demo/compare/"))
        .collect();
    assert_eq!(installation.len(), 1, "installation lookup must be cached");
    assert_eq!(mints.len(), 1, "installation token must be minted once");
    assert_eq!(compares.len(), 2);

    // App JWT：三段式、iss 用 App ID、iat 回拨 60 秒、exp 不超 10 分钟
    let jwt = installation[0]
        .header("authorization")
        .expect("app jwt auth header")
        .trim_start_matches("Bearer ");
    assert_eq!(jwt.split('.').count(), 3);
    let claims = decode_jwt_claims(jwt);
    assert_eq!(claims["iss"], "123456");
    let iat = claims["iat"].as_i64().unwrap();
    let exp = claims["exp"].as_i64().unwrap();
    assert_eq!(exp - iat, 600);
    let header = URL_SAFE_NO_PAD
        .decode(jwt.split('.').next().unwrap())
        .unwrap();
    let header: Value = serde_json::from_slice(&header).unwrap();
    assert_eq!(header["alg"], "RS256");

    // 只读代理改用 installation token，而不是 App JWT
    for req in &compares {
        assert_eq!(req.header("authorization"), Some("Bearer ghs_test_token"));
    }

    // PKCS#8 私钥同样可用（独立服务实例，避免命中上一实例的缓存）
    let svc8 = build_service(&TempDir::new("db8"), &api_base, &pkcs8, None);
    let res8 = svc8.installation_request(&params, None, None).await.unwrap();
    assert_eq!(res8.status, 200);
    let last_installation = log
        .lock()
        .unwrap()
        .iter()
        .rfind(|r| r.path().starts_with("/repos/acme/demo/installation"))
        .cloned()
        .expect("second installation lookup");
    let jwt8 = last_installation
        .header("authorization")
        .unwrap()
        .trim_start_matches("Bearer ");
    // 未配置 app_id 时按 GitHub 推荐回退使用 client ID 作为 iss
    assert_eq!(decode_jwt_claims(jwt8)["iss"], "Iv1.testclient");
}

#[tokio::test]
async fn missing_app_key_keeps_anonymous_public_read() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let api_base = spawn_mock_github(Arc::clone(&log)).await;

    let dir = TempDir::new("db2");
    let store = HostStore::open(dir.0.join("host.db")).unwrap();
    let cipher = SecretCipher::new(*SecretCipher::generate_key().unwrap());
    let cfg = GithubConfig {
        enabled: true,
        api_base_url: api_base.clone(),
        oauth_base_url: api_base.clone(),
        ..Default::default()
    };
    let svc = GithubIdentityService::new(store, cipher, cfg, None).unwrap();

    let params = GithubInstallationRequestParams {
        owner: "acme".to_owned(),
        repo: Some("demo".to_owned()),
        method: "GET".to_owned(),
        path: "/repos/acme/demo/compare/a...b".to_owned(),
        query: None,
        body: None,
    };
    let res = svc.installation_request(&params, None, None).await.unwrap();
    assert_eq!(res.status, 200);

    let requests = log.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "no installation/token calls without App key");
    assert_eq!(requests[0].header("authorization"), None);
}

#[tokio::test]
async fn explicit_installation_token_still_wins() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let api_base = spawn_mock_github(Arc::clone(&log)).await;
    let db_dir = TempDir::new("db3");
    let svc = build_service(&db_dir, &api_base, "unused", None);
    let params = GithubInstallationRequestParams {
        owner: "acme".to_owned(),
        repo: Some("demo".to_owned()),
        method: "GET".to_owned(),
        path: "/repos/acme/demo/compare/a...b".to_owned(),
        query: None,
        body: None,
    };
    let res = svc
        .installation_request(&params, None, Some("ghs_explicit"))
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    let requests = log.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].header("authorization"),
        Some("Bearer ghs_explicit")
    );
}
