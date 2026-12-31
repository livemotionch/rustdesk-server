//! Livemotion: Production Hub login for RustDesk.
//!
//! - Connections (PunchHoleRequest, RequestRelay) must carry a token: either a
//!   session token this server issued after a Hub sign-in (HS256, the key is
//!   generated here and never leaves the data directory), or a Hub agent token
//!   (`lmhub auth token --audience rustdesk`, RS256, checked against the Hub's JWKS).
//! - The HTTP API (API_PORT, default 21114) implements what the stock RustDesk
//!   client calls for an OIDC login: /api/login-options, /api/oidc/auth,
//!   /api/oidc/auth-query, plus /api/oidc/callback for the Hub, /api/currentUser.
//!
//! Configuration (environment):
//!   HUB_LOGIN=Y            require a token (default Y; N turns all of this off)
//!   HUB_ISSUER             default https://hub.livemotion.ch/api/auth
//!   HUB_CLIENT_ID          default rustdesk
//!   HUB_CLIENT_SECRET      the OIDC client's secret (OIDC_TRUSTED_CLIENTS in the Hub)
//!   PUBLIC_URL             e.g. https://rustdesk.livemotion.ch (callback: PUBLIC_URL/api/oidc/callback)
//!   HUB_ROLES              default admin,employee
//!   SESSION_DAYS           default 14
//!   SESSION_KEY_FILE       default ./session.key (generated if missing)
//!   API_PORT               default 21114

use axum::{
    extract::Query,
    handler::Handler,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, tokio, tokio::sync::Mutex};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use once_cell::sync::Lazy;
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SESSION_AUD: &str = "rustdesk-session";
const PENDING_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 500;
const JWKS_TTL: Duration = Duration::from_secs(3600);
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(30);

pub struct Config {
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub public_url: String,
    pub roles: Vec<String>,
    pub session_secs: u64,
    pub session_key: Vec<u8>,
    pub api_port: u16,
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn load_session_key(path: &str) -> Vec<u8> {
    if let Ok(k) = std::fs::read(path) {
        if k.len() >= 32 {
            return k;
        }
    }
    let k = sodiumoxide::randombytes::randombytes(32);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&k) {
                    log::error!("hub_auth: cannot write {path}: {e}");
                }
            }
            Err(e) => log::error!("hub_auth: cannot create {path}: {e}"),
        }
    }
    #[cfg(not(unix))]
    let _ = std::fs::write(path, &k);
    log::info!("hub_auth: generated a new session key in {path}");
    k
}

pub static CONFIG: Lazy<Config> = Lazy::new(|| {
    let enabled = !matches!(env("HUB_LOGIN", "Y").to_uppercase().as_str(), "N" | "NO" | "0" | "FALSE");
    let days: u64 = env("SESSION_DAYS", "14").parse().unwrap_or(14);
    Config {
        enabled,
        issuer: env("HUB_ISSUER", "https://hub.livemotion.ch/api/auth")
            .trim_end_matches('/')
            .to_owned(),
        client_id: env("HUB_CLIENT_ID", "rustdesk"),
        client_secret: env("HUB_CLIENT_SECRET", ""),
        public_url: env("PUBLIC_URL", "").trim_end_matches('/').to_owned(),
        roles: env("HUB_ROLES", "admin,employee")
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        session_secs: days * 86400,
        session_key: if enabled {
            load_session_key(&env("SESSION_KEY_FILE", "./session.key"))
        } else {
            vec![]
        },
        api_port: env("API_PORT", "21114").parse().unwrap_or(21114),
    }
});

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_token(n: usize) -> String {
    base64::encode_config(sodiumoxide::randombytes::randombytes(n), base64::URL_SAFE_NO_PAD)
}

/// Who a token belongs to.
#[derive(Clone, Debug)]
pub struct User {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub role: String,
    /// "session" (signed in in the RustDesk app) or "agent" (Hub agent token)
    pub kind: &'static str,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionClaims {
    iss: String,
    aud: String,
    sub: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    role: String,
    iat: u64,
    exp: u64,
}

#[derive(Debug, Deserialize)]
struct HubClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    hub_role: Option<String>,
    #[serde(default)]
    token_use: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

// ---------------------------------------------------------------- Hub metadata

#[derive(Clone, Deserialize)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

struct Jwks {
    fetched: Option<Instant>,
    keys: HashMap<String, DecodingKey>,
}

static HTTP: Lazy<reqwest::Client> = Lazy::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("http client")
});
static DISCOVERY: Lazy<Mutex<Option<Discovery>>> = Lazy::new(|| Mutex::new(None));
static JWKS: Lazy<Mutex<Jwks>> = Lazy::new(|| {
    Mutex::new(Jwks {
        fetched: None,
        keys: HashMap::new(),
    })
});

async fn discovery() -> Result<Discovery, String> {
    let mut d = DISCOVERY.lock().await;
    if let Some(d) = d.as_ref() {
        return Ok(d.clone());
    }
    let url = format!("{}/.well-known/openid-configuration", CONFIG.issuer);
    let got: Discovery = HTTP
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("discovery: {e}"))?
        .error_for_status()
        .map_err(|e| format!("discovery: {e}"))?
        .json()
        .await
        .map_err(|e| format!("discovery: {e}"))?;
    *d = Some(got.clone());
    Ok(got)
}

async fn hub_key(kid: &str) -> Result<DecodingKey, String> {
    let mut jwks = JWKS.lock().await;
    let stale = jwks.fetched.map(|t| t.elapsed() > JWKS_TTL).unwrap_or(true);
    let missing = !jwks.keys.contains_key(kid);
    let may_refresh = jwks.fetched.map(|t| t.elapsed() > JWKS_MIN_REFRESH).unwrap_or(true);
    if stale || (missing && may_refresh) {
        let d = discovery().await?;
        let set: Value = HTTP
            .get(&d.jwks_uri)
            .send()
            .await
            .map_err(|e| format!("jwks: {e}"))?
            .json()
            .await
            .map_err(|e| format!("jwks: {e}"))?;
        let mut keys = HashMap::new();
        for k in set["keys"].as_array().cloned().unwrap_or_default() {
            if k["kty"] != "RSA" {
                continue;
            }
            let (Some(kid), Some(n), Some(e)) = (k["kid"].as_str(), k["n"].as_str(), k["e"].as_str()) else {
                continue;
            };
            if let Ok(key) = DecodingKey::from_rsa_components(n, e) {
                keys.insert(kid.to_owned(), key);
            }
        }
        jwks.keys = keys;
        jwks.fetched = Some(Instant::now());
    }
    jwks.keys
        .get(kid)
        .cloned()
        .ok_or_else(|| "unknown signing key".to_owned())
}

async fn verify_hub_jwt(token: &str) -> Result<HubClaims, String> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| "malformed token".to_owned())?;
    if header.alg != Algorithm::RS256 {
        return Err("unexpected token algorithm".to_owned());
    }
    let key = hub_key(header.kid.as_deref().unwrap_or("")).await?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&[&CONFIG.issuer]);
    v.set_audience(&[&CONFIG.client_id]);
    v.leeway = 30;
    jsonwebtoken::decode::<HubClaims>(token, &key, &v)
        .map(|d| d.claims)
        .map_err(|e| format!("invalid Hub token: {e}"))
}

fn role_allowed(role: &str) -> bool {
    CONFIG.roles.iter().any(|r| r == role)
}

// ---------------------------------------------------------------- tokens

fn issue_session(user: &User) -> Result<String, String> {
    let iat = now();
    let claims = SessionClaims {
        iss: CONFIG.public_url.clone(),
        aud: SESSION_AUD.to_owned(),
        sub: user.sub.clone(),
        email: user.email.clone(),
        name: user.name.clone(),
        role: user.role.clone(),
        iat,
        exp: iat + CONFIG.session_secs,
    };
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(&CONFIG.session_key),
    )
    .map_err(|e| e.to_string())
}

fn verify_session(token: &str) -> Result<User, String> {
    let mut v = Validation::new(Algorithm::HS256);
    v.set_issuer(&[&CONFIG.public_url]);
    v.set_audience(&[SESSION_AUD]);
    let c = jsonwebtoken::decode::<SessionClaims>(
        token,
        &DecodingKey::from_secret(&CONFIG.session_key),
        &v,
    )
    .map_err(|e| format!("invalid session: {e}"))?
    .claims;
    Ok(User {
        sub: c.sub,
        email: c.email,
        name: c.name,
        role: c.role,
        kind: "session",
    })
}

/// Checks a connection's token. `Ok(None)` when login is not required.
pub async fn check_token(token: &str) -> Result<Option<User>, String> {
    if !CONFIG.enabled {
        return Ok(None);
    }
    if token.is_empty() {
        return Err("Sign in first: in RustDesk, Settings → Account → Login (Livemotion Hub)".to_owned());
    }
    let alg = jsonwebtoken::decode_header(token)
        .map(|h| h.alg)
        .map_err(|_| "Your login is invalid, sign in again".to_owned())?;
    let user = match alg {
        Algorithm::HS256 => verify_session(token).map_err(|e| {
            log::info!("hub_auth: {e}");
            "Your login has expired, sign in again".to_owned()
        })?,
        Algorithm::RS256 => {
            let c = verify_hub_jwt(token).await.map_err(|e| {
                log::info!("hub_auth: {e}");
                "Hub token rejected".to_owned()
            })?;
            if c.token_use.as_deref() != Some("agent") {
                return Err("Hub token rejected (not an agent token)".to_owned());
            }
            User {
                email: c.email.unwrap_or_default(),
                name: c.name.unwrap_or_default(),
                role: c.hub_role.unwrap_or_default(),
                sub: c.sub,
                kind: "agent",
            }
        }
        _ => return Err("Your login is invalid, sign in again".to_owned()),
    };
    if !role_allowed(&user.role) {
        return Err(format!("Your Hub role ({}) may not use remote access", user.role));
    }
    Ok(Some(user))
}

/// Gate for a connection to `target` from `addr`: logs the decision.
pub async fn authorize(token: &str, target: &str, addr: std::net::SocketAddr, what: &str) -> Result<(), String> {
    match check_token(token).await {
        Ok(Some(u)) => {
            log::info!(
                "hub_auth: {what} to {target} from {addr} by {} ({}, {}, {})",
                u.email, u.sub, u.role, u.kind
            );
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(e) => {
            log::warn!("hub_auth: refused {what} to {target} from {addr}: {e}");
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- HTTP API

struct Pending {
    state: String,
    verifier: String,
    nonce: String,
    created: Instant,
    result: Option<Result<Value, String>>,
}

static PENDING: Lazy<Mutex<HashMap<String, Pending>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn err(msg: &str) -> Json<Value> {
    Json(json!({ "error": msg }))
}

async fn login_options() -> Json<Value> {
    Json(json!([format!("common-oidc/{}", json!([{"name": "Livemotion"}]))]))
}

async fn oidc_auth(Json(_body): Json<Value>) -> Json<Value> {
    if CONFIG.public_url.is_empty() || CONFIG.client_secret.is_empty() {
        return err("Hub login is not configured on this server");
    }
    let d = match discovery().await {
        Ok(d) => d,
        Err(e) => {
            log::error!("hub_auth: {e}");
            return err("The Hub is not reachable");
        }
    };
    let code = random_token(24);
    let state = random_token(24);
    let nonce = random_token(16);
    let verifier = random_token(32);
    let challenge = base64::encode_config(
        sodiumoxide::crypto::hash::sha256::hash(verifier.as_bytes()).as_ref(),
        base64::URL_SAFE_NO_PAD,
    );
    let redirect = format!("{}/api/oidc/callback", CONFIG.public_url);
    let url = match reqwest::Url::parse_with_params(
        &d.authorization_endpoint,
        &[
            ("response_type", "code"),
            ("client_id", CONFIG.client_id.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("scope", "openid profile email"),
            ("state", state.as_str()),
            ("nonce", nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    ) {
        Ok(u) => u,
        Err(e) => {
            log::error!("hub_auth: authorize url: {e}");
            return err("Hub login is misconfigured");
        }
    };
    let mut p = PENDING.lock().await;
    p.retain(|_, v| v.created.elapsed() < PENDING_TTL);
    if p.len() >= MAX_PENDING {
        return err("Too many logins in progress, try again in a few minutes");
    }
    p.insert(
        code.clone(),
        Pending {
            state,
            verifier,
            nonce,
            created: Instant::now(),
            result: None,
        },
    );
    Json(json!({ "code": code, "url": url.to_string() }))
}

#[derive(Deserialize)]
struct QueryParams {
    code: String,
}

async fn oidc_query(Query(q): Query<QueryParams>) -> Json<Value> {
    let mut p = PENDING.lock().await;
    let done = match p.get(&q.code) {
        None => return err("Login expired, try again"),
        Some(v) if v.created.elapsed() >= PENDING_TTL => true,
        Some(v) => v.result.is_some(),
    };
    if !done {
        return err("No authed oidc is found");
    }
    match p.remove(&q.code).and_then(|v| v.result) {
        Some(Ok(body)) => Json(body),
        Some(Err(e)) => err(&e),
        None => err("Login expired, try again"),
    }
}

#[derive(Deserialize)]
struct CallbackParams {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    id_token: String,
}

fn page(title: &str, text: &str) -> Html<String> {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    Html(format!(
        "<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width'>\
         <title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}}\
         h1{{font-size:1.4rem}}</style></head><body><h1>{t}</h1><p>{x}</p></body></html>",
        t = esc(title),
        x = esc(text)
    ))
}

async fn exchange(code: &str, verifier: &str, nonce: &str) -> Result<Value, String> {
    let d = discovery().await?;
    let redirect = format!("{}/api/oidc/callback", CONFIG.public_url);
    let resp = HTTP
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect.as_str()),
            ("client_id", CONFIG.client_id.as_str()),
            ("client_secret", CONFIG.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|e| format!("token endpoint: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("token endpoint: HTTP {}", resp.status()));
    }
    let t: TokenResponse = resp.json().await.map_err(|e| format!("token endpoint: {e}"))?;
    let c = verify_hub_jwt(&t.id_token).await?;
    if c.nonce.as_deref() != Some(nonce) {
        return Err("nonce mismatch".to_owned());
    }
    if c.token_use.as_deref() == Some("agent") {
        return Err("agent token instead of an ID token".to_owned());
    }
    let user = User {
        email: c.email.unwrap_or_default(),
        name: c.name.unwrap_or_default(),
        role: c.hub_role.unwrap_or_default(),
        sub: c.sub,
        kind: "session",
    };
    if !role_allowed(&user.role) {
        log::warn!("hub_auth: login refused for {} (role {:?})", user.email, user.role);
        return Err(format!(
            "Your Hub role ({}) may not use remote access",
            if user.role.is_empty() { "none" } else { &user.role }
        ));
    }
    let token = issue_session(&user)?;
    log::info!("hub_auth: login by {} ({}, {})", user.email, user.sub, user.role);
    Ok(json!({
        "access_token": token,
        "type": "access_token",
        "user": user_payload(&user),
    }))
}

fn user_payload(u: &User) -> Value {
    let name = if !u.email.is_empty() { u.email.clone() } else { u.sub.clone() };
    json!({
        "name": name,
        "display_name": if u.name.is_empty() { name.clone() } else { u.name.clone() },
        "email": u.email,
        "status": 1,
        "info": {},
        "is_admin": false,
    })
}

async fn oidc_callback(Query(q): Query<CallbackParams>) -> Response {
    let found = {
        let p = PENDING.lock().await;
        p.iter()
            .find(|(_, v)| !q.state.is_empty() && v.state == q.state && v.result.is_none())
            .map(|(k, v)| (k.clone(), v.verifier.clone(), v.nonce.clone()))
    };
    let Some((key, verifier, nonce)) = found else {
        return (
            StatusCode::BAD_REQUEST,
            page("Login expired", "Start the login in RustDesk again."),
        )
            .into_response();
    };
    let result = if !q.error.is_empty() {
        Err("The Hub refused the login".to_owned())
    } else {
        exchange(&q.code, &verifier, &nonce).await.map_err(|e| {
            if e.starts_with("Your Hub role") {
                e
            } else {
                log::error!("hub_auth: callback: {e}");
                "Login failed, try again".to_owned()
            }
        })
    };
    let ok = result.is_ok();
    let msg = match &result {
        Err(e) => e.clone(),
        Ok(_) => String::new(),
    };
    if let Some(v) = PENDING.lock().await.get_mut(&key) {
        v.result = Some(result);
    }
    if ok {
        page("Signed in", "You can close this tab and go back to RustDesk.").into_response()
    } else {
        (StatusCode::FORBIDDEN, page("Not signed in", &msg)).into_response()
    }
}

fn bearer(h: &HeaderMap) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
        .to_owned()
}

async fn current_user(headers: HeaderMap) -> Response {
    match verify_session(&bearer(&headers)) {
        Ok(u) if role_allowed(&u.role) => Json(user_payload(&u)).into_response(),
        _ => (StatusCode::UNAUTHORIZED, err("Invalid token")).into_response(),
    }
}

async fn empty() -> Json<Value> {
    Json(json!({}))
}

async fn password_login() -> Json<Value> {
    err("Use \"Livemotion\" to sign in with the Hub")
}

async fn sysinfo() -> &'static str {
    "SYSINFO_UPDATED"
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, err("Not supported")).into_response()
}

async fn health() -> &'static str {
    "ok"
}

pub fn spawn_api() {
    if !CONFIG.enabled {
        log::info!("hub_auth: HUB_LOGIN=N, connections are not checked");
        return;
    }
    if CONFIG.public_url.is_empty() || CONFIG.client_secret.is_empty() {
        log::warn!("hub_auth: PUBLIC_URL or HUB_CLIENT_SECRET missing: only Hub agent tokens can connect");
    }
    log::info!(
        "hub_auth: login required (issuer {}, client {}, roles {:?}), API on port {}",
        CONFIG.issuer, CONFIG.client_id, CONFIG.roles, CONFIG.api_port
    );
    let app = Router::new()
        .route("/health", get(health))
        .route("/api/login-options", get(login_options))
        .route("/api/oidc/auth", post(oidc_auth))
        .route("/api/oidc/auth-query", get(oidc_query))
        .route("/api/oidc/callback", get(oidc_callback))
        .route("/api/currentUser", post(current_user))
        .route("/api/login", post(password_login))
        .route("/api/logout", post(empty))
        .route("/api/heartbeat", post(empty))
        .route("/api/sysinfo", post(sysinfo))
        .fallback(not_found.into_service());
    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], CONFIG.api_port));
    tokio::spawn(async move {
        if let Err(e) = axum::Server::bind(&addr).serve(app.into_make_service()).await {
            log::error!("hub_auth: API server: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_round_trip() {
        std::env::set_var("PUBLIC_URL", "https://rd.example");
        std::env::set_var("SESSION_KEY_FILE", std::env::temp_dir().join("rd-test-session.key"));
        let u = User {
            sub: "s1".into(),
            email: "a@b.c".into(),
            name: "A".into(),
            role: "employee".into(),
            kind: "session",
        };
        let t = issue_session(&u).unwrap();
        let back = verify_session(&t).unwrap();
        assert_eq!(back.email, "a@b.c");
        assert_eq!(back.role, "employee");
        assert!(verify_session(&format!("{t}x")).is_err());
    }
}
