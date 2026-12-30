//! Web server: JSON API under /api, and the embedded React UI everywhere else.
//!
//! Auth is username + password (argon2) with a random session token in an
//! HttpOnly, SameSite=Strict cookie. State-changing requests must also carry
//! the `X-Relayscout: 1` header, which a cross-site form can't send.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use nostr_sdk::prelude::{Keys, PublicKey, ToBech32};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::crypto;
use crate::db::{Account, Db, SESSION_SECS, User};
use crate::keeper::{Keeper, RunKind};
use crate::settings::{AccountSettings, Settings};
use crate::state::now;
use crate::throttle::Throttle;

const COOKIE: &str = "relayscout_session";
/// With Secure cookies the `__Host-` prefix pins the cookie to this origin.
const COOKIE_SECURE: &str = "__Host-relayscout_session";
const WINDOW: u64 = 15 * 60;
/// Password hashes (argon2) running at once; each takes ~19-128 MiB.
const HASH_SLOTS: usize = 4;
/// Managed accounts per user.
const MAX_ACCOUNTS_PER_USER: usize = 25;
/// Minimum time between manual runs of one account.
const RUN_COOLDOWN_SECS: u64 = 30;
/// Largest request body.
pub const MAX_BODY: usize = 64 * 1024;

#[derive(Clone)]
pub struct Options {
    pub secure_cookies: bool,
    /// Allow plain HTTP from non-localhost addresses (trusted LAN).
    pub allow_http: bool,
    /// Use the last X-Forwarded-For entry as the client address (behind a
    /// reverse proxy that sets it).
    pub trust_proxy: bool,
    /// Explicit hosts the UI may be reached
    /// by. Anything else is refused, which stops DNS rebinding.
    pub allowed_hosts: Vec<String>,
}

#[derive(Clone)]
pub struct App {
    pub db: Arc<Db>,
    pub keeper: Arc<Keeper>,
    opts: Arc<Options>,
    /// Failed logins per client address, and per address + username.
    login_ip: Arc<Throttle>,
    login_user: Arc<Throttle>,
    /// Wrong current passwords per user.
    password_change: Arc<Throttle>,
    /// Wrong vault passphrases (admins only, separate from logins).
    unlock_fails: Arc<Throttle>,
    unlocking: Arc<tokio::sync::Mutex<()>>,
    hash_slots: Arc<tokio::sync::Semaphore>,
    /// Required to create the first admin; printed in the server log.
    pub setup_token: Arc<Mutex<Option<String>>>,
    last_manual_run: Arc<Mutex<HashMap<i64, u64>>>,
}

impl App {
    pub fn new(db: Arc<Db>, keeper: Arc<Keeper>, opts: Options) -> Self {
        let setup_token = match db.user_count() {
            Ok(0) => Some(hex::encode(crypto::random_bytes::<12>())),
            _ => None,
        };
        Self {
            db,
            keeper,
            opts: Arc::new(opts),
            login_ip: Arc::new(Throttle::new(30, WINDOW)),
            login_user: Arc::new(Throttle::new(5, WINDOW)),
            password_change: Arc::new(Throttle::new(5, WINDOW)),
            unlock_fails: Arc::new(Throttle::new(10, WINDOW)),
            unlocking: Default::default(),
            hash_slots: Arc::new(tokio::sync::Semaphore::new(HASH_SLOTS)),
            setup_token: Arc::new(Mutex::new(setup_token)),
            last_manual_run: Default::default(),
        }
    }

    fn cookie_name(&self) -> &'static str {
        if self.opts.secure_cookies {
            COOKIE_SECURE
        } else {
            COOKIE
        }
    }

    /// Run password hashing off the async threads, a few at a time.
    async fn hashing<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> ApiResult<T> {
        let permit = tokio::time::timeout(
            Duration::from_secs(10),
            self.hash_slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "server busy, try again"))?
        .map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "server busy, try again"))?;
        let out = tokio::task::spawn_blocking(move || {
            let _p = permit;
            f()
        })
        .await
        .map_err(|e| anyhow::anyhow!("hashing task: {e}"))?;
        Ok(out)
    }
}

/// The client's address, for rate limiting.
pub struct ClientIp(pub String);

impl FromRequestParts<App> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        if app.opts.trust_proxy
            && let Some(ip) = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .map(|s| s.trim().to_string())
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        {
            return Ok(ClientIp(ip));
        }
        let ip = parts
            .extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_else(|| "unknown".into());
        Ok(ClientIp(ip))
    }
}

// ---------- errors ----------

pub struct ApiError(StatusCode, String);

type ApiResult<T> = Result<T, ApiError>;

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("request failed: {e:#}");
        err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

// ---------- auth extractors ----------

/// A logged-in user.
pub struct Authed(pub User);
/// A logged-in admin.
pub struct Admin(pub User);

impl FromRequestParts<App> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(token) = jar.get(app.cookie_name()).map(|c| c.value().to_string()) else {
            return Err(err(StatusCode::UNAUTHORIZED, "not logged in"));
        };
        let user = app
            .db
            .session_user(&crypto::token_hash(&token))?
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "session expired"))?;
        // Until a temporary password is replaced, only allow changing it.
        // Inside the nested /api router the URI has the prefix stripped.
        let path = parts
            .extensions
            .get::<axum::extract::OriginalUri>()
            .map(|u| u.0.path().to_string())
            .unwrap_or_else(|| parts.uri.path().to_string());
        let path = path.as_str();
        if user.must_change_password
            && !matches!(path, "/api/me" | "/api/me/password" | "/api/logout")
        {
            return Err(err(StatusCode::FORBIDDEN, "password change required"));
        }
        Ok(Authed(user))
    }
}

impl FromRequestParts<App> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        let Authed(u) = Authed::from_request_parts(parts, app).await?;
        if !u.is_admin {
            return Err(err(StatusCode::FORBIDDEN, "admins only"));
        }
        Ok(Admin(u))
    }
}

// ---------- router ----------

pub fn router(app: App) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/setup", get(setup_status).post(setup))
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/me/password", post(change_password))
        .route("/status", get(status))
        .route("/accounts", get(list_accounts).post(create_account))
        .route(
            "/accounts/{id}",
            get(get_account)
                .patch(update_account)
                .delete(delete_account),
        )
        .route("/accounts/{id}/key", put(replace_key))
        .route("/accounts/{id}/run", post(run_account))
        .route("/accounts/{id}/activity", get(account_activity))
        .route("/vault/unlock", post(unlock_vault))
        .route("/discovery", get(discovery))
        .route("/discovery/run", post(run_discovery))
        .route("/activity", get(global_activity))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            axum::routing::patch(update_user).delete(delete_user),
        )
        .route("/users/{id}/reset-password", post(reset_password))
        .fallback(|| async { err(StatusCode::NOT_FOUND, "no such endpoint") })
        .layer(middleware::from_fn_with_state(app.clone(), csrf_guard))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY));
    Router::new()
        .nest("/api", api)
        .fallback(static_files)
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(app.clone(), host_guard))
        .with_state(app)
}

pub async fn serve(bind: &str, app: App) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!("web UI on http://{bind}");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn csrf_guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe
        && req
            .headers()
            .get("x-relayscout")
            .and_then(|v| v.to_str().ok())
            != Some("1")
    {
        return err(StatusCode::FORBIDDEN, "missing X-Relayscout header").into_response();
    }
    if !safe {
        let h = req.headers();
        let scheme = if app.opts.secure_cookies {
            "https"
        } else {
            "http"
        };
        let host = h
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let expected = format!("{scheme}://{host}");
        if h.get("sec-fetch-site")
            .is_some_and(|v| v != "same-origin" && v != "none")
            || h.get_all(header::ORIGIN)
                .iter()
                .any(|v| !v.as_bytes().eq_ignore_ascii_case(expected.as_bytes()))
        {
            return err(StatusCode::FORBIDDEN, "cross-origin request").into_response();
        }
    }
    let mut resp = next.run(req).await;
    // API answers can hold temporary passwords and settings: never cache.
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Refuse requests addressed to unexpected host names. A malicious page can
/// point its own domain at 127.0.0.1 (DNS rebinding) and talk to a local
/// instance as same-origin; it can't make the browser send our Host header.
/// An explicit allowlist replaces the IP and localhost defaults.
async fn host_guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(host) = hosts
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<axum::http::uri::Authority>().ok())
    else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    let name = host.host().trim_matches(['[', ']']).to_ascii_lowercase();
    let allowed = if app.opts.allowed_hosts.is_empty() {
        name == "localhost" || name.parse::<std::net::IpAddr>().is_ok()
    } else {
        app.opts.allowed_hosts.contains(&name)
    };
    if !app.opts.secure_cookies
        && !app.opts.allow_http
        && name != "localhost"
        && !name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if !allowed
        || hosts.next().is_some()
        || host.as_str().contains('@')
        || host.as_str().ends_with(':')
        || (host
            .as_str()
            .rsplit(']')
            .next()
            .is_some_and(|v| v.contains(':'))
            && host.port_u16().is_none())
        || req.uri().authority().is_some_and(|a| a != &host)
    {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    resp
}

// ---------- embedded UI ----------

#[derive(rust_embed::RustEmbed)]
#[folder = "web/dist"]
#[allow_missing = true]
struct Assets;

async fn static_files(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (file, path) = match Assets::get(path).filter(|_| !path.is_empty()) {
        Some(f) => (f, path),
        None => match Assets::get("index.html") {
            Some(f) => (f, "index.html"),
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "relayscout: the web UI was not built into this binary \
                     (run `npm ci && npm run build` in web/, then rebuild)",
                )
                    .into_response();
            }
        },
    };
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, mime.as_ref().to_string()),
            (header::CACHE_CONTROL, cache.to_string()),
        ],
        file.data.into_owned(),
    )
        .into_response()
}

// ---------- session helpers ----------

fn session_cookie(app: &App, token: String) -> Cookie<'static> {
    Cookie::build((app.cookie_name(), token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(app.opts.secure_cookies)
        .max_age(time::Duration::seconds(SESSION_SECS as i64))
        .build()
}

fn start_session(app: &App, jar: CookieJar, user_id: i64, verified: &str) -> ApiResult<CookieJar> {
    let (token, hash) = crypto::new_token();
    app.db.create_session(&hash, user_id, verified)?;
    Ok(jar.add(session_cookie(app, token)))
}

fn check_username(u: &str) -> ApiResult<String> {
    let u = u.trim();
    if !valid_username(u) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "username: 1 to 32 letters, digits, '.', '_' or '-'",
        ));
    }
    Ok(u.to_string())
}

fn valid_username(u: &str) -> bool {
    (1..=32).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn check_password(p: &str) -> ApiResult<()> {
    if p.chars().count() < 10 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "password must be at least 10 characters",
        ));
    }
    if p.len() > 512 {
        return Err(err(StatusCode::BAD_REQUEST, "password is too long"));
    }
    Ok(())
}

fn user_json(u: &User) -> Value {
    json!({
        "id": u.id,
        "username": u.username,
        "is_admin": u.is_admin,
        "must_change_password": u.must_change_password,
        "created_at": u.created_at,
    })
}

// ---------- public ----------

async fn health(State(app): State<App>) -> Response {
    let st = app.keeper.state.read().await;
    let alive = st
        .seeds
        .values()
        .filter(|h| h.consecutive_failures == 0)
        .count();
    // Discovery only counts as failing once it has been tried: right after a
    // first start there is nothing yet, and that is fine.
    let settings = app.keeper.db.settings().unwrap_or_default();
    let (relays_fresh, blossom_fresh) = crate::keeper::discovery_fresh(&st, &settings);
    let discovery_ok = st.last_discovery_attempt.is_none() || (relays_fresh && blossom_fresh);
    let code = if (alive == 0 && !st.seeds.is_empty()) || !discovery_ok {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        code,
        Json(json!({
            "ok": code == StatusCode::OK,
            "seeds_alive": alive,
            "discovery_ok": discovery_ok,
            "relays_sampled": st.sampled_relay_lists,
            "blossom_sampled": st.sampled_blossom_lists,
            "last_discovery": st.last_discovery,
        })),
    )
        .into_response()
}

async fn setup_status(State(app): State<App>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({ "needs_setup": app.db.user_count()? == 0 })))
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct SetupRequest {
    username: String,
    password: String,
    token: String,
}

async fn setup(
    State(app): State<App>,
    ClientIp(ip): ClientIp,
    jar: CookieJar,
    Json(c): Json<SetupRequest>,
) -> ApiResult<(CookieJar, Json<Value>)> {
    let ip_key = format!("setup:{ip}");
    if app.login_ip.blocked(&ip_key) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts, try again later",
        ));
    }
    if app.db.user_count()? > 0 {
        return Err(err(StatusCode::CONFLICT, "setup is already done"));
    }
    let username = check_username(&c.username)?;
    check_password(&c.password)?;
    use subtle::ConstantTimeEq;
    let valid = app
        .setup_token
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(c.token.trim().as_bytes())));
    if !valid {
        app.login_ip.fail(&ip_key);
        return Err(err(
            StatusCode::FORBIDDEN,
            "wrong setup token (it's printed in the server log)",
        ));
    }
    let pw = zeroize::Zeroizing::new(c.password);
    let hash = app.hashing(move || crypto::hash_password(&pw)).await??;
    let Some(id) = app.db.create_user(&username, &hash, true, false, true)? else {
        return Err(err(StatusCode::CONFLICT, "setup is already done"));
    };
    *app.setup_token.lock().unwrap_or_else(|e| e.into_inner()) = None;
    tracing::info!("admin account {username} created");
    let jar = start_session(&app, jar, id, &hash)?;
    let user = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    Ok((jar, Json(user_json(&user))))
}

async fn login(
    State(app): State<App>,
    ClientIp(ip): ClientIp,
    jar: CookieJar,
    Json(c): Json<Credentials>,
) -> ApiResult<(CookieJar, Json<Value>)> {
    let name = c.username.trim().to_ascii_lowercase();
    // Reserve before hashing. Per address, and per address + username:
    // someone guessing elsewhere can't lock a user out of their own logins.
    let ip_key = format!("ip:{ip}");
    let user_key = format!("{ip}|{name}");
    if !app.login_ip.reserve(&ip_key)
        || (valid_username(&name) && !app.login_user.reserve(&user_key))
    {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins, try again in 15 minutes",
        ));
    }
    let wrong = || err(StatusCode::UNAUTHORIZED, "wrong username or password");
    if !valid_username(&name) || c.password.len() > 512 {
        return Err(wrong());
    }
    let user = app.db.user_by_name(&name)?;
    // Verify against a dummy hash for unknown users so timing doesn't tell.
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = user.as_ref().map(|u| u.password_hash.clone());
    let pw = zeroize::Zeroizing::new(c.password);
    let ok = app
        .hashing(move || {
            let stored = hash.as_ref().unwrap_or_else(|| {
                DUMMY.get_or_init(|| {
                    crypto::hash_password("not-a-real-password").unwrap_or_default()
                })
            });
            crypto::verify_password(&pw, stored)
        })
        .await?;
    match user {
        Some(u) if ok => {
            app.login_ip.refund(&ip_key);
            app.login_user.refund(&user_key);
            let jar = start_session(&app, jar, u.id, &u.password_hash)?;
            Ok((jar, Json(user_json(&u))))
        }
        _ => Err(wrong()),
    }
}

async fn logout(State(app): State<App>, jar: CookieJar) -> ApiResult<(CookieJar, StatusCode)> {
    if let Some(c) = jar.get(app.cookie_name()) {
        app.db.delete_session(&crypto::token_hash(c.value()))?;
    }
    // Same attributes as the login cookie: browsers ignore a `__Host-` removal
    // that isn't Secure.
    Ok((
        jar.remove(session_cookie(&app, String::new())),
        StatusCode::NO_CONTENT,
    ))
}

// ---------- me ----------

async fn me(Authed(u): Authed) -> Json<Value> {
    Json(user_json(&u))
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
}

async fn change_password(
    State(app): State<App>,
    jar: CookieJar,
    Authed(u): Authed,
    Json(p): Json<PasswordChange>,
) -> ApiResult<Json<Value>> {
    let key = format!("user:{}", u.id);
    if !app.password_change.reserve(&key) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many wrong passwords, try again in 15 minutes",
        ));
    }
    check_password(&p.new)?;
    if p.new == p.current {
        return Err(err(StatusCode::BAD_REQUEST, "pick a different password"));
    }
    let current = zeroize::Zeroizing::new(p.current);
    let new = zeroize::Zeroizing::new(p.new);
    let stored = u.password_hash.clone();
    let hashed = app
        .hashing(move || {
            if crypto::verify_password(&current, &stored) {
                crypto::hash_password(&new).map(Some)
            } else {
                Ok(None)
            }
        })
        .await??;
    let Some(hash) = hashed else {
        return Err(err(StatusCode::BAD_REQUEST, "current password is wrong"));
    };
    app.password_change.clear(&key);

    // Sign out other sessions.
    let keep = jar
        .get(app.cookie_name())
        .map(|c| crypto::token_hash(c.value()));
    app.db.set_password(&u, &hash, false, keep.as_deref())?;
    let u = app
        .db
        .user(u.id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    Ok(Json(user_json(&u)))
}

// ---------- status ----------

async fn status(State(app): State<App>, Authed(u): Authed) -> ApiResult<Json<Value>> {
    let settings = app.db.settings()?;
    let st = app.keeper.state.read().await;
    let seeds: Vec<Value> = settings
        .seeds
        .iter()
        .map(|url| {
            let h = st.seeds.get(url);
            json!({
                "url": url,
                "alive": h.map(|h| h.consecutive_failures == 0),
                "consecutive_failures": h.map(|h| h.consecutive_failures).unwrap_or(0),
                "last_ok": h.and_then(|h| h.last_ok),
                "last_error": h.and_then(|h| h.last_error.clone()),
            })
        })
        .collect();
    let usable = |m: &std::collections::BTreeMap<String, crate::state::Health>| {
        m.values()
            .filter(|h| h.ineligible.is_none() && h.last_result() == Some(true))
            .count()
    };
    let accounts = app.db.accounts((!u.is_admin).then_some(u.id))?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "publishing_enabled": settings.publishing_enabled,
        "seeds": seeds,
        "last_discovery": st.last_discovery,
        "last_probe": st.last_probe,
        "next_discovery": st.last_discovery.map(|t| t + settings.discovery_hours * 3600),
        "known_relays": st.relay_popularity.len(),
        "known_blossom": st.blossom_popularity.len(),
        "usable_relays": usable(&st.relays),
        "usable_blossom": usable(&st.blossom),
        "sampled_relay_lists": st.sampled_relay_lists,
        "sampled_blossom_lists": st.sampled_blossom_lists,
        "worker": app.keeper.current_activity().map(|(what, acct)| {
            // Other users' account labels stay private.
            let mine = acct.is_none_or(|id| u.is_admin || owned(&app, &u, id).is_ok());
            if mine { what } else { "working on another user's account".to_string() }
        }),
        "vault_locked": app.keeper.vault().is_locked(),
        "vault_protected": app.keeper.vault().is_protected(),
        "accounts": accounts.len(),
    })))
}

// ---------- accounts ----------

fn account_json(app: &App, a: &Account, owner: Option<&str>) -> Value {
    let npub = PublicKey::from_hex(&a.pubkey)
        .ok()
        .and_then(|p| p.to_bech32().ok())
        .unwrap_or_default();
    json!({
        "id": a.id,
        "label": a.label,
        "pubkey": a.pubkey,
        "npub": npub,
        "owner": owner,
        "user_id": a.user_id,
        "settings": a.settings,
        "state": a.state,
        "next_run_at": a.next_run_at,
        "created_at": a.created_at,
        "busy": app.keeper.busy_accounts().contains(&a.id),
    })
}

/// Load an account the user may see: their own, or any for admins.
fn owned(app: &App, u: &User, id: i64) -> ApiResult<Account> {
    match app.db.account(id)? {
        Some(a) if a.user_id == u.id || u.is_admin => Ok(a),
        _ => Err(err(StatusCode::NOT_FOUND, "no such account")),
    }
}

fn owner_names(app: &App) -> ApiResult<HashMap<i64, String>> {
    Ok(app
        .db
        .users()?
        .into_iter()
        .map(|u| (u.id, u.username))
        .collect())
}

async fn list_accounts(State(app): State<App>, Authed(u): Authed) -> ApiResult<Json<Value>> {
    let names = owner_names(&app)?;
    let list: Vec<Value> = app
        .db
        .accounts((!u.is_admin).then_some(u.id))?
        .iter()
        .map(|a| account_json(&app, a, names.get(&a.user_id).map(String::as_str)))
        .collect();
    Ok(Json(Value::Array(list)))
}

async fn get_account(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let a = owned(&app, &u, id)?;
    let names = owner_names(&app)?;
    Ok(Json(account_json(
        &app,
        &a,
        names.get(&a.user_id).map(String::as_str),
    )))
}

#[derive(Deserialize)]
struct NewAccount {
    label: String,
    #[serde(deserialize_with = "secret_string")]
    nsec: zeroize::Zeroizing<String>,
}

fn secret_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<zeroize::Zeroizing<String>, D::Error> {
    String::deserialize(d).map(zeroize::Zeroizing::new)
}

fn parse_key(s: &str) -> ApiResult<Keys> {
    Keys::parse(s.trim()).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "that isn't a valid private key (nsec1... or 64 hex characters)",
        )
    })
}

fn require_unlocked(app: &App) -> ApiResult<()> {
    if app.keeper.vault().is_locked() {
        return Err(err(
            StatusCode::LOCKED,
            "the key vault is locked: an admin must unlock it first",
        ));
    }
    Ok(())
}

fn spawn_run(app: &App, ids: Vec<i64>, kind: RunKind) {
    let keeper = app.keeper.clone();
    tokio::spawn(async move {
        if let Err(e) = keeper.run(&ids, kind, false).await {
            tracing::error!("run failed: {e:#}");
        }
    });
}

async fn create_account(
    State(app): State<App>,
    Authed(u): Authed,
    Json(n): Json<NewAccount>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let label = n.label.trim();
    if label.is_empty() || label.len() > 64 {
        return Err(err(StatusCode::BAD_REQUEST, "name: 1 to 64 characters"));
    }
    require_unlocked(&app)?;
    if !u.is_admin && app.db.accounts(Some(u.id))?.len() >= MAX_ACCOUNTS_PER_USER {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_ACCOUNTS_PER_USER} accounts per user"),
        ));
    }
    let raw = n.nsec;
    let keys = parse_key(&raw)?;
    let pk = keys.public_key().to_hex();
    if app.db.account_by_pubkey(&pk)?.is_some() {
        return Err(err(
            StatusCode::CONFLICT,
            "this key is already managed here",
        ));
    }
    let nsec = zeroize::Zeroizing::new(
        keys.secret_key()
            .to_bech32()
            .map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    let blob = app.keeper.vault().seal(&nsec, &pk)?;
    let id = app
        .db
        .create_account(u.id, label, &pk, &blob, &AccountSettings::default())?;
    app.db
        .log(Some(id), "info", &format!("added by {}", u.username));
    // First look right away (a dry run: publishing starts off).
    let ids = app.keeper.enqueue(&[id]);
    spawn_run(&app, ids, RunKind::Scheduled);
    let a = app
        .db
        .account(id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    Ok((
        StatusCode::CREATED,
        Json(account_json(&app, &a, Some(&u.username))),
    ))
}

#[derive(Deserialize)]
struct AccountUpdate {
    label: Option<String>,
    settings: Option<AccountSettings>,
}

async fn update_account(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
    Json(up): Json<AccountUpdate>,
) -> ApiResult<Json<Value>> {
    let a = owned(&app, &u, id)?;
    let label = match up.label {
        Some(l) if !l.trim().is_empty() && l.trim().len() <= 64 => l.trim().to_string(),
        Some(_) => return Err(err(StatusCode::BAD_REQUEST, "name: 1 to 64 characters")),
        None => a.label.clone(),
    };
    let settings = match up.settings {
        Some(s) => s.validated().map_err(|m| err(StatusCode::BAD_REQUEST, m))?,
        None => a.settings.clone(),
    };
    // A new interval counts from the last run.
    let next = if settings.interval_hours != a.settings.interval_hours {
        a.state
            .last_reconcile
            .map(|t| t + settings.interval_hours * 3600)
            .unwrap_or(0)
    } else {
        a.next_run_at
    };
    app.db
        .update_account_settings(&a, &label, &settings, next)?;
    if settings.publish != a.settings.publish {
        app.db.log(
            Some(id),
            "info",
            &format!(
                "{} turned publishing {}",
                u.username,
                if settings.publish { "on" } else { "off" }
            ),
        );
    }
    let a = app
        .db
        .account(id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    let names = owner_names(&app)?;
    Ok(Json(account_json(
        &app,
        &a,
        names.get(&a.user_id).map(String::as_str),
    )))
}

#[derive(Deserialize)]
struct KeyReplace {
    #[serde(deserialize_with = "secret_string")]
    nsec: zeroize::Zeroizing<String>,
}

/// Re-enter the key (same pubkey), e.g. after the master key was lost.
async fn replace_key(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
    Json(k): Json<KeyReplace>,
) -> ApiResult<StatusCode> {
    let a = owned(&app, &u, id)?;
    require_unlocked(&app)?;
    let raw = k.nsec;
    let keys = parse_key(&raw)?;
    if keys.public_key().to_hex() != a.pubkey {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "that key belongs to a different pubkey",
        ));
    }
    let nsec = zeroize::Zeroizing::new(
        keys.secret_key()
            .to_bech32()
            .map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    app.db
        .replace_account_key(&a, &app.keeper.vault().seal(&nsec, &a.pubkey)?)?;
    app.db.log(
        Some(id),
        "info",
        &format!("key re-entered by {}", u.username),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_account(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let a = owned(&app, &u, id)?;
    app.db.delete_account(&a)?;
    app.db.log(
        None,
        "info",
        &format!("{} removed account {}", u.username, a.label),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RunRequest {
    #[serde(default)]
    preview: bool,
}

async fn run_account(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
    Json(r): Json<RunRequest>,
) -> ApiResult<StatusCode> {
    let a = owned(&app, &u, id)?;
    require_unlocked(&app)?;
    {
        let mut last = app
            .last_manual_run
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(t) = last.get(&a.id)
            && now().saturating_sub(*t) < RUN_COOLDOWN_SECS
        {
            return Err(err(
                StatusCode::TOO_MANY_REQUESTS,
                "this account just ran, wait a moment",
            ));
        }
        last.insert(a.id, now());
    }
    let ids = app.keeper.enqueue(&[a.id]);
    if ids.is_empty() {
        return Err(err(StatusCode::CONFLICT, "already running"));
    }
    let kind = if r.preview {
        RunKind::Preview
    } else {
        RunKind::Manual
    };
    spawn_run(&app, ids, kind);
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<i64>,
}

async fn account_activity(
    State(app): State<App>,
    Authed(u): Authed,
    Path(id): Path<i64>,
    Query(q): Query<Limit>,
) -> ApiResult<Json<Value>> {
    let a = owned(&app, &u, id)?;
    let rows = app
        .db
        .activity(Some(&[a.id]), q.limit.unwrap_or(100).clamp(1, 500))?;
    Ok(Json(
        serde_json::to_value(rows).map_err(anyhow::Error::from)?,
    ))
}

async fn global_activity(
    State(app): State<App>,
    Admin(_): Admin,
    Query(q): Query<Limit>,
) -> ApiResult<Json<Value>> {
    let rows = app
        .db
        .activity(None, q.limit.unwrap_or(100).clamp(1, 500))?;
    Ok(Json(
        serde_json::to_value(rows).map_err(anyhow::Error::from)?,
    ))
}

// ---------- vault ----------

#[derive(Deserialize)]
struct Unlock {
    #[serde(deserialize_with = "secret_string")]
    passphrase: zeroize::Zeroizing<String>,
}

async fn unlock_vault(
    State(app): State<App>,
    Admin(u): Admin,
    Json(b): Json<Unlock>,
) -> ApiResult<Json<Value>> {
    const KEY: &str = "vault";
    if !app.keeper.vault().is_locked() {
        return Ok(Json(json!({ "locked": false })));
    }
    // One attempt at a time, so parallel requests can't multiply guesses.
    let Ok(_one) = app.unlocking.try_lock() else {
        return Err(err(
            StatusCode::CONFLICT,
            "an unlock is already in progress",
        ));
    };
    if app.unlock_fails.blocked(KEY) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many wrong passphrases, try again in 15 minutes",
        ));
    }
    let keeper = app.keeper.clone();
    let pass = b.passphrase;
    let res = app
        .hashing(move || keeper.vault().unlock(&pass, |v| keeper.verify_vault(v)))
        .await?;
    match res {
        Ok(()) => {
            app.unlock_fails.clear(KEY);
            tracing::info!("vault unlocked by {}", u.username);
            app.db.log(
                None,
                "info",
                &format!("{} unlocked the key vault", u.username),
            );
            Ok(Json(json!({ "locked": false })))
        }
        Err(e) => {
            app.unlock_fails.fail(KEY);
            app.db.log(
                None,
                "warn",
                &format!("{} tried to unlock the key vault: {e}", u.username),
            );
            Err(err(StatusCode::BAD_REQUEST, "wrong passphrase"))
        }
    }
}

// ---------- discovery ----------

async fn discovery(State(app): State<App>, Authed(u): Authed) -> ApiResult<Json<Value>> {
    let settings = app.db.settings()?;
    // Non-admins see what discovery found plus their own accounts' entries,
    // not URLs other users pinned (or their probe errors).
    let visible: Option<std::collections::BTreeSet<String>> = if u.is_admin {
        None
    } else {
        let mut v = std::collections::BTreeSet::new();
        for a in app.db.accounts(Some(u.id))? {
            for l in [&a.settings.relays, &a.settings.blossom] {
                v.extend(l.always.iter().cloned());
                v.extend(l.starter.iter().cloned());
            }
            v.extend(a.state.current_relays.iter().cloned());
            v.extend(a.state.current_blossom.iter().cloned());
            v.extend(a.state.planned_relays.iter().cloned());
            v.extend(a.state.planned_blossom.iter().cloned());
        }
        Some(v)
    };
    let st = app.keeper.state.read().await;
    let rows = |pop: &std::collections::BTreeMap<String, usize>,
                health: &std::collections::BTreeMap<String, crate::state::Health>,
                excluded: &dyn Fn(&str) -> bool| {
        let mut urls: std::collections::BTreeSet<&String> = pop.keys().collect();
        urls.extend(
            health
                .keys()
                .filter(|k| visible.as_ref().is_none_or(|v| v.contains(*k))),
        );
        let mut v: Vec<Value> = urls
            .into_iter()
            .map(|u| {
                let h = health.get(u);
                json!({
                    "url": u,
                    "popularity": pop.get(u).copied().unwrap_or(0),
                    "probed": h.is_some(),
                    "ok": h.and_then(|h| h.last_result()),
                    "uptime": h.and_then(|h| h.success_rate()),
                    "checks": h.map(|h| h.history.len()).unwrap_or(0),
                    "rtt_ms": h.and_then(|h| h.last_rtt_ms),
                    "last_checked": h.map(|h| h.last_checked),
                    "last_error": h.and_then(|h| h.last_error.clone()),
                    "ineligible": h.and_then(|h| h.ineligible.clone()),
                    "excluded": excluded(u),
                })
            })
            .collect();
        v.sort_by(|a, b| {
            b["popularity"]
                .as_u64()
                .cmp(&a["popularity"].as_u64())
                .then_with(|| a["url"].as_str().cmp(&b["url"].as_str()))
        });
        v
    };
    let relay_ex = |u: &str| {
        crate::urls::listed(u, &settings.exclude_relays, crate::urls::relay)
            || crate::urls::listed(u, &settings.seeds, crate::urls::relay)
    };
    let blossom_ex =
        |u: &str| crate::urls::listed(u, &settings.exclude_blossom, crate::urls::blossom);
    Ok(Json(json!({
        "last_discovery": st.last_discovery,
        "last_probe": st.last_probe,
        "sampled_relay_lists": st.sampled_relay_lists,
        "sampled_blossom_lists": st.sampled_blossom_lists,
        "sample_mode": st.sample_mode,
        "trusted_authors": st.trusted_authors,
        "relays": rows(&st.relay_popularity, &st.relays, &relay_ex),
        "blossom": rows(&st.blossom_popularity, &st.blossom, &blossom_ex),
    })))
}

async fn run_discovery(State(app): State<App>, Admin(u): Admin) -> ApiResult<StatusCode> {
    if app.keeper.current_activity().is_some() {
        return Err(err(
            StatusCode::CONFLICT,
            "the worker is busy, try again shortly",
        ));
    }
    app.db
        .log(None, "info", &format!("{} started discovery", u.username));
    let keeper = app.keeper.clone();
    tokio::spawn(async move {
        if let Err(e) = keeper.run(&[], RunKind::Manual, true).await {
            tracing::error!("discovery failed: {e:#}");
        }
    });
    Ok(StatusCode::ACCEPTED)
}

// ---------- settings ----------

async fn get_settings(State(app): State<App>, Admin(_): Admin) -> ApiResult<Json<Settings>> {
    Ok(Json(app.db.settings()?))
}

async fn put_settings(
    State(app): State<App>,
    Admin(u): Admin,
    Json(s): Json<Settings>,
) -> ApiResult<Json<Settings>> {
    let old = app.db.settings()?;
    let s = s.validated().map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    app.db.save_settings(&s)?;
    if old.publishing_enabled != s.publishing_enabled {
        app.db.log(
            None,
            "warn",
            &format!(
                "{} turned publishing {} for everyone",
                u.username,
                if s.publishing_enabled { "on" } else { "off" }
            ),
        );
    } else {
        app.db
            .log(None, "info", &format!("{} changed settings", u.username));
    }
    Ok(Json(s))
}

// ---------- users ----------

async fn list_users(State(app): State<App>, Admin(_): Admin) -> ApiResult<Json<Value>> {
    let accounts = app.db.accounts(None)?;
    let list: Vec<Value> = app
        .db
        .users()?
        .iter()
        .map(|u| {
            let mut v = user_json(u);
            v["accounts"] = json!(accounts.iter().filter(|a| a.user_id == u.id).count());
            v
        })
        .collect();
    Ok(Json(Value::Array(list)))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    #[serde(default)]
    is_admin: bool,
}

async fn create_user(
    State(app): State<App>,
    Admin(admin): Admin,
    Json(n): Json<NewUser>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let username = check_username(&n.username)?;
    if app.db.user_by_name(&username)?.is_some() {
        return Err(err(StatusCode::CONFLICT, "that username is taken"));
    }
    let password = crypto::random_password();
    let pw = password.clone();
    let hash = app.hashing(move || crypto::hash_password(&pw)).await??;
    let id = app
        .db
        .create_user(&username, &hash, n.is_admin, true, false)?
        .ok_or_else(|| anyhow::anyhow!("insert failed"))?;
    app.db.log(
        None,
        "info",
        &format!("{} created user {username}", admin.username),
    );
    let u = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    let mut v = user_json(&u);
    v["temporary_password"] = json!(password);
    Ok((StatusCode::CREATED, Json(v)))
}

#[derive(Deserialize)]
struct UserUpdate {
    is_admin: Option<bool>,
}

async fn update_user(
    State(app): State<App>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
    Json(up): Json<UserUpdate>,
) -> ApiResult<Json<Value>> {
    let u = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such user"))?;
    if let Some(is_admin) = up.is_admin {
        if !is_admin && u.is_admin && app.db.admin_count()? <= 1 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "there must be at least one admin",
            ));
        }
        app.db.set_admin(id, is_admin)?;
        app.db.log(
            None,
            "info",
            &format!(
                "{} {} admin rights for {}",
                admin.username,
                if is_admin { "granted" } else { "removed" },
                u.username
            ),
        );
    }
    let u = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "record changed"))?;
    Ok(Json(user_json(&u)))
}

async fn delete_user(
    State(app): State<App>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if id == admin.id {
        return Err(err(StatusCode::BAD_REQUEST, "you can't delete yourself"));
    }
    let u = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such user"))?;
    app.db.delete_user(id)?;
    app.db.log(
        None,
        "info",
        &format!(
            "{} deleted user {} and their accounts",
            admin.username, u.username
        ),
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn reset_password(
    State(app): State<App>,
    Admin(admin): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let u = app
        .db
        .user(id)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such user"))?;
    let password = crypto::random_password();
    let pw = password.clone();
    let hash = app.hashing(move || crypto::hash_password(&pw)).await??;
    app.db.set_password(&u, &hash, true, None)?;
    app.db.log(
        None,
        "info",
        &format!("{} reset the password of {}", admin.username, u.username),
    );
    Ok(Json(json!({ "temporary_password": password })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn opts() -> Options {
        Options {
            secure_cookies: false,
            allow_http: false,
            trust_proxy: false,
            allowed_hosts: vec![
                "relayscout.example.org".into(),
                "localhost".into(),
                "::1".into(),
                "127.0.0.1".into(),
            ],
        }
    }

    fn app() -> App {
        let db = Arc::new(Db::memory().unwrap());
        let vault = Arc::new(crate::crypto::Vault::from_key(
            &crate::crypto::random_bytes(),
        ));
        let keeper = Arc::new(Keeper::new(db.clone(), vault).unwrap());
        App::new(db, keeper, opts())
    }

    fn token(a: &App) -> String {
        a.setup_token.lock().unwrap().clone().unwrap()
    }

    async fn setup_admin(a: &App, r: &Router) -> String {
        let resp = r
            .clone()
            .oneshot(post(
                "/api/setup",
                json!({"username": "admin", "password": "long enough pw", "token": token(a)}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        cookie_of(&resp)
    }

    fn post(path: &str, body: Value, cookie: Option<&str>) -> HttpRequest<Body> {
        let mut b = HttpRequest::post(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("x-relayscout", "1");
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        b.body(Body::from(body.to_string())).unwrap()
    }

    fn cookie_of(resp: &Response) -> String {
        resp.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn setup_login_and_permissions() {
        let a = app();
        let r = router(a.clone());

        // Setup needs the token from the server log.
        let resp = r
            .clone()
            .oneshot(post(
                "/api/setup",
                json!({"username": "evil", "password": "long enough pw", "token": "guess"}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // Setup once.
        let admin_cookie = setup_admin(&a, &r).await;
        let resp = r
            .clone()
            .oneshot(post(
                "/api/setup",
                json!({"username": "evil", "password": "long enough pw", "token": "x"}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        // No CSRF header: refused.
        let resp = r
            .clone()
            .oneshot(
                HttpRequest::post("/api/users")
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("cookie", &admin_cookie)
                    .body(Body::from(json!({"username": "bob"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Admin creates bob, who must change their password first.
        let resp = r
            .clone()
            .oneshot(post(
                "/api/users",
                json!({"username": "bob"}),
                Some(&admin_cookie),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let temp = body["temporary_password"].as_str().unwrap().to_string();

        let resp = r
            .clone()
            .oneshot(post(
                "/api/login",
                json!({"username": "bob", "password": temp}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bob = cookie_of(&resp);
        let resp = r
            .clone()
            .oneshot(
                HttpRequest::get("/api/accounts")
                    .header("host", "localhost")
                    .header("cookie", &bob)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "must change password");

        let resp = r
            .clone()
            .oneshot(post(
                "/api/me/password",
                json!({"current": temp, "new": "bobs new password"}),
                Some(&bob),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Bob is not an admin.
        let resp = r
            .clone()
            .oneshot(
                HttpRequest::get("/api/settings")
                    .header("host", "localhost")
                    .header("cookie", &bob)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Bob can't see the admin's account.
        let admin_id = a.db.user_by_name("admin").unwrap().unwrap().id;
        let acct =
            a.db.create_account(admin_id, "x", "ab", b"x", &AccountSettings::default())
                .unwrap();
        let resp = r
            .clone()
            .oneshot(
                HttpRequest::get(format!("/api/accounts/{acct}"))
                    .header("host", "localhost")
                    .header("cookie", &bob)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Wrong password, unauthenticated.
        let resp = r
            .clone()
            .oneshot(post(
                "/api/login",
                json!({"username": "bob", "password": "nope nope nope"}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = r
            .oneshot(
                HttpRequest::get("/api/accounts")
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn adding_an_account_stores_the_key_encrypted() {
        let a = app();
        let r = router(a.clone());
        let c = setup_admin(&a, &r).await;
        let keys = Keys::generate();
        let nsec = keys.secret_key().to_bech32().unwrap();
        let resp = r
            .clone()
            .oneshot(post(
                "/api/accounts",
                json!({"label": "me", "nsec": nsec}),
                Some(&c),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&body).contains(&nsec),
            "the key is never sent back"
        );
        let stored =
            a.db.account_by_pubkey(&keys.public_key().to_hex())
                .unwrap()
                .unwrap();
        assert!(!String::from_utf8_lossy(&stored.nsec_enc).contains("nsec"));
        // Same key again: conflict.
        let resp = r
            .oneshot(post(
                "/api/accounts",
                json!({"label": "again", "nsec": nsec}),
                Some(&c),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn locked_vault_refuses_keys_and_runs() {
        let db = Arc::new(Db::memory().unwrap());
        let vault = Arc::new(crate::crypto::Vault::locked(std::path::PathBuf::from(
            "/nonexistent/master.key",
        )));
        let keeper = Arc::new(Keeper::new(db.clone(), vault).unwrap());
        let a = App::new(db, keeper, opts());
        let r = router(a.clone());
        let c = setup_admin(&a, &r).await;
        let nsec = Keys::generate().secret_key().to_bech32().unwrap();
        let resp = r
            .clone()
            .oneshot(post(
                "/api/accounts",
                json!({"label": "me", "nsec": nsec}),
                Some(&c),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::LOCKED);
        let resp = r
            .oneshot(
                HttpRequest::get("/api/status")
                    .header("host", "localhost")
                    .header("cookie", &c)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["vault_locked"], json!(true));
    }

    #[tokio::test]
    async fn login_throttle_is_per_client_and_bounded() {
        let a = app();
        let r = router(a.clone());
        setup_admin(&a, &r).await;
        let login = |user: &str, pw: &str| {
            post(
                "/api/login",
                json!({"username": user, "password": pw}),
                None,
            )
        };
        // A huge username is refused without hashing and not stored.
        let big = "x".repeat(50_000);
        let resp = r.clone().oneshot(login(&big, "nope")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(a.login_user.len() == 0);
        // A crafted name can't touch the vault's counter.
        for _ in 0..12 {
            r.clone().oneshot(login("\u{0}vault", "x")).await.unwrap();
        }
        assert!(!a.unlock_fails.blocked("vault"));
        // Five wrong passwords block this client for "admin"...
        for _ in 0..5 {
            let resp = r
                .clone()
                .oneshot(login("admin", "wrong password"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let resp = r
            .clone()
            .oneshot(login("admin", "long enough pw"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        // ...but not the admin elsewhere.
        let mut req = login("admin", "long enough pw");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [203, 0, 113, 9],
                4000,
            ))));
        let resp = r.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // Guessing from many addresses can't lock the admin out either.
        let from = |user: &str, pw: &str, last: u8| {
            let mut req = login(user, pw);
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(SocketAddr::from((
                    [198, 51, 100, last],
                    4000,
                ))));
            req
        };
        for n in 0..35u8 {
            r.clone()
                .oneshot(from("admin", "wrong password", 1 + n / 5))
                .await
                .unwrap();
        }
        let resp = r
            .clone()
            .oneshot(from("admin", "long enough pw", 200))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_hosts_and_big_bodies_are_refused() {
        let a = app();
        let r = router(a.clone());
        for (host, ok) in [
            ("127.0.0.1:8787", true),
            ("localhost:8787", true),
            ("[::1]:8787", true),
            ("relayscout.example.org", false),
            ("evil.example.com", false),
        ] {
            let resp = r
                .clone()
                .oneshot(
                    HttpRequest::get("/api/setup")
                        .header("host", host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status() == StatusCode::OK, ok, "{host}");
        }
        let resp = r
            .clone()
            .oneshot(post(
                "/api/login",
                json!({"username": "a", "password": "b".repeat(MAX_BODY)}),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let resp = r
            .oneshot(
                HttpRequest::get("/api/setup")
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn oversized_lists_are_refused() {
        let a = app();
        let r = router(a.clone());
        let c = setup_admin(&a, &r).await;
        let nsec = Keys::generate().secret_key().to_bech32().unwrap();
        let resp = r
            .clone()
            .oneshot(post(
                "/api/accounts",
                json!({"label": "me", "nsec": nsec}),
                Some(&c),
            ))
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let id = body["id"].as_i64().unwrap();
        let mut settings = body["settings"].clone();
        settings["relays"]["always"] = json!(
            (0..60)
                .map(|i| format!("wss://r{i}.example.com"))
                .collect::<Vec<_>>()
        );
        let resp = r
            .oneshot(
                HttpRequest::patch(format!("/api/accounts/{id}"))
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("x-relayscout", "1")
                    .header("cookie", &c)
                    .body(Body::from(json!({"settings": settings}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reject_cross_origin_and_missing_or_unlisted_host() {
        let a = app();
        let r = router(a);
        for (key, value) in [
            ("origin", "http://evil.example"),
            ("sec-fetch-site", "same-site"),
            ("origin", "https://localhost"),
        ] {
            let mut req = post("/api/login", json!({}), None);
            req.headers_mut()
                .insert(key, HeaderValue::from_static(value));
            assert_eq!(
                r.clone().oneshot(req).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        for request in [
            HttpRequest::get("/api/setup"),
            HttpRequest::get("/api/setup").header("host", "127.0.0.2"),
        ] {
            assert_eq!(
                r.clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::MISDIRECTED_REQUEST
            );
        }
    }

    #[tokio::test]
    async fn plain_http_lan_host_needs_the_switch() {
        let get = |host: &'static str| {
            HttpRequest::get("/api/setup")
                .header("host", host)
                .body(Body::empty())
                .unwrap()
        };
        let mut a = app();
        Arc::make_mut(&mut a.opts).allowed_hosts = vec!["192.168.1.5".into()];
        assert_eq!(
            router(a.clone())
                .oneshot(get("192.168.1.5:8787"))
                .await
                .unwrap()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        Arc::make_mut(&mut a.opts).allow_http = true;
        assert_ne!(
            router(a.clone())
                .oneshot(get("192.168.1.5:8787"))
                .await
                .unwrap()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        // The switch doesn't widen the allowlist.
        assert_eq!(
            router(a)
                .oneshot(get("192.168.1.6:8787"))
                .await
                .unwrap()
                .status(),
            StatusCode::MISDIRECTED_REQUEST
        );
    }

    #[tokio::test]
    async fn secure_cookie_and_exact_origin() {
        let mut a = app();
        Arc::make_mut(&mut a.opts).secure_cookies = true;
        let cookie = session_cookie(&a, "test".into());
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        let mut req = post("/api/logout", json!({}), None);
        req.headers_mut()
            .insert("host", HeaderValue::from_static("relayscout.example.org"));
        req.headers_mut().insert(
            "origin",
            HeaderValue::from_static("https://relayscout.example.org"),
        );
        assert_eq!(
            router(a).oneshot(req).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn logout_removal_matches_the_login_cookie() {
        for secure in [true, false] {
            let mut a = app();
            Arc::make_mut(&mut a.opts).secure_cookies = secure;
            let login = format!("{}=token", a.cookie_name());
            let resp = router(a)
                .oneshot(post("/api/logout", json!({}), Some(&login)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
            let c = Cookie::parse(resp.headers()["set-cookie"].to_str().unwrap()).unwrap();
            assert_eq!(c.value(), "");
            assert_eq!(c.max_age(), Some(time::Duration::ZERO));
            assert_eq!(c.path(), Some("/"));
            assert_eq!(c.http_only(), Some(true));
            assert_eq!(c.secure().unwrap_or(false), secure);
        }
    }
}
