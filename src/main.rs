mod db;
mod executor;

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Form, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse},
    routing::{get, post},
};
use handlebars::Handlebars;
use rand::RngExt;
use rand::distr::Alphanumeric;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone)]
struct AppState {
    db: sea_orm::DatabaseConnection,
    client: reqwest::Client,
    admin_hash: String,
    templates: Handlebars<'static>,
    limiter: std::sync::Arc<LoginLimiter>,
}

/// Caps failed admin-password attempts per client IP so the single shared
/// password can't be brute-forced (and argon2 verification can't be used as
/// a CPU amplifier) without one noisy client locking out the admin globally.
#[derive(Default)]
struct LoginLimiter {
    failures: std::sync::Mutex<HashMap<String, Vec<std::time::Instant>>>,
}

const MAX_LOGIN_FAILURES: usize = 10;
const LOGIN_FAILURE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
/// Bounds memory if an attacker sprays forged forwarded headers.
const MAX_TRACKED_IPS: usize = 4096;

impl LoginLimiter {
    fn is_locked_out(&self, ip: &str) -> bool {
        let mut map = self.failures.lock().unwrap();
        let now = std::time::Instant::now();
        map.retain(|_, times| {
            times.retain(|t| now.duration_since(*t) < LOGIN_FAILURE_WINDOW);
            !times.is_empty()
        });
        if map.len() > MAX_TRACKED_IPS {
            map.clear();
        }
        map.get(ip).is_some_and(|times| times.len() >= MAX_LOGIN_FAILURES)
    }

    fn record_failure(&self, ip: &str) {
        self.failures
            .lock()
            .unwrap()
            .entry(ip.to_owned())
            .or_default()
            .push(std::time::Instant::now());
    }
}

/// Client IP for rate limiting. Behind Traefik the real client is in
/// `X-Real-IP` / `X-Forwarded-For`; the direct peer is only a fallback for
/// local runs. Only safe when the pod is reachable exclusively through the
/// proxy (standard for k8s ingress), since clients could otherwise forge
/// these headers.
fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if let Some(value) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return value.to_string();
    }
    if let Some(value) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return value.to_string();
    }
    peer.map(|p| p.ip().to_string())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Largest accepted stored/run snippet.
const MAX_CODE_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct CodeWithPassword {
    code: String,
    password: String,
}

#[derive(Deserialize)]
struct CreateForm {
    code: String,
    password: String,
}

#[derive(Serialize)]
struct FlashMessage {
    category: &'static str,
    message: String,
}

#[derive(Serialize)]
struct CreatePage {
    messages: Vec<FlashMessage>,
    errors: BTreeMap<&'static str, String>,
}

#[derive(Deserialize)]
struct DownloadParams {
    file_name: String,
}

#[derive(Serialize)]
struct CreateResponse {
    key: String,
    url: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let mut templates = Handlebars::new();
    templates.register_template_file(
        "create_redirect.html",
        "templates/create_redirect.html",
    )?;

    let state = AppState {
        db: db::connect(&std::env::var("DATABASE_URL")?).await?,
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::limited(5))
            .dns_resolver(executor::PublicResolver)
            .build()?,
        admin_hash: hash_password(&std::env::var("ADMIN_PASSWORD")?),
        templates,
        limiter: std::sync::Arc::new(LoginLimiter::default()),
    };

    let app = Router::new()
        .route("/", get(home).post(create_page))
        .route("/static/{file}", get(static_file))
        .route("/api/handlers", post(create_handler))
        .route("/api/run", post(run_generic))
        .route("/redirect/{key}", get(redirect).head(redirect))
        .route("/download/{key}", get(download).head(download))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8000").await?;
    tracing::info!("listening on {}", listener.local_addr()?);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn hash_password(password: &str) -> String {
    Argon2::default()
        .hash_password(password.as_bytes())
        .expect("argon2 hash")
        .to_string()
}

fn verify_password(hash: &str, password: &str) -> bool {
    Argon2::default()
        .verify_password(password.as_bytes(), hash)
        .is_ok()
}

fn generate_key() -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(12)
        .map(char::from)
        .collect()
}

fn render_create(s: &AppState, page: CreatePage) -> axum::response::Response {
    match s.templates.render("create_redirect.html", &page) {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(%e, "template render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Renders the create page (the old app's home page).
async fn home(State(s): State<AppState>) -> axum::response::Response {
    render_create(
        &s,
        CreatePage {
            messages: Vec::new(),
            errors: BTreeMap::new(),
        },
    )
}

/// Handles a form submission: validates, checks the admin password, stores
/// the handler, and re-renders the create page with flash messages.
async fn create_page(
    State(s): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(form): Form<CreateForm>,
) -> axum::response::Response {
    let ip = client_ip(&headers, Some(peer));
    let mut errors = BTreeMap::new();
    if form.code.trim().is_empty() {
        errors.insert("code", "Code is required.".to_owned());
    }
    if form.password.is_empty() {
        errors.insert("password", "Password is required.".to_owned());
    }
    if form.code.len() > MAX_CODE_BYTES {
        errors.insert("code", "Code is too large.".to_owned());
    }

    let mut messages = Vec::new();
    if s.limiter.is_locked_out(&ip) {
        messages.push(FlashMessage {
            category: "danger",
            message: "Too many failed attempts, please wait a minute.".to_owned(),
        });
    } else if !verify_password(&s.admin_hash, &form.password) {
        s.limiter.record_failure(&ip);
        messages.push(FlashMessage {
            category: "danger",
            message: "The password was not correct, please try again.".to_owned(),
        });
    } else if errors.is_empty() {
        let key = generate_key();
        match db::insert_handler(&s.db, &key, &form.code).await {
            Ok(()) => messages.push(FlashMessage {
                category: "success",
                message: format!(
                    "Redirect successfully created! Your key: <a href='/redirect/{key}'>{key}</a>"
                ),
            }),
            Err(e) => {
                tracing::error!(%e, "insert failed");
                messages.push(FlashMessage {
                    category: "danger",
                    message: "Something went wrong, please try again.".to_owned(),
                });
            }
        }
    }

    render_create(
        &s,
        CreatePage {
            messages,
            errors,
        },
    )
}

/// Serves files from the `static/` directory (styles.css, script.js).
async fn static_file(Path(file): Path<String>) -> axum::response::Response {
    let Some(name) = std::path::Path::new(&file).file_name() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let path = std::path::Path::new("static").join(name);
    let bytes = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(file, %e, "static file read failed");
            return StatusCode::NOT_FOUND.into_response();
        }
    };
    let mime = match path.extension().and_then(|e| e.to_str()) {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    };
    ([(header::CONTENT_TYPE, mime)], bytes).into_response()
}

async fn create_handler(
    State(s): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<CodeWithPassword>,
) -> axum::response::Response {
    let ip = client_ip(&headers, Some(peer));
    if s.limiter.is_locked_out(&ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "too many failed attempts").into_response();
    }
    if !verify_password(&s.admin_hash, &body.password) {
        s.limiter.record_failure(&ip);
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if body.code.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "code is required").into_response();
    }
    if body.code.len() > MAX_CODE_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "code too large").into_response();
    }
    let key = generate_key();
    if let Err(e) = db::insert_handler(&s.db, &key, &body.code).await {
        tracing::error!(%e, "insert failed");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(CreateResponse {
        url: format!("/redirect/{key}"),
        key,
    })
    .into_response()
}

/// Runs stored code and returns its final value as a validated public URL.
async fn resolve_url(s: &AppState, key: &str) -> Result<String, StatusCode> {
    let Some(row) = db::get_handler(&s.db, key).await.map_err(internal)? else {
        return Err(StatusCode::NOT_FOUND);
    };
    let value = executor::run_code(&row.code, &s.client)
        .await
        .map_err(|e| {
            tracing::warn!(key, %e, "handler execution failed");
            StatusCode::BAD_REQUEST
        })?;
    let url = value
        .as_ref()
        .as_str()
        .map(str::to_owned)
        .ok_or(StatusCode::BAD_REQUEST)?;
    executor::validate_public_url(&url)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(url)
}

async fn redirect(State(s): State<AppState>, Path(key): Path<String>) -> impl IntoResponse {
    match resolve_url(&s, &key).await {
        Ok(url) => (StatusCode::FOUND, [(header::LOCATION, url)]).into_response(),
        Err(status) => status.into_response(),
    }
}

async fn download(
    State(s): State<AppState>,
    Path(key): Path<String>,
    Query(params): Query<DownloadParams>,
) -> axum::response::Response {
    let url = match resolve_url(&s, &key).await {
        Ok(url) => url,
        Err(status) => return status.into_response(),
    };

    if executor::validate_public_url(&url).await.is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let resp = match s.client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let media_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
    let bytes = match executor::read_body_capped(resp).await {
        Ok(b) => b,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };

    let filename: String = params
        .file_name
        .chars()
        .filter(|c| !matches!(c, '"' | '/' | '\\' | '\0' | '\n' | '\r'))
        .collect();
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));

    let mut headers = header::HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, media_type);
    headers.insert(header::CONTENT_DISPOSITION, disposition);

    (headers, bytes).into_response()
}

/// General "run this code, give me the output" endpoint.
/// Password-gated — the sandbox is resource-limited but this endpoint is
/// not meant to be public.
async fn run_generic(
    State(s): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<CodeWithPassword>,
) -> axum::response::Response {
    let ip = client_ip(&headers, Some(peer));
    if s.limiter.is_locked_out(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({"error": "too many failed attempts"})),
        )
            .into_response();
    }
    if !verify_password(&s.admin_hash, &body.password) {
        s.limiter.record_failure(&ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "bad password"})),
        )
            .into_response();
    }
    if body.code.len() > MAX_CODE_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "code too large"})),
        )
            .into_response();
    }
    match executor::run_code(&body.code, &s.client).await {
        Ok(value) => (
            StatusCode::OK,
            Json(serde_json::json!({ "result": value.py_repr() })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(%e, "generic run failed");
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "execution failed" })),
            )
                .into_response()
        }
    }
}

fn internal(e: anyhow::Error) -> StatusCode {
    tracing::error!(%e, "database error");
    StatusCode::INTERNAL_SERVER_ERROR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_page_renders() {
        let mut h = Handlebars::new();
        h.register_template_file("create_redirect.html", "templates/create_redirect.html")
            .unwrap();

        let page = CreatePage {
            messages: vec![FlashMessage {
                category: "success",
                message: "Your key: <a href='/redirect/abc123'>abc123</a>".to_owned(),
            }],
            errors: BTreeMap::new(),
        };
        let html = h.render("create_redirect.html", &page).unwrap();
        assert!(html.contains("Create a New Redirect"));
        assert!(html.contains("<a href='/redirect/abc123'>abc123</a>"));
        assert!(html.contains("/static/styles.css"));
        assert!(html.contains("/static/script.js"));
        // CDN resources must carry subresource integrity hashes
        assert_eq!(html.matches("integrity=\"sha512-").count(), 3);
        // the admin password must never be echoed back into the page
        assert!(!html.contains("value="));
    }

    #[test]
    fn create_page_renders_empty() {
        let mut h = Handlebars::new();
        h.register_template_file("create_redirect.html", "templates/create_redirect.html")
            .unwrap();

        let page = CreatePage {
            messages: Vec::new(),
            errors: BTreeMap::new(),
        };
        let html = h.render("create_redirect.html", &page).unwrap();
        assert!(html.contains("Create a New Redirect"));
        assert!(html.contains("<form method=\"POST\">"));
        assert!(html.contains("name=\"password\""));
    }
}
