// `rbw serve`: a local REST API over the vault, for scripts. It is a thin
// layer: every request becomes one call on a `Backend` (the real one, in
// `serve_data.rs`, talks to the agent like any other rbw command), so the
// server holds no keys and no secrets of its own. See docs/serve.md.
//
// Safety, in the order a request meets it:
//   - it listens on a unix socket (0600) or a loopback TCP port; anything
//     else needs `--insecure-bind`;
//   - on TCP the Host header must name the address it was bound to
//     (against DNS rebinding);
//   - every request needs the bearer token (compared in constant time);
//   - bodies are limited to 1 MiB, only a few requests run at once, and
//     each one has a time limit;
//   - with `--redact`, no response carries a secret, and the endpoints
//     whose only product is a secret (TOTP codes, generated passwords)
//     are refused;
//   - nothing but method, path and status is logged, never a query string
//     or a body.

use super::*;

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{body::Bytes, Router};
use serde_json::{json, Value};

const MAX_BODY: usize = 1024 * 1024;
const MAX_IN_FLIGHT: usize = 8;
const MIN_TOKEN_LEN: usize = 16;

// ---------------------------------------------------------------------
// What the server does to the vault

pub trait Backend: Send + Sync + 'static {
    fn status(&self) -> Value;
    fn sync(&self) -> anyhow::Result<()>;
    fn lock(&self) -> anyhow::Result<()>;
    fn list_items(
        &self,
        search: Option<&str>,
        folder_id: Option<&str>,
        trash: bool,
    ) -> anyhow::Result<Vec<DecryptedCipher>>;
    fn get_item(&self, id: &str) -> anyhow::Result<DecryptedCipher>;
    fn add_item(&self, cipher: &EditableCipher) -> anyhow::Result<String>;
    fn edit_item(
        &self,
        id: &str,
        cipher: EditableCipher,
    ) -> anyhow::Result<()>;
    fn delete_item(&self, id: &str, permanent: bool) -> anyhow::Result<()>;
    fn restore_item(&self, id: &str) -> anyhow::Result<()>;
    fn totp(&self, id: &str) -> anyhow::Result<String>;
    fn folders(&self) -> anyhow::Result<Vec<FolderInfo>>;
    fn folder_create(&self, name: &str) -> anyhow::Result<String>;
    fn folder_rename(
        &self,
        folder: &str,
        name: &str,
    ) -> anyhow::Result<FolderInfo>;
    fn folder_delete(&self, folder: &str) -> anyhow::Result<FolderInfo>;
    fn generate(
        &self,
        flags: &rbw::pwgen::GenFlags,
    ) -> anyhow::Result<String>;
}

struct VaultBackend;

impl Backend for VaultBackend {
    fn status(&self) -> Value {
        serve_status()
    }
    fn sync(&self) -> anyhow::Result<()> {
        serve_sync()
    }
    fn lock(&self) -> anyhow::Result<()> {
        serve_lock()
    }
    fn list_items(
        &self,
        search: Option<&str>,
        folder_id: Option<&str>,
        trash: bool,
    ) -> anyhow::Result<Vec<DecryptedCipher>> {
        serve_list_items(search, folder_id, trash)
    }
    fn get_item(&self, id: &str) -> anyhow::Result<DecryptedCipher> {
        serve_get_item(id)
    }
    fn add_item(&self, cipher: &EditableCipher) -> anyhow::Result<String> {
        serve_add_item(cipher)
    }
    fn edit_item(
        &self,
        id: &str,
        cipher: EditableCipher,
    ) -> anyhow::Result<()> {
        serve_edit_item(id, cipher)
    }
    fn delete_item(&self, id: &str, permanent: bool) -> anyhow::Result<()> {
        serve_delete_item(id, permanent)
    }
    fn restore_item(&self, id: &str) -> anyhow::Result<()> {
        serve_restore_item(id)
    }
    fn totp(&self, id: &str) -> anyhow::Result<String> {
        serve_totp(id)
    }
    fn folders(&self) -> anyhow::Result<Vec<FolderInfo>> {
        serve_folders()
    }
    fn folder_create(&self, name: &str) -> anyhow::Result<String> {
        serve_folder_create(name)
    }
    fn folder_rename(
        &self,
        folder: &str,
        name: &str,
    ) -> anyhow::Result<FolderInfo> {
        serve_folder_rename(folder, name)
    }
    fn folder_delete(&self, folder: &str) -> anyhow::Result<FolderInfo> {
        serve_folder_delete(folder)
    }
    fn generate(
        &self,
        flags: &rbw::pwgen::GenFlags,
    ) -> anyhow::Result<String> {
        rbw::pwgen::generate_with(flags, &tui_password_gen_policy())
            .map_err(|e| InvalidInput::error(e.to_string()))
    }
}

// ---------------------------------------------------------------------
// Responses

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn forbidden_by_redact(what: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            format!("{what} would return a secret, which --redact disables"),
        )
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        let status =
            if err.chain().any(<dyn std::error::Error>::is::<InvalidInput>) {
                StatusCode::BAD_REQUEST
            } else {
                match failure_kind(&err) {
                    Some(FailureKind::NotFound) => StatusCode::NOT_FOUND,
                    Some(FailureKind::Locked) => StatusCode::LOCKED,
                    Some(FailureKind::Ambiguous) => StatusCode::CONFLICT,
                    Some(FailureKind::Network) => StatusCode::BAD_GATEWAY,
                    None => StatusCode::INTERNAL_SERVER_ERROR,
                }
            };
        Self::new(status, format!("{err:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            axum::Json(json!({ "success": false, "message": self.message })),
        )
            .into_response()
    }
}

type ApiResult = Result<Response, ApiError>;

fn ok(data: &Value) -> Response {
    axum::Json(json!({ "success": true, "data": data })).into_response()
}

fn ok_empty() -> Response {
    axum::Json(json!({ "success": true })).into_response()
}

fn list_of(items: &[Value]) -> Value {
    json!({ "object": "list", "data": items })
}

fn text_data(value: &str) -> Value {
    json!({ "object": "data", "data": value })
}

// ---------------------------------------------------------------------
// State, and the guards in front of the routes

pub struct AppState {
    backend: Arc<dyn Backend>,
    token: String,
    redact: bool,
    // `Host` values that may reach a loopback TCP server; `None` for a
    // unix socket or an explicitly insecure bind.
    allowed_hosts: Option<Vec<String>>,
    // Requests act on one vault: they take turns.
    turn: Arc<std::sync::Mutex<()>>,
    limit: Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
}

impl AppState {
    pub fn new(
        backend: Arc<dyn Backend>,
        token: String,
        redact: bool,
        allowed_hosts: Option<Vec<String>>,
        timeout: std::time::Duration,
    ) -> Self {
        Self {
            backend,
            token,
            redact,
            allowed_hosts,
            turn: Arc::new(std::sync::Mutex::new(())),
            limit: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
            timeout,
        }
    }
}

type Shared = Arc<AppState>;

/// Whether `provided` is `expected`, taking as long either way: both are
/// hashed first, so their lengths do not show either.
pub fn token_matches(provided: &str, expected: &str) -> bool {
    use sha2::Digest as _;
    let a = sha2::Sha256::digest(provided.as_bytes());
    let b = sha2::Sha256::digest(expected.as_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn bearer(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

pub fn host_without_port(host: &str) -> &str {
    if host.starts_with('[') {
        host.find(']').map_or(host, |end| &host[..=end])
    } else {
        host.split(':').next().unwrap_or(host)
    }
}

async fn guard(
    State(state): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(allowed) = &state.allowed_hosts {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(|h| host_without_port(h).to_lowercase());
        if !host.is_some_and(|h| allowed.contains(&h)) {
            return ApiError::new(StatusCode::FORBIDDEN, "unexpected Host")
                .into_response();
        }
    }
    if !bearer(&request).is_some_and(|t| token_matches(t, &state.token)) {
        // A pause makes guessing slower; the token is 256 random bits.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing or wrong bearer token",
        )
        .into_response();
    }
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let response = next.run(request).await;
    log::debug!("{method} {path} -> {}", response.status().as_u16());
    response
}

/// Runs `f` against the backend off the async threads, one request at a
/// time, with the time limit. A request that outlives it is answered with
/// 504 while the work finishes in the background.
async fn blocking<T, F>(state: &Shared, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&dyn Backend) -> anyhow::Result<T> + Send + 'static,
{
    let permit =
        Arc::clone(&state.limit).try_acquire_owned().map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many requests",
            )
        })?;
    let backend = Arc::clone(&state.backend);
    let turn = Arc::clone(&state.turn);
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _turn = turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(backend.as_ref())
    });
    match tokio::time::timeout(state.timeout, task).await {
        Ok(Ok(result)) => result.map_err(ApiError::from),
        Ok(Err(_)) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the request failed unexpectedly",
        )),
        Err(_) => Err(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "the request took too long",
        )),
    }
}

fn item_json(state: &Shared, cipher: &DecryptedCipher) -> Value {
    let value = if state.redact {
        serde_json::to_value(cipher.redacted())
    } else {
        serde_json::to_value(cipher)
    };
    value.unwrap_or(Value::Null)
}

/// An item from a request body. Errors name the path of the bad value,
/// never the value: it may be a secret.
fn parse_item(body: &[u8]) -> Result<EditableCipher, ApiError> {
    let value: Value = serde_json::from_slice(body).map_err(|e| {
        ApiError::bad_request(format!(
            "the body is not JSON (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    serde_path_to_error::deserialize(value).map_err(|e| {
        ApiError::bad_request(format!("invalid item at `{}`", e.path()))
    })
}

fn parse_name(body: &[u8]) -> Result<String, ApiError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| ApiError::bad_request("the body is not JSON"))?;
    value["name"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| ApiError::bad_request("the body needs a `name`"))
}

fn flag(query: &HashMap<String, String>, key: &str) -> Option<bool> {
    query
        .get(key)
        .map(|v| matches!(v.as_str(), "true" | "1" | "yes"))
}

fn count(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<usize>, ApiError> {
    query
        .get(key)
        .map(|v| {
            v.parse::<usize>().map_err(|_| {
                ApiError::bad_request(format!("`{key}` must be a number"))
            })
        })
        .transpose()
}

/// `GET /generate` parameters, as `rbw generate` flags.
fn generate_flags(
    query: &HashMap<String, String>,
) -> Result<rbw::pwgen::GenFlags, ApiError> {
    let passphrase = flag(query, "passphrase").unwrap_or(false);
    Ok(rbw::pwgen::GenFlags {
        length: count(query, "length")?,
        uppercase: flag(query, "uppercase"),
        lowercase: flag(query, "lowercase"),
        numbers: flag(query, "number"),
        special: flag(query, "special"),
        min_numbers: count(query, "minNumber")?,
        min_special: count(query, "minSpecial")?,
        avoid_ambiguous: flag(query, "avoidAmbiguous").unwrap_or(false),
        diceware: passphrase,
        words: count(query, "words")?,
        separator: query.get("separator").cloned(),
        capitalize: flag(query, "capitalize").unwrap_or(false),
        include_number: flag(query, "includeNumber").unwrap_or(false),
        ..rbw::pwgen::GenFlags::default()
    })
}

// ---------------------------------------------------------------------
// Routes

async fn status(State(state): State<Shared>) -> ApiResult {
    let data = blocking(&state, |b| Ok(b.status())).await?;
    Ok(ok(&data))
}

async fn sync_route(State(state): State<Shared>) -> ApiResult {
    blocking(&state, Backend::sync).await?;
    Ok(ok_empty())
}

async fn lock_route(State(state): State<Shared>) -> ApiResult {
    blocking(&state, Backend::lock).await?;
    Ok(ok_empty())
}

async fn list_items(
    State(state): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    let search = query.get("search").cloned();
    let folder = query.get("folderid").cloned();
    let trash = flag(&query, "trash").unwrap_or(false);
    let items = blocking(&state, move |b| {
        b.list_items(search.as_deref(), folder.as_deref(), trash)
    })
    .await?;
    let items: Vec<Value> =
        items.iter().map(|c| item_json(&state, c)).collect();
    Ok(ok(&list_of(&items)))
}

async fn get_item(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    let item = blocking(&state, move |b| b.get_item(&id)).await?;
    if query.get("format").is_some_and(|f| f == "editable") {
        if state.redact {
            return Err(ApiError::forbidden_by_redact("`format=editable`"));
        }
        let editable = serde_json::to_value(decrypted_to_editable(&item))
            .map_err(anyhow::Error::from)?;
        return Ok(ok(&editable));
    }
    Ok(ok(&item_json(&state, &item)))
}

async fn add_item(State(state): State<Shared>, body: Bytes) -> ApiResult {
    let cipher = parse_item(&body)?;
    let item = blocking(&state, move |b| {
        let id = b.add_item(&cipher)?;
        b.get_item(&id)
    })
    .await?;
    Ok(ok(&item_json(&state, &item)))
}

async fn edit_item(
    State(state): State<Shared>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult {
    let cipher = parse_item(&body)?;
    let item = blocking(&state, move |b| {
        b.edit_item(&id, cipher)?;
        b.get_item(&id)
    })
    .await?;
    Ok(ok(&item_json(&state, &item)))
}

async fn delete_item(
    State(state): State<Shared>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    let permanent = flag(&query, "permanent").unwrap_or(false);
    blocking(&state, move |b| b.delete_item(&id, permanent)).await?;
    Ok(ok_empty())
}

async fn restore_item(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult {
    let item = blocking(&state, move |b| {
        b.restore_item(&id)?;
        b.get_item(&id)
    })
    .await?;
    Ok(ok(&item_json(&state, &item)))
}

async fn totp(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult {
    if state.redact {
        return Err(ApiError::forbidden_by_redact("a TOTP code"));
    }
    let code = blocking(&state, move |b| b.totp(&id)).await?;
    Ok(ok(&text_data(&code)))
}

async fn list_folders(State(state): State<Shared>) -> ApiResult {
    let folders = blocking(&state, Backend::folders).await?;
    let folders: Vec<Value> = folders
        .iter()
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();
    Ok(ok(&list_of(&folders)))
}

async fn create_folder(
    State(state): State<Shared>,
    body: Bytes,
) -> ApiResult {
    let name = parse_name(&body)?;
    let folder = blocking(&state, move |b| {
        let id = b.folder_create(&name)?;
        Ok(json!({ "id": id, "name": name, "items": 0 }))
    })
    .await?;
    Ok(ok(&folder))
}

async fn rename_folder(
    State(state): State<Shared>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult {
    let name = parse_name(&body)?;
    let folder =
        blocking(&state, move |b| b.folder_rename(&id, &name)).await?;
    Ok(ok(
        &serde_json::to_value(folder).map_err(anyhow::Error::from)?
    ))
}

async fn delete_folder(
    State(state): State<Shared>,
    Path(id): Path<String>,
) -> ApiResult {
    blocking(&state, move |b| b.folder_delete(&id)).await?;
    Ok(ok_empty())
}

async fn generate(
    State(state): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    if state.redact {
        return Err(ApiError::forbidden_by_redact("a generated password"));
    }
    let flags = generate_flags(&query)?;
    let password = blocking(&state, move |b| b.generate(&flags)).await?;
    Ok(ok(&text_data(&password)))
}

async fn template_route(Path(kind): Path<String>) -> ApiResult {
    use clap::ValueEnum as _;
    let kind = TemplateKind::from_str(&kind, true).map_err(|_| {
        ApiError::new(StatusCode::NOT_FOUND, "no such template")
    })?;
    Ok(ok(&template_value(kind)?))
}

async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "no such endpoint")
}

pub fn router(state: Shared) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/sync", post(sync_route))
        .route("/lock", post(lock_route))
        .route("/list/object/items", get(list_items))
        .route("/list/object/folders", get(list_folders))
        .route("/object/item", post(add_item))
        .route(
            "/object/item/{id}",
            get(get_item).put(edit_item).delete(delete_item),
        )
        .route("/restore/item/{id}", post(restore_item))
        .route("/object/folder", post(create_folder))
        .route(
            "/object/folder/{id}",
            put(rename_folder).delete(delete_folder),
        )
        .route("/object/totp/{id}", get(totp))
        .route("/object/template/{kind}", get(template_route))
        .route("/generate", get(generate))
        .fallback(not_found)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            guard,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------
// Where to listen, the token, and the server loop

#[derive(Debug, PartialEq, Eq)]
pub enum Bind {
    Unix(std::path::PathBuf),
    Tcp(std::net::SocketAddr),
}

/// Where `rbw serve` listens. A unix socket is the default and the
/// preferred way; TCP is for clients that cannot do sockets, and then only
/// on a loopback address unless `insecure` says otherwise.
pub fn resolve_bind(
    socket: Option<&std::path::Path>,
    port: Option<u16>,
    hostname: &str,
    insecure: bool,
) -> anyhow::Result<Bind> {
    if let Some(socket) = socket {
        return Ok(Bind::Unix(socket.to_path_buf()));
    }
    let Some(port) = port else {
        return Ok(Bind::Unix(rbw::dirs::serve_socket_file()));
    };
    let ip: std::net::IpAddr = if hostname.eq_ignore_ascii_case("localhost") {
        std::net::Ipv4Addr::LOCALHOST.into()
    } else {
        hostname.trim_matches(['[', ']']).parse().map_err(|_| {
            anyhow::anyhow!(
                "--hostname must be an IP address (or localhost), not \
                 {hostname:?}"
            )
        })?
    };
    anyhow::ensure!(
        ip.is_loopback() || insecure,
        "refusing to listen on {ip}: it is not a loopback address, so \
         anyone on the network could reach the vault API (the token is its \
         only protection, and the traffic is not encrypted). Use \
         --insecure-bind to do it anyway"
    );
    Ok(Bind::Tcp(std::net::SocketAddr::new(ip, port)))
}

pub fn generate_token() -> String {
    use rand::Rng as _;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn write_private_file(
    path: &std::path::Path,
    contents: &str,
) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    // The mode only applies to a new file.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// A token from `--token-file`: it must not be readable by others, and
/// long enough to be a secret.
pub fn read_token_file(path: &std::path::Path) -> anyhow::Result<String> {
    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to read {}", path.display()))?
        .permissions()
        .mode();
    anyhow::ensure!(
        mode.trailing_zeros() >= 6,
        "{} can be read by other users; chmod 600 it",
        path.display()
    );
    let token = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?
        .trim()
        .to_string();
    anyhow::ensure!(
        token.len() >= MIN_TOKEN_LEN,
        "the token in {} is shorter than {MIN_TOKEN_LEN} characters",
        path.display()
    );
    Ok(token)
}

/// Hosts a loopback TCP server answers to.
pub fn allowed_hosts(addr: &std::net::SocketAddr) -> Vec<String> {
    let mut hosts = vec!["localhost".to_string(), addr.ip().to_string()];
    if let std::net::IpAddr::V6(ip) = addr.ip() {
        hosts.push(format!("[{ip}]"));
    }
    hosts.sort();
    hosts.dedup();
    hosts
}

fn bind_unix(
    path: &std::path::Path,
) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::FileTypeExt as _;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            meta.file_type().is_socket(),
            "{} exists and is not a socket",
            path.display()
        );
        anyhow::ensure!(
            std::os::unix::net::UnixStream::connect(path).is_err(),
            "{} is already served by another process",
            path.display()
        );
        std::fs::remove_file(path)?;
    }
    // Created private from the start, not made private afterwards.
    // SAFETY: umask only sets the process's file creation mask.
    let previous = unsafe { libc::umask(0o077) };
    let listener = tokio::net::UnixListener::bind(path);
    unsafe { libc::umask(previous) };
    let listener = listener
        .with_context(|| format!("failed to listen on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

pub struct ServeOptions {
    pub socket: Option<std::path::PathBuf>,
    pub port: Option<u16>,
    pub hostname: String,
    pub insecure_bind: bool,
    pub token_file: Option<std::path::PathBuf>,
    pub timeout: u64,
}

pub fn serve(options: &ServeOptions) -> anyhow::Result<()> {
    let bind = resolve_bind(
        options.socket.as_deref(),
        options.port,
        &options.hostname,
        options.insecure_bind,
    )?;
    anyhow::ensure!(options.timeout > 0, "--timeout must be at least 1");
    let redact = redact_enabled();

    let (token, generated_token) = if let Some(path) = &options.token_file {
        (read_token_file(path)?, None)
    } else {
        let path = rbw::dirs::serve_token_file();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let token = generate_token();
        write_private_file(&path, &token)?;
        (token, Some(path))
    };
    let token_path = options
        .token_file
        .clone()
        .or_else(|| generated_token.clone())
        .unwrap_or_default();

    let allowed = match &bind {
        Bind::Tcp(addr) if addr.ip().is_loopback() => {
            Some(allowed_hosts(addr))
        }
        _ => None,
    };
    let state = Arc::new(AppState::new(
        Arc::new(VaultBackend),
        token,
        redact,
        allowed,
        std::time::Duration::from_secs(options.timeout),
    ));
    let app = router(state);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        match &bind {
            Bind::Unix(path) => {
                let listener = bind_unix(path)?;
                eprintln!(
                    "rbw serve: listening on unix:{} (token in {})",
                    path.display(),
                    token_path.display()
                );
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown_signal())
                    .await
                    .map_err(anyhow::Error::from)
            }
            Bind::Tcp(addr) => {
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("failed to listen on {addr}"))?;
                eprintln!(
                    "rbw serve: listening on http://{addr} (token in {})",
                    token_path.display()
                );
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown_signal())
                    .await
                    .map_err(anyhow::Error::from)
            }
        }
    });
    if let Bind::Unix(path) = &bind {
        let _ = std::fs::remove_file(path);
    }
    if let Some(path) = generated_token {
        let _ = std::fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn login(password: &str) -> DecryptedCipher {
        DecryptedCipher {
            id: "id-1".to_string(),
            folder: None,
            name: "example".to_string(),
            data: DecryptedData::Login {
                username: Some("me".to_string()),
                password: Some(password.to_string()),
                totp: Some("JBSWY3DPEHPK3PXP".to_string()),
                uris: None,
                fido2_credentials: Vec::new(),
            },
            fields: Vec::new(),
            notes: Some("secret note".to_string()),
            history: Vec::new(),
            attachments: Vec::new(),
            attachment_metadata: AttachmentMetadata::new("id-1", 0),
            archived: false,
            deleted: false,
            reprompt: false,
            revision_date: None,
            account: None,
        }
    }

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        fail: Mutex<Option<anyhow::Error>>,
    }

    impl Fake {
        fn note(&self, call: &str) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push(call.to_string());
            self.fail.lock().unwrap().take().map_or(Ok(()), Err)
        }
    }

    impl Backend for Fake {
        fn status(&self) -> Value {
            json!({ "status": "unlocked" })
        }
        fn sync(&self) -> anyhow::Result<()> {
            self.note("sync")
        }
        fn lock(&self) -> anyhow::Result<()> {
            self.note("lock")
        }
        fn list_items(
            &self,
            search: Option<&str>,
            folder_id: Option<&str>,
            trash: bool,
        ) -> anyhow::Result<Vec<DecryptedCipher>> {
            self.note(&format!("list {search:?} {folder_id:?} {trash}"))?;
            Ok(vec![login("hunter2")])
        }
        fn get_item(&self, id: &str) -> anyhow::Result<DecryptedCipher> {
            self.note(&format!("get {id}"))?;
            Ok(login("hunter2"))
        }
        fn add_item(
            &self,
            cipher: &EditableCipher,
        ) -> anyhow::Result<String> {
            self.note(&format!("add {}", cipher.name))?;
            Ok("new-id".to_string())
        }
        fn edit_item(
            &self,
            id: &str,
            cipher: EditableCipher,
        ) -> anyhow::Result<()> {
            self.note(&format!("edit {id} {}", cipher.name))
        }
        fn delete_item(
            &self,
            id: &str,
            permanent: bool,
        ) -> anyhow::Result<()> {
            self.note(&format!("delete {id} {permanent}"))
        }
        fn restore_item(&self, id: &str) -> anyhow::Result<()> {
            self.note(&format!("restore {id}"))
        }
        fn totp(&self, id: &str) -> anyhow::Result<String> {
            self.note(&format!("totp {id}"))?;
            Ok("123456".to_string())
        }
        fn folders(&self) -> anyhow::Result<Vec<FolderInfo>> {
            self.note("folders")?;
            Ok(vec![FolderInfo {
                id: "f1".to_string(),
                name: "Work".to_string(),
                items: 2,
            }])
        }
        fn folder_create(&self, name: &str) -> anyhow::Result<String> {
            self.note(&format!("folder-create {name}"))?;
            Ok("f2".to_string())
        }
        fn folder_rename(
            &self,
            folder: &str,
            name: &str,
        ) -> anyhow::Result<FolderInfo> {
            self.note(&format!("folder-rename {folder} {name}"))?;
            Ok(FolderInfo {
                id: folder.to_string(),
                name: name.to_string(),
                items: 0,
            })
        }
        fn folder_delete(&self, folder: &str) -> anyhow::Result<FolderInfo> {
            self.note(&format!("folder-delete {folder}"))?;
            Ok(FolderInfo {
                id: folder.to_string(),
                name: "x".to_string(),
                items: 0,
            })
        }
        fn generate(
            &self,
            flags: &rbw::pwgen::GenFlags,
        ) -> anyhow::Result<String> {
            self.note(&format!("generate {:?}", flags.length))?;
            Ok("generated".to_string())
        }
    }

    struct Server {
        base: String,
        fake: Arc<Fake>,
        client: reqwest::Client,
    }

    impl Server {
        async fn start(redact: bool) -> Self {
            let fake = Arc::new(Fake::default());
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(AppState::new(
                fake.clone(),
                TOKEN.to_string(),
                redact,
                Some(allowed_hosts(&addr)),
                std::time::Duration::from_secs(5),
            ));
            let app = router(state);
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            rbw::tls::install_default_crypto_provider();
            Self {
                base: format!("http://{addr}"),
                fake,
                client: reqwest::Client::new(),
            }
        }

        fn req(
            &self,
            method: reqwest::Method,
            path: &str,
        ) -> reqwest::RequestBuilder {
            self.client
                .request(method, format!("{}{path}", self.base))
                .bearer_auth(TOKEN)
        }

        fn get(&self, path: &str) -> reqwest::RequestBuilder {
            self.req(reqwest::Method::GET, path)
        }
    }

    #[tokio::test]
    async fn requests_need_the_token() {
        let server = Server::start(false).await;
        let url = format!("{}/status", server.base);
        let none = server.client.get(&url).send().await.unwrap();
        assert_eq!(none.status(), 401);
        let wrong = server
            .client
            .get(&url)
            .bearer_auth("nope")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), 401);
        let basic = server
            .client
            .get(&url)
            .header("Authorization", format!("Basic {TOKEN}"))
            .send()
            .await
            .unwrap();
        assert_eq!(basic.status(), 401);
        let good = server.get("/status").send().await.unwrap();
        assert_eq!(good.status(), 200);
        let body: Value = good.json().await.unwrap();
        assert_eq!(body["success"], true);
        assert_eq!(body["data"]["status"], "unlocked");
        // Unknown paths do not leak without the token either.
        let unknown = server
            .client
            .get(format!("{}/nothing", server.base))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), 401);
        let unknown = server.get("/nothing").send().await.unwrap();
        assert_eq!(unknown.status(), 404);
    }

    #[tokio::test]
    async fn foreign_host_headers_are_refused() {
        let server = Server::start(false).await;
        let res = server
            .get("/status")
            .header("Host", "evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 403);
        let res = server
            .get("/status")
            .header("Host", "localhost:1234")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    #[tokio::test]
    async fn item_routes_call_the_backend() {
        let server = Server::start(false).await;
        let list: Value = server
            .get("/list/object/items?search=exa&folderid=null")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list["data"]["object"], "list");
        assert_eq!(list["data"]["data"][0]["name"], "example");
        assert_eq!(list["data"]["data"][0]["data"]["password"], "hunter2");

        let created: Value = server
            .req(reqwest::Method::POST, "/object/item")
            .json(
                &template_value(TemplateKind::Login)
                    .map(|mut v| {
                        v["name"] = "fresh".into();
                        v
                    })
                    .unwrap(),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created["success"], true);

        let res = server
            .req(reqwest::Method::PUT, "/object/item/id-1")
            .json(&json!({ "name": "renamed", "data": { "type": "secure_note" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let res = server
            .req(reqwest::Method::DELETE, "/object/item/id-1?permanent=true")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let res = server
            .req(reqwest::Method::POST, "/restore/item/id-1")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let res = server.get("/object/totp/id-1").send().await.unwrap();
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["data"]["data"], "123456");
        let editable: Value = server
            .get("/object/item/id-1?format=editable")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(editable["data"]["data"]["type"], "login");

        let calls = server.fake.calls.lock().unwrap().clone();
        assert_eq!(calls[0], "list Some(\"exa\") Some(\"null\") false");
        assert!(calls.contains(&"add fresh".to_string()));
        assert!(calls.contains(&"edit id-1 renamed".to_string()));
        assert!(calls.contains(&"delete id-1 true".to_string()));
        assert!(calls.contains(&"restore id-1".to_string()));
    }

    #[tokio::test]
    async fn folder_routes_call_the_backend() {
        let server = Server::start(false).await;
        let list: Value = server
            .get("/list/object/folders")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list["data"]["data"][0]["name"], "Work");
        let created: Value = server
            .req(reqwest::Method::POST, "/object/folder")
            .json(&json!({ "name": "New" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created["data"]["id"], "f2");
        let res = server
            .req(reqwest::Method::PUT, "/object/folder/f1")
            .json(&json!({ "name": "Job" }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let res = server
            .req(reqwest::Method::DELETE, "/object/folder/f1")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let res = server
            .req(reqwest::Method::POST, "/object/folder")
            .json(&json!({ "nom": "x" }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let calls = server.fake.calls.lock().unwrap().clone();
        assert!(calls.contains(&"folder-rename f1 Job".to_string()));
        assert!(calls.contains(&"folder-delete f1".to_string()));
    }

    #[tokio::test]
    async fn backend_failures_map_to_statuses() {
        let server = Server::start(false).await;
        for (error, status) in [
            (Failure::not_found("gone"), 404),
            (Failure::locked("locked"), 423),
            (Failure::ambiguous("many"), 409),
            (InvalidInput::error("bad"), 400),
            (
                anyhow::Error::new(rbw::error::Error::RequestFailed {
                    status: 500,
                }),
                502,
            ),
            (anyhow::anyhow!("boom"), 500),
        ] {
            *server.fake.fail.lock().unwrap() = Some(error);
            let res = server.get("/object/item/x").send().await.unwrap();
            assert_eq!(res.status(), status);
            let body: Value = res.json().await.unwrap();
            assert_eq!(body["success"], false);
        }
    }

    #[tokio::test]
    async fn bad_bodies_are_rejected_without_echoing_values() {
        let server = Server::start(false).await;
        let res = server
            .req(reqwest::Method::POST, "/object/item")
            .body("{ not json")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let res = server
            .req(reqwest::Method::POST, "/object/item")
            .json(&json!({ "name": "x", "data": { "type": "hunter2" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        let text = res.text().await.unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        let res = server
            .req(reqwest::Method::POST, "/object/item")
            .body(vec![b' '; MAX_BODY + 1])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 413);
    }

    #[tokio::test]
    async fn redact_never_returns_secrets() {
        let server = Server::start(true).await;
        for path in ["/object/item/id-1", "/list/object/items"] {
            let text =
                server.get(path).send().await.unwrap().text().await.unwrap();
            for secret in ["hunter2", "JBSWY3DPEHPK3PXP", "secret note"] {
                assert!(!text.contains(secret), "{path} leaked {secret}");
            }
            assert!(text.contains("example"));
        }
        for path in [
            "/object/totp/id-1",
            "/generate",
            "/object/item/id-1?format=editable",
        ] {
            let res = server.get(path).send().await.unwrap();
            assert_eq!(res.status(), 403, "{path}");
        }
        let plain = Server::start(false).await;
        let res = plain.get("/generate?length=12").send().await.unwrap();
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["data"]["data"], "generated");
        assert!(plain
            .fake
            .calls
            .lock()
            .unwrap()
            .contains(&"generate Some(12)".to_string()));
    }

    #[tokio::test]
    async fn template_route_serves_rbws_own_format() {
        let server = Server::start(false).await;
        let body: Value = server
            .get("/object/template/item.card")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["data"]["data"]["type"], "card");
        let res = server.get("/object/template/nope").send().await.unwrap();
        assert_eq!(res.status(), 404);
    }

    #[test]
    fn bind_refuses_non_loopback_unless_insecure() {
        let tcp = |host: &str, insecure| {
            resolve_bind(None, Some(8087), host, insecure)
        };
        assert_eq!(
            tcp("127.0.0.1", false).unwrap(),
            Bind::Tcp("127.0.0.1:8087".parse().unwrap())
        );
        assert_eq!(
            tcp("localhost", false).unwrap(),
            Bind::Tcp("127.0.0.1:8087".parse().unwrap())
        );
        assert_eq!(
            tcp("::1", false).unwrap(),
            Bind::Tcp("[::1]:8087".parse().unwrap())
        );
        assert_eq!(
            tcp("[::1]", false).unwrap(),
            Bind::Tcp("[::1]:8087".parse().unwrap())
        );
        for host in ["0.0.0.0", "192.168.1.5", "::"] {
            let err = tcp(host, false).unwrap_err().to_string();
            assert!(err.contains("--insecure-bind"), "{host}: {err}");
            assert!(tcp(host, true).is_ok(), "{host}");
        }
        assert!(tcp("example.com", true).is_err());
        let socket = std::path::Path::new("/tmp/x.sock");
        assert_eq!(
            resolve_bind(Some(socket), Some(1), "0.0.0.0", false).unwrap(),
            Bind::Unix(socket.to_path_buf())
        );
    }

    #[test]
    fn tokens() {
        assert!(token_matches(TOKEN, TOKEN));
        assert!(!token_matches(TOKEN, "other"));
        assert!(!token_matches("", TOKEN));
        let a = generate_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, generate_token());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_private_file(&path, &format!("{TOKEN}\n")).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_token_file(&path).unwrap(), TOKEN);
        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(read_token_file(&path).is_err());
        write_private_file(&path, "short").unwrap();
        assert!(read_token_file(&path).is_err());
    }

    #[test]
    fn hosts() {
        assert_eq!(host_without_port("localhost:80"), "localhost");
        assert_eq!(host_without_port("[::1]:80"), "[::1]");
        assert_eq!(host_without_port("127.0.0.1"), "127.0.0.1");
        let hosts = allowed_hosts(&"[::1]:80".parse().unwrap());
        assert!(hosts.contains(&"[::1]".to_string()));
        assert!(hosts.contains(&"localhost".to_string()));
    }

    #[test]
    fn generate_parameters_become_flags() {
        let query: HashMap<String, String> = [
            ("length", "30"),
            ("special", "false"),
            ("passphrase", "true"),
            ("words", "5"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let flags = generate_flags(&query).unwrap();
        assert_eq!(flags.length, Some(30));
        assert_eq!(flags.special, Some(false));
        assert_eq!(flags.uppercase, None);
        assert!(flags.diceware);
        assert_eq!(flags.words, Some(5));
        let bad: HashMap<String, String> =
            [("length".to_string(), "x".to_string())].into();
        assert!(generate_flags(&bad).is_err());
    }
}
