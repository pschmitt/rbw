mod browser;
mod signed_browser;

use anyhow::Context as _;
use axum::{
    extract::{ConnectInfo, Extension, Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use axum_server::tls::TlsInfo;
use futures::future::BoxFuture;
use std::future::IntoFuture as _;
use std::sync::Arc;

use rbw::remote_api::{
    AccountStatus, ApiError, ErrorCode, FieldReadResponse, StatusResponse,
    UnlockRequest, UnlockResponse, VaultLockState,
};

type PolicyFuture = BoxFuture<
    'static,
    Result<(bool, rbw::remote_api::PolicyStore), ApiError>,
>;
type ReaderFuture =
    BoxFuture<'static, Result<(FieldReadResponse, Option<String>), ApiError>>;
type StatusFuture = BoxFuture<'static, Result<AccountStatus, ApiError>>;
type EventsFuture = BoxFuture<'static, Vec<rbw::audit::Event>>;
type UnlockFuture = BoxFuture<'static, Result<UnlockResponse, ApiError>>;
type NamesFuture = BoxFuture<
    'static,
    Result<std::collections::BTreeMap<String, String>, ApiError>,
>;

#[derive(Clone)]
struct ApiState {
    agent: Option<Arc<tokio::sync::Mutex<crate::state::State>>>,
    policy: std::sync::Arc<dyn Fn() -> PolicyFuture + Send + Sync>,
    reader: std::sync::Arc<
        dyn Fn(rbw::remote_api::FieldReadRequest, String) -> ReaderFuture
            + Send
            + Sync,
    >,
    status_reader:
        std::sync::Arc<dyn Fn(String) -> StatusFuture + Send + Sync>,
    events_reader: std::sync::Arc<
        dyn Fn(
                Vec<String>,
                std::collections::BTreeMap<String, String>,
            ) -> EventsFuture
            + Send
            + Sync,
    >,
    unlocker:
        std::sync::Arc<dyn Fn(String, String) -> UnlockFuture + Send + Sync>,
    names_reader: std::sync::Arc<
        dyn Fn(Vec<String>, String) -> NamesFuture + Send + Sync,
    >,
    unlock_limiter:
        Arc<std::sync::Mutex<rbw::remote_api::unlock_limit::UnlockLimiter>>,
}

impl ApiState {
    /// Runs the unlock for `client` (a certificate fingerprint or browser
    /// key) unless that client, or all clients together, have failed too
    /// often. Each attempt counts as a failure until it succeeds.
    async fn limited_unlock(
        &self,
        client: &str,
        account: String,
        mut password: String,
    ) -> Result<UnlockResponse, ApiError> {
        let admitted = self
            .unlock_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .begin(client, std::time::Instant::now());
        if let Err(wait) = admitted {
            zeroize::Zeroize::zeroize(&mut password);
            return Err(ApiError::too_many_requests(wait));
        }
        let result = (self.unlocker)(account, password).await;
        let mut limiter = self
            .unlock_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &result {
            Ok(_) => limiter.succeeded(client),
            Err(error)
                if !matches!(error.code, ErrorCode::InvalidPassword) =>
            {
                limiter.refunded(client);
            }
            Err(_) => {}
        }
        result
    }

    fn production(
        agent: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        let policy: std::sync::Arc<dyn Fn() -> PolicyFuture + Send + Sync> =
            std::sync::Arc::new(|| {
                Box::pin(async {
                    let config = rbw::config::Config::load_async()
                        .await
                        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
                    let store = rbw::remote_api::load_policy_store()
                        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
                    Ok((config.api.enabled, store))
                })
            });
        let names_agent = agent.clone();
        let names_reader: std::sync::Arc<
            dyn Fn(Vec<String>, String) -> NamesFuture + Send + Sync,
        > = std::sync::Arc::new(move |item_ids, account: String| {
            let agent = names_agent.clone();
            Box::pin(async move {
                let environment = rbw::protocol::Environment::default();
                crate::actions::read_remote_item_names(
                    agent,
                    item_ids,
                    &account,
                    &environment,
                )
                .await
            })
        });
        let reader_agent = agent.clone();
        let reader: std::sync::Arc<
            dyn Fn(rbw::remote_api::FieldReadRequest, String) -> ReaderFuture
                + Send
                + Sync,
        > = std::sync::Arc::new(move |request, account: String| {
            let agent = reader_agent.clone();
            Box::pin(async move {
                let environment = rbw::protocol::Environment::default();
                crate::actions::read_remote_field(
                    agent,
                    request,
                    &account,
                    &environment,
                )
                .await
            })
        });
        let status_agent = agent.clone();
        let status_reader: std::sync::Arc<
            dyn Fn(String) -> StatusFuture + Send + Sync,
        > = std::sync::Arc::new(move |account| {
            let agent = status_agent.clone();
            Box::pin(async move {
                let config = rbw::config::Config::load_async()
                    .await
                    .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
                if config.account(Some(&account)).is_err() {
                    return Ok(AccountStatus {
                        account,
                        state: VaultLockState::Unconfigured,
                    });
                }
                let locked = agent.lock().await.needs_unlock(&account);
                Ok(AccountStatus {
                    account,
                    state: if locked {
                        VaultLockState::Locked
                    } else {
                        VaultLockState::Unlocked
                    },
                })
            })
        });
        let events_reader: std::sync::Arc<
            dyn Fn(
                    Vec<String>,
                    std::collections::BTreeMap<String, String>,
                ) -> EventsFuture
                + Send
                + Sync,
        > = std::sync::Arc::new(move |accounts, client_names| {
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    rbw::audit::recent_events(50, &accounts, &client_names)
                })
                .await
                .unwrap_or_default()
            })
        });
        let unlock_agent = agent.clone();
        let unlocker: std::sync::Arc<
            dyn Fn(String, String) -> UnlockFuture + Send + Sync,
        > = std::sync::Arc::new(move |account, password| {
            let agent = unlock_agent.clone();
            Box::pin(async move {
                crate::actions::unlock_remote_account(
                    agent, &account, password,
                )
                .await
            })
        });
        Self {
            agent: Some(agent),
            policy,
            reader,
            status_reader,
            events_reader,
            unlocker,
            names_reader,
            unlock_limiter: rbw::remote_api::unlock_limit::shared(),
        }
    }
}

struct RunningListener {
    config: rbw::config::ApiConfig,
    addresses: Vec<std::net::SocketAddr>,
    cancel: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

pub async fn supervise(
    agent: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) {
    let mut interval =
        tokio::time::interval(std::time::Duration::from_millis(500));
    let mut running: Option<RunningListener> = None;
    let mut last_status: Option<rbw::remote_api::ListenerStatus> = None;
    // After a failed start (the port taken, say by a second agent), retry
    // the same address less and less often and log the same error once,
    // instead of twice every 500 ms; a config change retries at once.
    let mut backoff = Backoff::default();
    // The listener reads its certificate once, when it starts: look for one
    // that is about to expire every hour, and restart the listener so that
    // starting it rotates the certificate.
    let mut last_certificate_check = std::time::Instant::now();
    loop {
        interval.tick().await;
        let config = match rbw::config::Config::load_async().await {
            Ok(config) => config,
            Err(error) => {
                log::warn!("remote API config reload failed: {error:#}");
                continue;
            }
        };
        let desired_listen = config.api.listen.to_string();
        let desired_hostname = config.api.hostname.clone();

        if !config.api.enabled {
            if let Some(listener) = running.take() {
                stop_listener(listener).await;
            }
            save_status_if_changed(
                &mut last_status,
                rbw::remote_api::ListenerStatus {
                    enabled: false,
                    listening: false,
                    addresses: Vec::new(),
                    listen: desired_listen,
                    hostname: desired_hostname,
                    hostname_aliases: config.api.hostname_aliases.clone(),
                    pid: std::process::id(),
                    error: None,
                },
            );
            continue;
        }

        let certificate_due = running.is_some()
            && last_certificate_check.elapsed()
                >= std::time::Duration::from_secs(3600)
            && {
                last_certificate_check = std::time::Instant::now();
                tokio::task::spawn_blocking(
                    rbw::remote_api::server_certificate_rotation_due,
                )
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(false)
            };
        let addresses = rbw::remote_api::listen_addresses(&config.api.listen);
        if !certificate_due
            && running.as_ref().is_some_and(|listener| {
                listener.config == config.api
                    && addresses.as_ref().is_ok_and(|addresses| {
                        listener.addresses == *addresses
                    })
                    && !listener.task.is_finished()
            })
        {
            continue;
        }
        let listen_key = format!("{desired_listen} {addresses:?}");
        let hostname_key = format!(
            "{desired_hostname} {:?} {:?}",
            config.api.hostname_aliases, config.api.browser
        );
        if !backoff.ready(&listen_key, &hostname_key) {
            continue;
        }
        if let Some(listener) = running.take() {
            stop_listener(listener).await;
        }

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let cancel = tokio_util::sync::CancellationToken::new();
        let listener_config = config.api.clone();
        let actual_addresses =
            addresses.as_ref().map_or_else(|_| Vec::new(), Clone::clone);
        let listener_cancel = cancel.clone();
        let listener_agent = agent.clone();
        // A listener that never started is reported once below ("did not
        // start"); only one that stops later logs here.
        let started =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listener_started = started.clone();
        let task = tokio::spawn(async move {
            if let Err(error) = run(
                listener_agent,
                listener_config,
                addresses,
                ready_tx,
                listener_cancel,
            )
            .await
            {
                if listener_started.load(std::sync::atomic::Ordering::SeqCst)
                {
                    log::error!("remote API stopped: {error:#}");
                } else {
                    log::debug!("remote API stopped: {error:#}");
                }
            }
        });

        match ready_rx.await {
            Ok(Ok(())) => {
                started.store(true, std::sync::atomic::Ordering::SeqCst);
                backoff.succeeded();
                save_status_if_changed(
                    &mut last_status,
                    rbw::remote_api::ListenerStatus {
                        enabled: true,
                        listening: true,
                        addresses: match &config.api.listen {
                            rbw::config::ApiListen::One(address)
                                if address
                                    .parse::<std::net::SocketAddr>()
                                    .is_ok() =>
                            {
                                Vec::new()
                            }
                            _ => actual_addresses.clone(),
                        },
                        listen: desired_listen,
                        hostname: desired_hostname,
                        hostname_aliases: config.api.hostname_aliases.clone(),
                        pid: std::process::id(),
                        error: None,
                    },
                );
                running = Some(RunningListener {
                    config: config.api,
                    addresses: actual_addresses,
                    cancel,
                    task,
                });
            }
            Ok(Err(error)) => {
                if let Some(retry) =
                    backoff.failed(&listen_key, &hostname_key, &error)
                {
                    log::error!(
                        "remote API did not start: {error} (retrying with \
                         backoff, now every {}s; repeats are not logged)",
                        retry.as_secs()
                    );
                } else {
                    log::debug!("remote API did not start: {error}");
                }
                save_status_if_changed(
                    &mut last_status,
                    rbw::remote_api::ListenerStatus {
                        enabled: true,
                        listening: false,
                        addresses: Vec::new(),
                        listen: desired_listen,
                        hostname: desired_hostname,
                        hostname_aliases: config.api.hostname_aliases.clone(),
                        pid: std::process::id(),
                        error: Some(error),
                    },
                );
                let _ = task.await;
            }
            Err(_) => {
                log::error!("remote API did not report startup");
                let _ = task.await;
            }
        }
    }
}

// Retry pacing for a remote API listener that failed to start.
#[derive(Default)]
struct Backoff {
    // The address and hostname that failed, the error, the current delay
    // and when the next attempt may run.
    failed: Option<(String, String, String)>,
    delay: std::time::Duration,
    retry_at: Option<tokio::time::Instant>,
}

impl Backoff {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(1);
    const MAX: std::time::Duration = std::time::Duration::from_secs(60);

    // Whether to try starting `listen`/`hostname` now. Another address or
    // hostname than the one that failed (a config change) starts over.
    fn ready(&mut self, listen: &str, hostname: &str) -> bool {
        let same = self
            .failed
            .as_ref()
            .is_some_and(|(l, h, _)| l == listen && h == hostname);
        if !same {
            *self = Self::default();
            return true;
        }
        self.retry_at
            .is_none_or(|at| tokio::time::Instant::now() >= at)
    }

    // Record a failed start. Returns the new delay when the error is worth
    // logging (the first one, or a different one), else `None`.
    fn failed(
        &mut self,
        listen: &str,
        hostname: &str,
        error: &str,
    ) -> Option<std::time::Duration> {
        let repeat = self.failed.as_ref().is_some_and(|(l, h, e)| {
            l == listen && h == hostname && e == error
        });
        self.delay = if self.delay.is_zero() {
            Self::FIRST
        } else {
            (self.delay * 2).min(Self::MAX)
        };
        self.retry_at = Some(tokio::time::Instant::now() + self.delay);
        self.failed =
            Some((listen.to_owned(), hostname.to_owned(), error.to_owned()));
        (!repeat).then_some(self.delay)
    }

    fn succeeded(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::Backoff;

    #[tokio::test]
    async fn repeated_failures_back_off_and_log_once() {
        let mut b = Backoff::default();
        assert!(b.ready("a:1", "h"));
        assert_eq!(
            b.failed("a:1", "h", "in use"),
            Some(std::time::Duration::from_secs(1))
        );
        assert!(!b.ready("a:1", "h"));
        // The delay has passed.
        b.retry_at = Some(tokio::time::Instant::now());
        assert!(b.ready("a:1", "h"));
        assert_eq!(b.failed("a:1", "h", "in use"), None);
        assert_eq!(b.delay, std::time::Duration::from_secs(2));
        for _ in 0..10 {
            b.failed("a:1", "h", "in use");
        }
        assert_eq!(b.delay, std::time::Duration::from_secs(60));
        // Another error is logged again; another address starts over.
        assert!(b.failed("a:1", "h", "denied").is_some());
        assert!(b.ready("b:2", "h"));
        assert!(b.failed.is_none());
        b.failed("a:1", "h", "in use");
        b.succeeded();
        assert!(b.ready("a:1", "h"));
    }
}

fn save_status_if_changed(
    last_status: &mut Option<rbw::remote_api::ListenerStatus>,
    status: rbw::remote_api::ListenerStatus,
) {
    let changed = last_status.as_ref().is_none_or(|previous| {
        previous.enabled != status.enabled
            || previous.listening != status.listening
            || previous.listen != status.listen
            || previous.addresses != status.addresses
            || previous.hostname != status.hostname
            || previous.hostname_aliases != status.hostname_aliases
            || previous.error != status.error
    });
    if changed {
        if let Err(error) = rbw::remote_api::save_listener_status(&status) {
            log::warn!(
                "failed to save remote API listener status: {error:#}"
            );
        }
        *last_status = Some(status);
    }
}

async fn stop_listener(listener: RunningListener) {
    listener.cancel.cancel();
    if tokio::time::timeout(std::time::Duration::from_secs(2), listener.task)
        .await
        .is_err()
    {
        log::warn!("remote API listener did not stop promptly");
    }
}

async fn run(
    agent: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    config: rbw::config::ApiConfig,
    addresses: anyhow::Result<Vec<std::net::SocketAddr>>,
    ready: tokio::sync::oneshot::Sender<Result<(), String>>,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let prepared = match addresses {
        Ok(addresses) => prepare(agent, &config, addresses).await,
        Err(error) => Err(error),
    };
    let server = match prepared {
        Ok(server) => server,
        Err(error) => {
            let _ = ready.send(Err(format!("{error:#}")));
            return Err(error);
        }
    };
    let _ = ready.send(Ok(()));
    tokio::select! {
        () = cancel.cancelled() => Ok(()),
        result = server => result.context("remote API listener failed"),
    }
}

async fn prepare(
    agent: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    config: &rbw::config::ApiConfig,
    addresses: Vec<std::net::SocketAddr>,
) -> anyhow::Result<
    impl std::future::Future<Output = anyhow::Result<()>> + Send,
> {
    anyhow::ensure!(
        !addresses.is_empty(),
        "no configured API interface has an address"
    );
    let tls = rbw::remote_api::with_tls_material(config, tls_config_at)?;
    let state = ApiState::production(agent);
    let browser_api = if let Some(browser) = &config.browser {
        let origin = url::Url::parse(&browser.origin)
            .context("invalid browser API origin")?;
        anyhow::ensure!(
            origin.scheme() == "https"
                && origin.origin().ascii_serialization() == browser.origin
                && browser.port != 0,
            "browser API requires a canonical HTTPS origin and a nonzero port"
        );
        let listener = tokio::net::TcpListener::bind((
            std::net::Ipv4Addr::LOCALHOST,
            browser.port,
        ))
        .await
        .context("failed to bind remote browser API listener")?;
        Some(axum::serve(
            listener,
            signed_browser::router(state.clone(), browser.origin.clone()),
        ))
    } else {
        None
    };
    let router = router(state);
    let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls);

    let mut servers = Vec::with_capacity(addresses.len());
    for address in addresses {
        let listener =
            tokio::net::TcpListener::bind(address).await.with_context(
                || format!("failed to bind remote API listener on {address}"),
            )?;
        let listener = listener
            .into_std()
            .context("failed to prepare remote API listener")?;
        servers.push((
            address,
            axum_server::from_tcp(listener)?.acceptor(acceptor.clone()),
        ));
    }
    Ok(async move {
        let certificate_api = futures::future::try_join_all(
            servers.into_iter().map(|(address, server)| {
                log::info!("rbw remote field API listening on {address}");
                server.serve(router.clone().into_make_service_with_connect_info::<std::net::SocketAddr>())
            }),
        );
        if let Some(browser_api) = browser_api {
            tokio::try_join!(certificate_api, browser_api.into_future())
                .context("remote API listener failed")?;
        } else {
            certificate_api
                .await
                .context("remote API listener failed")?;
        }
        Ok(())
    })
}

fn tls_config_at(
    pki_dir: &std::path::Path,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
        RootCertStore,
    };

    let ca = CertificateDer::from_pem_file(pki_dir.join("ca.pem"))
        .context("remote API CA certificate is missing")?;
    let mut roots = RootCertStore::empty();
    roots.add(ca).context("invalid remote API CA certificate")?;
    // `builder` is deprecated since rustls 0.23.49. The ring provider is
    // deprecated since 0.23.48 (no post-quantum key exchange), but rbw builds
    // rustls with ring only and the verifier needs only its signature
    // algorithms.
    #[allow(deprecated)]
    let provider =
        std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(
        std::sync::Arc::new(roots),
        provider.clone(),
    )
    .build()
    .context("failed to configure required mTLS client verification")?;

    let cert_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(pki_dir.join("server.pem"))?
            .collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_file(pki_dir.join("server-key.pem"))
            .context("remote API server key is missing")?;
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure remote API TLS versions")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .context("failed to configure remote API TLS identity")?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        std::sync::Arc::new(server),
    ))
}

fn router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/items/{item_id}/fields/{*field}", get(read_field))
        .route("/v1/items", get(list_items))
        .route("/v1/passkeys", get(browser::find_passkeys))
        .route(
            "/v1/passkeys/assert",
            axum::routing::post(browser::assert_passkey)
                .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/v1/status", get(read_status))
        .route(
            "/v1/unlock",
            axum::routing::post(unlock_account)
                .layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/v1/accounts", get(certificate_accounts))
        .layer(axum::middleware::from_fn_with_state(
            state,
            authorize_certificate_request,
        ))
        .layer(axum::middleware::from_fn(request_timeout))
}

/// Longest a request may take, reading its body included. The longest
/// legitimate one waits for a security-key PIN (two minutes at most); a client
/// that trickles bytes must not hold a connection forever.
const REQUEST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(150);

async fn request_timeout(
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    tokio::time::timeout(REQUEST_TIMEOUT, next.run(request))
        .await
        .unwrap_or_else(|_| {
            let mut response = api_response(Err::<(), _>(ApiError::new(
                ErrorCode::Unavailable,
            )));
            *response.status_mut() = StatusCode::REQUEST_TIMEOUT;
            response
        })
}

async fn authorize_certificate_request(
    State(mut state): State<ApiState>,
    mut request: Request,
    next: axum::middleware::Next,
) -> Response {
    let snapshot = (state.policy)().await;
    let result = (|| {
        let cert = request
            .extensions()
            .get::<Arc<TlsInfo>>()
            .and_then(|tls| tls.peer_certificates.first())
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
        let fingerprint = rbw::remote_api::certificate_fingerprint(cert);
        let (enabled, mut store) = snapshot?;
        if !enabled {
            return Err(ApiError::new(ErrorCode::Unauthorized));
        }
        let client = store
            .clients
            .values_mut()
            .find(|client| client.fingerprint == fingerprint)
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
        let peer = request
            .extensions()
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip());
        if !store.access.permits_source(&client.id, peer) {
            return Err(ApiError::new(ErrorCode::Forbidden));
        }
        let item_operation = !matches!(
            request.uri().path(),
            "/v1/status" | "/v1/unlock" | "/v1/accounts"
        );
        let mut account_headers =
            request.headers().get_all("x-rbw-account").iter();
        let account = account_headers
            .next()
            .map(|value| value.to_str())
            .transpose()
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest))?;
        if account_headers.next().is_some()
            || account.is_some_and(str::is_empty)
        {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        let accounts = store.access.accounts(client)?;
        store.access.apply(client, account, item_operation)?;
        Ok((store, accounts))
    })();
    let (store, accounts) = match result {
        Ok(result) => result,
        Err(error) => {
            let peer = request.extensions().get::<Arc<TlsInfo>>().cloned();
            let cert = peer
                .as_ref()
                .and_then(|tls| tls.peer_certificates.first())
                .map(Vec::as_slice);
            let actor = audit_actor(&state, cert).await;
            let result = Err::<(), _>(error);
            let meta = ApiAuditMeta {
                client: extract_consumer(request.headers()),
                ..ApiAuditMeta::default()
            };
            record_api_event(
                actor,
                "api.request_denied",
                meta,
                api_audit_outcome(&result),
            )
            .await;
            return api_response(result);
        }
    };
    let store = Arc::new(store);
    state.policy = Arc::new(move || {
        let store = Arc::clone(&store);
        Box::pin(async move { Ok((true, (*store).clone())) })
    });
    request.extensions_mut().insert(state);
    request
        .extensions_mut()
        .insert(CertificateAccounts(accounts));
    next.run(request).await
}

#[derive(Clone)]
struct CertificateAccounts(Vec<String>);

async fn certificate_accounts(
    Extension(accounts): Extension<CertificateAccounts>,
) -> Response {
    api_response(Ok(serde_json::json!({ "accounts": accounts.0 })))
}

#[derive(Default)]
struct ApiAuditMeta {
    item_id: Option<String>,
    item_name: Option<String>,
    account: Option<String>,
    field: Option<String>,
    client: Option<String>,
}

fn extract_consumer(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get("x-rbw-consumer")?.to_str().ok()?.trim();
    let cleaned = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._+-/:".contains(*c))
        .take(64)
        .collect::<String>();
    (!cleaned.is_empty()).then_some(cleaned)
}

async fn read_field(
    Extension(state): Extension<ApiState>,
    Extension(tls): Extension<Arc<TlsInfo>>,
    headers: axum::http::HeaderMap,
    Path((item_id, field_token)): Path<(String, String)>,
) -> Response {
    let cert_der = tls.peer_certificates.first().map(Vec::as_slice);
    let actor = audit_actor(&state, cert_der).await;
    let consumer = extract_consumer(&headers);
    let (result, mut meta) =
        read_field_inner(&state, cert_der, &item_id, &field_token).await;
    meta.item_id = Some(item_id);
    meta.field = Some(field_token);
    meta.client = consumer;
    let outcome = api_audit_outcome(&result);
    record_api_event(actor, "api.field_read", meta, outcome).await;
    api_response(result)
}

async fn list_items(
    Extension(state): Extension<ApiState>,
    Extension(tls): Extension<Arc<TlsInfo>>,
    headers: axum::http::HeaderMap,
    Query(query): Query<browser::ItemQuery>,
) -> Response {
    let cert_der = tls.peer_certificates.first().map(Vec::as_slice);
    let actor = audit_actor(&state, cert_der).await;
    if query.url.is_some() {
        let result = browser::search(&state, cert_der, query).await;
        let outcome = api_audit_outcome(&result);
        record_api_event(
            actor,
            "api.items_searched",
            ApiAuditMeta {
                client: extract_consumer(&headers),
                ..ApiAuditMeta::default()
            },
            outcome,
        )
        .await;
        return api_response(result);
    }
    let result = list_items_inner(&state, cert_der).await;
    let meta = ApiAuditMeta {
        client: extract_consumer(&headers),
        ..ApiAuditMeta::default()
    };
    let outcome = api_audit_outcome(&result);
    record_api_event(actor, "api.items_listed", meta, outcome).await;
    api_response(result)
}

async fn read_status(
    Extension(state): Extension<ApiState>,
    Extension(tls): Extension<Arc<TlsInfo>>,
) -> Response {
    let cert_der = tls.peer_certificates.first().map(Vec::as_slice);
    let actor = audit_actor(&state, cert_der).await;
    let result = read_status_inner(&state, cert_der).await;
    let outcome = api_audit_outcome(&result);
    record_api_event(
        actor,
        "api.status_read",
        ApiAuditMeta::default(),
        outcome,
    )
    .await;
    api_response(result)
}

async fn unlock_account(
    Extension(state): Extension<ApiState>,
    Extension(tls): Extension<Arc<TlsInfo>>,
    headers: axum::http::HeaderMap,
    Json(mut request): Json<UnlockRequest>,
) -> Response {
    let cert_der = tls.peer_certificates.first().map(Vec::as_slice);
    let actor = audit_actor(&state, cert_der).await;
    let consumer = extract_consumer(&headers);
    let password = std::mem::take(&mut request.password);
    let (result, account) = unlock_account_inner(
        &state,
        cert_der,
        request.account.as_deref(),
        password,
    )
    .await;
    let outcome = api_audit_outcome(&result);
    record_api_event(
        actor,
        "api.unlock",
        ApiAuditMeta {
            account,
            client: consumer,
            ..ApiAuditMeta::default()
        },
        outcome,
    )
    .await;
    api_response(result)
}

async fn audit_actor(
    state: &ApiState,
    certificate_der: Option<&[u8]>,
) -> String {
    let Some(certificate_der) = certificate_der else {
        return "unauthenticated".to_owned();
    };
    let fingerprint =
        rbw::remote_api::certificate_fingerprint(certificate_der);
    if let Ok((_, store)) = (state.policy)().await {
        if let Some(client) = store
            .clients
            .values()
            .find(|client| client.fingerprint == fingerprint)
        {
            return if client.name.trim().is_empty() {
                client.id.clone()
            } else {
                client.name.clone()
            };
        }
    }
    let fallback = fingerprint.clone();
    tokio::task::spawn_blocking(move || {
        rbw::remote_api::load_policy_store()
            .ok()
            .and_then(|store| {
                store
                    .clients
                    .values()
                    .find(|client| client.fingerprint == fingerprint)
                    .map(|client| {
                        if client.name.trim().is_empty() {
                            client.id.clone()
                        } else {
                            client.name.clone()
                        }
                    })
            })
            .unwrap_or(fallback)
    })
    .await
    .unwrap_or_else(|_| "unknown-client".to_owned())
}

fn api_audit_outcome<T>(result: &Result<T, ApiError>) -> &'static str {
    result.as_ref().map_or_else(
        |error| match error.code {
            ErrorCode::InvalidRequest => "failure.invalid_request",
            ErrorCode::Unauthorized => "failure.unauthorized",
            ErrorCode::Forbidden => "failure.forbidden",
            ErrorCode::InvalidPassword => "failure.invalid_password",
            ErrorCode::NotFound => "failure.not_found",
            ErrorCode::VaultLocked => "failure.vault_locked",
            ErrorCode::ReauthenticationRequired => {
                "failure.reauthentication_required"
            }
            ErrorCode::Unavailable => "failure.unavailable",
            ErrorCode::TooManyRequests => "failure.too_many_requests",
        },
        |_| "success",
    )
}

async fn record_api_event(
    actor: String,
    operation: &'static str,
    meta: ApiAuditMeta,
    outcome: &'static str,
) {
    let Ok(config) = rbw::config::Config::load_async().await else {
        log::warn!("audit event could not read rbw configuration");
        return;
    };
    let config = config.audit;
    let mut event = rbw::audit::Event::new(actor, operation, outcome);
    if let Some(item_id) = meta.item_id.as_deref() {
        event = event.with_item_id(item_id);
    }
    if let Some(item_name) = meta.item_name.as_deref() {
        event = event.with_item_name(item_name);
    }
    if let Some(account) = meta.account.as_deref() {
        event = event.with_account(account);
    }
    if let Some(field) = meta.field.as_deref() {
        event = event.with_field(field);
    }
    if let Some(client) = meta.client.as_deref() {
        event = event.with_client(client);
    }
    rbw::audit::record_async_best_effort(config, event).await;
}

fn api_response<T: serde::Serialize>(
    result: Result<T, ApiError>,
) -> Response {
    let mut response = match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(error) => {
            let status = error.code.status();
            let retryable = error.retryable;
            let retry_after = error.retry_after_secs;
            let mut response = (status, Json(error)).into_response();
            if let Some(seconds) = retry_after {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
            } else if retryable {
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    HeaderValue::from_static("5"),
                );
            }
            response
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Only the items this client has field grants for: never the rest of the vault.
async fn list_items_inner(
    state: &ApiState,
    certificate_der: Option<&[u8]>,
) -> Result<rbw::remote_api::ItemListResponse, ApiError> {
    let (enabled, store) = (state.policy)().await?;
    if !enabled {
        return Err(ApiError::new(ErrorCode::Unauthorized));
    }
    let certificate_der = certificate_der
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let fingerprint =
        rbw::remote_api::certificate_fingerprint(certificate_der);
    let client = store
        .clients
        .values()
        .find(|client| client.fingerprint == fingerprint)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let mut names = match (
        &client.account,
        client.items.is_empty() && client.all_items.is_empty(),
    ) {
        (Some(account), false) => {
            (state.names_reader)(
                if client.all_items.is_empty() {
                    client.items.keys().cloned().collect()
                } else {
                    Vec::new()
                },
                account.clone(),
            )
            .await?
        }
        _ => std::collections::BTreeMap::new(),
    };
    let mut ids: std::collections::BTreeSet<String> =
        client.items.keys().cloned().collect();
    if !client.all_items.is_empty() {
        ids.extend(names.keys().cloned());
    }
    Ok(rbw::remote_api::ItemListResponse {
        items: ids
            .into_iter()
            .map(|id| {
                let mut fields = client.all_items.clone();
                if let Some(specific) = client.items.get(&id) {
                    for field in specific {
                        if !fields.contains(field) {
                            fields.push(field.clone());
                        }
                    }
                }
                rbw::remote_api::ItemSummary {
                    name: names.remove(&id),
                    id,
                    fields: fields
                        .iter()
                        .map(rbw::remote_api::FieldRef::path_token)
                        .collect(),
                }
            })
            .collect(),
    })
}

async fn read_status_inner(
    state: &ApiState,
    certificate_der: Option<&[u8]>,
) -> Result<StatusResponse, ApiError> {
    let (enabled, store) = (state.policy)().await?;
    let accounts =
        authorized_status_accounts(enabled, &store, certificate_der)?;
    let mut statuses = Vec::with_capacity(accounts.len());
    for account in &accounts {
        statuses.push((state.status_reader)(account.clone()).await?);
    }
    let client_names = store
        .clients
        .values()
        .map(|client| (client.id.clone(), client.name.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let events = (state.events_reader)(accounts, client_names).await;
    Ok(StatusResponse {
        api_version: 1,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        accounts: statuses,
        events,
    })
}

async fn read_field_inner(
    state: &ApiState,
    certificate_der: Option<&[u8]>,
    item_id: &str,
    field_token: &str,
) -> (Result<FieldReadResponse, ApiError>, ApiAuditMeta) {
    use rbw::remote_api::{FieldReadRequest, FieldRef};

    let mut meta = ApiAuditMeta::default();
    let (enabled, store) = match (state.policy)().await {
        Ok(value) => value,
        Err(err) => return (Err(err), meta),
    };
    if let Some(cert) = certificate_der {
        let fp = rbw::remote_api::certificate_fingerprint(cert);
        meta.account = store
            .clients
            .values()
            .find(|c| c.fingerprint == fp)
            .and_then(|c| c.account.clone());
    }
    let Ok(field) = field_token.parse::<FieldRef>() else {
        return (Err(ApiError::new(ErrorCode::InvalidRequest)), meta);
    };
    let account = match authorized_account(
        enabled,
        &store,
        certificate_der,
        item_id,
        &field,
    ) {
        Ok(account) => account,
        Err(err) => return (Err(err), meta),
    };
    meta.account = Some(account.clone());

    match (state.reader)(
        FieldReadRequest {
            item_id: item_id.to_owned(),
            field,
        },
        account,
    )
    .await
    {
        Ok((response, item_name)) => {
            meta.item_name = item_name;
            (Ok(response), meta)
        }
        Err(err) => (Err(err), meta),
    }
}

async fn unlock_account_inner(
    state: &ApiState,
    certificate_der: Option<&[u8]>,
    requested_account: Option<&str>,
    mut password: String,
) -> (Result<UnlockResponse, ApiError>, Option<String>) {
    let (enabled, store) = match (state.policy)().await {
        Ok(value) => value,
        Err(err) => {
            zeroize::Zeroize::zeroize(&mut password);
            return (Err(err), None);
        }
    };
    let account = match authorized_unlock_account(
        enabled,
        &store,
        certificate_der,
        requested_account,
    ) {
        Ok(account) => account,
        Err(err) => {
            zeroize::Zeroize::zeroize(&mut password);
            return (Err(err), requested_account.map(str::to_owned));
        }
    };
    let client = certificate_der
        .map(rbw::remote_api::certificate_fingerprint)
        .unwrap_or_default();
    let result = state
        .limited_unlock(&client, account.clone(), password)
        .await;
    (result, Some(account))
}

fn authorized_unlock_account(
    enabled: bool,
    store: &rbw::remote_api::PolicyStore,
    certificate_der: Option<&[u8]>,
    requested_account: Option<&str>,
) -> Result<String, ApiError> {
    if !enabled {
        return Err(ApiError::new(ErrorCode::Unauthorized));
    }
    let certificate_der = certificate_der
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let fingerprint =
        rbw::remote_api::certificate_fingerprint(certificate_der);
    let client = store
        .clients
        .values()
        .find(|client| client.fingerprint == fingerprint)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let target = requested_account
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| client.account.clone())
        .unwrap_or_else(|| "default".to_owned());
    if !client
        .unlock_accounts
        .iter()
        .any(|account| account == &target)
    {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    Ok(target)
}

fn authorized_account(
    enabled: bool,
    store: &rbw::remote_api::PolicyStore,
    certificate_der: Option<&[u8]>,
    item_id: &str,
    field: &rbw::remote_api::FieldRef,
) -> Result<String, ApiError> {
    if !enabled {
        return Err(ApiError::new(ErrorCode::Unauthorized));
    }
    let certificate_der = certificate_der
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let fingerprint =
        rbw::remote_api::certificate_fingerprint(certificate_der);
    let client = store
        .clients
        .values()
        .find(|client| client.fingerprint == fingerprint)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let account = client
        .account
        .clone()
        .ok_or_else(|| ApiError::new(ErrorCode::Forbidden))?;
    if !client.permits(item_id, field) {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    Ok(account)
}

fn authorized_status_accounts(
    enabled: bool,
    store: &rbw::remote_api::PolicyStore,
    certificate_der: Option<&[u8]>,
) -> Result<Vec<String>, ApiError> {
    if !enabled {
        return Err(ApiError::new(ErrorCode::Unauthorized));
    }
    let certificate_der = certificate_der
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let fingerprint =
        rbw::remote_api::certificate_fingerprint(certificate_der);
    let client = store
        .clients
        .values()
        .find(|client| client.fingerprint == fingerprint)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    if !client.status {
        return Err(ApiError::new(ErrorCode::Forbidden));
    }
    let accounts = rbw::remote_api::granted_status_accounts(client);
    if accounts.is_empty()
        || accounts.iter().any(|account| account.trim().is_empty())
    {
        return Err(ApiError::new(ErrorCode::Unavailable));
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw::remote_api::{
        browser_policy::BrowserPolicies, ClientPolicy, FieldRef, PolicyStore,
    };
    use rcgen::{
        CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn signed_browser_requests_use_live_policy_and_reject_replays() {
        use p256::ecdsa::signature::Signer as _;
        use rbw::remote_api::{
            browser_pairing::DOMAIN, browser_policy::BrowserClient,
        };

        let (state, policy, _) = test_state(b"unused", true, Arc::default());
        let signing_key =
            p256::ecdsa::SigningKey::from_slice(&[9_u8; 32]).unwrap();
        let point = signing_key.verifying_key().to_sec1_point(false);
        let public_key =
            rbw::base64::encode_url_safe_no_pad(point.as_bytes());
        let key =
            rbw::remote_api::browser_pairing::BrowserKey::parse(&public_key)
                .unwrap();
        let origin = "https://rbw.example";
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            format!("http://{}/v1/browser", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                signed_browser::router(state, origin.to_owned()),
            )
            .await
            .unwrap();
        });
        let http = reqwest::Client::new();
        let signed = |operation, payload| {
            let http = &http;
            let url = &url;
            let public_key = &public_key;
            let signing_key = &signing_key;
            async move {
                let challenge: serde_json::Value = http
                    .post(format!("{url}/challenge"))
                    .json(&serde_json::json!({"publicKey": public_key}))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let request = serde_json::json!({
                    "origin": origin, "challenge": challenge["challenge"],
                    "operation": operation, "payload": payload,
                })
                .to_string();
                let mut message = DOMAIN.to_vec();
                message.extend_from_slice(request.as_bytes());
                let sig: p256::ecdsa::Signature = signing_key.sign(&message);
                serde_json::json!({
                    "publicKey": public_key, "request": request,
                    "signature": rbw::base64::encode_url_safe_no_pad(sig.to_bytes()),
                })
            }
        };
        let send = |signed: serde_json::Value| {
            http.post(format!("{url}/request")).json(&signed).send()
        };
        let status = || signed("status", serde_json::Value::Null);
        assert_eq!(send(status().await).await.unwrap().status(), 403);
        policy.write().await.1.browser.clients.insert(
            key.id().to_owned(),
            BrowserClient {
                name: "test browser".into(),
                account: "personal".into(),
                policy: "read-only".into(),
            },
        );
        let request = status().await;
        assert_eq!(send(request.clone()).await.unwrap().status(), 200);
        assert_eq!(send(request).await.unwrap().status(), 401);
        let unlock = || {
            signed(
                "unlock",
                serde_json::json!({"password": "correct-password"}),
            )
        };
        assert_eq!(send(unlock().await).await.unwrap().status(), 403);
        policy
            .write()
            .await
            .1
            .browser
            .clients
            .get_mut(key.id())
            .unwrap()
            .policy = "admin".into();
        assert_eq!(send(unlock().await).await.unwrap().status(), 200);
        policy.write().await.1.browser.clients.remove(key.id());
        assert_eq!(send(status().await).await.unwrap().status(), 403);
        server.abort();
    }

    #[tokio::test]
    async fn revoked_unlock_is_denied_before_unlocker_runs() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cert = b"synthetic-client";
        let (mut state, policy, _) =
            test_state(cert, true, Arc::new(AtomicUsize::new(0)));
        let calls = Arc::new(AtomicUsize::new(0));
        let unlock_calls = calls.clone();
        state.unlocker = Arc::new(move |account, _| {
            unlock_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(UnlockResponse {
                    account,
                    state: VaultLockState::Unlocked,
                })
            })
        });
        assert!(unlock_account_inner(
            &state,
            Some(cert),
            Some("personal"),
            "password".into()
        )
        .await
        .0
        .is_ok());
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .unlock_accounts
            .clear();
        let result = unlock_account_inner(
            &state,
            Some(cert),
            Some("personal"),
            "password".into(),
        )
        .await
        .0;
        assert!(matches!(result.unwrap_err().code, ErrorCode::Forbidden));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(read_status_inner(&state, Some(cert)).await.is_ok());
        assert!(read_field_inner(&state, Some(cert), "item-1", "password")
            .await
            .0
            .is_ok());
    }

    #[tokio::test]
    async fn wrong_passwords_lock_the_client_out_with_retry_after() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cert = b"synthetic-client";
        let (mut state, _, _) =
            test_state(cert, true, Arc::new(AtomicUsize::new(0)));
        let calls = Arc::new(AtomicUsize::new(0));
        let unlock_calls = calls.clone();
        state.unlocker = Arc::new(move |_, _| {
            unlock_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(ApiError::new(ErrorCode::InvalidPassword)) })
        });
        let attempt = || {
            unlock_account_inner(
                &state,
                Some(cert),
                Some("personal"),
                "guess".into(),
            )
        };
        for _ in 0..rbw::remote_api::unlock_limit::CLIENT_SCHEDULE.free {
            let error = attempt().await.0.unwrap_err();
            assert!(matches!(error.code, ErrorCode::InvalidPassword));
        }
        let error = attempt().await.0.unwrap_err();
        assert!(matches!(error.code, ErrorCode::TooManyRequests));
        assert!(error
            .retry_after_secs
            .is_some_and(|s| (1..=31).contains(&s)));
        // The locked-out attempt never reached the unlocker.
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let response = api_response(Err::<(), _>(error));
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn unavailable_agent_and_success_do_not_count_as_failures() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let cert = b"synthetic-client";
        let (mut state, _, _) = test_state(
            cert,
            true,
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let outage = Arc::new(AtomicBool::new(true));
        let flag = outage.clone();
        state.unlocker = Arc::new(move |account, _| {
            let unavailable = flag.load(Ordering::SeqCst);
            Box::pin(async move {
                if unavailable {
                    Err(ApiError::new(ErrorCode::Unavailable))
                } else {
                    Ok(UnlockResponse {
                        account,
                        state: VaultLockState::Unlocked,
                    })
                }
            })
        });
        for _ in 0..10 {
            let error = unlock_account_inner(
                &state,
                Some(cert),
                Some("personal"),
                "pw".into(),
            )
            .await
            .0
            .unwrap_err();
            assert!(matches!(error.code, ErrorCode::Unavailable));
        }
        outage.store(false, Ordering::SeqCst);
        for _ in 0..10 {
            assert!(unlock_account_inner(
                &state,
                Some(cert),
                Some("personal"),
                "pw".into()
            )
            .await
            .0
            .is_ok());
        }
    }

    #[test]
    fn unlock_is_explicit_account_scoped_and_revocable() {
        let cert = b"synthetic-client";
        let client: ClientPolicy =
            serde_json::from_value(serde_json::json!({
                "id": "test", "name": "test",
                "fingerprint": rbw::remote_api::certificate_fingerprint(cert),
                "account": "personal", "status": true,
                "statusAccounts": ["work"],
                "items": {"item": ["password"]}
            }))
            .unwrap();
        assert_eq!(client.unlock_accounts, Vec::<String>::new());
        let mut store = PolicyStore {
            browser: BrowserPolicies::default(),
            access: rbw::remote_api::access_policy::AccessPolicies::default(),
            clients: std::collections::BTreeMap::from([(
                "test".into(),
                client,
            )]),
        };
        for account in [None, Some("personal"), Some("work")] {
            assert!(matches!(
                authorized_unlock_account(true, &store, Some(cert), account)
                    .unwrap_err()
                    .code,
                ErrorCode::Forbidden
            ));
        }
        store
            .clients
            .get_mut("test")
            .unwrap()
            .unlock_accounts
            .push("work".into());
        assert_eq!(
            authorized_unlock_account(true, &store, Some(cert), Some("work"))
                .unwrap(),
            "work"
        );
        assert!(authorized_unlock_account(
            true,
            &store,
            Some(cert),
            Some("personal")
        )
        .is_err());
        assert!(authorized_unlock_account(
            false,
            &store,
            Some(cert),
            Some("work")
        )
        .is_err());
        assert!(authorized_unlock_account(true, &store, None, Some("work"))
            .is_err());
        assert!(authorized_unlock_account(
            true,
            &store,
            Some(b"unknown"),
            Some("work")
        )
        .is_err());
        let client = store.clients.get_mut("test").unwrap();
        client.account = None;
        client.status = false;
        client.status_accounts.clear();
        client.items.clear();
        assert!(authorized_unlock_account(
            true,
            &store,
            Some(cert),
            Some("work")
        )
        .is_ok());
        assert!(authorized_status_accounts(true, &store, Some(cert)).is_err());
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "item",
            &FieldRef::Password
        )
        .is_err());
        store
            .clients
            .get_mut("test")
            .unwrap()
            .unlock_accounts
            .clear();
        assert!(authorized_unlock_account(
            true,
            &store,
            Some(cert),
            Some("work")
        )
        .is_err());
    }

    #[test]
    fn uri_match_requires_same_uri_grant() {
        let cert = b"synthetic-client";
        let client = ClientPolicy {
            id: "test".into(),
            name: "test".into(),
            fingerprint: rbw::remote_api::certificate_fingerprint(cert),
            account: Some("personal".into()),
            status: false,
            status_accounts: vec![],
            unlock_accounts: vec![],
            items: std::collections::BTreeMap::from([(
                "item".into(),
                vec![FieldRef::Uri(0)],
            )]),
            all_items: Vec::new(),
        };
        let store = PolicyStore {
            browser: BrowserPolicies::default(),
            access: rbw::remote_api::access_policy::AccessPolicies::default(),
            clients: std::collections::BTreeMap::from([(
                "test".into(),
                client,
            )]),
        };
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "item",
            &FieldRef::UriMatch(0)
        )
        .is_ok());
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "item",
            &FieldRef::UriMatch(1)
        )
        .is_err());
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "other",
            &FieldRef::UriMatch(0)
        )
        .is_err());
        assert!(authorized_account(
            true,
            &store,
            None,
            "item",
            &FieldRef::UriMatch(0)
        )
        .is_err());
    }

    #[test]
    fn account_wide_grants_are_explicit_and_field_scoped() {
        let cert = b"synthetic-client";
        let mut client = ClientPolicy {
            id: "test".into(),
            name: "test".into(),
            fingerprint: rbw::remote_api::certificate_fingerprint(cert),
            account: Some("personal".into()),
            status: false,
            status_accounts: vec![],
            unlock_accounts: vec![],
            items: std::collections::BTreeMap::new(),
            all_items: vec![
                FieldRef::Username,
                FieldRef::UriAll,
                FieldRef::CustomAll,
            ],
        };
        let mut store = PolicyStore {
            browser: BrowserPolicies::default(),
            access: rbw::remote_api::access_policy::AccessPolicies::default(),
            clients: std::collections::BTreeMap::new(),
        };
        store.clients.insert("test".into(), client.clone());
        for field in [
            FieldRef::Username,
            FieldRef::UriAll,
            FieldRef::Uri(3),
            FieldRef::UriMatch(3),
            FieldRef::Custom("token".into()),
        ] {
            assert!(authorized_account(
                true,
                &store,
                Some(cert),
                "any-item",
                &field
            )
            .is_ok());
        }
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "any-item",
            &FieldRef::Password
        )
        .is_err());
        client.all_items.clear();
        store.clients.insert("test".into(), client);
        assert!(authorized_account(
            true,
            &store,
            Some(cert),
            "any-item",
            &FieldRef::Uri(3)
        )
        .is_err());
    }

    #[tokio::test]
    async fn revoked_account_wide_uri_grant_stops_field_reads() {
        let cert = b"synthetic-client";
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (state, policy, _) = test_state(cert, true, calls.clone());
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .all_items = vec![FieldRef::UriAll];
        let (result, _) =
            read_field_inner(&state, Some(cert), "new-item", "uri_all").await;
        assert!(result.is_ok());
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .all_items
            .clear();
        let (result, _) =
            read_field_inner(&state, Some(cert), "new-item", "uri_all").await;
        assert!(result.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn listing_combines_account_wide_and_item_grants() {
        let cert = b"synthetic-client";
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut state, policy, _) = test_state(cert, true, calls);
        state.names_reader = Arc::new(|ids, _account| {
            Box::pin(async move {
                assert_eq!(ids, Vec::<String>::new());
                Ok(std::collections::BTreeMap::from([
                    ("item-1".into(), "first".into()),
                    ("new-item".into(), "second".into()),
                ]))
            })
        });
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .all_items = vec![FieldRef::Username, FieldRef::UriAll];
        let listing = list_items_inner(&state, Some(cert)).await.unwrap();
        assert_eq!(listing.items.len(), 2);
        let first = listing
            .items
            .iter()
            .find(|item| item.id == "item-1")
            .unwrap();
        assert!(first.fields.iter().any(|field| field == "password"));
        let new = listing
            .items
            .iter()
            .find(|item| item.id == "new-item")
            .unwrap();
        assert_eq!(new.fields, vec!["username", "uri_all"]);
    }

    struct TlsFixture {
        pki_dir: tempfile::TempDir,
        ca_pem: String,
        client_identity: Vec<u8>,
        client_cert_der: Vec<u8>,
    }

    fn tls_fixture() -> TlsFixture {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let mut server_params =
            CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        server_params.extended_key_usages =
            vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_issuer = Issuer::from_ca_cert_pem(
            &ca_cert.pem(),
            KeyPair::from_pem(&ca_key.serialize_pem()).unwrap(),
        )
        .unwrap();
        let server_cert = server_params
            .signed_by(&server_key, &server_issuer)
            .unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::default();
        client_params.extended_key_usages =
            vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_issuer = Issuer::from_ca_cert_pem(
            &ca_cert.pem(),
            KeyPair::from_pem(&ca_key.serialize_pem()).unwrap(),
        )
        .unwrap();
        let client_cert = client_params
            .signed_by(&client_key, &client_issuer)
            .unwrap();
        let pki_dir = tempfile::tempdir().unwrap();
        std::fs::write(pki_dir.path().join("ca.pem"), ca_cert.pem()).unwrap();
        std::fs::write(pki_dir.path().join("server.pem"), server_cert.pem())
            .unwrap();
        std::fs::write(
            pki_dir.path().join("server-key.pem"),
            server_key.serialize_pem(),
        )
        .unwrap();
        let mut identity = client_cert.pem().into_bytes();
        identity.extend_from_slice(client_key.serialize_pem().as_bytes());
        TlsFixture {
            pki_dir,
            ca_pem: ca_cert.pem(),
            client_identity: identity,
            client_cert_der: client_cert.der().to_vec(),
        }
    }

    fn test_state(
        certificate_der: &[u8],
        enabled: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (
        ApiState,
        Arc<tokio::sync::RwLock<(bool, PolicyStore)>>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering;

        let fingerprint =
            rbw::remote_api::certificate_fingerprint(certificate_der);
        let client = ClientPolicy {
            id: "client-1".to_owned(),
            name: "synthetic client".to_owned(),
            fingerprint,
            account: Some("personal".to_owned()),
            status: true,
            status_accounts: vec!["personal".to_owned()],
            unlock_accounts: vec!["personal".to_owned()],
            items: std::collections::BTreeMap::from([(
                "item-1".to_owned(),
                vec![FieldRef::Password],
            )]),
            all_items: Vec::new(),
        };
        let state_value = Arc::new(tokio::sync::RwLock::new((
            enabled,
            PolicyStore {
                browser: BrowserPolicies::default(),
                access:
                    rbw::remote_api::access_policy::AccessPolicies::default(),
                clients: std::collections::BTreeMap::from([(
                    client.id.clone(),
                    client,
                )]),
            },
        )));
        let policy_source = state_value.clone();
        let policy: Arc<dyn Fn() -> PolicyFuture + Send + Sync> =
            Arc::new(move || {
                let source = policy_source.clone();
                Box::pin(async move {
                    let (enabled, store) = source.read().await.clone();
                    Ok((enabled, store))
                })
            });
        let reader: Arc<
            dyn Fn(rbw::remote_api::FieldReadRequest, String) -> ReaderFuture
                + Send
                + Sync,
        > = Arc::new(
            move |request: rbw::remote_api::FieldReadRequest,
                  _account: String| {
                let calls = calls.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        FieldReadResponse {
                            field: request.field,
                            value: Some("synthetic-secret-value".to_owned()),
                            sensitive: true,
                        },
                        Some("Synthetic Item".to_owned()),
                    ))
                })
            },
        );
        let status_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let status_reader: Arc<dyn Fn(String) -> StatusFuture + Send + Sync> =
            Arc::new({
                let status_calls = status_calls.clone();
                move |account| {
                    let status_calls = status_calls.clone();
                    Box::pin(async move {
                        status_calls.fetch_add(1, Ordering::SeqCst);
                        match account.as_str() {
                            "personal" => Ok(AccountStatus {
                                account,
                                state: VaultLockState::Locked,
                            }),
                            "work" => Ok(AccountStatus {
                                account,
                                state: VaultLockState::Unlocked,
                            }),
                            "unavailable" => {
                                Err(ApiError::new(ErrorCode::Unavailable))
                            }
                            _ => Ok(AccountStatus {
                                account,
                                state: VaultLockState::Unconfigured,
                            }),
                        }
                    })
                }
            });
        let events_reader: Arc<
            dyn Fn(
                    Vec<String>,
                    std::collections::BTreeMap<String, String>,
                ) -> EventsFuture
                + Send
                + Sync,
        > = Arc::new(|_, _| Box::pin(async { Vec::new() }));
        let unlocker: Arc<
            dyn Fn(String, String) -> UnlockFuture + Send + Sync,
        > = Arc::new(|account, password| {
            Box::pin(async move {
                if password == "correct-password" {
                    Ok(UnlockResponse {
                        account,
                        state: VaultLockState::Unlocked,
                    })
                } else {
                    Err(ApiError::new(ErrorCode::InvalidPassword))
                }
            })
        });
        (
            ApiState {
                agent: None,
                policy,
                reader,
                status_reader,
                events_reader,
                unlocker,
                unlock_limiter: Arc::default(),
                names_reader: Arc::new(|item_ids: Vec<String>, _account| {
                    Box::pin(async move {
                        Ok(item_ids
                            .into_iter()
                            .map(|id| (id, "Synthetic Item".to_owned()))
                            .collect())
                    })
                }),
            },
            state_value,
            status_calls,
        )
    }

    async fn https_request(
        url: String,
        ca_pem: String,
        client_identity: Option<Vec<u8>>,
        path: &'static str,
    ) -> anyhow::Result<(
        reqwest::StatusCode,
        Option<String>,
        String,
        Option<String>,
    )> {
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes())?;
            let mut builder =
                reqwest::blocking::Client::builder().add_root_certificate(ca);
            if let Some(identity) = client_identity {
                builder =
                    builder.identity(reqwest::Identity::from_pem(&identity)?);
            }
            let response =
                builder.build()?.get(format!("{url}{path}")).send()?;
            let status = response.status();
            let cache_control = response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = response.text()?;
            Ok((status, cache_control, body, retry_after))
        })
        .await
        .unwrap()
    }

    async fn https_post(
        url: String,
        ca_pem: String,
        client_identity: Option<Vec<u8>>,
        path: &'static str,
        payload: serde_json::Value,
    ) -> anyhow::Result<(reqwest::StatusCode, String)> {
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes())?;
            let mut builder =
                reqwest::blocking::Client::builder().add_root_certificate(ca);
            if let Some(identity) = client_identity {
                builder =
                    builder.identity(reqwest::Identity::from_pem(&identity)?);
            }
            let response = builder
                .build()?
                .post(format!("{url}{path}"))
                .json(&payload)
                .send()?;
            let status = response.status();
            let body = response.text()?;
            Ok((status, body))
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn https_handler_enforces_grants_revocation_and_disabled_state() {
        // Deprecated since rustls 0.23.48 (no post-quantum key exchange);
        // the test only needs some provider, and rbw builds rustls with ring.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = tls_fixture();
        let tls = tls_config_at(fixture.pki_dir.path()).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (state, policy, status_calls) =
            test_state(&fixture.client_cert_der, true, calls.clone());
        let app = router(state);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let listener = listener.into_std().unwrap();
        let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls);
        let server =
            axum_server::from_tcp(listener).unwrap().acceptor(acceptor);
        let server_task = tokio::spawn(async move {
            server.serve(app.into_make_service()).await
        });
        let url = format!("https://localhost:{}", address.port());

        assert!(https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            None,
            "/v1/items/item-1/fields/password",
        )
        .await
        .is_err());

        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/items/item-1/fields/password",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(response.1.as_deref(), Some("no-store"));
        let payload: FieldReadResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(payload.value.as_deref(), Some("synthetic-secret-value"));

        // The listing names only granted items and holds no field values.
        let reads_before = calls.load(std::sync::atomic::Ordering::SeqCst);
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/items",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(response.1.as_deref(), Some("no-store"));
        assert!(!response.2.contains("synthetic-secret-value"));
        let listing: rbw::remote_api::ItemListResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(
            listing.items,
            [rbw::remote_api::ItemSummary {
                id: "item-1".to_owned(),
                name: Some("Synthetic Item".to_owned()),
                fields: vec!["password".to_owned()],
            }]
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            reads_before
        );

        // Status permission is distinct from item fields and reveals only
        // account names explicitly granted to this client.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .items
            .clear();
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        assert_eq!(response.1.as_deref(), Some("no-store"));
        let payload: StatusResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(payload.api_version, 1);
        assert_eq!(payload.agent_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(payload.accounts.len(), 1);
        assert_eq!(payload.accounts[0].account, "personal");
        assert_eq!(payload.accounts[0].state, VaultLockState::Locked);
        assert!(!response.2.contains("work"));
        assert!(!response.2.contains("client-1"));

        // Unlocking a granted account succeeds with valid password and rejects
        // an invalid password or an ungranted account.
        let unlock_ok = https_post(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/unlock",
            serde_json::json!({ "account": "personal", "password": "correct-password" }),
        )
        .await
        .unwrap();
        assert_eq!(unlock_ok.0, StatusCode::OK);
        let unlocked: UnlockResponse =
            serde_json::from_str(&unlock_ok.1).unwrap();
        assert_eq!(unlocked.account, "personal");
        assert_eq!(unlocked.state, VaultLockState::Unlocked);

        let unlock_bad_pw = https_post(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/unlock",
            serde_json::json!({ "account": "personal", "password": "wrong" }),
        )
        .await
        .unwrap();
        assert_eq!(unlock_bad_pw.0, StatusCode::UNPROCESSABLE_ENTITY);

        let unlock_forbidden = https_post(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/unlock",
            serde_json::json!({ "account": "ungranted", "password": "correct-password" }),
        )
        .await
        .unwrap();
        assert_eq!(unlock_forbidden.0, StatusCode::FORBIDDEN);

        // Multiple explicit grants return each account's state.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .status_accounts = vec!["personal".to_owned(), "work".to_owned()];
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        let payload: StatusResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(payload.accounts.len(), 2);
        assert_eq!(payload.accounts[0].account, "personal");
        assert_eq!(payload.accounts[0].state, VaultLockState::Locked);
        assert_eq!(payload.accounts[1].account, "work");
        assert_eq!(payload.accounts[1].state, VaultLockState::Unlocked);
        assert!(!response.2.contains("unavailable"));

        // Revoking one account removes its name and state immediately.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .status_accounts = vec!["personal".to_owned()];
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        let payload: StatusResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(payload.accounts.len(), 1);
        assert_eq!(payload.accounts[0].account, "personal");
        assert!(!response.2.contains("work"));

        // A deleted account remains visible only because it was granted.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .status_accounts = vec!["deleted-account".to_owned()];
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::OK);
        let payload: StatusResponse =
            serde_json::from_str(&response.2).unwrap();
        assert_eq!(payload.accounts.len(), 1);
        assert_eq!(payload.accounts[0].account, "deleted-account");
        assert_eq!(payload.accounts[0].state, VaultLockState::Unconfigured);
        assert!(!response.2.contains("personal"));

        // Temporary config failures use the shared retryable error contract.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .status_accounts = vec!["unavailable".to_owned()];
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.3.as_deref(), Some("5"));
        let error: ApiError = serde_json::from_str(&response.2).unwrap();
        assert!(matches!(error.code, ErrorCode::Unavailable));
        assert!(error.retryable);

        // A malformed policy that enables status without an account scope is
        // a repairable server error, not an empty successful response.
        {
            let mut state = policy.write().await;
            let client = state.1.clients.get_mut("client-1").unwrap();
            client.status_accounts.clear();
            client.account = None;
        }
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
        let error: ApiError = serde_json::from_str(&response.2).unwrap();
        assert!(matches!(error.code, ErrorCode::Unavailable));

        // Status authorization defaults to deny, independently of mTLS.
        policy
            .write()
            .await
            .1
            .clients
            .get_mut("client-1")
            .unwrap()
            .status = false;
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::FORBIDDEN);
        assert_eq!(response.1.as_deref(), Some("no-store"));

        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/items/item-1/fields/username",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::FORBIDDEN);

        // Removing the client from the current policy denies a subsequent
        // request using the same established client identity.
        policy.write().await.1 = PolicyStore::default();
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/items/item-1/fields/password",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::UNAUTHORIZED);

        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::UNAUTHORIZED);

        policy.write().await.0 = false;
        let response = https_request(
            url.clone(),
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/items/item-1/fields/password",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::UNAUTHORIZED);

        let response = https_request(
            url,
            fixture.ca_pem.clone(),
            Some(fixture.client_identity.clone()),
            "/v1/status",
        )
        .await
        .unwrap();
        assert_eq!(response.0, StatusCode::UNAUTHORIZED);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(status_calls.load(std::sync::atomic::Ordering::SeqCst), 6);

        server_task.abort();
    }
}
