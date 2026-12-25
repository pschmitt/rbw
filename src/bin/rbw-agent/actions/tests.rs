//! Tests of the agent's actions against a real config and local database, in
//! a temporary home.

use super::*;

const EMAIL: &str = "someone@example.com";
const PASSWORD: &str = "correct horse";
const ITERATIONS: u32 = 5000;

type State = std::sync::Arc<tokio::sync::Mutex<crate::state::State>>;

static HOME: std::sync::LazyLock<tempfile::TempDir> =
    std::sync::LazyLock::new(|| {
        let home = tempfile::tempdir().unwrap();
        for name in [
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            std::env::set_var(name, home.path().join(name));
        }
        home
    });
static ONE_AT_A_TIME: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

pub struct Vault {
    pub state: State,
    keys: rbw::locked::Keys,
    account: rbw::config::Account,
    server: String,
    // Dropping these would stop the timers.
    _timers: [tokio::sync::mpsc::UnboundedReceiver<u64>; 2],
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

fn password(password: &str) -> rbw::locked::Password {
    let mut bytes = rbw::locked::Vec::new();
    bytes.extend(password.bytes());
    rbw::locked::Password::new(bytes)
}

impl Vault {
    /// A locked vault without items, and a config with it as the only
    /// account.
    pub async fn new(server: &str) -> Self {
        let guard = ONE_AT_A_TIME.lock().await;
        let config = HOME.path().join("XDG_CONFIG_HOME/rbw");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("config.json"),
            serde_json::json!({
                "accounts": [{
                    "name": "test",
                    "email": EMAIL,
                    "baseUrl": server,
                }],
            })
            .to_string(),
        )
        .unwrap();

        let identity = rbw::identity::Identity::new(
            EMAIL,
            &password(PASSWORD),
            rbw::api::KdfType::Pbkdf2,
            ITERATIONS,
            None,
            None,
        )
        .unwrap();
        let keys = rbw::cipherstring::generate_attachment_keys();
        let (timeout, timer) = crate::timeout::Timeout::new();
        let (sync_timeout, sync_timer) = crate::timeout::Timeout::new();
        let vault = Self {
            state: std::sync::Arc::new(tokio::sync::Mutex::new(
                crate::state::State {
                    accounts: std::collections::HashMap::default(),
                    timeout,
                    timeout_duration: std::time::Duration::from_secs(1000),
                    sync_timeout,
                    sync_timeout_duration: std::time::Duration::ZERO,
                    notifications_handler: crate::notifications::Handler::new(
                    ),
                    last_environment: rbw::protocol::Environment::default(),
                    #[cfg(feature = "clipboard")]
                    clipboard: None,
                },
            )),
            account: resolve_account(None).await.unwrap(),
            server: server.to_string(),
            _timers: [timer, sync_timer],
            _guard: guard,
            keys,
        };
        let db = rbw::db::Db {
            access_token: Some("access".to_string()),
            refresh_token: Some("refresh".to_string()),
            kdf: Some(rbw::api::KdfType::Pbkdf2),
            iterations: Some(ITERATIONS),
            protected_key: Some(
                rbw::cipherstring::CipherString::wrap_key(
                    &identity.keys,
                    &vault.keys,
                )
                .unwrap()
                .to_string(),
            ),
            protected_private_key: Some(vault.encrypt("private key")),
            ..rbw::db::Db::default()
        };
        vault.save(&db);
        vault
    }

    pub async fn unlock(&self) {
        let mut key = rbw::locked::Vec::new();
        key.extend(b"private key".iter().copied());
        self.state.lock().await.set_unlocked(
            "test",
            self.keys.clone(),
            std::collections::HashMap::new(),
            rbw::locked::PrivateKey::new(key),
        );
    }

    fn encrypt(&self, value: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            &self.keys,
            value.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    fn load(&self) -> rbw::db::Db {
        rbw::db::Db::load(&self.server, EMAIL).unwrap()
    }

    fn save(&self, db: &rbw::db::Db) {
        db.save(&self.server, EMAIL).unwrap();
    }

    fn entry(&self, id: &str, data: rbw::db::EntryData) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: self.encrypt(id),
            data,
            fields: Vec::new(),
            notes: None,
            history: Vec::new(),
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            archived: false,
            archived_date: None,
            favorite: false,
            deleted: false,
            collection_ids: Vec::new(),
            attachments: Vec::new(),
            revision_date: None,
            blob: None,
        }
    }

    fn gpg_entry(&self, id: &str) -> rbw::db::Entry {
        let mut entry = self.entry(id, rbw::db::EntryData::SecureNote);
        entry.fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Hidden),
            name: Some(self.encrypt(rbw::item_fields::GPG_PRIVATE_KEY)),
            value: Some(self.encrypt("a key")),
            linked_id: None,
        });
        entry
    }

    async fn timer_runs(&self) -> bool {
        self.state.lock().await.timeout.remaining().is_some()
    }
}

/// A server that takes no access token, and calls `on_refresh` before it
/// refuses the refresh token, too.
async fn server_with_expired_session(
    on_refresh: impl Fn() + Clone + Send + Sync + 'static,
) -> String {
    let app = axum::Router::new()
        .route(
            "/identity/connect/token",
            axum::routing::post(move || {
                let on_refresh = on_refresh.clone();
                async move {
                    on_refresh();
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        r#"{"error":"invalid_grant"}"#,
                    )
                }
            }),
        )
        .fallback(|| async { axum::http::StatusCode::UNAUTHORIZED });
    serve(app).await
}

async fn serve(app: axum::Router) -> String {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

#[tokio::test]
async fn remote_unlock_checks_the_password_of_an_unlocked_account() {
    let vault = Vault::new("https://unlock.example.com").await;
    vault.unlock().await;

    let wrong = unlock_remote_account(
        vault.state.clone(),
        "test",
        "wrong".to_string(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        wrong.code,
        rbw::remote_api::ErrorCode::InvalidPassword
    ));
    assert!(!vault.timer_runs().await);

    unlock_remote_account(vault.state.clone(), "test", PASSWORD.to_string())
        .await
        .unwrap();
    assert!(vault.timer_runs().await);
}

#[tokio::test]
async fn remote_unlock_unlocks() {
    let vault = Vault::new("https://unlock.example.com").await;
    unlock_remote_account(vault.state.clone(), "test", "wrong".to_string())
        .await
        .unwrap_err();
    assert!(vault.state.lock().await.needs_unlock("test"));
    unlock_remote_account(vault.state.clone(), "test", PASSWORD.to_string())
        .await
        .unwrap();
    assert!(!vault.state.lock().await.needs_unlock("test"));
}

#[tokio::test]
async fn reading_gpg_cards_is_no_activity_and_asks_nothing() {
    let vault = Vault::new("https://gpg.example.com").await;
    let mut db = vault.load();
    db.entries.push(vault.gpg_entry("plain"));
    let mut reprompt = vault.gpg_entry("reprompt");
    reprompt.master_password_reprompt =
        rbw::api::CipherRepromptType::Password;
    db.entries.push(reprompt);
    let mut deleted = vault.gpg_entry("deleted");
    deleted.deleted = true;
    db.entries.push(deleted);
    vault.save(&db);

    // Locked: an error, where a prompt would wait for an answer.
    assert!(gpg_keys(vault.state.clone(), GpgKeysFor::PublicData)
        .await
        .is_err());

    vault.unlock().await;
    let keys = gpg_keys(vault.state.clone(), GpgKeysFor::PublicData)
        .await
        .unwrap();
    assert_eq!(
        keys.iter().map(|key| &*key.item_id).collect::<Vec<_>>(),
        ["plain", "reprompt"]
    );
    assert!(!vault.timer_runs().await);

    let keys = gpg_keys(vault.state.clone(), GpgKeysFor::Use("plain"))
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert!(vault.timer_runs().await);
    assert!(gpg_keys(vault.state.clone(), GpgKeysFor::Use("deleted"))
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn trashed_ssh_keys_are_not_served() {
    use ssh_agent_lib::ssh_key;
    let vault = Vault::new("https://ssh.example.com").await;
    vault.unlock().await;
    let private = ssh_key::PrivateKey::from(
        ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]),
    );
    let mut entry = vault.entry(
        "ssh",
        rbw::db::EntryData::SshKey {
            private_key: Some(vault.encrypt(
                &private.to_openssh(ssh_key::LineEnding::LF).unwrap(),
            )),
            public_key: Some(
                vault.encrypt(&private.public_key().to_openssh().unwrap()),
            ),
            fingerprint: None,
        },
    );
    for deleted in [false, true] {
        entry.deleted = deleted;
        let mut db = vault.load();
        db.entries = vec![entry.clone()];
        vault.save(&db);
        let listed = get_ssh_public_keys(vault.state.clone()).await.unwrap();
        assert_eq!(listed.is_empty(), deleted);
        let found = find_ssh_private_key(
            vault.state.clone(),
            private.public_key().clone(),
        )
        .await;
        assert_eq!(found.is_err(), deleted);
    }
}

#[tokio::test]
async fn token_writers_keep_everything_else() {
    let vault = Vault::new("https://tokens.example.com").await;
    let mut old = vault.load();

    let mut db = vault.load();
    db.entries.push(vault.gpg_entry("new"));
    vault.save(&db);

    old.access_token = Some("newer".to_string());
    save_tokens(&vault.account, &old).await.unwrap();
    let db = vault.load();
    assert_eq!(db.access_token.as_deref(), Some("newer"));
    assert_eq!(db.entries.len(), 1);

    old.access_token = Some("newest".to_string());
    old.save_tokens(&vault.server, EMAIL).unwrap();
    let db = vault.load();
    assert_eq!(db.access_token.as_deref(), Some("newest"));
    assert_eq!(db.entries.len(), 1);
}

#[tokio::test]
async fn concurrent_writers_lose_nothing() {
    let vault = Vault::new("https://lock.example.com").await;
    let server = vault.server.clone();
    let tokens = std::thread::spawn(move || {
        let mut db = rbw::db::Db::load(&server, EMAIL).unwrap();
        for i in 0..50 {
            db.access_token = Some(i.to_string());
            db.save_tokens(&server, EMAIL).unwrap();
        }
    });
    for i in 0..50 {
        let _lock = lock_db(&vault.account).await.unwrap();
        let mut db = load_db(&vault.account).await.unwrap();
        db.entries.push(vault.gpg_entry(&i.to_string()));
        save_db(&vault.account, &db).await.unwrap();
    }
    tokens.join().unwrap();
    let db = vault.load();
    assert_eq!(db.entries.len(), 50);
    assert_eq!(db.access_token.as_deref(), Some("49"));
}

#[tokio::test]
async fn an_expired_session_is_forgotten() {
    let server = server_with_expired_session(|| ()).await;
    let vault = Vault::new(&server).await;
    sync(None, vault.state.clone(), &vault.account)
        .await
        .unwrap_err();
    assert!(vault.load().needs_login());
}

#[tokio::test]
async fn a_login_during_a_sync_with_an_expired_session_is_kept() {
    let url = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let server = server_with_expired_session({
        let url = url.clone();
        // Would hang if the sync held the lock while it waits for us.
        move || {
            let db = rbw::db::Db {
                access_token: Some("new access".to_string()),
                refresh_token: Some("new refresh".to_string()),
                ..rbw::db::Db::default()
            };
            db.save_tokens(url.get().unwrap(), EMAIL).unwrap();
        }
    })
    .await;
    url.set(server.clone()).unwrap();
    let vault = Vault::new(&server).await;
    let _ = sync(None, vault.state.clone(), &vault.account).await;
    let db = vault.load();
    assert_eq!(db.access_token.as_deref(), Some("new access"));
    assert_eq!(db.refresh_token.as_deref(), Some("new refresh"));
}

#[tokio::test]
async fn sync_applies_to_the_database_as_it_is_then() {
    let url = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let app = axum::Router::new().fallback({
        let url = url.clone();
        move || {
            let server = url.get().unwrap().clone();
            async move {
                // Another process refreshes the tokens meanwhile.
                let mut db = rbw::db::Db::load(&server, EMAIL).unwrap();
                db.access_token = Some("new access".to_string());
                db.save_tokens(&server, EMAIL).unwrap();
                axum::Json(serde_json::json!({
                    "profile": {
                        "key": db.protected_key,
                        "privateKey": db.protected_private_key,
                        "organizations": [],
                    },
                    "ciphers": [],
                    "folders": [],
                    "collections": [],
                }))
            }
        }
    });
    let server = serve(app).await;
    url.set(server.clone()).unwrap();
    let vault = Vault::new(&server).await;
    let mut db = vault.load();
    db.entries.push(vault.gpg_entry("gone"));
    vault.save(&db);

    sync(None, vault.state.clone(), &vault.account)
        .await
        .unwrap();
    let db = vault.load();
    assert_eq!(db.entries, []);
    assert_eq!(db.access_token.as_deref(), Some("new access"));
}

#[test]
fn an_older_sync_does_not_replace_a_newer_one() {
    let (older, newer) = (sync_ticket(), sync_ticket());
    assert!(is_newest_sync("tickets", newer));
    assert!(!is_newest_sync("tickets", older));
    assert!(is_newest_sync("another account", older));
    assert!(is_newest_sync("tickets", sync_ticket()));
}
