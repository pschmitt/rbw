pub mod browser;

use anyhow::Context as _;
use sha2::Digest as _;

fn password_from_env() -> Option<rbw::locked::Password> {
    // Moved out of the environment as bytes (no extra copy) and wiped once
    // the locked buffer holds it. The process's own environment block keeps
    // the original for as long as the agent runs.
    use std::os::unix::ffi::OsStringExt as _;
    let val = zeroize::Zeroizing::new(
        std::env::var_os("BW_ACCOUNT_PASSWORD")?.into_vec(),
    );
    if val.is_empty() {
        return None;
    }
    let mut buf = rbw::locked::Vec::new();
    buf.extend(val.iter().copied());
    Some(rbw::locked::Password::new(buf))
}

// `client_id`/`client_secret` come from `--stdin` (e.g. for a fully
// non-interactive first registration on a brand-new host); when both are
// given, the pinentry prompt and its 3-attempt retry loop are skipped
// entirely -- there's no one to correct a typo interactively, so a bad key
// just fails once with a clear error instead of hanging on a pinentry
// nothing will ever answer. When either is absent, falls back to the
// original interactive pinentry flow, exactly as before.
pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
    account: &rbw::config::Account,
    client_id: Option<&rbw::locked::Password>,
    client_secret: Option<&rbw::locked::Password>,
) -> anyhow::Result<()> {
    let db = load_db(account)
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let email = account_email(account)?;

        if let (Some(client_id), Some(client_secret)) =
            (client_id, client_secret)
        {
            let apikey = rbw::locked::ApiKey::new(
                client_id.clone(),
                client_secret.clone(),
            );
            rbw::actions::register(&email, apikey)
                .await
                .context("failed to log in to bitwarden instance")?;

            respond_ack(sock).await?;

            return Ok(());
        }

        let url_str = account.base_url()?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let client_id = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
                Some(sock.inner()),
                config_pinentry_timeout().await?,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
                Some(sock.inner()),
                config_pinentry_timeout().await?,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    password: Option<&rbw::locked::Password>,
    totp: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let db = load_db(account)
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let email = account_email(account)?;

        if let Some(password) = password {
            login_with_resolved_password(
                state.clone(),
                password.clone(),
                totp,
                email,
                account,
            )
            .await?;
        } else {
            login_interactively(sock, state, environment, account, false)
                .await?;
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login_with_ui(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let db = load_db(account)
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());
    if db.needs_login() || db.protected_private_key.is_none() {
        login_interactively(sock, state, environment, account, true).await?;
    }
    respond_ack(sock).await
}

// Single-shot login using a password resolved via the client's
// `credential_source` (see `commands::resolve_credential_source` on the
// client side) instead of prompting via pinentry. Doesn't retry on
// `IncorrectPassword` like the interactive path does -- a resolved password
// that turns out to be wrong is a misconfiguration (a stale entry, most
// likely), not a typo worth prompting the user to fix by hand.
async fn login_with_resolved_password(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    password: rbw::locked::Password,
    totp: Option<&str>,
    email: String,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    match rbw::actions::login(&email, password.clone(), None, None).await {
        Ok((
            access_token,
            refresh_token,
            kdf,
            iterations,
            memory,
            parallelism,
            protected_key,
        )) => {
            login_success(
                state,
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
                password,
                email,
                account,
            )
            .await
        }
        Err(rbw::error::Error::TwoFactorRequired { providers, .. }) => {
            // Only the authenticator (TOTP) method can be satisfied with a
            // pre-computed code; anything else has no way to proceed
            // without an interactive prompt, so surface a clear error
            // instead of silently hanging (there's no pinentry available on
            // this path -- see the caller's doc comment).
            let Some(totp) = totp else {
                anyhow::bail!(
                    "account requires two-factor authentication ({providers:?}) \
                    but no TOTP secret was resolved from credential_source"
                );
            };
            if !providers
                .contains(&rbw::api::TwoFactorProviderType::Authenticator)
            {
                anyhow::bail!(
                    "account requires two-factor authentication via \
                    {providers:?}, which credential_source can't automate \
                    (only TOTP/authenticator codes can be)"
                );
            }
            let (
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            ) = rbw::actions::login(
                &email,
                password.clone(),
                Some(totp),
                Some(rbw::api::TwoFactorProviderType::Authenticator),
            )
            .await
            .context(
                "credential_source-resolved TOTP code was rejected by the \
                server",
            )?;
            login_success(
                state,
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
                password,
                email,
                account,
            )
            .await
        }
        Err(rbw::error::Error::IncorrectPassword { message }) => {
            Err(rbw::error::Error::IncorrectPassword { message }).context(
                "credential_source-resolved password was rejected by the \
                server",
            )
        }
        Err(e) => Err(e).context("failed to log in to bitwarden instance"),
    }
}

// The normal, fully-interactive login flow (pinentry for the password, and
// for a 2FA code if one is required) -- unchanged from before
// `credential_source` existed.
async fn login_interactively(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    account: &rbw::config::Account,
    client_ui: bool,
) -> anyhow::Result<()> {
    let url_str = account.base_url()?;
    let url =
        reqwest::Url::parse(&url_str).context("failed to parse base url")?;
    let Some(host) = url.host_str() else {
        return Err(anyhow::anyhow!(
            "couldn't find host in rbw base url {url_str}"
        ));
    };

    let email = account_email(account)?;

    let mut err_msg = None;
    let mut env_password_tried = false;
    'attempts: for i in 1_u8..=3 {
        let password = if i == 1 {
            if let Some(pw) = password_from_env() {
                env_password_tried = true;
                pw
            } else {
                login_prompt(
                    sock,
                    client_ui,
                    rbw::protocol::LoginPromptKind::Password,
                    "Master Password",
                    &format!("Log in to {host}"),
                    None,
                    environment,
                    true,
                )
                .await?
            }
        } else {
            let err = Some(format!(
                "{} (attempt {}/3)",
                err_msg.as_ref().unwrap(),
                if env_password_tried { i - 1 } else { i }
            ));
            login_prompt(
                sock,
                client_ui,
                rbw::protocol::LoginPromptKind::Password,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
            )
            .await?
        };
        match rbw::actions::login(&email, password.clone(), None, None).await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                login_success(
                    state.clone(),
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                    password,
                    email,
                    account,
                )
                .await?;
                break 'attempts;
            }
            Err(rbw::error::Error::TwoFactorRequired {
                providers,
                #[cfg(feature = "fido2")]
                webauthn,
                sso_email_2fa_session_token,
                ..
            }) => {
                let supported_types = vec![
                    #[cfg(feature = "fido2")]
                    rbw::api::TwoFactorProviderType::WebAuthn,
                    rbw::api::TwoFactorProviderType::Authenticator,
                    rbw::api::TwoFactorProviderType::Yubikey,
                    rbw::api::TwoFactorProviderType::Email,
                ];

                for provider in supported_types {
                    if providers.contains(&provider) {
                        if provider == rbw::api::TwoFactorProviderType::Email
                        {
                            if let Some(sso_email_2fa_session_token) =
                                sso_email_2fa_session_token
                            {
                                rbw::actions::send_two_factor_email(
                                    &email,
                                    &sso_email_2fa_session_token,
                                )
                                .await?;
                            }
                        }
                        let (
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                        ) = match provider {
                            #[cfg(feature = "fido2")]
                            rbw::api::TwoFactorProviderType::WebAuthn => {
                                let challenge = webauthn.as_ref().context(
                                    "server did not provide a WebAuthn challenge",
                                )?;
                                let token = crate::webauthn::authenticate(
                                    sock,
                                    environment,
                                    account,
                                    challenge.clone(),
                                )
                                .await?;
                                rbw::actions::login(
                                    &email,
                                    password.clone(),
                                    Some(&token),
                                    Some(provider),
                                )
                                .await
                                .context(
                                    "FIDO authentication failed; run login again for a new challenge",
                                )?
                            }
                            _ => {
                                two_factor(
                                    sock,
                                    environment,
                                    &email,
                                    password.clone(),
                                    provider,
                                    client_ui,
                                )
                                .await?
                            }
                        };
                        login_success(
                            state.clone(),
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                            password,
                            email,
                            account,
                        )
                        .await?;
                        break 'attempts;
                    }
                }
                if !cfg!(feature = "fido2")
                    && providers
                        .contains(&rbw::api::TwoFactorProviderType::WebAuthn)
                {
                    anyhow::bail!(
                        "FIDO 2FA requires rbw to be built with --features fido2"
                    );
                }
                return Err(anyhow::anyhow!(
                    "unsupported two factor methods: {providers:?}"
                ));
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }

    Ok(())
}

async fn login_prompt(
    sock: &mut crate::sock::Sock,
    client_ui: bool,
    kind: rbw::protocol::LoginPromptKind,
    prompt: &str,
    description: &str,
    error: Option<&str>,
    environment: &rbw::protocol::Environment,
    grab: bool,
) -> anyhow::Result<rbw::locked::Password> {
    if client_ui {
        sock.send(&rbw::protocol::Response::LoginPrompt {
            kind: Some(kind),
            title: format!("{prompt} · {description}"),
            error: error.map(str::to_owned),
        })
        .await?;
        let timeout = config_pinentry_timeout().await?;
        return if timeout == 0 {
            sock.recv_login_secret().await
        } else {
            tokio::time::timeout(
                std::time::Duration::from_secs(timeout),
                sock.recv_login_secret(),
            )
            .await
            .context("login prompt timed out")?
        };
    }
    rbw::pinentry::getpin(
        &config_pinentry().await?,
        prompt,
        description,
        error,
        environment,
        grab,
        Some(sock.inner()),
        config_pinentry_timeout().await?,
    )
    .await
    .context("failed to read login input from pinentry")
}

async fn two_factor(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    provider: rbw::api::TwoFactorProviderType,
    client_ui: bool,
) -> anyhow::Result<(
    String,
    String,
    rbw::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop if
            // we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            None
        };
        let code = login_prompt(
            sock,
            client_ui,
            match provider {
                rbw::api::TwoFactorProviderType::Authenticator => {
                    rbw::protocol::LoginPromptKind::Authenticator
                }
                _ => rbw::protocol::LoginPromptKind::Other,
            },
            provider.header(),
            provider.message(),
            err.as_deref(),
            environment,
            provider.grab(),
        )
        .await?;
        let code = std::str::from_utf8(code.password())
            .context("code was not valid utf8")?;
        match rbw::actions::login(
            email,
            password.clone(),
            Some(code),
            Some(provider),
        )
        .await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                return Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                ))
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            // can get this if the user passes an empty string
            Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                let message = "TOTP code is not a number".to_string();
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }

    unreachable!()
}

async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    password: rbw::locked::Password,
    email: String,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let lock = lock_db(account).await?;
    let mut db = load_db(account)
        .await
        .unwrap_or_else(|_| rbw::db::Db::new());
    db.access_token = Some(access_token.clone());
    db.refresh_token = Some(refresh_token.clone());
    db.kdf = Some(kdf);
    db.iterations = Some(iterations);
    db.memory = memory;
    db.parallelism = parallelism;
    db.protected_key = Some(protected_key.clone());
    save_db(account, &db).await?;
    drop(lock);

    sync(None, state.clone(), account).await?;
    let db = load_db(account).await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
        &protected_key,
        &protected_private_key,
        &db.protected_org_keys,
    );

    match res {
        Ok((keys, org_keys, rsa_private_key)) => {
            state.lock().await.set_unlocked(
                &account.name,
                keys,
                org_keys,
                rsa_private_key,
            );
            expand_after_unlock(&state, account).await;
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    password: Option<&rbw::locked::Password>,
    mut client: Option<&mut tokio::net::UnixStream>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    if !state.lock().await.needs_unlock(&account.name) {
        return Ok(());
    }

    // One unlock (and so one pinentry) per account at a time: concurrent
    // requests (an ssh client plus an `rbw get`, say) queue here and find the
    // account unlocked when it is their turn instead of each prompting. A
    // password handed in directly needs no prompt and skips the queue.
    let _gate = if password.is_some() {
        None
    } else {
        let gate = crate::state::unlock_gate(&account.name);
        let guard = match client.as_deref_mut() {
            // A client that gives up while waiting must not be prompted for
            // later.
            Some(client) => tokio::select! {
                guard = gate.lock_owned() => guard,
                () = rbw::pinentry::wait_for_client_disconnect(client) => {
                    return Err(anyhow::anyhow!(
                        "client disconnected while waiting to unlock"
                    ));
                }
            },
            None => gate.lock_owned().await,
        };
        Some(guard)
    };

    // Re-check: whoever held the gate before us may have unlocked it.
    if state.lock().await.needs_unlock(&account.name) {
        let db = load_db(account).await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let email = account_email(account)?;
        let description =
            format!("Unlock account '{}' ({email})", account.name);

        if let Some(password) = password {
            // Password was passed through stdin
            match rbw::actions::unlock(
                &email,
                password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys, rsa_private_key)) => {
                    return unlock_success(
                        state,
                        keys,
                        org_keys,
                        rsa_private_key,
                        account,
                    )
                    .await
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }

        let mut err_msg = None;
        let mut env_password_tried = false;
        for i in 1_u8..=3 {
            let password = if i == 1 {
                if let Some(pw) = password_from_env() {
                    env_password_tried = true;
                    pw
                } else {
                    rbw::pinentry::getpin(
                        &config_pinentry().await?,
                        "Master Password",
                        &description,
                        None,
                        environment,
                        true,
                        client.as_deref_mut(),
                        config_pinentry_timeout().await?,
                    )
                    .await
                    .context("failed to read password from pinentry")?
                }
            } else {
                let err = Some(format!(
                    "{} (attempt {}/3)",
                    err_msg.as_ref().unwrap(),
                    if env_password_tried { i - 1 } else { i }
                ));
                rbw::pinentry::getpin(
                    &config_pinentry().await?,
                    "Master Password",
                    &description,
                    err.as_deref(),
                    environment,
                    true,
                    client.as_deref_mut(),
                    config_pinentry_timeout().await?,
                )
                .await
                .context("failed to read password from pinentry")?
            };
            match rbw::actions::unlock(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys, rsa_private_key)) => {
                    unlock_success(
                        state,
                        keys,
                        org_keys,
                        rsa_private_key,
                        account,
                    )
                    .await?;
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    Ok(())
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    password: Option<&rbw::locked::Password>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    unlock_state(state, environment, password, Some(sock.inner()), account)
        .await?;

    respond_ack(sock).await?;

    Ok(())
}

async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
    rsa_private_key: rbw::locked::PrivateKey,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    state.lock().await.set_unlocked(
        &account.name,
        keys,
        org_keys,
        rsa_private_key,
    );
    expand_after_unlock(&state, account).await;
    cascade_unlock(&account.name);
    Ok(())
}

// Unlocking an account also unlocks the accounts whose master password is
// kept in its vault (`unlock.credentials`), so one unlock opens everything
// that was set up to follow it. The resolution lives in the CLI, which reads
// the linked item through this agent, so each follower is unlocked by a
// detached `rbw unlock --credentials-only`: it never prompts, does nothing
// for an account that is already unlocked, and unlocking a follower cascades
// again through this same function. Best effort and in the background; a
// follower that can't be unlocked this way stays locked, and so does one
// whose `unlock.policy` is `never`.
fn cascade_unlock(unlocked: &str) {
    let Ok(config) = rbw::config::Config::load() else {
        return;
    };
    let followers = config.credential_followers(unlocked);
    if followers.is_empty() {
        return;
    }
    let rbw = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("rbw")))
        .filter(|path| path.exists())
        .unwrap_or_else(|| "rbw".into());
    for follower in followers {
        log::debug!("unlocking {follower} from {unlocked}'s vault");
        let spawned = tokio::process::Command::new(&rbw)
            .args(["--account", &follower, "unlock", "--credentials-only"])
            .env(rbw::protocol::NO_AGENT_START_ENV, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(false)
            .spawn();
        match spawned {
            Ok(mut child) => {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
            Err(error) => {
                log::warn!(
                    "could not start the unlock of {follower}: {error}"
                );
            }
        }
    }
}

// Permanently, irrecoverably deletes every entry in the account's personal
// vault (`rbw purge-vault`). Re-derives the master password hash from a
// freshly entered password -- like `Login`/`Unlock`, this never reuses the
// agent's already-unlocked key material, since a hash proving current
// knowledge of the password is what the server's purge endpoint requires,
// and deriving it doesn't need decrypting anything the unlocked state
// holds.
pub async fn purge_vault(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    password: Option<&rbw::locked::Password>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let mut db = load_db(account).await?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };
    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };
    let memory = db.memory;
    let parallelism = db.parallelism;
    let email = account_email(account)?;

    let password = if let Some(password) = password {
        password.clone()
    } else {
        let description = format!(
            "PERMANENTLY PURGE the entire vault for account '{}' ({email})? \
             Enter the master password to confirm.",
            account.name
        );
        rbw::pinentry::getpin(
            &config_pinentry().await?,
            "Master Password",
            &description,
            None,
            environment,
            true,
            Some(sock.inner()),
            config_pinentry_timeout().await?,
        )
        .await
        .context("failed to read password from pinentry")?
    };

    let identity = rbw::identity::Identity::new(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let access_token = db
        .access_token
        .clone()
        .context("failed to find access token in db")?;
    let refresh_token = db
        .refresh_token
        .clone()
        .context("failed to find refresh token in db")?;

    let tokens = rbw::actions::purge_vault(
        &access_token,
        &refresh_token,
        &identity.master_password_hash,
    )
    .await
    .context("failed to purge vault (wrong master password?)")?;

    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_tokens(account, &db).await?;
    }

    // Refresh local state to reflect the now-empty vault.
    sync(None, state.clone(), account).await?;

    respond_ack(sock).await?;

    Ok(())
}

// What `rbw security` changes about the master key: the password (and,
// with `rotate_key`, the user key along with it), the KDF settings, or just
// the user key.
#[derive(Clone, Copy)]
pub enum MasterKeyChange<'a> {
    Password {
        new_password: &'a rbw::locked::Password,
        hint: Option<&'a str>,
        rotate_key: bool,
    },
    Kdf(rbw::actions::KdfSettings),
    RotateKey,
    UpgradeEncryption,
}

fn update_tokens(
    tokens: Option<rbw::actions::RefreshedTokens>,
    access_token: &mut String,
    refresh_token: &mut String,
) {
    if let Some(tokens) = tokens {
        *access_token = tokens.access_token;
        if let Some(token) = tokens.refresh_token {
            *refresh_token = token;
        }
    }
}

// Changes the account's master key (`rbw security`). The current password
// is verified locally first, by decrypting the user key with it. Without
// key rotation the user key stays the same and is only re-wrapped with the
// new master key, so nothing else in the vault changes. With it, a fresh
// user key replaces it and everything encrypted with the old one is
// re-encrypted (see `rbw::rotate`) in the same request.
pub async fn change_master_key(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    current_password: &rbw::locked::Password,
    change: MasterKeyChange<'_>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let db = load_db(account).await?;

    let current_kdf = rbw::actions::KdfSettings {
        kdf: db.kdf.context("failed to find kdf type in db")?,
        iterations: db
            .iterations
            .context("failed to find number of iterations in db")?,
        memory: db.memory,
        parallelism: db.parallelism,
    };
    let email = account_email(account)?;
    let protected_key = db
        .protected_key
        .clone()
        .context("failed to find protected key in db")?;

    let current = rbw::identity::Identity::new(
        &email,
        current_password,
        current_kdf.kdf,
        current_kdf.iterations,
        current_kdf.memory,
        current_kdf.parallelism,
    )?;
    let user_key = match rbw::cipherstring::CipherString::new(&protected_key)?
        .unwrap_key(&current.keys)
    {
        Ok(key) => key,
        Err(rbw::error::Error::InvalidMac) => {
            anyhow::bail!("current master password is incorrect")
        }
        Err(e) => return Err(e.into()),
    };

    let (new_password, new_kdf, rotate_key) = match change {
        MasterKeyChange::Password {
            new_password,
            rotate_key,
            ..
        } => (new_password, current_kdf, rotate_key),
        MasterKeyChange::Kdf(kdf) => (current_password, kdf, false),
        MasterKeyChange::RotateKey | MasterKeyChange::UpgradeEncryption => {
            (current_password, current_kdf, true)
        }
    };
    let upgrade = matches!(change, MasterKeyChange::UpgradeEncryption);
    if upgrade && user_key.is_v2() {
        anyhow::bail!("the account already uses V2 encryption");
    }
    let new = rbw::identity::Identity::new(
        &email,
        new_password,
        new_kdf.kdf,
        new_kdf.iterations,
        new_kdf.memory,
        new_kdf.parallelism,
    )?;
    let new_user_key = if !rotate_key {
        user_key.clone()
    } else if upgrade || user_key.is_v2() {
        rbw::locked::Keys::generate_v2()
    } else {
        // Same 64 random bytes as any other symmetric key.
        rbw::cipherstring::generate_attachment_keys()
    };
    let new_protected_key =
        rbw::cipherstring::CipherString::wrap_key(&new.keys, &new_user_key)?
            .to_string();

    let mut access_token = db
        .access_token
        .clone()
        .context("failed to find access token in db")?;
    let mut refresh_token = db
        .refresh_token
        .clone()
        .context("failed to find refresh token in db")?;

    let mut protected_private_key = None;
    let (path, body) = if rotate_key {
        let (tokens, sync) =
            rbw::actions::get_json(&access_token, &refresh_token, "/sync")
                .await?;
        update_tokens(tokens, &mut access_token, &mut refresh_token);
        let enrolled = sync["profile"]["organizations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|org| org["resetPasswordEnrolled"].as_bool() == Some(true));
        if enrolled {
            anyhow::bail!(
                "rotating the account key isn't supported while the account \
                 is enrolled in an organization's account recovery"
            );
        }
        let (tokens, grants) = rbw::actions::get_json(
            &access_token,
            &refresh_token,
            "/emergency-access/trusted",
        )
        .await?;
        update_tokens(tokens, &mut access_token, &mut refresh_token);
        // Confirmed (2) or further along: the grantee holds a copy of the
        // user key.
        let confirmed = grants["data"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|grant| grant["status"].as_u64().is_some_and(|s| s >= 2));
        if confirmed {
            anyhow::bail!(
                "rotating the account key isn't supported while emergency \
                 access is granted to someone"
            );
        }
        let (tokens, keys) = rbw::actions::get_json(
            &access_token,
            &refresh_token,
            "/accounts/keys",
        )
        .await?;
        update_tokens(tokens, &mut access_token, &mut refresh_token);
        let public_key = keys["publicKey"]
            .as_str()
            .context("server returned no public key")?;

        let vault =
            rbw::rotate::rotate_vault(&sync, &user_key, &new_user_key)?;
        protected_private_key = Some(vault.private_key.clone());
        if let Some(v2) = vault.v2.as_ref().filter(|_| upgrade) {
            let token = rbw::api::UpgradeToken {
                wrapped_user_key1: rbw::cipherstring::CipherString::wrap_key(
                    &new_user_key,
                    &user_key,
                )?
                .to_string(),
                wrapped_user_key2: rbw::cipherstring::CipherString::wrap_key(
                    &user_key,
                    &new_user_key,
                )?
                .to_string(),
            };
            (
                "/accounts/key-management/rotate-user-keys",
                rbw::actions::upgrade_encryption_body(
                    &new.email,
                    new_kdf,
                    &new_protected_key,
                    public_key,
                    &vault,
                    v2,
                    &token,
                ),
            )
        } else {
            (
                "/accounts/key-management/rotate-user-account-keys",
                rbw::actions::rotate_user_key_body(
                    &current.master_password_hash,
                    &new.email,
                    new_kdf,
                    &new.master_password_hash,
                    &new_protected_key,
                    public_key,
                    &vault,
                ),
            )
        }
    } else if let MasterKeyChange::Password { hint, .. } = change {
        (
            "/accounts/password",
            rbw::actions::change_password_body(
                &current.master_password_hash,
                &new.email,
                new_kdf,
                &new.master_password_hash,
                &new_protected_key,
                hint,
            ),
        )
    } else {
        (
            "/accounts/kdf",
            rbw::actions::change_kdf_body(
                &current.master_password_hash,
                &new.email,
                new_kdf,
                &new.master_password_hash,
                &new_protected_key,
            ),
        )
    };

    let tokens = rbw::actions::post_master_key_change(
        &access_token,
        &refresh_token,
        path,
        body,
    )
    .await
    .map_err(|e| match e {
        rbw::error::Error::RequestFailed { status: 404 }
        | rbw::error::Error::RequestFailedWithBody { status: 404, .. }
            if upgrade =>
        {
            anyhow::anyhow!("the server doesn't support V2 encryption")
        }
        e => anyhow::Error::from(e)
            .context("server rejected the master key change"),
    })?;
    update_tokens(tokens, &mut access_token, &mut refresh_token);

    let lock = lock_db(account).await?;
    // A sync that is still under way may bring the old keys.
    is_newest_sync(&account.name, sync_ticket());
    let mut db = load_db(account).await?;
    db.access_token = Some(access_token);
    db.refresh_token = Some(refresh_token);
    db.protected_key = Some(new_protected_key);
    db.kdf = Some(new_kdf.kdf);
    db.iterations = Some(new_kdf.iterations);
    db.memory = new_kdf.memory;
    db.parallelism = new_kdf.parallelism;
    if let Some(protected_private_key) = protected_private_key {
        db.protected_private_key = Some(protected_private_key);
    }
    save_db(account, &db).await?;
    drop(lock);

    if upgrade {
        // Unlike after a rotation, the session goes on.
        if let Some(keys) = state
            .lock()
            .await
            .account_mut(&account.name)
            .priv_key
            .as_mut()
        {
            *keys = new_user_key;
        }
    } else if rotate_key {
        // The unlocked state still holds the old user key.
        state.lock().await.clear_account(&account.name);
        tokio::spawn(crate::agent::record_agent_lock(
            "agent.key_rotation_lock",
            None,
        ));
    }

    // The server rotates the account's security stamp, which may end the
    // current session. `sync` clears the tokens when it has, so the
    // client's follow-up login with the new password re-authenticates.
    if let Err(e) = sync(None, state.clone(), account).await {
        eprintln!("sync after master key change failed: {e:#}");
    }

    respond_ack(sock).await?;

    Ok(())
}

// Creates a new organization owned by the current account (`rbw org
// create`). Needs the account's own RSA key pair to encrypt a freshly
// generated org key to itself as the initial (and, at creation time,
// only) member -- so this reads the private key retained in agent state
// from the original unlock, the same one `refresh_org_keys` uses.
pub async fn create_org(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: &rbw::config::Account,
    name: &str,
) -> anyhow::Result<()> {
    let rsa_private_key = {
        let state = state.lock().await;
        state
            .account(&account.name)
            .and_then(|a| a.rsa_private_key.clone())
            .context("account must be unlocked to create an organization")?
    };

    let public_key =
        rbw::cipherstring::rsa_public_key_from_private(&rsa_private_key)
            .context("failed to derive RSA public key")?;

    let org_key = rbw::cipherstring::generate_attachment_keys();
    let encrypted_key = rbw::cipherstring::CipherString::encrypt_asymmetric(
        &public_key,
        org_key.as_bytes(),
    )?
    .to_string();
    let encrypted_collection_name =
        rbw::cipherstring::CipherString::encrypt_symmetric(
            &org_key,
            b"Default Collection",
        )?
        .to_string();

    let email = account_email(account)?;
    let mut db = load_db(account).await?;
    let access_token = db
        .access_token
        .clone()
        .context("failed to find access token in db")?;
    let refresh_token = db
        .refresh_token
        .clone()
        .context("failed to find refresh token in db")?;

    let (tokens, id) = rbw::actions::create_org(
        &access_token,
        &refresh_token,
        name,
        &email,
        &encrypted_key,
        &encrypted_collection_name,
    )
    .await
    .context("failed to create organization")?;

    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_tokens(account, &db).await?;
    }

    // Refresh local state so the new org's key (and its default
    // collection) are usable right away.
    sync(None, state.clone(), account).await?;

    sock.send(&rbw::protocol::Response::CreateOrg { id })
        .await?;

    Ok(())
}

// Confirms an org member who has accepted their invite (`rbw org
// confirm`). The org's own key is already cached in agent state (from
// unlock, or `refresh_org_keys` after a later sync) -- this just
// re-encrypts it to the target's public key, which the client already
// fetched (a plain lookup, no secret material of ours involved) and
// passed through.
pub async fn confirm_org_user(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: &rbw::config::Account,
    org_id: &str,
    user_id: &str,
    public_key_der_b64: &str,
) -> anyhow::Result<()> {
    let org_key = {
        let state = state.lock().await;
        state.key(&account.name, Some(org_id)).cloned().context(
            "org key not available -- is the account unlocked and a \
                 member of this org?",
        )?
    };

    let der = rbw::base64::decode(public_key_der_b64)
        .context("invalid base64 public key")?;
    let public_key = rbw::cipherstring::rsa_public_key_from_der(&der)
        .context("failed to parse the target member's public key")?;

    let encrypted_key = rbw::cipherstring::CipherString::encrypt_asymmetric(
        &public_key,
        org_key.as_bytes(),
    )?
    .to_string();

    let mut db = load_db(account).await?;
    let access_token = db
        .access_token
        .clone()
        .context("failed to find access token in db")?;
    let refresh_token = db
        .refresh_token
        .clone()
        .context("failed to find refresh token in db")?;

    let tokens = rbw::actions::confirm_org_user(
        &access_token,
        &refresh_token,
        org_id,
        user_id,
        &encrypted_key,
    )
    .await
    .context("failed to confirm organization member")?;

    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_tokens(account, &db).await?;
    }

    sync(None, state.clone(), account).await?;

    respond_ack(sock).await?;

    Ok(())
}

// Permanently deletes an entire organization (`rbw org delete`). Same
// master-password re-proof as `purge_vault`, for the same reason (proving
// current intent/knowledge, not decrypting anything -- deriving the hash
// doesn't need the org's own key at all).
pub async fn delete_org(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    password: Option<&rbw::locked::Password>,
    account: &rbw::config::Account,
    org_id: &str,
) -> anyhow::Result<()> {
    let mut db = load_db(account).await?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };
    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };
    let memory = db.memory;
    let parallelism = db.parallelism;
    let email = account_email(account)?;

    let password = if let Some(password) = password {
        password.clone()
    } else {
        let description = format!(
            "PERMANENTLY DELETE the organization {org_id} for account \
             '{}' ({email})? Enter the master password to confirm.",
            account.name
        );
        rbw::pinentry::getpin(
            &config_pinentry().await?,
            "Master Password",
            &description,
            None,
            environment,
            true,
            Some(sock.inner()),
            config_pinentry_timeout().await?,
        )
        .await
        .context("failed to read password from pinentry")?
    };

    let identity = rbw::identity::Identity::new(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let access_token = db
        .access_token
        .clone()
        .context("failed to find access token in db")?;
    let refresh_token = db
        .refresh_token
        .clone()
        .context("failed to find refresh token in db")?;

    let tokens = rbw::actions::delete_org(
        &access_token,
        &refresh_token,
        org_id,
        &identity.master_password_hash,
    )
    .await
    .context("failed to delete organization (wrong master password?)")?;

    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
        save_tokens(account, &db).await?;
    }

    sync(None, state.clone(), account).await?;

    respond_ack(sock).await?;

    Ok(())
}

// Lock the account the client named explicitly (`rbw -a NAME lock`), or
// every account when the request doesn't carry one (plain `rbw lock`,
// `rbw lock --all`, and requests from older clients).
pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: Option<&str>,
) -> anyhow::Result<()> {
    {
        let mut state = state.lock().await;
        match account {
            Some(name) => state.clear_account(name),
            None => state.clear(),
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock(&account.name) {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

// An account that was upgraded to V2 encryption elsewhere has a new user key,
// but its sessions stay: get the new key with the old one, or lock.
async fn follow_upgrade(
    state: &tokio::sync::Mutex<crate::state::State>,
    account: &rbw::config::Account,
    db: &rbw::db::Db,
    token: Option<&rbw::api::UpgradeToken>,
) {
    let mut state = state.lock().await;
    let Some(old) = state
        .key(&account.name, None)
        .filter(|key| db.is_v2() && !key.is_v2())
    else {
        return;
    };
    match token.map(|token| rbw::actions::upgraded_user_key(token, old)) {
        Some(Ok(new)) => {
            state.account_mut(&account.name).priv_key = Some(new);
        }
        res => {
            if let Some(Err(e)) = res {
                log::warn!("invalid V2 upgrade token: {e}");
            }
            log::info!(
                "locking {}: its encryption was upgraded",
                account.name
            );
            state.clear_account(&account.name);
        }
    }
}

// Turns the items a V2 account has as blobs into individually encrypted
// fields, as far as the keys for that are there. Returns whether anything in
// `db` changed.
fn expand_items(
    state: &crate::state::State,
    account: &rbw::config::Account,
    db: &mut rbw::db::Db,
) -> bool {
    let Some(user_key) = state.key(&account.name, None) else {
        return false;
    };
    let mut changed = false;
    let key_id = user_key.key_id().ok().map(|id| rbw::cose::hex(&id));
    if db.user_key_id != key_id {
        db.user_key_id = key_id;
        changed = true;
    }
    for entry in db.entries.iter_mut().filter(|entry| entry.is_sealed()) {
        let Some(owner) = state.key(&account.name, entry.org_id.as_deref())
        else {
            continue;
        };
        changed = true;
        if let Err(e) = rbw::api::expand_blob(entry, owner) {
            log::warn!("failed to decrypt item {}: {e}", entry.id);
            // Keep it visible, as an item of an unknown type, which is
            // never written.
            if let Ok(name) =
                rbw::cipherstring::CipherString::encrypt_symmetric(
                    owner,
                    b"(item that can't be decrypted)",
                )
            {
                entry.name = name.to_string();
                entry.key = None;
                entry.data = rbw::db::EntryData::Unknown { cipher_type: 0 };
            }
        }
    }
    changed
}

// Items that were synced while the account was locked.
async fn expand_after_unlock(
    state: &tokio::sync::Mutex<crate::state::State>,
    account: &rbw::config::Account,
) {
    let res = async {
        let _lock = lock_db(account).await?;
        let mut db = load_db(account).await?;
        let changed = expand_items(&*state.lock().await, account, &mut db);
        if changed {
            save_entries(state, account, &db).await?;
        }
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = res {
        log::warn!("failed to update the local database: {e:#}");
    }
}

// Seals personal items that are about to be sent to the server, if that's how
// the account stores them. See `rbw::blob`.
pub async fn prepare_items(
    state: &tokio::sync::Mutex<crate::state::State>,
    account: &rbw::config::Account,
    items: Vec<rbw::protocol::UnsealedItem>,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let db = load_db(account).await?;
    let state = state.lock().await;
    let user_key = state
        .key(&account.name, None)
        .context("account must be unlocked to write to it")?;
    let key_id = rbw::cose::hex(&user_key.key_id()?);

    let seal = user_key.is_v2()
        && match (&db.protected_signing_key, &db.security_state) {
            (Some(signing_key), Some(security_state)) => {
                rbw::actions::security_version(
                    user_key,
                    signing_key,
                    security_state,
                )
                .context("failed to verify the account's security state")?
                    >= rbw::blob::SECURITY_VERSION
            }
            _ => false,
        };

    let mut res = vec![];
    for rbw::protocol::UnsealedItem { id, mut item } in items {
        item["encryptedByKeyId"] = key_id.clone().into();
        let current = id
            .as_ref()
            .and_then(|id| db.entries.iter().find(|entry| entry.id == *id));
        // An item without a key of its own stays as it is: it would get one,
        // which its attachments aren't encrypted with, nor whatever the
        // client is going to add to it next.
        if seal && current.is_none_or(|entry| entry.key.is_some()) {
            let blob = current.and_then(|entry| entry.blob.as_deref());
            rbw::blob::seal(&mut item, blob, user_key, user_key)
                .context("failed to seal the item")?;
        }
        res.push(item);
    }
    Ok(res)
}

pub async fn seal_items(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    items: Vec<rbw::protocol::UnsealedItem>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    anyhow::ensure!(items.len() <= 10_000, "too many items");
    let items = prepare_items(&state, account, items).await?;
    sock.send(&rbw::protocol::Response::SealItems { items })
        .await?;
    Ok(())
}

static SYNC_TICKETS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);
// The newest sync (by when it started) stored for each account.
static STORED_SYNCS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, u64>>,
> = std::sync::LazyLock::new(Default::default);

fn sync_ticket() -> u64 {
    SYNC_TICKETS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

// Whether no sync that started after `ticket` was stored yet; notes this one
// as stored then. Call with the database's lock held.
fn is_newest_sync(account: &str, ticket: u64) -> bool {
    let mut stored = STORED_SYNCS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let newest = stored.entry(account.to_string()).or_default();
    if *newest > ticket {
        return false;
    }
    *newest = ticket;
    true
}

pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let ticket = sync_ticket();
    let db = load_db(account).await?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    let (tokens, synced) =
        match rbw::actions::sync(&access_token, &refresh_token).await {
            Ok(v) => v,
            Err(rbw::error::Error::SessionExpired) => {
                // The refresh token is dead and can't be recovered from, unlike
                // a merely-expired access token -- clear both so needs_login()
                // is true again and the next Login action actually
                // re-authenticates instead of silently no-opping (see
                // `login`, above). Unless someone logged in again meanwhile:
                // then these are other tokens.
                let _lock = lock_db(account).await?;
                let mut db = load_db(account).await?;
                if db.refresh_token.as_ref() == Some(&refresh_token) {
                    db.access_token = None;
                    db.refresh_token = None;
                    save_db(account, &db).await?;
                }
                return Err(rbw::error::Error::SessionExpired.into());
            }
            Err(e) => {
                return Err(anyhow::Error::from(e)
                    .context("failed to sync database from server"));
            }
        };
    // The request took a while: apply its result to the database as it is now.
    let lock = lock_db(account).await?;
    let mut db = load_db(account).await?;
    if let Some(tokens) = tokens {
        db.access_token = Some(tokens.access_token);
        if let Some(refresh_token) = tokens.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
    }
    if !is_newest_sync(&account.name, ticket) {
        // A sync that started after this one is already stored, and this
        // answer may be from before what that one saw.
        save_db(account, &db).await?;
        drop(lock);
        if let Some(sock) = sock {
            respond_ack(sock).await?;
        }
        return Ok(());
    }
    db.protected_key = Some(synced.protected_key);
    db.protected_private_key = Some(synced.protected_private_key);
    db.protected_org_keys = synced.protected_org_keys;
    db.protected_signing_key = synced.protected_signing_key;
    db.security_state = synced.security_state;
    let mut previous = std::mem::replace(&mut db.entries, synced.entries)
        .into_iter()
        .filter(|entry| entry.blob.is_some() && !entry.is_sealed())
        .map(|entry| (entry.id.clone(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    for entry in db.entries.iter_mut().filter(|entry| entry.is_sealed()) {
        // An item that didn't change keeps its fields as they were encrypted
        // before, which is also what the reprompt check knows them by.
        if let Some(old) = previous
            .remove(&entry.id)
            .filter(|old| old.blob == entry.blob && old.key == entry.key)
        {
            entry.name = old.name;
            entry.data = old.data;
            entry.fields = old.fields;
            entry.notes = old.notes;
            entry.history = old.history;
        }
    }
    db.collections = synced.collections;
    db.organizations = synced.organizations;
    follow_upgrade(&state, account, &db, synced.upgrade_token.as_ref()).await;
    // A newly created/joined org's key would otherwise stay undecryptable
    // (and its collections unusable) until the next full lock+unlock --
    // this refreshes it immediately using the private key retained from
    // the original unlock. A no-op if the account isn't currently
    // unlocked.
    state
        .lock()
        .await
        .refresh_org_keys(&account.name, &db.protected_org_keys);
    expand_items(&*state.lock().await, account, &mut db);
    save_entries(&state, account, &db).await?;
    drop(lock);

    if let Err(e) = subscribe_to_notifications(state.clone(), account).await {
        log::warn!("failed to subscribe to notifications: {e:#}");
    }

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

// Ask for the master password again (the entry has master password
// reprompt enabled) and check it. Runs without the state lock: the prompt can
// take minutes (up to three of them), and holding the lock would stall every
// other request, the lock timeout and the ssh agent.
async fn reprompt_master_password(
    environment: &rbw::protocol::Environment,
    mut client: Option<&mut tokio::net::UnixStream>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    const DESCRIPTION: &str =
        "Accessing this entry requires the master password";
    let db = load_db(account).await?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };

    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };

    let memory = db.memory;
    let parallelism = db.parallelism;

    let Some(protected_key) = db.protected_key else {
        return Err(anyhow::anyhow!("failed to find protected key in db"));
    };
    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let email = account_email(account)?;

    let mut err_msg = None;
    let mut env_password_tried = false;
    for i in 1_u8..=3 {
        let password = if i == 1 {
            if let Some(pw) = password_from_env() {
                env_password_tried = true;
                pw
            } else {
                rbw::pinentry::getpin(
                    &config_pinentry().await?,
                    "Master Password",
                    DESCRIPTION,
                    None,
                    environment,
                    true,
                    client.as_deref_mut(),
                    config_pinentry_timeout().await?,
                )
                .await
                .context("failed to read password from pinentry")?
            }
        } else {
            let err = Some(format!(
                "{} (attempt {}/3)",
                err_msg.as_ref().unwrap(),
                if env_password_tried { i - 1 } else { i }
            ));
            rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                DESCRIPTION,
                err.as_deref(),
                environment,
                true,
                client.as_deref_mut(),
                config_pinentry_timeout().await?,
            )
            .await
            .context("failed to read password from pinentry")?
        };
        match rbw::actions::unlock(
            &email,
            &password,
            kdf,
            iterations,
            memory,
            parallelism,
            &protected_key,
            &protected_private_key,
            &db.protected_org_keys,
        ) {
            Ok(_) => {
                break;
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to unlock database");
                }
                err_msg = Some(message);
            }
            Err(e) => return Err(e).context("failed to unlock database"),
        }
    }
    Ok(())
}

/// What to do about a value whose item asks for the master password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reprompt {
    Ask,
    /// Decrypt it without asking. Only for a caller that keeps the value
    /// inside the agent and passes on nothing but public data made from it.
    Internal,
}

async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    attachment_key: Option<&str>,
    client: Option<&mut tokio::net::UnixStream>,
    account: &rbw::config::Account,
) -> anyhow::Result<String> {
    decrypt_cipher_with(
        state,
        environment,
        cipherstring,
        entry_key,
        org_id,
        attachment_key,
        client,
        account,
        Reprompt::Ask,
    )
    .await
}

async fn decrypt_cipher_with(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    // Set when `cipherstring` is wrapped in an attachment's own key (e.g. an
    // attachment file name) rather than directly in the entry's key.
    attachment_key: Option<&str>,
    client: Option<&mut tokio::net::UnixStream>,
    account: &rbw::config::Account,
    reprompt: Reprompt,
) -> anyhow::Result<String> {
    // Gather what is needed under the lock, then release it for the
    // (possibly slow) master password prompts and take it again to decrypt.
    let initialized = state
        .lock()
        .await
        .master_password_reprompt_initialized(&account.name);
    if !initialized {
        let db = load_db(account).await?;
        let mut state = state.lock().await;
        // Another request may have initialised it while the db was loading.
        if !state.master_password_reprompt_initialized(&account.name) {
            state.set_master_password_reprompt(&account.name, &db.entries);
        }
    }

    let mut sha256 = sha2::Sha256::new();
    sha256.update(cipherstring);
    let master_password_reprompt: [u8; 32] = sha256.finalize().into();
    let needs_reprompt = {
        let state = state.lock().await;
        if state.key(&account.name, org_id).is_none() {
            return Err(anyhow::anyhow!(
                "failed to find decryption keys in in-memory state"
            ));
        }
        state.master_password_reprompt_contains(
            &account.name,
            &master_password_reprompt,
        )
    };

    if needs_reprompt && reprompt == Reprompt::Ask {
        reprompt_master_password(environment, client, account).await?;
    }

    // The account may have been locked while the prompt was open: look the
    // keys up again instead of trusting the check above.
    let state = state.lock().await;
    let Some(keys) = state.key(&account.name, org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = if let Some(entry_key) = entry_key {
        let key_cipherstring =
            rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
        Some(
            key_cipherstring.unwrap_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?,
        )
    } else {
        None
    };
    // An attachment key is itself wrapped in the entry's effective key, same
    // as the entry key is wrapped in the account keys. Kept separate from
    // `entry_key` (rather than shadowing it) because some older Bitwarden
    // attachments — migrated to a dedicated attachment key for their data at
    // some point in Bitwarden's history — still have their file name
    // encrypted with the entry's key from before that migration; decrypting
    // below falls back to `entry_key` if the attachment key doesn't work.
    let attachment_key = attachment_key
        .map(|attachment_key| {
            let key_cipherstring =
                rbw::cipherstring::CipherString::new(attachment_key)
                    .context("failed to parse attachment encryption key")?;
            key_cipherstring
                .decrypt_attachment_key(keys, entry_key.as_ref())
                .context("failed to decrypt attachment encryption key")
        })
        .transpose()?;

    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let decrypted = attachment_key
        .as_ref()
        .map_or_else(
            || cipherstring.decrypt_symmetric(keys, entry_key.as_ref()),
            |attachment_key| {
                cipherstring
                    .decrypt_symmetric(keys, Some(attachment_key))
                    .or_else(|_| {
                        cipherstring
                            .decrypt_symmetric(keys, entry_key.as_ref())
                    })
            },
        )
        .context("failed to decrypt encrypted secret")?;
    let plaintext = String::from_utf8(decrypted)
        .context("failed to parse decrypted secret")?;

    Ok(plaintext)
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    attachment_key: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let plaintext = decrypt_cipher(
        state,
        environment,
        cipherstring,
        entry_key,
        org_id,
        attachment_key,
        Some(sock.inner()),
        account,
    )
    .await?;
    respond_decrypt(sock, plaintext).await?;

    Ok(())
}

/// Unlock an explicitly authorized vault account via the remote API.
pub async fn unlock_remote_account(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account_name: &str,
    mut password: String,
) -> Result<rbw::remote_api::UnlockResponse, rbw::remote_api::ApiError> {
    use rbw::remote_api::{
        ApiError, ErrorCode, UnlockResponse, VaultLockState,
    };

    if password.is_empty() || password.len() > 4096 {
        zeroize::Zeroize::zeroize(&mut password);
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    let mut bytes = rbw::locked::Vec::new();
    bytes.extend(password.as_bytes().iter().copied());
    zeroize::Zeroize::zeroize(&mut password);
    let locked_password = rbw::locked::Password::new(bytes);

    let account = resolve_account(Some(account_name))
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;

    // An unlocked account takes the right password only, too: otherwise
    // anyone could keep it unlocked, and clear the count of failures.
    let db = load_db(&account)
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    let kdf = db
        .kdf
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable))?;
    let iterations = db
        .iterations
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable))?;
    let memory = db.memory;
    let parallelism = db.parallelism;
    let protected_key = db
        .protected_key
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable))?;
    let protected_private_key = db
        .protected_private_key
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable))?;
    let email = account_email(&account)
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;

    // The KDF takes seconds of CPU and memory: keep it off the async workers.
    let protected_org_keys = db.protected_org_keys;
    let (keys, org_keys, rsa_private_key) =
        tokio::task::spawn_blocking(move || {
            rbw::actions::unlock(
                &email,
                &locked_password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &protected_org_keys,
            )
        })
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?
        .map_err(|_| ApiError::new(ErrorCode::InvalidPassword))?;

    if state.lock().await.needs_unlock(&account.name) {
        unlock_success(
            state.clone(),
            keys,
            org_keys,
            rsa_private_key,
            &account,
        )
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    }
    state.lock().await.set_timeout();

    Ok(UnlockResponse {
        account: account.name,
        state: VaultLockState::Unlocked,
    })
}

/// Read one pre-authorized item field for the remote API. This intentionally
/// performs the item lookup and decryption inside the agent; callers never
/// provide cipherstrings or encryption keys.
/// The names of these items, without reading any of their fields. An item whose
/// name is unavailable, because the vault is locked or the item is gone, is left
/// out.
pub async fn read_remote_item_names(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    item_ids: Vec<String>,
    account_name: &str,
    environment: &rbw::protocol::Environment,
) -> Result<
    std::collections::BTreeMap<String, String>,
    rbw::remote_api::ApiError,
> {
    use rbw::remote_api::{ApiError, ErrorCode};

    let account = resolve_account(Some(account_name))
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    let db = load_db(&account)
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    let mut names = std::collections::BTreeMap::new();
    let all_items = item_ids.is_empty();
    let ids: std::collections::HashSet<_> =
        item_ids.iter().map(String::as_str).collect();
    for entry in db.entries.iter().filter(|entry| {
        !entry.deleted && (all_items || ids.contains(entry.id.as_str()))
    }) {
        if state
            .lock()
            .await
            .key(&account.name, entry.org_id.as_deref())
            .is_none()
        {
            continue;
        }
        if let Ok(Some(name)) = decrypt_remote_value(
            state.clone(),
            environment,
            Some(entry.name.as_str()),
            entry,
            &account,
        )
        .await
        {
            names.insert(entry.id.clone(), name);
        }
    }
    Ok(names)
}

pub async fn read_remote_field(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request: rbw::remote_api::FieldReadRequest,
    account_name: &str,
    environment: &rbw::protocol::Environment,
) -> Result<
    (rbw::remote_api::FieldReadResponse, Option<String>),
    rbw::remote_api::ApiError,
> {
    use rbw::remote_api::{ApiError, ErrorCode, FieldReadResponse, FieldRef};

    let account = resolve_account(Some(account_name))
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    let db = load_db(&account)
        .await
        .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
    let entry = db
        .entries
        .iter()
        .find(|entry| entry.id == request.item_id && !entry.deleted)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    if entry.master_password_reprompt() {
        return Err(ApiError::new(ErrorCode::ReauthenticationRequired));
    }
    if state
        .lock()
        .await
        .key(&account.name, entry.org_id.as_deref())
        .is_none()
    {
        return Err(ApiError::new(ErrorCode::VaultLocked));
    }
    let item_name = decrypt_remote_value(
        state.clone(),
        environment,
        Some(entry.name.as_str()),
        entry,
        &account,
    )
    .await
    .ok()
    .flatten();

    let field = request.field;
    let mut sensitive = field.is_sensitive();
    let encrypted = match (&field, &entry.data) {
        (FieldRef::Name, _) => Some(entry.name.as_str()),
        (
            FieldRef::Username,
            rbw::db::EntryData::Login { username, .. }
            | rbw::db::EntryData::Identity { username, .. },
        ) => username.as_deref(),
        (FieldRef::Password, rbw::db::EntryData::Login { password, .. }) => {
            password.as_deref()
        }
        (FieldRef::Totp, rbw::db::EntryData::Login { totp, .. }) => {
            let seed = decrypt_remote_value(
                state.clone(),
                environment,
                totp.as_deref(),
                entry,
                &account,
            )
            .await?;
            let value = seed
                .map(|mut seed| {
                    let result = generate_remote_totp(&seed);
                    zeroize::Zeroize::zeroize(&mut seed);
                    result
                })
                .transpose()
                .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
            return Ok((
                FieldReadResponse {
                    field,
                    value,
                    sensitive: true,
                },
                item_name,
            ));
        }
        (FieldRef::Uri(index), rbw::db::EntryData::Login { uris, .. }) => {
            let Some(uri) = uris.get(*index) else {
                return Err(ApiError::new(ErrorCode::NotFound));
            };
            Some(uri.uri.as_str())
        }
        (
            FieldRef::UriMatch(index),
            rbw::db::EntryData::Login { uris, .. },
        ) => {
            let uri = uris
                .get(*index)
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
            let value = serde_json::to_string(&uri.match_type)
                .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
            return Ok((
                FieldReadResponse {
                    field,
                    value: Some(value),
                    sensitive: false,
                },
                item_name,
            ));
        }
        (FieldRef::UriAll, rbw::db::EntryData::Login { uris, .. }) => {
            let mut result = Vec::new();
            for uri in uris {
                let value = decrypt_remote_value(
                    state.clone(),
                    environment,
                    Some(&uri.uri),
                    entry,
                    &account,
                )
                .await?;
                if let Some(value) = value {
                    result.push(serde_json::json!({"uri": value, "match_type": uri.match_type}));
                }
            }
            let value = serde_json::to_string(&result)
                .map_err(|_| ApiError::new(ErrorCode::Unavailable))?;
            return Ok((
                FieldReadResponse {
                    field,
                    value: Some(value),
                    sensitive: false,
                },
                item_name,
            ));
        }
        (FieldRef::CustomAll, _) => {
            let mut fields = Vec::new();
            for custom in &entry.fields {
                use rbw::api::FieldType;
                let linked = match custom.ty {
                    None | Some(FieldType::Text) => false,
                    Some(FieldType::Linked) => true,
                    _ => continue,
                };
                let Some(name) = decrypt_remote_value(
                    state.clone(),
                    environment,
                    custom.name.as_deref(),
                    entry,
                    &account,
                )
                .await?
                else {
                    continue;
                };
                let value = if linked {
                    None
                } else {
                    decrypt_remote_value(
                        state.clone(),
                        environment,
                        custom.value.as_deref(),
                        entry,
                        &account,
                    )
                    .await?
                };
                fields.push(serde_json::json!({
                    "name": name,
                    "type": if linked { 3 } else { 0 },
                    "linkedId": custom.linked_id,
                    "value": value,
                }));
            }
            return Ok((
                FieldReadResponse {
                    field,
                    value: Some(serde_json::to_string(&fields).map_err(
                        |_| ApiError::new(ErrorCode::Unavailable),
                    )?),
                    sensitive: true,
                },
                item_name,
            ));
        }
        (FieldRef::Notes, _) => entry.notes.as_deref(),
        (FieldRef::Custom(expected), _) => {
            let mut found = None;
            for custom in &entry.fields {
                let name = decrypt_remote_value(
                    state.clone(),
                    environment,
                    custom.name.as_deref(),
                    entry,
                    &account,
                )
                .await?;
                if name.as_deref() == Some(expected.as_str()) {
                    if found.is_some() {
                        return Err(ApiError::new(ErrorCode::NotFound));
                    }
                    found = Some(custom);
                }
            }
            let Some(custom) = found else {
                return Err(ApiError::new(ErrorCode::NotFound));
            };
            sensitive = custom.ty == Some(rbw::api::FieldType::Hidden);
            custom.value.as_deref()
        }
        (
            FieldRef::CardholderName,
            rbw::db::EntryData::Card {
                cardholder_name, ..
            },
        ) => cardholder_name.as_deref(),
        (FieldRef::CardNumber, rbw::db::EntryData::Card { number, .. }) => {
            number.as_deref()
        }
        (FieldRef::CardBrand, rbw::db::EntryData::Card { brand, .. }) => {
            brand.as_deref()
        }
        (
            FieldRef::CardExpMonth,
            rbw::db::EntryData::Card { exp_month, .. },
        ) => exp_month.as_deref(),
        (
            FieldRef::CardExpYear,
            rbw::db::EntryData::Card { exp_year, .. },
        ) => exp_year.as_deref(),
        (FieldRef::CardCode, rbw::db::EntryData::Card { code, .. }) => {
            code.as_deref()
        }
        (FieldRef::Identity(name), rbw::db::EntryData::Identity { .. }) => {
            identity_value(&entry.data, name)
        }
        (FieldRef::Document(kind, name), data) => match data.document() {
            Some((actual, values)) if actual == *kind => values.get(name),
            _ => return Err(ApiError::new(ErrorCode::NotFound)),
        },
        (
            FieldRef::SshPrivateKey,
            rbw::db::EntryData::SshKey { private_key, .. },
        ) => private_key.as_deref(),
        (
            FieldRef::SshPublicKey,
            rbw::db::EntryData::SshKey { public_key, .. },
        ) => public_key.as_deref(),
        (
            FieldRef::SshFingerprint,
            rbw::db::EntryData::SshKey { fingerprint, .. },
        ) => fingerprint.as_deref(),
        _ => return Err(ApiError::new(ErrorCode::NotFound)),
    };

    let value =
        decrypt_remote_value(state, environment, encrypted, entry, &account)
            .await?;
    Ok((
        FieldReadResponse {
            field,
            value,
            sensitive,
        },
        item_name,
    ))
}

async fn decrypt_remote_value(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: Option<&str>,
    entry: &rbw::db::Entry,
    account: &rbw::config::Account,
) -> Result<Option<String>, rbw::remote_api::ApiError> {
    let Some(cipherstring) = cipherstring else {
        return Ok(None);
    };
    decrypt_cipher(
        state,
        environment,
        cipherstring,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        None,
        None,
        account,
    )
    .await
    .map(Some)
    .map_err(|_| {
        rbw::remote_api::ApiError::new(
            rbw::remote_api::ErrorCode::Unavailable,
        )
    })
}

fn identity_value<'a>(
    data: &'a rbw::db::EntryData,
    name: &str,
) -> Option<&'a str> {
    let rbw::db::EntryData::Identity {
        title,
        first_name,
        middle_name,
        last_name,
        address1,
        address2,
        address3,
        city,
        state,
        postal_code,
        country,
        phone,
        email,
        ssn,
        license_number,
        passport_number,
        username,
        company,
    } = data
    else {
        return None;
    };
    match name {
        "title" => title.as_deref(),
        "first_name" => first_name.as_deref(),
        "middle_name" => middle_name.as_deref(),
        "last_name" => last_name.as_deref(),
        "address1" => address1.as_deref(),
        "address2" => address2.as_deref(),
        "address3" => address3.as_deref(),
        "city" => city.as_deref(),
        "state" => state.as_deref(),
        "postal_code" => postal_code.as_deref(),
        "country" => country.as_deref(),
        "phone" => phone.as_deref(),
        "email" => email.as_deref(),
        "ssn" => ssn.as_deref(),
        "license_number" => license_number.as_deref(),
        "passport_number" => passport_number.as_deref(),
        "username" => username.as_deref(),
        "company" => company.as_deref(),
        _ => None,
    }
}

fn generate_remote_totp(secret: &str) -> anyhow::Result<String> {
    let secret = secret.trim();
    let url = if secret
        .get(.."otpauth://".len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("otpauth://"))
    {
        let mut url = url::Url::parse(secret)?;
        let query = url
            .query_pairs()
            .map(|(key, value)| {
                let value = if key == "secret" {
                    value.trim().replace(' ', "").to_ascii_uppercase()
                } else {
                    value.into_owned()
                };
                (key.into_owned(), value)
            })
            .collect::<Vec<_>>();
        url.query_pairs_mut().clear().extend_pairs(query);
        zeroize::Zeroizing::new(url.to_string())
    } else if secret
        .get(.."steam://".len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("steam://"))
    {
        let secret = &secret["steam://".len()..];
        let secret = secret.trim().replace(' ', "");
        zeroize::Zeroizing::new(format!(
            "otpauth://totp/rbw?secret={}&algorithm=STEAM",
            urlencoding::encode(&secret)
        ))
    } else {
        let secret = zeroize::Zeroizing::new(secret.replace(' ', ""));
        zeroize::Zeroizing::new(format!(
            "otpauth://totp/rbw?secret={}",
            urlencoding::encode(secret.as_str())
        ))
    };
    let totp = totp_rs::Totp::from_url_unchecked(url.as_str())?;
    Ok(totp.generate_current().to_string())
}

pub async fn decrypt_batch(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entries: &[rbw::protocol::DecryptRequest],
    account: &rbw::config::Account,
) -> anyhow::Result<bool> {
    // A browser search sends thousands of values at once. Decrypting them
    // one `decrypt_cipher` call each took the state lock four times and
    // unwrapped the item key again for every value; here the lock is taken
    // once, each item key is unwrapped once and the values are spread over
    // the CPU cores. Values that ask for the master password still go
    // through `decrypt_cipher`, one by one, after the lock is released.
    let initialized = state
        .lock()
        .await
        .master_password_reprompt_initialized(&account.name);
    if !initialized {
        let db = load_db(account).await?;
        let mut state = state.lock().await;
        if !state.master_password_reprompt_initialized(&account.name) {
            state.set_master_password_reprompt(&account.name, &db.entries);
        }
    }
    let mut results: Vec<Option<rbw::protocol::DecryptResult>> = {
        let guard = state.lock().await;
        let state = &*guard;
        tokio::task::block_in_place(|| {
            decrypt_batch_unprompted(state, &account.name, entries)
        })
    };
    for (entry, result) in entries.iter().zip(results.iter_mut()) {
        if result.is_some() {
            continue;
        }
        let decrypted = decrypt_cipher(
            state.clone(),
            environment,
            &entry.cipherstring,
            entry.entry_key.as_deref(),
            entry.org_id.as_deref(),
            None,
            Some(sock.inner()),
            account,
        )
        .await;
        *result = Some(decrypt_result(decrypted));
    }
    let results = results.into_iter().flatten().collect::<Vec<_>>();

    let all_succeeded = decrypt_batch_succeeded(&results);
    sock.send(&rbw::protocol::Response::DecryptBatch { results })
        .await?;

    Ok(all_succeeded)
}

fn decrypt_result(
    result: anyhow::Result<String>,
) -> rbw::protocol::DecryptResult {
    match result {
        Ok(plaintext) => rbw::protocol::DecryptResult::Success { plaintext },
        Err(e) => rbw::protocol::DecryptResult::Failure {
            error: format!("{e:#}"),
        },
    }
}

// Every value of a batch that needs no master password reprompt, decrypted
// in parallel under one look at the state; `None` for those that do.
fn decrypt_batch_unprompted(
    state: &crate::state::State,
    account: &str,
    entries: &[rbw::protocol::DecryptRequest],
) -> Vec<Option<rbw::protocol::DecryptResult>> {
    let needs_reprompt = |entry: &rbw::protocol::DecryptRequest| {
        let mut sha256 = sha2::Sha256::new();
        sha256.update(&entry.cipherstring);
        let hash: [u8; 32] = sha256.finalize().into();
        state.master_password_reprompt_contains(account, &hash)
    };
    // Each item key once: a key's unwrapping allocates locked memory.
    let mut item_keys: std::collections::HashMap<
        (Option<&str>, &str),
        anyhow::Result<rbw::locked::Keys>,
    > = std::collections::HashMap::new();
    for entry in entries {
        let (Some(entry_key), Some(keys)) = (
            entry.entry_key.as_deref(),
            state.key(account, entry.org_id.as_deref()),
        ) else {
            continue;
        };
        item_keys
            .entry((entry.org_id.as_deref(), entry_key))
            .or_insert_with(|| {
                let key_cipherstring = rbw::cipherstring::CipherString::new(
                    entry_key,
                )
                .context("failed to parse individual item encryption key")?;
                key_cipherstring.unwrap_key(keys).context(
                    "failed to decrypt individual item encryption key",
                )
            });
    }
    let decrypt = |entry: &rbw::protocol::DecryptRequest| {
        if needs_reprompt(entry) {
            return None;
        }
        let result = (|| {
            let keys = state
                .key(account, entry.org_id.as_deref())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "failed to find decryption keys in in-memory state"
                    )
                })?;
            let entry_key = match entry.entry_key.as_deref() {
                Some(entry_key) => {
                    match &item_keys[&(entry.org_id.as_deref(), entry_key)] {
                        Ok(key) => Some(key),
                        Err(e) => return Err(anyhow::anyhow!("{e:#}")),
                    }
                }
                None => None,
            };
            let cipherstring =
                rbw::cipherstring::CipherString::new(&entry.cipherstring)
                    .context("failed to parse encrypted secret")?;
            let decrypted = cipherstring
                .decrypt_symmetric(keys, entry_key)
                .context("failed to decrypt encrypted secret")?;
            String::from_utf8(decrypted)
                .context("failed to parse decrypted secret")
        })();
        Some(decrypt_result(result))
    };
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8);
    if threads < 2 || entries.len() < 256 {
        return entries.iter().map(decrypt).collect();
    }
    let chunk = entries.len().div_ceil(threads);
    std::thread::scope(|scope| {
        // Collected first: every thread starts before the first join.
        #[allow(clippy::needless_collect)]
        let handles = entries
            .chunks(chunk)
            .map(|part| {
                scope.spawn(|| part.iter().map(decrypt).collect::<Vec<_>>())
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .flat_map(|handle| {
                handle.join().expect("batch decryption thread panicked")
            })
            .collect()
    })
}

fn decrypt_batch_succeeded(results: &[rbw::protocol::DecryptResult]) -> bool {
    results.iter().all(|result| {
        matches!(result, rbw::protocol::DecryptResult::Success { .. })
    })
}

pub async fn decrypt_attachment(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    data: &[u8],
    attachment_key: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(&account.name, org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = if let Some(entry_key) = entry_key {
        let key_cipherstring =
            rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
        Some(
            key_cipherstring.unwrap_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?,
        )
    } else {
        None
    };
    let attachment_keys = if let Some(attachment_key) = attachment_key {
        let key_cipherstring =
            rbw::cipherstring::CipherString::new(attachment_key)
                .context("failed to parse attachment encryption key")?;
        Some(
            key_cipherstring
                .decrypt_attachment_key(keys, entry_key.as_ref())?,
        )
    } else {
        None
    };
    let decrypted = rbw::cipherstring::decrypt_file_data(
        data,
        attachment_keys
            .as_ref()
            .or(entry_key.as_ref())
            .unwrap_or(keys),
    )
    .context("failed to decrypt attachment data")?;

    sock.send(&rbw::protocol::Response::DecryptAttachment {
        data: decrypted,
    })
    .await?;

    Ok(())
}

pub async fn encrypt_attachment(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    data: &[u8],
    filename: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(&account.name, org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    // Resolve the cipher's own key if it has one
    let entry_keys =
        if let Some(entry_key) = entry_key {
            let key_cs = rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
            Some(key_cs.unwrap_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?)
        } else {
            None
        };
    let effective_keys = entry_keys.as_ref().unwrap_or(keys);

    // Generate a fresh random attachment key
    let attachment_keys = rbw::cipherstring::generate_attachment_keys();

    // Encrypt file data with attachment key
    let encrypted_data =
        rbw::cipherstring::encrypt_file_data(data, &attachment_keys)
            .context("failed to encrypt attachment data")?;

    // Encrypt the attachment key with the cipher's effective keys
    let encrypted_key = rbw::cipherstring::CipherString::wrap_key(
        effective_keys,
        &attachment_keys,
    )
    .context("failed to encrypt attachment key")?;

    // Encrypt filename with the cipher's effective key (its own key, or the
    // account/org key if it has none) -- matching upstream Bitwarden clients,
    // which decrypt attachment file names with the same key used for the
    // rest of the cipher's fields rather than the attachment's own key.
    let encrypted_filename =
        rbw::cipherstring::CipherString::encrypt_symmetric(
            effective_keys,
            filename.as_bytes(),
        )
        .context("failed to encrypt attachment filename")?;

    sock.send(&rbw::protocol::Response::EncryptAttachment {
        encrypted_data,
        encrypted_key: encrypted_key.to_string(),
        encrypted_filename: encrypted_filename.to_string(),
    })
    .await?;
    Ok(())
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(&account.name, org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    // Resolve the cipher's own individual key if it has one -- same as
    // `encrypt_attachment` -- so re-encrypting one field of an
    // individually-keyed entry doesn't produce ciphertext under the
    // wrong key while the entry's other, untouched fields stay under its
    // real key.
    let entry_keys =
        if let Some(entry_key) = entry_key {
            let key_cs = rbw::cipherstring::CipherString::new(entry_key)
                .context("failed to parse individual item encryption key")?;
            Some(key_cs.unwrap_key(keys).context(
                "failed to decrypt individual item encryption key",
            )?)
        } else {
            None
        };
    let effective_keys = entry_keys.as_ref().unwrap_or(keys);

    let cipherstring = rbw::cipherstring::CipherString::encrypt_symmetric(
        effective_keys,
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")?;

    respond_encrypt(sock, cipherstring.to_string()).await?;

    Ok(())
}

// Decrypts each symmetric cipherstring with the personal or `from_org_id`'s
// key and encrypts it again with `to_org_id`'s, for moving an item between
// the personal vault and an organization. Keys and fields alike: a wrapped
// key is just a cipherstring whose plaintext is 64 raw bytes. Nothing is
// decrypted for the caller, so no master password reprompt applies.
pub async fn reencrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    cipherstrings: &[String],
    from_org_id: Option<&str>,
    to_org_id: Option<&str>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    anyhow::ensure!(cipherstrings.len() <= 10_000, "too many cipherstrings");
    let state = state.lock().await;
    let (Some(from), Some(to)) = (
        state.key(&account.name, from_org_id),
        state.key(&account.name, to_org_id),
    ) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let cipherstrings = cipherstrings
        .iter()
        .map(|cipherstring| {
            Ok(rbw::cipherstring::CipherString::new(cipherstring)
                .context("failed to parse cipherstring")?
                .reencrypt_symmetric(from, to)
                .context("failed to re-encrypt cipherstring")?
                .to_string())
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    sock.send(&rbw::protocol::Response::Reencrypt { cipherstrings })
        .await?;
    Ok(())
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    let clear_after = rbw::config::Config::load_async()
        .await
        .map_or(rbw::config::DEFAULT_CLIPBOARD_CLEAR_AFTER, |config| {
            config.clipboard_clear_after_secs()
        });
    let shared = state.clone();
    let mut state = state.lock().await;
    if state.clipboard.is_none() {
        // The agent may have started without a display (a service, or a
        // browser's native host); adopt the one of the client asking, then
        // retry. Silently doing nothing here used to ack a copy that never
        // happened.
        for (name, value) in state.last_environment.env_vars() {
            if matches!(
                name.to_str(),
                Some(
                    "DISPLAY"
                        | "WAYLAND_DISPLAY"
                        | "XAUTHORITY"
                        | "XDG_SESSION_TYPE"
                )
            ) {
                std::env::set_var(name, value);
            }
        }
        state.clipboard = arboard::Clipboard::new()
            .inspect_err(|e| {
                log::warn!("couldn't create clipboard context: {e}");
            })
            .ok();
    }
    let Some(clipboard) = &mut state.clipboard else {
        anyhow::bail!("no clipboard available (no display?)");
    };
    if let Err(e) = clipboard.set_text(text) {
        // A stale connection (e.g. the compositor restarted): start over
        // on the next copy.
        state.clipboard = None;
        anyhow::bail!("couldn't store value to clipboard: {e}");
    }
    crate::clipboard::copied(shared, text, clear_after);

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(not(feature = "clipboard"))]
#[allow(clippy::unused_async)] // Keep the feature-gated action API async.
pub async fn clipboard_store(
    _sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    anyhow::bail!("clipboard not supported")
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

async fn respond_decrypt(
    sock: &mut crate::sock::Sock,
    plaintext: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Decrypt { plaintext })
        .await?;

    Ok(())
}

async fn respond_encrypt(
    sock: &mut crate::sock::Sock,
    cipherstring: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

// The account's email, or an error if it isn't configured yet.
fn account_email(account: &rbw::config::Account) -> anyhow::Result<String> {
    let email = account.email.as_ref().ok_or_else(|| {
        anyhow::anyhow!("failed to find email address in config")
    })?;
    Ok(email.resolve()?)
}

// Resolve the requested account (by name, or the primary account when None).
pub async fn resolve_account(
    account: Option<&str>,
) -> anyhow::Result<rbw::config::Account> {
    let config = rbw::config::Config::load_async().await?;
    config.account(account).map_err(anyhow::Error::new)
}

// Sync every configured account whose local db has an access token, each
// within its own account scope so api calls target the right server. Used by
// the periodic sync timer and server-pushed sync notifications, neither of
// which carries a target account. Failures (e.g. accounts not logged in) are
// logged and skipped.
pub async fn sync_all(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> bool {
    let config = match rbw::config::Config::load_async().await {
        Ok(config) => config,
        Err(e) => {
            eprintln!("failed to load config for sync: {e:#}");
            return false;
        }
    };
    let mut succeeded = true;
    for account in config.accounts() {
        let res = rbw::actions::AGENT_ACCOUNT
            .scope(account.clone(), sync(None, state.clone(), &account))
            .await;
        if let Err(e) = res {
            log::debug!("failed to sync account {}: {e:#}", account.name);
            succeeded = false;
        }
    }
    succeeded
}

async fn load_db(
    account: &rbw::config::Account,
) -> anyhow::Result<rbw::db::Db> {
    let email = account_email(account)?;
    rbw::db::Db::load_async(&account.server_name()?, &email)
        .await
        .map_err(anyhow::Error::new)
}

// Take this (before the state's mutex, if both are needed) around loading,
// changing and saving the database; see `rbw::db::Lock`.
async fn lock_db(
    account: &rbw::config::Account,
) -> anyhow::Result<rbw::db::Lock> {
    let server = account.server_name()?;
    let email = account_email(account)?;
    // Another process may hold it for a moment.
    tokio::task::spawn_blocking(move || rbw::db::Db::lock(&server, &email))
        .await?
        .map_err(anyhow::Error::new)
}

// Stores `db`'s tokens, and nothing else of it.
async fn save_tokens(
    account: &rbw::config::Account,
    db: &rbw::db::Db,
) -> anyhow::Result<()> {
    let _lock = lock_db(account).await?;
    let mut current = load_db(account).await?;
    current.access_token.clone_from(&db.access_token);
    current.refresh_token.clone_from(&db.refresh_token);
    save_db(account, &current).await
}

// Saves `db` after its items changed. The values that need a reprompt are
// known by their encrypted form, and a client may read the file just before
// or just after it is replaced: until it is, the old and the new ones count.
async fn save_entries(
    state: &tokio::sync::Mutex<crate::state::State>,
    account: &rbw::config::Account,
    db: &rbw::db::Db,
) -> anyhow::Result<()> {
    state
        .lock()
        .await
        .add_master_password_reprompt(&account.name, &db.entries);
    save_db(account, db).await?;
    state
        .lock()
        .await
        .set_master_password_reprompt(&account.name, &db.entries);
    Ok(())
}

async fn save_db(
    account: &rbw::config::Account,
    db: &rbw::db::Db,
) -> anyhow::Result<()> {
    let email = account_email(account)?;
    db.save_async(&account.server_name()?, &email)
        .await
        .map_err(anyhow::Error::new)
}

pub async fn config_pinentry() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.pinentry.command)
}

// See `PinentryConfig::timeout`. Passed straight through to pinentry's own
// `--timeout` flag, so `0` means "no timeout" there too.
pub async fn config_pinentry_timeout() -> anyhow::Result<u64> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.pinentry.timeout)
}

pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let channels = {
        let state = state.lock().await;
        if state.notifications_handler.is_connected() {
            return Ok(());
        }
        state.notifications_handler.channels()
    };

    let email = account_email(account)?;
    let db = rbw::db::Db::load_async(account.server_name()?.as_str(), &email)
        .await?;
    let access_token =
        db.access_token.context("Error getting access token")?;

    let websocket_url = format!(
        "{}/hub?access_token={}",
        account.notifications_url()?,
        access_token
    )
    .replace("https://", "wss://");

    // Connect (bounded by a timeout) without holding the state lock, then
    // install the connection under it.
    let connection = crate::notifications::Connection::open(
        &websocket_url,
        channels,
        crate::notifications::Policy::default(),
    )
    .await?;
    let (previous, raced) = {
        let mut state = state.lock().await;
        if state.notifications_handler.is_connected() {
            // another caller connected meanwhile; keep theirs
            (None, Some(connection))
        } else {
            (state.notifications_handler.replace(connection), None)
        }
    };
    if let Some(connection) = previous.or(raced) {
        connection.close().await;
    }
    Ok(())
}

// The decrypted value of the first custom field of `entry` named `wanted`:
// `None` without such a field, `Some(None)` when it has no value or the
// value fails to decrypt.
/// The item data an item's custom fields carry (`rbw::item_fields`), read
/// with the `features` switches.
async fn entry_item_data(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
    db: &rbw::db::Db,
    account: &rbw::config::Account,
    features: &rbw::config::FeaturesConfig,
    item: rbw::item_fields::ItemType,
    reprompt: Reprompt,
) -> rbw::item_fields::ItemData {
    let mut fields = Vec::with_capacity(entry.fields.len());
    for field in &entry.fields {
        let mut plain = [String::new(), String::new()];
        for (slot, encrypted) in
            plain.iter_mut().zip([&field.name, &field.value])
        {
            if let Some(encrypted) = encrypted {
                *slot = decrypt_cipher_with(
                    state.clone(),
                    environment,
                    encrypted,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    None,
                    None,
                    account,
                    reprompt,
                )
                .await
                .unwrap_or_default();
            }
        }
        let [name, value] = plain;
        fields.push(rbw::item_fields::Field {
            name,
            value,
            ty: if field.linked_id.is_some() {
                rbw::api::FieldType::Linked
            } else {
                field.ty.unwrap_or(rbw::api::FieldType::Linked)
            },
        });
    }
    // References to other items (`dev.pschmitt.rbw.….ref` = ITEM#field).
    let switches = rbw::item_fields::Switches::from_features(features);
    let mut resolved = rbw::item_fields::Resolved::new();
    if switches.refs() {
        for reference in rbw::item_fields::foreign_references(&fields) {
            let value = foreign_reference_value(
                state.clone(),
                environment,
                db,
                &reference,
                account,
                reprompt,
            )
            .await;
            resolved.insert(reference, value);
        }
    }
    rbw::item_fields::decode_with(&fields, item, switches, &resolved)
}

/// The value a reference to another item gives: the custom field it
/// names, or the item's password.
async fn foreign_reference_value(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    db: &rbw::db::Db,
    reference: &rbw::item_fields::Reference,
    account: &rbw::config::Account,
    reprompt: Reprompt,
) -> Result<String, String> {
    let rbw::item_fields::Reference::Item { item, field } = reference else {
        return Err("not a reference to another item".to_string());
    };
    let entry = db
        .entries
        .iter()
        .find(|entry| entry.id == *item && !entry.deleted)
        .ok_or_else(|| format!("no item {item}"))?;
    if let Some(name) = field {
        return first_field_value(
            state,
            environment,
            entry,
            name,
            account,
            reprompt,
        )
        .await
        .ok_or_else(|| format!("item {item} has no field '{name}'"))?
        .ok_or_else(|| format!("field '{name}' of {item} is empty"));
    }
    let rbw::db::EntryData::Login {
        password: Some(password),
        ..
    } = &entry.data
    else {
        return Err(format!("item {item} has no password"));
    };
    decrypt_cipher_with(
        state,
        environment,
        password,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        None,
        None,
        account,
        reprompt,
    )
    .await
    .map_err(|e| format!("item {item}: {e:#}"))
}

async fn first_field_value(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
    wanted: &str,
    account: &rbw::config::Account,
    reprompt: Reprompt,
) -> Option<Option<String>> {
    for field in &entry.fields {
        let Some(field_name) = &field.name else {
            continue;
        };
        let Ok(field_name) = decrypt_cipher_with(
            state.clone(),
            environment,
            field_name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            None,
            None,
            account,
            reprompt,
        )
        .await
        else {
            continue;
        };
        if field_name.trim() != wanted {
            continue;
        }
        let Some(value) = &field.value else {
            return Some(None);
        };
        return Some(
            decrypt_cipher_with(
                state.clone(),
                environment,
                value,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                None,
                None,
                account,
                reprompt,
            )
            .await
            .ok(),
        );
    }
    None
}

// What the SSH keys' `dev.pschmitt.rbw.sshAgent.present` fields say, by
// item id, and whether any of them is `true` (then only those are served).
// Empty when `features.sshAgentPresentField` is off.
#[derive(Default)]
struct SshKeyPresence {
    present: std::collections::HashMap<String, bool>,
    any: bool,
}

async fn ssh_key_presence(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    db: &rbw::db::Db,
    account: &rbw::config::Account,
    honoured: bool,
) -> SshKeyPresence {
    let mut presence = SshKeyPresence::default();
    if !honoured {
        return presence;
    }
    for entry in &db.entries {
        if entry.deleted
            || !matches!(entry.data, rbw::db::EntryData::SshKey { .. })
        {
            continue;
        }
        let value = first_field_value(
            state.clone(),
            environment,
            entry,
            rbw::config::SSH_AGENT_PRESENT_FIELD,
            account,
            Reprompt::Ask,
        )
        .await;
        if let Some(present) = value
            .flatten()
            .as_deref()
            .and_then(rbw::config::SshAgentConfig::present_value)
        {
            presence.any |= present;
            presence.present.insert(entry.id.clone(), present);
        }
    }
    presence
}

// Whether the ssh agent may serve `entry`: its own
// `dev.pschmitt.rbw.sshAgent.present` decides first (`presence`), then
// `selector` (the config's `sshAgent`). `name` is the item's decrypted
// name, when it decrypted. The folder name and custom fields are decrypted
// only when a selector needs them, and a value that fails to decrypt
// selects nothing: an error never widens the set of served keys.
async fn ssh_key_selected(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    selector: &rbw::config::SshAgentConfig,
    presence: &SshKeyPresence,
    entry: &rbw::db::Entry,
    name: Option<&str>,
    account: &rbw::config::Account,
) -> bool {
    let present = presence.present.get(&entry.id).copied();
    if present.is_some() || presence.any {
        return rbw::config::SshAgentConfig::serves(
            present,
            presence.any,
            || false,
        );
    }
    if selector.serves_all() || selector.key_selected(&entry.id, name) {
        return true;
    }
    if !selector.folders.is_empty() {
        if let Some(folder) = &entry.folder {
            // Folders belong to the user's own vault, so their names are
            // always encrypted with the personal key.
            let folder = decrypt_cipher(
                state.clone(),
                environment,
                folder,
                None,
                None,
                None,
                None,
                account,
            )
            .await
            .ok();
            if selector.folder_selected(folder.as_deref()) {
                return true;
            }
        }
    }
    let Some(wanted) = &selector.field else {
        return false;
    };
    // The first custom field with that name decides.
    first_field_value(
        state,
        environment,
        entry,
        wanted,
        account,
        Reprompt::Ask,
    )
    .await
    .flatten()
    .is_some_and(|value| {
        rbw::config::SshAgentConfig::field_value_selects(&value)
    })
}

// The item name of an SSH key entry, `None` when it fails to decrypt.
async fn ssh_key_item_name(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry: &rbw::db::Entry,
    account: &rbw::config::Account,
) -> Option<String> {
    decrypt_cipher(
        state,
        environment,
        &entry.name,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        None,
        None,
        account,
    )
    .await
    .ok()
}

// The SSH keys the agent offers, as (OpenSSH public key, item name) pairs;
// the name becomes the identity's comment, so `ssh-add -l` shows which item
// each key is. A name that fails to decrypt leaves the comment empty. Only
// the keys the config's `sshAgent` selects are offered.
/// An SSH key the agent offers: its public key, its name, and its
/// certificate if the item has one (`dev.pschmitt.rbw.ssh.certificate`,
/// or Keyguard's).
pub struct SshPublicKey {
    pub public_key: String,
    pub name: String,
    pub certificate: Option<String>,
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<SshPublicKey>> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    let config = rbw::config::Config::load_async().await?;
    let selector = config.ssh_agent;
    // The ssh agent has no per-request account, so it operates on the
    // primary account.
    let account = resolve_account(None).await?;
    unlock_state(state.clone(), &environment, None, None, &account).await?;

    let db = load_db(&account).await?;
    let presence = ssh_key_presence(
        state.clone(),
        &environment,
        &db,
        &account,
        config.features.ssh_agent_present_field,
    )
    .await;
    let mut pubkeys = Vec::new();

    for entry in db.entries.iter().filter(|entry| !entry.deleted) {
        if let rbw::db::EntryData::SshKey {
            public_key: Some(encrypted),
            ..
        } = &entry.data
        {
            let name = ssh_key_item_name(
                state.clone(),
                &environment,
                entry,
                &account,
            )
            .await;
            if !ssh_key_selected(
                state.clone(),
                &environment,
                &selector,
                &presence,
                entry,
                name.as_deref(),
                &account,
            )
            .await
            {
                continue;
            }
            let plaintext = decrypt_cipher(
                state.clone(),
                &environment,
                encrypted,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                None,
                None,
                &account,
            )
            .await?;

            let certificate = entry_item_data(
                state.clone(),
                &environment,
                entry,
                &db,
                &account,
                &config.features,
                rbw::item_fields::ItemType::SshKey,
                Reprompt::Ask,
            )
            .await
            .ssh_certificate;
            pubkeys.push(SshPublicKey {
                public_key: plaintext,
                name: name.unwrap_or_default(),
                certificate,
            });
        }
    }

    Ok(pubkeys)
}

/// When the primary account is unlocked: when its vault was last written
/// (synced), for rbw-agent's gpg-agent to read its keys again after a
/// change. Asks nothing.
pub async fn primary_vault_changed_at(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> Option<std::time::SystemTime> {
    let account = resolve_account(None).await.ok()?;
    if state.lock().await.needs_unlock(&account.name) {
        return None;
    }
    let file = rbw::dirs::db_file(
        &account.server_name().ok()?,
        &account_email(&account).ok()?,
    );
    std::fs::metadata(file).ok()?.modified().ok()
}

/// The GPG keys the vault's secure notes hold (`rbw::item_fields`), for
/// rbw-agent's gpg-agent. Like the SSH agent, it uses the primary account.
/// A GPG key of the vault, for the virtual OpenPGP cards.
pub struct GpgKey {
    /// The secret key, armored or binary.
    pub key: zeroize::Zeroizing<Vec<u8>>,
    pub passphrase: Option<zeroize::Zeroizing<String>>,
    pub name: String,
    pub item_id: String,
    pub account: String,
}

/// Whether `password` is the master password of the primary account. A
/// locked vault is unlocked with it.
pub async fn check_master_password(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    password: &[u8],
) -> anyhow::Result<bool> {
    let environment = state.lock().await.last_environment().clone();
    let account = resolve_account(None).await?;
    let mut locked = rbw::locked::Vec::new();
    locked.extend(password.iter().copied());
    let password = rbw::locked::Password::new(locked);
    let incorrect = |e: &anyhow::Error| {
        e.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<rbw::error::Error>(),
                Some(rbw::error::Error::IncorrectPassword { .. })
            )
        })
    };
    if state.lock().await.needs_unlock(&account.name) {
        return match unlock_state(
            state.clone(),
            &environment,
            Some(&password),
            None,
            &account,
        )
        .await
        {
            Ok(()) => {
                state.lock().await.set_timeout();
                Ok(true)
            }
            Err(e) if incorrect(&e) => Ok(false),
            Err(e) => Err(e),
        };
    }
    let db = load_db(&account).await?;
    let checked = rbw::actions::unlock(
        &account_email(&account)?,
        &password,
        db.kdf.context("missing KDF")?,
        db.iterations.context("missing KDF iterations")?,
        db.memory,
        db.parallelism,
        db.protected_key
            .as_deref()
            .context("missing protected key")?,
        db.protected_private_key
            .as_deref()
            .context("missing protected private key")?,
        &db.protected_org_keys,
    )
    .map_err(anyhow::Error::from);
    match checked {
        Ok(_) => {
            state.lock().await.set_timeout();
            Ok(true)
        }
        Err(e) if incorrect(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// What the GPG keys are read for.
#[derive(Clone, Copy, Debug)]
pub enum GpgKeysFor<'a> {
    /// An operation with this item's key: counts as activity, and may ask
    /// for the master password.
    Use(&'a str),
    /// The cards' public data, in the background: no activity (the vault
    /// still locks in time), and it never asks anything. An error while the
    /// vault is locked.
    PublicData,
}

pub async fn gpg_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    purpose: GpgKeysFor<'_>,
) -> anyhow::Result<Vec<GpgKey>> {
    let environment = state.lock().await.last_environment().clone();
    let config = rbw::config::Config::load_async().await?;
    let account = resolve_account(None).await?;
    let reprompt = match purpose {
        GpgKeysFor::Use(_) => {
            state.lock().await.set_timeout();
            unlock_state(state.clone(), &environment, None, None, &account)
                .await?;
            Reprompt::Ask
        }
        GpgKeysFor::PublicData => {
            anyhow::ensure!(
                !state.lock().await.needs_unlock(&account.name),
                "the vault is locked"
            );
            Reprompt::Internal
        }
    };
    let db = load_db(&account).await?;
    let mut keys = Vec::new();
    for entry in &db.entries {
        if entry.deleted
            || !matches!(entry.data, rbw::db::EntryData::SecureNote)
            || entry.fields.is_empty()
            || matches!(purpose, GpgKeysFor::Use(id) if id != entry.id)
        {
            continue;
        }
        let data = entry_item_data(
            state.clone(),
            &environment,
            entry,
            &db,
            &account,
            &config.features,
            rbw::item_fields::ItemType::SecureNote,
            reprompt,
        )
        .await;
        let Some(gpg) = data.gpg_key else { continue };
        let Some(private_key) = gpg.private_key else {
            continue;
        };
        let name =
            ssh_key_item_name(state.clone(), &environment, entry, &account)
                .await
                .unwrap_or_default();
        keys.push(GpgKey {
            key: zeroize::Zeroizing::new(private_key.into_bytes()),
            passphrase: gpg.passphrase.map(zeroize::Zeroizing::new),
            name,
            item_id: entry.id.clone(),
            account: account.name.clone(),
        });
    }
    Ok(keys)
}

#[derive(Clone, Debug, Default)]
pub struct SshKeyAuditMeta {
    pub account: String,
    pub item_id: String,
    pub item_name: Option<String>,
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
) -> anyhow::Result<(ssh_agent_lib::ssh_key::PrivateKey, SshKeyAuditMeta)> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    let config = rbw::config::Config::load_async().await?;
    let selector = config.ssh_agent;
    // The ssh agent has no per-request account, so it operates on the
    // primary account.
    let account = resolve_account(None).await?;
    unlock_state(state.clone(), &environment, None, None, &account).await?;

    let request_bytes = request_public_key.to_bytes();

    let db = load_db(&account).await?;
    let presence = ssh_key_presence(
        state.clone(),
        &environment,
        &db,
        &account,
        config.features.ssh_agent_present_field,
    )
    .await;

    for entry in db.entries.into_iter().filter(|entry| !entry.deleted) {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            let public_key_plaintext = decrypt_cipher(
                state.clone(),
                &environment,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                None,
                None,
                &account,
            )
            .await?;
            // A key that does not parse cannot be the one asked for; it
            // must not keep the agent from finding the vault's other keys.
            let public_key_bytes =
                match ssh_agent_lib::ssh_key::PublicKey::from_openssh(
                    public_key_plaintext.trim(),
                ) {
                    Ok(key) => key.to_bytes(),
                    Err(e) => {
                        log::warn!(
                            "ssh agent: skipping SSH key item {}: its public \
                             key does not parse: {e}",
                            entry.id
                        );
                        continue;
                    }
                };

            if public_key_bytes == request_bytes {
                // A key the agent doesn't offer can't sign either. Another
                // item may hold the same key and be selected, so go on.
                let item_name = ssh_key_item_name(
                    state.clone(),
                    &environment,
                    &entry,
                    &account,
                )
                .await;
                if !ssh_key_selected(
                    state.clone(),
                    &environment,
                    &selector,
                    &presence,
                    &entry,
                    item_name.as_deref(),
                    &account,
                )
                .await
                {
                    continue;
                }
                let private_key_enc =
                    private_key.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("Matching entry has no private key")
                    })?;

                let private_key_plaintext = decrypt_cipher(
                    state.clone(),
                    &environment,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    None,
                    None,
                    &account,
                )
                .await?;
                let key = ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
                    private_key_plaintext,
                )
                .map_err(anyhow::Error::new)?;
                return Ok((
                    key,
                    SshKeyAuditMeta {
                        account: account.name,
                        item_id: entry.id,
                        item_name,
                    },
                ));
            }
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}

// Wrap/unwrap short binary key material without releasing the account key.
pub async fn crypt_bytes(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    data: &[u8],
    decrypt: bool,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    anyhow::ensure!(data.len() <= 4096, "binary key material too large");
    let data = {
        let state = state.lock().await;
        let keys = state.key(&account.name, None).context("vault locked")?;
        if decrypt {
            rbw::cipherstring::CipherString::new(std::str::from_utf8(data)?)?
                .decrypt_symmetric(keys, None)?
        } else {
            rbw::cipherstring::CipherString::encrypt_content(
                keys,
                rbw::cose::Content::Bytes,
                data,
            )?
            .to_string()
            .into_bytes()
        }
    };
    sock.send(&rbw::protocol::Response::Bytes { data }).await?;
    Ok(())
}

pub async fn verify_master_password(
    sock: &mut crate::sock::Sock,
    password: &rbw::locked::Password,
    account: &rbw::config::Account,
) -> anyhow::Result<()> {
    let db = load_db(account).await?;
    rbw::actions::unlock(
        &account_email(account)?,
        password,
        db.kdf.context("missing KDF")?,
        db.iterations.context("missing KDF iterations")?,
        db.memory,
        db.parallelism,
        db.protected_key
            .as_deref()
            .context("missing protected key")?,
        db.protected_private_key
            .as_deref()
            .context("missing protected private key")?,
        &db.protected_org_keys,
    )?;
    respond_ack(sock).await?;
    Ok(())
}

#[cfg(test)]
mod remote_totp_tests {
    use super::generate_remote_totp;

    #[test]
    fn accepts_case_insensitive_otpauth_scheme() {
        let code = generate_remote_totp(
            "OTPAUTH://totp/example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .unwrap();

        assert_eq!(code.len(), 6);
    }

    #[test]
    fn accepts_lowercase_and_spaced_otpauth_secrets() {
        let code = generate_remote_totp(
            "otpauth://totp/example?secret=gez dg nbv gy3t qojq gezdgnb vgy3tqojq",
        )
        .unwrap();

        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn honors_otpauth_algorithm_digits_and_period() {
        let code = generate_remote_totp(
            "otpauth://totp/example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();

        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn accepts_steam_secret_urls() {
        let code = generate_remote_totp("STEAM://JBSWY3DPEHPK3PXP").unwrap();

        assert_eq!(code.len(), 5);
    }
}

#[cfg(test)]
mod audit_result_tests {
    use super::decrypt_batch_succeeded;
    use rbw::protocol::DecryptResult;

    #[test]
    fn decrypt_batch_audit_fails_when_any_entry_fails() {
        assert!(decrypt_batch_succeeded(&[DecryptResult::Success {
            plaintext: "value".to_owned(),
        }]));
        assert!(!decrypt_batch_succeeded(&[
            DecryptResult::Success {
                plaintext: "value".to_owned(),
            },
            DecryptResult::Failure {
                error: "private error detail".to_owned(),
            },
        ]));
        assert!(decrypt_batch_succeeded(&[]));
    }
}

#[cfg(all(test, not(feature = "clipboard")))]
mod clipboard_feature_tests {
    #[tokio::test]
    async fn unsupported_clipboard_returns_failure_to_dispatch() {
        let (timeout, _timer_r) = crate::timeout::Timeout::new();
        let (sync_timeout, _sync_timer_r) = crate::timeout::Timeout::new();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::state::State {
                accounts: std::collections::HashMap::default(),
                timeout,
                timeout_duration: std::time::Duration::ZERO,
                sync_timeout,
                sync_timeout_duration: std::time::Duration::ZERO,
                notifications_handler: crate::notifications::Handler::new(),
                last_environment: rbw::protocol::Environment::default(),
            },
        ));
        let (_client, agent) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = crate::sock::Sock::new(agent);

        let error = super::clipboard_store(&mut sock, state, "test")
            .await
            .unwrap_err();

        assert_eq!(error.to_string(), "clipboard not supported");
    }
}

#[cfg(test)]
pub mod tests;
