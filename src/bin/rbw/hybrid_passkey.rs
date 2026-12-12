//! Experimental CTAP hybrid authenticator. The QR URL is a session secret.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{IsTerminal as _, Read as _},
    time::Duration,
};

use anyhow::Context as _;
use base64::Engine as _;
use webauthn_authenticator_rs::{
    cable::{
        share_cable_authenticator, Advertiser, ShareCableAuthenticatorOptions,
    },
    ctap2::commands::GetInfoResponse,
    error::WebauthnCError,
    types::{CableRequestType, CableState, EnrollSampleStatus},
    ui::UiCallback,
    AuthenticatorBackendHashedClientData,
};
use webauthn_rs_proto::{
    PublicKeyCredential, PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions, RegisterPublicKeyCredential,
};

use crate::{actions, commands::style, passkey, FindArgs};

struct Bluez {
    session: bluer::Session,
    handle: Option<bluer::adv::AdvertisementHandle>,
}

#[async_trait::async_trait]
impl Advertiser for Bluez {
    async fn start_advertising(
        &mut self,
        service_uuid: u16,
        payload: &[u8],
    ) -> Result<(), WebauthnCError> {
        let uuid = uuid::Uuid::from_u128(
            (u128::from(service_uuid) << 96)
                | 0x0000_0000_0000_1000_8000_0080_5f9b_34fb,
        );
        let advertisement = bluer::adv::Advertisement {
            advertisement_type: bluer::adv::Type::Broadcast,
            service_data: BTreeMap::from([(uuid, payload.to_vec())]),
            min_interval: Some(Duration::from_millis(100)),
            max_interval: Some(Duration::from_millis(500)),
            ..Default::default()
        };
        let adapter = self
            .session
            .default_adapter()
            .await
            .map_err(|e| WebauthnCError::BluetoothError(e.to_string()))?;
        self.handle =
            Some(adapter.advertise(advertisement).await.map_err(|e| {
                WebauthnCError::BluetoothError(e.to_string())
            })?);
        Ok(())
    }

    async fn stop_advertising(&mut self) -> Result<(), WebauthnCError> {
        self.handle = None;
        Ok(())
    }
}

/// `handled`: the other device sent a sign-in request; `failed`: answering
/// it did not work. The transport library reports either as success.
struct Vault {
    args: FindArgs,
    handled: bool,
    failed: bool,
}

impl AuthenticatorBackendHashedClientData for Vault {
    fn perform_register(
        &mut self,
        _: Vec<u8>,
        _: PublicKeyCredentialCreationOptions,
        _: u32,
    ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
        Err(WebauthnCError::NotSupported)
    }

    fn perform_auth(
        &mut self,
        hash: Vec<u8>,
        options: PublicKeyCredentialRequestOptions,
        _: u32,
    ) -> Result<PublicKeyCredential, WebauthnCError> {
        self.handled = true;
        let result = self.assert(hash, &options);
        self.failed = result.is_err();
        result
    }
}

impl Vault {
    fn assert(
        &self,
        hash: Vec<u8>,
        options: &PublicKeyCredentialRequestOptions,
    ) -> Result<PublicKeyCredential, WebauthnCError> {
        if !valid_relying_party(&options.rp_id) {
            return Err(WebauthnCError::InvalidAssertion);
        }
        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| WebauthnCError::InvalidMessageLength)?;
        let allowed: Vec<String> = options
            .allow_credentials
            .iter()
            .filter(|item| item.type_ == "public-key")
            .map(|item| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&item.id)
            })
            .collect();
        if !options.allow_credentials.is_empty() && allowed.is_empty() {
            return Err(WebauthnCError::InvalidAssertion);
        }
        let value = tokio::task::block_in_place(|| {
            passkey::hybrid_assert(
                &self.args,
                &options.rp_id,
                &hash,
                &allowed,
            )
        })
        .map_err(|error| {
            if was_cancelled(&error) {
                // The user said no: not a failure.
                USER_CANCELLED
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                eprintln!(
                    "{} {error:#}",
                    style::danger(
                        "Passkey request failed:",
                        style::stderr_color()
                    )
                );
            }
            WebauthnCError::InvalidAssertion
        })?;
        serde_json::from_value(value)
            .map_err(|_| WebauthnCError::InvalidAssertion)
    }
}

fn valid_relying_party(rp: &str) -> bool {
    matches!(url::Host::parse(rp), Ok(url::Host::Domain(domain))
        if domain == rp && (rp == "localhost" || psl::domain_str(rp).is_some()))
}

fn display_text(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(256)
        .collect()
}

/// At most `max` characters, with an ellipsis when something was cut.
fn shorten(value: &str, max: usize) -> String {
    let value = display_text(value);
    if value.chars().count() <= max {
        return value;
    }
    let mut cut: String = value.chars().take(max.saturating_sub(1)).collect();
    cut.push('\u{2026}');
    cut
}

/// The dialog has one line of 100 characters: the site first, then the vault
/// entry and the account the passkey belongs to.
fn approval_title(rp: &str, name: &str, user: Option<&str>) -> String {
    let user = user
        .filter(|user| !user.is_empty())
        .map(|user| format!(" ({})", shorten(user, 22)))
        .unwrap_or_default();
    format!(
        "Approve passkey for {} \u{b7} {}{user}",
        shorten(rp, 28),
        shorten(name, 22),
    )
}

static UI: std::sync::OnceLock<rbw::config::UnlockUi> =
    std::sync::OnceLock::new();

/// The interface `--ui` asked for, for the rest of this run.
pub fn set_ui(ui: Option<rbw::config::UnlockUi>) {
    if let Some(ui) = ui {
        let _ = UI.set(ui);
    }
}

fn ui_mode(config: &rbw::config::Config) -> rbw::config::UnlockUi {
    UI.get().copied().unwrap_or(config.unlock_ui)
}

/// Ask which of several entries holding a passkey for `rp` to use. `items`
/// are the entry name and the account of its passkey.
pub fn choose(
    rp: &str,
    items: &[(String, Option<String>)],
) -> anyhow::Result<usize> {
    let config = rbw::config::Config::load()?;
    let mode = rbw::unlock_ui::resolve(ui_mode(&config))?;
    if mode == rbw::config::UnlockUi::Pinentry {
        let names: Vec<_> =
            items.iter().map(|(name, _)| shorten(name, 40)).collect();
        anyhow::bail!(
            "several entries hold a passkey for {}: {}; name one",
            display_text(rp),
            names.join(", ")
        );
    }
    let choices: Vec<_> = items
        .iter()
        .map(|(name, user)| rbw::unlock_ui::Choice {
            title: shorten(name, 60),
            detail: user.as_deref().map(|user| shorten(user, 60)),
        })
        .collect();
    let heading = format!(
        "Several vault entries hold a passkey for {}. Which one should sign in?",
        shorten(rp, 60)
    );
    rbw::unlock_ui::choose(mode, &heading, &choices, config.pinentry.timeout)
}

/// Set when this run found the vault locked and unlocked it: the master
/// password or fingerprint was just checked, so the approval does not ask
/// again.
// The one desktop notification of this sign-in, updated in place as it goes.
static NOTICE: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

// Set when the user ended the sign-in (Cancel, Escape, Ctrl+C, closing the
// window): that is not a failure and is not reported as one.
static USER_CANCELLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether `error` is the user ending a prompt, a preview or the sign-in.
fn was_cancelled(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().to_lowercase().contains("cancel"))
}

thread_local! {
    // The window that showed the camera's pictures, kept for the whole
    // sign-in: it lives on the thread that runs the sign-in.
    static WINDOW: std::cell::RefCell<Option<rbw::unlock_ui::Preview>> =
        const { std::cell::RefCell::new(None) };
}

// The state to show next, from any thread; the window's thread picks it up.
static STATUS: std::sync::Mutex<Option<(String, String, Option<bool>)>> =
    std::sync::Mutex::new(None);

fn status(title: &str, detail: &str, outcome: Option<bool>) {
    if let Ok(mut next) = STATUS.lock() {
        *next = Some((title.to_owned(), detail.to_owned(), outcome));
    }
    apply_status();
}

/// Show the pending state, when this thread owns the window.
fn apply_status() {
    WINDOW.with(|window| {
        if let Some(window) = window.borrow_mut().as_mut() {
            let next = STATUS.lock().ok().and_then(|mut next| next.take());
            if let Some((title, detail, outcome)) = next {
                window.state(&title, &detail, outcome);
            }
        }
    });
}

/// Keep the window alive while the sign-in waits on the network, and end the
/// wait when the user closes it. Never ends without a window.
async fn keep_window_alive() {
    if WINDOW.with(|window| window.borrow().is_none()) {
        std::future::pending::<()>().await;
    }
    let mut interval = tokio::time::interval(Duration::from_millis(50));
    loop {
        interval.tick().await;
        apply_status();
        let open = WINDOW.with(|window| {
            window
                .borrow()
                .as_ref()
                .is_none_or(|window| window.tick().is_ok())
        });
        if !open {
            return;
        }
    }
}

/// Show the end of the sign-in in the window, keep it there for a moment and
/// close it.
fn finish_window(ok: bool) {
    apply_status();
    if let Some(window) = WINDOW.with(|window| window.borrow_mut().take()) {
        window.linger(Duration::from_secs(if ok { 2 } else { 8 }));
    }
}

/// Show the sign-in's state on the desktop, replacing the previous state.
/// `last` lets it fade out sooner than the ones that still have a step to go.
fn notice(summary: &str, body: &str, last: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    if !last {
        status(summary, body, None);
    }
    let expire = if last { 10_000 } else { 60_000 };
    NOTICE.store(
        rbw::desktop::notify_replace(
            NOTICE.load(SeqCst),
            summary,
            body,
            expire,
        ),
        SeqCst,
    );
}

static JUST_UNLOCKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn verify_user(
    rp: &str,
    name: &str,
    user: Option<&str>,
) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    if JUST_UNLOCKED.swap(false, std::sync::atomic::Ordering::SeqCst)
        || config.passkey_remote_skip_password
    {
        eprintln!("{}", approval_title(rp, name, user));
        return Ok(());
    }
    // A scan of the enrolled finger counts as the master password, as when
    // unlocking.
    let fingerprint = crate::commands::fingerprint_approval();
    notice(
        "Passkey sign-in: approval needed",
        &format!(
            "{}\nEnter your master password{} to approve.",
            approval_title(rp, name, user),
            if fingerprint.is_some() {
                " or scan a finger"
            } else {
                ""
            }
        ),
        false,
    );
    let options = rbw::unlock_ui::Options {
        mode: rbw::unlock_ui::resolve(ui_mode(&config))?,
        no_echo: config.unlock_no_echo,
        hide_fingerprint_notice: config.unlock_hide_fingerprint_notice,
    };
    if options.mode != rbw::config::UnlockUi::Pinentry {
        // The same dialog as `rbw unlock`; it checks the password itself.
        let title = approval_title(rp, name, user);
        rbw::unlock_ui::announce_passkey(rbw::unlock_ui::PasskeyRequest {
            site: display_text(rp),
            entry: display_text(name),
            user: user.map(display_text).filter(|user| !user.is_empty()),
        });
        let validate: rbw::unlock_ui::Validator =
            std::sync::Arc::new(|password| {
                let password = std::str::from_utf8(password.password())
                    .context("password is not UTF-8")?;
                actions::verify_master_password(password)
            });
        rbw::desktop::unlock_with_dialog(
            fingerprint.as_ref(),
            options,
            &title,
            config.pinentry.timeout,
            validate,
        )?;
        return Ok(());
    }
    let description = format!(
        "Approve passkey for {}\n{} ({})\nEnter your master password{} to verify.",
        display_text(rp),
        display_text(name),
        display_text(user.unwrap_or("no username")),
        if fingerprint.is_some() { " or scan a finger" } else { "" }
    );
    if let Some(desktop) = &fingerprint {
        rbw::desktop::unlock_with_pinentry(
            desktop,
            &config.pinentry,
            &actions::get_environment(),
            &description,
            |password| {
                let password = std::str::from_utf8(password.password())
                    .context("password is not UTF-8")?;
                actions::verify_master_password(password)
            },
        )?;
        return Ok(());
    }
    let response =
        tokio::runtime::Runtime::new()?.block_on(rbw::pinentry::getpin(
            &config.pinentry.command,
            "Cross-device passkey",
            &description,
            None,
            &actions::get_environment(),
            false,
            None,
            config.pinentry.timeout,
        ))?;
    let password = zeroize::Zeroizing::new(
        String::from_utf8(response.password().to_vec())
            .context("password is not UTF-8")?,
    );
    actions::verify_master_password(&password)
}

/// Where the QR payload of the other device comes from.
pub enum Source {
    /// Standard input, or a hidden prompt when started from a terminal.
    Prompt,
    Image(std::path::PathBuf),
    Camera(String),
}

/// The source the command line asks for. `camera`: `Some(None)` is the flag
/// without a device, which means the `hybridCamera` setting.
#[allow(clippy::option_option)]
pub fn source(
    qr_image: Option<std::path::PathBuf>,
    camera: Option<Option<String>>,
) -> anyhow::Result<Source> {
    Ok(match (qr_image, camera) {
        (Some(path), _) => Source::Image(path),
        (None, Some(device)) => Source::Camera(match device {
            Some(device) => device,
            None => rbw::config::Config::load()?
                .hybrid_camera
                .unwrap_or_else(|| "/dev/video0".to_owned()),
        }),
        (None, None) => Source::Prompt,
    })
}

const CAMERA_TIMEOUT: Duration = Duration::from_secs(120);

/// The live camera picture: pictures in the terminal when it speaks the kitty
/// graphics protocol, else a window when there is a display (`--ui gtk`
/// insists on the window, `--ui pinentry` on none). Without a preview the scan
/// works as well, only blind.
fn open_preview() -> Option<crate::hybrid_qr::Preview> {
    use rbw::config::UnlockUi;
    let config = rbw::config::Config::load().ok()?;
    let display = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DISPLAY").is_some();
    let mode = ui_mode(&config);
    if matches!(mode, UnlockUi::Auto | UnlockUi::Terminal) {
        // An explicit `terminal` means: draw here, even if the terminal is
        // not recognized.
        if let Some(kitty) =
            crate::hybrid_qr::KittyPreview::open(mode == UnlockUi::Terminal)
        {
            return Some(crate::hybrid_qr::Preview::Kitty(kitty));
        }
    }
    match mode {
        UnlockUi::Auto if display => {}
        UnlockUi::Gtk => {}
        _ => return None,
    }
    rbw::unlock_ui::Preview::open(
        "Hold the other device's screen with the QR code up to the camera.",
    )
    .ok()
    .map(crate::hybrid_qr::Preview::Window)
}

fn read_payload() -> anyhow::Result<zeroize::Zeroizing<String>> {
    let mut url = zeroize::Zeroizing::new(String::new());
    if std::io::stdin().is_terminal() {
        let config = rbw::config::Config::load()?;
        let response = tokio::runtime::Runtime::new()?
            .block_on(rbw::pinentry::getpin(
            &config.pinentry.command,
            "FIDO QR payload",
            "Paste the QR payload from the device where you are signing in.",
            None,
            &actions::get_environment(),
            false,
            None,
            config.pinentry.timeout,
        ))?;
        *url = String::from_utf8(response.password().to_vec())
            .context("FIDO QR payload is not UTF-8")?;
    } else {
        std::io::stdin().take(4097).read_to_string(&mut url)?;
    }
    Ok(url)
}

/// What the transport library reports while the other device connects, one
/// coloured line per step on stderr. There is nothing to ask on this side.
#[derive(Debug)]
struct Progress;

impl UiCallback for Progress {
    fn request_pin(&self) -> Option<String> {
        None
    }

    fn request_touch(&self) {}

    fn processing(&self) {}

    fn fingerprint_enrollment_feedback(
        &self,
        _remaining_samples: u32,
        _feedback: Option<EnrollSampleStatus>,
    ) {
    }

    fn cable_qr_code(&self, _request_type: CableRequestType, _url: String) {}

    fn dismiss_qr_code(&self) {}

    fn cable_status_update(&self, state: CableState) {
        let text = match state {
            CableState::ConnectingToTunnelServer => {
                "Connecting to the tunnel server"
            }
            CableState::WaitingForInitiatorConnection => {
                "Waiting for the other device"
            }
            CableState::Handshaking => "Setting up the encrypted channel",
            CableState::WaitingForInitiatorResponse
            | CableState::WaitingForAuthenticatorResponse => {
                "Waiting for the other device to answer"
            }
            CableState::WaitingForInitiatorCommand => {
                "Waiting for the sign-in request"
            }
            CableState::Processing => "Processing the sign-in request",
        };
        let color = style::stderr_color();
        eprintln!(
            "{} {}\u{2026}",
            style::dim("caBLE", color),
            style::uri(text, color)
        );
        notice("Passkey sign-in", &format!("{text}\u{2026}"), false);
    }
}

/// Run the sign-in and tell the user how it went on stderr and, when a
/// notification service is there, on the desktop: the command can be started
/// from a launcher with no terminal in sight.
pub fn run(find_args: FindArgs, source: Source) -> anyhow::Result<()> {
    match run_request(find_args, source) {
        Ok(()) => {
            let color = style::stderr_color();
            eprintln!(
                "{} {}",
                style::success(
                    "Passkey approved and sent to the other device.",
                    color
                ),
                style::dim(
                    "If it does not continue, its QR code may have expired: \
                     start again with a fresh one.",
                    color
                )
            );
            notice(
                "Passkey approved",
                "Sent to the other device. It should continue now.",
                true,
            );
            status(
                "Passkey approved",
                "Sent to the other device. It should continue now.",
                Some(true),
            );
            finish_window(true);
            Ok(())
        }
        Err(err) => {
            if USER_CANCELLED.load(std::sync::atomic::Ordering::SeqCst)
                || was_cancelled(&err)
            {
                eprintln!(
                    "{}",
                    style::warning(
                        "Passkey sign-in cancelled.",
                        style::stderr_color()
                    )
                );
                notice(
                    "Passkey sign-in cancelled",
                    "You cancelled it.",
                    true,
                );
                // The window just goes.
                WINDOW.with(|window| window.borrow_mut().take());
                // Already said; the exit status is the usual one for an
                // interrupt, and main prints nothing more.
                return Err(crate::commands::ChildExit(130).into());
            }
            let detail = display_text(&format!("{err:#}"));
            notice("Passkey sign-in failed", &detail, true);
            status("Passkey sign-in failed", &detail, Some(false));
            finish_window(false);
            Err(err)
        }
    }
}

fn run_request(find_args: FindArgs, source: Source) -> anyhow::Result<()> {
    // Unlock first, before the QR code is read: the other device only waits a
    // short while for the answer, and a locked vault fails the request.
    let was_locked = crate::commands::unlocked().is_err();
    crate::commands::unlock(None, None)?;
    // Having just unlocked is the proof the approval would ask for again.
    JUST_UNLOCKED.store(was_locked, std::sync::atomic::Ordering::SeqCst);
    // The upstream transport traces protocol frames and QR-derived state.
    // Do not let RUST_LOG expose an active hybrid session.
    log::set_max_level(log::LevelFilter::Off);
    notice(
        "Passkey sign-in",
        match source {
            Source::Camera(_) => "Looking for the QR code\u{2026}",
            _ => "Reading the QR code\u{2026}",
        },
        false,
    );
    let url = match source {
        Source::Image(path) => crate::hybrid_qr::from_image_file(&path)?,
        Source::Camera(device) => {
            eprintln!("Hold the QR code in front of {device}...");
            let mut preview = open_preview();
            let url = crate::hybrid_qr::from_camera(
                &device,
                CAMERA_TIMEOUT,
                preview.as_mut(),
            )?;
            // A window stays for the rest of the sign-in and shows how it
            // goes; a terminal preview ends here.
            if let Some(window) =
                preview.and_then(crate::hybrid_qr::Preview::into_window)
            {
                WINDOW.with(|slot| *slot.borrow_mut() = Some(window));
                status(
                    "Passkey sign-in",
                    "QR code found. Connecting to the other device\u{2026}",
                    None,
                );
            }
            url
        }
        Source::Prompt => read_payload()?,
    };
    anyhow::ensure!(
        url.len() <= 4096 && url.trim().starts_with("FIDO:/"),
        "expected a FIDO URL"
    );
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let mut advertiser = Bluez {
            session: bluer::Session::new().await?,
            handle: None,
        };
        let info = GetInfoResponse {
            versions: BTreeSet::from(["FIDO_2_0".to_owned()]),
            aaguid: Some(uuid::Uuid::nil()),
            ..Default::default()
        };
        let mut vault = Vault {
            args: find_args,
            handled: false,
            failed: false,
        };
        let result = tokio::select! {
            result = tokio::time::timeout(
                Duration::from_secs(120),
                share_cable_authenticator(
                    &mut vault,
                    info,
                    url.trim(),
                    &mut advertiser,
                    &Progress,
                    ShareCableAuthenticatorOptions::default(),
                ),
            ) => result.context("hybrid request timed out")?,
            () = keep_window_alive() => {
                anyhow::bail!("sign-in cancelled")
            }
        };
        result.context("hybrid request failed")?;
        anyhow::ensure!(
            vault.handled,
            "the other device did not send a sign-in request"
        );
        anyhow::ensure!(
            !vault.failed,
            "the sign-in request could not be answered"
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn approval_title_names_site_entry_and_account() {
        let title = super::approval_title(
            "www.passkeys.io",
            "Passkeys.io demo",
            Some("alice@example.org"),
        );
        assert_eq!(
            title,
            "Approve passkey for www.passkeys.io \u{b7} Passkeys.io demo (alice@example.org)"
        );
        assert!(title.chars().count() <= 100);
    }

    #[test]
    fn approval_title_stays_within_the_dialog_and_keeps_the_site() {
        let long = "x".repeat(300);
        let title =
            super::approval_title("login.example.org", &long, Some(&long));
        assert!(title.chars().count() <= 100, "{title}");
        assert!(title.contains("login.example.org"));
        let bare = super::approval_title("example.org", "Entry", None);
        assert_eq!(bare, "Approve passkey for example.org \u{b7} Entry");
    }

    use super::{display_text, valid_relying_party};

    #[test]
    fn relying_party_is_a_canonical_registrable_domain() {
        assert!(valid_relying_party("example.com"));
        assert!(valid_relying_party("localhost"));
        for invalid in [
            "com",
            "127.0.0.1",
            "EXAMPLE.COM",
            "example.com\nOther site",
            "https://example.com",
        ] {
            assert!(!valid_relying_party(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn approval_text_cannot_inject_lines_or_terminal_controls() {
        assert_eq!(display_text("alice\n\x1b[31m"), "alice  [31m");
    }
}
