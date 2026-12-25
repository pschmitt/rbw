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
    made: Option<Made>,
}

/// A passkey this run stored in the vault. The other device has it only once
/// the response is sent; until then it is taken back when anything fails.
struct Made {
    rp: String,
    credential: String,
    // Into a login of its own.
    new_login: bool,
}

impl AuthenticatorBackendHashedClientData for Vault {
    fn perform_register(
        &mut self,
        hash: Vec<u8>,
        options: PublicKeyCredentialCreationOptions,
        _: u32,
    ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
        self.handled = true;
        let result = self.register(hash, &options);
        set_deadline(ANSWER_TIMEOUT);
        self.failed = result.is_err();
        if result.is_ok() {
            CREATED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        result
    }

    fn perform_auth(
        &mut self,
        hash: Vec<u8>,
        options: PublicKeyCredentialRequestOptions,
        _: u32,
    ) -> Result<PublicKeyCredential, WebauthnCError> {
        self.handled = true;
        let result = self.assert(hash, &options);
        set_deadline(ANSWER_TIMEOUT);
        self.failed = result.is_err();
        result
    }
}

// The answer went out to the other device.
static ANSWERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// How long the other device has for its part: connecting and sending the
/// request, then (counted anew, the user may have taken their time) taking
/// the answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

static DEADLINE: std::sync::Mutex<Option<tokio::time::Instant>> =
    std::sync::Mutex::new(None);

fn set_deadline(timeout: Duration) {
    *DEADLINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(tokio::time::Instant::now() + timeout);
}

/// Ends when the deadline has passed, wherever it was moved meanwhile.
async fn deadline_passed() {
    loop {
        let deadline = *DEADLINE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match deadline {
            Some(at) if at > tokio::time::Instant::now() => {
                tokio::time::sleep_until(at).await;
            }
            Some(_) => return,
            None => std::future::pending().await,
        }
    }
}

// Set when the other device asked for a new passkey and got it.
static CREATED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The registration response `rbw passkey create` prints, as the transport
/// library wants it (it only reads the attestation object).
fn registration(
    response: serde_json::Value,
) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
    serde_json::from_value(response)
        .map_err(|_| WebauthnCError::InvalidRegistration)
}

impl Vault {
    fn register(
        &mut self,
        hash: Vec<u8>,
        options: &PublicKeyCredentialCreationOptions,
    ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
        if !valid_relying_party(&options.rp.id) {
            return Err(WebauthnCError::InvalidRegistration);
        }
        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| WebauthnCError::InvalidMessageLength)?;
        let rp = options.rp.id.clone();
        let options = serde_json::to_value(options)
            .map_err(|_| WebauthnCError::InvalidRegistration)?;
        step(Step::Approve, Some("Preparing the new passkey\u{2026}"));
        let args = self.args.clone();
        let response = tokio::task::block_in_place(move || {
            off_ui(move || passkey::hybrid_register(&args, options, &hash))
        })
        .map_err(|error| {
            if was_cancelled(&error) {
                USER_CANCELLED
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            } else {
                eprintln!(
                    "{} {error:#}",
                    style::danger(
                        "Passkey creation failed:",
                        style::stderr_color()
                    )
                );
            }
            WebauthnCError::InvalidRegistration
        })?;
        self.made = response["id"].as_str().map(|id| Made {
            rp,
            credential: id.to_owned(),
            new_login: self.args.needles.is_empty(),
        });
        // Closed while the passkey was being stored.
        if commit().cancelled {
            return Err(WebauthnCError::InvalidRegistration);
        }
        signing("Sending it to the other device\u{2026}");
        registration(response)
    }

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
        let (args, rp) = (self.args.clone(), options.rp_id.clone());
        step(
            Step::Approve,
            Some("Looking up your passkey in the vault\u{2026}"),
        );
        let value = tokio::task::block_in_place(move || {
            off_ui(move || {
                passkey::hybrid_assert(&args, &rp, &hash, &allowed)
            })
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
        signing("Sending the signature to the other device\u{2026}");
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

/// `shorten` for the site of a request, which cuts the left instead: the end
/// says whose site it is, and `login.example.org.` in front of it is the other
/// side's choice. A registrable domain too long for that loses its middle.
fn shorten_site(rp: &str, max: usize) -> String {
    let rp = display_text(rp);
    let length = rp.chars().count();
    if length <= max {
        return rp;
    }
    let tail = |text: &str, keep: usize| -> String {
        text.chars()
            .skip(text.chars().count().saturating_sub(keep))
            .collect()
    };
    let keep = max.saturating_sub(1);
    let registrable = psl::domain_str(&rp).unwrap_or(&rp);
    if registrable.chars().count() <= keep {
        return format!("\u{2026}{}", tail(&rp, keep));
    }
    let head: String = registrable.chars().take(keep / 2).collect();
    format!("{head}\u{2026}{}", tail(registrable, keep - keep / 2))
}

// What the dialogs show of a title at most, and of the site in it.
const TITLE_MAX: usize = 100;
const TITLE_SITE_MAX: usize = 40;

/// The dialog has one line of 100 characters: what is to be approved (using
/// a passkey, or with `create` making one), the site, then the vault entry and
/// the account the passkey belongs to. The names give way to the site.
fn approval_title_as(
    create: bool,
    rp: &str,
    name: &str,
    user: Option<&str>,
) -> String {
    let title = format!(
        "{} for {} \u{b7} ",
        if create {
            "Create passkey"
        } else {
            "Approve passkey"
        },
        shorten_site(rp, TITLE_SITE_MAX),
    );
    let room = TITLE_MAX.saturating_sub(title.chars().count());
    let Some(user) = user.filter(|user| !user.is_empty()) else {
        return format!("{title}{}", shorten(name, room));
    };
    // " (" and ")"; a short account name leaves its space to the entry.
    let room = room.saturating_sub(3);
    let user_length = display_text(user).chars().count().min(room / 2);
    let name = shorten(name, room - user_length);
    let user = shorten(user, room - name.chars().count());
    format!("{title}{name} ({user})")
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
    let (rp, items) = (rp.to_owned(), items.to_vec());
    step_detail(
        Step::Approve,
        Some("Several passkeys fit: choose the one to use"),
    );
    on_ui(move || choose_here(&rp, &items))
}

fn choose_here(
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
        shorten_site(rp, 60)
    );
    rbw::unlock_ui::choose(mode, &heading, &choices, config.pinentry.timeout)
}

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

/// Where the request is shown for its whole length: the GTK window, or the
/// full-screen terminal interface.
pub enum Surface {
    Window(rbw::unlock_ui::Preview),
    Screen(rbw::unlock_ui::TuiScreen),
}

impl Surface {
    fn progress(&mut self, progress: &rbw::unlock_ui::Progress) {
        match self {
            Self::Window(window) => window.progress(progress),
            Self::Screen(screen) => screen.progress(progress),
        }
    }

    /// Keep it responsive. Fails once the user closed or cancelled it.
    fn tick(&mut self) -> anyhow::Result<()> {
        match self {
            Self::Window(window) => window.tick(),
            Self::Screen(screen) => screen.tick(),
        }
    }

    fn linger(&mut self, duration: Duration) {
        match self {
            Self::Window(window) => window.linger(duration),
            Self::Screen(screen) => screen.linger(duration),
        }
    }

    /// The camera's pictures go here next.
    fn into_preview(self) -> crate::hybrid_qr::Preview {
        match self {
            Self::Window(mut window) => {
                window.camera();
                crate::hybrid_qr::Preview::Window(window)
            }
            Self::Screen(mut screen) => {
                let kitty = GRAPHICS
                    .load(std::sync::atomic::Ordering::SeqCst)
                    .then(crate::hybrid_qr::KittyPreview::embedded)
                    .flatten();
                screen.camera(kitty.is_some());
                crate::hybrid_qr::Preview::Screen(screen, kitty)
            }
        }
    }
}

// The terminal draws kitty graphics: checked before stderr is captured.
static GRAPHICS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// What is written to stderr while the full-screen interface is up would
/// land in it: it goes to a pipe instead and is written out once the screen
/// is gone, as a record of the request.
struct StderrCapture {
    saved: std::os::fd::OwnedFd,
    reader: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl StderrCapture {
    fn start() -> Option<Self> {
        use std::io::Read as _;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        let (read, write) = rustix::pipe::pipe().ok()?;
        // SAFETY: dup only duplicates the open stderr descriptor.
        let saved = unsafe { libc::dup(libc::STDERR_FILENO) };
        if saved < 0 {
            return None;
        }
        // SAFETY: `saved` is a fresh descriptor this guard now owns.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved) };
        // SAFETY: both descriptors are open; stderr now points at the pipe.
        if unsafe { libc::dup2(write.as_raw_fd(), libc::STDERR_FILENO) } < 0 {
            return None;
        }
        drop(write);
        let reader = std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = std::fs::File::from(read).read_to_end(&mut text);
            text
        });
        Some(Self {
            saved,
            reader: Some(reader),
        })
    }
}

impl Drop for StderrCapture {
    fn drop(&mut self) {
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;
        let _ = std::io::stderr().flush();
        // SAFETY: both descriptors are open; this also closes the pipe's
        // last writer, so the reader sees its end.
        unsafe { libc::dup2(self.saved.as_raw_fd(), libc::STDERR_FILENO) };
        if let Some(text) = self.reader.take().and_then(|r| r.join().ok()) {
            let _ = std::io::stderr().write_all(&text);
        }
    }
}

static CAPTURE: std::sync::Mutex<Option<StderrCapture>> =
    std::sync::Mutex::new(None);

/// Close the window or screen, and give stderr back.
fn close_surface() {
    WINDOW.with(|window| window.borrow_mut().take());
    if let Ok(mut capture) = CAPTURE.lock() {
        capture.take();
    }
}

thread_local! {
    // The window that showed the camera's pictures, kept for the whole
    // sign-in: it lives on the thread that runs the sign-in.
    static WINDOW: std::cell::RefCell<Option<Surface>> =
        const { std::cell::RefCell::new(None) };
}

/// The steps of a request, in order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Step {
    Unlock,
    Scan,
    Connect,
    Approve,
    Sign,
}

impl Step {
    const fn index(self) -> usize {
        match self {
            Self::Unlock => 0,
            Self::Scan => 1,
            Self::Connect => 2,
            Self::Approve => 3,
            Self::Sign => 4,
        }
    }
}

const STEPS: [Step; 5] = [
    Step::Unlock,
    Step::Scan,
    Step::Connect,
    Step::Approve,
    Step::Sign,
];

/// Where the request stands, from any thread.
struct Track {
    // The other device asks for a new passkey.
    create: bool,
    camera: bool,
    current: Option<Step>,
    details: [Option<String>; 5],
    subtitle: String,
    // How it ended, and what to say about it.
    end: Option<(bool, String)>,
}

static TRACK: std::sync::Mutex<Track> = std::sync::Mutex::new(Track {
    create: false,
    camera: false,
    current: None,
    details: [None, None, None, None, None],
    subtitle: String::new(),
    end: None,
});

// The state to show next, from any thread; the window's thread picks it up.
static STATUS: std::sync::Mutex<Option<rbw::unlock_ui::Progress>> =
    std::sync::Mutex::new(None);

fn track(change: impl FnOnce(&mut Track)) {
    let progress = {
        let Ok(mut track) = TRACK.lock() else {
            return;
        };
        change(&mut track);
        progress_of(&track)
    };
    if let Ok(mut next) = STATUS.lock() {
        *next = Some(progress);
    }
    apply_status();
}

/// `step` is the one going on now; those before it are done. `detail` says
/// how it goes, when there is something to say.
fn step(step: Step, detail: Option<&str>) {
    track(|track| {
        track.current = Some(step);
        if let Some(detail) = detail {
            track.details[step.index()] = Some(detail.to_owned());
        }
    });
}

/// Say how `step` goes or went, without moving on.
fn step_detail(step: Step, detail: Option<&str>) {
    track(|track| {
        track.details[step.index()] = detail.map(str::to_owned);
    });
}

/// The other device's request is being signed or the passkey stored: the
/// vault work after the approval. `detail` is what happens right now.
pub fn signing(detail: &str) {
    step(Step::Sign, Some(detail));
}

/// What the user approves or approved, below the heading.
fn subject(rp: &str, name: &str, user: Option<&str>) {
    let user = user
        .filter(|user| !user.is_empty())
        .map(|user| format!(" ({})", shorten(user, 32)))
        .unwrap_or_default();
    let subject = format!(
        "{} \u{b7} {}{user}",
        shorten_site(rp, 48),
        shorten(name, 32)
    );
    track(|track| track.subtitle = subject);
}

fn creating() -> bool {
    TRACK.lock().is_ok_and(|track| track.create)
}

/// "Passkey sign-in" or "Passkey creation", for notifications.
fn request_name() -> &'static str {
    if creating() {
        "Passkey creation"
    } else {
        "Passkey sign-in"
    }
}

fn progress_of(track: &Track) -> rbw::unlock_ui::Progress {
    use rbw::unlock_ui::{ProgressStep, StepState};
    let create = track.create;
    let ok = track.end.as_ref().map(|(ok, _)| *ok);
    let steps = STEPS
        .iter()
        .map(|&step| {
            let state = match (track.current, ok) {
                (_, Some(true)) => StepState::Done,
                (Some(current), _) if step < current => StepState::Done,
                (Some(current), Some(false)) if step == current => {
                    StepState::Failed
                }
                (Some(current), None) if step == current => StepState::Active,
                _ => StepState::Todo,
            };
            let (short, todo, active, done) = match step {
                Step::Unlock => (
                    "Unlock",
                    "Unlock the vault",
                    "Unlocking the vault",
                    "Vault unlocked",
                ),
                Step::Scan => (
                    "Scan",
                    "Read the QR code",
                    if track.camera {
                        "Looking for the QR code"
                    } else {
                        "Reading the QR code"
                    },
                    "QR code read",
                ),
                Step::Connect => (
                    "Connect",
                    "Connect to the other device",
                    "Connecting to the other device",
                    "Connected to the other device",
                ),
                Step::Approve if create => (
                    "Approve",
                    "Approve the new passkey",
                    "Waiting for your approval",
                    "Approved",
                ),
                Step::Approve => (
                    "Approve",
                    "Approve the sign-in",
                    "Waiting for your approval",
                    "Approved",
                ),
                Step::Sign if create => (
                    "Create",
                    "Create the passkey",
                    "Creating the passkey",
                    "Passkey created and sent",
                ),
                Step::Sign => (
                    "Sign",
                    "Sign with your passkey",
                    "Signing with your passkey",
                    "Signed and sent",
                ),
            };
            ProgressStep {
                short: short.to_owned(),
                label: match state {
                    StepState::Todo => todo,
                    StepState::Active | StepState::Failed => active,
                    StepState::Done => done,
                }
                .to_owned(),
                detail: track.details[step.index()].clone(),
                state,
            }
        })
        .collect();
    let title = match (ok, create) {
        (None, false) => "Signing in on the other device",
        (None, true) => "Creating a passkey for the other device",
        (Some(true), false) => "Passkey approved",
        (Some(true), true) => "Passkey created",
        (Some(false), false) => "Passkey sign-in failed",
        (Some(false), true) => "Passkey creation failed",
    };
    rbw::unlock_ui::Progress {
        steps,
        title: title.to_owned(),
        subtitle: track.subtitle.clone(),
        outcome: ok,
        detail: track
            .end
            .as_ref()
            .map(|(_, detail)| detail.clone())
            .unwrap_or_default(),
    }
}

/// Show the pending state, when this thread owns the window.
fn apply_status() {
    WINDOW.with(|window| {
        if let Some(window) = window.borrow_mut().as_mut() {
            let next = STATUS.lock().ok().and_then(|mut next| next.take());
            if let Some(progress) = next {
                window.progress(&progress);
            }
        }
    });
}

// Work the window's thread hands to it while it runs a step elsewhere:
// prompts (GTK only works on the thread that opened the window).
type UiJob = Box<dyn FnOnce() + Send>;
static UI_JOBS: std::sync::Mutex<Option<std::sync::mpsc::Sender<UiJob>>> =
    std::sync::Mutex::new(None);

/// Whether the user ended the request, and whether its result is being
/// written to the vault: decided under one lock, so a request that was ended
/// first is never written, and one being written is waited for (and undone).
struct Commit {
    cancelled: bool,
    saving: bool,
}

impl Commit {
    /// Before the write: fails when the user ended the request.
    fn begin(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.cancelled, "sign-in cancelled");
        self.saving = true;
        Ok(())
    }

    /// The user ended the request. Whether a write has begun.
    const fn cancel(&mut self) -> bool {
        self.cancelled = true;
        self.saving
    }
}

static COMMIT: std::sync::Mutex<Commit> = std::sync::Mutex::new(Commit {
    cancelled: false,
    saving: false,
});

fn commit() -> std::sync::MutexGuard<'static, Commit> {
    COMMIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A new passkey is about to be written to the vault: fails when the user has
/// ended the request it is for.
pub fn begin_save() -> anyhow::Result<()> {
    commit().begin()
}

fn owns_window() -> bool {
    WINDOW.with(|window| window.borrow().is_some())
}

/// Run `job` on the thread of the window: here when this is it, or when no
/// step runs elsewhere.
fn on_ui<T: Send + 'static>(
    job: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    // Without its window the step must not open a prompt of its own.
    anyhow::ensure!(!commit().cancelled, "sign-in cancelled");
    let jobs = UI_JOBS.lock().ok().and_then(|jobs| jobs.clone());
    let Some(jobs) = jobs.filter(|_| !owns_window()) else {
        return job();
    };
    let (reply, answer) = std::sync::mpsc::sync_channel(1);
    let job: UiJob = Box::new(move || {
        let _ = reply.send(job());
    });
    // The window's thread drops the job, or does not take it any more, when
    // the sign-in was cancelled.
    let _ = jobs.send(job);
    answer
        .recv()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("sign-in cancelled")))
}

/// Run a blocking step (the agent, the vault, the password check) on another
/// thread, so the window keeps drawing and answering meanwhile and runs the
/// prompts the step asks for. Without a window, runs it here.
///
/// Closing the window ends the step: its next prompt or write fails. One that
/// is already writing to the vault is waited for and its result returned, for
/// the caller to undo.
fn off_ui<T: Send + 'static>(
    step: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    if !owns_window() {
        return step();
    }
    commit().saving = false;
    let (jobs, queue) = std::sync::mpsc::channel::<UiJob>();
    if let Ok(mut slot) = UI_JOBS.lock() {
        *slot = Some(jobs);
    }
    let worker = std::thread::spawn(step);
    let result = loop {
        while let Ok(job) = queue.try_recv() {
            job();
        }
        if worker.is_finished() {
            break worker.join().unwrap_or_else(|_| {
                Err(anyhow::anyhow!("sign-in step failed"))
            });
        }
        apply_status();
        let open = WINDOW.with(|window| {
            window
                .borrow_mut()
                .as_mut()
                .is_none_or(|window| window.tick().is_ok())
        });
        if !open {
            USER_CANCELLED.store(true, std::sync::atomic::Ordering::SeqCst);
            let saving = commit().cancel();
            if let Ok(mut slot) = UI_JOBS.lock() {
                *slot = None;
            }
            drop(queue);
            if saving {
                break worker.join().unwrap_or_else(|_| {
                    Err(anyhow::anyhow!("sign-in step failed"))
                });
            }
            return Err(anyhow::anyhow!("sign-in cancelled"));
        }
        std::thread::sleep(Duration::from_millis(16));
    };
    if let Ok(mut slot) = UI_JOBS.lock() {
        *slot = None;
    }
    result
}

/// Keep the window alive while the sign-in waits on the network, and end the
/// wait when the user closes it. Never ends without a window.
async fn keep_window_alive() {
    if WINDOW.with(|window| window.borrow().is_none()) {
        std::future::pending::<()>().await;
    }
    let mut interval = tokio::time::interval(Duration::from_millis(16));
    loop {
        interval.tick().await;
        apply_status();
        let open = WINDOW.with(|window| {
            window
                .borrow_mut()
                .as_mut()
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
    if let Some(mut window) = WINDOW.with(|window| window.borrow_mut().take())
    {
        window.linger(Duration::from_secs(if ok { 2 } else { 8 }));
    }
    close_surface();
}

// A window or the full-screen interface showed the request: what it shows
// needs no notification as well.
static SHOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Show the sign-in's state on the desktop, replacing the previous state.
/// `last` lets it fade out sooner than the ones that still have a step to go.
/// Only when nothing else shows it: no window, no full-screen interface and
/// no terminal (a run from a script or a key binding).
fn notice(summary: &str, body: &str, last: bool) {
    use std::io::IsTerminal as _;
    use std::sync::atomic::Ordering::SeqCst;
    if SHOWN.load(SeqCst) || std::io::stderr().is_terminal() {
        return;
    }
    let expire = if last { 10_000 } else { 60_000 };
    let Ok(mut notifier) = NOTIFIER.lock() else {
        return;
    };
    // Each one opens a D-Bus connection: not on the window's thread, where it
    // would stall the window at every step.
    let (sender, _) = notifier.get_or_insert_with(|| {
        let (sender, queue) =
            std::sync::mpsc::channel::<(String, String, i32)>();
        let thread = std::thread::spawn(move || {
            while let Ok(mut next) = queue.recv() {
                // Only the latest state matters.
                while let Ok(later) = queue.try_recv() {
                    next = later;
                }
                let (summary, body, expire) = next;
                NOTICE.store(
                    rbw::desktop::notify_replace(
                        NOTICE.load(SeqCst),
                        &summary,
                        &body,
                        expire,
                    ),
                    SeqCst,
                );
            }
        });
        (sender, thread)
    });
    let _ = sender.send((summary.to_owned(), body.to_owned(), expire));
}

type Notifier = (
    std::sync::mpsc::Sender<(String, String, i32)>,
    std::thread::JoinHandle<()>,
);
static NOTIFIER: std::sync::Mutex<Option<Notifier>> =
    std::sync::Mutex::new(None);

/// Wait until the last notification is out, before the process ends.
fn flush_notices() {
    let notifier = NOTIFIER.lock().ok().and_then(|mut slot| slot.take());
    if let Some((sender, thread)) = notifier {
        drop(sender);
        let _ = thread.join();
    }
}

/// Set when this run found the vault locked and the user unlocked it with the
/// master password or a finger: just proven, so the approval does not ask
/// again. An unlock nobody was asked for (`unlock.files`, a credential source,
/// the keyring, the agent's environment) does not count.
static JUST_UNLOCKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `skip`: the item's own setting (`dev.pschmitt.rbw.passkey.skipPassword`)
/// says not to ask.
pub fn verify_user(
    rp: &str,
    name: &str,
    user: Option<&str>,
    skip: bool,
) -> anyhow::Result<()> {
    let (rp, name, user) =
        (rp.to_owned(), name.to_owned(), user.map(str::to_owned));
    on_ui(move || {
        verify_user_here(&rp, &name, user.as_deref(), false, skip)
    })?;
    signing("Saving the passkey's signature counter in the vault\u{2026}");
    Ok(())
}

/// Ask the user to approve making a passkey for `rp` (stored in the entry
/// `name`, for the account `user`), as `verify_user` does for using one.
/// `skip`: the existing item the passkey goes into says not to ask.
pub fn verify_creation(
    rp: &str,
    name: &str,
    user: Option<&str>,
    skip: bool,
) -> anyhow::Result<()> {
    let (rp, name, user) =
        (rp.to_owned(), name.to_owned(), user.map(str::to_owned));
    on_ui(move || verify_user_here(&rp, &name, user.as_deref(), true, skip))?;
    signing("Storing the new passkey in the vault\u{2026}");
    Ok(())
}

fn verify_user_here(
    rp: &str,
    name: &str,
    user: Option<&str>,
    create: bool,
    skip: bool,
) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    subject(rp, name, user);
    if JUST_UNLOCKED.swap(false, std::sync::atomic::Ordering::SeqCst) {
        eprintln!("{}", approval_title_as(create, rp, name, user));
        step(Step::Approve, Some("Covered by the unlock you just did"));
        return Ok(());
    }
    if config.passkey_remote_skip_password || skip {
        eprintln!("{}", approval_title_as(create, rp, name, user));
        step(
            Step::Approve,
            Some(if skip {
                "Not asked: this entry skips the master password"
            } else {
                "Not asked: passkeyRemoteSkipPassword is on"
            }),
        );
        return Ok(());
    }
    step(Step::Approve, None);
    step_detail(Step::Approve, None);
    // A scan of the enrolled finger counts as the master password, as when
    // unlocking.
    let fingerprint = crate::commands::fingerprint_approval();
    notice(
        &format!("{}: approval needed", request_name()),
        &format!(
            "{}\nEnter your master password{} to approve.",
            approval_title_as(create, rp, name, user),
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
        let title = approval_title_as(create, rp, name, user);
        rbw::unlock_ui::announce_passkey(rbw::unlock_ui::PasskeyRequest {
            site: display_text(rp),
            entry: display_text(name),
            user: user.map(display_text).filter(|user| !user.is_empty()),
            create,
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
        "{} for {}\n{} ({})\nEnter your master password{} to verify.",
        if create {
            "Create a passkey"
        } else {
            "Approve passkey"
        },
        display_text(rp),
        display_text(name),
        display_text(user.unwrap_or("no username")),
        if fingerprint.is_some() {
            " or scan a finger"
        } else {
            ""
        }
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

/// What a QR code says, for the user: what the other device asks for, how
/// old the code is (it expires after a few minutes), how many tunnel servers
/// it knows and whether it offers linking. Never its secret.
fn describe_qr(
    info: &webauthn_authenticator_rs::cable::QrInfo,
    now: std::time::SystemTime,
) -> String {
    let mut parts = vec![match info.request_type {
        CableRequestType::GetAssertion => "sign-in request".to_owned(),
        CableRequestType::MakeCredential
        | CableRequestType::DiscoverableMakeCredential => {
            "request to create a passkey".to_owned()
        }
    }];
    // A clock ahead of ours counts as now.
    let age = now
        .duration_since(info.timestamp)
        .unwrap_or_default()
        .as_secs();
    parts.push(match age {
        0..5 => "made just now".to_owned(),
        5..120 => format!("made {age} s ago"),
        _ => format!("made {} min ago, it may have expired", age / 60),
    });
    parts.push(match info.known_domains_count {
        1 => "1 tunnel server".to_owned(),
        count => format!("{count} tunnel servers"),
    });
    if info.supports_linking_info {
        parts.push("offers linking".to_owned());
    }
    parts.join(" \u{b7} ")
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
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
    rbw::unlock_ui::Preview::open(CAMERA_HINT)
        .ok()
        .map(crate::hybrid_qr::Preview::Window)
}

const CAMERA_HINT: &str =
    "Hold the other device's screen with the QR code up to the camera.";

/// How the request is shown.
enum Interface {
    /// The GTK window, from before the unlock to the end.
    Window,
    /// The full-screen terminal interface, likewise.
    Screen,
    /// Lines on stderr, the prompts on their own, and maybe a camera
    /// preview (kitty graphics, or a window) while scanning.
    Lines,
}

/// `--ui gtk` (or `auto` with a display and no terminal) shows a camera
/// scan in a window; `--ui tui` (or `auto` in a terminal) shows the request
/// in the full-screen terminal interface; `terminal` and `pinentry` print
/// lines. A payload read from stdin always comes with lines.
fn interface(source: &Source) -> Interface {
    use rbw::config::UnlockUi;
    use std::io::IsTerminal as _;
    let Ok(config) = rbw::config::Config::load() else {
        return Interface::Lines;
    };
    let display = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DISPLAY").is_some();
    let terminal =
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let camera = matches!(source, Source::Camera(_));
    let screen = !matches!(source, Source::Prompt);
    match ui_mode(&config) {
        UnlockUi::Gtk if camera => Interface::Window,
        UnlockUi::Tui if screen => Interface::Screen,
        UnlockUi::Auto if terminal && screen => Interface::Screen,
        UnlockUi::Auto if !terminal && camera && display => Interface::Window,
        _ => Interface::Lines,
    }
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

    fn cable_response_sent(&self) {
        ANSWERED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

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
        notice(request_name(), &format!("{text}\u{2026}"), false);
        // Before the request arrives; from then on the vault's steps say
        // how it goes.
        if TRACK
            .lock()
            .is_ok_and(|track| track.current == Some(Step::Connect))
        {
            step_detail(Step::Connect, Some(&format!("{text}\u{2026}")));
        }
    }
}

/// Run the sign-in and tell the user how it went on stderr and, when a
/// notification service is there, on the desktop: the command can be started
/// from a launcher with no terminal in sight.
pub fn run(find_args: FindArgs, source: Source) -> anyhow::Result<()> {
    match run_request(find_args, source) {
        Ok(()) => {
            let created = CREATED.load(std::sync::atomic::Ordering::SeqCst);
            let (line, heading) = if created {
                (
                    "Passkey created, stored in the vault and sent to the other device.",
                    "Passkey created",
                )
            } else {
                (
                    "Passkey approved and sent to the other device.",
                    "Passkey approved",
                )
            };
            let color = style::stderr_color();
            eprintln!(
                "{} {}",
                style::success(line, color),
                style::dim(
                    "If it does not continue, its QR code may have expired: \
                     start again with a fresh one.",
                    color
                )
            );
            let detail = if created {
                "Stored in the vault and sent to the other device. It should continue now."
            } else {
                "Sent to the other device. It should continue now."
            };
            notice(heading, detail, true);
            track(|track| track.end = Some((true, detail.to_owned())));
            finish_window(true);
            flush_notices();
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
                    &format!("{} cancelled", request_name()),
                    "You cancelled it.",
                    true,
                );
                // The window just goes.
                close_surface();
                flush_notices();
                // Already said; the exit status is the usual one for an
                // interrupt, and main prints nothing more.
                return Err(crate::commands::ChildExit(130).into());
            }
            let detail = display_text(&format!("{err:#}"));
            let heading = format!("{} failed", request_name());
            notice(&heading, &detail, true);
            track(|track| track.end = Some((false, detail.clone())));
            finish_window(false);
            flush_notices();
            Err(err)
        }
    }
}

fn run_request(find_args: FindArgs, source: Source) -> anyhow::Result<()> {
    // A camera window opens first and is the only window of the sign-in:
    // the unlock below, the choice of passkey and the approval take it over.
    track(|track| track.camera = matches!(source, Source::Camera(_)));
    match interface(&source) {
        Interface::Window => {
            if let Ok(window) = rbw::unlock_ui::Preview::open(CAMERA_HINT) {
                SHOWN.store(true, std::sync::atomic::Ordering::SeqCst);
                WINDOW.with(|slot| {
                    *slot.borrow_mut() = Some(Surface::Window(window));
                });
            }
        }
        Interface::Screen => {
            GRAPHICS.store(
                crate::hybrid_qr::KittyPreview::available(false),
                std::sync::atomic::Ordering::SeqCst,
            );
            if let Ok(screen) = rbw::unlock_ui::TuiScreen::open(CAMERA_HINT) {
                SHOWN.store(true, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut capture) = CAPTURE.lock() {
                    *capture = StderrCapture::start();
                }
                WINDOW.with(|slot| {
                    *slot.borrow_mut() = Some(Surface::Screen(screen));
                });
            }
        }
        Interface::Lines => {}
    }
    // Unlock first, before the QR code is read: the other device only waits a
    // short while for the answer, and a locked vault fails the request.
    let was_locked = crate::commands::unlocked().is_err();
    step(Step::Unlock, None);
    if was_locked {
        // Ask here, in the window if there is one, and so know that the user
        // was asked; the agent's unlock (key derivation, maybe a sync) runs
        // elsewhere while the window shows it.
        let (password, totp) = crate::commands::unlock_credentials()?;
        step(
            Step::Unlock,
            Some("Deriving the key and synchronizing the vault\u{2026}"),
        );
        if password.is_some() && owns_window() {
            off_ui(move || crate::commands::unlock(password, totp))?;
        } else {
            crate::commands::unlock(password, totp)?;
        }
    } else {
        crate::commands::unlock(None, None)?;
    }
    step_detail(Step::Unlock, (!was_locked).then_some("Already unlocked"));
    // The password or finger is the proof the approval would ask for again.
    JUST_UNLOCKED.store(
        was_locked && crate::commands::take_user_proof(),
        std::sync::atomic::Ordering::SeqCst,
    );
    // The upstream transport traces protocol frames and QR-derived state.
    // Do not let RUST_LOG expose an active hybrid session.
    log::set_max_level(log::LevelFilter::Off);
    notice(
        "Passkey via QR code",
        match source {
            Source::Camera(_) => "Looking for the QR code\u{2026}",
            _ => "Reading the QR code\u{2026}",
        },
        false,
    );
    step(Step::Scan, None);
    let url = match source {
        Source::Image(path) => crate::hybrid_qr::from_image_file(&path)?,
        Source::Camera(device) if owns_window() => {
            eprintln!("Hold the QR code in front of {device}...");
            let window = WINDOW
                .with(|slot| slot.borrow_mut().take())
                .context("the sign-in window is gone")?;
            let mut preview = window.into_preview();
            let url = crate::hybrid_qr::from_camera(
                &device,
                CAMERA_TIMEOUT,
                Some(&mut preview),
            );
            // Back first: a cancelled scan ends with the window as well.
            if let Some(window) = preview.into_surface() {
                WINDOW.with(|slot| *slot.borrow_mut() = Some(window));
            }
            url?
        }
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
                preview.and_then(crate::hybrid_qr::Preview::into_surface)
            {
                WINDOW.with(|slot| *slot.borrow_mut() = Some(window));
            }
            url
        }
        Source::Prompt => read_payload()?,
    };
    anyhow::ensure!(
        url.len() <= 4096 && url.trim().starts_with("FIDO:/"),
        "expected a FIDO URL"
    );
    let info = webauthn_authenticator_rs::cable::qr_info(url.trim())
        .map_err(|_| {
            anyhow::anyhow!("the QR code is not a valid passkey request")
        })?;
    let about = describe_qr(&info, std::time::SystemTime::now());
    let color = style::stderr_color();
    eprintln!(
        "{} {}",
        style::dim("QR code", color),
        style::uri(&about, color)
    );
    track(|track| {
        track.create = matches!(
            info.request_type,
            CableRequestType::MakeCredential
                | CableRequestType::DiscoverableMakeCredential
        );
        track.details[Step::Scan.index()] = Some(capitalized(&about));
        track.current = Some(Step::Connect);
    });
    let mut vault = Vault {
        args: find_args,
        handled: false,
        failed: false,
        made: None,
    };
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        let mut advertiser = Bluez {
            session: bluer::Session::new().await?,
            handle: None,
        };
        let info = GetInfoResponse {
            versions: BTreeSet::from(["FIDO_2_0".to_owned()]),
            aaguid: Some(uuid::Uuid::nil()),
            ..Default::default()
        };
        set_deadline(CONNECT_TIMEOUT);
        tokio::select! {
            // The answer first: it may be out when the time is up as well.
            biased;
            result = share_cable_authenticator(
                &mut vault,
                info,
                url.trim(),
                &mut advertiser,
                &Progress,
                ShareCableAuthenticatorOptions::default(),
            ) => result.context("hybrid request failed"),
            () = deadline_passed() => {
                Err(anyhow::anyhow!("hybrid request timed out"))
            }
            () = keep_window_alive() => {
                Err(anyhow::anyhow!("sign-in cancelled"))
            }
        }
    });
    let answered = ANSWERED.load(std::sync::atomic::Ordering::SeqCst);
    if vault.failed || !answered {
        if let Some(made) = vault.made.take() {
            take_back(&made)?;
        }
    }
    // Once the other device has its answer, how the connection ends does not
    // matter.
    if !answered {
        result?;
    }
    anyhow::ensure!(
        vault.handled,
        "the other device did not send a sign-in request"
    );
    anyhow::ensure!(
        !vault.failed,
        "the sign-in request could not be answered"
    );
    Ok(())
}

/// Remove a passkey the other device never got from the vault.
fn take_back(made: &Made) -> anyhow::Result<()> {
    signing("Removing the unused passkey from the vault\u{2026}");
    crate::browser::passkeys::discard_for_cli(
        &made.rp,
        &made.credential,
        made.new_login,
    )
    .inspect(|()| {
        eprintln!(
            "The other device did not get the new passkey, so it was \
             removed from the vault again."
        );
    })
    .with_context(|| {
        // To be told in any case, even with the window closed.
        USER_CANCELLED.store(false, std::sync::atomic::Ordering::SeqCst);
        SHOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        format!(
            "the other device did not get the new passkey for {}, and it \
             could not be removed from the vault: delete it yourself",
            shorten_site(&made.rp, 60)
        )
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn progress_marks_steps_and_names_creation() {
        use super::{progress_of, Step, Track};
        use rbw::unlock_ui::StepState::{Active, Done, Failed, Todo};
        let mut track = Track {
            create: false,
            camera: true,
            current: Some(Step::Approve),
            details: [
                None,
                Some("Sign-in request".to_owned()),
                None,
                None,
                None,
            ],
            subtitle: String::new(),
            end: None,
        };
        let progress = progress_of(&track);
        let states: Vec<_> =
            progress.steps.iter().map(|step| step.state).collect();
        assert_eq!(states, [Done, Done, Done, Active, Todo]);
        assert_eq!(progress.steps[1].label, "QR code read");
        assert_eq!(
            progress.steps[1].detail.as_deref(),
            Some("Sign-in request")
        );
        assert_eq!(progress.steps[4].short, "Sign");
        assert_eq!(progress.title, "Signing in on the other device");
        assert_eq!(progress.outcome, None);

        track.create = true;
        track.current = Some(Step::Sign);
        track.end = Some((false, "the vault is locked".to_owned()));
        let progress = progress_of(&track);
        assert_eq!(progress.steps[4].short, "Create");
        assert_eq!(progress.steps[4].state, Failed);
        assert_eq!(progress.steps[4].label, "Creating the passkey");
        assert_eq!(progress.title, "Passkey creation failed");
        assert_eq!(progress.detail, "the vault is locked");

        track.end = Some((true, "Sent".to_owned()));
        let progress = progress_of(&track);
        assert!(progress.steps.iter().all(|step| step.state == Done));
        assert_eq!(progress.title, "Passkey created");
        assert_eq!(progress.outcome, Some(true));
    }

    #[test]
    fn creation_titles_say_create() {
        assert_eq!(
            super::approval_title_as(
                true,
                "example.org",
                "a new login",
                None
            ),
            "Create passkey for example.org \u{b7} a new login"
        );
    }

    #[test]
    fn qr_description_has_what_age_and_servers_but_no_secret() {
        use std::time::{Duration, SystemTime};
        use webauthn_authenticator_rs::cable::QrInfo;
        use webauthn_authenticator_rs::types::CableRequestType;
        let made = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let info = QrInfo {
            request_type: CableRequestType::GetAssertion,
            known_domains_count: 2,
            timestamp: made,
            supports_linking_info: true,
        };
        assert_eq!(
            super::describe_qr(&info, made + Duration::from_secs(42)),
            "sign-in request \u{b7} made 42 s ago \u{b7} 2 tunnel servers \u{b7} offers linking"
        );
        let old = QrInfo {
            request_type: CableRequestType::MakeCredential,
            known_domains_count: 1,
            supports_linking_info: false,
            ..info
        };
        assert_eq!(
            super::describe_qr(&old, made + Duration::from_secs(300)),
            "request to create a passkey \u{b7} made 5 min ago, it may have expired \u{b7} 1 tunnel server"
        );
        // A clock ahead of ours.
        assert!(super::describe_qr(&info, made - Duration::from_secs(9))
            .contains("made just now"));
    }

    #[test]
    fn approval_title_names_site_entry_and_account() {
        let title = super::approval_title_as(
            false,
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
        let title = super::approval_title_as(
            false,
            "login.example.org",
            &long,
            Some(&long),
        );
        assert!(title.chars().count() <= 100, "{title}");
        assert!(title.contains("login.example.org"));
        let bare =
            super::approval_title_as(false, "example.org", "Entry", None);
        assert_eq!(bare, "Approve passkey for example.org \u{b7} Entry");
    }

    #[test]
    fn titles_never_hide_the_end_of_the_domain() {
        let long = "x".repeat(300);
        let padded =
            format!("accounts.google.com.{}.evil.example", "a".repeat(60));
        for create in [false, true] {
            let title =
                super::approval_title_as(create, &padded, &long, Some(&long));
            assert!(title.chars().count() <= 100, "{title}");
            assert!(title.contains(".evil.example \u{b7} x"), "{title}");
            assert!(!title.contains("google"), "{title}");
            assert!(title.ends_with("\u{2026})"), "{title}");
        }
        // Subdomains go first, then the middle of the registrable domain.
        assert_eq!(
            super::shorten_site("login.accounts.example.co.uk", 16),
            "\u{2026}s.example.co.uk"
        );
        let registrable = format!("paypal-com-{}.com", "b".repeat(50));
        let site = super::shorten_site(&format!("www.{registrable}"), 40);
        assert_eq!(site.chars().count(), 40);
        assert!(site.starts_with("paypal-com-"), "{site}");
        assert!(site.ends_with("bbb.com"), "{site}");
        assert!(site.contains('\u{2026}'), "{site}");
        assert_eq!(super::shorten_site("example.org", 11), "example.org");
    }

    #[test]
    fn a_short_account_name_leaves_its_space_to_the_entry() {
        let title = super::approval_title_as(
            false,
            "example.org",
            &"n".repeat(300),
            Some("al"),
        );
        assert_eq!(title.chars().count(), 100, "{title}");
        assert!(title.ends_with("n\u{2026} (al)"), "{title}");
    }

    #[test]
    fn an_ended_request_is_not_written_and_a_begun_write_is_waited_for() {
        let mut commit = super::Commit {
            cancelled: false,
            saving: false,
        };
        assert!(!commit.cancel(), "nothing to wait for");
        assert!(commit.begin().is_err());
        assert!(!commit.saving);

        let mut commit = super::Commit {
            cancelled: false,
            saving: false,
        };
        commit.begin().unwrap();
        assert!(commit.cancel(), "the write has begun");
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_moves_while_it_is_waited_for() {
        use std::time::Duration;
        let start = tokio::time::Instant::now();
        super::set_deadline(Duration::from_secs(120));
        let waiting = tokio::spawn(super::deadline_passed());
        tokio::time::sleep(Duration::from_secs(119)).await;
        // The approval ended after 119 s: the answer gets its own time.
        super::set_deadline(Duration::from_secs(30));
        waiting.await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 149);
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
