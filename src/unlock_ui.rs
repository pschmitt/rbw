//! Unlock UI: only public status and a constant mask reach render buffers.
//! Password input has no Debug implementation and is kept in locked memory.
#[cfg(all(target_os = "linux", feature = "gtk-ui"))]
mod gtk;
mod terminal;

use anyhow::Context as _;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

/// What a passkey approval is about. The GTK dialog shows it like the browser
/// extension's passkey prompt; the other interfaces use the title line.
#[derive(Clone, Debug, Default)]
pub struct PasskeyRequest {
    pub site: String,
    pub entry: String,
    pub user: Option<String>,
}

static PASSKEY_REQUEST: std::sync::Mutex<Option<PasskeyRequest>> =
    std::sync::Mutex::new(None);

/// Announce the passkey the next dialog asks about (taken by that dialog).
pub fn announce_passkey(request: PasskeyRequest) {
    *PASSKEY_REQUEST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(request);
}

#[cfg(all(target_os = "linux", feature = "gtk-ui"))]
fn take_passkey() -> Option<PasskeyRequest> {
    PASSKEY_REQUEST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

#[cfg(all(target_os = "linux", feature = "gtk-ui"))]
pub use gtk::Preview;

/// Without GTK there is no preview window; it can never be opened.
#[cfg(not(all(target_os = "linux", feature = "gtk-ui")))]
pub struct Preview(std::convert::Infallible);

#[cfg(not(all(target_os = "linux", feature = "gtk-ui")))]
impl Preview {
    pub fn open(_hint: &str) -> anyhow::Result<Self> {
        anyhow::bail!("a camera preview needs the gtk-ui feature")
    }

    pub fn show(
        &mut self,
        _width: u32,
        _height: u32,
        _luma: &[u8],
    ) -> anyhow::Result<()> {
        match self.0 {}
    }

    pub fn state(
        &mut self,
        _title: &str,
        _detail: &str,
        _outcome: Option<bool>,
    ) {
        match self.0 {}
    }

    pub fn tick(&self) -> anyhow::Result<()> {
        match self.0 {}
    }

    pub fn linger(&self, _duration: std::time::Duration) {
        match self.0 {}
    }
}

/// One line of a list the user picks from.
#[derive(Clone, Debug)]
pub struct Choice {
    pub title: String,
    pub detail: Option<String>,
}

/// Let the user pick one of `choices`: a list window with GTK, numbers on the
/// terminal. Other modes cannot ask and fail.
pub fn choose(
    mode: crate::config::UnlockUi,
    heading: &str,
    choices: &[Choice],
    timeout_seconds: u64,
) -> anyhow::Result<usize> {
    anyhow::ensure!(!choices.is_empty(), "nothing to choose from");
    // Only the GTK window times out.
    let _ = timeout_seconds;
    match mode {
        #[cfg(all(target_os = "linux", feature = "gtk-ui"))]
        crate::config::UnlockUi::Gtk => {
            let timeout = if timeout_seconds == 0 {
                Duration::from_hours(24)
            } else {
                Duration::from_secs(timeout_seconds)
            };
            gtk::choose(heading, choices, timeout)
        }
        crate::config::UnlockUi::Terminal => {
            choose_in_terminal(heading, choices)
        }
        _ => anyhow::bail!("this interface cannot ask for a choice"),
    }
}

fn choose_in_terminal(
    heading: &str,
    choices: &[Choice],
) -> anyhow::Result<usize> {
    use std::io::{BufRead as _, Write as _};
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("there is no terminal to ask on")?;
    writeln!(tty, "{heading}")?;
    for (number, choice) in choices.iter().enumerate() {
        match &choice.detail {
            Some(detail) => {
                writeln!(
                    tty,
                    "  {}) {} ({detail})",
                    number + 1,
                    choice.title
                )?;
            }
            None => writeln!(tty, "  {}) {}", number + 1, choice.title)?,
        }
    }
    let mut reader = std::io::BufReader::new(tty.try_clone()?);
    loop {
        write!(tty, "Number (1-{}, empty to cancel): ", choices.len())?;
        tty.flush()?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let line = line.trim();
        anyhow::ensure!(!line.is_empty(), "passkey choice cancelled");
        if let Some(index) = line
            .parse::<usize>()
            .ok()
            .filter(|number| (1..=choices.len()).contains(number))
        {
            return Ok(index - 1);
        }
    }
}

#[derive(Clone, Copy)]
pub struct Options {
    pub mode: crate::config::UnlockUi,
    pub no_echo: bool,
    pub hide_fingerprint_notice: bool,
}

// Keep logging from any background task off the interactive display. The
// guard is created before the frontend, so the frontend restores the terminal
// before logging is re-enabled on success, errors, or cancellation.
struct QuietLogs(log::LevelFilter);
impl QuietLogs {
    fn new() -> Self {
        let previous = log::max_level();
        log::set_max_level(log::LevelFilter::Off);
        Self(previous)
    }
}
impl Drop for QuietLogs {
    fn drop(&mut self) {
        log::set_max_level(self.0);
    }
}

pub type Validator =
    Arc<dyn Fn(&crate::locked::Password) -> anyhow::Result<()> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintStatus {
    Disabled,
    Starting,
    Ready,
    Selected(&'static str),
    Retry,
    NoMatch,
    Checking,
    Accepted,
    Unavailable,
}

const FINGERS: [(&str, &str); 10] = [
    ("left-thumb", "Touch the reader with your left thumb"),
    ("right-thumb", "Touch the reader with your right thumb"),
    (
        "left-index-finger",
        "Touch the reader with your left index finger",
    ),
    (
        "right-index-finger",
        "Touch the reader with your right index finger",
    ),
    (
        "left-middle-finger",
        "Touch the reader with your left middle finger",
    ),
    (
        "right-middle-finger",
        "Touch the reader with your right middle finger",
    ),
    (
        "left-ring-finger",
        "Touch the reader with your left ring finger",
    ),
    (
        "right-ring-finger",
        "Touch the reader with your right ring finger",
    ),
    (
        "left-little-finger",
        "Touch the reader with your left little finger",
    ),
    (
        "right-little-finger",
        "Touch the reader with your right little finger",
    ),
];

impl FingerprintStatus {
    pub fn selected(finger: &str) -> Self {
        FINGERS
            .iter()
            .find(|(name, _)| *name == finger)
            .map_or(Self::Ready, |(_, text)| Self::Selected(text))
    }

    /// The status as rbw-unlockd sends it: a kind, plus the fprintd finger
    /// name for `selected`.
    pub fn to_wire(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Disabled => ("disabled", None),
            Self::Starting => ("starting", None),
            Self::Ready => ("ready", None),
            Self::Selected(text) => (
                "selected",
                FINGERS
                    .iter()
                    .find(|(_, t)| *t == text)
                    .map(|(name, _)| *name),
            ),
            Self::Retry => ("retry", None),
            Self::NoMatch => ("no_match", None),
            Self::Checking => ("checking", None),
            Self::Accepted => ("accepted", None),
            Self::Unavailable => ("unavailable", None),
        }
    }

    pub fn from_wire(kind: &str, finger: Option<&str>) -> Self {
        match kind {
            "disabled" => Self::Disabled,
            "starting" => Self::Starting,
            "selected" => Self::selected(finger.unwrap_or("")),
            "retry" => Self::Retry,
            "no_match" => Self::NoMatch,
            "checking" => Self::Checking,
            "accepted" => Self::Accepted,
            "unavailable" => Self::Unavailable,
            _ => Self::Ready,
        }
    }

    pub const fn text(self) -> &'static str {
        match self {
            Self::Disabled => "Fingerprint not configured.",
            Self::Starting => "Connecting to fingerprint reader…",
            Self::Ready => "Touch the reader with any enrolled finger",
            Self::Selected(message) => message,
            Self::Retry => "Lift your finger, then try a fresh scan",
            Self::NoMatch => "Not recognized. Try your finger again",
            Self::Checking => "Fingerprint matched. Checking vault access…",
            Self::Accepted => "Fingerprint verified",
            Self::Unavailable => "Fingerprint unavailable.",
        }
    }
}

pub struct SecretInput {
    bytes: crate::locked::Vec,
}

impl SecretInput {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            bytes: crate::locked::Vec::try_new()
                .context("could not lock password input memory")?,
        })
    }
    pub fn char_count(&self) -> usize {
        self.bytes
            .data()
            .iter()
            .filter(|byte| **byte & 0xc0 != 0x80)
            .count()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.data().is_empty()
    }
    pub fn push(&mut self, byte: u8) -> bool {
        if self.bytes.data().len() == crate::locked::CAPACITY {
            return false;
        }
        self.bytes.extend(std::iter::once(byte));
        true
    }
    pub fn clear(&mut self) {
        self.bytes.truncate(0);
    }
    pub fn backspace(&mut self) {
        let data = self.bytes.data();
        if let Some(mut index) = data.len().checked_sub(1) {
            while index > 0 && data[index] & 0xc0 == 0x80 {
                index -= 1;
            }
            self.bytes.truncate(index);
        }
    }
    pub fn take(&mut self) -> anyhow::Result<crate::locked::Password> {
        let next = crate::locked::Vec::try_new()
            .context("could not lock password input memory")?;
        Ok(crate::locked::Password::new(std::mem::replace(
            &mut self.bytes,
            next,
        )))
    }
}

pub struct SetupCredentials {
    pub base_url: Option<String>,
    pub email: String,
    pub password: crate::locked::Password,
    pub totp: Option<crate::locked::Password>,
}

const SETUP_FIELDS: [&str; 4] = [
    "Server URL",
    "Email address",
    "Master password",
    "Authenticator code (optional)",
];

fn setup_account(
    url: &str,
    email: &str,
    password: &[u8],
    totp: &[u8],
) -> Result<(Option<String>, String), &'static str> {
    let url = url.trim();
    let base_url = if url.is_empty() {
        None
    } else {
        let parsed = reqwest::Url::parse(url)
            .ok()
            .filter(|parsed| {
                matches!(parsed.scheme(), "http" | "https")
                    && parsed.host_str().is_some()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none()
            })
            .ok_or("Enter a valid HTTP or HTTPS server URL.")?;
        Some(match parsed.as_str().trim_end_matches('/') {
            "https://bitwarden.com"
            | "https://vault.bitwarden.com"
            | "https://api.bitwarden.com" => String::new(),
            "https://bitwarden.eu"
            | "https://vault.bitwarden.eu"
            | "https://api.bitwarden.eu" => {
                "https://api.bitwarden.eu".to_owned()
            }
            other => other.to_owned(),
        })
    };
    let email = email.trim();
    if email.is_empty() || email.chars().any(char::is_whitespace) {
        return Err("Enter your Bitwarden email address.");
    }
    if password.is_empty() || std::str::from_utf8(password).is_err() {
        return Err("Enter your master password.");
    }
    if !(totp.is_empty()
        || totp.len() == 6 && totp.iter().all(u8::is_ascii_digit))
    {
        return Err(
            "Enter a six-digit authenticator code or leave it blank.",
        );
    }
    Ok((base_url, email.to_owned()))
}

/// Collect all initial login fields in one form.
#[allow(
    clippy::future_not_send,
    reason = "the frontend stays on the calling thread"
)]
pub async fn setup(
    options: Options,
    timeout_seconds: u64,
    configured_server: bool,
) -> anyhow::Result<SetupCredentials> {
    protect_process()?;
    let _quiet_logs = QuietLogs::new();
    let hint = if configured_server {
        "Configured server"
    } else {
        "https://bitwarden.com"
    };
    let deadline = (timeout_seconds != 0)
        .then(|| Instant::now() + Duration::from_secs(timeout_seconds));
    match options.mode {
        crate::config::UnlockUi::Terminal => {
            terminal::setup(options.no_echo, hint, deadline).await
        }
        #[cfg(all(target_os = "linux", feature = "gtk-ui"))]
        crate::config::UnlockUi::Gtk => {
            gtk::setup(options.no_echo, hint, deadline).await
        }
        _ => anyhow::bail!("unsupported setup interface"),
    }
}

pub(crate) enum Action {
    Submit(crate::locked::Password),
    Cancel,
}

pub(crate) struct View<'a> {
    pub title: &'a str,
    pub fingerprint: FingerprintStatus,
    pub hide_disabled: bool,
    pub checking: bool,
    pub success: bool,
    pub error: Option<&'a str>,
    pub server_auth: bool,
    pub tick: u64,
}

pub(crate) trait Frontend {
    fn poll(&mut self) -> anyhow::Result<Option<Action>>;
    fn render(&mut self, view: &View<'_>) -> anyhow::Result<()>;
    fn clear_secret(&mut self);
}

#[allow(
    clippy::future_not_send,
    reason = "the frontend stays on the UI thread"
)]
async fn show_confirmation(
    frontend: &mut dyn Frontend,
    title: &str,
    fingerprint: FingerprintStatus,
    hide_disabled: bool,
) -> anyhow::Result<()> {
    frontend.clear_secret();
    let until = Instant::now() + Duration::from_millis(450);
    let mut tick = 0;
    while Instant::now() < until {
        frontend.render(&View {
            title,
            fingerprint,
            hide_disabled,
            checking: false,
            success: true,
            error: None,
            server_auth: false,
            tick,
        })?;
        // Pump GTK events while showing the noninteractive confirmation.
        let _ = frontend.poll()?;
        tick += 1;
        tokio::time::sleep(Duration::from_millis(16)).await;
    }
    Ok(())
}

pub fn resolve(
    mode: crate::config::UnlockUi,
) -> anyhow::Result<crate::config::UnlockUi> {
    use crate::config::UnlockUi;
    use std::io::IsTerminal as _;
    let mode = if mode == UnlockUi::Auto {
        if std::io::stdin().is_terminal() {
            UnlockUi::Terminal
        } else if cfg!(all(target_os = "linux", feature = "gtk-ui"))
            && (std::env::var_os("WAYLAND_DISPLAY").is_some()
                || std::env::var_os("DISPLAY").is_some())
        {
            UnlockUi::Gtk
        } else {
            UnlockUi::Pinentry
        }
    } else {
        mode
    };
    if mode == UnlockUi::Gtk
        && !cfg!(all(target_os = "linux", feature = "gtk-ui"))
    {
        anyhow::bail!(
            "GTK unlock requires an rbw build with the gtk-ui feature"
        );
    }
    Ok(mode)
}

/// Prevent same-user ptrace/proc memory reads and core dumps for this process.
pub(crate) fn protect_process() -> anyhow::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes a scalar argument and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("could not disable process memory dumps");
    }
    Ok(())
}

#[allow(
    clippy::future_not_send,
    reason = "GTK widgets and terminal ownership stay on the calling thread"
)]
pub async fn prompt(
    options: Options,
    title: &str,
    timeout_seconds: u64,
    status: watch::Receiver<FingerprintStatus>,
    validate: Validator,
    cancel: oneshot::Receiver<()>,
    session_cancel: oneshot::Sender<()>,
) -> anyhow::Result<String> {
    let password = run_prompt(
        options,
        title,
        timeout_seconds,
        status,
        Some(validate),
        cancel,
        session_cancel,
        None,
    )
    .await?;
    Ok(std::str::from_utf8(password.password())
        .context("master password is not UTF-8")?
        .to_owned())
}

/// Unlock a cached vault on Android without a desktop fingerprint provider.
#[cfg(target_os = "android")]
#[allow(
    clippy::future_not_send,
    reason = "the terminal stays on the calling thread"
)]
pub async fn prompt_local(
    options: Options,
    title: &str,
    timeout_seconds: u64,
    validate: Validator,
) -> anyhow::Result<String> {
    let (_status, status) = watch::channel(FingerprintStatus::Disabled);
    let (_cancel, cancel) = oneshot::channel();
    let (session_cancel, _session) = oneshot::channel();
    prompt(
        options,
        title,
        timeout_seconds,
        status,
        validate,
        cancel,
        session_cancel,
    )
    .await
}

/// Collect a password or MFA response requested by the agent.
#[allow(
    clippy::future_not_send,
    reason = "GTK widgets and terminal ownership stay on the calling thread"
)]
pub async fn prompt_login(
    mut options: Options,
    title: &str,
    timeout_seconds: u64,
    error: Option<&str>,
) -> anyhow::Result<crate::locked::Password> {
    options.hide_fingerprint_notice = true;
    let (_status, status) = watch::channel(FingerprintStatus::Disabled);
    let (_cancel, cancel) = oneshot::channel();
    let (session_cancel, _session) = oneshot::channel();
    run_prompt(
        options,
        title,
        timeout_seconds,
        status,
        None,
        cancel,
        session_cancel,
        error,
    )
    .await
}

#[allow(
    clippy::future_not_send,
    reason = "the frontend stays on the calling thread"
)]
async fn run_prompt(
    options: Options,
    title: &str,
    timeout_seconds: u64,
    mut status: watch::Receiver<FingerprintStatus>,
    validate: Option<Validator>,
    mut cancel: oneshot::Receiver<()>,
    session_cancel: oneshot::Sender<()>,
    initial_error: Option<&str>,
) -> anyhow::Result<crate::locked::Password> {
    protect_process()?;
    let _quiet_logs = QuietLogs::new();
    let title: String = title
        .chars()
        .filter(|character| !character.is_control())
        .take(100)
        .collect();
    let server_auth = validate.is_none();
    let frontend: anyhow::Result<Box<dyn Frontend>> = match options.mode {
        crate::config::UnlockUi::Terminal => {
            terminal::TerminalDialog::new(options.no_echo)
                .map(|dialog| -> Box<dyn Frontend> { Box::new(dialog) })
        }
        #[cfg(all(target_os = "linux", feature = "gtk-ui"))]
        crate::config::UnlockUi::Gtk => {
            gtk::GtkDialog::new(options.no_echo, server_auth, false)
                .map(|dialog| -> Box<dyn Frontend> { Box::new(dialog) })
        }
        _ => Err(anyhow::anyhow!("unsupported custom unlock interface")),
    };
    let mut frontend = match frontend {
        Ok(frontend) => frontend,
        Err(error) => {
            let _ = session_cancel.send(());
            return Err(error);
        }
    };
    let deadline = (timeout_seconds != 0)
        .then(|| Instant::now() + Duration::from_secs(timeout_seconds));
    let mut worker: Option<
        tokio::task::JoinHandle<anyhow::Result<crate::locked::Password>>,
    > = None;
    let initial_error = initial_error.map(|error| {
        error
            .chars()
            .filter(|c| !c.is_control())
            .take(180)
            .collect::<String>()
    });
    let mut error = initial_error.as_deref();
    let mut tick = 0;
    let mut timer = tokio::time::interval(Duration::from_millis(16));
    let mut session_cancel = Some(session_cancel);
    let result = async { loop {
        tokio::select! {
            _ = &mut cancel => {
                let fingerprint = *status.borrow_and_update();
                if fingerprint == FingerprintStatus::Accepted {
                    show_confirmation(frontend.as_mut(), &title, fingerprint, options.hide_fingerprint_notice).await?;
                }
                break Err(anyhow::anyhow!("unlock prompt cancelled"));
            },
            _ = timer.tick() => {},
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            if let Some(cancel) = session_cancel.take() { let _ = cancel.send(()); }
            break Err(anyhow::anyhow!("unlock prompt timed out"));
        }
        if worker.as_ref().is_some_and(tokio::task::JoinHandle::is_finished) {
            let result = worker.take().expect("worker was present").await.context("password verification worker failed")?;
            match result {
                Ok(password) => {
                    let fingerprint = *status.borrow_and_update();
                    show_confirmation(frontend.as_mut(), &title, fingerprint, options.hide_fingerprint_notice).await?;
                    break Ok(password);
                },
                Err(failure) if matches!(failure.downcast_ref::<crate::error::Error>(), Some(crate::error::Error::IncorrectPassword { .. })) => {
                    error = Some("That password didn’t unlock the vault. Try again.");
                }
                Err(_) => {
                    error = Some("Could not verify this password. Cancel and try pinentry.");
                }
            }
        }
        match frontend.poll()? {
            Some(Action::Cancel) => {
                if let Some(cancel) = session_cancel.take() { let _ = cancel.send(()); }
                break Err(anyhow::anyhow!("unlock cancelled"));
            }
            Some(Action::Submit(password)) if worker.is_none() => {
                error = None;
                let Some(validate) = validate.clone() else {
                    break Ok(password);
                };
                worker = Some(tokio::task::spawn_blocking(move || {
                    validate(&password)?;
                    Ok(password)
                }));
            }
            Some(Action::Submit(_)) | None => {},
        }
        frontend.render(&View { title: &title, fingerprint: *status.borrow_and_update(), hide_disabled: options.hide_fingerprint_notice, checking: worker.is_some(), success: false, error, server_auth, tick })?;
        tick = tick.wrapping_add(1);
    }
    } .await;
    if result.is_err() {
        if let Some(cancel) = session_cancel.take() {
            let _ = cancel.send(());
        }
    }
    frontend.clear_secret();
    // Blocking KDF work cannot safely be interrupted. Drain it before leaving
    // so its locked password allocation is wiped before the dialog returns.
    if let Some(worker) = worker {
        let _ = worker.await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a controlling terminal and disposable test input"]
    fn live_terminal_password() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_status, receiver) = watch::channel(FingerprintStatus::Disabled);
        let (_stop, cancel) = oneshot::channel();
        let (session_cancel, _cancelled) = oneshot::channel();
        let password = runtime
            .block_on(prompt(
                Options {
                    mode: crate::config::UnlockUi::Terminal,
                    no_echo: std::env::var_os("RBW_TEST_UI_NO_ECHO")
                        .is_some(),
                    hide_fingerprint_notice: false,
                },
                "Disposable UI test",
                10,
                receiver,
                Arc::new(|password| {
                    anyhow::ensure!(
                        password.password() == b"disposable UI test input",
                        "unexpected test input"
                    );
                    Ok(())
                }),
                cancel,
                session_cancel,
            ))
            .unwrap();
        let password = zeroize::Zeroizing::new(password);
        assert_eq!(password.as_bytes(), b"disposable UI test input");
    }

    #[test]
    fn no_echo_is_opt_in_and_roundtrips() {
        let default: crate::config::Config =
            serde_yaml::from_str("{}").unwrap();
        assert!(!default.unlock_no_echo);
        let enabled: crate::config::Config =
            serde_yaml::from_str("unlockNoEcho: true").unwrap();
        assert!(enabled.unlock_no_echo);
        let restored: crate::config::Config =
            serde_yaml::from_str(&serde_yaml::to_string(&enabled).unwrap())
                .unwrap();
        assert!(restored.unlock_no_echo);
    }

    #[test]
    fn ui_modes_roundtrip_and_invalid_modes_fail() {
        for (name, mode) in [
            ("auto", crate::config::UnlockUi::Auto),
            ("terminal", crate::config::UnlockUi::Terminal),
            ("gtk", crate::config::UnlockUi::Gtk),
            ("pinentry", crate::config::UnlockUi::Pinentry),
        ] {
            assert_eq!(mode.as_str(), name);
            assert_eq!(
                serde_yaml::from_str::<crate::config::UnlockUi>(name)
                    .unwrap(),
                mode
            );
        }
        assert!(serde_yaml::from_str::<crate::config::UnlockUi>("unknown")
            .is_err());
        #[cfg(not(feature = "gtk-ui"))]
        assert!(resolve(crate::config::UnlockUi::Gtk).is_err());
    }

    #[test]
    fn unicode_backspace_and_clear_do_not_expose_input() {
        let mut input = SecretInput::new().unwrap();
        for byte in "aé🦊".bytes() {
            assert!(input.push(byte));
        }
        input.backspace();
        let password = input.take().unwrap();
        assert_eq!(password.password(), "aé".as_bytes());
        assert!(input.is_empty());
        input.push(b'x');
        input.clear();
        assert!(input.is_empty());
    }
    #[test]
    fn input_limit_is_checked_before_writing() {
        let mut input = SecretInput::new().unwrap();
        for _ in 0..crate::locked::CAPACITY {
            assert!(input.push(b'x'));
        }
        assert!(!input.push(b'x'));
        input.clear();
        assert!(input.is_empty());
    }
}
