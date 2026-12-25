//! Narrow browser API. Never serialize vault entries or protocol requests here.
use std::io::Read as _;

use anyhow::{ensure, Context as _};
use serde_json::{json, Value};

use crate::{actions, commands};

pub mod attachments;
mod failure;
pub mod passkeys;
use crate::sends;
mod transfer;

const MAX_MESSAGE: usize = 512 * 1024;

#[derive(serde::Deserialize)]
struct Request {
    id: u64,
    #[serde(default)]
    account: Option<String>,
    // The accounts the user picked in the extension's settings (two or
    // more), when no single `account` is named; absent means "as the CLI".
    #[serde(default)]
    accounts: Option<Vec<String>>,
    #[serde(flatten)]
    operation: Operation,
}

// The cipher of a `save` request, plus which optional keys the request
// actually carried. An older popup (or an extension lagging the host) does
// not send `reprompt`, an identity's `company` or a custom field's `linked`;
// `EditableCipher` alone cannot tell that from "off"/"none", so an edit
// would silently erase them. `keep_omitted` restores them from the item as
// stored.
struct SaveCipher {
    cipher: commands::EditableCipher,
    sent: SentKeys,
}

#[derive(Default)]
struct SentKeys {
    reprompt: bool,
    company: bool,
    // Per custom field: whether the request had a `linked` key.
    linked: Vec<bool>,
}

impl<'de> serde::Deserialize<'de> for SaveCipher {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = serde_json::Value::deserialize(deserializer)?;
        let sent = SentKeys {
            reprompt: value.get("reprompt").is_some(),
            company: value.pointer("/data/company").is_some(),
            linked: value
                .get("fields")
                .and_then(serde_json::Value::as_array)
                .map(|fields| {
                    fields.iter().map(|f| f.get("linked").is_some()).collect()
                })
                .unwrap_or_default(),
        };
        let cipher =
            serde_json::from_value(value).map_err(D::Error::custom)?;
        Ok(Self { cipher, sent })
    }
}

impl SentKeys {
    fn keep_omitted(
        &self,
        cipher: &mut commands::EditableCipher,
        previous: &commands::EditableCipher,
    ) {
        if !self.reprompt {
            cipher.reprompt = previous.reprompt;
        }
        if !self.company {
            if let (
                commands::EditableData::Identity { company, .. },
                commands::EditableData::Identity {
                    company: stored, ..
                },
            ) = (&mut cipher.data, &previous.data)
            {
                company.clone_from(stored);
            }
        }
        for (index, field) in cipher.fields.iter_mut().enumerate() {
            if self.linked.get(index).copied().unwrap_or(false) {
                continue;
            }
            if let Some(old) = previous.fields.get(index) {
                if old.linked.is_some()
                    && old.name == field.name
                    && old.ty == field.ty
                {
                    field.linked.clone_from(&old.linked);
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Operation {
    Status,
    Unlock {
        password: Option<String>,
        // Unlock with the account's enrolled Secret Service credential after
        // a fingerprint scan instead of a password.
        #[serde(default)]
        fingerprint: bool,
    },
    Lock,
    Sync,
    Search {
        query: String,
        url: Option<String>,
        site_only: bool,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        folder: Option<String>,
        #[serde(default)]
        collection: Option<String>,
        #[serde(default)]
        view: Option<String>,
        // The extension's override of rbw's `defaultUriMatch`, if any.
        #[serde(default)]
        match_default: Option<String>,
    },
    Credential {
        item: String,
        url: String,
        #[serde(default)]
        match_default: Option<String>,
        // The user picked this item themselves (popup "Autofill"), so it
        // fills even where its URIs do not match the page.
        #[serde(default)]
        manual: bool,
    },
    Totp {
        item: String,
    },
    Copy {
        item: String,
        field: String,
    },
    PasskeyCandidates {
        origin: String,
        options: Value,
    },
    PasskeyGet {
        password: Option<String>,
        // Verify with a scan of the enrolled finger instead of a password.
        #[serde(default)]
        fingerprint: bool,
        item: String,
        origin: String,
        options: Value,
    },
    PasskeyVerify {
        item: String,
        origin: String,
        options: Value,
        counter: u32,
    },
    PasskeyCreate {
        replace_credential: Option<String>,
        password: Option<String>,
        #[serde(default)]
        fingerprint: bool,
        // The extension understands `announce_saving`.
        #[serde(default)]
        progress: bool,
        item: Option<String>,
        origin: String,
        options: Value,
    },
    // Take back the passkey the last `passkey_create` made: the site did not
    // get it.
    PasskeyDiscard {
        credential: String,
    },
    Detail {
        item: String,
        // Look the item up in the trash instead (read-only view there).
        #[serde(default)]
        trashed: bool,
    },
    #[serde(
        alias = "save_with_passkey_removals",
        alias = "save_in_collections"
    )]
    Save {
        item: Option<String>,
        revision: Option<String>,
        cipher: SaveCipher,
        #[serde(default)]
        remove_passkeys: Vec<usize>,
        // A new item is created in these collections (all of one
        // organization) instead of the personal vault.
        #[serde(default)]
        collections: Vec<String>,
    },
    Mutate {
        item: String,
        mutation: String,
    },
    // Make a login's password follow another login's (`dev.pschmitt.rbw.follows`), or
    // with no leader, stop following.
    Follow {
        item: String,
        #[serde(default)]
        leader: Option<String>,
    },
    // Copy each drifted follower's leader password into it.
    // `item`: the login the popup shows, so that with several accounts its
    // account is synchronized (older extensions send none).
    SyncFollows {
        #[serde(default)]
        item: Option<String>,
    },
    Export {
        format: String,
        password: Option<String>,
        attachments: bool,
    },
    Import {
        token: String,
        password: Option<String>,
        overwrite: bool,
    },
    AgentSettings,
    Folders {
        method: String,
        id: Option<String>,
        name: Option<String>,
    },
    SetCollections {
        item: String,
        collections: Vec<String>,
    },
    // Every collection of the account, for a new item's collection choice.
    Collections,
    CopyText {
        text: String,
    },
    AttachmentDownload {
        item: String,
        attachment: String,
    },
    AttachmentDelete {
        item: String,
        attachment: String,
    },
    UploadBegin {
        item: String,
        name: String,
        size: u64,
    },
    UploadChunk {
        token: String,
        offset: u64,
        data: String,
    },
    UploadFinish {
        token: String,
    },
    UploadCancel {
        token: String,
    },
    Send {
        method: String,
        data: Value,
    },
    Audit,
    // The vault health page's opt-in breach check: sends the first five
    // characters of each password's SHA-1 hash (never anything else) to
    // Have I Been Pwned.
    AuditExposed,
    // Moves an item to another configured account (`rbw move`): recreated
    // there, the original goes to its account's trash.
    Move {
        item: String,
        to: String,
    },
    // `mode` is the original shortcut (`all`, `no_symbols`, `numbers`,
    // `nonconfusables`, `passphrase`); the rest are Bitwarden's generator
    // options and win over the configured policy. All are optional.
    Generate {
        #[serde(default)]
        mode: Option<String>,
        length: Option<usize>,
        passphrase: bool,
        #[serde(default)]
        uppercase: Option<bool>,
        #[serde(default)]
        lowercase: Option<bool>,
        #[serde(default)]
        numbers: Option<bool>,
        #[serde(default)]
        special: Option<bool>,
        #[serde(default)]
        min_numbers: Option<usize>,
        #[serde(default)]
        min_special: Option<usize>,
        #[serde(default)]
        avoid_ambiguous: bool,
        #[serde(default)]
        separator: Option<String>,
        #[serde(default)]
        capitalize: bool,
        #[serde(default)]
        include_number: bool,
    },
}

impl Operation {
    fn audit_operation(&self) -> &'static str {
        match self {
            Self::Status => "browser.status",
            Self::Unlock { .. } => "browser.unlock",
            Self::Lock => "browser.lock",
            Self::Sync => "browser.sync",
            Self::Search { .. } => "browser.search",
            Self::Credential { .. } => "browser.credential",
            Self::Totp { .. } => "browser.totp",
            Self::Copy { .. } => "browser.copy",
            Self::PasskeyCandidates { .. } => "browser.passkey_candidates",
            Self::PasskeyGet { .. } => "browser.passkey_get",
            Self::PasskeyVerify { .. } => "browser.passkey_verify",
            Self::PasskeyCreate { .. } => "browser.passkey_create",
            Self::PasskeyDiscard { .. } => "browser.passkey_discard",
            Self::Detail { .. } => "browser.detail",
            Self::Save { .. } => "browser.save",
            Self::Mutate { .. } => "browser.mutate",
            Self::Follow { .. } => "browser.follow",
            Self::SyncFollows { .. } => "browser.sync_follows",
            Self::Export { .. } => "browser.export",
            Self::Import { .. } => "browser.import",
            Self::AgentSettings => "browser.agent_settings",
            Self::Folders { .. } => "browser.folders",
            Self::SetCollections { .. } => "browser.set_collections",
            Self::Collections => "browser.collections",
            Self::CopyText { .. } => "browser.copy_text",
            Self::AttachmentDownload { .. } => "browser.attachment_download",
            Self::AttachmentDelete { .. } => "browser.attachment_delete",
            Self::UploadBegin { .. } => "browser.upload_begin",
            Self::UploadChunk { .. } => "browser.upload_chunk",
            Self::UploadFinish { .. } => "browser.upload_finish",
            Self::UploadCancel { .. } => "browser.upload_cancel",
            Self::Send { .. } => "browser.send",
            Self::Audit => "browser.audit",
            Self::AuditExposed => "browser.audit_exposed",
            Self::Move { .. } => "browser.move",
            Self::Generate { .. } => "browser.generate",
        }
    }
}

// Browser-supplied identities are trusted only when the immediate parent is
// an explicitly enrolled executable. This is not an OS sandbox against the
// same Unix user, who can already invoke the regular rbw CLI.
#[cfg(target_os = "linux")]
fn authorize(arguments: &[std::ffi::OsString]) -> anyhow::Result<String> {
    use rbw::config::BrowserKind;
    let denied = || {
        anyhow::anyhow!(
            "Native messaging caller is not allowed by browser.clients"
        )
    };
    let executable = std::fs::canonicalize(format!("/proc/{}/exe", unsafe {
        libc::getppid()
    }))
    .map_err(|_| denied())?;
    {
        let config = rbw::config::Config::load()?;
        for (client_name, client) in &config.browser.clients {
            let identity = match client.browser {
                BrowserKind::Firefox
                    if arguments.len() == 2
                        && std::path::Path::new(&arguments[0])
                            .is_absolute() =>
                {
                    arguments[1].to_str()
                }
                BrowserKind::Chromium if arguments.len() == 1 => arguments[0]
                    .to_str()
                    .and_then(|s| s.strip_prefix("chrome-extension://"))
                    .and_then(|s| s.strip_suffix('/')),
                _ => None,
            };
            if !identity.is_some_and(|id| {
                client.extensions.iter().any(|allowed| allowed == id)
            }) {
                continue;
            }
            for root in &client.executable_roots {
                if root.is_absolute()
                    && std::fs::canonicalize(root).is_ok_and(|root| {
                        executable == root
                            || (root.is_dir() && executable.starts_with(root))
                    })
                {
                    return Ok(client_name.clone());
                }
            }
            // A browser still running from before a Nix upgrade replaced
            // its store path in the config is the same enrolled browser.
            if client
                .executable_roots
                .iter()
                .any(|root| superseded_by(&executable, root))
            {
                return Ok(client_name.clone());
            }
        }
        Err(denied())
    }
}

/// True when `executable` lives in a different Nix store entry than `root`,
/// but at a path that also exists inside `root` (e.g. both have
/// `lib/firefox/firefox`): the same browser, built from an older store path.
#[cfg(target_os = "linux")]
fn superseded_by(
    executable: &std::path::Path,
    root: &std::path::Path,
) -> bool {
    let store = std::path::Path::new("/nix/store");
    let Ok(root) = std::fs::canonicalize(root) else {
        return false;
    };
    let (Ok(executable_rel), Ok(root_rel)) =
        (executable.strip_prefix(store), root.strip_prefix(store))
    else {
        return false;
    };
    let mut executable_parts = executable_rel.components();
    let mut root_parts = root_rel.components();
    let (Some(executable_entry), Some(root_entry)) =
        (executable_parts.next(), root_parts.next())
    else {
        return false;
    };
    if executable_entry == root_entry
        || store_package_name(executable_entry.as_os_str()).is_none_or(
            |name| store_package_name(root_entry.as_os_str()) != Some(name),
        )
    {
        return false;
    }
    let inner = executable_parts.as_path();
    let root_inner = root_parts.as_path();
    !inner.as_os_str().is_empty()
        && inner.starts_with(root_inner)
        && store.join(root_entry).join(inner).is_file()
}

/// The package name of a store entry, without its hash and version:
/// `<hash>-firefox-149.0.1` -> `firefox`.
#[cfg(target_os = "linux")]
fn store_package_name(entry: &std::ffi::OsStr) -> Option<&str> {
    let (_hash, name) = entry.to_str()?.split_once('-')?;
    let end = name
        .match_indices('-')
        .find(|(i, _)| {
            name[i + 1..].starts_with(|c: char| c.is_ascii_digit())
        })
        .map_or(name.len(), |(i, _)| i);
    Some(&name[..end]).filter(|name| !name.is_empty())
}

#[cfg(not(target_os = "linux"))]
fn authorize(_arguments: &[std::ffi::OsString]) -> anyhow::Result<String> {
    anyhow::bail!("Native messaging browser allowlist requires Linux")
}

// The account's fingerprint-confirmed Secret Service enrollment (`rbw
// security unlock enroll --keyring --fingerprint`), if any. Linux only.
fn fingerprint_unlock(
    config: &rbw::config::Config,
    account: Option<&str>,
) -> Option<rbw::config::SecretServiceUnlock> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    config
        .account(account)
        .ok()?
        .unlock
        .secret_service
        .filter(|desktop| desktop.fingerprint)
}

// Work to do once the response to the current request is on the wire, so a
// sign-in isn't held up by the vault synchronization that follows it. It
// runs on its own thread: the host handles one request at a time, and the
// next one (the autofill of the password step after a passkey) must not
// wait for that synchronization either.
thread_local! {
    static AFTER_RESPONSE: std::cell::RefCell<Vec<Box<dyn FnOnce() + Send>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

pub fn after_response(work: impl FnOnce() + Send + 'static) {
    AFTER_RESPONSE.with(|queue| queue.borrow_mut().push(Box::new(work)));
}

// The id of the request being handled, when the extension wants to know that
// its passkey is being saved.
static PROGRESS_FOR: std::sync::Mutex<Option<Value>> =
    std::sync::Mutex::new(None);

fn progress_for() -> std::sync::MutexGuard<'static, Option<Value>> {
    PROGRESS_FOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// A passkey is about to be written to the vault. Until here the extension
// cancels by closing the port; from here on it lets the request finish and
// then takes the passkey back (`passkey_discard`). Fails, before anything is
// written, when the port is closed already.
fn announce_saving() -> anyhow::Result<()> {
    let request = progress_for().take();
    if let Some(id) = request {
        write_response(
            &mut std::io::stdout().lock(),
            &json!({"id": id, "progress": "saving"}),
        )?;
    }
    ensure!(!port_closed(), "the browser cancelled the request");
    Ok(())
}

// Whether the browser has closed its end of the port.
#[cfg(unix)]
fn port_closed() -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let stdin = std::io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).is_ok()
        && fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR)
}

#[cfg(not(unix))]
const fn port_closed() -> bool {
    false
}

fn run_after_response() {
    let work = AFTER_RESPONSE.with(std::cell::RefCell::take);
    for work in work {
        std::thread::spawn(work);
    }
}

// Set when the vault could not be synchronized after a passkey sign-in (the
// origin and when); the status reports it until a sync succeeds.
static PASSKEY_SYNC_FAILURE: std::sync::Mutex<Option<(String, u64)>> =
    std::sync::Mutex::new(None);

pub fn set_passkey_sync_failure(origin: Option<&str>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
    if let Ok(mut failure) = PASSKEY_SYNC_FAILURE.lock() {
        *failure = origin.map(|origin| (origin.to_owned(), now));
    }
}

fn passkey_sync_failure() -> Value {
    PASSKEY_SYNC_FAILURE
        .lock()
        .ok()
        .and_then(|failure| failure.clone())
        .map_or(
            Value::Null,
            |(origin, time)| json!({"origin": origin, "time": time}),
        )
}

fn write_response(
    output: &mut impl std::io::Write,
    response: &Value,
) -> anyhow::Result<()> {
    let mut encoded = serde_json::to_vec(response)?;
    // One answer that does not fit fails alone: ending the host would also
    // drop everything else the browser has open (uploads, pending requests).
    if encoded.len() > MAX_MESSAGE {
        log::warn!("browser response too large: {} bytes", encoded.len());
        encoded = serde_json::to_vec(&json!({
            "id": response["id"],
            "error": "The answer is too large for the browser."
        }))?;
    }
    output.write_all(&u32::try_from(encoded.len())?.to_ne_bytes())?;
    output.write_all(&encoded)?;
    output.flush()?;
    Ok(())
}

// Shortens the lists of a health check until it fits in one message. `counts`
// and `reused_sizes` keep the real numbers.
fn fit_audit(mut report: Value) -> Value {
    // Room for the envelope around the result.
    const BUDGET: usize = MAX_MESSAGE - 1024;
    let fits = |report: &Value| {
        serde_json::to_vec(report).is_ok_and(|v| v.len() <= BUDGET)
    };
    if fits(&report) {
        return report;
    }
    // Only for extensions that don't know the `_items` lists.
    for names in ["reused", "short"] {
        if report.get(names).is_some() {
            report[names] = json!([]);
        }
    }
    let mut limit = 2048;
    while limit > 0 && !fits(&report) {
        for (_, list) in report
            .as_object_mut()
            .into_iter()
            .flatten()
            .filter(|(key, _)| key.ends_with("_items"))
        {
            let Some(list) = list.as_array_mut() else {
                continue;
            };
            // A group of logins sharing a password counts with its members.
            let mut left = limit;
            list.retain_mut(|entry| {
                if left == 0 {
                    return false;
                }
                if let Some(group) = entry.as_array_mut() {
                    group.truncate(left);
                    left -= group.len();
                } else {
                    left -= 1;
                }
                true
            });
        }
        limit /= 2;
    }
    report
}

// How search results are listed: live items before archived and trashed ones
// (the popup shows those in their own section), so that a limit drops the
// latter first; then the site's matches, favorites and names.
fn search_order(item: &Value) -> (bool, bool, bool, String) {
    let flag = |key: &str| item[key].as_bool().unwrap_or(false);
    (
        flag("archived") || flag("deleted"),
        !flag("matched"),
        !flag("favorite"),
        item["name"].as_str().unwrap_or_default().to_lowercase(),
    )
}

fn authorize_or_report(
    arguments: &[std::ffi::OsString],
    output: &mut impl std::io::Write,
) -> anyhow::Result<String> {
    if let Ok(client) = authorize(arguments) {
        return Ok(client);
    }
    record_browser_event(
        "unauthorized",
        "browser.authorization",
        "failure",
        None,
    );
    // A fixed protocol error lets the UI distinguish policy denial from
    // a missing/crashed host without disclosing caller or config details.
    write_response(
        output,
        &json!({
            "id": null,
            "code": "browser_not_authorized",
            "error": "Browser access denied. This browser or extension is not authorized by rbw. Add it to browser.clients in your rbw configuration, then restart the browser."
        }),
    )?;
    anyhow::bail!("Native messaging browser authorization denied");
}

fn record_browser_event(
    actor: &str,
    operation: &'static str,
    outcome: &'static str,
    item_id: Option<&str>,
) {
    let Ok(config) = rbw::config::Config::load() else {
        log::warn!("audit event could not read rbw configuration");
        return;
    };
    let event = item_id.map_or_else(
        || rbw::audit::Event::new(actor, operation, outcome),
        |item_id| {
            rbw::audit::Event::new(actor, operation, outcome)
                .with_item_id(item_id)
        },
    );
    let event = rbw::audit::apply_context(event);
    rbw::audit::record_best_effort(&config.audit, &event);
}

pub fn run(arguments: &[std::ffi::OsString]) -> anyhow::Result<()> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let _client_name = authorize_or_report(arguments, &mut output)?;
    let mut attachments = attachments::Transfers::default();
    loop {
        let mut header = [0; 4];
        // EOF between frames is normal; partial headers are malformed.
        if input.read(&mut header[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut header[1..])?;
        let length = usize::try_from(u32::from_ne_bytes(header))?;
        ensure!(
            (1..=MAX_MESSAGE).contains(&length),
            "invalid native message length"
        );
        let mut bytes = zeroize::Zeroizing::new(vec![0; length]);
        input.read_exact(&mut bytes)?;
        let client_name = authorize_or_report(arguments, &mut output)?;
        rbw::audit::clear_context();
        let parsed = serde_json::from_slice::<Request>(&bytes);
        let mut created = None;
        let response = if let Ok(request) = parsed {
            let id = request.id;
            let operation = request.operation.audit_operation();
            let item_id = request_item(&request.operation).map(str::to_owned);
            let unlocking =
                matches!(&request.operation, Operation::Unlock { .. });
            let fingerprint = matches!(
                &request.operation,
                Operation::Unlock {
                    fingerprint: true,
                    ..
                }
            );
            let moving = matches!(&request.operation, Operation::Move { .. });
            let creating =
                matches!(&request.operation, Operation::PasskeyCreate { .. });
            *progress_for() = matches!(
                &request.operation,
                Operation::PasskeyCreate { progress: true, .. }
            )
            .then(|| json!(id));
            // Backend errors can contain vault data; never forward them.
            let result = dispatch(request, &mut attachments);
            if let (true, Ok(response)) = (creating, &result) {
                created = response["id"].as_str().map(str::to_owned);
            }
            record_browser_event(
                &client_name,
                operation,
                if result.is_ok() { "success" } else { "failure" },
                item_id.as_deref(),
            );
            result.map_or_else(
                |error| {
                    let failure = failure::describe(
                        &error,
                        failure::Context {
                            moving,
                            fingerprint,
                            unlocking,
                        },
                    );
                    log_error(operation, &error, &failure);
                    json!({"id": id, "error": failure.message, "detail": failure.detail})
                },
                |result| json!({"id": id, "result": result}),
            )
        } else {
            record_browser_event(
                &client_name,
                "browser.invalid_request",
                "failure",
                None,
            );
            json!({"id": null, "error": "Invalid browser request"})
        };
        // A new passkey nobody gets to hear about must not stay in the
        // vault. Checked before the answer: after it, a closed port can also
        // mean that the browser has got it and quit.
        let sent = if created.is_some() && port_closed() {
            Err(anyhow::anyhow!("the browser is gone"))
        } else {
            write_response(&mut output, &response)
        };
        if let (Err(_), Some(credential)) = (&sent, &created) {
            if let Err(error) = passkeys::discard_made(credential) {
                eprintln!(
                    "rbw-browser: could not take back the cancelled passkey"
                );
                log::warn!("{error:#}");
            }
        }
        sent?;
        run_after_response();
    }
}

// Every failure is logged to stderr (the browser's own log, so the journal
// when the browser runs in a user session): the operation and the sanitized
// chain that the extension also gets as `detail`. In addition, while a
// `browser-debug` file exists next to the agent's pidfile, the full
// (unsanitized) chains are appended to `browser-errors.log` there (same
// user-only runtime directory; remove the file to stop).
fn log_error(
    operation: &str,
    error: &anyhow::Error,
    failure: &failure::Failure,
) {
    use std::io::Write as _;
    eprintln!(
        "rbw-browser: {operation} failed: {} [{}]",
        failure.message,
        failure.detail.replace('\n', " | ")
    );
    let dir = rbw::dirs::pid_file();
    if !dir.with_file_name("browser-debug").exists() {
        return;
    }
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.with_file_name("browser-errors.log"))
        .and_then(|mut file| writeln!(file, "{error:#}"));
}

// The accounts a merged request covers: the ones the user picked in the
// extension (even if `exclude_from` would keep them out of the CLI's
// search), or else the ones `rbw search` covers.
fn scoped_states(
    scope: Option<&[String]>,
) -> anyhow::Result<Vec<commands::AccountState>> {
    let mut states =
        commands::account_states(rbw::config::ExcludeContext::Search)?;
    if let Some(scope) = scope.filter(|scope| !scope.is_empty()) {
        states.retain(|state| scope.contains(&state.name));
        for state in &mut states {
            state.excluded = false;
        }
    }
    Ok(states)
}

// With several accounts configured, a request that names no account works
// on all of them ("All accounts" in the extension): searches merge the
// accounts `rbw search` would cover (passively: only unlocked ones), and a
// request about one item goes to the account that holds it.
fn merged_mode(account: Option<&String>) -> anyhow::Result<bool> {
    Ok(
        account.is_none()
            && rbw::config::Config::load()?.accounts().len() > 1,
    )
}

// The item a request is about, if any (new items have none).
fn request_item(operation: &Operation) -> Option<&str> {
    match operation {
        Operation::Credential { item, .. }
        | Operation::Totp { item }
        | Operation::Copy { item, .. }
        | Operation::PasskeyGet { item, .. }
        | Operation::PasskeyVerify { item, .. }
        | Operation::Detail { item, .. }
        | Operation::Mutate { item, .. }
        | Operation::Follow { item, .. }
        | Operation::SetCollections { item, .. }
        | Operation::AttachmentDownload { item, .. }
        | Operation::AttachmentDelete { item, .. }
        | Operation::UploadBegin { item, .. }
        | Operation::Move { item, .. } => {
            Some(item.as_str()).filter(|item| !item.is_empty())
        }
        Operation::Save { item, .. }
        | Operation::PasskeyCreate { item, .. }
        | Operation::SyncFollows { item } => item.as_deref(),
        _ => None,
    }
}

// The master password that verifies a passkey: the one the extension sent,
// or, for `fingerprint`, the one a scan of the enrolled finger releases (the
// same credential as the fingerprint unlock; the vault checks it as usual).
fn passkey_password(
    password: Option<String>,
    fingerprint: bool,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    if !fingerprint {
        return Ok(password.map(zeroize::Zeroizing::new));
    }
    ensure!(password.is_none(), "fingerprint takes no password");
    let config = rbw::config::Config::load()?;
    let desktop =
        fingerprint_unlock(&config, actions::current_account().as_deref())
            .context("fingerprint unlock is not enrolled")?;
    Ok(Some(zeroize::Zeroizing::new(rbw::desktop::unlock(
        &desktop,
    )?)))
}

// The configured account whose local vault holds `item`, if any. Reads only
// the local databases (entry ids are not encrypted), so it works for locked
// accounts too; the request itself then fails as usual if it's locked.
fn item_owner(item: &str) -> anyhow::Result<Option<String>> {
    let config = rbw::config::Config::load()?;
    let mut owner = None;
    for account in config.accounts() {
        actions::set_active_account(Some(account.name.clone()))?;
        if commands::load_db()
            .is_ok_and(|db| db.entries.iter().any(|entry| entry.id == item))
        {
            owner = Some(account.name);
            break;
        }
    }
    actions::set_active_account(None)?;
    Ok(owner)
}

fn lookup_copy(operation: &Operation) -> anyhow::Result<Operation> {
    Ok(match operation {
        Operation::Search {
            query,
            url,
            site_only,
            kind,
            folder,
            collection,
            view,
            match_default,
        } => Operation::Search {
            query: query.clone(),
            url: url.clone(),
            site_only: *site_only,
            kind: kind.clone(),
            folder: folder.clone(),
            collection: collection.clone(),
            view: view.clone(),
            match_default: match_default.clone(),
        },
        Operation::PasskeyCandidates { origin, options } => {
            Operation::PasskeyCandidates {
                origin: origin.clone(),
                options: options.clone(),
            }
        }
        _ => anyhow::bail!("not a lookup"),
    })
}

// Tags each element of a result array with the account it came from.
fn tag_account(account: &str, values: &Value) -> Vec<Value> {
    values
        .as_array()
        .into_iter()
        .flatten()
        .map(|value| {
            let mut value = value.clone();
            value["account"] = json!(account);
            value
        })
        .collect()
}

// Runs a search or passkey lookup in every unlocked account the CLI's own
// search would cover, tagging each result with its account.
fn merged_lookup(
    operation: &Operation,
    scope: Option<&[String]>,
    transfers: &mut attachments::Transfers,
) -> anyhow::Result<Value> {
    let states = scoped_states(scope)?;
    let names = states
        .iter()
        .filter(|s| s.unlocked && !s.excluded)
        .map(|s| s.name.clone())
        .collect::<Vec<_>>();
    let request = |name: &str| -> anyhow::Result<Request> {
        Ok(Request {
            id: 0,
            accounts: None,
            account: Some(name.to_owned()),
            operation: lookup_copy(operation)?,
        })
    };
    // A search looks through every account at once, each on a thread bound
    // to its account (it touches no transfers); one after another, a search
    // took as long as all accounts together.
    let answers =
        if names.len() > 1 && matches!(operation, Operation::Search { .. }) {
            let requests = names
                .iter()
                .map(|name| request(name))
                .collect::<anyhow::Result<Vec<_>>>()?;
            std::thread::scope(|scope| {
                // Collected first: every thread starts before the first join.
                #[allow(clippy::needless_collect)]
                let handles = names
                    .iter()
                    .zip(requests)
                    .map(|(name, request)| {
                        scope.spawn(move || {
                            actions::bind_thread_account(Some(name.clone()));
                            dispatch(
                                request,
                                &mut attachments::Transfers::default(),
                            )
                        })
                    })
                    .collect::<Vec<_>>();
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().unwrap_or_else(|_| {
                            Err(anyhow::anyhow!("account search panicked"))
                        })
                    })
                    .collect::<Vec<_>>()
            })
        } else {
            let mut answers = Vec::new();
            for name in &names {
                answers.push(dispatch(request(name)?, transfers));
            }
            answers
        };
    let mut parts = Vec::new();
    for (name, answer) in names.into_iter().zip(answers) {
        match answer {
            Ok(value) => parts.push((name, value)),
            Err(error) => {
                log::warn!("skipping account '{name}': {error:#}");
            }
        }
    }
    actions::set_active_account(None)?;
    // Nothing unlocked: an empty list (the status says what is locked), but a
    // passkey lookup answers as the first account would (locked).
    if parts.is_empty() && matches!(operation, Operation::Search { .. }) {
        return Ok(
            json!({"items": [], "limit": 200, "total": 0, "folders": [], "collections": []}),
        );
    }
    let Some((_, first)) = parts.first() else {
        let request = Request {
            id: 0,
            accounts: None,
            account: Some(match states.first() {
                Some(state) => state.name.clone(),
                None => rbw::config::Config::load()?.primary_account_name(),
            }),
            operation: lookup_copy(operation)?,
        };
        return dispatch(request, transfers);
    };
    let mut merged = first.clone();
    let mut items: Vec<Value> = parts
        .iter()
        .flat_map(|(account, value)| tag_account(account, &value["items"]))
        .collect();
    if matches!(operation, Operation::Search { .. }) {
        items.sort_by_key(search_order);
        let total: u64 = parts
            .iter()
            .map(|(_, v)| v["total"].as_u64().unwrap_or(0))
            .sum();
        items.truncate(200);
        let folders: std::collections::BTreeSet<String> = parts
            .iter()
            .filter_map(|(_, v)| v["folders"].as_array())
            .flatten()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        let collections: Vec<Value> = parts
            .iter()
            .flat_map(|(account, v)| tag_account(account, &v["collections"]))
            .collect();
        merged["total"] = json!(total);
        merged["folders"] = json!(folders);
        merged["collections"] = json!(collections);
    }
    merged["items"] = json!(items);
    Ok(merged)
}

// The colors set in the rbw config (`rbw account set --color`), by account.
fn account_colors(config: &rbw::config::Config) -> Value {
    json!(config
        .accounts()
        .iter()
        .filter_map(|a| a.color.as_ref().map(|c| (a.name.clone(), c.clone())))
        .collect::<std::collections::BTreeMap<_, _>>())
}

// The running agent's protocol version. An agent from an older minor (one
// started before an upgrade keeps running) may not understand this host,
// and the CLI would replace it on its next command anyway, so it is
// replaced here too; that locks every account. A newer minor of the same
// major serves this host (see `protocol::compatible`). An agent of a newer
// major is left alone: then this host is the stale one (a browser still
// running the old one), and the extension reconnects to get the current
// host or says so.
fn agent_version() -> Option<u32> {
    let version = actions::version().ok()?;
    if !rbw::protocol::compatible(version) && version < rbw::protocol::VERSION
    {
        if let Err(error) = commands::restart_agent() {
            log::warn!("failed to replace rbw-agent {version}: {error:#}");
        }
        return actions::version().ok();
    }
    Some(version)
}

// The agent's version when it can't serve this host, for the extension to
// show.
fn stale_agent(version: Option<u32>) -> Option<String> {
    version
        .filter(|v| !rbw::protocol::compatible(*v))
        .map(rbw::protocol::version_string)
}

// The account whose vault holds this account's master password: rbw-agent
// unlocks it in the background right after that one (see
// `Config::credential_followers`).
fn credential_source(
    config: &rbw::config::Config,
    name: &str,
) -> Option<String> {
    config
        .accounts()
        .iter()
        .find(|account| account.name == name)
        .filter(|account| {
            account.unlock.policy != rbw::config::UnlockPolicy::Never
        })
        .and_then(|account| account.unlock.credentials.as_ref())
        .map(|credentials| credentials.account.clone())
}

// Status for the merged view: every configured account with its lock
// state, plus the single-account fields (for the primary) older code reads.
fn merged_status(
    scope: Option<&[String]>,
    transfers: &mut attachments::Transfers,
) -> anyhow::Result<Value> {
    let config = rbw::config::Config::load()?;
    let version = agent_version();
    let stale = stale_agent(version);
    let agent_ok = version.is_some_and(rbw::protocol::compatible);
    let states = scoped_states(scope)?;
    let unlocked =
        agent_ok && states.iter().any(|s| s.unlocked && !s.excluded);
    if !unlocked {
        transfers.clear();
    }
    let primary = config.primary_account_name();
    let fingerprint = fingerprint_unlock(&config, Some(&primary)).is_some();
    Ok(json!({"unlocked": unlocked,
        "merged": true,
        "staleAgent": stale,
        "hostVersion": env!("CARGO_PKG_VERSION"),
        "fingerprint": fingerprint,
        "fingerprint_auto_start": fingerprint && config.browser.fingerprint_auto_start,
        "passkeyAssumeVerified": config.browser.passkey_assume_verified,
        "features": config.features,
        "accounts": config.accounts().iter().map(|a| &a.name).collect::<Vec<_>>(),
        "accountColors": account_colors(&config),
        "passkeySyncFailure": passkey_sync_failure(),
        "accountStates": states.iter().map(|s| json!({"name": s.name, "primary": s.primary, "unlocked": agent_ok && s.unlocked, "excluded": s.excluded, "policy": s.policy, "fingerprint": fingerprint_unlock(&config, Some(&s.name)).is_some(), "follows": credential_source(&config, &s.name)})).collect::<Vec<_>>(),
        "primary": primary}))
}

fn dispatch(
    mut request: Request,
    transfers: &mut attachments::Transfers,
) -> anyhow::Result<Value> {
    transfers.prune();
    if merged_mode(request.account.as_ref())? {
        match &request.operation {
            Operation::Status => {
                return merged_status(request.accounts.as_deref(), transfers);
            }
            Operation::Search { .. }
            | Operation::PasskeyCandidates { .. } => {
                return merged_lookup(
                    &request.operation,
                    request.accounts.as_deref(),
                    transfers,
                );
            }
            // "Lock vault" in the merged view locks every account it covers.
            Operation::Lock => {
                transfers.clear();
                if let Some(scope) =
                    request.accounts.as_deref().filter(|a| !a.is_empty())
                {
                    for name in scope {
                        actions::set_active_account(Some(name.clone()))?;
                        commands::lock(false)?;
                    }
                    actions::set_active_account(None)?;
                } else {
                    actions::set_active_account(None)?;
                    commands::lock(true)?;
                }
                return Ok(json!(true));
            }
            // Likewise "Sync": every unlocked account in scope.
            Operation::Sync => {
                for state in scoped_states(request.accounts.as_deref())?
                    .iter()
                    .filter(|s| s.unlocked && !s.excluded)
                {
                    actions::set_active_account(Some(state.name.clone()))?;
                    commands::sync(false)?;
                }
                actions::set_active_account(None)?;
                set_passkey_sync_failure(None);
                return Ok(json!(true));
            }
            Operation::UploadChunk { token, .. }
            | Operation::UploadFinish { token }
            | Operation::UploadCancel { token } => {
                if let Some(account) = transfers.upload_account(token) {
                    request.account = Some(account);
                }
            }
            operation => {
                if let Some(item) = request_item(operation) {
                    if let Some(owner) = item_owner(item)? {
                        request.account = Some(owner);
                    }
                }
            }
        }
    }
    actions::set_active_account(request.account)?;
    if let Some(account) = actions::current_account().or_else(|| {
        rbw::config::Config::load()
            .ok()
            .map(|c| c.primary_account_name())
    }) {
        rbw::audit::note_account(&account);
    }
    match request.operation {
        Operation::Status => {
            let config = rbw::config::Config::load()?;
            let version = agent_version();
            let stale = stale_agent(version);
            let unlocked = version.is_some_and(rbw::protocol::compatible)
                && actions::unlocked().is_ok();
            if !unlocked {
                transfers.clear();
            }
            let fingerprint = fingerprint_unlock(
                &config,
                actions::current_account().as_deref(),
            )
            .is_some();
            Ok(json!({"unlocked": unlocked,
                "staleAgent": stale,
                "hostVersion": env!("CARGO_PKG_VERSION"),
                "fingerprint": fingerprint,
                "fingerprint_auto_start": fingerprint && config.browser.fingerprint_auto_start,
                "passkeyAssumeVerified": config.browser.passkey_assume_verified,
                "features": config.features,
                "accounts": config.accounts().iter().map(|a| &a.name).collect::<Vec<_>>(),
                "accountColors": account_colors(&config),
                "passkeySyncFailure": passkey_sync_failure(),
                "primary": config.primary_account_name()}))
        }
        Operation::Unlock {
            password,
            fingerprint: true,
        } => {
            ensure!(
                password.is_none(),
                "fingerprint unlock takes no password"
            );
            let config = rbw::config::Config::load()?;
            let desktop = fingerprint_unlock(
                &config,
                actions::current_account().as_deref(),
            )
            .context("fingerprint unlock is not enrolled")?;
            // Scans (up to three tries, 60 seconds) and then reads the
            // enrolled password from Secret Service. The extension cancels
            // by closing the native port, which ends this process and lets
            // fprintd release the reader.
            let password = rbw::desktop::unlock(&desktop)?;
            commands::unlock(Some(password), None)?;
            Ok(json!(true))
        }
        Operation::Unlock { password, .. } => {
            ensure!(
                password.as_ref().is_none_or(|v| v.len() <= 4096),
                "password too long"
            );
            commands::unlock(password, None)?;
            Ok(json!(true))
        }
        Operation::PasskeyDiscard { credential } => {
            passkeys::discard_made(&credential)?;
            Ok(json!(true))
        }
        Operation::Lock => {
            transfers.clear();
            passkeys::keep_made();
            commands::lock(false)?;
            Ok(json!(true))
        }
        Operation::Move { item, to } => transfer::move_item(&item, &to),
        Operation::Sync => {
            commands::sync(false)?;
            set_passkey_sync_failure(None);
            Ok(json!(true))
        }
        Operation::AgentSettings => {
            let config = rbw::config::Config::load()?;
            Ok(
                json!({"lockTimeout": config.agent.lock_timeout, "syncInterval": config.agent.sync_interval, "passwordGen": config.password_gen, "clipboard": config.clipboard, "defaultUriMatch": config.default_uri_match}),
            )
        }
        Operation::CopyText { text } => {
            ensure!(text.len() <= 16384, "clipboard value too long");
            actions::system_clipboard_store(&text)?;
            Ok(json!(true))
        }
        Operation::Generate {
            length,
            passphrase,
            mode,
            uppercase,
            lowercase,
            numbers,
            special,
            min_numbers,
            min_special,
            avoid_ambiguous,
            separator,
            capitalize,
            include_number,
        } => {
            let config = rbw::config::Config::load()?;
            let mut cli = rbw::pwgen::GenFlags {
                length,
                diceware: passphrase,
                uppercase,
                lowercase,
                numbers,
                special,
                min_numbers,
                min_special,
                avoid_ambiguous,
                separator,
                capitalize,
                include_number,
                ..Default::default()
            };
            match mode.as_deref() {
                Some("all") => {
                    cli.uppercase = Some(true);
                    cli.lowercase = Some(true);
                    cli.numbers = Some(true);
                    cli.special = Some(true);
                }
                Some("no_symbols") => cli.no_symbols = true,
                Some("numbers") => cli.only_numbers = true,
                Some("nonconfusables") => cli.nonconfusables = true,
                Some("passphrase") => cli.diceware = true,
                _ => {}
            }
            let generator = rbw::pwgen::resolve(
                &cli,
                &rbw::pwgen::GenFlags::from(&config.password_gen),
            );
            let size = match &generator {
                rbw::pwgen::Generator::Password(o) => o.length,
                rbw::pwgen::Generator::Passphrase(o) => o.words,
            };
            ensure!((1..=128).contains(&size), "invalid generator length");
            Ok(json!(generator.generate()?))
        }
        operation => {
            // New protocol operations must never reach an older agent.
            ensure!(
                agent_version().is_some_and(rbw::protocol::compatible),
                "agent upgrade required"
            );
            // Passive check prevents searching/filling from implicitly unlocking.
            actions::unlocked()?;
            let db = commands::load_db()?;
            match operation {
                Operation::Search {
                    query,
                    url,
                    site_only,
                    kind,
                    folder,
                    collection,
                    view,
                    match_default,
                } => {
                    ensure!(query.len() <= 1024, "query too long");
                    let url = url.as_deref().map(web_url).transpose()?;
                    let default =
                        uri_match_default(match_default.as_deref())?;
                    let query = query.to_lowercase();
                    let mut items = Vec::new();
                    let mut folders = std::collections::BTreeSet::new();
                    // A search used to open an agent socket for every field (and
                    // decrypt URIs twice). Batch only list metadata, keeping the
                    // plaintext local to this request, never in a browser cache
                    // alongside passwords, notes, TOTP seeds or custom fields.
                    let metadata = search_metadata(
                        &db.entries,
                        &db.collections,
                        view.as_deref(),
                        kind.as_deref(),
                        !query.trim().is_empty(),
                    )?;
                    let decrypt = |entry: &rbw::db::Entry, value: &str| {
                        metadata.get(
                            value,
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                        )
                    };
                    let matches =
                        |entry: &rbw::db::Entry,
                         uris: &[rbw::db::Uri],
                         url: &url::Url|
                         -> anyhow::Result<bool> {
                            for uri in uris {
                                let value = decrypt(entry, &uri.uri)?;
                                if commands::skip_insecure_uri(url, &value) {
                                    continue;
                                }
                                if commands::matches_url(
                                    &value,
                                    uri.match_type,
                                    url,
                                    default,
                                ) && uri_intact(entry, uri, &value)
                                {
                                    return Ok(true);
                                }
                            }
                            Ok(false)
                        };
                    for entry in &db.entries {
                        let in_view = match view.as_deref().unwrap_or("vault")
                        {
                            "all" => true,
                            "trash" => entry.deleted,
                            "archive" => entry.archived && !entry.deleted,
                            "favorites" => {
                                entry.favorite
                                    && !entry.deleted
                                    && !entry.archived
                            }
                            _ => !entry.deleted && !entry.archived,
                        };
                        if !in_view {
                            continue;
                        }
                        let folder_name = entry
                            .folder
                            .as_deref()
                            .map(|f| metadata.get(f, None, None))
                            .transpose()?;
                        if let Some(f) = &folder_name {
                            folders.insert(f.clone());
                        }
                        if folder
                            .as_ref()
                            .is_some_and(|f| Some(f) != folder_name.as_ref())
                            || collection.as_ref().is_some_and(|c| {
                                !entry.collection_ids.contains(c)
                            })
                        {
                            continue;
                        }
                        let ty = match &entry.data {
                            rbw::db::EntryData::Login { .. } => "login",
                            rbw::db::EntryData::Card { .. } => "card",
                            rbw::db::EntryData::Identity { .. } => "identity",
                            rbw::db::EntryData::SecureNote => "secure_note",
                            rbw::db::EntryData::SshKey { .. } => "ssh_key",
                            rbw::db::EntryData::BankAccount(_) => {
                                "bank_account"
                            }
                            rbw::db::EntryData::DriversLicense(_) => {
                                "drivers_license"
                            }
                            rbw::db::EntryData::Passport(_) => "passport",
                            rbw::db::EntryData::Unknown { .. } => {
                                "unsupported"
                            }
                        };
                        if kind.as_ref().is_some_and(|k| k != ty && !(k == "passkey" && matches!(&entry.data, rbw::db::EntryData::Login { fido2_credentials, .. } if !fido2_credentials.is_empty()))) { continue; }
                        let name = decrypt(entry, &entry.name)?;
                        let (subtitle, matched, passkeys) = match &entry.data
                        {
                            rbw::db::EntryData::Login {
                                username,
                                uris,
                                fido2_credentials,
                                ..
                            } => (
                                username
                                    .as_deref()
                                    .map(|s| decrypt(entry, s))
                                    .transpose()?,
                                url.as_ref().is_some_and(|u| {
                                    matches(entry, uris, u).unwrap_or(false)
                                }),
                                fido2_credentials.len(),
                            ),
                            rbw::db::EntryData::Card {
                                brand,
                                number,
                                ..
                            } => {
                                let brand = brand
                                    .as_deref()
                                    .map(|s| decrypt(entry, s))
                                    .transpose()?
                                    .unwrap_or_default();
                                let number = number
                                    .as_deref()
                                    .filter(|_| {
                                        !entry.master_password_reprompt()
                                    })
                                    .map(|s| decrypt(entry, s))
                                    .transpose()?
                                    .unwrap_or_default();
                                (
                                    Some(format!(
                                        "{brand}, •{}",
                                        number
                                            .chars()
                                            .rev()
                                            .take(4)
                                            .collect::<String>()
                                            .chars()
                                            .rev()
                                            .collect::<String>()
                                    )),
                                    false,
                                    0,
                                )
                            }
                            rbw::db::EntryData::Identity {
                                first_name,
                                last_name,
                                ..
                            } => (
                                Some(format!(
                                    "{} {}",
                                    first_name
                                        .as_deref()
                                        .map(|s| decrypt(entry, s))
                                        .transpose()?
                                        .unwrap_or_default(),
                                    last_name
                                        .as_deref()
                                        .map(|s| decrypt(entry, s))
                                        .transpose()?
                                        .unwrap_or_default()
                                )),
                                false,
                                0,
                            ),
                            data => (
                                data.document()
                                    .and_then(|(kind, values)| {
                                        kind.subtitle(|name| {
                                            decrypt(entry, values.get(name)?)
                                                .ok()
                                        })
                                    })
                                    .or_else(|| folder_name.clone()),
                                false,
                                0,
                            ),
                        };
                        if (site_only && !matched)
                            || (view.as_deref() == Some("home")
                                && query.is_empty()
                                && !entry.favorite
                                && !matched)
                        {
                            continue;
                        }
                        // Like `rbw search`: every word must match
                        // somewhere (name, user, folder, URIs, notes, custom
                        // fields), as a sub-word and in any order; `u:`,
                        // `uri:` and friends scope a word to one field.
                        let deep = !query.trim().is_empty()
                            && !entry.master_password_reprompt();
                        let get = |value: &String| {
                            metadata
                                .get(
                                    value,
                                    entry.key.as_deref(),
                                    entry.org_id.as_deref(),
                                )
                                .ok()
                        };
                        let (notes, uris, fields) = if deep {
                            (
                                entry.notes.as_ref().and_then(get),
                                match &entry.data {
                                    rbw::db::EntryData::Login {
                                        uris,
                                        ..
                                    } => uris
                                        .iter()
                                        .filter_map(|u| get(&u.uri))
                                        .collect(),
                                    _ => Vec::new(),
                                },
                                searchable_fields(entry)
                                    .filter_map(get)
                                    .collect(),
                            )
                        } else {
                            (None, Vec::new(), Vec::new())
                        };
                        let user = match &entry.data {
                            rbw::db::EntryData::Login { .. } => {
                                subtitle.as_deref()
                            }
                            _ => None,
                        };
                        let found = query.trim().is_empty()
                            || commands::browser_search_match(
                                &query,
                                &name,
                                user,
                                folder_name.as_deref(),
                                notes.as_deref(),
                                &uris,
                                &fields,
                            )
                            || subtitle.as_deref().is_some_and(|s| {
                                query.split_whitespace().all(|term| {
                                    format!("{name} {s}")
                                        .to_lowercase()
                                        .contains(term)
                                })
                            });
                        if !found {
                            continue;
                        }
                        // Like grep's colour: where the words hit, in the
                        // shown name and username and in what is not shown.
                        let (name_ranges, user_ranges, hits) = if query
                            .trim()
                            .is_empty()
                        {
                            (Vec::new(), Vec::new(), Vec::new())
                        } else {
                            use commands::SearchField as F;
                            let mut hits = Vec::new();
                            let mut push =
                                |label: &str, text: &str, field| {
                                    if let Some((text, ranges)) =
                                        hit_snippet(&query, field, text)
                                    {
                                        hits.push(json!({"label": label, "text": text, "ranges": ranges}));
                                    }
                                };
                            if let Some(folder) = folder_name.as_deref() {
                                push("Folder", folder, F::Folder);
                            }
                            for uri in uris.iter().take(20) {
                                push("URI", uri, F::Uri);
                            }
                            if let Some(notes) = notes.as_deref() {
                                push("Notes", notes, F::Notes);
                            }
                            for field in &fields {
                                push("Field", field, F::Field);
                            }
                            hits.truncate(4);
                            (
                                hit_ranges(&query, F::Name, &name),
                                user.map_or_else(Vec::new, |user| {
                                    hit_ranges(&query, F::User, user)
                                }),
                                hits,
                            )
                        };
                        // From the batch: one agent call per URI made a
                        // short query with many hits take seconds.
                        let icon_origin = login_icon_origin(entry, |uri| {
                            decrypt(entry, uri).ok()
                        });
                        // For a passkey made in one of the site's logins:
                        // whether that login skips the master password.
                        let skip_password = site_only
                            && crate::item_settings::entry_on(
                                entry,
                                crate::item_settings::PASSKEY_SKIP_PASSWORD,
                            );
                        items.push(json!({"id": entry.id, "name": name, "nameRanges": name_ranges, "userRanges": user_ranges, "hits": hits, "iconOrigin": icon_origin, "username": subtitle, "matched": matched, "type": ty, "passkeys": passkeys, "favorite": entry.favorite, "folder": folder_name, "archived": entry.archived, "deleted": entry.deleted, "protected": entry.master_password_reprompt(), "skipPassword": skip_password}));
                    }
                    items.sort_by_key(search_order);
                    let total = items.len();
                    items.truncate(200);
                    let collections = db.collections.iter().map(|c| Ok(json!({"id": c.id, "name": metadata.get(&c.name, None, Some(&c.org_id))?}))).collect::<anyhow::Result<Vec<_>>>()?;
                    Ok(
                        json!({"items": items, "limit": 200, "total": total, "folders": folders, "collections": collections}),
                    )
                }
                Operation::Credential {
                    item,
                    url,
                    match_default,
                    manual,
                } => {
                    rbw::audit::note_origin(&url);
                    rbw::audit::note_field("username,password");
                    let url = web_url(&url)?;
                    let default =
                        uri_match_default(match_default.as_deref())?;
                    let entry = entry(&db, &item)?;
                    let name = decrypt(entry, &entry.name)?;
                    rbw::audit::note_item(None, &entry.id, Some(&name));
                    let rbw::db::EntryData::Login {
                        username,
                        password,
                        uris,
                        totp,
                        ..
                    } = &entry.data
                    else {
                        anyhow::bail!("not a login");
                    };
                    let matched = matches(entry, uris, &url, default)?;
                    ensure!(manual || matched, "site mismatch");
                    let custom = entry.fields.iter().map(|f| Ok(json!({"name": f.name.as_deref().map(|v| decrypt(entry, v)).transpose()?, "value": f.value.as_deref().map(|v| decrypt(entry, v)).transpose()?, "type": match f.ty { Some(rbw::api::FieldType::Hidden) => "hidden", Some(rbw::api::FieldType::Boolean) => "boolean", Some(rbw::api::FieldType::Linked) => "linked", _ => "text" }}))).collect::<anyhow::Result<Vec<_>>>()?;
                    Ok(
                        json!({"name": name, "custom": custom, "username": username.as_deref().map(|s| decrypt(entry, s)).transpose()?,
                        "password": password.as_deref().map(|s| decrypt(entry, s)).transpose()?,
                        // Only whether there is one: the extension asks the
                        // native host to copy the current code (`copy`).
                        "hasTotp": totp.is_some(), "matched": matched}),
                    )
                }
                Operation::Totp { item } => {
                    rbw::audit::note_field("totp");
                    let entry = entry(&db, &item)?;
                    let name = decrypt(entry, &entry.name).ok();
                    rbw::audit::note_item(None, &entry.id, name.as_deref());
                    let rbw::db::EntryData::Login {
                        totp: Some(secret), ..
                    } = &entry.data
                    else {
                        anyhow::bail!("authenticator key unavailable");
                    };
                    let secret = decrypt(entry, secret)?;
                    let (code, period, expires_at) =
                        commands::generate_totp_with_expiry(&secret)?;
                    Ok(
                        json!({"code": code, "period": period, "expiresAt": expires_at}),
                    )
                }
                Operation::Copy { item, field } => {
                    rbw::audit::note_field(&field);
                    let entry = entry(&db, &item)?;
                    let name = decrypt(entry, &entry.name).ok();
                    rbw::audit::note_item(None, &entry.id, name.as_deref());
                    let value = if field == "notes" {
                        decrypt(
                            entry,
                            entry
                                .notes
                                .as_deref()
                                .context("notes unavailable")?,
                        )?
                    } else if let Some(index) = field.strip_prefix("history/")
                    {
                        let history = entry
                            .history
                            .get(index.parse::<usize>()?)
                            .context("password history entry unavailable")?;
                        decrypt(entry, &history.password)?
                    } else if let Some(index) = field.strip_prefix("custom/")
                    {
                        let custom = entry
                            .fields
                            .get(index.parse::<usize>()?)
                            .context("field unavailable")?;
                        decrypt(
                            entry,
                            custom
                                .value
                                .as_deref()
                                .context("field unavailable")?,
                        )?
                    } else {
                        ensure!(
                            [
                                "username",
                                "password",
                                "totp",
                                "cardholder_name",
                                "number",
                                "brand",
                                "exp_month",
                                "exp_year",
                                "code",
                                "title",
                                "first_name",
                                "middle_name",
                                "last_name",
                                "address1",
                                "address2",
                                "address3",
                                "city",
                                "state",
                                "postal_code",
                                "country",
                                "phone",
                                "email",
                                "ssn",
                                "license_number",
                                "passport_number",
                                "company",
                                "public_key",
                                "fingerprint",
                                "private_key"
                            ]
                            .contains(&field.as_str())
                                || rbw::document::Kind::ALL
                                    .iter()
                                    .any(|kind| kind.field(&field).is_some()),
                            "unsupported field"
                        );
                        let encrypted = serde_json::to_value(&entry.data)?;
                        let value = encrypted
                            .as_object()
                            .and_then(|v| v.values().next())
                            .and_then(|v| v.get(&field))
                            .and_then(Value::as_str)
                            .context("field unavailable")?;
                        let value = decrypt(entry, value)?;
                        if field == "totp" {
                            commands::generate_totp(&value)?
                        } else {
                            value
                        }
                    };
                    // Use the agent clipboard so its normal clearing policy applies.
                    actions::system_clipboard_store(&value)?;
                    Ok(json!(true))
                }
                Operation::AttachmentDownload { item, attachment } => {
                    attachments::download(&mut { db }, &item, &attachment)
                }
                Operation::AttachmentDelete { item, attachment } => {
                    let entry = entry(&db, &item)?.clone();
                    commands::tui_attachment_delete(
                        &mut { db },
                        &entry,
                        &attachment,
                    )?;
                    Ok(json!(true))
                }
                Operation::UploadBegin { item, name, size } => {
                    transfers.begin(&db, &item, &name, size)
                }
                Operation::UploadChunk {
                    token,
                    offset,
                    data,
                } => transfers.chunk(&token, offset, &data),
                Operation::UploadFinish { token } => {
                    transfers.finish(&mut { db }, &token)
                }
                Operation::UploadCancel { token } => {
                    transfers.cancel(&token);
                    Ok(json!(true))
                }
                Operation::PasskeyCandidates { origin, options } => {
                    passkeys::candidates(&origin, &options)
                }
                Operation::PasskeyGet {
                    password,
                    fingerprint,
                    item,
                    origin,
                    options,
                } => {
                    let password = passkey_password(password, fingerprint)?;
                    passkeys::authenticate_synced(
                        &item,
                        &origin,
                        &options,
                        password.as_deref().map(String::as_str),
                    )
                }
                Operation::PasskeyVerify {
                    item,
                    origin,
                    options,
                    counter,
                } => passkeys::confirm_counter(
                    &item, &origin, &options, counter,
                ),
                Operation::PasskeyCreate {
                    replace_credential,
                    password,
                    fingerprint,
                    progress: _,
                    item,
                    origin,
                    options,
                } => {
                    let password = passkey_password(password, fingerprint)?;
                    passkeys::register(
                        item.as_deref(),
                        replace_credential.as_deref(),
                        &origin,
                        &options,
                        password.as_deref().map(String::as_str),
                    )
                }
                Operation::Detail { item, trashed } => {
                    let entry = if trashed {
                        db.entries
                            .iter()
                            .find(|e| e.id == item && e.deleted)
                            .context("item unavailable")?
                    } else {
                        entry(&db, &item)?
                    };
                    let mut result = detail(entry)?;
                    // An organization's item can change collections within
                    // it; a personal one can move into any organization's.
                    let options = db.collections.iter().filter(|c| entry.org_id.as_ref().is_none_or(|org| org == &c.org_id)).map(|c| Ok(json!({"id": c.id, "name": actions::decrypt(&c.name, None, Some(&c.org_id))?, "org_id": c.org_id, "organization": db.organizations.iter().find(|o| o.id == c.org_id).map_or(c.org_id.as_str(), |o| o.name.as_str())}))).collect::<anyhow::Result<Vec<_>>>()?;
                    result["collection_options"] = json!(options);
                    result["collection_ids"] = json!(entry.collection_ids);
                    result["org_id"] = json!(entry.org_id);
                    // What the item follows (`dev.pschmitt.rbw.follows`), what follows
                    // it, its Keyguard links, and for a login the logins it
                    // could follow.
                    if !trashed {
                        let index = commands::RelationIndex::build(&db);
                        let relations = index.relations(&entry.id);
                        if !relations.is_empty() {
                            result["relations"] = json!(relations);
                        }
                        if matches!(
                            entry.data,
                            rbw::db::EntryData::Login { .. }
                        ) {
                            result["follow_candidates"] = follow_candidates(
                                &db,
                                &index.leader_candidates(&entry.id),
                            );
                        }
                    }
                    result["account"] = json!(actions::current_account()
                        .unwrap_or_else(|| rbw::config::Config::load()
                            .map(|c| c.primary_account_name())
                            .unwrap_or_default()));
                    Ok(result)
                }
                Operation::Collections => {
                    let mut options = db.collections.iter().map(|c| Ok(json!({"id": c.id, "name": actions::decrypt(&c.name, None, Some(&c.org_id))?, "org_id": c.org_id, "organization": db.organizations.iter().find(|o| o.id == c.org_id).map_or(c.org_id.as_str(), |o| o.name.as_str())}))).collect::<anyhow::Result<Vec<Value>>>()?;
                    options.sort_by_key(|c| {
                        (
                            c["organization"]
                                .as_str()
                                .unwrap_or_default()
                                .to_lowercase(),
                            c["name"]
                                .as_str()
                                .unwrap_or_default()
                                .to_lowercase(),
                        )
                    });
                    Ok(json!(options))
                }
                Operation::SetCollections { item, collections } => {
                    let entry = entry(&db, &item)?;
                    // A personal item moves into the organization of the
                    // collections it's given (all of one organization).
                    if entry.org_id.is_none() {
                        let org_id = collections
                            .first()
                            .and_then(|id| {
                                db.collections.iter().find(|c| &c.id == id)
                            })
                            .map(|c| c.org_id.clone())
                            .context("invalid collections")?;
                        ensure!(
                            collections.len() <= 100
                                && collections.iter().all(|id| db
                                    .collections
                                    .iter()
                                    .any(
                                        |c| &c.id == id && c.org_id == org_id
                                    )),
                            "invalid collections"
                        );
                        let entry = entry.clone();
                        let mut db = db;
                        let mut access = db
                            .access_token
                            .clone()
                            .context("not logged in")?;
                        let mut refresh = db
                            .refresh_token
                            .clone()
                            .context("not logged in")?;
                        commands::share_entry(
                            &mut db,
                            &entry,
                            &org_id,
                            &collections,
                            &mut access,
                            &mut refresh,
                        )?;
                        commands::after_server_write(&mut db, None)?;
                        return Ok(json!(true));
                    }
                    ensure!(
                        entry.org_id.is_some()
                            && collections.len() <= 100
                            && collections.iter().all(|id| db
                                .collections
                                .iter()
                                .any(|c| &c.id == id
                                    && Some(&c.org_id)
                                        == entry.org_id.as_ref())),
                        "invalid collections"
                    );
                    let (tokens, ()) = rbw::actions::edit_collections(
                        db.access_token
                            .as_deref()
                            .context("not logged in")?,
                        db.refresh_token
                            .as_deref()
                            .context("not logged in")?,
                        &entry.id,
                        &collections,
                    )?;
                    commands::after_server_write(&mut { db }, tokens)?;
                    Ok(json!(true))
                }
                Operation::Folders { method, id, name } => {
                    let mut db = db;
                    let access = db
                        .access_token
                        .as_deref()
                        .context("not logged in")?;
                    let refresh = db
                        .refresh_token
                        .as_deref()
                        .context("not logged in")?;
                    if method == "list" {
                        let (tokens, folders) =
                            rbw::actions::list_folders(access, refresh)?;
                        let result = folders.iter().map(|(id, name)| Ok(json!({"id": id, "name": actions::decrypt(name, None, None)?}))).collect::<anyhow::Result<Vec<_>>>()?;
                        if let Some(tokens) = tokens {
                            db.access_token = Some(tokens.access_token);
                            if let Some(refresh) = tokens.refresh_token {
                                db.refresh_token = Some(refresh);
                            }
                            commands::save_db(&db)?;
                        }
                        return Ok(json!(result));
                    }
                    let folder_id = id
                        .as_deref()
                        .map(uuid::Uuid::parse_str)
                        .transpose()?;
                    let path = folder_id.map_or_else(
                        || "/folders".to_owned(),
                        |id| format!("/folders/{id}"),
                    );
                    let http = match method.as_str() {
                        "create" if folder_id.is_none() => "POST",
                        "rename" if folder_id.is_some() => "PUT",
                        "delete" if folder_id.is_some() => "DELETE",
                        _ => anyhow::bail!("invalid folder action"),
                    };
                    let body = if http == "DELETE" {
                        None
                    } else {
                        let name = name.context("name required")?;
                        ensure!(
                            !name.trim().is_empty() && name.len() <= 1024,
                            "invalid folder name"
                        );
                        Some(
                            json!({"name": actions::encrypt(&name, None, None)?}),
                        )
                    };
                    let (tokens, _) = rbw::actions::send_request(
                        access,
                        refresh,
                        http,
                        &path,
                        body.as_ref(),
                        None,
                    )?;
                    commands::after_server_write(&mut db, tokens)?;
                    Ok(json!(true))
                }
                Operation::Save {
                    item,
                    revision,
                    cipher: SaveCipher { mut cipher, sent },
                    remove_passkeys,
                    collections,
                } => {
                    ensure!(!cipher.name.trim().is_empty(), "name required");
                    ensure!(
                        item.is_none() || collections.is_empty(),
                        "an existing item changes collections with set_collections"
                    );
                    ensure!(collections.len() <= 100, "invalid collections");
                    let mut db = db;
                    ensure!(
                        remove_passkeys.is_empty()
                            || (item.is_some()
                                && matches!(
                                    &cipher.data,
                                    commands::EditableData::Login { .. }
                                )),
                        "passkeys can only be removed from an existing login"
                    );
                    if let Some(item) = item {
                        let mut entry = entry(&db, &item)?.clone();
                        if cipher.folder.is_none() {
                            entry.folder_id = None;
                        }
                        ensure!(
                            entry.revision_date.is_some()
                                && entry.revision_date == revision,
                            "item changed; reload before saving"
                        );
                        let previous = commands::decrypted_to_editable(
                            &commands::decrypt_cipher(&entry)?,
                        );
                        sent.keep_omitted(&mut cipher, &previous);
                        // The browser never sees or supplies passkey private material.
                        if let commands::EditableData::Login {
                            fido2_credentials,
                            ..
                        } = &mut cipher.data
                        {
                            ensure!(
                                fido2_credentials.is_empty(),
                                "browser supplied passkeys"
                            );
                            if let commands::EditableData::Login {
                                fido2_credentials: stored,
                                ..
                            } = previous.data
                            {
                                ensure!(
                                    remove_passkeys
                                        .iter()
                                        .all(|&index| index < stored.len()),
                                    "passkey changed; reload before saving"
                                );
                                if !remove_passkeys.is_empty() {
                                    rbw::audit::note_field("passkey");
                                }
                                *fido2_credentials = stored
                                    .into_iter()
                                    .enumerate()
                                    .filter_map(|(index, credential)| {
                                        (!remove_passkeys.contains(&index))
                                            .then_some(credential)
                                    })
                                    .collect();
                            } else {
                                ensure!(
                                    remove_passkeys.is_empty(),
                                    "item is not a login"
                                );
                            }
                        } else if matches!(previous.data, commands::EditableData::Login { ref fido2_credentials, .. } if !fido2_credentials.is_empty())
                        {
                            anyhow::bail!(
                                "type change would discard passkeys"
                            );
                        }
                        commands::tui_save_edit(&mut db, &entry, &cipher)?;
                    } else {
                        ensure!(
                            !matches!(&cipher.data, commands::EditableData::Login { fido2_credentials, .. } if !fido2_credentials.is_empty()),
                            "browser supplied passkeys"
                        );
                        commands::tui_save_add_in(
                            &mut db,
                            &cipher,
                            &collections,
                        )?;
                    }
                    Ok(json!(true))
                }
                Operation::Mutate { item, mutation } => {
                    let mut db = db;
                    let entry = db
                        .entries
                        .iter()
                        .find(|e| e.id == item)
                        .context("missing item")?
                        .clone();
                    if entry.master_password_reprompt() {
                        commands::decrypt_cipher(&entry)?;
                    }
                    match mutation.as_str() {
                        "delete" => {
                            ensure!(!entry.deleted, "already deleted");
                            commands::tui_delete(&mut db, &entry)?;
                        }
                        "archive" => {
                            commands::tui_toggle_archived(&mut db, &entry)?;
                        }
                        "restore" => {
                            ensure!(entry.deleted, "not deleted");
                            let (tokens, ()) = rbw::actions::restore(
                                db.access_token
                                    .as_deref()
                                    .context("not logged in")?,
                                db.refresh_token
                                    .as_deref()
                                    .context("not logged in")?,
                                &entry.id,
                            )?;
                            commands::after_server_write(&mut db, tokens)?;
                        }
                        // Only from the trash, like the Bitwarden clients.
                        "purge" => {
                            ensure!(entry.deleted, "not in the trash");
                            let (tokens, ()) =
                                rbw::actions::delete_permanently(
                                    db.access_token
                                        .as_deref()
                                        .context("not logged in")?,
                                    db.refresh_token
                                        .as_deref()
                                        .context("not logged in")?,
                                    &entry.id,
                                )?;
                            commands::after_server_write(&mut db, tokens)?;
                        }
                        "favorite" => {
                            let mut changed = entry.clone();
                            changed.favorite = !entry.favorite;
                            let (tokens, ()) = rbw::actions::edit(
                                db.access_token
                                    .as_deref()
                                    .context("not logged in")?,
                                db.refresh_token
                                    .as_deref()
                                    .context("not logged in")?,
                                &changed.id,
                                changed.org_id.as_deref(),
                                changed.key.as_deref(),
                                &changed.name,
                                &changed.data,
                                &changed.fields,
                                changed.notes.as_deref(),
                                changed.folder_id.as_deref(),
                                &changed.history,
                                &changed.cipher_write_meta(),
                            )?;
                            commands::after_server_write(&mut db, tokens)?;
                        }
                        _ => anyhow::bail!("unknown mutation"),
                    }
                    Ok(json!(true))
                }
                Operation::Follow { item, leader } => {
                    let mut db = db;
                    let follower = entry(&db, &item)?.clone();
                    let leader = leader
                        .as_deref()
                        .filter(|id| !id.is_empty())
                        .map(|id| entry(&db, id).cloned())
                        .transpose()?;
                    commands::set_follows(
                        &mut db,
                        &follower,
                        leader.as_ref(),
                        false,
                    )?;
                    Ok(json!(true))
                }
                Operation::SyncFollows { .. } => {
                    let mut db = db;
                    let fixed = commands::sync_followers(&mut db)?;
                    Ok(json!({ "updated": fixed.len() }))
                }
                Operation::Send { method, data } => {
                    sends::dispatch(&mut { db }, transfers, &method, &data)
                }
                Operation::Export {
                    format,
                    password,
                    attachments,
                } => transfer::export(
                    &format,
                    password.as_deref(),
                    attachments,
                ),
                Operation::Import {
                    token,
                    password,
                    overwrite,
                } => transfer::import(
                    transfers,
                    &token,
                    password.as_deref(),
                    overwrite,
                ),
                Operation::Audit => {
                    // The same password under several names; `items` carry
                    // what the popup needs to open each one. The plain name
                    // lists stay for older extensions.
                    let mut passwords = std::collections::HashMap::<
                        String,
                        Vec<serde_json::Value>,
                    >::new();
                    let mut without_totp = Vec::new();
                    let mut weak = Vec::new();
                    let mut insecure = Vec::new();
                    let mut logins = 0;
                    let audited = audit_entries(&db);
                    // One agent request per name, URI and password otherwise.
                    let _prefetched = commands::prefetch_cipher_decrypts(
                        audited.iter().copied(),
                    );
                    for entry in audited {
                        if let rbw::db::EntryData::Login {
                            username,
                            password: Some(pw),
                            totp,
                            uris,
                            ..
                        } = &entry.data
                        {
                            let item = audit_item(entry, username.as_ref())?;
                            logins += 1;
                            if totp.is_none() {
                                without_totp.push(item.clone());
                            }
                            let password = decrypt(entry, pw)?;
                            let bits = crate::audit::estimate_bits(&password);
                            if !password.is_empty()
                                && bits < crate::audit::WEAK_BITS
                            {
                                weak.push((
                                    bits,
                                    with_detail(
                                        &item,
                                        "Strength",
                                        &format!("about {bits} bits"),
                                    ),
                                ));
                            }
                            if let Some(origin) = uris
                                .iter()
                                .filter_map(|uri| {
                                    decrypt(entry, &uri.uri).ok()
                                })
                                .find(|uri| {
                                    crate::audit::is_insecure_uri(uri)
                                })
                                .and_then(|uri| url::Url::parse(&uri).ok())
                                .map(|uri| uri.origin().ascii_serialization())
                            {
                                insecure.push(with_detail(
                                    &item, "Site", &origin,
                                ));
                            }
                            passwords.entry(password).or_default().push(item);
                        }
                    }
                    let by_name =
                        |a: &serde_json::Value, b: &serde_json::Value| {
                            a["name"].as_str().map(str::to_lowercase).cmp(
                                &b["name"].as_str().map(str::to_lowercase),
                            )
                        };
                    // Entries following one another's password share it
                    // on purpose: a group is only reuse if it spans more
                    // than one such family.
                    let index = commands::RelationIndex::build(&db);
                    let roots = index.follow_roots();
                    let root = |item: &serde_json::Value| {
                        let id = item["id"].as_str().unwrap_or_default();
                        roots.get(id).map_or(id, String::as_str).to_string()
                    };
                    let mut reused = passwords
                        .values()
                        .filter(|v| {
                            v.iter()
                                .map(&root)
                                .collect::<std::collections::HashSet<_>>()
                                .len()
                                > 1
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    // Followers whose password differs from their leader's.
                    let mut drifted = Vec::new();
                    for relation in index.follow_relations() {
                        let Some(item) =
                            db.entries
                                .iter()
                                .find(|e| e.id == relation.follower.id)
                                .and_then(|entry| match &entry.data {
                                    rbw::db::EntryData::Login {
                                        username,
                                        ..
                                    } => audit_item(entry, username.as_ref())
                                        .ok(),
                                    _ => None,
                                })
                        else {
                            continue;
                        };
                        match (relation.status, &relation.leader) {
                            (
                                commands::FollowStatus::Drifted,
                                Some(leader),
                            ) => {
                                drifted.push(with_detail(
                                    &item,
                                    "Follows",
                                    &leader.name,
                                ));
                            }
                            (commands::FollowStatus::MissingLeader, _) => {
                                drifted.push(with_detail(
                                    &item,
                                    "Follows",
                                    "a missing entry",
                                ));
                            }
                            (
                                commands::FollowStatus::Refused,
                                Some(leader),
                            ) => {
                                drifted.push(with_detail(
                                    &item,
                                    "Shared more widely than",
                                    &leader.name,
                                ));
                            }
                            (commands::FollowStatus::Loop, _) => {
                                drifted.push(with_detail(
                                    &item,
                                    "Follows",
                                    "itself, through other entries",
                                ));
                            }
                            _ => {}
                        }
                    }
                    drifted.sort_by(by_name);
                    for group in &mut reused {
                        group.sort_by(by_name);
                    }
                    reused.sort_by(|a, b| {
                        b.len()
                            .cmp(&a.len())
                            .then_with(|| by_name(&a[0], &b[0]))
                    });
                    let mut short = passwords
                        .iter()
                        .filter(|(pw, _)| pw.chars().count() < 12)
                        .flat_map(|(_, items)| items.clone())
                        .collect::<Vec<_>>();
                    short.sort_by(by_name);
                    without_totp.sort_by(by_name);
                    weak.sort_by(|(a, x), (b, y)| {
                        a.cmp(b).then_with(|| by_name(x, y))
                    });
                    let weak = weak
                        .into_iter()
                        .map(|(_, item)| item)
                        .collect::<Vec<_>>();
                    insecure.sort_by(by_name);
                    let names = |items: &[serde_json::Value]| {
                        items
                            .iter()
                            .map(|item| item["name"].clone())
                            .collect::<Vec<_>>()
                    };
                    Ok(fit_audit(json!({
                        "logins": logins,
                        "counts": {
                            "reused": reused.len(),
                            "reused_logins": reused.iter().map(Vec::len).sum::<usize>(),
                            "short": short.len(),
                            "weak": weak.len(),
                            "insecure": insecure.len(),
                            "drifted": drifted.len(),
                        },
                        "reused_sizes": reused.iter().map(Vec::len).collect::<Vec<_>>(),
                        "reused_items": reused,
                        "short_items": short,
                        "without_totp_items": without_totp,
                        "weak_items": weak,
                        "insecure_items": insecure,
                        "drifted_items": drifted,
                        "reused": reused.iter().map(|g| names(g)).collect::<Vec<_>>(),
                        "short": names(&short),
                        "without_totp": without_totp.len(),
                    })))
                }
                Operation::AuditExposed => audit_exposed(&db),
                _ => unreachable!(),
            }
        }
    }
}

// The logins an item could follow. Those that share a name and username also
// carry their site, so the popup can tell them apart.
fn follow_candidates(
    db: &rbw::db::Db,
    candidates: &[commands::EntryRef],
) -> Value {
    let mut seen = std::collections::HashMap::new();
    for candidate in candidates {
        *seen
            .entry((&candidate.name, &candidate.user))
            .or_insert(0_usize) += 1;
    }
    candidates
        .iter()
        .map(|candidate| {
            let mut value = json!(candidate);
            if seen[&(&candidate.name, &candidate.user)] > 1 {
                let site = db
                    .entries
                    .iter()
                    .find(|entry| entry.id == candidate.id)
                    .and_then(|entry| {
                        login_icon_origin(entry, |uri| {
                            decrypt(entry, uri).ok()
                        })
                    });
                if let Some(site) = site {
                    value["site"] = json!(site
                        .split_once("://")
                        .map_or(site.as_str(), |(_, host)| host));
                }
            }
            value
        })
        .collect()
}

// The logins a health check covers: live ones that don't ask for the master
// password first.
fn audit_entries(db: &rbw::db::Db) -> Vec<&rbw::db::Entry> {
    db.entries
        .iter()
        .filter(|e| {
            !e.deleted && !e.archived && !e.master_password_reprompt()
        })
        .collect()
}

// The fields of a search result, so the popup draws the same card.
fn audit_item(
    entry: &rbw::db::Entry,
    username: Option<&String>,
) -> anyhow::Result<Value> {
    Ok(json!({
        "id": entry.id,
        "type": "login",
        "favorite": entry.favorite,
        "iconOrigin": login_icon_origin(entry, |uri| decrypt(entry, uri).ok()),
        "name": decrypt(entry, &entry.name)?,
        "username": username
            .map(|u| decrypt(entry, u))
            .transpose()?,
    }))
}

// A card with one more line under it (the card's `hits`).
fn with_detail(item: &Value, label: &str, text: &str) -> Value {
    let mut item = item.clone();
    item["hits"] = json!([{"label": label, "text": text, "ranges": []}]);
    item
}

// Looks the vault's passwords up at Have I Been Pwned (k-anonymity: only
// the first five hex characters of each SHA-1 go out). Only runs on the
// user's explicit request. Unreachable or refusing service: the passwords
// that could not be checked are counted, the call itself does not fail.
fn audit_exposed(db: &rbw::db::Db) -> anyhow::Result<Value> {
    let audited = audit_entries(db);
    let _prefetched =
        commands::prefetch_cipher_decrypts(audited.iter().copied());
    let mut logins = Vec::new();
    for entry in audited {
        if let rbw::db::EntryData::Login {
            username,
            password: Some(pw),
            ..
        } = &entry.data
        {
            let password = decrypt(entry, pw)?;
            if !password.is_empty() {
                logins
                    .push((audit_item(entry, username.as_ref())?, password));
            }
        }
    }
    let passwords: Vec<&str> = logins
        .iter()
        .map(|(_, password)| password.as_str())
        .collect();
    let client = crate::audit::hibp_client()?;
    let report = crate::audit::check_exposed(
        &passwords,
        crate::audit::RangeCache::global(),
        |prefix| crate::audit::hibp_range(&client, prefix),
    );
    let mut exposed = Vec::new();
    let mut unchecked = 0;
    for ((item, _), count) in logins.iter().zip(&report.counts) {
        match count {
            None => unchecked += 1,
            Some(0) => {}
            Some(count) => exposed.push((
                *count,
                with_detail(item, "Breaches", &format!("seen {count} times")),
            )),
        }
    }
    exposed.sort_by(|(a, x), (b, y)| {
        b.cmp(a).then_with(|| {
            x["name"]
                .as_str()
                .map(str::to_lowercase)
                .cmp(&y["name"].as_str().map(str::to_lowercase))
        })
    });
    Ok(fit_audit(json!({
        "checked": logins.len() - unchecked,
        "unchecked": unchecked,
        "exposed": exposed.len(),
        "exposed_items": exposed.into_iter().map(|(_, item)| item).collect::<Vec<_>>(),
    })))
}

fn web_url(value: &str) -> anyhow::Result<url::Url> {
    let url = url::Url::parse(value)?;
    ensure!(
        matches!(url.scheme(), "https" | "http") && url.host_str().is_some(),
        "unsupported URL"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL credentials unsupported"
    );
    Ok(url)
}

fn entry<'a>(
    db: &'a rbw::db::Db,
    id: &str,
) -> anyhow::Result<&'a rbw::db::Entry> {
    let entry = db
        .entries
        .iter()
        .find(|e| e.id == id && !e.deleted)
        .context("item unavailable")?;
    Ok(entry)
}

// Per-search metadata batch; all values are dropped before the next request.
struct SearchMetadata {
    indices: std::collections::HashMap<
        (String, Option<String>, Option<String>),
        usize,
    >,
    results: Vec<rbw::protocol::DecryptResult>,
}
impl SearchMetadata {
    fn get(
        &self,
        value: &str,
        key: Option<&str>,
        org: Option<&str>,
    ) -> anyhow::Result<String> {
        let index = self
            .indices
            .get(&(
                value.to_owned(),
                key.map(str::to_owned),
                org.map(str::to_owned),
            ))
            .context("missing search metadata")?;
        match &self.results[*index] {
            rbw::protocol::DecryptResult::Success { plaintext } => {
                Ok(plaintext.clone())
            }
            rbw::protocol::DecryptResult::Failure { .. } => {
                anyhow::bail!("failed to decrypt search metadata")
            }
        }
    }
}
fn search_metadata(
    entries: &[rbw::db::Entry],
    collections: &[rbw::db::Collection],
    view: Option<&str>,
    kind: Option<&str>,
    deep: bool,
) -> anyhow::Result<SearchMetadata> {
    let mut indices = std::collections::HashMap::new();
    let mut requests = Vec::new();
    let mut push = |value: &str, key: Option<&str>, org: Option<&str>| {
        let tuple = (
            value.to_owned(),
            key.map(str::to_owned),
            org.map(str::to_owned),
        );
        if let std::collections::hash_map::Entry::Vacant(slot) =
            indices.entry(tuple)
        {
            slot.insert(requests.len());
            requests.push(rbw::protocol::DecryptRequest {
                cipherstring: value.to_owned(),
                entry_key: key.map(str::to_owned),
                org_id: org.map(str::to_owned),
            });
        }
    };
    // The collection filter's names ride along: one agent call each was a
    // tenth of a search.
    for collection in collections {
        push(&collection.name, None, Some(&collection.org_id));
    }
    for entry in entries {
        let in_view = match view.unwrap_or("vault") {
            "all" => true,
            "trash" => entry.deleted,
            "archive" => entry.archived && !entry.deleted,
            "favorites" => {
                entry.favorite && !entry.deleted && !entry.archived
            }
            _ => !entry.deleted && !entry.archived,
        };
        if !in_view {
            continue;
        }
        if let Some(folder) = &entry.folder {
            push(folder, None, None);
        }
        let ty = match &entry.data {
            rbw::db::EntryData::Login { .. } => "login",
            rbw::db::EntryData::Card { .. } => "card",
            rbw::db::EntryData::Identity { .. } => "identity",
            rbw::db::EntryData::SecureNote => "secure_note",
            rbw::db::EntryData::SshKey { .. } => "ssh_key",
            rbw::db::EntryData::BankAccount(_) => "bank_account",
            rbw::db::EntryData::DriversLicense(_) => "drivers_license",
            rbw::db::EntryData::Passport(_) => "passport",
            rbw::db::EntryData::Unknown { .. } => "unsupported",
        };
        if kind.is_some_and(|k| k != ty && !(k == "passkey" && matches!(&entry.data, rbw::db::EntryData::Login { fido2_credentials, .. } if !fido2_credentials.is_empty()))) { continue; }
        let key = entry.key.as_deref();
        let org = entry.org_id.as_deref();
        push(&entry.name, key, org);
        if let Some(folder) = &entry.folder {
            push(folder, None, None);
        }
        // Words of a query also match notes and plain custom fields, as in
        // `rbw search`; not for items that ask for the master password.
        if deep && !entry.master_password_reprompt() {
            if let Some(notes) = &entry.notes {
                push(notes, key, org);
            }
            for field in searchable_fields(entry) {
                push(field, key, org);
            }
        }
        match &entry.data {
            rbw::db::EntryData::Login { username, uris, .. } => {
                if let Some(value) = username {
                    push(value, key, org);
                }
                for uri in uris {
                    push(&uri.uri, key, org);
                }
            }
            rbw::db::EntryData::Card { brand, number, .. } => {
                if let Some(value) = brand {
                    push(value, key, org);
                }
                if !entry.master_password_reprompt() {
                    if let Some(value) = number {
                        push(value, key, org);
                    }
                }
            }
            rbw::db::EntryData::Identity {
                first_name,
                last_name,
                ..
            } => {
                for value in [first_name, last_name].into_iter().flatten() {
                    push(value, key, org);
                }
            }
            data => {
                if let Some((kind, values)) = data.document() {
                    for value in kind
                        .subtitle_fields()
                        .iter()
                        .filter_map(|name| values.get(name))
                    {
                        push(value, key, org);
                    }
                }
            }
        }
    }
    let count = requests.len();
    let results = if requests.is_empty() {
        Vec::new()
    } else {
        actions::decrypt_batch(requests)?
    };
    ensure!(results.len() == count, "incomplete search metadata batch");
    Ok(SearchMetadata { indices, results })
}

// Where the words of a query hit one piece of text, as sorted, merged
// UTF-16 ranges (what the extension's JavaScript indexes by).
fn hit_ranges(
    query: &str,
    field: commands::SearchField,
    text: &str,
) -> Vec<[usize; 2]> {
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in commands::highlight_ranges(query, field, text) {
        if end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            continue;
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
        .into_iter()
        .map(|(start, end)| {
            let at = |i: usize| text[..i].encode_utf16().count();
            [at(start), at(end)]
        })
        .collect()
}

// A one-line excerpt of `text` around its first hit, with that line's hits.
fn hit_snippet(
    query: &str,
    field: commands::SearchField,
    text: &str,
) -> Option<(String, Vec<[usize; 2]>)> {
    const CONTEXT: usize = 40;
    let first = commands::highlight_ranges(query, field, text)
        .into_iter()
        .find(|&(start, end)| {
            end <= text.len()
                && text.is_char_boundary(start)
                && text.is_char_boundary(end)
        })?;
    let line_start = text[..first.0].rfind('\n').map_or(0, |i| i + 1);
    let line_end = text[first.1..]
        .find('\n')
        .map_or(text.len(), |i| first.1 + i);
    let before: Vec<usize> = text[line_start..first.0]
        .char_indices()
        .map(|(i, _)| line_start + i)
        .collect();
    let (start, cut_left) = if before.len() > CONTEXT {
        (before[before.len() - CONTEXT], true)
    } else {
        (line_start, false)
    };
    let after: Vec<usize> = text[first.1..line_end]
        .char_indices()
        .map(|(i, _)| first.1 + i)
        .collect();
    let (end, cut_right) = if after.len() > CONTEXT {
        (after[CONTEXT], true)
    } else {
        (line_end, false)
    };
    let excerpt = &text[start..end];
    let ranges = hit_ranges(query, field, excerpt);
    let prefix = if cut_left { "\u{2026}" } else { "" };
    let shift = prefix.encode_utf16().count();
    Some((
        format!(
            "{prefix}{excerpt}{}",
            if cut_right { "\u{2026}" } else { "" }
        ),
        ranges
            .into_iter()
            .map(|[a, b]| [a + shift, b + shift])
            .collect(),
    ))
}

// Custom fields `rbw search` looks into: everything but hidden ones.
fn searchable_fields(
    entry: &rbw::db::Entry,
) -> impl Iterator<Item = &String> {
    entry
        .fields
        .iter()
        .filter(|f| f.ty != Some(rbw::api::FieldType::Hidden))
        .filter_map(|f| f.value.as_ref())
}

fn decrypt(entry: &rbw::db::Entry, value: &str) -> anyhow::Result<String> {
    actions::decrypt(value, entry.key.as_deref(), entry.org_id.as_deref())
}

fn uri_intact(
    entry: &rbw::db::Entry,
    stored: &rbw::db::Uri,
    uri: &str,
) -> bool {
    rbw::uri_match::is_intact(entry.key.is_some(), stored, uri, |value| {
        decrypt(entry, value)
    })
}

// The site a login's favicon comes from: its first https (or localhost) URI.
fn login_icon_origin(
    entry: &rbw::db::Entry,
    decrypt: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let rbw::db::EntryData::Login { uris, .. } = &entry.data else {
        return None;
    };
    uris.iter()
        .filter_map(|uri| decrypt(&uri.uri))
        .filter_map(|uri| rbw::uri_match::web_url(&uri))
        .find(|uri| {
            uri.scheme() == "https"
                || (uri.scheme() == "http"
                    && uri.host_str() == Some("localhost"))
        })
        .map(|uri| uri.origin().ascii_serialization())
}

// The extension's override, else rbw's configured `defaultUriMatch`, read per
// request so config changes apply without restarting the browser.
fn uri_match_default(
    value: Option<&str>,
) -> anyhow::Result<rbw::config::UriMatchDefault> {
    if let Some(value) = value {
        return commands::parse_uri_match_default(value);
    }
    Ok(rbw::config::Config::load()
        .map(|config| config.default_uri_match)
        .unwrap_or_default())
}

fn matches(
    entry: &rbw::db::Entry,
    uris: &[rbw::db::Uri],
    url: &url::Url,
    default: rbw::config::UriMatchDefault,
) -> anyhow::Result<bool> {
    // Never transfer credentials from an HTTPS entry to an HTTP page, even
    // when the configured URI matching rule would otherwise permit it.
    for uri in uris {
        let value = decrypt(entry, &uri.uri)?;
        if commands::skip_insecure_uri(url, &value) {
            continue;
        }
        if commands::matches_url(&value, uri.match_type, url, default)
            && uri_intact(entry, uri, &value)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn detail(entry: &rbw::db::Entry) -> anyhow::Result<Value> {
    let decrypted = commands::decrypt_cipher(entry)?;
    let mut editable = commands::decrypted_to_editable(&decrypted);
    let mut passkeys = Vec::new();
    if let commands::EditableData::Login {
        fido2_credentials, ..
    } = &mut editable.data
    {
        for (index, c) in fido2_credentials.iter().enumerate() {
            passkeys.push(json!({"index": index, "credential_id": c.credential_id, "rp": c.rp_id, "user": c.user_name, "created": c.creation_date}));
        }
        fido2_credentials.clear();
    }
    // What the custom fields carry (tags, certificate, GPG key, ...), and
    // which fields carry it, so the popup shows the data instead of them.
    // PRF secrets never leave rbw: the popup only learns there are some.
    let item_data = crate::item_settings::item_data(
        &decrypted.fields,
        &decrypted.data,
        &crate::item_settings::features(),
    );
    let mut item_data_json = json!(item_data);
    if let Some(object) = item_data_json.as_object_mut() {
        if let Some(prf) = object.remove("passkey_prf") {
            object.insert(
                "passkey_prf".to_string(),
                json!(prf.as_array().map_or(0, Vec::len)),
            );
        }
    }
    // TOTP seeds are only sent when explicitly editing an item, never search.
    Ok(
        json!({"cipher": editable, "revision": entry.revision_date, "passkeys": passkeys, "favorite": entry.favorite, "protected": entry.master_password_reprompt(), "archived": entry.archived, "attachments": decrypted.attachments, "history": decrypted.history, "item_data": item_data_json}),
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    fn parse_save(value: serde_json::Value) -> super::SaveCipher {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn save_in_collections_carries_the_new_items_collections() {
        let request: super::Request =
            serde_json::from_value(serde_json::json!({
                "id": 1, "action": "save_in_collections", "item": null,
                "revision": null, "collections": ["c1", "c2"],
                "cipher": {"name": "n", "data": {"type": "login"}}
            }))
            .unwrap();
        let super::Operation::Save { collections, .. } = request.operation
        else {
            panic!("not a save");
        };
        assert_eq!(collections, ["c1", "c2"]);
        // A plain save (an older popup) has none: the personal vault.
        let request: super::Request =
            serde_json::from_value(serde_json::json!({
                "id": 2, "action": "save", "item": null, "revision": null,
                "cipher": {"name": "n", "data": {"type": "login"}}
            }))
            .unwrap();
        let super::Operation::Save { collections, .. } = request.operation
        else {
            panic!("not a save");
        };
        assert_eq!(collections, Vec::<String>::new());
        let request: super::Request = serde_json::from_value(
            serde_json::json!({"id": 3, "action": "collections"}),
        )
        .unwrap();
        assert!(matches!(request.operation, super::Operation::Collections));
    }

    #[test]
    fn save_keeps_stored_values_for_omitted_keys() {
        let previous = parse_save(serde_json::json!({
            "name": "id", "reprompt": true,
            "data": {"type": "identity", "company": "Acme"},
            "fields": [{"name": "f", "type": "linked", "linked": "company"}]
        }))
        .cipher;
        // An older popup: none of the newer keys.
        let mut old = parse_save(serde_json::json!({
            "name": "id",
            "data": {"type": "identity"},
            "fields": [{"name": "f", "type": "linked"}]
        }));
        old.sent.keep_omitted(&mut old.cipher, &previous);
        assert!(old.cipher.reprompt);
        assert!(matches!(&old.cipher.data,
            super::commands::EditableData::Identity { company, .. }
                if company.as_deref() == Some("Acme")));
        assert_eq!(old.cipher.fields[0].linked.as_deref(), Some("company"));

        // A current popup that explicitly clears them is obeyed.
        let mut new = parse_save(serde_json::json!({
            "name": "id", "reprompt": false,
            "data": {"type": "identity", "company": null},
            "fields": [{"name": "f", "type": "linked", "linked": null}]
        }));
        new.sent.keep_omitted(&mut new.cipher, &previous);
        assert!(!new.cipher.reprompt);
        assert!(matches!(
            &new.cipher.data,
            super::commands::EditableData::Identity { company: None, .. }
        ));
        assert_eq!(new.cipher.fields[0].linked, None);
    }

    #[test]
    fn sync_follows_takes_the_shown_item_and_tolerates_none() {
        let parse = |value| {
            serde_json::from_value::<super::Request>(value)
                .unwrap()
                .operation
        };
        let new = parse(serde_json::json!({
            "id": 1, "action": "sync_follows", "account": "work", "item": "i1"
        }));
        assert_eq!(super::request_item(&new), Some("i1"));
        for old in [
            serde_json::json!({"id": 1, "action": "sync_follows"}),
            serde_json::json!({"id": 1, "action": "sync_follows", "item": null}),
        ] {
            assert_eq!(super::request_item(&parse(old)), None);
        }
    }

    #[test]
    fn an_oversized_response_becomes_an_error_for_its_request() {
        let mut output = Vec::new();
        super::write_response(
            &mut output,
            &serde_json::json!({"id": 7, "result": "x".repeat(super::MAX_MESSAGE)}),
        )
        .unwrap();
        let (header, body) = output.split_at(4);
        assert_eq!(
            usize::try_from(u32::from_ne_bytes(header.try_into().unwrap()))
                .unwrap(),
            body.len()
        );
        let answer: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(answer["id"], 7);
        assert!(answer["error"].is_string());
        assert!(answer.get("result").is_none());
    }

    #[test]
    fn a_large_health_check_is_shortened_but_keeps_its_counts() {
        let item = |n: usize| serde_json::json!({"id": format!("{n:036}"), "name": format!("Login number {n}")});
        let items = (0..9000).map(item).collect::<Vec<_>>();
        let report = serde_json::json!({
            "counts": {"weak": 9000, "reused": 2},
            "reused_items": [items.clone(), items[..2].to_vec()],
            "weak_items": items,
            "short": ["a name"],
        });
        let small =
            serde_json::json!({"weak_items": [item(1)], "short": ["n"]});
        assert_eq!(super::fit_audit(small.clone()), small);
        let fitted = super::fit_audit(report);
        assert!(
            serde_json::to_vec(&fitted).unwrap().len() < super::MAX_MESSAGE
        );
        assert_eq!(fitted["counts"]["weak"], 9000);
        assert!(fitted["weak_items"].as_array().unwrap().len() >= 100);
        assert!(fitted["reused_items"][0].as_array().unwrap().len() >= 100);
    }

    #[test]
    fn archived_and_trashed_results_come_after_live_ones() {
        let mut items = [
            serde_json::json!({"name": "a", "archived": true, "matched": true}),
            serde_json::json!({"name": "b", "deleted": true, "favorite": true}),
            serde_json::json!({"name": "D"}),
            serde_json::json!({"name": "c"}),
            serde_json::json!({"name": "e", "favorite": true}),
        ];
        items.sort_by_key(super::search_order);
        let names = items
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect::<String>();
        assert_eq!(names, "ecDab");
    }

    #[test]
    fn browser_audit_operations_are_fixed_labels() {
        use super::Operation;

        assert_eq!(Operation::Lock.audit_operation(), "browser.lock");
        assert_eq!(
            Operation::Credential {
                item: "private item name".to_owned(),
                url: "https://private.invalid".to_owned(),
                match_default: None,
                manual: false,
            }
            .audit_operation(),
            "browser.credential"
        );
    }

    #[test]
    fn hit_ranges_are_utf16_merged_and_scoped() {
        use super::{commands::SearchField as F, hit_ranges};
        // "é" is one UTF-16 unit but two bytes; the hits stay aligned.
        assert_eq!(hit_ranges("de", F::Name, "é demo"), vec![[2, 4]]);
        assert_eq!(hit_ranges("de em", F::Name, "demo"), vec![[0, 3]]);
        assert_eq!(
            hit_ranges("u:demo", F::Name, "demo"),
            Vec::<[usize; 2]>::new()
        );
        assert_eq!(hit_ranges("u:demo", F::User, "demo"), vec![[0, 4]]);
    }

    #[test]
    fn hit_snippet_cuts_long_lines_around_the_first_hit() {
        use super::{commands::SearchField as F, hit_snippet};
        let text =
            format!("first\n{}needle{}", "a".repeat(80), "b".repeat(80));
        let (excerpt, ranges) =
            hit_snippet("needle", F::Notes, &text).unwrap();
        assert!(excerpt.starts_with('\u{2026}'));
        assert!(excerpt.ends_with('\u{2026}'));
        let [start, end] = ranges[0];
        let chars: Vec<char> = excerpt.chars().collect();
        assert_eq!(chars[start..end].iter().collect::<String>(), "needle");
        assert!(hit_snippet("zzz", F::Notes, &text).is_none());
    }

    use super::{fingerprint_unlock, store_package_name, Operation, Request};

    #[test]
    fn unlock_requests_default_to_password() {
        let request: Request = serde_json::from_str(
            r#"{"id":1,"action":"unlock","password":"pw"}"#,
        )
        .unwrap();
        assert!(matches!(
            request.operation,
            Operation::Unlock {
                fingerprint: false,
                ..
            }
        ));
        let request: Request = serde_json::from_str(
            r#"{"id":2,"action":"unlock","password":null,"fingerprint":true}"#,
        )
        .unwrap();
        assert!(matches!(
            request.operation,
            Operation::Unlock {
                password: None,
                fingerprint: true
            }
        ));
    }

    #[test]
    fn fingerprint_unlock_needs_a_fingerprint_enrollment() {
        let config: rbw::config::Config = serde_json::from_str(
            r#"{"accounts":[
                {"name":"plain"},
                {"name":"keyring","unlock":{"secretService":{"id":"k"}}},
                {"name":"finger","unlock":{"secretService":{"id":"f","fingerprint":true}}}
            ],"browser":{"fingerprintAutoStart":true}}"#,
        )
        .unwrap();
        assert!(config.browser.fingerprint_auto_start);
        assert!(fingerprint_unlock(&config, Some("plain")).is_none());
        assert!(fingerprint_unlock(&config, Some("keyring")).is_none());
        assert_eq!(
            fingerprint_unlock(&config, Some("finger")).map(|d| d.id),
            Some("f".to_string())
        );
        assert!(fingerprint_unlock(&config, Some("missing")).is_none());
    }

    #[test]
    fn store_package_names() {
        fn name(s: &str) -> Option<&str> {
            store_package_name(std::ffi::OsStr::new(s))
        }
        assert_eq!(name("0abc-firefox-149.0.1"), Some("firefox"));
        assert_eq!(
            name("0abc-firefox-unwrapped-149.0"),
            Some("firefox-unwrapped")
        );
        assert_eq!(name("0abc-chromium-155.0.8059.79"), Some("chromium"));
        assert_eq!(name("0abc-firefox"), Some("firefox"));
        assert_eq!(name("0abc-"), None);
        assert_eq!(name("nohash"), None);
    }
}
