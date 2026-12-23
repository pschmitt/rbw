use std::{io::Read as _, os::unix::ffi::OsStringExt as _};

use anyhow::Context as _;

// The account every request targets, set from --account / RBW_ACCOUNT in main,
// and re-set per operation by the multi-account TUI. `None` means the primary
// account (also the default for older agents that ignore the field).
static ACCOUNT: std::sync::RwLock<Option<String>> =
    std::sync::RwLock::new(None);

pub fn set_account(account: Option<String>) {
    *ACCOUNT.write().unwrap() = account;
}

thread_local! {
    // Set only on a background worker thread (see `bind_thread_account`):
    // that thread then targets its own account without touching the process
    // wide `ACCOUNT`, which the UI thread keeps re-pointing.
    static THREAD_BOUND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static THREAD_ACCOUNT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

// Make the calling thread (and only it) use `account` from now on, and make
// its later `set_active_account` calls thread-local too.
pub fn bind_thread_account(account: Option<String>) {
    THREAD_BOUND.with(|b| b.set(true));
    THREAD_ACCOUNT.with(|t| *t.borrow_mut() = account);
}

pub fn current_account() -> Option<String> {
    if THREAD_BOUND.with(std::cell::Cell::get) {
        return THREAD_ACCOUNT.with(|t| t.borrow().clone());
    }
    ACCOUNT.read().unwrap().clone()
}

// Point both the agent requests (this module) and the direct lib api calls at
// `account` (by name), or the primary account when `None`. Used by the
// multi-account TUI to route each operation to the account that owns the entry.
pub fn set_active_account(account: Option<String>) -> anyhow::Result<()> {
    if THREAD_BOUND.with(std::cell::Cell::get) {
        bind_thread_account(account);
        return Ok(());
    }
    set_account(account.clone());
    match account {
        Some(name) => {
            let config = rbw::config::Config::load()?;
            rbw::actions::set_client_account(config.account(Some(&name))?);
        }
        None => rbw::actions::clear_client_account(),
    }
    Ok(())
}

pub fn register(
    client_id: Option<String>,
    client_secret: Option<String>,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Register {
        client_id,
        client_secret,
    })
}

pub fn login(
    password: Option<String>,
    totp: Option<String>,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Login { password, totp })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Default)]
pub struct LoginInput {
    pub password: Option<rbw::locked::Password>,
    pub totp: Option<rbw::locked::Password>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn login_with_ui(
    options: rbw::unlock_ui::Options,
    timeout: u64,
    initial: &mut LoginInput,
) -> anyhow::Result<()> {
    use rbw::protocol::{Action, LoginPromptKind, Request, Response};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let mut sock = connect()?;
    sock.send(&Request::with_account(
        get_environment(),
        current_account(),
        Action::LoginWithUi,
    ))?;
    loop {
        match sock.recv()? {
            Response::LoginPrompt { kind, title, error } => {
                let input = match kind {
                    Some(LoginPromptKind::Password) => {
                        initial.password.take()
                    }
                    Some(LoginPromptKind::Authenticator) => {
                        initial.totp.take()
                    }
                    _ => None,
                };
                let input =
                    if let Some(input) = input.filter(|_| error.is_none()) {
                        input
                    } else {
                        runtime.block_on(rbw::unlock_ui::prompt_login(
                            options,
                            &title,
                            timeout,
                            error.as_deref(),
                        ))?
                    };
                sock.send_login_secret(&input)?;
            }
            Response::Ack => return Ok(()),
            Response::Error { error } => anyhow::bail!("{error}"),
            response => {
                anyhow::bail!("unexpected login response: {response:?}")
            }
        }
    }
}

pub fn unlock(password: Option<String>) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Unlock { password })
}

pub fn purge_vault(password: Option<String>) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::PurgeVault { password })
}

pub fn change_password(
    current_password: String,
    new_password: String,
    hint: Option<String>,
    rotate_key: bool,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ChangePassword {
        current_password,
        new_password,
        hint,
        rotate_key,
    })
}

pub fn change_kdf(
    password: String,
    kdf: rbw::actions::KdfSettings,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ChangeKdf {
        password,
        kdf: kdf.kdf.number(),
        iterations: kdf.iterations,
        memory: kdf.memory,
        parallelism: kdf.parallelism,
    })
}

pub fn rotate_key(password: String) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::RotateKey { password })
}

pub fn upgrade_encryption(password: String) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::UpgradeEncryption { password })
}

// The CLI's `rbw::actions::set_item_preparer`. Only the items of V2 accounts
// need the agent; for the others the server is just told which key was used.
pub fn prepare_items(
    items: Vec<(Option<String>, serde_json::Value)>,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let db = crate::commands::load_db()?;
    if !db.is_v2() {
        return Ok(items
            .into_iter()
            .map(|(_, mut item)| {
                if let Some(key_id) = &db.user_key_id {
                    item["encryptedByKeyId"] = key_id.clone().into();
                }
                item
            })
            .collect());
    }
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::SealItems {
            items: items
                .into_iter()
                .map(|(id, item)| rbw::protocol::UnsealedItem { id, item })
                .collect(),
        },
    ))?;
    match sock.recv()? {
        rbw::protocol::Response::SealItems { items } => Ok(items),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        res => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn create_org(name: &str) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::CreateOrg {
            name: name.to_string(),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::CreateOrg { id } => Ok(id),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to create organization: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn delete_org(
    org_id: &str,
    password: Option<String>,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::DeleteOrg {
        org_id: org_id.to_string(),
        password,
    })
}

pub fn confirm_org_user(
    org_id: &str,
    user_id: &str,
    public_key_der_b64: &str,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ConfirmOrgUser {
        org_id: org_id.to_string(),
        user_id: user_id.to_string(),
        public_key_der_b64: public_key_der_b64.to_string(),
    })
}

pub fn unlocked() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            sock.send(&rbw::protocol::Request::with_account(
                get_environment(),
                current_account(),
                rbw::protocol::Action::CheckLock,
            ))?;

            let res = sock.recv()?;
            match res {
                rbw::protocol::Response::Ack => Ok(()),
                rbw::protocol::Response::Error { error } => {
                    Err(anyhow::anyhow!("{error}"))
                }
                _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
            }
        }
        Err(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
            ) {
                anyhow::bail!("agent not running");
            }
            Err(e.into())
        }
    }
}

pub fn sync() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Sync)
}

pub fn lock() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Lock)
}

// Lock every configured account: send the request without an account so the
// agent clears all of them, regardless of --account/RBW_ACCOUNT.
pub fn lock_all() -> anyhow::Result<()> {
    simple_action_as(None, rbw::protocol::Action::Lock)
}

// Stop the agent. `reason` is one of the fixed labels the agent records in
// the audit log (see `quit_reason` in rbw-agent).
pub fn quit(reason: &'static str) -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            let pid = agent_pid()?;
            sock.send(&rbw::protocol::Request::with_account(
                get_environment(),
                current_account(),
                rbw::protocol::Action::Quit {
                    reason: Some(reason.to_owned()),
                },
            ))?;
            wait_for_exit(pid);
            Ok(())
        }
        Err(e) => match e.kind() {
            // if the socket doesn't exist, or the socket exists but nothing
            // is listening on it, the agent must already be not running
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e.into()),
        },
    }
}

// The `rbw-agent` to replace the running agent with: `$RBW_AGENT` when it
// is a path, else the one installed next to this rbw, else the one on
// `$PATH`.
pub fn agent_exe() -> Option<std::path::PathBuf> {
    let explicit =
        std::env::var_os("RBW_AGENT").map(std::path::PathBuf::from);
    if let Some(path) = &explicit {
        if path.is_absolute() {
            return Some(path.clone());
        }
    }
    let name = explicit.unwrap_or_else(|| "rbw-agent".into());
    if name.components().count() == 1 {
        if let Some(sibling) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(&name)))
            .filter(|path| path.is_file())
        {
            return Some(sibling);
        }
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(&name))
        .find(|path| path.is_file())
}

/// How a request to replace the agent in place went.
pub enum Reexec {
    /// The agent now runs `exe`, still unlocked.
    Done,
    /// The agent can't do it (too old, not Linux, busy, untrusted binary)
    /// and kept running unchanged; the reason is attached.
    Refused(String),
}

// Ask the running agent to exec `exe` in place, keeping its keys.
pub fn reexec(exe: &std::path::Path) -> anyhow::Result<Reexec> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::Reexec {
            exe: exe.to_string_lossy().into_owned(),
        },
    ))?;
    match sock.recv()? {
        rbw::protocol::Response::Ack => {}
        rbw::protocol::Response::Error { error } => {
            return Ok(Reexec::Refused(error))
        }
        res => anyhow::bail!("unexpected message: {res:?}"),
    }
    // The exec closes this connection; an `Error` instead means the exec
    // failed and the old agent is still serving.
    match sock.recv_or_eof() {
        Ok(None) | Err(_) => Ok(Reexec::Done),
        Ok(Some(rbw::protocol::Response::Error { error })) => {
            Err(anyhow::anyhow!("{error}"))
        }
        Ok(Some(res)) => anyhow::bail!("unexpected message: {res:?}"),
    }
}

pub fn kill() -> anyhow::Result<()> {
    let pid = match agent_pid() {
        Ok(pid) => pid,
        Err(e)
            if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                e.kind() == std::io::ErrorKind::NotFound
            }) =>
        {
            return Ok(())
        }
        Err(e) => return Err(e),
    };
    // The pid file can outlive the agent (a crash, a reboot, a restored
    // backup) and its pid then belong to some other process of the user.
    match pid_is_own_agent(pid) {
        Some(true) => {}
        Some(false) => {
            eprintln!(
                "the pid file names process {} which is not an rbw-agent \
                 of yours; not killing it",
                pid.as_raw_nonzero()
            );
            return Ok(());
        }
        // No such process.
        None => return Ok(()),
    }
    match rustix::process::kill_process(pid, rustix::process::Signal::KILL) {
        Ok(()) => wait_for_exit(pid),
        Err(e) if e == rustix::io::Errno::SRCH => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

// Whether `pid` is a running `rbw-agent` of ours (`None`: no such process).
// Where /proc can't tell (not Linux), it is assumed to be.
//
// The agent makes itself non-dumpable (`debugger::disable_tracing`), so the
// kernel shows its /proc directory as root's and hides its `exe` link; its
// `status` stays readable and tells the real uid and the program name.
fn pid_is_own_agent(pid: rustix::process::Pid) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let raw = pid.as_raw_nonzero();
        let status =
            std::fs::read_to_string(format!("/proc/{raw}/status")).ok()?;
        Some(status_is_own_agent(
            &status,
            rustix::process::getuid().as_raw(),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Some(true)
    }
}

// Whether a /proc/PID/status names an rbw-agent whose real uid is `uid`.
// `Name:` is the program's file name (cut to 15 bytes), so a wrapped one
// such as Nix's ".rbw-agent-wrapped" counts too.
#[cfg(any(target_os = "linux", test))]
fn status_is_own_agent(status: &str, uid: u32) -> bool {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    let name_ok =
        field("Name:").is_some_and(|name| name.contains("rbw-agent"));
    let uid_ok = field("Uid:")
        .and_then(|uids| uids.split_whitespace().next())
        .and_then(|real| real.parse::<u32>().ok())
        == Some(uid);
    name_ok && uid_ok
}

// Plaintexts fetched ahead of time by `prefetch_decrypts`, keyed by account,
// cipherstring, entry key and org id. `decrypt` answers from here first, so a
// command that decrypts every field of many entries one by one (e.g. `list
// --json`) costs a few `decrypt_batch` round trips instead of one agent
// request (and one audit event) per field.
type DecryptCacheKey =
    (Option<String>, String, Option<String>, Option<String>);

thread_local! {
    static DECRYPT_CACHE: std::cell::RefCell<
        std::collections::HashMap<DecryptCacheKey, String>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
}

// Cipherstrings per `decrypt_batch` request in `prefetch_decrypts`.
const PREFETCH_CHUNK: usize = 500;

/// Empties the prefetched plaintexts when dropped.
#[must_use = "the prefetched plaintexts are dropped with the guard"]
pub struct DecryptCacheGuard(());

impl Drop for DecryptCacheGuard {
    fn drop(&mut self) {
        DECRYPT_CACHE.with(|cache| cache.borrow_mut().clear());
    }
}

/// Decrypt `requests` with a few `decrypt_batch` calls for the current
/// account and keep what succeeded for later `decrypt` calls on this thread,
/// until the returned guard drops. Best effort: anything not prefetched
/// (a failed batch, a request that failed) is decrypted on demand as before.
pub fn prefetch_decrypts(
    requests: &[rbw::protocol::DecryptRequest],
) -> DecryptCacheGuard {
    let guard = DecryptCacheGuard(());
    let account = current_account();
    for chunk in requests.chunks(PREFETCH_CHUNK) {
        let results = match decrypt_batch(chunk.to_vec()) {
            Ok(results) => results,
            Err(e) => {
                log::debug!("prefetching decryptions failed: {e:#}");
                break;
            }
        };
        DECRYPT_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            for (request, result) in chunk.iter().zip(results) {
                if let rbw::protocol::DecryptResult::Success { plaintext } =
                    result
                {
                    cache.insert(
                        (
                            account.clone(),
                            request.cipherstring.clone(),
                            request.entry_key.clone(),
                            request.org_id.clone(),
                        ),
                        plaintext,
                    );
                }
            }
        });
    }
    guard
}

fn cached_decrypt(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> Option<String> {
    DECRYPT_CACHE.with(|cache| {
        let cache = cache.borrow();
        if cache.is_empty() {
            return None;
        }
        cache
            .get(&(
                current_account(),
                cipherstring.to_string(),
                entry_key.map(str::to_string),
                org_id.map(str::to_string),
            ))
            .cloned()
    })
}

pub fn decrypt(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    decrypt_with_attachment_key(cipherstring, entry_key, org_id, None)
}

// Like `decrypt`, but for a cipherstring wrapped in an attachment's own key
// (e.g. an attachment file name) rather than directly in the entry's key.
pub fn decrypt_with_attachment_key(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    attachment_key: Option<&str>,
) -> anyhow::Result<String> {
    if attachment_key.is_none() {
        if let Some(plaintext) =
            cached_decrypt(cipherstring, entry_key, org_id)
        {
            return Ok(plaintext);
        }
    }
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::Decrypt {
            cipherstring: cipherstring.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
            attachment_key: attachment_key
                .map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Decrypt { plaintext } => Ok(plaintext),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to decrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn decrypt_batch(
    requests: Vec<rbw::protocol::DecryptRequest>,
) -> anyhow::Result<Vec<rbw::protocol::DecryptResult>> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::DecryptBatch { entries: requests },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::DecryptBatch { results } => Ok(results),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to decrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn decrypt_attachment(
    data: Vec<u8>,
    attachment_key: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::DecryptAttachment {
            data,
            attachment_key: attachment_key
                .map(std::string::ToString::to_string),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::DecryptAttachment { data } => Ok(data),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to decrypt attachment: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn encrypt_attachment(
    data: Vec<u8>,
    filename: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<(Vec<u8>, String, String)> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::EncryptAttachment {
            data,
            filename: filename.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;
    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::EncryptAttachment {
            encrypted_data,
            encrypted_key,
            encrypted_filename,
        } => Ok((encrypted_data, encrypted_key, encrypted_filename)),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to encrypt attachment: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

pub fn encrypt(
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::Encrypt {
            plaintext: plaintext.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Encrypt { cipherstring } => Ok(cipherstring),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to encrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// Re-encrypts cipherstrings from the personal (`None`) or one
// organization's key to another's, inside the agent; see
// `rbw::protocol::Action::Reencrypt`.
pub fn reencrypt(
    cipherstrings: Vec<String>,
    from_org_id: Option<&str>,
    to_org_id: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    if cipherstrings.is_empty() {
        return Ok(cipherstrings);
    }
    let count = cipherstrings.len();
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::Reencrypt {
            cipherstrings,
            from_org_id: from_org_id.map(str::to_owned),
            to_org_id: to_org_id.map(str::to_owned),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Reencrypt { cipherstrings }
            if cipherstrings.len() == count =>
        {
            Ok(cipherstrings)
        }
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to re-encrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

// Dispatches to the OSC 52 escape sequence (`crate::osc52`), the system
// clipboard (`arboard`, via the agent), or both -- per
// `rbw::config::ClipboardMechanism`. In `Auto` (the default), OSC 52 is a
// best-effort supplement: its failure (e.g. stdout isn't a terminal) is
// only surfaced if the system clipboard *also* fails, so the reported
// error stays the same as before this option existed.
pub fn clipboard_store(text: &str) -> anyhow::Result<()> {
    let mechanism = rbw::config::Config::load()
        .map(|config| config.clipboard)
        .unwrap_or_default();

    match mechanism {
        rbw::config::ClipboardMechanism::Osc52 => crate::osc52::copy(text),
        rbw::config::ClipboardMechanism::System => {
            system_clipboard_store(text)
        }
        rbw::config::ClipboardMechanism::Auto => {
            let osc52_result = crate::osc52::copy(text);
            let system_result = system_clipboard_store(text);
            if osc52_result.is_ok() || system_result.is_ok() {
                Ok(())
            } else {
                system_result
            }
        }
    }
}

pub fn system_clipboard_store(text: &str) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ClipboardStore {
        text: text.to_string(),
    })
}

pub fn version() -> anyhow::Result<u32> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::Version,
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Version { version } => Ok(version),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to get version: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

fn simple_action(action: rbw::protocol::Action) -> anyhow::Result<()> {
    simple_action_as(current_account(), action)
}

fn simple_action_as(
    account: Option<String>,
    action: rbw::protocol::Action,
) -> anyhow::Result<()> {
    let mut sock = connect()?;

    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        account,
        action,
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Ack => Ok(()),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {res:?}")),
    }
}

fn connect() -> anyhow::Result<crate::sock::Sock> {
    crate::sock::Sock::connect().with_context(|| {
        let log = rbw::dirs::agent_stderr_file();
        format!(
            "failed to connect to rbw-agent \
            (this often means that the agent failed to start; \
            check {} for agent logs)",
            log.display()
        )
    })
}

fn agent_pid() -> anyhow::Result<rustix::process::Pid> {
    let mut pid = String::new();
    std::fs::File::open(rbw::dirs::pid_file())?.read_to_string(&mut pid)?;
    let Some(pid) = rustix::process::Pid::from_raw(pid.trim_end().parse()?)
    else {
        anyhow::bail!("failed to read pid from pidfile");
    };
    Ok(pid)
}

// `kill(pid, 0)` (what `test_kill_process` wraps) keeps reporting a zombie
// as present until *something* reaps it -- and that's only ever the
// process's parent (or whatever subreaper adopted it after its original
// parent exited), never us. Most container-based CI runners (GitHub
// Actions' own runner included, apparently) only sweep up orphaned
// descendants at job teardown rather than continuously, so an agent we
// just told to quit can sit as an unreaped zombie for the rest of the job
// -- and this loop, unbounded, would then spin forever. Give up after a
// few seconds instead: by then the agent has already been asked to exit,
// which is all a caller can actually depend on anyway.
fn wait_for_exit(pid: rustix::process::Pid) {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if rustix::process::test_kill_process(pid).is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

pub fn get_environment() -> rbw::protocol::Environment {
    let tty = std::env::var_os("RBW_TTY").or_else(|| {
        rustix::termios::ttyname(std::io::stdin(), vec![])
            .ok()
            .map(|p| std::ffi::OsString::from_vec(p.as_bytes().to_vec()))
    });

    rbw::protocol::Environment::from_process(tty)
}

pub fn crypt_bytes(data: Vec<u8>, decrypt: bool) -> anyhow::Result<Vec<u8>> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::with_account(
        get_environment(),
        current_account(),
        rbw::protocol::Action::CryptBytes { data, decrypt },
    ))?;
    match sock.recv()? {
        rbw::protocol::Response::Bytes { data } => Ok(data),
        _ => anyhow::bail!("binary encryption operation failed"),
    }
}

pub fn verify_master_password(password: &str) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::VerifyMasterPassword {
        password: password.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_agents_of_this_user_are_killed() {
        let status = |name: &str, uid: u32| {
            format!(
                "Name:\t{name}\nUmask:\t0077\nState:\tS (sleeping)\n\
                 Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            )
        };
        assert!(status_is_own_agent(&status("rbw-agent", 1000), 1000));
        // Nix's wrapper, as the kernel cuts it to 15 bytes.
        assert!(status_is_own_agent(&status(".rbw-agent-wrap", 1000), 1000));
        assert!(!status_is_own_agent(&status("rbw-agent", 0), 1000));
        assert!(!status_is_own_agent(&status("sleep", 1000), 1000));
        assert!(!status_is_own_agent(&status("rbw", 1000), 1000));
        assert!(!status_is_own_agent("", 1000));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_stale_pid_is_not_taken_for_the_agent() {
        // This test process is ours, but no rbw-agent.
        let me = rustix::process::Pid::from_raw(
            i32::try_from(std::process::id()).unwrap(),
        )
        .unwrap();
        assert_eq!(pid_is_own_agent(me), Some(false));
        // pid 1 belongs to somebody else (or isn't visible at all).
        let init = rustix::process::Pid::from_raw(1).unwrap();
        assert_ne!(pid_is_own_agent(init), Some(true));
    }
}
