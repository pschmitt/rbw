#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

// Replacing the agent with another `rbw-agent` binary without locking
// (`Action::Reexec`, `rbw agent restart`).
//
// The running agent waits until it serves no other request (connections that
// arrive meanwhile are held, not served), writes its unlocked state into a
// memfd, and execs the new binary in place: same pid, and it keeps the
// listening socket, the held connections and the memfd open across the exec.
// The new agent reads the keys from the memfd, wipes it and carries on. The
// keys never touch the filesystem and no other process sees them.

use std::os::fd::{AsRawFd as _, FromRawFd as _};

use anyhow::Context as _;

// The first argument that makes `rbw-agent` take over from the agent that
// exec'd it, followed by `MEMFD,LISTENER[,CONNECTION...]` (fd numbers).
pub const ARG: &str = "--reexec";

const MAGIC: &[u8; 4] = b"RBWH";
// Bump when the handover layout changes. A new agent that can't read the
// handover starts locked, like a plain restart.
const FORMAT: u32 = 1;
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const NO_TIMEOUT: u64 = u64::MAX;

// Requests (and background syncs) in progress, each counted by a `Busy`.
static IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
// While a re-exec drains, connections accepted meanwhile wait here and go to
// the new agent (or are served after all if the re-exec fails).
static GATE: std::sync::Mutex<Gate> = std::sync::Mutex::new(Gate {
    draining: false,
    held: Vec::new(),
});
static LISTENER_FD: std::sync::OnceLock<std::os::fd::RawFd> =
    std::sync::OnceLock::new();

struct Gate {
    draining: bool,
    held: Vec<tokio::net::UnixStream>,
}

#[must_use]
pub struct Busy(());

impl Drop for Busy {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub fn busy() -> Busy {
    IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Busy(())
}

pub fn set_listener(listener: &tokio::net::UnixListener) {
    let _ = LISTENER_FD.set(listener.as_raw_fd());
}

// The connection to serve now, or `None` when a re-exec is draining and
// holds it for the next agent.
pub fn admit(
    stream: tokio::net::UnixStream,
) -> Option<tokio::net::UnixStream> {
    let mut gate = GATE.lock().unwrap();
    if gate.draining {
        gate.held.push(stream);
        None
    } else {
        Some(stream)
    }
}

// Stop draining and serve the held connections here after all.
fn resume(state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>) {
    let held = {
        let mut gate = GATE.lock().unwrap();
        gate.draining = false;
        std::mem::take(&mut gate.held)
    };
    for stream in held {
        crate::agent::serve(stream, state.clone());
    }
}

// What the agent checks before it execs a binary with the unlocked keys, or
// lets a client ask for that. A socket client can already decrypt
// everything; this keeps the socket from also becoming code execution with
// the keys in memory, by any program the user owns that happens to be named
// `rbw-agent`.
//
// A binary is trusted when
//
// 1. it is protected by root: the file and every directory above it are owned
//    by root and not writable by anyone else (a directory that is group
//    writable but sticky counts: that is how `/nix/store` looks, and
//    entries in a sticky directory can't be replaced by others). This is
//    where a packaged rbw lives (the Nix store, `/usr/bin`). In the Nix
//    store that alone says little, as every local user can have the daemon
//    add files there, owned by root: the package must also be installed
//    in a profile (`installed_in_profile`); or
// 2. it is in the same directory as the agent's own executable, and only the
//    user (or root) can change it. This keeps `cargo build` and
//    `cargo install` working: the rebuilt `target/debug/rbw-agent` is a
//    sibling of the running, now replaced, one. A user-owned binary
//    anywhere else (a download, `/tmp`, a copy in `$PATH`) is refused.
//
// For `Action::Reexec` the target must pass this. The program that asks (the
// peer of the socket, `/proc/PID/exe`) must be an `rbw*` binary that passes
// it too, without the profile: that only keeps other programs out, and is
// no proof of what runs in that process.
//
// What this can't do: where rbw is only in a profile the user writes to
// (`nix profile`, standalone Home Manager), or next to a user-owned agent
// (`target/debug`), a program running as the user can change that and get
// the keys. With rbw installed by the system it would need root.

// Owner and permission bits of one file or directory.
#[derive(Clone, Copy, Debug)]
struct Perm {
    uid: u32,
    mode: u32,
}

impl Perm {
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            uid: meta.uid(),
            mode: meta.mode(),
        }
    }

    // Nobody but `uid` (and root) can change it.
    fn only_owner_writes(self, uid: u32) -> bool {
        (self.uid == 0 || self.uid == uid) && self.mode & 0o022 == 0
    }

    fn root_file(self) -> bool {
        self.uid == 0 && self.mode & 0o022 == 0
    }

    fn root_dir(self) -> bool {
        // Group writable is fine when sticky (`/nix/store`).
        self.uid == 0
            && self.mode & 0o002 == 0
            && (self.mode & 0o020 == 0 || self.mode & 0o1000 != 0)
    }
}

// Rule 1: a file and all the directories above it belong to root.
fn root_protected(file: Perm, dirs: &[Perm]) -> bool {
    file.root_file() && dirs.iter().all(|dir| dir.root_dir())
}

// Rule 2: user-owned, but only if it sits next to the agent's own binary.
fn sibling_of_own(
    path: &std::path::Path,
    own: &std::path::Path,
    file: Perm,
    dir: Perm,
    uid: u32,
) -> bool {
    path.parent()
        .is_some_and(|parent| Some(parent) == own.parent())
        && file.only_owner_writes(uid)
        && dir.only_owner_writes(uid)
}

// Profiles only root changes. NixOS builds the first two, Home Manager as a
// NixOS module (with `useUserPackages`) installs into the second.
const SYSTEM_PROFILES: &[&str] = &[
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
];
const PER_USER_PROFILES: &str = "/etc/profiles/per-user";

fn system_profiles() -> Vec<std::path::PathBuf> {
    let per_user = std::fs::read_dir(PER_USER_PROFILES)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|profile| profile.path().join("bin"));
    SYSTEM_PROFILES
        .iter()
        .map(std::path::PathBuf::from)
        .chain(per_user)
        .collect()
}

// Profiles of the user's own (`nix profile`, standalone Home Manager).
fn user_profiles() -> Vec<std::path::PathBuf> {
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from)
    else {
        return Vec::new();
    };
    [
        ".nix-profile/bin",
        ".local/state/nix/profile/bin",
        ".local/state/nix/profiles/profile/bin",
        ".local/state/nix/profiles/home-manager/home-path/bin",
    ]
    .iter()
    .map(|dir| home.join(dir))
    .collect()
}

// The package in the Nix store `path` (symlinks resolved) belongs to, if it
// is in there.
fn store_package(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let store = std::path::Path::new("/nix/store");
    let package = path.strip_prefix(store).ok()?.components().next()?;
    Some(store.join(package))
}

// Whether the `rbw-agent` of a profile is the one in `package`. If any of
// the `system` profiles has one, the `user` profiles don't count: the
// upgrade comes with the system then, and a program running as the user
// must not be able to announce another.
fn installed_in_profile(
    package: &std::path::Path,
    system: &[std::path::PathBuf],
    user: &[std::path::PathBuf],
) -> bool {
    let agents = |profiles: &[std::path::PathBuf]| {
        profiles
            .iter()
            .filter_map(|dir| {
                std::fs::canonicalize(dir.join("rbw-agent")).ok()
            })
            .collect::<Vec<_>>()
    };
    let mut installed = agents(system);
    if installed.is_empty() {
        installed = agents(user);
    }
    installed.iter().any(|agent| agent.starts_with(package))
}

// The path of the running agent, without the " (deleted)" the kernel adds
// after the binary was replaced on disk.
fn own_exe() -> anyhow::Result<std::path::PathBuf> {
    let exe = std::fs::read_link("/proc/self/exe")
        .context("failed to find the agent's own executable")?;
    Ok(strip_deleted(&exe))
}

fn strip_deleted(exe: &std::path::Path) -> std::path::PathBuf {
    let text = exe.to_string_lossy();
    std::path::PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(&text))
}

// Apply the rules to `path` (absolute, symlinks resolved), whose own
// metadata is `file`.
fn check_binary(
    path: &std::path::Path,
    file: &std::fs::Metadata,
    own: &std::path::Path,
) -> anyhow::Result<()> {
    let uid = rustix::process::getuid().as_raw();
    let dirs: Vec<Perm> = path
        .ancestors()
        .skip(1)
        .filter_map(|dir| std::fs::metadata(dir).ok())
        .map(|meta| Perm::of(&meta))
        .collect();
    let file_perm = Perm::of(file);
    if root_protected(file_perm, &dirs) {
        return Ok(());
    }
    let parent = dirs.first().copied().context("no parent directory")?;
    anyhow::ensure!(
        sibling_of_own(path, own, file_perm, parent, uid),
        "{} is neither owned by root in a root-owned directory, nor next \
         to the running agent ({})",
        path.display(),
        own.display()
    );
    Ok(())
}

fn trusted_exe(
    exe: &str,
    own: &std::path::Path,
) -> anyhow::Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt as _;

    let path = std::path::Path::new(exe);
    anyhow::ensure!(path.is_absolute(), "not an absolute path: {exe}");
    let path = std::fs::canonicalize(path)
        .with_context(|| format!("failed to resolve {exe}"))?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    anyhow::ensure!(
        name.contains("rbw-agent"),
        "{} is not an rbw-agent",
        path.display()
    );
    let meta = std::fs::metadata(&path)
        .with_context(|| format!("failed to stat {}", path.display()))?;
    anyhow::ensure!(
        meta.is_file() && meta.mode() & 0o100 != 0,
        "{} is not an executable file",
        path.display()
    );
    check_binary(&path, &meta, own)?;
    if let Some(package) = store_package(&path) {
        anyhow::ensure!(
            // The very build that runs already needs no other proof.
            own.starts_with(&package)
                || installed_in_profile(
                    &package,
                    &system_profiles(),
                    &user_profiles()
                ),
            "{} is not the rbw installed in a profile",
            path.display()
        );
    }
    Ok(path)
}

// The program on the other end of the socket must be a trusted `rbw` too:
// otherwise any process of the user could start a restart into a binary of
// its choice (within the rules above) or at a moment of its choice.
#[cfg(target_os = "linux")]
fn trusted_client(pid: i32, own: &std::path::Path) -> anyhow::Result<()> {
    let link = std::fs::read_link(format!("/proc/{pid}/exe"))
        .context("failed to find the requesting program")?;
    let path = strip_deleted(&link);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    anyhow::ensure!(
        name.trim_start_matches('.').starts_with("rbw"),
        "the requesting program ({}) is not rbw",
        path.display()
    );
    // The metadata of the process's binary itself, which also works after it
    // was replaced on disk.
    let meta = std::fs::metadata(format!("/proc/{pid}/exe"))
        .context("failed to stat the requesting program")?;
    check_binary(&path, &meta, own).context("the requesting program")
}

// Wait until this request is the only one left (other requests finish,
// held connections wait).
async fn drain() -> bool {
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    while IN_FLIGHT.load(std::sync::atomic::Ordering::SeqCst) > 1 {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    true
}

fn set_cloexec(fd: std::os::fd::RawFd, cloexec: bool) -> std::io::Result<()> {
    // SAFETY: the caller keeps `fd` open for this call.
    let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    rustix::io::fcntl_setfd(
        fd,
        if cloexec {
            rustix::io::FdFlags::CLOEXEC
        } else {
            rustix::io::FdFlags::empty()
        },
    )?;
    Ok(())
}

pub async fn reexec(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    exe: &str,
    client: Option<String>,
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, state, exe, client);
        anyhow::bail!("replacing the agent in place needs Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let own = own_exe()?;
        let pid =
            sock.inner()
                .peer_cred()
                .ok()
                .and_then(|cred| cred.pid())
                .context("can't tell which program asked for the restart")?;
        trusted_client(pid, &own)?;
        let exe = trusted_exe(exe, &own)?;
        let listener =
            *LISTENER_FD.get().context("the agent socket is unknown")?;
        {
            let mut gate = GATE.lock().unwrap();
            anyhow::ensure!(
                !gate.draining,
                "the agent is already restarting"
            );
            gate.draining = true;
        }
        if !drain().await {
            resume(&state);
            anyhow::bail!(
                "the agent is busy (another request is still running); \
                 try again"
            );
        }
        let handover = write_handover(&*state.lock().await);
        let memfd = match handover {
            Ok(memfd) => memfd,
            Err(e) => {
                resume(&state);
                return Err(e);
            }
        };
        sock.send(&rbw::protocol::Response::Ack).await?;
        log::info!("agent re-executing {}", exe.display());
        record_reexec("success", client.as_deref());

        let held: Vec<std::os::fd::RawFd> = GATE
            .lock()
            .unwrap()
            .held
            .iter()
            .map(std::os::fd::AsRawFd::as_raw_fd)
            .collect();
        let inherited: Vec<std::os::fd::RawFd> =
            [memfd.as_raw_fd(), listener]
                .into_iter()
                .chain(held.iter().copied())
                .collect();
        let error = inherited
            .iter()
            .try_for_each(|fd| set_cloexec(*fd, false))
            .err()
            .unwrap_or_else(|| {
                use std::os::unix::process::CommandExt as _;
                let fds = inherited
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                // Only returns if the exec failed.
                std::process::Command::new(&exe).arg(ARG).arg(fds).exec()
            });

        log::error!("failed to re-exec {}: {error}", exe.display());
        for fd in &inherited {
            let _ = set_cloexec(*fd, true);
        }
        drop(memfd);
        record_reexec("failure", client.as_deref());
        resume(&state);
        // The client got `Ack` and waits for the connection to close; tell
        // it instead that this agent is still the old one.
        sock.send(&rbw::protocol::Response::Error {
            error: format!("failed to run {}: {error}", exe.display()),
        })
        .await?;
        Ok(())
    }
}

fn record_reexec(outcome: &'static str, client: Option<&str>) {
    if let Ok(config) = rbw::config::Config::load() {
        let mut event =
            rbw::audit::Event::new("agent", "agent.reexec", outcome)
                .with_version(env!("CARGO_PKG_VERSION"));
        if let Some(client) = client {
            event = event.with_client(client);
        }
        rbw::audit::record_best_effort(&config.audit, &event);
    }
}

// ---- the handover --------------------------------------------------------

pub struct Handover {
    // Left of the lock timeout; `None` when none was running.
    pub lock_remaining: Option<std::time::Duration>,
    pub accounts:
        std::collections::HashMap<String, crate::state::AccountKeys>,
}

// What an agent started with `ARG` takes over.
pub struct Inherited {
    pub listener: std::os::unix::net::UnixListener,
    pub connections: Vec<std::os::unix::net::UnixStream>,
    // `None` when the handover couldn't be read: the agent starts locked.
    pub handover: Option<Handover>,
}

#[cfg(target_os = "linux")]
fn write_handover(
    state: &crate::state::State,
) -> anyhow::Result<std::os::fd::OwnedFd> {
    use std::io::{Seek as _, Write as _};

    let buf = encode(state);
    let fd = rustix::fs::memfd_create(
        "rbw-agent-handover",
        rustix::fs::MemfdFlags::CLOEXEC,
    )
    .context("failed to create the handover memfd")?;
    let mut file = std::fs::File::from(fd);
    file.write_all(&buf)
        .and_then(|()| file.rewind())
        .context("failed to write the handover")?;
    Ok(file.into())
}

fn encode(state: &crate::state::State) -> zeroize::Zeroizing<Vec<u8>> {
    let mut w = Writer(zeroize::Zeroizing::new(Vec::with_capacity(16384)));
    w.bytes_raw(MAGIC);
    w.u32(FORMAT);
    w.u64(state.timeout.remaining().map_or(NO_TIMEOUT, |left| {
        u64::try_from(left.as_millis()).unwrap_or(NO_TIMEOUT - 1)
    }));
    w.len(state.accounts.len());
    for (name, keys) in &state.accounts {
        w.bytes(name.as_bytes());
        w.opt(keys.priv_key.as_ref().map(rbw::locked::Keys::as_bytes));
        match &keys.org_keys {
            None => w.u8(0),
            Some(org_keys) => {
                w.u8(1);
                w.len(org_keys.len());
                for (id, key) in org_keys {
                    w.bytes(id.as_bytes());
                    w.bytes(key.as_bytes());
                }
            }
        }
        w.opt(
            keys.rsa_private_key
                .as_ref()
                .map(rbw::locked::PrivateKey::private_key),
        );
        w.u8(u8::from(keys.master_password_reprompt_initialized));
        w.len(keys.master_password_reprompt.len());
        for hash in &keys.master_password_reprompt {
            w.bytes_raw(hash);
        }
    }
    w.0
}

struct Writer(zeroize::Zeroizing<Vec<u8>>);

impl Writer {
    fn bytes_raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.bytes_raw(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.bytes_raw(&v.to_le_bytes());
    }

    fn len(&mut self, len: usize) {
        self.u32(u32::try_from(len).unwrap_or(u32::MAX));
    }

    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.bytes_raw(b);
    }

    fn opt(&mut self, b: Option<&[u8]>) {
        match b {
            None => self.u8(0),
            Some(b) => {
                self.u8(1);
                self.bytes(b);
            }
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
        anyhow::ensure!(self.0.len() >= n, "handover is truncated");
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> anyhow::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> anyhow::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }

    fn len(&mut self) -> anyhow::Result<usize> {
        Ok(usize::try_from(self.u32()?)?)
    }

    fn bytes(&mut self) -> anyhow::Result<&'a [u8]> {
        let len = self.len()?;
        self.take(len)
    }

    fn string(&mut self) -> anyhow::Result<String> {
        Ok(std::str::from_utf8(self.bytes()?)?.to_owned())
    }

    fn locked(&mut self) -> anyhow::Result<rbw::locked::Vec> {
        let b = self.bytes()?;
        anyhow::ensure!(
            b.len() <= rbw::locked::CAPACITY,
            "handover key is too large"
        );
        let mut v = rbw::locked::Vec::new();
        v.extend(b.iter().copied());
        Ok(v)
    }

    fn opt_locked(&mut self) -> anyhow::Result<Option<rbw::locked::Vec>> {
        Ok(match self.u8()? {
            0 => None,
            _ => Some(self.locked()?),
        })
    }
}

fn decode(buf: &[u8]) -> anyhow::Result<Handover> {
    let mut r = Reader(buf);
    anyhow::ensure!(r.take(4)? == MAGIC, "not an rbw-agent handover");
    let format = r.u32()?;
    anyhow::ensure!(format == FORMAT, "unknown handover format {format}");
    let lock_remaining = match r.u64()? {
        NO_TIMEOUT => None,
        ms => Some(std::time::Duration::from_millis(ms)),
    };
    let mut accounts = std::collections::HashMap::new();
    for _ in 0..r.len()? {
        let name = r.string()?;
        let priv_key = r.opt_locked()?.map(rbw::locked::Keys::new);
        let org_keys = if r.u8()? == 0 {
            None
        } else {
            let mut org_keys = std::collections::HashMap::new();
            for _ in 0..r.len()? {
                let id = r.string()?;
                org_keys.insert(id, rbw::locked::Keys::new(r.locked()?));
            }
            Some(org_keys)
        };
        let rsa_private_key =
            r.opt_locked()?.map(rbw::locked::PrivateKey::new);
        let master_password_reprompt_initialized = r.u8()? != 0;
        let mut master_password_reprompt = std::collections::HashSet::new();
        for _ in 0..r.len()? {
            master_password_reprompt.insert(r.take(32)?.try_into()?);
        }
        accounts.insert(
            name,
            crate::state::AccountKeys {
                priv_key,
                org_keys,
                rsa_private_key,
                master_password_reprompt,
                master_password_reprompt_initialized,
            },
        );
    }
    anyhow::ensure!(r.0.is_empty(), "handover has trailing data");
    Ok(Handover {
        lock_remaining,
        accounts,
    })
}

fn read_handover(fd: std::os::fd::OwnedFd) -> anyhow::Result<Handover> {
    use std::io::Read as _;

    let mut file = std::fs::File::from(fd);
    let len = usize::try_from(file.metadata()?.len())?;
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(len));
    file.read_to_end(&mut buf)?;
    // Free the memfd's pages now rather than when the last fd closes.
    let _ = file.set_len(0);
    decode(&buf)
}

// Take over the fds named by `arg` (from `ARG`).
pub fn inherit(arg: &str) -> anyhow::Result<Inherited> {
    let fds = arg
        .split(',')
        .map(str::parse::<std::os::fd::RawFd>)
        .collect::<Result<Vec<_>, _>>()
        .context("malformed --reexec argument")?;
    let [memfd, listener, connections @ ..] = fds.as_slice() else {
        anyhow::bail!("malformed --reexec argument");
    };
    // SAFETY: the agent that exec'd us passed these fds open, for us only.
    let (memfd, listener, connections) = unsafe {
        (
            std::os::fd::OwnedFd::from_raw_fd(*memfd),
            std::os::unix::net::UnixListener::from_raw_fd(*listener),
            connections
                .iter()
                .map(|fd| std::os::unix::net::UnixStream::from_raw_fd(*fd))
                .collect::<Vec<_>>(),
        )
    };
    for fd in std::iter::once(listener.as_raw_fd())
        .chain(connections.iter().map(std::os::fd::AsRawFd::as_raw_fd))
    {
        set_cloexec(fd, true)?;
    }
    let handover = read_handover(memfd)
        .inspect_err(|e| {
            log::warn!("starting locked, can't read the handover: {e:#}");
        })
        .ok();
    Ok(Inherited {
        listener,
        connections,
        handover,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(b: &[u8]) -> rbw::locked::Vec {
        let mut v = rbw::locked::Vec::new();
        v.extend(b.iter().copied());
        v
    }

    #[tokio::test]
    async fn handover_roundtrips_every_account() {
        let (timeout, _timer) = crate::timeout::Timeout::new();
        let (sync_timeout, _sync) = crate::timeout::Timeout::new();
        let mut state = crate::state::State {
            accounts: std::collections::HashMap::new(),
            timeout,
            timeout_duration: std::time::Duration::from_secs(3600),
            sync_timeout,
            sync_timeout_duration: std::time::Duration::ZERO,
            notifications_handler: crate::notifications::Handler::new(),
            last_environment: rbw::protocol::Environment::from_process(None),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        };
        state.set_unlocked(
            "work",
            rbw::locked::Keys::new(locked(&[7; 64])),
            std::collections::HashMap::from([(
                "org".to_owned(),
                rbw::locked::Keys::new(locked(&[9; 64])),
            )]),
            rbw::locked::PrivateKey::new(locked(&[3; 1200])),
        );
        state.account_mut("work").master_password_reprompt =
            std::collections::HashSet::from([[1; 32], [2; 32]]);
        state
            .account_mut("work")
            .master_password_reprompt_initialized = true;
        state.account_mut("home").priv_key =
            Some(rbw::locked::Keys::new(locked(&[5; 64])));
        state.set_timeout();

        let handover = decode(&encode(&state)).unwrap();
        let left = handover.lock_remaining.unwrap();
        assert!(left > std::time::Duration::from_secs(3590));
        assert!(left <= std::time::Duration::from_secs(3600));
        let work = &handover.accounts["work"];
        assert_eq!(work.priv_key.as_ref().unwrap().as_bytes(), &[7; 64]);
        assert_eq!(
            work.org_keys.as_ref().unwrap()["org"].as_bytes(),
            &[9; 64]
        );
        assert_eq!(
            work.rsa_private_key.as_ref().unwrap().private_key(),
            &[3; 1200][..]
        );
        assert_eq!(work.master_password_reprompt.len(), 2);
        assert!(work.master_password_reprompt_initialized);
        let home = &handover.accounts["home"];
        assert!(home.org_keys.is_none() && home.rsa_private_key.is_none());
    }

    #[test]
    fn handover_rejects_garbage_and_other_formats() {
        assert!(decode(b"").is_err());
        assert!(decode(b"RBWH\x02\0\0\0").is_err());
        let mut buf = b"RBWH\x01\0\0\0".to_vec();
        buf.extend(NO_TIMEOUT.to_le_bytes());
        buf.extend(0u32.to_le_bytes());
        let handover = decode(&buf).unwrap();
        assert!(handover.lock_remaining.is_none());
        assert!(handover.accounts.is_empty());
        buf.push(0);
        assert!(decode(&buf).is_err());
    }

    fn perm(uid: u32, mode: u32) -> Perm {
        Perm { uid, mode }
    }

    #[test]
    fn root_protected_binaries_need_a_root_owned_chain() {
        let file = perm(0, 0o100_555);
        let store = perm(0, 0o041_775); // sticky, group writable
        let root = perm(0, 0o040_755);
        assert!(root_protected(file, &[root, store, root]));
        // Not sticky: the group may replace entries.
        assert!(!root_protected(file, &[perm(0, 0o040_775)]));
        // World writable, even sticky (like /tmp).
        assert!(!root_protected(file, &[perm(0, 0o041_777)]));
        // A directory of the user anywhere above the binary.
        assert!(!root_protected(file, &[root, perm(1000, 0o040_755)]));
        // A user-owned or writable file.
        assert!(!root_protected(perm(1000, 0o100_755), &[root]));
        assert!(!root_protected(perm(0, 0o100_775), &[root]));
        assert!(!root_protected(perm(0, 0o100_757), &[root]));
    }

    #[test]
    fn user_binaries_are_only_trusted_next_to_the_agent() {
        use std::path::Path;
        let file = perm(1000, 0o100_755);
        let dir = perm(1000, 0o040_755);
        let own = Path::new("/home/u/target/debug/rbw-agent");
        let sibling = Path::new("/home/u/target/debug/rbw-agent-new");
        assert!(sibling_of_own(sibling, own, file, dir, 1000));
        // Same path: the replaced binary itself.
        assert!(sibling_of_own(own, own, file, dir, 1000));
        // Another directory.
        assert!(!sibling_of_own(
            Path::new("/tmp/rbw-agent"),
            own,
            file,
            dir,
            1000
        ));
        // Another user's file, or one that others can change.
        assert!(!sibling_of_own(
            sibling,
            own,
            perm(1001, 0o100_755),
            dir,
            1000
        ));
        assert!(!sibling_of_own(
            sibling,
            own,
            perm(1000, 0o100_775),
            dir,
            1000
        ));
        assert!(!sibling_of_own(
            sibling,
            own,
            file,
            perm(1000, 0o040_757),
            1000
        ));
    }

    #[test]
    fn store_paths_belong_to_a_package() {
        use std::path::{Path, PathBuf};
        assert_eq!(
            store_package(Path::new("/nix/store/abc-rbw-1/bin/rbw-agent")),
            Some(PathBuf::from("/nix/store/abc-rbw-1"))
        );
        assert_eq!(store_package(Path::new("/usr/bin/rbw-agent")), None);
        assert_eq!(store_package(Path::new("/nix/store")), None);
    }

    #[test]
    fn store_packages_must_be_installed_in_a_profile() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let package = |name: &str| {
            let package = dir.join(name);
            std::fs::create_dir_all(package.join("bin")).unwrap();
            std::fs::write(package.join("bin/rbw-agent"), "").unwrap();
            package
        };
        let profile = |name: &str, package: &std::path::Path| {
            let bin = dir.join(name);
            std::fs::create_dir_all(&bin).unwrap();
            std::os::unix::fs::symlink(
                package.join("bin/rbw-agent"),
                bin.join("rbw-agent"),
            )
            .unwrap();
            bin
        };
        let (new, planted) = (package("new"), package("new-planted"));
        let system = [dir.join("missing"), profile("system", &new)];
        let user = [profile("user", &planted)];

        assert!(installed_in_profile(&new, &system, &[]));
        // Merely being in the store isn't enough, and the user's profile
        // can't vouch for it when the system has an rbw-agent.
        assert!(!installed_in_profile(&planted, &system, &[]));
        assert!(!installed_in_profile(&planted, &system, &user));
        assert!(!installed_in_profile(&planted, &[], &[]));
        // It is all there is to go by when only the user installed one.
        assert!(installed_in_profile(&planted, &[], &user));
        assert!(!installed_in_profile(&new, &[], &user));
    }

    #[test]
    fn the_replaced_marker_is_not_part_of_the_path() {
        assert_eq!(
            strip_deleted(std::path::Path::new("/a/rbw-agent (deleted)")),
            std::path::PathBuf::from("/a/rbw-agent")
        );
        assert_eq!(
            strip_deleted(std::path::Path::new("/a/rbw-agent")),
            std::path::PathBuf::from("/a/rbw-agent")
        );
    }

    #[test]
    fn only_trusted_agents_are_executed() {
        use std::os::unix::fs::PermissionsExt as _;

        let own = std::path::Path::new("/nonexistent/own/rbw-agent");
        assert!(trusted_exe("rbw-agent", own).is_err());
        assert!(trusted_exe("/bin/sh", own).is_err());
        assert!(trusted_exe("/nonexistent/rbw-agent", own).is_err());
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("rbw-agent");
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(
            &exe,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        // A user's binary elsewhere than next to the agent is refused ...
        assert!(trusted_exe(exe.to_str().unwrap(), own).is_err());
        // ... and accepted next to it.
        let sibling_of = dir.path().join("rbw-agent-old");
        assert!(trusted_exe(exe.to_str().unwrap(), &sibling_of).is_ok());
        // Not an rbw-agent by name.
        let other = dir.path().join("other");
        std::fs::write(&other, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            &other,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(trusted_exe(other.to_str().unwrap(), &sibling_of).is_err());
        std::fs::set_permissions(
            &exe,
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(trusted_exe(exe.to_str().unwrap(), &sibling_of).is_err());
    }
}
