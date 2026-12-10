#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

// `upgrade.lockOnChange`: lock every account when rbw's binaries change
// under a running agent (an upgrade, or someone replacing them).
//
// At start the agent notes the files of its own installation: every `rbw*`
// (and Nix wrapper `.rbw*`) file next to its own binary, with device, inode,
// size and modification time. It locks when
//
// - one of those files changes or disappears (checked every few seconds), or
// - a client that is an rbw binary (`rbw`, `rbw-browser`, `rbw-agent`, ...)
//   talks to it from another directory (another build: on NixOS an upgrade
//   leaves the running agent's own files alone and puts the new rbw in a new
//   store path) or from a file that changed since it was noted.
//
// After a lock the new state becomes the baseline, so the agent locks once per
// change, not after every unlock. Other programs on the socket are not
// checked. Linux only (`/proc`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

const CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Identity {
    fn of(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::metadata(path).ok()?;
        Some(Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
        })
    }
}

#[derive(Default)]
struct Baseline {
    // Directories whose rbw files the agent trusts, and those files.
    dirs: Vec<PathBuf>,
    files: HashMap<PathBuf, Option<Identity>>,
}

static BASELINE: std::sync::Mutex<Option<Baseline>> =
    std::sync::Mutex::new(None);

fn is_rbw_binary(name: &str) -> bool {
    name.starts_with("rbw") || name.starts_with(".rbw")
}

// "/path/rbw (deleted)" (the binary was replaced or removed) is "/path/rbw":
// a replacement shows as that file's change.
fn strip_deleted(exe: &Path) -> PathBuf {
    let s = exe.to_string_lossy();
    s.strip_suffix(" (deleted)")
        .map_or_else(|| exe.to_path_buf(), PathBuf::from)
}

fn rbw_files(dir: &Path) -> HashMap<PathBuf, Option<Identity>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return HashMap::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| is_rbw_binary(&e.file_name().to_string_lossy()))
        .map(|e| {
            let path = e.path();
            let id = Identity::of(&path);
            (path, id)
        })
        .collect()
}

impl Baseline {
    fn trust_dir(&mut self, dir: &Path) {
        if !self.dirs.iter().any(|d| d == dir) {
            self.dirs.push(dir.to_path_buf());
        }
        self.files.extend(rbw_files(dir));
    }

    fn of_self() -> Self {
        let mut baseline = Self::default();
        if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
            if let Some(dir) = strip_deleted(&exe).parent() {
                baseline.trust_dir(dir);
            }
        }
        baseline
    }

    // What changed in the agent's own installation, if anything; the files
    // are noted afresh either way.
    fn check_self(&mut self) -> Option<String> {
        let mut changed = None;
        for (path, id) in &self.files {
            if Identity::of(path) != *id {
                changed.get_or_insert_with(|| {
                    format!("{} changed", path.display())
                });
            }
        }
        if changed.is_some() {
            for dir in self.dirs.clone() {
                self.files.retain(|p, _| p.parent() != Some(&dir));
                self.files.extend(rbw_files(&dir));
            }
        }
        changed
    }

    // Whether the client binary at `exe` is one the agent trusts; if not,
    // why, and it is trusted from now on.
    fn check_client(&mut self, exe: &Path) -> Option<String> {
        let path = strip_deleted(exe);
        let name = path.file_name()?.to_string_lossy().into_owned();
        if !is_rbw_binary(&name) {
            return None;
        }
        let dir = path.parent()?.to_path_buf();
        if !self.dirs.contains(&dir) {
            self.trust_dir(&dir);
            return Some(format!(
                "a client from another build ({}) connected",
                path.display()
            ));
        }
        let now = Identity::of(&path);
        if self.files.get(&path) != Some(&now) {
            self.files.insert(path.clone(), now);
            return Some(format!(
                "a client whose binary changed ({}) connected",
                path.display()
            ));
        }
        None
    }
}

async fn enabled() -> bool {
    rbw::config::Config::load_async()
        .await
        .is_ok_and(|config| config.upgrade.lock_on_change)
}

async fn lock(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    reason: &'static str,
    why: &str,
) {
    let mut state = state.lock().await;
    let unlocked = !state.accounts.is_empty();
    state.clear();
    drop(state);
    if unlocked {
        log::warn!("locking: {why} (upgrade.lockOnChange)");
    } else {
        log::info!("{why} (upgrade.lockOnChange; already locked)");
    }
    crate::agent::record_agent_lock("agent.binary_change_lock", Some(reason))
        .await;
}

/// Notes the agent's own installation and checks it every few seconds
/// (only while `upgrade.lockOnChange` is set). Linux only.
pub fn watch(state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>) {
    if !cfg!(target_os = "linux") {
        return;
    }
    *BASELINE.lock().unwrap() = Some(Baseline::of_self());
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval
            .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if !enabled().await {
                // Off: keep the baseline current, so turning it on later
                // doesn't lock for an old change.
                if let Some(b) = BASELINE.lock().unwrap().as_mut() {
                    b.check_self();
                }
                continue;
            }
            let changed = BASELINE
                .lock()
                .unwrap()
                .as_mut()
                .and_then(Baseline::check_self);
            if let Some(why) = changed {
                lock(&state, "own_binary", &why).await;
            }
        }
    });
}

/// Locks before serving a client that is an rbw binary of another build, or
/// one whose file changed (`upgrade.lockOnChange`).
pub async fn check_client(
    exe: Option<&Path>,
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) {
    let Some(exe) = exe else { return };
    if !enabled().await {
        return;
    }
    let changed = BASELINE
        .lock()
        .unwrap()
        .as_mut()
        .and_then(|b| b.check_client(exe));
    if let Some(why) = changed {
        lock(state, "client_binary", &why).await;
    }
}

/// Whether keys handed over by a re-exec may be kept: not with
/// `upgrade.lockOnChange`, where the new binary starts locked.
pub fn keep_handover(config: &rbw::config::Config) -> bool {
    !config.upgrade.lock_on_change
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install(dir: &Path, names: &[&str]) {
        for name in names {
            std::fs::write(dir.join(name), name.as_bytes()).unwrap();
        }
    }

    fn baseline_of(dir: &Path) -> Baseline {
        let mut b = Baseline::default();
        b.trust_dir(dir);
        b
    }

    #[test]
    fn a_changed_file_locks_once() {
        let tmp = tempfile::tempdir().unwrap();
        install(tmp.path(), &["rbw", "rbw-agent", "unrelated"]);
        let mut b = baseline_of(tmp.path());
        assert!(!b.files.contains_key(&tmp.path().join("unrelated")));
        assert_eq!(b.check_self(), None);
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::remove_file(tmp.path().join("rbw")).unwrap();
        install(tmp.path(), &["rbw"]);
        assert!(b.check_self().is_some_and(|why| why.contains("rbw")));
        assert_eq!(b.check_self(), None, "the new file is the baseline");
    }

    #[test]
    fn a_client_from_another_build_locks_once() {
        let old = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        install(old.path(), &["rbw", "rbw-agent"]);
        install(new.path(), &["rbw", "rbw-agent"]);
        let mut b = baseline_of(old.path());
        assert_eq!(b.check_client(&old.path().join("rbw")), None);
        assert!(b.check_client(&new.path().join("rbw")).is_some());
        assert_eq!(b.check_client(&new.path().join("rbw")), None);
        // Other programs on the socket are not rbw's.
        assert_eq!(b.check_client(Path::new("/usr/bin/python3")), None);
    }

    #[test]
    fn a_replaced_client_binary_locks_once() {
        let tmp = tempfile::tempdir().unwrap();
        install(tmp.path(), &["rbw", "rbw-agent"]);
        let mut b = baseline_of(tmp.path());
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::remove_file(tmp.path().join("rbw")).unwrap();
        install(tmp.path(), &["rbw"]);
        let deleted = PathBuf::from(format!(
            "{} (deleted)",
            tmp.path().join("rbw").display()
        ));
        assert!(b.check_client(&deleted).is_some());
        assert_eq!(b.check_client(&deleted), None);
    }
}
