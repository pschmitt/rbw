use crate::prelude::*;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

// Whether entry lookups should proactively unlock this account (prompting as
// needed) when merging entries across every configured account. Independent
// of `Account::exclude_from` (see `ExcludeContext`), which controls whether
// the account's entries show up in the merge at all.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockPolicy {
    // Always unlock this account (prompting as needed) for a multi-account
    // merge, even on a plain `rbw list` with no `--all`.
    Always,
    // Never proactively unlock this account for a merge, not even with
    // `--all`; only included if it happens to already be unlocked.
    Never,
    // Default: included in a merge only if already unlocked; `--all` (or
    // another account's `Always`, which has no bearing on this one) unlocks
    // it too.
    #[default]
    OnDemand,
}

// An account's `unlock` policy plus (optionally) where its master password
// comes from. Grouped together because both are about *how* an account gets
// unlocked, unlike `exclude_from`, which is about whether it participates in
// a merge at all once unlocked.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
pub struct UnlockConfig {
    #[serde(default)]
    pub policy: UnlockPolicy,
    // See `CredentialSource`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<CredentialSource>,
    // See `TermuxKeystoreUnlock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termux: Option<TermuxKeystoreUnlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "secretService")]
    pub secret_service: Option<SecretServiceUnlock>,
    // See `FileUnlock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<FileUnlock>,
}

// Unattended unlock from files, e.g. systemd credentials: the master
// password, and optionally a TOTP secret (a fresh code is generated for each
// login) and the personal API key that `rbw register` needs for a first
// login to bitwarden.com. A leading `$CREDENTIALS_DIRECTORY` (or
// `${CREDENTIALS_DIRECTORY}`) in a path is replaced with that environment
// variable, so one config file can serve several systemd units.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct FileUnlock {
    pub password_file: std::path::PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret_file: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_file: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<std::path::PathBuf>,
}

impl FileUnlock {
    // Reads one of the configured files: the whole content minus trailing
    // line breaks.
    pub fn read(path: &std::path::Path) -> std::io::Result<String> {
        let path = expand_credentials_directory(path);
        let mut value = std::fs::read_to_string(&path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        while value.ends_with('\n') || value.ends_with('\r') {
            value.pop();
        }
        Ok(value)
    }
}

pub fn expand_credentials_directory(
    path: &std::path::Path,
) -> std::path::PathBuf {
    let text = path.to_string_lossy();
    for prefix in ["${CREDENTIALS_DIRECTORY}", "$CREDENTIALS_DIRECTORY"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
                let mut expanded = std::path::PathBuf::from(dir);
                expanded.push(rest.trim_start_matches('/'));
                return expanded;
            }
        }
    }
    path.to_path_buf()
}

// Unlock an account with a master-password bundle protected by an
// authentication-gated Android Keystore signing key. The bundle path and key
// alias are deliberately configured separately: the alias is part of the
// trusted local configuration, not attacker-controlled bundle data.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct TermuxKeystoreUnlock {
    pub file: std::path::PathBuf,
    pub key_alias: String,
    #[serde(default = "default_termux_algorithm")]
    pub algorithm: String,
}

/// An opaque keyring item identifier, independent of account names and URLs.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct SecretServiceUnlock {
    pub id: String,
    #[serde(default)]
    pub fingerprint: bool,
    // Where the saved master password lives (see `UnlockStore`).
    #[serde(default, skip_serializing_if = "UnlockStore::is_keyring")]
    pub store: UnlockStore,
    // `tpm2` only: also seal against PCR 7 (Secure Boot state), so the
    // credential stops decrypting if Secure Boot is turned off or its keys
    // change.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secure_boot: bool,
    // Hand the credential to the rbw-unlockd system service, which runs the
    // fingerprint scan itself and only then releases it. Without it, any
    // program running as this user can read the credential directly, so the
    // fingerprint is a convenience check rather than a security boundary.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub broker: bool,
}

/// Where a native desktop unlock credential is stored.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
)]
#[serde(rename_all = "lowercase")]
pub enum UnlockStore {
    /// The desktop keyring (Secret Service).
    #[default]
    Keyring,
    /// A `systemd-creds` credential sealed to this machine's TPM.
    Tpm2,
    /// An unencrypted file, protected only by its permissions.
    File,
}

impl UnlockStore {
    pub fn is_keyring(&self) -> bool {
        *self == Self::Keyring
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::Tpm2 => "tpm2",
            Self::File => "file",
        }
    }
}

impl std::str::FromStr for UnlockStore {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "keyring" | "secret-service" => Ok(Self::Keyring),
            "tpm2" | "tpm" => Ok(Self::Tpm2),
            "file" => Ok(Self::File),
            _ => Err(format!(
                "unknown unlock store {s:?} (expected keyring, tpm2 or file)"
            )),
        }
    }
}

fn default_termux_algorithm() -> String {
    "SHA256withRSA".to_string()
}

// Which commands should skip this account when merging entries across every
// configured account. `All` is a magic catch-all equivalent to listing every
// other variant. An account not excluded from a given context is still only
// actually queried there subject to its own `unlock.policy` (see
// `UnlockPolicy`) and that context's own `--all`-style flag, where it has
// one; `exclude_from` is a hard opt-out layered on top of that, not an
// alternative to it. Still reachable via `--account <name>` directly (or,
// for `tui`, via `rbw tui --account <name>`) regardless of what it's
// excluded from.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
#[serde(rename_all = "kebab-case")]
pub enum ExcludeContext {
    List,
    Search,
    Get,
    Show,
    Code,
    Sync,
    Unlock,
    Tui,
    All,
}

// Default password-generation policy: the fallback used by `rbw gen`,
// `rbw create --generate`, the TUI and the browser extension whenever a
// given option isn't passed explicitly (see `rbw::pwgen::resolve`). It
// mirrors Bitwarden's generator: for passwords the length, the four
// character sets, the minimum digits and special characters and
// "avoid ambiguous characters"; for passphrases the word count, separator,
// capitalization and "include number".
//
// `length`, `noSymbols`, `onlyNumbers`, `nonconfusables` and `diceware` are
// the original keys and keep their meaning (`diceware` selects a passphrase,
// whose word count `length` is unless `words` is set). Every other field is
// optional, so older configs load unchanged. Unset toggles mean "on".
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct PasswordGenPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<usize>,
    #[serde(default)]
    pub no_symbols: bool,
    #[serde(default)]
    pub only_numbers: bool,
    #[serde(default)]
    pub nonconfusables: bool,
    #[serde(default, alias = "passphrase")]
    pub diceware: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uppercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numbers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub special: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_numbers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_special: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub avoid_ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capitalize: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_number: bool,
}

impl PasswordGenPolicy {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct AgentConfig {
    #[serde(default = "default_sync_interval")]
    pub sync_interval: u64,
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout: u64,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct ApiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_api_listen")]
    pub listen: ApiListen,
    #[serde(default = "default_api_hostname")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostname_aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserApiConfig>,
    /// Days a newly issued client certificate stays valid.
    #[serde(default = "default_client_certificate_days")]
    pub client_certificate_days: u32,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserApiConfig {
    pub port: u16,
    pub origin: String,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(untagged)]
pub enum ApiListen {
    One(String),
    Many(Vec<String>),
}

impl ApiListen {
    pub fn entries(&self) -> &[String] {
        match self {
            Self::One(address) => std::slice::from_ref(address),
            Self::Many(addresses) => addresses,
        }
    }
}

impl std::fmt::Display for ApiListen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.entries().join(", "))
    }
}

/// What happens when rbw is upgraded while an agent is running.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeConfig {
    /// Replace an agent older than the `rbw` talking to it with that rbw's
    /// own `rbw-agent`, keeping every account unlocked (`rbw agent restart`
    /// without `--lock`). Off: an older agent keeps running until it is
    /// restarted (or, from an older minor, until it is replaced locked).
    #[serde(default)]
    pub auto_restart: bool,
    /// Paranoia: lock every account when rbw's binaries change under a
    /// running agent (an upgrade, or someone replacing them), or a client
    /// from another rbw build talks to it. A re-exec (`autoRestart`,
    /// `rbw agent restart`) then never keeps the keys either. Off by default.
    #[serde(default)]
    pub lock_on_change: bool,
}

impl UpgradeConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

/// Controls the local security audit log. The log is enabled by default and
/// retains 15 calendar days of secret-free operation metadata.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct AuditConfig {
    #[serde(default = "default_audit_enabled")]
    pub enabled: bool,
    #[serde(default = "default_audit_retention_days")]
    pub retention_days: u16,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: default_audit_enabled(),
            retention_days: default_audit_retention_days(),
        }
    }
}

impl AuditConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }

    fn validate(&self) -> Result<()> {
        if !(1..=3650).contains(&self.retention_days) {
            return Err(Error::ConfigInvalidAuditRetention {
                days: self.retention_days,
            });
        }
        Ok(())
    }
}

/// Which SSH keys rbw-agent's ssh agent offers and signs with.
///
/// Every selector is an allowlist: with none set, every SSH key item
/// of the primary account is served (the behaviour before this existed);
/// with any set, only the keys that at least one of them selects. It lives
/// in the local config, so each machine picks its own keys.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentConfig {
    /// Item names (with `*` and `?` wildcards) or item ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Folder names (with `*` and `?` wildcards); a key in a matching
    /// folder is served.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    /// A custom field name; a key whose field of that name is explicitly
    /// true (`true`, `yes`, `1`, `on`) is served. Any other value, a
    /// missing field or one that fails to decrypt leaves the key out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl SshAgentConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// No selector is set: every key is served.
    pub fn serves_all(&self) -> bool {
        self.keys.is_empty()
            && self.folders.is_empty()
            && self.field.is_none()
    }

    /// Whether `keys` selects the item with this id and (decrypted) name.
    /// A name that failed to decrypt (`None`) can still match by id.
    pub fn key_selected(&self, id: &str, name: Option<&str>) -> bool {
        self.keys.iter().any(|pattern| {
            pattern.eq_ignore_ascii_case(id)
                || name.is_some_and(|name| glob_match(pattern, name))
        })
    }

    /// Whether `folders` selects an item in this (decrypted) folder.
    pub fn folder_selected(&self, folder: Option<&str>) -> bool {
        folder.is_some_and(|folder| {
            self.folders
                .iter()
                .any(|pattern| glob_match(pattern, folder))
        })
    }

    /// Whether a value of the `field` custom field selects its item: only
    /// an explicit true does.
    pub fn field_value_selects(value: &str) -> bool {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "yes" | "1" | "on"
        )
    }
}

/// Case-insensitive wildcard match: `*` matches any run of characters
/// (`/` included, so `SSH/*` covers nested folders), `?` any single one.
/// An empty pattern matches nothing.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let (mut p, mut t) = (0, 0);
    // Position after the last `*` and the text position it was tried at.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p + 1, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

const fn default_audit_enabled() -> bool {
    true
}

const fn default_audit_retention_days() -> u16 {
    15
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_api_listen(),
            hostname: default_api_hostname(),
            hostname_aliases: Vec::new(),
            browser: None,
            client_certificate_days: default_client_certificate_days(),
        }
    }
}

const fn default_client_certificate_days() -> u32 {
    crate::remote_api::DEFAULT_CLIENT_VALIDITY_DAYS
}

impl ApiConfig {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

pub fn default_api_listen() -> ApiListen {
    ApiListen::One("127.0.0.1:24871".to_owned())
}

pub fn default_api_hostname() -> String {
    "localhost".to_owned()
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            sync_interval: default_sync_interval(),
            lock_timeout: default_lock_timeout(),
        }
    }
}

#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum UnlockUi {
    #[default]
    Auto,
    Terminal,
    Gtk,
    Pinentry,
}

impl UnlockUi {
    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Terminal => "terminal",
            Self::Gtk => "gtk",
            Self::Pinentry => "pinentry",
        }
    }
}

/// Whether an unlock may use the fingerprint scan of an enrolled account.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
)]
#[serde(rename_all = "lowercase")]
pub enum UnlockFingerprint {
    /// Scan, except in a remote (SSH) session, where the reader is out of
    /// reach.
    #[default]
    Auto,
    /// Always scan, even over SSH.
    Always,
    /// Never scan: ask for the master password.
    Never,
}

impl UnlockFingerprint {
    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }

    /// Whether this unlock must skip the fingerprint scan. `bypass` is the
    /// `--no-fingerprint` flag or `RBW_NO_FINGERPRINT`; `remote` says the
    /// session came in over SSH.
    pub const fn skips_scan(self, bypass: bool, remote: bool) -> bool {
        match self {
            Self::Never => true,
            Self::Always => bypass,
            Self::Auto => bypass || remote,
        }
    }
}

impl UnlockFingerprint {
    /// Whether the scan is skipped only because the session is remote, so
    /// the user is worth telling why the fingerprint isn't offered.
    pub const fn skipped_for_ssh(self, bypass: bool, remote: bool) -> bool {
        self.skips_scan(bypass, remote) && !self.skips_scan(bypass, false)
    }
}

/// Whether this process was started from an SSH session.
pub fn remote_session() -> bool {
    ["SSH_CONNECTION", "SSH_TTY"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

/// Whether `RBW_NO_FINGERPRINT` asks to skip the fingerprint scan.
pub fn fingerprint_bypass_env() -> bool {
    std::env::var("RBW_NO_FINGERPRINT")
        .is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false"))
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct PinentryConfig {
    #[serde(default = "default_pinentry")]
    pub command: String,
    #[serde(default = "default_pinentry_timeout")]
    pub timeout: u64,
}

impl Default for PinentryConfig {
    fn default() -> Self {
        Self {
            command: default_pinentry(),
            timeout: default_pinentry_timeout(),
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct TuiConfig {
    #[serde(
        default,
        skip_serializing_if = "std::collections::HashMap::is_empty"
    )]
    pub keys: std::collections::HashMap<String, Vec<String>>,
    #[serde(default = "default_tui_lock_timeout")]
    pub lock_timeout: u64,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            keys: std::collections::HashMap::new(),
            lock_timeout: default_tui_lock_timeout(),
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct HideConfig {
    #[serde(default = "default_hide_archived")]
    pub archived: bool,
    #[serde(default = "default_hide_trashed")]
    pub trashed: bool,
}

impl Default for HideConfig {
    fn default() -> Self {
        Self {
            archived: default_hide_archived(),
            trashed: default_hide_trashed(),
        }
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Default,
)]
#[serde(rename_all = "camelCase")]
pub struct TermuxConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
}

impl TermuxConfig {
    fn is_default(&self) -> bool {
        self.key_alias.is_none()
    }
}

// The `--fzf` entry picker for ambiguous lookups (`rbw get --fzf` and the
// other find-family commands).
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Default,
)]
#[serde(rename_all = "camelCase")]
pub struct FzfConfig {
    // Use the picker even without `--fzf`, whenever there's a terminal.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    // Extra fzf options, applied after rbw's defaults so they can override
    // them. `RBW_FZF_OPTS` takes precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<String>,
}

impl FzfConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

// Which mechanism(s) `-c`/`--clipboard` and the TUI's copy actions use to
// set the clipboard. The system clipboard (`arboard`, via the agent, in
// `rbw-agent`'s `state::clipboard`) needs direct X11/Wayland/pasteboard
// access and doesn't work over a plain SSH session. OSC 52 instead writes a
// terminal escape sequence to the *client's* own stdout, asking whatever
// terminal emulator is on the other end to set its clipboard -- which works
// over SSH, in containers, and anywhere else there's no display server, as
// long as that terminal emulator supports OSC 52 (most modern ones do; see
// `src/bin/rbw/osc52.rs`). Unsupported terminals just ignore the escape
// sequence, so it's harmless to attempt even when support is unknown.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
)]
#[serde(rename_all = "kebab-case")]
pub enum ClipboardMechanism {
    // Best-effort: try both. OSC 52 is skipped silently whenever it
    // wouldn't make sense (there is no controlling terminal); only
    // the system clipboard's result is reported back to the caller,
    // matching the behavior from before this option existed.
    #[default]
    Auto,
    // Only the system clipboard (`arboard`, via the agent) -- disables OSC
    // 52 entirely.
    System,
    // Only the OSC 52 escape sequence -- never touches the system
    // clipboard, and fails outright without a controlling terminal.
    Osc52,
}

// Default URI match detection for login URIs without their own match type,
// like Bitwarden's client setting. Shared by the CLI, TUI and browser
// extension (which may override it locally). `Domain` is rbw's matching (the
// stored host and its subdomains); `BaseDomain` is Bitwarden's (registrable
// domain, eTLD+1). URIs with an explicit match type always use Bitwarden's
// meaning of it.
#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchDefault {
    #[default]
    Domain,
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    RegularExpression,
    Never,
}

impl UriMatchDefault {
    pub fn is_default(&self) -> bool {
        *self == Self::Domain
    }
}

impl UriMatchDefault {
    // The Bitwarden match type this default stands for; `None` for rbw's
    // own host-and-subdomains matching.
    pub fn match_type(self) -> Option<crate::api::UriMatchType> {
        match self {
            Self::Domain => None,
            Self::BaseDomain => Some(crate::api::UriMatchType::Domain),
            Self::Host => Some(crate::api::UriMatchType::Host),
            Self::StartsWith => Some(crate::api::UriMatchType::StartsWith),
            Self::Exact => Some(crate::api::UriMatchType::Exact),
            Self::RegularExpression => {
                Some(crate::api::UriMatchType::RegularExpression)
            }
            Self::Never => Some(crate::api::UriMatchType::Never),
        }
    }
}

// Points at a Login item, in another configured account's vault, that holds
// this account's master password. Used by the agent's unlock flow to skip
// the pinentry prompt: the source account is unlocked (recursively, if it
// itself has a `credential_source`), the named item is looked up in its
// vault, and the item's `password` field is used as this account's master
// password. If `item` is unset, rbw instead tries to find a unique Login
// item in the source account whose URI matches this account's server URL.
// Only the password/TOTP fields are used; if resolution fails for any
// reason, the normal pinentry prompt is used instead.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
pub struct CredentialSource {
    // Name of the *other* configured account whose vault holds this
    // account's credentials. Must not be this account's own name, and must
    // not form a cycle with other accounts' `credential_source`s.
    pub account: String,
    // Which item in that account's vault holds the credentials, matched the
    // same way as an `rbw get NAME` name lookup. If unset, rbw falls back to
    // finding a unique URI match for the child account's UI URL.
    #[serde(
        alias = "entry",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub item: Option<String>,
}

// One or more shortcut names, so a single entry can be written as a bare
// string (`alias: gpg`) or a list (`alias: [gpg, gpg-key]`) without forcing
// callers with only one name to wrap it.
fn deserialize_one_or_many<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match serde::Deserialize::deserialize(deserializer)? {
        OneOrMany::One(name) => vec![name],
        OneOrMany::Many(names) => names,
    })
}

// A shortcut name (or several names sharing the same target) that resolves
// to a specific item (optionally a specific field on it) in a specific
// account, so a memorable name like `gpg` can stand in for a real item's
// name/UUID. E.g. `aliases: [{alias: gpg, item: "GPG key", field:
// "passphrase"}]` makes `rbw get gpg` behave like `rbw get --field
// passphrase "GPG key"`. Only applies to a bare `rbw get NAME` with none of
// --user/--folder/--collection/--org set (see `commands::resolve_get_alias`),
// and only when `--no-alias` isn't given.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct ItemAlias {
    // The shortcut name(s) that resolve to `item`. Accepts either a single
    // string or a list, so several names sharing the same target (e.g.
    // `gpg`/`gnupg`) don't need repeated entries.
    #[serde(deserialize_with = "deserialize_one_or_many")]
    pub alias: Vec<String>,
    // Which configured account the item lives in. `None`, `"primary"`, and
    // `"default"` all mean the primary account (see `primary_account_name`);
    // any other value must name a configured account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    // Item name or UUID, matched the same way as an `rbw get NAME` needle.
    pub item: String,
    // Field to fetch instead of the item's default/primary value. A `--field`
    // given on the command line overrides this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    // Only match `item` within this collection (name or ID), same as
    // `rbw get --collection`. Useful to disambiguate an item name that
    // exists in more than one collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    // Only match `item` within this organization (name or ID), same as
    // `rbw get --org`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

impl ItemAlias {
    // The account name this alias resolves to: the primary account for
    // `None`/`"primary"`/`"default"`, else the literal configured account
    // name. Note that this makes `"default"` always mean "primary", even if
    // an account happens to be literally named "default" without being the
    // primary one.
    pub fn account_name(&self, config: &Config) -> String {
        match self.account.as_deref() {
            None | Some("primary" | "default") => {
                config.primary_account_name()
            }
            Some(name) => name.to_string(),
        }
    }
}

// A string config value that can be given literally, or read from a file at
// the point of use (e.g. a sops-nix secret's decrypted path) instead of
// being embedded directly in config.yaml. Serializes back to whichever shape
// it was read as -- a bare string stays a bare string, `{file: ...}` stays
// `{file: ...}` -- so `rbw config edit`/`save()` never silently bakes a file
// reference's resolved value into the file on an unrelated settings change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretString {
    Literal(String),
    File(std::path::PathBuf),
}

impl SecretString {
    // The effective value: the literal string, or the referenced file's
    // contents with a single trailing newline stripped (matching how most
    // secret-management tools, including sops-nix, write secret files).
    pub fn resolve(&self) -> Result<String> {
        match self {
            Self::Literal(s) => Ok(s.clone()),
            Self::File(file) => {
                let contents =
                    std::fs::read_to_string(file).map_err(|source| {
                        Error::LoadSecretFile {
                            source,
                            file: file.clone(),
                        }
                    })?;
                Ok(contents
                    .strip_suffix('\n')
                    .unwrap_or(&contents)
                    .to_string())
            }
        }
    }

    // Resolves an `Option<SecretString>` field to an `Option<String>`,
    // leaving `None` as `None`. Used by the account URL/email helpers below.
    fn resolve_opt(v: Option<&Self>) -> Result<Option<String>> {
        v.map(Self::resolve).transpose()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::Literal(s)
    }
}

impl serde::Serialize for SecretString {
    fn serialize<S>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Literal(s) => serializer.serialize_str(s),
            Self::File(file) => {
                use serde::ser::SerializeStruct as _;
                let mut state =
                    serializer.serialize_struct("SecretString", 1)?;
                state.serialize_field("file", file)?;
                state.end()
            }
        }
    }
}

impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Literal(String),
            File { file: std::path::PathBuf },
        }
        Ok(match Repr::deserialize(deserializer)? {
            Repr::Literal(s) => Self::Literal(s),
            Repr::File { file } => Self::File(file),
        })
    }
}

// A single Bitwarden/Vaultwarden account. The per-server connection details
// live here so that several accounts (with different servers) can coexist in
// one config; global preferences (lock timeout, pinentry, …) stay on `Config`.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq,
)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    // Stable local identifier used by `--account` and the agent; unrelated to
    // the email/server.
    pub name: String,
    pub email: Option<SecretString>,
    pub sso_id: Option<SecretString>,
    pub base_url: Option<SecretString>,
    pub identity_url: Option<SecretString>,
    pub ui_url: Option<SecretString>,
    pub notifications_url: Option<SecretString>,
    pub client_cert_path: Option<std::path::PathBuf>,
    // See `UnlockConfig`.
    #[serde(default)]
    pub unlock: UnlockConfig,
    // See `ExcludeContext`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_from: Vec<ExcludeContext>,
    // A `#rrggbb` color that tells this account's entries apart in the
    // browser extension (and other UIs); unset means the UI picks one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// Whether `value` is a `#rrggbb` color.
#[must_use]
pub fn is_hex_color(value: &str) -> bool {
    value.len() == 7
        && value.starts_with('#')
        && value[1..].chars().all(|c| c.is_ascii_hexdigit())
}

/// Native messaging is disabled until a browser and extension are enrolled.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserConfig {
    #[serde(default)]
    pub clients: std::collections::BTreeMap<String, BrowserClient>,
    /// AAGUID reported when the browser extension registers a passkey.
    /// Sites use it to label the passkey; unset means Bitwarden's, and
    /// all zeros reports an anonymous authenticator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_aaguid: Option<String>,
    /// Start the fingerprint scan as soon as the extension popup opens on a
    /// locked account that has fingerprint unlock enrolled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fingerprint_auto_start: bool,
    /// Treat an unlocked vault as `WebAuthn` user verification: sites that
    /// require it no longer ask for the master password, and the extension
    /// reports the user as verified unless the site discourages it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passkey_assume_verified: bool,
}

/// `d548826e-79b4-db40-a3d8-11116f7e8349`, the AAGUID Bitwarden clients use.
pub const BITWARDEN_AAGUID: [u8; 16] = [
    0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40, 0xa3, 0xd8, 0x11, 0x11,
    0x6f, 0x7e, 0x83, 0x49,
];

impl BrowserConfig {
    pub fn passkey_aaguid(&self) -> Result<[u8; 16]> {
        self.passkey_aaguid
            .as_deref()
            .map_or(Ok(BITWARDEN_AAGUID), |value| {
                uuid::Uuid::parse_str(value)
                    .map(uuid::Uuid::into_bytes)
                    .map_err(|_| Error::ConfigInvalidPasskeyAaguid {
                        value: value.to_owned(),
                    })
            })
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrowserClient {
    pub browser: BrowserKind,
    pub extensions: Vec<String>,
    pub executable_roots: Vec<std::path::PathBuf>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Firefox,
    Chromium,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub browser: BrowserConfig,
    // ---- legacy single-account fields --------------------------------------
    // Deserialization-only fields for an older single-account shape. New
    // configs always write `accounts` instead.
    #[serde(skip_serializing, default)]
    pub email: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub sso_id: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub base_url: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub identity_url: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub ui_url: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub notifications_url: Option<SecretString>,
    #[serde(skip_serializing, default)]
    pub client_cert_path: Option<std::path::PathBuf>,

    // ---- accounts ----------------------------------------------------------
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<Account>,
    // Name of the primary account; defaults to the first account when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_account: Option<String>,

    // ---- grouped global preferences ---------------------------------------
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default, skip_serializing_if = "ApiConfig::is_default")]
    pub api: ApiConfig,
    #[serde(default, skip_serializing_if = "AuditConfig::is_default")]
    pub audit: AuditConfig,
    #[serde(default, skip_serializing_if = "UpgradeConfig::is_default")]
    pub upgrade: UpgradeConfig,
    // Which SSH keys the agent's ssh agent serves; see `SshAgentConfig`.
    #[serde(default, skip_serializing_if = "SshAgentConfig::is_default")]
    pub ssh_agent: SshAgentConfig,
    #[serde(default)]
    pub pinentry: PinentryConfig,
    #[serde(default, skip_serializing_if = "UnlockUi::is_auto")]
    pub unlock_ui: UnlockUi,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlock_no_echo: bool,
    // Fingerprint scan policy: `auto` skips it in SSH sessions.
    #[serde(default, skip_serializing_if = "UnlockFingerprint::is_auto")]
    pub unlock_fingerprint: UnlockFingerprint,
    // Don't show "Fingerprint not configured." in the unlock dialogs of
    // accounts without fingerprint unlock. Off: the notice shows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlock_hide_fingerprint_notice: bool,
    // Let `rbw passkey` start tracking a signature counter on passkeys that
    // have none (counter 0). Off: counter 0 stays 0, like Bitwarden's own
    // clients, so every client can sign in. Passkeys that already carry a
    // counter keep advancing it either way.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passkey_counter: bool,
    // Skip the master password `rbw passkey remote` asks for before it
    // approves a sign-in. Off: always ask (unless it just unlocked the vault).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passkey_remote_skip_password: bool,
    // Camera `rbw passkey remote --camera` scans the QR code with when no
    // device is given (a V4L2 device such as /dev/video0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_camera: Option<String>,
    #[serde(default)]
    pub tui: TuiConfig,
    #[serde(default)]
    pub hide: HideConfig,
    // Default Android Keystore alias for native Termux unlocks. An explicit
    // RBW_TERMUX_KEY_ALIAS environment variable takes precedence.
    #[serde(default, skip_serializing_if = "TermuxConfig::is_default")]
    pub termux: TermuxConfig,
    #[serde(default, skip_serializing_if = "FzfConfig::is_default")]
    pub fzf: FzfConfig,
    // Default password-generation policy for `rbw gen` and `rbw create
    // --generate`; see `PasswordGenPolicy`. Editable from the TUI's settings
    // view.
    #[serde(default, skip_serializing_if = "PasswordGenPolicy::is_default")]
    pub password_gen: PasswordGenPolicy,
    // Which mechanism(s) `-c`/`--clipboard` and the TUI's copy actions use
    // to set the clipboard; see `ClipboardMechanism`.
    #[serde(default)]
    pub clipboard: ClipboardMechanism,
    // Seconds after which `rbw-agent` clears a value it put on the system
    // clipboard (`-c`, the TUI's copy actions, the browser extension's
    // native copies), if the clipboard still holds that value. `None` is the
    // default (`DEFAULT_CLIPBOARD_CLEAR_AFTER`); `0` never clears. The agent
    // also clears it when it locks. OSC 52 can't be cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_after: Option<u64>,
    // Match type for login URIs that have none of their own; see
    // `UriMatchDefault`.
    #[serde(default, skip_serializing_if = "UriMatchDefault::is_default")]
    pub default_uri_match: UriMatchDefault,
    // Never show secret material (passwords, TOTP, card numbers, private
    // keys, hidden fields, notes, ...): see `--redact`. The flag and
    // `RBW_REDACT` turn it on for a single run; this turns it on for good.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redact: bool,
    // Shortcut names for `rbw get`; see `ItemAlias`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<ItemAlias>,
    // backcompat, no longer generated in new configs
    #[serde(skip_serializing)]
    pub device_id: Option<String>,
}

/// How long a copied secret stays on the system clipboard unless
/// `clipboardClearAfter` says otherwise, in seconds.
pub const DEFAULT_CLIPBOARD_CLEAR_AFTER: u64 = 30;

pub fn default_lock_timeout() -> u64 {
    3600
}

pub fn default_sync_interval() -> u64 {
    3600
}

pub fn default_pinentry() -> String {
    "pinentry".to_string()
}

pub fn default_pinentry_timeout() -> u64 {
    300
}

pub fn default_tui_lock_timeout() -> u64 {
    0
}

pub fn default_hide_archived() -> bool {
    true
}

pub fn default_hide_trashed() -> bool {
    true
}

impl Config {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seconds until a copied value is cleared from the system clipboard;
    /// `0` means never.
    pub fn clipboard_clear_after_secs(&self) -> u64 {
        self.clipboard_clear_after
            .unwrap_or(DEFAULT_CLIPBOARD_CLEAR_AFTER)
    }

    pub fn load() -> Result<Self> {
        let file = crate::dirs::config_file();
        let mut fh = std::fs::File::open(&file).map_err(|source| {
            Error::LoadConfig {
                source,
                file: file.clone(),
            }
        })?;
        let mut contents = String::new();
        fh.read_to_string(&mut contents).map_err(|source| {
            Error::LoadConfig {
                source,
                file: file.clone(),
            }
        })?;
        let mut slf = parse_config(&contents, &file)?;
        slf.migrate_legacy();
        if slf.agent.lock_timeout == 0 {
            log::warn!("lock_timeout must be greater than 0");
            slf.agent.lock_timeout = default_lock_timeout();
        }
        slf.audit.validate()?;
        Ok(slf)
    }

    pub async fn load_async() -> Result<Self> {
        let file = crate::dirs::config_file();
        let mut fh =
            tokio::fs::File::open(&file).await.map_err(|source| {
                Error::LoadConfigAsync {
                    source,
                    file: file.clone(),
                }
            })?;
        let mut contents = String::new();
        fh.read_to_string(&mut contents).await.map_err(|source| {
            Error::LoadConfigAsync {
                source,
                file: file.clone(),
            }
        })?;
        let mut slf = parse_config(&contents, &file)?;
        slf.migrate_legacy();
        if slf.agent.lock_timeout == 0 {
            log::warn!("lock_timeout must be greater than 0");
            slf.agent.lock_timeout = default_lock_timeout();
        }
        slf.audit.validate()?;
        Ok(slf)
    }

    pub fn save(&self) -> Result<()> {
        let file = crate::dirs::config_yaml_file();
        // unwrap is safe here because Self::filename is explicitly
        // constructed as a filename in a directory
        std::fs::create_dir_all(file.parent().unwrap()).map_err(
            |source| Error::SaveConfig {
                source,
                file: file.clone(),
            },
        )?;
        // 0600: the config can hold client secrets (defense in depth on
        // top of the 0700 config dir).
        let mut fh = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file)
            .map_err(|source| Error::SaveConfig {
                source,
                file: file.clone(),
            })?;
        let mut yaml = serde_yaml::to_string(self).map_err(|source| {
            Error::SaveConfigYaml {
                source,
                file: file.clone(),
            }
        })?;
        if !yaml.ends_with('\n') {
            yaml.push('\n');
        }
        fh.write_all(yaml.as_bytes()).map_err(|source| {
            Error::SaveConfig {
                source,
                file: file.clone(),
            }
        })?;
        Ok(())
    }

    pub fn validate() -> Result<()> {
        let config = Self::load()?;
        if config.primary().email.is_none() {
            return Err(Error::ConfigMissingEmail);
        }
        Ok(())
    }

    // ---- account resolution ------------------------------------------------

    // The effective account list: the configured `accounts`, or a single
    // implicit "default" synthesized from the legacy top-level fields.
    pub fn accounts(&self) -> Vec<Account> {
        if !self.accounts.is_empty() {
            return self.accounts.clone();
        }
        if self.email.is_some()
            || self.base_url.is_some()
            || self.sso_id.is_some()
        {
            return vec![Account {
                name: "default".to_string(),
                email: self.email.clone(),
                sso_id: self.sso_id.clone(),
                base_url: self.base_url.clone(),
                identity_url: self.identity_url.clone(),
                ui_url: self.ui_url.clone(),
                notifications_url: self.notifications_url.clone(),
                client_cert_path: self.client_cert_path.clone(),
                unlock: UnlockConfig::default(),
                exclude_from: Vec::new(),
                color: None,
            }];
        }
        Vec::new()
    }

    // Name of the primary account: the configured `primary_account`, else the
    // first account, else "default".
    pub fn primary_account_name(&self) -> String {
        if let Some(name) = &self.primary_account {
            return name.clone();
        }
        self.accounts()
            .first()
            .map_or_else(|| "default".to_string(), |a| a.name.clone())
    }

    // The configured `ItemAlias` whose `alias` list contains `name`, if any.
    pub fn find_alias(&self, name: &str) -> Option<&ItemAlias> {
        self.aliases
            .iter()
            .find(|a| a.alias.iter().any(|n| n == name))
    }

    // The primary account. Never fails: falls back to an empty "default" so the
    // URL helpers still yield the public Bitwarden endpoints on a fresh config.
    pub fn primary(&self) -> Account {
        let accounts = self.accounts();
        let name = self.primary_account_name();
        accounts
            .iter()
            .find(|a| a.name == name)
            .or_else(|| accounts.first())
            .cloned()
            .unwrap_or_else(|| Account {
                name: "default".to_string(),
                ..Account::default()
            })
    }

    // Return the primary account for configuration updates, creating the
    // default account on a fresh configuration when necessary.
    pub fn primary_mut(&mut self) -> &mut Account {
        self.migrate_legacy();
        if self.accounts.is_empty() {
            let name = self
                .primary_account
                .clone()
                .unwrap_or_else(|| "default".to_string());
            self.accounts.push(Account {
                name: name.clone(),
                ..Account::default()
            });
            self.primary_account = Some(name);
        }
        let name = self.primary_account_name();
        let index = self
            .accounts
            .iter()
            .position(|account| account.name == name)
            .unwrap_or(0);
        &mut self.accounts[index]
    }

    // Fold the legacy top-level fields into an explicit account entry, clearing
    // them so the config is fully account-based going forward. Idempotent and a
    // no-op once `accounts` is populated. Call before mutating `accounts` so the
    // pre-existing (legacy) account is never lost.
    pub fn migrate_legacy(&mut self) {
        if !self.accounts.is_empty() {
            return;
        }
        if self.email.is_none()
            && self.base_url.is_none()
            && self.sso_id.is_none()
        {
            return;
        }
        let name = self
            .primary_account
            .clone()
            .unwrap_or_else(|| "default".to_string());
        self.accounts.push(Account {
            name: name.clone(),
            email: self.email.take(),
            sso_id: self.sso_id.take(),
            base_url: self.base_url.take(),
            identity_url: self.identity_url.take(),
            ui_url: self.ui_url.take(),
            notifications_url: self.notifications_url.take(),
            client_cert_path: self.client_cert_path.take(),
            unlock: UnlockConfig::default(),
            exclude_from: Vec::new(),
            color: None,
        });
        if self.primary_account.is_none() {
            self.primary_account = Some(name);
        }
    }

    // Resolve an account by name, or the primary account when `name` is None.
    pub fn account(&self, name: Option<&str>) -> Result<Account> {
        name.map_or_else(
            || Ok(self.primary()),
            |name| {
                self.accounts()
                    .into_iter()
                    .find(|a| a.name == name)
                    .ok_or_else(|| Error::UnknownAccount {
                        name: name.to_string(),
                    })
            },
        )
    }

    // ---- credential_source resolution ---------------------------------------

    // The accounts whose master password lives in `source`'s vault
    // (`unlock.credentials.account == source`) and that may be unlocked
    // without being asked to (`unlock.policy` isn't `never`). Only direct
    // followers: unlocking one of them is what finds its own followers.
    pub fn credential_followers(&self, source: &str) -> Vec<String> {
        self.accounts()
            .iter()
            .filter(|account| {
                account.unlock.policy != UnlockPolicy::Never
                    && account.unlock.credentials.as_ref().is_some_and(
                        |credentials| credentials.account == source,
                    )
            })
            .map(|account| account.name.clone())
            .collect()
    }

    // Walk the `credential_source` chain starting at account `start`,
    // returning the ordered list of account names visited (starting with
    // `start` itself) up to the first account that has no `credential_source`
    // (the one that must ultimately be unlocked via pinentry). Pure account-
    // graph validation only -- no vault access.
    //
    // Fails clearly, rather than looping forever or overflowing the stack, on
    // a self-reference (an account's `credential_source` naming itself), a
    // cycle (A depends on B depends on ... depends on A), or a
    // `credential_source` naming an account that doesn't exist. A chain can
    // never legitimately be longer than the number of configured accounts, so
    // that doubles as a max-depth guard even if the explicit checks below
    // somehow miss a malformed config.
    pub fn credential_source_chain(
        &self,
        start: &str,
    ) -> Result<Vec<String>> {
        let accounts = self.accounts();
        let max_depth = accounts.len().max(1);
        let mut chain = vec![start.to_string()];
        let mut current = start.to_string();

        loop {
            let account = accounts
                .iter()
                .find(|a| a.name == current)
                .ok_or_else(|| Error::UnknownAccount {
                    name: current.clone(),
                })?;
            let Some(source) = &account.unlock.credentials else {
                break;
            };
            if source.account == account.name {
                return Err(Error::CredentialSourceSelfReference {
                    name: account.name.clone(),
                });
            }
            if chain.contains(&source.account) || chain.len() > max_depth {
                return Err(Error::CredentialSourceCycle {
                    name: start.to_string(),
                });
            }
            chain.push(source.account.clone());
            current = source.account.clone();
        }

        Ok(chain)
    }

    // ---- URL helpers (delegate to the primary account) ---------------------

    pub fn base_url(&self) -> Result<String> {
        self.primary().base_url()
    }

    pub fn identity_url(&self) -> Result<String> {
        self.primary().identity_url()
    }

    pub fn ui_url(&self) -> Result<String> {
        self.primary().ui_url()
    }

    pub fn notifications_url(&self) -> Result<String> {
        self.primary().notifications_url()
    }

    pub fn client_cert_path(&self) -> Option<std::path::PathBuf> {
        self.primary().client_cert_path
    }

    pub fn server_name(&self) -> Result<String> {
        self.primary().server_name()
    }
}

fn parse_config(contents: &str, file: &std::path::Path) -> Result<Config> {
    if file.extension().and_then(std::ffi::OsStr::to_str) == Some("yaml") {
        serde_yaml::from_str(contents).map_err(|source| {
            Error::LoadConfigYaml {
                source,
                file: file.to_path_buf(),
            }
        })
    } else {
        serde_json::from_str(contents).map_err(|source| {
            Error::LoadConfigJson {
                source,
                file: file.to_path_buf(),
            }
        })
    }
}

impl Account {
    // Whether this account should be skipped for `ctx`: either `ctx` itself
    // or the magic `ExcludeContext::All` is in `exclude_from`.
    pub fn excluded_from(&self, ctx: ExcludeContext) -> bool {
        self.exclude_from.contains(&ctx)
            || self.exclude_from.contains(&ExcludeContext::All)
    }

    pub fn base_url(&self) -> Result<String> {
        Ok(
            SecretString::resolve_opt(self.base_url.as_ref())?.map_or_else(
                || "https://api.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://api.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/api")
                    }
                },
            ),
        )
    }

    pub fn identity_url(&self) -> Result<String> {
        if let Some(url) = &self.identity_url {
            return url.resolve();
        }
        Ok(
            SecretString::resolve_opt(self.base_url.as_ref())?.map_or_else(
                || "https://identity.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://identity.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/identity")
                    }
                },
            ),
        )
    }

    pub fn ui_url(&self) -> Result<String> {
        if let Some(url) = &self.ui_url {
            return url.resolve();
        }
        Ok(
            SecretString::resolve_opt(self.base_url.as_ref())?.map_or_else(
                || "https://vault.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://vault.bitwarden.eu".to_string()
                    } else {
                        clean_url.to_string()
                    }
                },
            ),
        )
    }

    pub fn notifications_url(&self) -> Result<String> {
        if let Some(url) = &self.notifications_url {
            return url.resolve();
        }
        Ok(
            SecretString::resolve_opt(self.base_url.as_ref())?.map_or_else(
                || "https://notifications.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://notifications.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/notifications")
                    }
                },
            ),
        )
    }

    // A stable identifier for this account's server, used to key the local
    // db file. Resolves a file-based `base_url` so the db path is keyed by
    // the real server URL rather than a secret file's path.
    pub fn server_name(&self) -> Result<String> {
        Ok(SecretString::resolve_opt(self.base_url.as_ref())?
            .unwrap_or_else(|| "default".to_string()))
    }
}

pub async fn device_id(config: &Config) -> Result<String> {
    let file = crate::dirs::device_id_file();
    if let Ok(mut fh) = tokio::fs::File::open(&file).await {
        let mut s = String::new();
        fh.read_to_string(&mut s)
            .await
            .map_err(|e| Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            })?;
        Ok(s.trim().to_string())
    } else {
        let id = config.device_id.as_ref().map_or_else(
            || uuid::Uuid::new_v4().hyphenated().to_string(),
            String::to_string,
        );
        // 0600: the device id is used in login requests; keep it private.
        let mut fh = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file)
            .await
            .map_err(|e| Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            })?;
        fh.write_all(id.as_bytes()).await.map_err(|e| {
            Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            }
        })?;
        Ok(id)
    }
}

#[cfg(test)]
mod test {
    use super::{
        parse_config, Account, ClipboardMechanism, Config, CredentialSource,
        Error, ExcludeContext, ItemAlias, SecretString, UnlockFingerprint,
        UnlockPolicy,
    };

    fn named(name: &str, email: &str) -> Account {
        Account {
            name: name.to_string(),
            email: Some(SecretString::Literal(email.to_string())),
            ..Account::default()
        }
    }

    // A legacy config (top-level fields, no `accounts`) is seen as a single
    // implicit "default" account, and the URL helpers still resolve.
    #[test]
    fn legacy_config_synthesizes_default_account() {
        let mut c = Config::new();
        c.email = Some(SecretString::Literal("me@x.com".to_string()));
        c.base_url = Some(SecretString::Literal(
            "https://vault.example.com".to_string(),
        ));

        let accounts = c.accounts();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].name, "default");
        assert_eq!(c.primary_account_name(), "default");
        assert_eq!(
            c.primary()
                .email
                .as_ref()
                .map(|s| s.resolve().unwrap())
                .as_deref(),
            Some("me@x.com")
        );
        assert_eq!(c.base_url().unwrap(), "https://vault.example.com/api");
    }

    // With no `primary_account` set, the first account is primary.
    #[test]
    fn primary_defaults_to_first_account() {
        let mut c = Config::new();
        c.accounts =
            vec![named("personal", "a@x.com"), named("work", "b@co.com")];

        assert_eq!(c.primary_account_name(), "personal");
        assert_eq!(
            c.account(Some("work"))
                .unwrap()
                .email
                .as_ref()
                .map(|s| s.resolve().unwrap())
                .as_deref(),
            Some("b@co.com")
        );
        assert_eq!(c.account(None).unwrap().name, "personal");
        assert!(c.account(Some("nope")).is_err());
    }

    // An explicit `primary_account` overrides the first-account default.
    #[test]
    fn explicit_primary_account_wins() {
        let mut c = Config::new();
        c.accounts =
            vec![named("personal", "a@x.com"), named("work", "b@co.com")];
        c.primary_account = Some("work".to_string());
        assert_eq!(c.primary().name, "work");
    }

    // migrate_legacy folds top-level fields into a "default" account and clears
    // them, and is a no-op once accounts exist.
    #[test]
    fn migrate_legacy_moves_fields_into_default_account() {
        let mut c = Config::new();
        c.email = Some(SecretString::Literal("me@x.com".to_string()));
        c.base_url = Some(SecretString::Literal(
            "https://vault.example.com".to_string(),
        ));
        c.migrate_legacy();

        assert_eq!(c.accounts.len(), 1);
        assert_eq!(c.accounts[0].name, "default");
        assert_eq!(
            c.accounts[0]
                .email
                .as_ref()
                .map(|s| s.resolve().unwrap())
                .as_deref(),
            Some("me@x.com")
        );
        assert_eq!(c.primary_account.as_deref(), Some("default"));
        // Legacy fields are cleared so we don't shadow the account.
        assert!(c.email.is_none());
        assert!(c.base_url.is_none());

        // Idempotent: a second call adds nothing.
        c.migrate_legacy();
        assert_eq!(c.accounts.len(), 1);
    }

    // The accounts that follow an unlocked one are the ones whose credential
    // source names it, in config order, without those that opt out.
    #[test]
    fn credential_followers_are_direct_followers_that_may_be_unlocked() {
        let follow = |name: &str, source: &str, policy: UnlockPolicy| {
            let mut account = named(name, &format!("{name}@x.com"));
            account.unlock.credentials = Some(CredentialSource {
                account: source.to_string(),
                item: None,
            });
            account.unlock.policy = policy;
            account
        };
        let mut c = Config::new();
        c.accounts = vec![
            named("personal", "a@x.com"),
            follow("work", "personal", UnlockPolicy::OnDemand),
            follow("shared", "personal", UnlockPolicy::Always),
            follow("private", "personal", UnlockPolicy::Never),
            follow("nested", "work", UnlockPolicy::OnDemand),
            named("standalone", "s@x.com"),
        ];
        assert_eq!(
            c.credential_followers("personal"),
            vec!["work".to_string(), "shared".to_string()]
        );
        assert_eq!(
            c.credential_followers("work"),
            vec!["nested".to_string()]
        );
        assert_eq!(c.credential_followers("nested"), Vec::<String>::new());
        assert_eq!(
            c.credential_followers("standalone"),
            Vec::<String>::new()
        );
        assert_eq!(c.credential_followers("unknown"), Vec::<String>::new());
    }

    // A chain with no `credential_source` at all is just the start account.
    #[test]
    fn credential_source_chain_trivial_with_no_source() {
        let mut c = Config::new();
        c.accounts = vec![named("personal", "a@x.com")];
        assert_eq!(
            c.credential_source_chain("personal").unwrap(),
            vec!["personal".to_string()]
        );
    }

    // A valid chain (work's password lives in personal's vault, and personal
    // has no further source) resolves to the full ordered chain.
    #[test]
    fn credential_source_chain_resolves_valid_chain() {
        let mut c = Config::new();
        let mut work = named("work", "b@co.com");
        work.unlock.credentials = Some(CredentialSource {
            account: "personal".to_string(),
            item: Some("work login".to_string()),
        });
        c.accounts = vec![named("personal", "a@x.com"), work];

        assert_eq!(
            c.credential_source_chain("work").unwrap(),
            vec!["work".to_string(), "personal".to_string()]
        );
    }

    // An account whose `credential_source` names itself is rejected rather
    // than looping forever.
    #[test]
    fn credential_source_chain_rejects_self_reference() {
        let mut c = Config::new();
        let mut work = named("work", "b@co.com");
        work.unlock.credentials = Some(CredentialSource {
            account: "work".to_string(),
            item: Some("whoops".to_string()),
        });
        c.accounts = vec![work];

        assert!(matches!(
            c.credential_source_chain("work"),
            Err(Error::CredentialSourceSelfReference { name }) if name == "work"
        ));
    }

    // A cycle across several accounts (a -> b -> c -> a) is detected rather
    // than recursing forever or overflowing the stack.
    #[test]
    fn credential_source_chain_rejects_cycle() {
        let mut c = Config::new();
        let mut a = named("a", "a@x.com");
        a.unlock.credentials = Some(CredentialSource {
            account: "b".to_string(),
            item: Some("e".to_string()),
        });
        let mut b = named("b", "b@x.com");
        b.unlock.credentials = Some(CredentialSource {
            account: "c".to_string(),
            item: Some("e".to_string()),
        });
        let mut cc = named("c", "c@x.com");
        cc.unlock.credentials = Some(CredentialSource {
            account: "a".to_string(),
            item: Some("e".to_string()),
        });
        c.accounts = vec![a, b, cc];

        assert!(matches!(
            c.credential_source_chain("a"),
            Err(Error::CredentialSourceCycle { name }) if name == "a"
        ));
    }

    // A `credential_source` naming an account that doesn't exist fails
    // clearly instead of panicking.
    #[test]
    fn credential_source_chain_rejects_unknown_account() {
        let mut c = Config::new();
        let mut work = named("work", "b@co.com");
        work.unlock.credentials = Some(CredentialSource {
            account: "nonexistent".to_string(),
            item: Some("e".to_string()),
        });
        c.accounts = vec![work];

        assert!(matches!(
            c.credential_source_chain("work"),
            Err(Error::UnknownAccount { name }) if name == "nonexistent"
        ));
    }

    #[test]
    fn credential_source_deserializes_legacy_entry_key_as_item() {
        let source: CredentialSource = serde_json::from_str(
            r#"{"account":"personal","entry":"work login"}"#,
        )
        .unwrap();
        assert_eq!(source.account, "personal");
        assert_eq!(source.item.as_deref(), Some("work login"));
    }

    // An account with an empty `exclude_from` isn't excluded from anything.
    #[test]
    fn excluded_from_is_false_by_default() {
        let a = named("work", "b@co.com");
        assert!(!a.excluded_from(ExcludeContext::List));
        assert!(!a.excluded_from(ExcludeContext::Tui));
    }

    // `exclude_from` only excludes the specific contexts it names.
    #[test]
    fn excluded_from_checks_only_the_listed_contexts() {
        let mut a = named("work", "b@co.com");
        a.exclude_from = vec![ExcludeContext::List, ExcludeContext::Search];
        assert!(a.excluded_from(ExcludeContext::List));
        assert!(a.excluded_from(ExcludeContext::Search));
        assert!(!a.excluded_from(ExcludeContext::Tui));
        assert!(!a.excluded_from(ExcludeContext::Get));
    }

    // The magic `all` value excludes from every context, not just the ones
    // spelled out alongside it.
    #[test]
    fn excluded_from_all_covers_every_context() {
        let mut a = named("work", "b@co.com");
        a.exclude_from = vec![ExcludeContext::All];
        for ctx in [
            ExcludeContext::List,
            ExcludeContext::Search,
            ExcludeContext::Get,
            ExcludeContext::Show,
            ExcludeContext::Code,
            ExcludeContext::Sync,
            ExcludeContext::Unlock,
            ExcludeContext::Tui,
        ] {
            assert!(a.excluded_from(ctx));
        }
    }

    // A config with no `clipboard` key at all (e.g. one written before this
    // option existed) still deserializes, defaulting to `Auto`.
    #[test]
    fn clipboard_mechanism_defaults_to_auto_when_absent() {
        let c: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(c.clipboard, ClipboardMechanism::Auto);
    }

    // Each variant round-trips through its documented kebab-case JSON
    // spelling (what `config.json` actually contains, and what `rbw config
    // edit` shows/accepts).
    #[test]
    fn clipboard_mechanism_json_round_trips() {
        for (mechanism, json) in [
            (ClipboardMechanism::Auto, "\"auto\""),
            (ClipboardMechanism::System, "\"system\""),
            (ClipboardMechanism::Osc52, "\"osc52\""),
        ] {
            assert_eq!(serde_json::to_string(&mechanism).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<ClipboardMechanism>(json).unwrap(),
                mechanism
            );
        }
    }

    // `None`, `"primary"`, and `"default"` all resolve an alias to the
    // primary account; any other string names an account directly.
    #[test]
    fn item_alias_account_name_resolves_sentinels_to_primary() {
        let mut c = Config::new();
        c.accounts =
            vec![named("personal", "a@x.com"), named("work", "b@co.com")];
        c.primary_account = Some("work".to_string());

        let unset = ItemAlias {
            alias: vec!["a".to_string()],
            item: "x".to_string(),
            ..ItemAlias::default()
        };
        let primary = ItemAlias {
            alias: vec!["a".to_string()],
            account: Some("primary".to_string()),
            item: "x".to_string(),
            ..ItemAlias::default()
        };
        let default = ItemAlias {
            alias: vec!["a".to_string()],
            account: Some("default".to_string()),
            item: "x".to_string(),
            ..ItemAlias::default()
        };
        let explicit = ItemAlias {
            alias: vec!["a".to_string()],
            account: Some("personal".to_string()),
            item: "x".to_string(),
            ..ItemAlias::default()
        };

        assert_eq!(unset.account_name(&c), "work");
        assert_eq!(primary.account_name(&c), "work");
        assert_eq!(default.account_name(&c), "work");
        assert_eq!(explicit.account_name(&c), "personal");
    }

    #[test]
    fn aliases_deserialize_from_yaml() {
        let config = parse_config(
            "aliases:\n  - alias: gpg\n    account: work\n    item: GPG key\n    field: passphrase\n    collection: Personal\n    org: Acme\n",
            std::path::Path::new("config.yaml"),
        )
        .unwrap();
        let alias = config.find_alias("gpg").unwrap();
        assert_eq!(alias.account.as_deref(), Some("work"));
        assert_eq!(alias.item, "GPG key");
        assert_eq!(alias.field.as_deref(), Some("passphrase"));
        assert_eq!(alias.collection.as_deref(), Some("Personal"));
        assert_eq!(alias.org.as_deref(), Some("Acme"));
    }

    // `collection`/`org` are optional and omitted entirely from a minimal
    // alias.
    #[test]
    fn aliases_collection_and_org_are_optional() {
        let config = parse_config(
            "aliases:\n  - alias: gpg\n    item: GPG key\n",
            std::path::Path::new("config.yaml"),
        )
        .unwrap();
        let alias = config.find_alias("gpg").unwrap();
        assert!(alias.collection.is_none());
        assert!(alias.org.is_none());
    }

    // `alias` can be a list of names sharing the same target item, each of
    // which resolves independently.
    #[test]
    fn aliases_alias_field_accepts_list_of_names() {
        let config = parse_config(
            "aliases:\n  - alias: [gpg, gnupg]\n    item: GPG key\n",
            std::path::Path::new("config.yaml"),
        )
        .unwrap();
        assert_eq!(config.find_alias("gpg").unwrap().item, "GPG key");
        assert_eq!(config.find_alias("gnupg").unwrap().item, "GPG key");
        assert!(config.find_alias("unknown").is_none());
    }

    // A config with no `aliases` key at all still deserializes, defaulting
    // to an empty list, and an empty list is skipped on serialization.
    #[test]
    fn aliases_default_to_empty_and_are_skipped_when_empty() {
        let c: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(c.aliases.len(), 0);
        let yaml = serde_yaml::to_string(&c).unwrap();
        assert!(!yaml.contains("aliases"));
    }

    // The clipboard clears after 30 seconds unless configured; `0` turns it
    // off, and the default isn't written back out.
    #[test]
    fn clipboard_clear_after_defaults_to_thirty_seconds() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert_eq!(config.clipboard_clear_after, None);
        assert_eq!(config.clipboard_clear_after_secs(), 30);
        assert!(!serde_yaml::to_string(&config)
            .unwrap()
            .contains("clipboardClearAfter"));

        let config: Config =
            serde_yaml::from_str("clipboardClearAfter: 0\n").unwrap();
        assert_eq!(config.clipboard_clear_after_secs(), 0);
        assert!(serde_yaml::to_string(&config)
            .unwrap()
            .contains("clipboardClearAfter: 0"));

        let config: Config =
            serde_yaml::from_str("clipboardClearAfter: 90\n").unwrap();
        assert_eq!(config.clipboard_clear_after_secs(), 90);
    }

    #[test]
    fn config_yaml_deserializes() {
        let config = parse_config(
            "clipboard: osc52\nagent:\n  syncInterval: 42\n  lockTimeout: 120\n\npinentry:\n  command: pinentry\n  timeout: 300\ntui:\n  lockTimeout: 10\nhide:\n  archived: false\n  trashed: true\n",
            std::path::Path::new("config.yaml"),
        )
        .unwrap();
        assert_eq!(config.clipboard, ClipboardMechanism::Osc52);
        assert_eq!(config.agent.sync_interval, 42);
        assert_eq!(config.agent.lock_timeout, 120);
        assert_eq!(config.pinentry.command, "pinentry");
        assert_eq!(config.pinentry.timeout, 300);
        assert_eq!(config.tui.lock_timeout, 10);
        assert!(!config.hide.archived);
        assert!(config.hide.trashed);
    }

    #[test]
    fn audit_config_defaults_and_validates_retention() {
        let config: Config = serde_yaml::from_str("{}").unwrap();
        assert!(config.audit.enabled);
        assert_eq!(config.audit.retention_days, 15);

        let config: Config = serde_yaml::from_str(
            "audit:\n  enabled: false\n  retentionDays: 30\n",
        )
        .unwrap();
        assert!(!config.audit.enabled);
        assert_eq!(config.audit.retention_days, 30);
        assert!(config.audit.validate().is_ok());

        let config: Config =
            serde_yaml::from_str("audit:\n  retentionDays: 0\n").unwrap();
        assert!(matches!(
            config.audit.validate(),
            Err(Error::ConfigInvalidAuditRetention { days: 0 })
        ));
    }

    #[test]
    fn config_yaml_serializes_grouped_camel_case() {
        let mut config = Config::new();
        config.agent.sync_interval = 42;
        config.pinentry.command = "pinentry-curses".to_string();
        config.tui.lock_timeout = 10;
        config
            .tui
            .keys
            .insert("forceQuit".to_string(), vec!["alt-Q".to_string()]);
        config.hide.archived = false;
        config.termux.key_alias = Some("rbw-personal".to_string());
        config.password_gen.no_symbols = true;

        let yaml = serde_yaml::to_string(&config).unwrap();
        assert!(yaml.contains("syncInterval: 42"));
        assert!(yaml.contains("command: pinentry-curses"));
        assert!(yaml.contains("lockTimeout: 10"));
        assert!(yaml.contains("forceQuit:"));
        assert!(yaml.contains("keyAlias: rbw-personal"));
        assert!(yaml.contains("noSymbols: true"));
        assert!(yaml.contains("archived: false"));
        assert!(!yaml.contains("sync_interval"));
        assert!(!yaml.contains("tui_keybindings"));
        assert!(!yaml.contains("hide_archived"));
    }

    // A bare string deserializes to `Literal` and resolves to itself,
    // unchanged.
    #[test]
    fn secret_string_literal_resolves_to_itself() {
        let s: SecretString = serde_json::from_str("\"hunter2\"").unwrap();
        assert_eq!(s, SecretString::Literal("hunter2".to_string()));
        assert_eq!(s.resolve().unwrap(), "hunter2");
    }

    // `{file: ...}` deserializes to `File` and resolves to the referenced
    // file's contents, with exactly one trailing newline stripped (matching
    // how sops-nix and most other secret-management tools write files).
    #[test]
    fn secret_string_file_resolves_and_trims_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "hunter2\n\n").unwrap();

        let json = format!("{{\"file\": {:?}}}", path.to_str().unwrap());
        let s: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(s, SecretString::File(path));
        // Only the final newline is stripped, not every trailing newline.
        assert_eq!(s.resolve().unwrap(), "hunter2\n");
    }

    // Resolving a `File` variant whose path doesn't exist fails clearly
    // instead of panicking, so a config referencing a not-yet-decrypted
    // secret produces a normal `Result::Err` at the point of use.
    #[test]
    fn secret_string_file_missing_fails_clearly() {
        let s = SecretString::File(std::path::PathBuf::from(
            "/nonexistent/path/to/secret",
        ));
        assert!(matches!(s.resolve(), Err(Error::LoadSecretFile { .. })));
    }

    // `SecretString` serializes back to the same shape it was deserialized
    // from -- a `Literal` as a bare string, a `File` as a `{file: ...}`
    // mapping -- so a config referencing a secret file never gets its
    // reference silently replaced by the resolved value on save.
    #[test]
    fn secret_string_round_trips_through_yaml() {
        let literal = SecretString::Literal("hunter2".to_string());
        let literal_yaml = serde_yaml::to_string(&literal).unwrap();
        assert_eq!(literal_yaml.trim(), "hunter2");
        assert_eq!(
            serde_yaml::from_str::<SecretString>(&literal_yaml).unwrap(),
            literal
        );

        let file =
            SecretString::File(std::path::PathBuf::from("/run/secret"));
        let file_yaml = serde_yaml::to_string(&file).unwrap();
        assert!(file_yaml.contains("file: /run/secret"));
        assert_eq!(
            serde_yaml::from_str::<SecretString>(&file_yaml).unwrap(),
            file
        );
    }

    // An account's `base_url` (and, by extension, `identity_url`/`ui_url`/
    // `notifications_url`/`server_name`, which all fall back to it) can be
    // sourced from a file instead of a literal value.
    #[test]
    fn account_base_url_resolves_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base_url");
        std::fs::write(&path, "https://vault.example.com\n").unwrap();

        let account = Account {
            name: "work".to_string(),
            base_url: Some(SecretString::File(path)),
            ..Account::default()
        };
        assert_eq!(
            account.base_url().unwrap(),
            "https://vault.example.com/api"
        );
        assert_eq!(
            account.server_name().unwrap(),
            "https://vault.example.com"
        );
    }

    #[test]
    fn fingerprint_policy_skips_over_ssh_unless_always() {
        use UnlockFingerprint::{Always, Auto, Never};
        // (policy, bypass, remote) -> skip the scan
        for (policy, bypass, remote, skip) in [
            (Auto, false, false, false),
            (Auto, false, true, true),
            (Auto, true, false, true),
            (Always, false, true, false),
            (Always, true, true, true),
            (Never, false, false, true),
        ] {
            assert_eq!(
                policy.skips_scan(bypass, remote),
                skip,
                "{policy:?} bypass={bypass} remote={remote}"
            );
        }
    }

    #[test]
    fn only_the_ssh_skip_is_announced() {
        use UnlockFingerprint::{Always, Auto, Never};
        assert!(Auto.skipped_for_ssh(false, true));
        assert!(!Auto.skipped_for_ssh(false, false));
        // Asked for, by flag or setting: no need to explain.
        assert!(!Auto.skipped_for_ssh(true, true));
        assert!(!Never.skipped_for_ssh(false, true));
        assert!(!Always.skipped_for_ssh(false, true));
    }

    #[test]
    fn fingerprint_policy_round_trips_and_defaults_to_auto() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(config.unlock_fingerprint, UnlockFingerprint::Auto);
        assert!(!serde_json::to_string(&config)
            .unwrap()
            .contains("unlockFingerprint"));
        let config: Config =
            serde_json::from_str(r#"{"unlockFingerprint":"never"}"#).unwrap();
        assert_eq!(config.unlock_fingerprint, UnlockFingerprint::Never);
        assert!(serde_json::to_string(&config)
            .unwrap()
            .contains(r#""unlockFingerprint":"never""#));
    }

    #[test]
    fn glob_match_wildcards() {
        use super::glob_match;
        assert!(glob_match("github", "GitHub"));
        assert!(glob_match("work-*", "work-laptop"));
        assert!(glob_match("work-*", "work-"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("SSH/*", "ssh/active/nested"));
        assert!(glob_match("k?y", "key"));
        assert!(glob_match("*a*b", "xxaxxb"));
        assert!(!glob_match("work-*", "homework-key"));
        assert!(!glob_match("k?y", "ky"));
        assert!(!glob_match("github", "github2"));
        assert!(!glob_match("", ""));
        assert!(!glob_match("", "x"));
    }

    #[test]
    fn ssh_agent_selection() {
        use super::SshAgentConfig;
        let all = SshAgentConfig::default();
        assert!(all.serves_all());

        let config = SshAgentConfig {
            keys: vec![
                "github".to_string(),
                "work-*".to_string(),
                "6F0F2F4C-0000-4000-8000-000000000001".to_string(),
            ],
            folders: vec!["SSH/active".to_string()],
            field: None,
        };
        assert!(!config.serves_all());
        assert!(config.key_selected("x", Some("GitHub")));
        assert!(config.key_selected("x", Some("work-laptop")));
        assert!(
            config.key_selected("6f0f2f4c-0000-4000-8000-000000000001", None)
        );
        assert!(!config.key_selected("x", Some("personal")));
        assert!(!config.key_selected("x", None));
        assert!(config.folder_selected(Some("ssh/active")));
        assert!(!config.folder_selected(Some("SSH/archive")));
        assert!(!config.folder_selected(None));

        let field_only = SshAgentConfig {
            field: Some("present-ssh-agent".to_string()),
            ..SshAgentConfig::default()
        };
        assert!(!field_only.serves_all());
        assert!(!field_only.key_selected("x", Some("github")));
        assert!(!field_only.folder_selected(Some("SSH")));
    }

    #[test]
    fn ssh_agent_field_needs_explicit_true() {
        use super::SshAgentConfig;
        for value in ["true", "TRUE", " yes ", "1", "on"] {
            assert!(SshAgentConfig::field_value_selects(value), "{value}");
        }
        for value in ["", "false", "no", "0", "off", "n", "disabled", "y"] {
            assert!(!SshAgentConfig::field_value_selects(value), "{value}");
        }
    }

    #[test]
    fn ssh_agent_config_round_trips_and_defaults_away() {
        let file = std::path::Path::new("config.yaml");
        let config = parse_config(
            "sshAgent:\n  keys: [github, \"work-*\"]\n  folders: [SSH/active]\n  field: present-ssh-agent\n",
            file,
        )
        .unwrap();
        assert_eq!(config.ssh_agent.keys, ["github", "work-*"]);
        assert_eq!(config.ssh_agent.folders, ["SSH/active"]);
        assert_eq!(
            config.ssh_agent.field.as_deref(),
            Some("present-ssh-agent")
        );
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains(r#""sshAgent":{"keys":["github","work-*"]"#));

        let empty = parse_config("{}\n", file).unwrap();
        assert!(empty.ssh_agent.serves_all());
        assert!(!serde_json::to_string(&empty).unwrap().contains("sshAgent"));
    }
}
