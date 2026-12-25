use super::*;

// What we know about one account without prompting for anything: config,
// whether the agent holds its keys, and a summary of the local database.
struct AccountStatus {
    name: String,
    primary: bool,
    color: Option<String>,
    email: Option<String>,
    server: Option<String>,
    unlocked: bool,
    unlock_policy: String,
    logged_in: bool,
    synced_at: Option<std::time::SystemTime>,
    items: Option<usize>,
    items_by_type: std::collections::BTreeMap<&'static str, usize>,
    trashed_items: usize,
    folders: usize,
    collections: usize,
    organizations: usize,
}

// Other rbw-agent processes of this user than `own`: another profile's, or
// one started without `XDG_RUNTIME_DIR` (cron, ssh, a service) before rbw
// found the session's runtime directory, with a separate socket and its own
// unlock state. Linux only (`/proc`).
fn other_agent_pids(own: Option<u32>) -> Vec<u32> {
    #[cfg(target_os = "linux")]
    {
        let uid = rustix::process::getuid().as_raw().to_string();
        let mut pids = std::fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                entry.ok()?.file_name().to_str()?.parse().ok()
            })
            .filter(|pid: &u32| Some(*pid) != own)
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .is_ok_and(|comm| {
                        let comm = comm.trim_end();
                        comm == "rbw-agent" || comm.starts_with(".rbw-agent")
                    })
            })
            .filter(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/status"))
                    .is_ok_and(|status| {
                        status.lines().any(|line| {
                            line.strip_prefix("Uid:").is_some_and(|ids| {
                                ids.split_whitespace().next() == Some(&uid)
                            })
                        })
                    })
            })
            .collect::<Vec<_>>();
        pids.sort_unstable();
        pids
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = own;
        Vec::new()
    }
}

fn other_agents_text(pids: &[u32]) -> String {
    let list = |sep: &str| {
        pids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(sep)
    };
    format!(
        "{} other rbw-agent{} running (pid {}): another profile, or started \
         without XDG_RUNTIME_DIR with its own unlock; `kill {}` stops {}",
        pids.len(),
        if pids.len() == 1 { "" } else { "s" },
        list(", "),
        list(" "),
        if pids.len() == 1 { "it" } else { "them" },
    )
}

#[test]
fn other_agents_text_gives_a_runnable_kill_command() {
    assert!(other_agents_text(&[7]).contains("(pid 7)"));
    assert!(other_agents_text(&[7]).contains("`kill 7` stops it"));
    let two = other_agents_text(&[7, 9]);
    assert!(two.starts_with("2 other rbw-agents running (pid 7, 9)"));
    assert!(two.contains("`kill 7 9` stops them"));
}

fn agent_pid_if_running() -> Option<u32> {
    let pid = std::fs::read_to_string(rbw::dirs::pid_file()).ok()?;
    let pid: i32 = pid.trim().parse().ok()?;
    let raw = rustix::process::Pid::from_raw(pid)?;
    rustix::process::test_kill_process(raw)
        .is_ok()
        .then_some(pid.unsigned_abs())
}

// rbw-agent's SSH agent: whether its socket takes connections, and
// whether this shell's `SSH_AUTH_SOCK` points at it.
struct SshAgentStatus {
    socket: std::path::PathBuf,
    listening: bool,
    in_use: bool,
}

fn ssh_agent_status(agent_running: bool) -> SshAgentStatus {
    let socket = rbw::dirs::ssh_agent_socket_file();
    let listening = agent_running
        && std::os::unix::net::UnixStream::connect(&socket).is_ok();
    let in_use = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|sock| {
        let sock = std::path::PathBuf::from(sock);
        sock == socket
            || std::fs::canonicalize(&sock).ok()
                == std::fs::canonicalize(&socket)
                    .ok()
                    .filter(|_| sock.exists())
    });
    SshAgentStatus {
        socket,
        listening,
        in_use,
    }
}

// One of rbw-agent's virtual OpenPGP cards: the key it holds and whether
// pcscd (vpcd) is connected to its port.
struct GpgCardStatus {
    port: u16,
    holder: String,
    fingerprints: Vec<String>,
    listening: bool,
    connected: bool,
}

// The TCP sockets on 127.0.0.1:`port`: (listening, connected), from
// /proc/net/tcp; Linux only. Read rather than connected to, as a connection
// would be taken for vpcd's.
fn local_port_state(port: u16) -> (bool, bool) {
    #[cfg(target_os = "linux")]
    {
        let local = format!("0100007F:{port:04X}");
        let table =
            std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        table.lines().skip(1).fold((false, false), |(l, e), line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(1) != Some(&local.as_str()) {
                return (l, e);
            }
            match fields.get(3).copied() {
                Some("0A") => (true, e),
                Some("01") => (l, true),
                _ => (l, e),
            }
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = port;
        (false, false)
    }
}

fn gpg_card_status(config: &rbw::config::Config) -> Vec<GpgCardStatus> {
    if !config.gpg_card.enable {
        return Vec::new();
    }
    let cards: Vec<rbw::openpgp_card::CardInfo> =
        std::fs::read(rbw::dirs::gpg_cards_file())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();
    let base = config.gpg_card.port();
    cards
        .iter()
        .take(usize::from(config.gpg_card.cards()))
        .zip(0u16..)
        .map(|(card, offset)| {
            let port = base.saturating_add(offset);
            let (listening, connected) = local_port_state(port);
            GpgCardStatus {
                port,
                holder: card.holder.clone(),
                fingerprints: card
                    .slots
                    .iter()
                    .flatten()
                    .map(|part| rbw::gpg::hex(&part.fingerprint))
                    .collect(),
                listening,
                connected,
            }
        })
        .collect()
}

fn ssh_summary(ssh: &SshAgentStatus, c: bool) -> String {
    if !ssh.listening {
        return style::danger("not listening", c);
    }
    if ssh.in_use {
        format!(
            "{} {}",
            style::success("listening", c),
            style::dim("(SSH_AUTH_SOCK)", c)
        )
    } else {
        format!(
            "{} {}",
            style::success("listening", c),
            style::warning("(SSH_AUTH_SOCK points elsewhere)", c)
        )
    }
}

fn gpg_summary(enabled: bool, cards: &[GpgCardStatus], c: bool) -> String {
    if !enabled {
        return style::empty("disabled", c);
    }
    if cards.is_empty() {
        return style::warning("no cards yet (unlock or sync)", c);
    }
    let listening = cards.iter().filter(|card| card.listening).count();
    let connected = cards.iter().filter(|card| card.connected).count();
    let n = cards.len();
    let cards_text = format!("{n} card{}", if n == 1 { "" } else { "s" });
    if listening < n {
        style::danger(&format!("{cards_text}, {listening} listening"), c)
    } else if connected < n {
        format!(
            "{} {}",
            style::success(&cards_text, c),
            style::warning(
                &format!("({connected} of {n} connected to pcscd)"),
                c
            )
        )
    } else {
        format!(
            "{} {}",
            style::success(&cards_text, c),
            style::dim("(pcscd connected)", c)
        )
    }
}

#[test]
fn gpg_summary_says_what_is_missing() {
    let card = |listening, connected| GpgCardStatus {
        port: 35963,
        holder: String::new(),
        fingerprints: Vec::new(),
        listening,
        connected,
    };
    assert_eq!(gpg_summary(false, &[], false), "disabled");
    assert!(gpg_summary(true, &[], false).starts_with("no cards yet"));
    assert_eq!(
        gpg_summary(true, &[card(true, true)], false),
        "1 card (pcscd connected)"
    );
    assert_eq!(
        gpg_summary(true, &[card(true, true), card(true, false)], false),
        "2 cards (1 of 2 connected to pcscd)"
    );
    assert_eq!(
        gpg_summary(true, &[card(false, false)], false),
        "1 card, 0 listening"
    );
}

fn entry_type_name(data: &rbw::db::EntryData) -> &'static str {
    match data {
        rbw::db::EntryData::Login { .. } => "login",
        rbw::db::EntryData::Card { .. } => "card",
        rbw::db::EntryData::Identity { .. } => "identity",
        rbw::db::EntryData::SecureNote => "note",
        rbw::db::EntryData::SshKey { .. } => "ssh-key",
        rbw::db::EntryData::BankAccount(_) => "bank-account",
        rbw::db::EntryData::DriversLicense(_) => "drivers-license",
        rbw::db::EntryData::Passport(_) => "passport",
        rbw::db::EntryData::Unknown { .. } => "unsupported",
    }
}

fn account_status(
    account: &rbw::config::Account,
    primary: &str,
) -> AccountStatus {
    let email = account.email.as_ref().and_then(|v| v.resolve().ok());
    let server = account.server_name().ok();
    let unlocked = matches!(tui_account_unlocked(&account.name), Ok(true));
    let unlock_policy = serde_json::to_value(account.unlock.policy)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();

    let mut status = AccountStatus {
        name: account.name.clone(),
        primary: account.name == primary,
        color: account.color.clone(),
        email: email.clone(),
        server: server.clone(),
        unlocked,
        unlock_policy,
        logged_in: false,
        synced_at: None,
        items: None,
        items_by_type: std::collections::BTreeMap::new(),
        trashed_items: 0,
        folders: 0,
        collections: 0,
        organizations: 0,
    };

    let (Some(server), Some(email)) = (server, email) else {
        return status;
    };
    // The db file is only written by a login/sync, so its mtime is the
    // closest thing to a "last synced" time.
    status.synced_at = std::fs::metadata(rbw::dirs::db_file(&server, &email))
        .and_then(|m| m.modified())
        .ok();
    if let Ok(db) = rbw::db::Db::load(&server, &email) {
        status.logged_in = db.access_token.is_some();
        status.items = Some(db.entries.len());
        let mut folders = std::collections::HashSet::new();
        for entry in &db.entries {
            *status
                .items_by_type
                .entry(entry_type_name(&entry.data))
                .or_default() += 1;
            if entry.deleted {
                status.trashed_items += 1;
            }
            if let Some(folder) = &entry.folder_id {
                folders.insert(folder.clone());
            }
        }
        status.folders = folders.len();
        status.collections = db.collections.len();
        status.organizations = db.organizations.len();
    }
    status
}

// The account name in bold, in the account's configured `#rrggbb` color
// (truecolor) when it has a valid one.
fn account_name(account: &AccountStatus, c: bool) -> String {
    let rgb = account
        .color
        .as_deref()
        .filter(|color| rbw::config::is_hex_color(color))
        .and_then(|color| {
            let channel = |i: usize| u8::from_str_radix(&color[i..i + 2], 16);
            Some((channel(1).ok()?, channel(3).ok()?, channel(5).ok()?))
        });
    match rgb {
        Some((r, g, b)) => {
            style::paint_raw(&account.name, &format!("1;38;2;{r};{g};{b}"), c)
        }
        None => style::name(&account.name, c),
    }
}

fn ago(time: std::time::SystemTime) -> String {
    let elapsed = time.elapsed().unwrap_or_default();
    let elapsed = std::time::Duration::from_secs(elapsed.as_secs());
    format!("{} ago", rbw::timefmt::format_duration(elapsed))
}

// What to do about an agent this rbw can't use: an older one is replaced,
// but a newer one means this rbw is the stale side.
fn stale_agent_hint(version: u32) -> &'static str {
    if version > rbw::protocol::VERSION {
        "newer than this rbw; use the installed rbw"
    } else {
        "run `rbw stop-agent` and unlock again"
    }
}

// What to do about an agent that serves this rbw but is another version
// (usually one that outlived an upgrade, still running the old code).
fn other_agent_hint(version: u32) -> String {
    if version > rbw::protocol::VERSION {
        format!("not {}; this rbw is older", env!("CARGO_PKG_VERSION"))
    } else {
        format!(
            "not {}; restart it to update: `rbw agent restart`",
            env!("CARGO_PKG_VERSION")
        )
    }
}

// Why the vault was last locked, from the audit log: "the agent stopped:
// `rbw stop-agent` (2h 5m ago)".
fn lock_summary(lock: &rbw::audit::LastLock) -> String {
    rbw::timefmt::parse_rfc3339_weak(&lock.timestamp).map_or_else(
        |_| lock.describe(),
        |time| format!("{} ({})", lock.describe(), ago(time)),
    )
}

// `rbw status` without `--full`: rbw and its agent on one line, then one
// line per account, then why the vault was last locked if one is locked.
fn print_short(
    accounts: &[AccountStatus],
    pid: Option<u32>,
    stale_agent: Option<u32>,
    other_agent: Option<u32>,
    others: &[u32],
    last_lock: Option<&rbw::audit::LastLock>,
    c: bool,
) {
    // Only the state is painted, not the word "agent".
    let agent = match (pid, stale_agent, other_agent) {
        (None, _, _) => style::danger("not running", c),
        (Some(_), Some(version), _) => style::danger(
            &format!(
                "{} ({})",
                rbw::protocol::version_string(version),
                stale_agent_hint(version)
            ),
            c,
        ),
        (Some(pid), None, Some(version)) => style::warning(
            &format!(
                "{} running (pid {pid}; {})",
                rbw::protocol::version_string(version),
                other_agent_hint(version)
            ),
            c,
        ),
        (Some(pid), None, None) => format!(
            "{} {}",
            style::success("running", c),
            style::dim(&format!("(pid {pid})"), c)
        ),
    };
    println!(
        "{} {} {} agent {agent}",
        style::name("rbw", c),
        style::dim(env!("CARGO_PKG_VERSION"), c),
        style::dim("·", c)
    );
    println!();
    if accounts.is_empty() {
        println!("{}", style::empty("no accounts configured", c));
        return;
    }
    // Columns are padded before they are painted, so the escape codes don't
    // throw off the alignment.
    let width = |text: &str| text.chars().count();
    let name_width = accounts
        .iter()
        .map(|a| width(&a.name) + usize::from(a.primary))
        .max()
        .unwrap_or(0);
    let email_width = accounts
        .iter()
        .map(|a| a.email.as_deref().map_or(3, width))
        .max()
        .unwrap_or(0);
    // Item counts are right-aligned, so "items" lines up.
    let items_width = accounts
        .iter()
        .filter(|a| a.logged_in)
        .map(|a| a.items.unwrap_or_default().to_string().len())
        .max()
        .unwrap_or(0);
    for a in accounts {
        let marker = if a.primary { "*" } else { "" };
        let name_pad = " ".repeat(name_width - width(&a.name) - marker.len());
        let state = if a.unlocked {
            style::success("unlocked", c)
        } else {
            style::danger(&format!("{:<8}", "locked"), c)
        };
        let email = a.email.as_deref().unwrap_or("N/A");
        let email_pad = " ".repeat(email_width - width(email));
        let email = if a.email.is_some() {
            // Cyan, not the usual green for accounts: "unlocked" right
            // before it is green already.
            style::paint_raw(email, "36", c)
        } else {
            style::empty(email, c)
        };
        let vault = if a.logged_in {
            let items = a.items.unwrap_or_default();
            let synced = a.synced_at.map_or_else(
                || style::warning("never synced", c),
                |t| style::dim(&format!("synced {}", ago(t)), c),
            );
            format!(
                "{} {} {synced}",
                style::name(&format!("{items:>items_width$}"), c),
                style::dim(if items == 1 { "item ·" } else { "items ·" }, c)
            )
        } else {
            style::warning("not logged in", c)
        };
        println!(
            "{}{marker}{name_pad}  {state}  {email}{email_pad}  {vault}",
            account_name(a, c)
        );
    }
    if !others.is_empty() {
        println!("{}", style::warning(&other_agents_text(others), c));
    }
    if let Some(lock) = last_lock {
        println!(
            "{} {}",
            style::dim("last lock:", c),
            style::dim(&lock_summary(lock), c)
        );
    }
}

pub fn status(output: OutputMode, full: bool) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    let primary = config.primary_account_name();
    let pid = agent_pid_if_running();
    let api = rbw::remote_api::load_listener_status()
        .ok()
        .flatten()
        .filter(|status| Some(status.pid) == pid);
    let api_listening = api.as_ref().is_some_and(|status| status.listening);
    let api_error = api.as_ref().and_then(|status| status.error.as_deref());
    let mut api_addresses = Vec::new();
    if let Some(status) = api.as_ref().filter(|status| status.listening) {
        api_addresses.extend_from_slice(&status.addresses);
        // The agent omits the redundant address for one literal bind.
        if api_addresses.is_empty() {
            api_addresses
                .extend(status.listen.parse::<std::net::SocketAddr>());
        }
    }
    let others = other_agent_pids(pid);
    let ssh = ssh_agent_status(pid.is_some());
    let gpg_cards = if pid.is_some() {
        gpg_card_status(&config)
    } else {
        Vec::new()
    };
    // An agent from an older minor or another major (one that outlived an
    // upgrade) can't serve this rbw: shown in red so it's clear why commands
    // replace it, or why the browser extension says it's out of date. A
    // newer minor of the same major serves it (see `protocol::compatible`).
    let agent_version = pid.and_then(|_| crate::actions::version().ok());
    let stale_agent =
        agent_version.filter(|v| !rbw::protocol::compatible(*v));
    // Compatible, but not this version: it works, yet runs other code than
    // the rbw that was just installed (fixes included), so say so in yellow.
    let other_agent = agent_version.filter(|v| {
        rbw::protocol::compatible(*v) && *v != rbw::protocol::VERSION
    });
    let mut accounts = config
        .accounts()
        .iter()
        .map(|account| account_status(account, &primary))
        .collect::<Vec<_>>();
    // Primary first; the sort is stable, so the rest keep their config order.
    accounts.sort_by_key(|a| !a.primary);
    // The audit log doesn't record accounts, so this is the agent's most
    // recent lock; shown only while an account is locked.
    let last_lock = accounts
        .iter()
        .any(|a| !a.unlocked)
        .then(rbw::audit::last_lock)
        .flatten();

    if output_is_structured(output) {
        let accounts = accounts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "name": a.name,
                    "primary": a.primary,
                    "color": a.color,
                    "email": a.email,
                    "server": a.server,
                    "unlocked": a.unlocked,
                    "unlock_policy": a.unlock_policy,
                    "logged_in": a.logged_in,
                    "last_synced": a.synced_at.map(|t| {
                        rbw::timefmt::format_rfc3339_seconds(t)
                    }),
                    "items": a.items,
                    "items_by_type": a.items_by_type,
                    "trashed_items": a.trashed_items,
                    "folders": a.folders,
                    "collections": a.collections,
                    "organizations": a.organizations,
                })
            })
            .collect::<Vec<_>>();
        let out = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "profile": rbw::dirs::profile(),
            "config_file": rbw::dirs::config_file(),
            "agent": {
                "running": pid.is_some(),
                "pid": pid,
                "version": agent_version.map(rbw::protocol::version_string),
                "version_mismatch": stale_agent.is_some(),
                "version_differs": agent_version
                    .is_some_and(|v| v != rbw::protocol::VERSION),
                "socket": rbw::dirs::socket_file(),
                "other_pids": others,
                "lock_timeout": config.agent.lock_timeout,
                "sync_interval": config.agent.sync_interval,
                "api": {
                    "enabled": config.api.enabled,
                    "listening": api_listening,
                    "addresses": api_addresses,
                    "error": api_error,
                },
                "ssh_agent": {
                    "socket": ssh.socket,
                    "listening": ssh.listening,
                    "ssh_auth_sock": ssh.in_use,
                },
                "gpg_card": {
                    "enabled": config.gpg_card.enable,
                    "cards": gpg_cards.iter().map(|card| serde_json::json!({
                        "port": card.port,
                        "holder": card.holder,
                        "fingerprints": card.fingerprints,
                        "listening": card.listening,
                        "pcscd_connected": card.connected,
                    })).collect::<Vec<_>>(),
                },
            },
            "primary_account": primary,
            "accounts": accounts,
            "last_lock": last_lock.as_ref().map(|lock| serde_json::json!({
                "timestamp": lock.timestamp,
                "operation": lock.operation,
                "reason": lock.reason,
                "client": lock.client,
                "description": lock.describe(),
            })),
        });
        return write_serialized_pretty(
            &out,
            output,
            "failed to write status",
        );
    }

    let c = stdout_supports_color();
    let api_summary = if api_listening {
        if api_addresses.is_empty() {
            style::success("listening", c)
        } else {
            let addresses = api_addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} {addresses}", style::success("listening on", c))
        }
    } else if let Some(error) = api_error {
        style::warning(&format!("failed: {error}"), c)
    } else if config.api.enabled {
        style::warning("not listening", c)
    } else {
        style::empty("disabled", c)
    };
    if !full {
        print_short(
            &accounts,
            pid,
            stale_agent,
            other_agent,
            &others,
            last_lock.as_ref(),
            c,
        );
        println!("{} {api_summary}", style::label("API:", c));
        if pid.is_some() {
            println!("{} {}", style::label("SSH:", c), ssh_summary(&ssh, c));
            if config.gpg_card.enable {
                println!(
                    "{} {}",
                    style::label("GPG:", c),
                    gpg_summary(true, &gpg_cards, c)
                );
            }
        }
        return Ok(());
    }
    // Labels are padded before they are painted so the escape codes don't
    // throw off the alignment.
    let row = |indent: &str, label: &str, value: String| {
        println!(
            "{indent}{} {value}",
            style::label(&format!("{label:<14}"), c)
        );
    };
    let na = || style::empty("N/A", c);
    let duration = |secs: u64| {
        rbw::timefmt::format_duration(std::time::Duration::from_secs(secs))
    };

    println!(
        "{} {}",
        style::name("rbw", c),
        style::dim(env!("CARGO_PKG_VERSION"), c)
    );
    row("", "profile:", rbw::dirs::profile());
    row(
        "",
        "config:",
        style::uri(&rbw::dirs::config_file().display().to_string(), c),
    );
    row(
        "",
        "agent:",
        pid.map_or_else(
            || style::danger("not running", c),
            |pid| {
                format!(
                    "{} {}",
                    style::success("running", c),
                    style::dim(&format!("(pid {pid})"), c)
                )
            },
        ),
    );
    if let Some(version) = stale_agent {
        row(
            "",
            "agent version:",
            format!(
                "{} {}",
                style::danger(&rbw::protocol::version_string(version), c),
                style::warning(
                    &format!(
                        "(not {}; {})",
                        env!("CARGO_PKG_VERSION"),
                        stale_agent_hint(version)
                    ),
                    c
                )
            ),
        );
    } else if let Some(version) = other_agent {
        row(
            "",
            "agent version:",
            style::warning(
                &format!(
                    "{} ({})",
                    rbw::protocol::version_string(version),
                    other_agent_hint(version)
                ),
                c,
            ),
        );
    }
    if !others.is_empty() {
        row(
            "",
            "other agents:",
            style::warning(&other_agents_text(&others), c),
        );
    }
    row(
        "",
        "socket:",
        style::uri(&rbw::dirs::socket_file().display().to_string(), c),
    );
    row("", "API:", api_summary);
    if pid.is_some() {
        row("", "SSH agent:", ssh_summary(&ssh, c));
        row(
            "",
            "SSH socket:",
            style::uri(&ssh.socket.display().to_string(), c),
        );
        row(
            "",
            "GPG cards:",
            gpg_summary(config.gpg_card.enable, &gpg_cards, c),
        );
        for card in &gpg_cards {
            let state = if !card.listening {
                style::danger("not listening", c)
            } else if card.connected {
                style::success("pcscd connected", c)
            } else {
                style::warning("waiting for pcscd", c)
            };
            row(
                "  ",
                &format!("port {}:", card.port),
                format!(
                    "{} {state} {}",
                    style::name(&card.holder, c),
                    style::dim(&card.fingerprints.join(" "), c)
                ),
            );
        }
    }
    row("", "lock timeout:", duration(config.agent.lock_timeout));
    if let Some(lock) = &last_lock {
        row("", "last lock:", style::dim(&lock_summary(lock), c));
    }
    row(
        "",
        "sync interval:",
        if config.agent.sync_interval == 0 {
            style::empty("disabled", c)
        } else {
            duration(config.agent.sync_interval)
        },
    );

    if accounts.is_empty() {
        println!("\n{}", style::empty("no accounts configured", c));
        return Ok(());
    }
    for a in &accounts {
        println!();
        let marker = if a.primary {
            format!(" {}", style::dim("(primary)", c))
        } else {
            String::new()
        };
        println!("{}{marker}", account_name(a, c));
        let i = "  ";
        row(
            i,
            "state:",
            if a.unlocked {
                style::success("unlocked", c)
            } else {
                style::danger("locked", c)
            },
        );
        row(
            i,
            "email:",
            a.email.as_deref().map_or_else(na, |e| style::user(e, c)),
        );
        row(
            i,
            "server:",
            a.server.as_deref().map_or_else(na, |s| style::uri(s, c)),
        );
        row(i, "unlock:", a.unlock_policy.clone());
        row(
            i,
            "logged in:",
            if a.logged_in {
                style::new_val("yes", c)
            } else {
                style::warning("no", c)
            },
        );
        row(
            i,
            "last synced:",
            a.synced_at.map_or_else(
                || style::warning("never", c),
                |t| style::dim(&ago(t), c),
            ),
        );
        let Some(items) = a.items else {
            continue;
        };
        let by_type = a
            .items_by_type
            .iter()
            .map(|(ty, n)| format!("{n} {}", style::entry_type(ty, c)))
            .collect::<Vec<_>>()
            .join(", ");
        let by_type = if by_type.is_empty() {
            String::new()
        } else {
            format!(" ({by_type})")
        };
        let trashed = if a.trashed_items > 0 {
            format!(
                ", {}",
                style::old_val(&format!("{} in trash", a.trashed_items), c)
            )
        } else {
            String::new()
        };
        row(
            i,
            "items:",
            format!(
                "{}{by_type}{trashed}",
                style::name(&items.to_string(), c)
            ),
        );
        row(i, "folders:", style::folder(&a.folders.to_string(), c));
        row(i, "collections:", a.collections.to_string());
        row(i, "orgs:", a.organizations.to_string());
    }
    Ok(())
}
