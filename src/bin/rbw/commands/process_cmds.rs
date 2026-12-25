use super::*;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;

// Locks the active account when one is selected via --account/RBW_ACCOUNT
// (the request carries the account name, and the agent only clears that
// account's keys); with no account selected, or with `--all`, every account
// is locked.
pub fn lock(all: bool) -> anyhow::Result<()> {
    ensure_agent()?;
    if all {
        crate::actions::lock_all()?;
    } else {
        crate::actions::lock()?;
    }

    Ok(())
}

pub fn purge(yes: bool) -> anyhow::Result<()> {
    let account = active_account()?;
    let native_configured = account.unlock.termux.is_some()
        || account.unlock.secret_service.is_some();
    let what = if native_configured {
        "the local database and its configured native unlock credentials"
    } else {
        "the local copy of the password database"
    };
    if !yes
        && !confirm(&format!(
            "Remove {what} for {}?",
            style::name(&account_email(&account)?, stdout_supports_color())
        ))?
    {
        return Ok(());
    }

    stop_agent_for("purge")?;

    remove_db()?;
    termux_remove(true)?;
    secret_service_remove(true)?;

    Ok(())
}

pub fn stop_agent() -> anyhow::Result<()> {
    stop_agent_for("stop_agent")
}

// Stop the agent, telling it why (a fixed label for its audit log).
pub fn stop_agent_for(reason: &'static str) -> anyhow::Result<()> {
    crate::actions::quit(reason)?;

    Ok(())
}

// Replaces the running agent with this build's: in place and still unlocked
// when the agent can (2.45 and later, on Linux), else by stopping it, which
// locks every account.
pub fn restart_agent() -> anyhow::Result<()> {
    check_config()?;
    if !replace_agent_in_place(crate::actions::version().ok()) {
        crate::actions::quit("outdated")?;
        run_agent()?;
    }
    check_agent_version()
}

// Asks the running agent to exec this build's rbw-agent in place, keeping
// its unlocked keys. False (and the agent unchanged) when there is no agent
// or it can't. `version` is the agent's, when known: one older than 2.45
// can't, so it isn't asked.
pub(super) fn replace_agent_in_place(version: Option<u32>) -> bool {
    if let Some(version) =
        version.filter(|v| *v < rbw::protocol::REEXEC_SINCE)
    {
        log::info!(
            "rbw-agent {} predates in-place restarts (2.45); replacing it \
             locks the vault",
            rbw::protocol::version_string(version)
        );
        return false;
    }
    let Some(exe) = crate::actions::agent_exe() else {
        log::warn!("can't find rbw-agent to replace the agent with");
        return false;
    };
    match crate::actions::reexec(&exe) {
        Ok(crate::actions::Reexec::Done) => true,
        Ok(crate::actions::Reexec::Refused(reason)) => {
            log::info!("can't replace the agent in place: {reason}");
            false
        }
        Err(e) => {
            log::debug!("can't replace the agent in place: {e:#}");
            false
        }
    }
}

// Restarts the agent with this build's binary. Unless `lock` (or `kill`) is
// given, the agent is replaced in place and stays unlocked; an agent that
// can't do that (older than 2.45) is stopped, which locks every account, and
// a new one started. `if_outdated` only replaces an agent older than this
// rbw, only in place, and never starts or locks one (for upgrade hooks).
// The configuration is checked first, so a broken one leaves the agent
// running.
pub fn agent_restart(
    kill: bool,
    then_unlock: bool,
    lock: bool,
    if_outdated: bool,
) -> anyhow::Result<()> {
    check_config()?;
    if if_outdated {
        let Ok(version) = crate::actions::version() else {
            return Ok(());
        };
        if version >= rbw::protocol::VERSION {
            return Ok(());
        }
        if !replace_agent_in_place(Some(version)) {
            log::warn!(
                "rbw-agent {} keeps running; `rbw agent restart` replaces it",
                rbw::protocol::version_string(version)
            );
        }
        return Ok(());
    }
    if !kill
        && !lock
        && replace_agent_in_place(crate::actions::version().ok())
    {
        check_agent_version()?;
        return if then_unlock {
            unlock(None, None)
        } else {
            Ok(())
        };
    }
    if kill {
        kill_agent()?;
    } else {
        stop_agent_for("restart")?;
    }
    if then_unlock {
        unlock(None, None)
    } else {
        ensure_agent()
    }
}

pub fn kill_agent() -> anyhow::Result<()> {
    crate::actions::kill()?;

    Ok(())
}

pub fn inject(
    input: Option<&std::path::Path>,
    output: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    let ctx = InjectContext::load()?;
    let rendered = ctx.render_input(input)?;

    match output {
        Some(path) => write_rendered_template_file(path, &rendered)?,
        None => {
            std::io::stdout()
                .write_all(rendered.as_bytes())
                .context("failed to write rendered template to stdout")?;
        }
    }

    Ok(())
}

pub fn run_status_result(
    status: std::process::ExitStatus,
) -> anyhow::Result<()> {
    if status.success() {
        return Ok(());
    }
    #[cfg(unix)]
    let code = status
        .signal()
        .map_or_else(|| status.code().unwrap_or(1), |signal| 128 + signal);
    #[cfg(not(unix))]
    let code = status.code().unwrap_or(1);
    Err(ChildExit(code).into())
}

pub fn run(
    env_file: &std::path::Path,
    command: &[OsString],
) -> anyhow::Result<std::process::ExitStatus> {
    let ctx = InjectContext::load()?;
    let env_bindings = ctx.env_bindings_from_file(env_file)?;
    run_inject_command(command, &env_bindings)
}

pub(super) fn ensure_agent() -> anyhow::Result<()> {
    check_config()?;
    if matches!(check_agent_version(), Ok(())) {
        return Ok(());
    }
    run_agent()?;
    check_agent_version()?;
    Ok(())
}

pub(super) fn run_agent() -> anyhow::Result<()> {
    if std::env::var_os(rbw::protocol::NO_AGENT_START_ENV).is_some() {
        anyhow::bail!("rbw-agent is not running");
    }
    let agent_path = std::env::var_os("RBW_AGENT");
    let agent_path = agent_path
        .as_deref()
        .unwrap_or_else(|| std::ffi::OsStr::from_bytes(b"rbw-agent"));
    let status = std::process::Command::new(agent_path)
        .status()
        .context("failed to run rbw-agent")?;
    if !status.success() {
        if let Some(code) = status.code() {
            if code != 23 {
                return Err(anyhow::anyhow!(
                    "failed to run rbw-agent: {status}"
                ));
            }
        }
    }

    Ok(())
}

pub(super) fn check_config() -> anyhow::Result<()> {
    rbw::config::Config::validate().map_err(|e| {
        log::error!("{MISSING_CONFIG_HELP}");
        anyhow::Error::new(e)
    })
}

pub(super) fn check_agent_version() -> anyhow::Result<()> {
    let agent_version = version_or_quit()?;
    // `upgrade.autoRestart`: an agent older than this rbw (one that outlived
    // an upgrade) is replaced in place, keeping every account unlocked.
    if agent_version < rbw::protocol::VERSION
        && rbw::config::Config::load()
            .is_ok_and(|config| config.upgrade.auto_restart)
        && replace_agent_in_place(Some(agent_version))
    {
        log::info!(
            "replaced rbw-agent {} with {}",
            rbw::protocol::version_string(agent_version),
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    // Any patch of this minor, or a newer minor of this major, serves this
    // client (see `protocol::compatible`); an older one is replaced. A newer
    // major is never stopped: then this rbw is the stale one (a program
    // started before an upgrade), and replacing the agent would lock the
    // vault for everyone using the current rbw.
    if !rbw::protocol::compatible(agent_version) {
        if agent_version > rbw::protocol::VERSION {
            return Err(anyhow::anyhow!(
                "this rbw ({}) is older than the running rbw-agent ({}); \
                 restart the program that runs this rbw",
                env!("CARGO_PKG_VERSION"),
                rbw::protocol::version_string(agent_version)
            ));
        }
        crate::actions::quit("outdated")?;
        return Err(anyhow::anyhow!(
            "client protocol version is {} but agent protocol version is {}",
            env!("CARGO_PKG_VERSION"),
            rbw::protocol::version_string(agent_version)
        ));
    }
    Ok(())
}

pub(super) fn version_or_quit() -> anyhow::Result<u32> {
    crate::actions::version().inspect_err(|_| {
        let _ = crate::actions::quit("unresponsive");
    })
}
