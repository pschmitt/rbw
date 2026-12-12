use super::*;

pub fn config_show(output: OutputMode) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    let output = if output == OutputMode::Default {
        OutputMode::Yaml
    } else {
        output
    };
    write_serialized_pretty(
        &config,
        output,
        "failed to write config to stdout",
    )
}

// Print a single setting's effective value: account-scoped keys resolve
// through the primary account (matching what rbw actually uses), global
// preferences come straight off the config.
pub fn config_get(key: &str) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    let primary = config.primary();
    let resolve = |v: Option<rbw::config::SecretString>| -> anyhow::Result<Option<String>> {
        Ok(v.map(|s| s.resolve()).transpose()?)
    };
    let value = match key {
        "email" => resolve(primary.email)?,
        "ssoId" => resolve(primary.sso_id)?,
        "baseUrl" => resolve(primary.base_url)?,
        "identityUrl" => resolve(primary.identity_url)?,
        "uiUrl" => resolve(primary.ui_url)?,
        "notificationsUrl" => resolve(primary.notifications_url)?,
        "clientCertPath" => {
            primary.client_cert_path.map(|p| p.display().to_string())
        }
        "browser.clients" => {
            Some(serde_json::to_string(&config.browser.clients)?)
        }
        "primaryAccount" => config.primary_account,
        "agent.lockTimeout" => Some(config.agent.lock_timeout.to_string()),
        "agent.syncInterval" => Some(config.agent.sync_interval.to_string()),
        "unlockNoEcho" => Some(config.unlock_no_echo.to_string()),
        "unlockFingerprint" => {
            Some(config.unlock_fingerprint.as_str().to_string())
        }
        "unlockHideFingerprintNotice" => {
            Some(config.unlock_hide_fingerprint_notice.to_string())
        }
        "passkeyCounter" => Some(config.passkey_counter.to_string()),
        "passkeyRemoteSkipPassword" => {
            Some(config.passkey_remote_skip_password.to_string())
        }
        "hybridCamera" => config.hybrid_camera,
        "upgrade.autoRestart" => {
            Some(config.upgrade.auto_restart.to_string())
        }
        "upgrade.lockOnChange" => {
            Some(config.upgrade.lock_on_change.to_string())
        }
        "unlockUi" => Some(config.unlock_ui.as_str().to_string()),
        "pinentry.command" => Some(config.pinentry.command),
        "pinentry.timeout" => Some(config.pinentry.timeout.to_string()),
        "termux.keyAlias" => config.termux.key_alias,
        "tui.lockTimeout" => Some(config.tui.lock_timeout.to_string()),
        "hide.archived" => Some(config.hide.archived.to_string()),
        "hide.trashed" => Some(config.hide.trashed.to_string()),
        "fzf.enabled" => Some(config.fzf.enabled.to_string()),
        "fzf.options" => config.fzf.options,
        "sshAgent.keys" => {
            Some(serde_json::to_string(&config.ssh_agent.keys)?)
        }
        "sshAgent.folders" => {
            Some(serde_json::to_string(&config.ssh_agent.folders)?)
        }
        "sshAgent.field" => config.ssh_agent.field,
        "browser.fingerprintAutoStart" => {
            Some(config.browser.fingerprint_auto_start.to_string())
        }
        "browser.passkeyAssumeVerified" => {
            Some(config.browser.passkey_assume_verified.to_string())
        }
        "passwordGen.length" => {
            config.password_gen.length.map(|length| length.to_string())
        }
        "passwordGen.noSymbols" => {
            Some(config.password_gen.no_symbols.to_string())
        }
        "passwordGen.onlyNumbers" => {
            Some(config.password_gen.only_numbers.to_string())
        }
        "passwordGen.nonconfusables" => {
            Some(config.password_gen.nonconfusables.to_string())
        }
        "passwordGen.diceware" => {
            Some(config.password_gen.diceware.to_string())
        }
        "passwordGen.uppercase" => {
            Some(config.password_gen.uppercase.unwrap_or(true).to_string())
        }
        "passwordGen.lowercase" => {
            Some(config.password_gen.lowercase.unwrap_or(true).to_string())
        }
        "passwordGen.numbers" => {
            Some(config.password_gen.numbers.unwrap_or(true).to_string())
        }
        "passwordGen.special" => {
            Some(config.password_gen.special.unwrap_or(true).to_string())
        }
        "passwordGen.minNumbers" => {
            config.password_gen.min_numbers.map(|n| n.to_string())
        }
        "passwordGen.minSpecial" => {
            config.password_gen.min_special.map(|n| n.to_string())
        }
        "passwordGen.words" => {
            config.password_gen.words.map(|n| n.to_string())
        }
        "passwordGen.separator" => config.password_gen.separator,
        "passwordGen.avoidAmbiguous" => {
            Some(config.password_gen.avoid_ambiguous.to_string())
        }
        "passwordGen.capitalize" => {
            Some(config.password_gen.capitalize.to_string())
        }
        "passwordGen.includeNumber" => {
            Some(config.password_gen.include_number.to_string())
        }
        "clipboard" => {
            Some(clipboard_mechanism_str(config.clipboard).to_string())
        }
        "clipboardClearAfter" => {
            Some(config.clipboard_clear_after_secs().to_string())
        }
        "defaultUriMatch" => {
            Some(uri_match_default_str(config.default_uri_match).to_string())
        }
        "redact" => Some(config.redact.to_string()),
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    };
    let Some(value) = value else {
        anyhow::bail!("{key} is not set");
    };
    println!("{value}");
    Ok(())
}

// Open the whole config.yaml as YAML in $EDITOR, the same
// serialize/edit/strip-comments/reparse shape as entry editing (see
// `edit`/`edit_full`). Mirrors `config_set`'s post-save `stop_agent` call --
// any field could plausibly affect already-cached agent state (accounts,
// urls, timeouts), so this always stops it rather than trying to detect
// exactly which fields changed.
pub fn config_edit() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    let serialized = serde_yaml::to_string(&config)?;

    let help = "# Edit the YAML below. Lines starting with # are ignored.";
    let contents = rbw::edit::edit(&serialized, help, "yaml")?;
    let contents_trimmed = contents
        .lines()
        .filter(|l| !l.starts_with('#'))
        .fold(String::new(), |mut s, l| {
            s.push_str(l);
            s.push('\n');
            s
        });

    if contents_trimmed.trim() == serialized.trim() {
        eprintln!("{}", paint_no_changes());
        return Ok(());
    }

    let updated: rbw::config::Config =
        serde_yaml::from_str(&contents_trimmed)
            .map_err(|e| anyhow::anyhow!("failed to parse YAML: {e}"))?;
    updated.save()?;

    // See `config_set`'s comment: not using lock() because we don't want to
    // require the agent to be running, and stop_agent() already handles
    // that gracefully.
    stop_agent_for("config_change")?;

    println!("updated config");
    Ok(())
}

pub fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "browser.clients" => {
            config.browser.clients = serde_json::from_str(value)?;
        }
        "email" => {
            config.primary_mut().email = Some(value.to_string().into());
        }
        "ssoId" => {
            config.primary_mut().sso_id = Some(value.to_string().into());
        }
        "baseUrl" => {
            config.primary_mut().base_url = Some(value.to_string().into());
        }
        "identityUrl" => {
            config.primary_mut().identity_url =
                Some(value.to_string().into());
        }
        "uiUrl" => {
            config.primary_mut().ui_url = Some(value.to_string().into());
        }
        "notificationsUrl" => {
            config.primary_mut().notifications_url =
                Some(value.to_string().into());
        }
        "clientCertPath" => {
            config.primary_mut().client_cert_path =
                Some(std::path::PathBuf::from(value.to_string()));
        }
        "primaryAccount" => config.primary_account = Some(value.to_string()),
        "agent.lockTimeout" => {
            let timeout = value
                .parse()
                .context("failed to parse value for agent.lockTimeout")?;
            if timeout == 0 {
                log::error!("agent.lockTimeout must be greater than 0");
            } else {
                config.agent.lock_timeout = timeout;
            }
        }
        "agent.syncInterval" => {
            let interval = value
                .parse()
                .context("failed to parse value for agent.syncInterval")?;
            config.agent.sync_interval = interval;
        }
        "unlockNoEcho" => {
            config.unlock_no_echo = value
                .parse()
                .context("unlockNoEcho must be true or false")?;
        }
        "unlockFingerprint" => {
            config.unlock_fingerprint = match value {
                "auto" => rbw::config::UnlockFingerprint::Auto,
                "always" => rbw::config::UnlockFingerprint::Always,
                "never" => rbw::config::UnlockFingerprint::Never,
                _ => anyhow::bail!(
                    "unlockFingerprint must be auto, always, or never"
                ),
            }
        }
        "unlockHideFingerprintNotice" => {
            config.unlock_hide_fingerprint_notice = value.parse().context(
                "unlockHideFingerprintNotice must be true or false",
            )?;
        }
        "passkeyCounter" => {
            config.passkey_counter = value
                .parse()
                .context("passkeyCounter must be true or false")?;
        }
        "passkeyRemoteSkipPassword" => {
            config.passkey_remote_skip_password = value
                .parse()
                .context("passkeyRemoteSkipPassword must be true or false")?;
        }
        "hybridCamera" => config.hybrid_camera = Some(value.to_owned()),
        "upgrade.autoRestart" => {
            config.upgrade.auto_restart = value
                .parse()
                .context("upgrade.autoRestart must be true or false")?;
        }
        "upgrade.lockOnChange" => {
            config.upgrade.lock_on_change = value
                .parse()
                .context("upgrade.lockOnChange must be true or false")?;
        }
        "unlockUi" => {
            config.unlock_ui = match value {
                "auto" => rbw::config::UnlockUi::Auto,
                "terminal" => rbw::config::UnlockUi::Terminal,
                "gtk" => rbw::config::UnlockUi::Gtk,
                "pinentry" => rbw::config::UnlockUi::Pinentry,
                _ => anyhow::bail!(
                    "unlockUi must be auto, terminal, gtk, or pinentry"
                ),
            }
        }
        "pinentry.command" => config.pinentry.command = value.to_string(),
        "termux.keyAlias" => {
            config.termux.key_alias = Some(value.to_string());
        }
        "pinentry.timeout" => {
            config.pinentry.timeout = value
                .parse()
                .context("failed to parse value for pinentry.timeout")?;
        }
        "tui.lockTimeout" => {
            config.tui.lock_timeout = value
                .parse()
                .context("failed to parse value for tui.lockTimeout")?;
        }
        "hide.archived" => {
            config.hide.archived = value
                .parse()
                .context("failed to parse value for hide.archived")?;
        }
        "hide.trashed" => {
            config.hide.trashed = value
                .parse()
                .context("failed to parse value for hide.trashed")?;
        }
        "fzf.enabled" => {
            config.fzf.enabled =
                value.parse().context("fzf.enabled must be true or false")?;
        }
        "fzf.options" => config.fzf.options = Some(value.to_string()),
        "sshAgent.keys" => config.ssh_agent.keys = pattern_list(value)?,
        "sshAgent.folders" => config.ssh_agent.folders = pattern_list(value)?,
        "sshAgent.field" => {
            anyhow::ensure!(
                !value.is_empty(),
                "sshAgent.field must not be empty; unset it instead"
            );
            config.ssh_agent.field = Some(value.to_string());
        }
        "browser.fingerprintAutoStart" => {
            config.browser.fingerprint_auto_start = value.parse().context(
                "browser.fingerprintAutoStart must be true or false",
            )?;
        }
        "browser.passkeyAssumeVerified" => {
            config.browser.passkey_assume_verified = value.parse().context(
                "browser.passkeyAssumeVerified must be true or false",
            )?;
        }
        "passwordGen.length" => {
            config.password_gen.length =
                Some(value.parse().context(
                    "failed to parse value for passwordGen.length",
                )?);
        }
        "passwordGen.noSymbols" => {
            config.password_gen.no_symbols = value
                .parse()
                .context("failed to parse value for passwordGen.noSymbols")?;
        }
        "passwordGen.onlyNumbers" => {
            config.password_gen.only_numbers = value.parse().context(
                "failed to parse value for passwordGen.onlyNumbers",
            )?;
        }
        "passwordGen.nonconfusables" => {
            config.password_gen.nonconfusables = value.parse().context(
                "failed to parse value for passwordGen.nonconfusables",
            )?;
        }
        "passwordGen.diceware" => {
            config.password_gen.diceware = value
                .parse()
                .context("failed to parse value for passwordGen.diceware")?;
        }
        "passwordGen.uppercase" => {
            config.password_gen.uppercase =
                Some(value.parse().context(
                    "passwordGen.uppercase must be true or false",
                )?);
        }
        "passwordGen.lowercase" => {
            config.password_gen.lowercase =
                Some(value.parse().context(
                    "passwordGen.lowercase must be true or false",
                )?);
        }
        "passwordGen.numbers" => {
            config.password_gen.numbers = Some(
                value
                    .parse()
                    .context("passwordGen.numbers must be true or false")?,
            );
        }
        "passwordGen.special" => {
            config.password_gen.special = Some(
                value
                    .parse()
                    .context("passwordGen.special must be true or false")?,
            );
        }
        "passwordGen.avoidAmbiguous" => {
            config.password_gen.avoid_ambiguous = value.parse().context(
                "passwordGen.avoidAmbiguous must be true or false",
            )?;
        }
        "passwordGen.capitalize" => {
            config.password_gen.capitalize = value
                .parse()
                .context("passwordGen.capitalize must be true or false")?;
        }
        "passwordGen.includeNumber" => {
            config.password_gen.include_number = value
                .parse()
                .context("passwordGen.includeNumber must be true or false")?;
        }
        "passwordGen.minNumbers" => {
            config.password_gen.min_numbers =
                Some(value.parse().context(
                    "passwordGen.minNumbers must be a whole number",
                )?);
        }
        "passwordGen.minSpecial" => {
            config.password_gen.min_special =
                Some(value.parse().context(
                    "passwordGen.minSpecial must be a whole number",
                )?);
        }
        "passwordGen.words" => {
            config.password_gen.words = Some(
                value
                    .parse()
                    .context("passwordGen.words must be a whole number")?,
            );
        }
        "passwordGen.separator" => {
            config.password_gen.separator = Some(value.to_string());
        }
        "clipboardClearAfter" => {
            config.clipboard_clear_after =
                Some(value.parse().context(
                    "clipboardClearAfter must be a number of seconds (0 never clears)",
                )?);
        }
        "clipboard" => {
            config.clipboard = parse_clipboard_mechanism(value)?;
        }
        "defaultUriMatch" => {
            config.default_uri_match = parse_uri_match_default(value)?;
        }
        "redact" => {
            config.redact =
                value.parse().context("failed to parse value for redact")?;
        }
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    stop_agent_for("config_change")?;

    Ok(())
}

pub fn config_unset(key: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "browser.clients" => config.browser.clients.clear(),
        "email" => config.primary_mut().email = None,
        "ssoId" => config.primary_mut().sso_id = None,
        "baseUrl" => config.primary_mut().base_url = None,
        "identityUrl" => config.primary_mut().identity_url = None,
        "uiUrl" => config.primary_mut().ui_url = None,
        "notificationsUrl" => config.primary_mut().notifications_url = None,
        "clientCertPath" => config.primary_mut().client_cert_path = None,
        "primaryAccount" => config.primary_account = None,
        "agent.lockTimeout" => {
            config.agent.lock_timeout = rbw::config::default_lock_timeout();
        }
        "agent.syncInterval" => {
            config.agent.sync_interval = rbw::config::default_sync_interval();
        }
        "unlockNoEcho" => config.unlock_no_echo = false,
        "unlockFingerprint" => {
            config.unlock_fingerprint = rbw::config::UnlockFingerprint::Auto;
        }
        "unlockHideFingerprintNotice" => {
            config.unlock_hide_fingerprint_notice = false;
        }
        "passkeyCounter" => config.passkey_counter = false,
        "passkeyRemoteSkipPassword" => {
            config.passkey_remote_skip_password = false;
        }
        "hybridCamera" => config.hybrid_camera = None,
        "upgrade.autoRestart" => config.upgrade.auto_restart = false,
        "upgrade.lockOnChange" => config.upgrade.lock_on_change = false,
        "unlockUi" => config.unlock_ui = rbw::config::UnlockUi::Auto,
        "pinentry.command" => {
            config.pinentry.command = rbw::config::default_pinentry();
        }
        "termux.keyAlias" => config.termux.key_alias = None,
        "fzf.enabled" => config.fzf.enabled = false,
        "fzf.options" => config.fzf.options = None,
        "sshAgent.keys" => config.ssh_agent.keys.clear(),
        "sshAgent.folders" => config.ssh_agent.folders.clear(),
        "sshAgent.field" => config.ssh_agent.field = None,
        "browser.fingerprintAutoStart" => {
            config.browser.fingerprint_auto_start = false;
        }
        "browser.passkeyAssumeVerified" => {
            config.browser.passkey_assume_verified = false;
        }
        "pinentry.timeout" => {
            config.pinentry.timeout = rbw::config::default_pinentry_timeout();
        }
        "tui.lockTimeout" => {
            config.tui.lock_timeout = rbw::config::default_tui_lock_timeout();
        }
        "hide.archived" => {
            config.hide.archived = rbw::config::default_hide_archived();
        }
        "hide.trashed" => {
            config.hide.trashed = rbw::config::default_hide_trashed();
        }
        "passwordGen.length" => {
            config.password_gen.length = None;
        }
        "passwordGen.noSymbols" => {
            config.password_gen.no_symbols = false;
        }
        "passwordGen.onlyNumbers" => {
            config.password_gen.only_numbers = false;
        }
        "passwordGen.nonconfusables" => {
            config.password_gen.nonconfusables = false;
        }
        "passwordGen.diceware" => {
            config.password_gen.diceware = false;
        }
        "passwordGen.uppercase" => {
            config.password_gen.uppercase = None;
        }
        "passwordGen.lowercase" => {
            config.password_gen.lowercase = None;
        }
        "passwordGen.numbers" => {
            config.password_gen.numbers = None;
        }
        "passwordGen.special" => {
            config.password_gen.special = None;
        }
        "passwordGen.minNumbers" => {
            config.password_gen.min_numbers = None;
        }
        "passwordGen.minSpecial" => {
            config.password_gen.min_special = None;
        }
        "passwordGen.words" => {
            config.password_gen.words = None;
        }
        "passwordGen.separator" => {
            config.password_gen.separator = None;
        }
        "passwordGen.avoidAmbiguous" => {
            config.password_gen.avoid_ambiguous = false;
        }
        "passwordGen.capitalize" => {
            config.password_gen.capitalize = false;
        }
        "passwordGen.includeNumber" => {
            config.password_gen.include_number = false;
        }
        "clipboard" => {
            config.clipboard = rbw::config::ClipboardMechanism::default();
        }
        "clipboardClearAfter" => {
            config.clipboard_clear_after = None;
        }
        "defaultUriMatch" => {
            config.default_uri_match =
                rbw::config::UriMatchDefault::default();
        }
        "redact" => {
            config.redact = false;
        }
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    stop_agent_for("config_change")?;

    Ok(())
}

// A list setting's value: a JSON array of strings, or a single entry.
fn pattern_list(value: &str) -> anyhow::Result<Vec<String>> {
    if value.trim_start().starts_with('[') {
        serde_json::from_str(value)
            .context("expected a JSON array of strings, e.g. [\"github\"]")
    } else {
        Ok(vec![value.to_string()])
    }
}
