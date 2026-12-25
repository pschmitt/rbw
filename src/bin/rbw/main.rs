use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;

use is_terminal::IsTerminal as _;

use anyhow::Context as _;
use clap::{CommandFactory as _, FromArgMatches as _};

mod actions;
mod audit;
mod browser;
mod commands;
mod export_info;
#[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
mod hybrid_passkey;
#[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
mod hybrid_qr;
mod import_bitwarden;
mod item_settings;
mod mcp;
mod osc52;
mod passkey;
mod send_receive;
mod sends;
mod sock;
mod tui;

#[derive(Clone, Debug, clap::Args)]
struct FindArgs {
    #[arg(
        help = "Name, URI, UUID (or multiple terms, all required to match)",
        value_parser = commands::parse_needle,
        num_args = 1..,
    )]
    needles: Vec<commands::Needle>,
    #[arg(long, help = "Username of the entry to display")]
    user: Option<String>,
    #[arg(long, help = "Folder name to search in")]
    folder: Option<String>,
    #[arg(
        long,
        value_name = "COLLECTION",
        help = "Only match entries in this collection (name or ID)"
    )]
    collection: Option<String>,
    #[arg(
        long,
        value_name = "ORG",
        help = "Only match entries in this organization (name or ID); \
            combine with --collection to disambiguate a collection name \
            that exists in more than one org"
    )]
    org: Option<String>,
    #[arg(short, long, help = "Ignore case")]
    ignorecase: bool,
    #[arg(
        short = 'e',
        long,
        help = "Only match if needle is an exact entry name (no substring fallback)"
    )]
    exact: bool,
    // Read back through `ArgMatches` in `parse_cli`, so the many commands
    // sharing these args don't each have to pass it along.
    #[allow(dead_code)]
    #[arg(
        long,
        help = "Pick the entry with fzf when several match, instead of \
            failing (options: RBW_FZF_OPTS or fzf.options)"
    )]
    fzf: bool,
}

// Password-generation flags shared between `rbw gen` and `rbw create
// --generate`, so the two can never drift apart. Layered at resolution time
// (see `resolve_pwgen`) over the configured `password_gen` policy over
// `rbw::pwgen`'s own hardcoded defaults. They mirror Bitwarden's generator;
// the first four (`--no-symbols`, `--only-numbers`, `--nonconfusables`,
// `--diceware`) are the original shortcuts and keep working.
#[derive(Debug, Default, Clone, clap::Args)]
#[command(group = clap::ArgGroup::new("password-type").args(&[
    "no_symbols",
    "only_numbers",
    "nonconfusables",
    "diceware",
]))]
struct PasswordGenArgs {
    #[arg(
        short = 'l',
        long = "length",
        help = "Length of the password to generate (or number of words \
            for --diceware); defaults to the configured password-gen \
            policy, else 20"
    )]
    length: Option<usize>,
    #[arg(
        long = "no-symbols",
        help = "Generate a password with no special characters"
    )]
    no_symbols: bool,
    #[arg(
        long = "only-numbers",
        help = "Generate a password consisting of only numbers"
    )]
    only_numbers: bool,
    #[arg(
        long,
        help = "Generate a password without visually similar \
            characters (useful for passwords intended to be \
            written down)"
    )]
    nonconfusables: bool,
    #[arg(
        long,
        help = "Generate a passphrase of words chosen from the EFF word \
            list. The length parameter (or --words) sets the number of \
            words, rather than characters."
    )]
    diceware: bool,
    #[arg(
        long,
        overrides_with = "no_uppercase",
        help = "Include uppercase letters"
    )]
    uppercase: bool,
    #[arg(
        long = "no-uppercase",
        overrides_with = "uppercase",
        help = "Leave out uppercase letters"
    )]
    no_uppercase: bool,
    #[arg(
        long,
        overrides_with = "no_lowercase",
        help = "Include lowercase letters"
    )]
    lowercase: bool,
    #[arg(
        long = "no-lowercase",
        overrides_with = "lowercase",
        help = "Leave out lowercase letters"
    )]
    no_lowercase: bool,
    #[arg(long, overrides_with = "no_numbers", help = "Include digits")]
    numbers: bool,
    #[arg(
        long = "no-numbers",
        overrides_with = "numbers",
        help = "Leave out digits"
    )]
    no_numbers: bool,
    #[arg(
        long,
        overrides_with = "no_special",
        help = "Include special characters"
    )]
    special: bool,
    #[arg(
        long = "no-special",
        overrides_with = "special",
        help = "Leave out special characters"
    )]
    no_special: bool,
    #[arg(
        long = "min-numbers",
        value_name = "N",
        help = "Include at least N digits"
    )]
    min_numbers: Option<usize>,
    #[arg(
        long = "min-special",
        value_name = "N",
        help = "Include at least N special characters"
    )]
    min_special: Option<usize>,
    #[arg(
        long = "avoid-ambiguous",
        help = "Leave out ambiguous characters (I, l, 1, O, 0)"
    )]
    avoid_ambiguous: bool,
    #[arg(
        long,
        value_name = "N",
        help = "Number of words in a passphrase (implies --diceware)"
    )]
    words: Option<usize>,
    #[arg(
        long,
        value_name = "SEP",
        help = "What goes between the words of a passphrase (implies \
            --diceware; default: a space)",
        allow_hyphen_values = true
    )]
    separator: Option<String>,
    #[arg(
        long,
        help = "Capitalize each word of a passphrase (implies --diceware)"
    )]
    capitalize: bool,
    #[arg(
        long = "include-number",
        help = "Add a digit to one word of a passphrase (implies \
            --diceware)"
    )]
    include_number: bool,
}

impl From<&PasswordGenArgs> for rbw::pwgen::GenFlags {
    fn from(args: &PasswordGenArgs) -> Self {
        let toggle = |on: bool, off: bool| {
            if on {
                Some(true)
            } else if off {
                Some(false)
            } else {
                None
            }
        };
        Self {
            length: args.length,
            no_symbols: args.no_symbols,
            only_numbers: args.only_numbers,
            nonconfusables: args.nonconfusables,
            diceware: args.diceware,
            uppercase: toggle(args.uppercase, args.no_uppercase),
            lowercase: toggle(args.lowercase, args.no_lowercase),
            numbers: toggle(args.numbers, args.no_numbers),
            special: toggle(args.special, args.no_special),
            min_numbers: args.min_numbers,
            min_special: args.min_special,
            avoid_ambiguous: args.avoid_ambiguous,
            words: args.words,
            separator: args.separator.clone(),
            capitalize: args.capitalize,
            include_number: args.include_number,
        }
    }
}

// Explicit CLI flags > configured `passwordGen` policy > `rbw::pwgen`'s own
// hardcoded defaults.
fn resolve_pwgen(cli: &PasswordGenArgs) -> rbw::pwgen::Generator {
    let policy = rbw::config::Config::load()
        .map(|c| c.password_gen)
        .unwrap_or_default();
    rbw::pwgen::resolve(&cli.into(), &(&policy).into())
}

// Resolves `--archived`/`--include-archived` against the configured
// `hide.archived` default (falling back to the hide-by-default behavior if
// the config can't be loaded).
fn resolve_archived_filter(
    archived: bool,
    include_archived: bool,
) -> commands::ArchivedFilter {
    let hide_archived_default =
        rbw::config::Config::load().map_or(true, |c| c.hide.archived);
    commands::ArchivedFilter::from_flags(
        archived,
        include_archived,
        hide_archived_default,
    )
}

// Resolves `--trashed`/`--deleted` and `--include-trashed`/
// `--include-deleted` against the configured `hide.trashed` default
// (falling back to the hide-by-default behavior if the config can't be
// loaded).
fn resolve_trash_filter(
    trashed: bool,
    include_trashed: bool,
) -> commands::TrashFilter {
    let hide_trashed_default =
        rbw::config::Config::load().map_or(true, |c| c.hide.trashed);
    commands::TrashFilter::from_flags(
        trashed,
        include_trashed,
        hide_trashed_default,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum OutputArg {
    Name,
    Json,
    Yaml,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
enum UnlockArg {
    Always,
    Never,
    OnDemand,
}

impl From<UnlockArg> for rbw::config::UnlockPolicy {
    fn from(value: UnlockArg) -> Self {
        match value {
            UnlockArg::Always => Self::Always,
            UnlockArg::Never => Self::Never,
            UnlockArg::OnDemand => Self::OnDemand,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
enum ExcludeContextArg {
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

impl From<ExcludeContextArg> for rbw::config::ExcludeContext {
    fn from(value: ExcludeContextArg) -> Self {
        match value {
            ExcludeContextArg::List => Self::List,
            ExcludeContextArg::Search => Self::Search,
            ExcludeContextArg::Get => Self::Get,
            ExcludeContextArg::Show => Self::Show,
            ExcludeContextArg::Code => Self::Code,
            ExcludeContextArg::Sync => Self::Sync,
            ExcludeContextArg::Unlock => Self::Unlock,
            ExcludeContextArg::Tui => Self::Tui,
            ExcludeContextArg::All => Self::All,
        }
    }
}

fn resolve_output_mode(
    output: Option<OutputArg>,
    json: bool,
    yaml: bool,
) -> anyhow::Result<commands::OutputMode> {
    if output == Some(OutputArg::Name) && (json || yaml) {
        anyhow::bail!(
            "--output name cannot be combined with --json or --yaml"
        );
    }

    let mut structured = json.then_some(commands::OutputMode::Json);
    if yaml {
        if structured.is_some() {
            anyhow::bail!("conflicting output formats requested");
        }
        structured = Some(commands::OutputMode::Yaml);
    }

    if let Some(output) = output {
        return match output {
            OutputArg::Name => Ok(commands::OutputMode::Name),
            OutputArg::Json => {
                if structured == Some(commands::OutputMode::Yaml) {
                    anyhow::bail!("conflicting output formats requested");
                }
                Ok(commands::OutputMode::Json)
            }
            OutputArg::Yaml => {
                if structured == Some(commands::OutputMode::Json) {
                    anyhow::bail!("conflicting output formats requested");
                }
                Ok(commands::OutputMode::Yaml)
            }
        };
    }

    Ok(structured.unwrap_or(commands::OutputMode::Default))
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "Unofficial Bitwarden CLI")]
struct Cli {
    #[arg(
        short = 'a',
        long,
        global = true,
        help = "Account to operate on (overrides RBW_ACCOUNT; defaults to \
            the primary account)"
    )]
    account: Option<String>,

    #[arg(
        long,
        visible_aliases = ["mask", "no-secrets"],
        global = true,
        help = "Never show secret material (passwords, TOTP, card numbers, \
            private keys, hidden fields, notes): shown as dots, and commands \
            that exist to output a secret refuse (also RBW_REDACT, or the \
            `redact` config option)"
    )]
    redact: bool,

    #[command(subcommand)]
    command: Opt,
}

const HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Account and server",
        &[
            "config", "account", "register", "login", "unlock", "unlocked",
            "status", "sync", "lock", "security",
        ],
    ),
    (
        "Vault",
        &[
            "list",
            "search",
            "get",
            "show",
            "code",
            "history",
            "audit",
            "follows",
            "add",
            "generate",
            "edit",
            "set",
            "remove",
            "move",
            "copy",
            "archive",
            "unarchive",
            "restore",
            "attachment",
            "passkey",
            "send",
            "folder",
            "template",
        ],
    ),
    (
        "Import and export",
        &["backup", "export", "export-info", "import", "mirror"],
    ),
    ("Organizations", &["collection", "org"]),
    (
        "Other",
        &[
            "tui",
            "mcp",
            "inject",
            "run",
            "env",
            "gpg",
            "serve",
            "version",
            "purge",
            "purge-vault",
            "agent",
            "api",
            "policy",
            "stop-agent",
            "completions",
            "native-messaging",
        ],
    ),
];

fn configure_cli_command(command: clap::Command) -> clap::Command {
    let color = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none();
    let grouped_commands = grouped_commands(&command, color);

    command
        .styles(
            clap::builder::styling::Styles::styled()
                .header(clap::builder::styling::AnsiColor::Yellow.on_default().bold())
                .usage(clap::builder::styling::AnsiColor::Yellow.on_default().bold())
                .literal(clap::builder::styling::AnsiColor::Green.on_default().bold())
                .placeholder(clap::builder::styling::AnsiColor::Cyan.on_default()),
        )
        .before_help(grouped_commands)
        .help_template(
            "{about-with-newline}{usage-heading} {usage}\n\n{before-help}{options}{after-help}",
        )
}

fn grouped_commands(command: &clap::Command, color: bool) -> String {
    let commands = command
        .get_subcommands()
        .map(|command| (command.get_name(), command))
        .collect::<std::collections::HashMap<_, _>>();
    let name_width = HELP_GROUPS
        .iter()
        .flat_map(|(_, names)| names.iter())
        .filter_map(|name| {
            commands.get(name).map(|command| command.get_name().len())
        })
        .max()
        .unwrap_or(0);
    let terminal_width = terminal_size::terminal_size()
        .map_or(100, |(terminal_size::Width(width), _)| usize::from(width));
    let heading_style = clap::builder::styling::AnsiColor::Yellow
        .on_default()
        .bold();
    let command_style =
        clap::builder::styling::AnsiColor::Green.on_default().bold();

    let mut help = String::new();
    for (group, names) in HELP_GROUPS {
        let _ = writeln!(
            help,
            "{}:",
            styled_help_value(heading_style, group, color)
        );
        for name in *names {
            let Some(command) = commands.get(name) else {
                continue;
            };
            let aliases = command.get_visible_aliases().collect::<Vec<_>>();
            let alias_text = if aliases.is_empty() {
                String::new()
            } else {
                format!(" [aliases: {}]", aliases.join(", "))
            };
            let about = command
                .get_about()
                .map_or_else(String::new, ToString::to_string);
            let description = format!("{about}{alias_text}");
            let prefix = format!(
                "  {}",
                " ".repeat(
                    name_width.saturating_sub(command.get_name().len())
                )
            );
            let description_width =
                terminal_width.saturating_sub(name_width + 4).max(1);
            let mut lines = textwrap::wrap(&description, description_width);
            if lines.is_empty() {
                lines.push(std::borrow::Cow::Borrowed(""));
            }
            for (line_number, line) in lines.iter().enumerate() {
                if line_number == 0 {
                    help.push_str(&prefix);
                    help.push_str(&styled_help_value(
                        command_style,
                        command.get_name(),
                        color,
                    ));
                    let _ = writeln!(help, "  {line}");
                } else {
                    help.push_str(&" ".repeat(prefix.len() + name_width + 2));
                    let _ = writeln!(help, "{line}");
                }
            }
        }
        help.push('\n');
    }
    help
}

fn styled_help_value(
    style: clap::builder::styling::Style,
    value: &str,
    color: bool,
) -> String {
    if color {
        format!("{style}{value}{style:#}")
    } else {
        value.to_string()
    }
}

fn parse_cli() -> Cli {
    let matches = configure_cli_command(Cli::command()).get_matches();
    let cli =
        Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    if let Some(fzf) = fzf_flag(&matches) {
        // `fzf.enabled` only applies with a terminal to show fzf on, so
        // scripts keep getting the "multiple entries found" error.
        commands::set_fzf_select(
            fzf || (std::io::stderr().is_terminal()
                && rbw::config::Config::load()
                    .is_ok_and(|config| config.fzf.enabled)),
        );
    }
    cli
}

// The `--fzf` flag of the (sub)command being run, or `None` if it has none.
fn fzf_flag(matches: &clap::ArgMatches) -> Option<bool> {
    let mut matches = matches;
    loop {
        if let Ok(Some(fzf)) = matches.try_get_one::<bool>("fzf") {
            return Some(*fzf);
        }
        matches = matches.subcommand()?.1;
    }
}

#[derive(Debug, clap::Subcommand)]
enum Opt {
    #[command(about = "Native messaging bridge for browser extensions")]
    NativeMessaging {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    #[command(about = "Get or set configuration options")]
    Config {
        #[command(subcommand)]
        config: Config,
    },

    #[command(about = "Manage configured accounts")]
    Account {
        #[command(subcommand)]
        account: AccountCmd,
    },

    #[command(about = "Manage the background agent")]
    Agent {
        #[command(subcommand)]
        agent: AgentCmd,
    },
    #[command(about = "Manage the authenticated remote field API")]
    Api {
        #[command(flatten)]
        format: StructuredOutputArgs,
        #[command(subcommand)]
        api: ApiCmd,
    },

    #[command(about = "Inspect remote API access policies")]
    Policy {
        #[command(flatten)]
        format: StructuredOutputArgs,
        #[command(subcommand)]
        policy: PolicyInspectCmd,
    },

    // Kept for compatibility; `rbw security unlock` is the documented
    // front end.
    #[command(
        hide = true,
        about = "Manage desktop keyring unlock and fingerprint confirmation"
    )]
    SecretService {
        #[command(subcommand)]
        secret_service: SecretServiceCmd,
    },

    // Kept for compatibility (and for `generate`); `rbw security unlock`
    // is the documented front end.
    #[command(
        hide = true,
        about = "Use Termux Android Keystore for native unlocks"
    )]
    Termux {
        #[command(subcommand)]
        termux: TermuxCmd,
    },

    #[command(
        about = "Register this device with the Bitwarden server",
        long_about = "Register this device with the Bitwarden server\n\n\
            The official Bitwarden server includes bot detection to prevent \
            brute force attacks. In order to avoid being detected as bot \
            traffic, you will need to use this command to log in with your \
            personal API key (instead of your password) first before regular \
            logins will work."
    )]
    Register {
        #[arg(
            long,
            help = "Read the API key client_id and client_secret from \
                standard input, one per line, instead of prompting via \
                pinentry"
        )]
        stdin: bool,
    },

    #[command(about = "Log in to the Bitwarden server")]
    Login {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        #[arg(long, conflicts_with_all = ["stdin", "totp", "ui", "pinentry"], help = "Use the terminal interface")]
        tui: bool,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        #[arg(long, value_enum, conflicts_with_all = ["stdin", "totp", "pinentry"], help = "Choose the sign-in interface")]
        ui: Option<rbw::config::UnlockUi>,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        #[arg(long, conflicts_with_all = ["stdin", "totp", "ui"], help = "Use pinentry for sign-in")]
        pinentry: bool,
        #[arg(long, help = "Read the password from standard input")]
        stdin: bool,
        #[arg(
            long,
            help = "TOTP code for the 2FA challenge, if the account \
                requires it (only meaningful with --stdin)"
        )]
        totp: Option<String>,
    },

    #[command(about = "Print version information")]
    Version,

    #[command(about = "Unlock the local Bitwarden database")]
    Unlock {
        #[arg(long, value_enum, help = "Choose the unlock interface", conflicts_with_all = ["stdin", "pinentry"])]
        ui: Option<rbw::config::UnlockUi>,
        #[arg(long, help = "Hide all password input feedback in integrated dialogs", conflicts_with_all = ["stdin", "pinentry"])]
        no_echo: bool,
        #[arg(
            long,
            help = "Skip the fingerprint scan of an enrolled account and ask for the master password (the default in SSH sessions; also RBW_NO_FINGERPRINT)",
            conflicts_with_all = ["stdin", "pinentry", "credentials_only"]
        )]
        no_fingerprint: bool,
        #[arg(long, help = "Use only pinentry, bypassing configured automatic unlock providers", conflicts_with_all = ["stdin", "all"])]
        pinentry: bool,
        #[arg(
            long,
            help = "Read the password from standard input",
            conflicts_with = "all"
        )]
        stdin: bool,
        #[arg(
            long,
            help = "TOTP code for the 2FA challenge on first-time login, \
                if the account requires it (only meaningful with --stdin)",
            conflicts_with = "all"
        )]
        totp: Option<String>,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting \
                as needed) every account instead of just the active one"
        )]
        all: bool,
        #[arg(
            long,
            help = "Replace an unlock already in progress (stopping it) and \
                prompt even if the account is already unlocked",
            conflicts_with_all = ["credentials_only", "stdin", "pinentry", "all"]
        )]
        force: bool,
        #[arg(
            long,
            hide = true,
            help = "Unlock only from the account's configured credential \
                source, never prompting; do nothing without one (used by \
                the agent to unlock the accounts that follow another one)",
            conflicts_with_all = ["stdin", "pinentry", "all", "ui", "no_echo", "totp"]
        )]
        credentials_only: bool,
    },

    #[command(about = "Check if the local Bitwarden database is unlocked")]
    Unlocked,

    #[command(
        about = "Show information about rbw, its agent and the accounts"
    )]
    Status {
        #[command(flatten)]
        format: StructuredOutputArgs,
        #[arg(
            long,
            help = "Show the full report: agent settings and each account's server, unlock policy and database contents (structured output always has them)"
        )]
        full: bool,
    },

    #[command(about = "Update the local copy of the Bitwarden database")]
    Sync {
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and sync every account instead of just the \
                already-unlocked ones"
        )]
        all: bool,
    },

    #[command(
        about = "Browse, search, and edit entries in an interactive terminal UI",
        long_about = "Browse, search, and edit entries in an interactive \
            terminal UI\n\n\
            Launches a full-screen interface for fuzzy-searching the vault, \
            viewing entry details (with reveal/copy for secrets), and editing \
            entries inline or in your $EDITOR.",
        visible_alias = "ui"
    )]
    Tui {
        #[arg(help = "Optional initial search term")]
        term: Option<String>,
        #[arg(
            long,
            help = "Unlock and load every configured account up front, \
                not just the ones already unlocked",
            conflicts_with = "from_file"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Browse a `rbw export` file directly instead of a \
                configured account -- read-only unless --write is also \
                given, no config/agent/account is touched. Prompts for a \
                passphrase if the file is gpg-encrypted (`rbw export \
                --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            requires = "from_file",
            help = "With --from-file, allow editing/adding/deleting \
                entries and attachments, saving back to the file (a .bak \
                copy of the pre-edit file is made once, at startup)"
        )]
        write: bool,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
        #[arg(
            long,
            value_name = "SECONDS",
            conflicts_with = "from_file",
            help = "Automatically lock the TUI after this many seconds of inactivity (0 disables it; defaults to config.yaml)"
        )]
        screen_lock_timeout: Option<u64>,
    },

    #[command(
        name = "export-info",
        about = "Show counts and metadata from an export file",
        long_about = "Show counts and metadata from an export file\n\n\
            Reads rbw's own JSON or gpg-encrypted export, Bitwarden's JSON, \
            password-protected Encrypted JSON, zip, or CSV export, and prints \
            entry-type, note, passkey, collection, folder, attachment, and \
            other available counts. Reads from stdin if no file is given.\n\n\
            --format is auto-detected by default. Use --decrypt or \
            --decrypt-passphrase for password-protected exports."
    )]
    ExportInfo {
        #[arg(
            help = "Export file to inspect (defaults to stdin if omitted)"
        )]
        file: Option<std::path::PathBuf>,
        #[arg(
            long,
            alias = "type",
            value_enum,
            default_value = "auto",
            help = "Export format to inspect (default: auto-detect)"
        )]
        format: crate::export_info::Format,
        #[arg(
            long,
            conflicts_with = "decrypt_passphrase",
            help = "Decrypt a password-protected export using \
                RBW_EXPORT_PASSPHRASE or a tty prompt"
        )]
        decrypt: bool,
        #[arg(
            long,
            value_name = "PASSPHRASE",
            help = "Passphrase for a password-protected export (prefer \
                --decrypt to keep it out of process listings)"
        )]
        decrypt_passphrase: Option<String>,
        #[arg(short = 'j', long, help = "Display the counts as JSON")]
        json: bool,
    },

    #[command(
        about = "Write a rotated backup of the vault into a directory",
        long_about = "Write a backup of the active account into DIR, the way \
            unattended backup jobs need it: an rbw export (gpg-encrypted \
            with --passphrase-file or $RBW_EXPORT_PASSPHRASE, attachments \
            included) named bw-export-<UTC timestamp>, a bw-export-latest \
            link to it, and a LAST_BACKUP file holding the unix time of the \
            last success. Backups older than --retention-days are deleted; \
            the newest one is always kept. Syncs the account first."
    )]
    Backup {
        #[arg(help = "Directory to write backups into (created if missing)")]
        dir: std::path::PathBuf,
        #[arg(
            long,
            default_value_t = 0,
            help = "Delete backups older than this many days (0 keeps all)"
        )]
        retention_days: u64,
        #[arg(long, help = "Leave attachment contents out of the backup")]
        no_attachments: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Encrypt with the passphrase in FILE (default: \
                $RBW_EXPORT_PASSPHRASE; unencrypted if neither is set). A \
                leading $CREDENTIALS_DIRECTORY is expanded."
        )]
        passphrase_file: Option<std::path::PathBuf>,
    },
    #[command(
        about = "Export the entire vault as decrypted JSON",
        long_about = "Export the entire vault as decrypted JSON\n\n\
            Outputs all entries (with full details) and collections \
            to stdout, or to a file given -o/--output. Suitable for \
            backup or migration to another instance via `rbw import`.\n\n\
            --format selects the output shape: rbw's own (the default), \
            or one of Bitwarden's own \"JSON\", \"Encrypted JSON\", \"zip \
            (with attachments)\", and CSV export formats -- for migrating \
            to the official Bitwarden clients, or anything else that \
            reads their export shapes. Bitwarden's CSV format has no \
            columns for Card/Identity/SSH key entries, so \
            --format bitwarden-csv skips them (with a warning), matching \
            what the official clients do. Archived and trashed entries are \
            included by default; use --skip-archived and/or --skip-trash \
            to omit them.\n\n\
            With --encrypt, rbw's own format is written as a \
            symmetrically gpg-encrypted tar.gz archive instead of raw \
            JSON. --format bitwarden-encrypted-json always needs a \
            password and prompts for one on its own even without \
            --encrypt; --encrypt there just supplies it inline instead, \
            skipping the prompt. Either way, the passphrase is read from \
            $RBW_EXPORT_PASSPHRASE if set, and prompted for on the \
            terminal (with confirmation) otherwise; it can also be passed \
            inline as `--encrypt PASSPHRASE`, but that exposes it to `ps` \
            and shell history."
    )]
    Export {
        #[arg(
            long,
            alias = "type",
            value_enum,
            default_value = "rbw",
            help = "Export format to produce (default: rbw's own)"
        )]
        format: crate::import_bitwarden::ExportFormat,

        #[arg(
            long,
            help = "Also download and embed decrypted attachment \
                contents (base64-encoded) in the export. This makes \
                the export considerably larger and slower to produce."
        )]
        attachments: bool,

        #[arg(
            long = "skip-trash",
            help = "Exclude trashed entries from the export (included by default)"
        )]
        skip_trash: bool,

        #[arg(
            long = "skip-archived",
            help = "Exclude archived entries from the export (included by default)"
        )]
        skip_archived: bool,

        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "",
            value_name = "PASSPHRASE",
            help = "Symmetrically gpg-encrypt the export as a tar.gz \
                archive (rbw's own format). Optional with --format \
                bitwarden-encrypted-json (which prompts on its own \
                either way) to supply that format's password inline \
                instead. If PASSPHRASE is omitted, rbw reads it from \
                RBW_EXPORT_PASSPHRASE or prompts on the controlling tty \
                (twice, to confirm); passing it inline exposes it to `ps` \
                and shell history. rbw's own gpg format requires `gpg` \
                on PATH."
        )]
        encrypt: Option<String>,

        #[arg(
            short,
            long,
            value_name = "FILE",
            help = "Write the export to FILE instead of stdout. The file \
                is created with mode 0600."
        )]
        output: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "COLLECTION",
            help = "Only export entries in this collection (name or ID) \
                instead of the entire vault"
        )]
        collection: Option<String>,
        #[arg(
            long,
            value_name = "ORG",
            help = "Only export entries in this organization (name or ID); \
                combine with --collection to disambiguate a collection \
                name that exists in more than one org"
        )]
        org: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read an rbw export file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted input export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Import data produced by `rbw export` or a Bitwarden vault \
            export",
        long_about = "Import data produced by `rbw export` or a Bitwarden \
            vault export\n\n\
            Reads an export file and recreates its entries and collections \
            in the target account's vault (see the global --account/-a \
            flag). Reads from stdin if no file is given.\n\n\
            --format selects how the file is parsed; it defaults to \
            auto-detecting between rbw's own export (JSON, or a \
            gpg-encrypted tar.gz produced by `rbw export --encrypt`) and \
            Bitwarden's own \"JSON\", \"Encrypted JSON\", and \"zip (with \
            attachments)\" export formats. Pass it explicitly if \
            auto-detection guesses wrong.\n\n\
            --decrypt/--decrypt-passphrase supplies the passphrase needed \
            for either an rbw gpg-encrypted archive or a Bitwarden \
            password-protected \"Encrypted JSON\" export: with --decrypt, \
            it's read from $RBW_EXPORT_PASSPHRASE if set, and prompted for \
            on the terminal otherwise; --decrypt-passphrase takes it \
            inline, but that exposes it to `ps` and shell history.\n\n\
            --collection redirects every imported entry into a single \
            existing collection, ignoring whatever \
            organization/collection/folder metadata the export carries; \
            --org disambiguates --collection's name when it exists in more \
            than one organization (it has no effect without \
            --collection).\n\n\
            Entries that already exist (matched by name, and username for \
            logins) are left untouched and reported as skipped; pass \
            --overwrite to update them in place instead. Entries belonging \
            to an organization this account isn't a member of are imported \
            into the personal vault instead (unless --collection is given)."
    )]
    Import {
        #[arg(help = "Export file to import (defaults to stdin if omitted)")]
        file: Option<std::path::PathBuf>,
        #[arg(
            long,
            alias = "type",
            value_enum,
            default_value = "auto",
            help = "Export format to expect (default: auto-detect)"
        )]
        format: crate::import_bitwarden::ImportFormat,
        #[arg(
            long,
            conflicts_with = "decrypt_passphrase",
            help = "Decrypt a passphrase-protected export (an rbw \
                gpg-encrypted archive, or a Bitwarden \"Encrypted JSON\" \
                export) using RBW_EXPORT_PASSPHRASE or a tty prompt"
        )]
        decrypt: bool,
        #[arg(
            long,
            value_name = "PASSPHRASE",
            help = "Passphrase to decrypt a passphrase-protected export \
                (produced by `rbw export --encrypt`, or Bitwarden's \
                \"Encrypted JSON\" export). Prefer --decrypt, which keeps \
                the passphrase out of `ps` and shell history"
        )]
        decrypt_passphrase: Option<String>,
        #[arg(
            long,
            value_name = "COLLECTION",
            help = "Import every entry into this existing collection \
                instead of whatever organization/collection/folder \
                metadata the export carries"
        )]
        collection: Option<String>,
        #[arg(
            long,
            value_name = "ORG",
            help = "Resolve --collection's name against only this \
                organization (name or ID), for when the same collection \
                name exists in more than one org"
        )]
        org: Option<String>,
        #[arg(
            long,
            help = "Overwrite entries that already exist (matched by \
                name/username) instead of skipping them"
        )]
        overwrite: bool,
    },

    #[command(
        about = "List all entries in the local Bitwarden database",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, password, folder, type, \
                collections, modified, account, attachments. Multiple fields \
                will be separated by tabs. Without it: id, name, user, plus \
                account and attachments where they apply. With it, only the \
                fields named are shown.",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[arg(help = "Optional search term to filter the listed entries")]
        term: Option<String>,
        #[arg(
            short = 'A',
            long,
            help = "Only show entries that have attachments"
        )]
        with_attachments: bool,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[arg(
            long,
            help = "Include password column (shows sensitive data in plain text)"
        )]
        insecure: bool,
        #[arg(
            long,
            value_name = "COLLECTION",
            help = "Only list entries in this collection (name or ID)"
        )]
        collection: Option<String>,
        #[arg(
            long,
            value_name = "ORG",
            help = "Only list entries in this organization (name or ID); \
                combine with --collection to disambiguate a collection \
                name that exists in more than one org"
        )]
        org: Option<String>,
        #[arg(
            long,
            help = "Show only archived entries",
            conflicts_with = "include_archived"
        )]
        archived: bool,
        #[arg(
            long,
            help = "Include archived entries alongside normal ones (by \
                default, archived entries are hidden unless `--archived`/\
                `--include-archived` is given, or `hide.archived` is set to \
                false in config.yaml)"
        )]
        include_archived: bool,
        #[arg(
            long,
            alias = "deleted",
            help = "Show only trashed entries (i.e. removed via `rbw \
                remove`/`rbw delete`)",
            conflicts_with = "include_trashed"
        )]
        trashed: bool,
        #[arg(
            long,
            alias = "include-deleted",
            help = "Include trashed entries alongside normal ones (by \
                default, trashed entries are hidden unless `--trashed`/\
                `--include-trashed` is given, or `hide.trashed` is set to \
                false in config.yaml)"
        )]
        include_trashed: bool,
        #[arg(
            long,
            value_name = "AGE",
            value_parser = rbw::timefmt::parse_duration,
            conflicts_with_all = ["term", "from_file"],
            help = "Only list entries last modified more than AGE ago \
                (e.g. `90d`, `1year`), based on the server's revision \
                date. Entries synced before rbw stored that date are \
                skipped until the next `rbw sync`"
        )]
        older_than: Option<std::time::Duration>,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and include every account instead of just the \
                already-unlocked ones",
            conflicts_with = "from_file"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "List a `rbw export` file directly instead of a \
                configured account -- no config/agent/account is touched. \
                Prompts for a passphrase if the file is gpg-encrypted \
                (`rbw export --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Get the primary value (password) of a given entry")]
    Get {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(short, long, help = "Field to get")]
        field: Option<String>,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[cfg(feature = "clipboard")]
        #[arg(short, long, help = "Copy result to clipboard")]
        clipboard: bool,
        #[arg(short, long, help = "List fields in this entry")]
        list_fields: bool,
        #[arg(short = 'v', long, help = "Print matched item name to stderr")]
        verbose: bool,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and search every account instead of just the \
                already-unlocked ones"
        )]
        all: bool,
        #[arg(
            long,
            help = "Don't resolve NAME against a configured `aliases` entry \
                (see config.yaml), even if it matches one"
        )]
        no_alias: bool,
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with = "all",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Show all details of a given entry")]
    Show {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and search every account instead of just the \
                already-unlocked ones"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with = "all",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Search for entries")]
    Search {
        #[arg(
            help = "Search term to locate entries",
            required_unless_present = "url"
        )]
        term: Option<String>,
        #[arg(
            long,
            value_name = "URL",
            conflicts_with_all = ["from_file", "insecure", "with_attachments"],
            help = "Logins for this page, by rbw's URI matching (the browser \
                extension's): those saved for it, or with a term every login \
                whose name, user, folder or URIs contain each of its words, \
                these first. Never matches notes, custom fields or secrets; \
                --json prints metadata only (id, name, user, folder, uris, \
                site, has_password, has_totp)"
        )]
        url: Option<String>,
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, password, folder, type, \
                collections, modified, account, attachments. Multiple fields \
                will be separated by tabs. Without it: id, name, user, plus \
                account and attachments where they apply. With it, only the \
                fields named are shown.",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(
            long,
            value_name = "COLLECTION",
            help = "Only search entries in this collection (name or ID)"
        )]
        collection: Option<String>,
        #[arg(
            long,
            value_name = "ORG",
            help = "Only search entries in this organization (name or ID); \
                combine with --collection to disambiguate a collection \
                name that exists in more than one org"
        )]
        org: Option<String>,
        #[arg(
            short = 'A',
            long,
            help = "Only show entries that have attachments"
        )]
        with_attachments: bool,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[arg(
            long,
            help = "Include password column (shows sensitive data in plain text)"
        )]
        insecure: bool,
        #[arg(
            long,
            help = "Show only archived entries",
            conflicts_with = "include_archived"
        )]
        archived: bool,
        #[arg(
            long,
            help = "Include archived entries alongside normal ones (by \
                default, archived entries are hidden unless `--archived`/\
                `--include-archived` is given, or `hide.archived` is set to \
                false in config.yaml)"
        )]
        include_archived: bool,
        #[arg(
            long,
            alias = "deleted",
            help = "Show only trashed entries (i.e. removed via `rbw \
                remove`/`rbw delete`)",
            conflicts_with = "include_trashed"
        )]
        trashed: bool,
        #[arg(
            long,
            alias = "include-deleted",
            help = "Include trashed entries alongside normal ones (by \
                default, trashed entries are hidden unless `--trashed`/\
                `--include-trashed` is given, or `hide.trashed` is set to \
                false in config.yaml)"
        )]
        include_trashed: bool,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and include every account instead of just the \
                already-unlocked ones",
            conflicts_with = "from_file"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Search a `rbw export` file directly instead of a \
                configured account -- no config/agent/account is touched. \
                Prompts for a passphrase if the file is gpg-encrypted \
                (`rbw export --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "List or download file attachments")]
    Attachment {
        #[command(subcommand)]
        attachment: Attachment,
    },

    #[command(
        about = "Manage Bitwarden Sends",
        long_about = "Manage Bitwarden Sends\n\n\
            Create, view, edit, list, and delete end-to-end encrypted Bitwarden \
            Sends (text and files)."
    )]
    Send {
        #[command(subcommand)]
        send: SendCmd,
    },

    #[command(
        about = "Display the authenticator code for a given entry",
        visible_alias = "totp"
    )]
    Code {
        #[command(flatten)]
        find_args: FindArgs,
        #[cfg(feature = "clipboard")]
        #[arg(short, long, help = "Copy result to clipboard")]
        clipboard: bool,
        #[arg(
            long,
            help = "With multiple accounts configured, unlock (prompting as \
                needed) and search every account instead of just the \
                already-unlocked ones"
        )]
        all: bool,
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with = "all",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Inject secrets into a template")]
    Inject {
        #[arg(
            short = 'i',
            long = "in-file",
            help = "Read the template from a file"
        )]
        input: Option<std::path::PathBuf>,
        #[arg(
            short = 'o',
            long = "out-file",
            help = "Write the rendered template to a file"
        )]
        output: Option<std::path::PathBuf>,
    },

    #[command(
        about = "Print the environment kept in a secure note, or run a \
            command with it",
        long_about = "Print the environment kept in a secure note, or run a \
            command with it\n\n\
            The environment is the item data `dev.pschmitt.rbw.environment` \
            (or Keyguard's `keyguard.environment`): named variables with a \
            value of their own or the password or a field of another item, \
            read now. Without a command it is printed as `export` lines for \
            `eval \"$(rbw env NOTE)\"`. Change it with `rbw edit NOTE --env \
            NAME=VALUE`, `--env-ref`, `--env-unset`, `--env-remove`."
    )]
    Env {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            value_enum,
            default_value_t = commands::EnvFormat::Shell,
            help = "How to print it"
        )]
        format: commands::EnvFormat,
        #[arg(
            last = true,
            help = "Run this command with the environment set"
        )]
        command: Vec<OsString>,
    },

    #[command(
        about = "GnuPG with the GPG keys of the vault (virtual OpenPGP cards)",
        long_about = "GnuPG with the GPG keys of the vault\n\n\
            With `gpgCard.enable`, rbw-agent offers each GPG key of the \
            vault (the item data `dev.pschmitt.rbw.gpg.privateKey`, or \
            Keyguard's `keyguard.gpg.private_key.armored`, of a secure \
            note) as an OpenPGP smartcard, through pcscd and vsmartcard's \
            vpcd reader. GnuPG then signs and decrypts with it like with a \
            key on a YubiKey; the PIN is the master password. See \
            docs/gpg.md."
    )]
    Gpg {
        #[command(subcommand)]
        gpg: GpgCommand,
    },

    #[command(about = "Run a command with injected values")]
    Run {
        #[arg(
            long,
            default_value = "./.env",
            help = "Read environment bindings from an env file"
        )]
        env_file: std::path::PathBuf,
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<OsString>,
    },

    #[command(
        about = "Add a new password to the database",
        long_about = "Add a new password to the database\n\n\
            This command will open a text editor to enter \
            the password and notes. The editor to use is determined \
            by the value of the $VISUAL or $EDITOR environment variables.
            The first line will be saved as the password and the \
            remainder will be saved as a note.",
        visible_alias = "create"
    )]
    Add {
        #[arg(help = "Name of the password entry")]
        name: Option<String>,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
        #[arg(
            long,
            value_name = "COLLECTION",
            conflicts_with = "from_file",
            help = "Create the entry in this organization collection (name \
                or ID) instead of the personal vault; repeat for several \
                collections of the same organization"
        )]
        collection: Vec<String>,
        #[arg(
            long,
            value_name = "ORG",
            requires = "collection",
            help = "Resolve --collection's name against only this \
                organization (name or ID), for when the same collection \
                name exists in more than one org"
        )]
        org: Option<String>,
        #[arg(
            long,
            help = "Ask for the master password before the entry is used \
                (master password reprompt)"
        )]
        reprompt: bool,
        #[arg(long, help = "Add via YAML editor (structured mode)")]
        yaml: bool,
        #[arg(long, help = "Add via JSON editor (structured mode)")]
        json: bool,
        #[arg(
            short = 'g',
            long = "generate",
            help = "Generate a password instead of entering one, using \
                the same flags as `rbw gen` (mutually exclusive with \
                piping an explicit entry via stdin)"
        )]
        generate: bool,
        #[command(flatten)]
        pwgen: PasswordGenArgs,
        #[arg(
            long,
            conflicts_with_all = ["user", "uri", "generate"],
            help = "Create a secure note instead of a login. If stdin is \
                piped, it is stored verbatim as the note (NAME is then \
                required) instead of being parsed as a YAML/JSON entry"
        )]
        secure_note: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Add the entry directly to a `rbw export` file instead \
                of a configured account -- no config/agent/account is \
                touched. Prompts for a passphrase if the file is \
                gpg-encrypted (`rbw export --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Generate a new password",
        long_about = "Generate a new password\n\n\
            If given a password entry name, also save the generated \
            password to the database.",
        visible_alias = "gen"
    )]
    Generate {
        #[command(flatten)]
        pwgen: PasswordGenArgs,
        #[arg(help = "Name of the password entry")]
        name: Option<String>,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
        #[arg(
            long,
            value_name = "COLLECTION",
            requires = "name",
            help = "Save the entry in this organization collection (name \
                or ID) instead of the personal vault; repeat for several \
                collections of the same organization"
        )]
        collection: Vec<String>,
        #[arg(
            long,
            value_name = "ORG",
            requires = "collection",
            help = "Resolve --collection's name against only this \
                organization (name or ID)"
        )]
        org: Option<String>,
    },

    #[command(
        about = "Modify an existing password",
        long_about = "Modify an existing password\n\n\
            This command will open a text editor with the existing \
            password and notes of the given entry for editing. \
            The editor to use is determined  by the value of the \
            $VISUAL or $EDITOR environment variables. The first line \
            will be saved as the password and the remainder will be saved \
            as a note."
    )]
    Edit {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "Edit as YAML (structured mode)")]
        yaml: bool,
        #[arg(long, help = "Edit as JSON (structured mode)")]
        json: bool,
        #[arg(
            long,
            conflicts_with_all = ["no_reprompt", "field", "from_file"],
            help = "Turn master password reprompt on for the entry"
        )]
        reprompt: bool,
        #[arg(
            long,
            conflicts_with_all = ["field", "from_file"],
            help = "Turn master password reprompt off for the entry"
        )]
        no_reprompt: bool,
        #[arg(
            short,
            long,
            value_name = "FIELD",
            conflicts_with_all = ["yaml", "json", "from_file"],
            help = "Edit a single field (name, username, password, notes, \
                totp, uris, or a custom field name) instead of password + \
                notes. The new value is read from stdin when it is not a \
                terminal, else from $EDITOR prefilled with the current \
                value. A missing custom field is created as hidden."
        )]
        field: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["yaml", "field", "from_file"],
            help = "Read a JSON merge patch (RFC 7396) from stdin and apply \
                it to the entry as `--json` shows it: objects merge, null \
                removes a key, `fields` and `uris` are replaced whole. \
                Nothing is printed, so it also works with --redact; a \
                masked value is refused"
        )]
        patch: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Edit an entry directly in a `rbw export` file instead \
                of a configured account -- no config/agent/account is \
                touched. Prompts for a passphrase if the file is \
                gpg-encrypted (`rbw export --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
        #[arg(
            long = "setting",
            value_name = "NAME=on|off",
            value_parser = Suggest(item_settings::SETTING_VALUES),
            hide_possible_values = true,
            conflicts_with_all = ["yaml", "json", "field", "patch", "from_file"],
            help = "Switch one of rbw's settings for this item \
                (e.g. passkey.skipPassword=on, sshAgent.present=off), kept \
                as a special custom field: on, off, or default (removes the \
                field; so does off for a setting that is only on or off). \
                Repeatable; saves without opening an editor"
        )]
        settings: Vec<String>,
        #[command(flatten)]
        item_data: item_settings::ItemDataArgs,
    },

    #[command(
        about = "Use passkeys in automated browsers and synchronize counters"
    )]
    Passkey {
        #[command(subcommand)]
        passkey: Passkey,
    },

    #[command(about = "Set specific fields of an existing entry")]
    Set {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "New entry name")]
        name: Option<String>,
        #[arg(long, help = "New username (Login entries only)")]
        username: Option<String>,
        #[arg(
            long,
            group = "password_source",
            help = "New password (Login entries only). Visible in the \
                process list and shell history -- prefer \
                --password-stdin/--password-file/--password-env/--generate \
                for real secrets"
        )]
        password: Option<String>,
        #[arg(
            long,
            group = "password_source",
            requires = "yes",
            help = "Read the new password from stdin (first line; a \
                single trailing newline is stripped). Requires -y, since \
                stdin can't also answer the confirmation prompt"
        )]
        password_stdin: bool,
        #[arg(
            long,
            value_name = "FILE",
            group = "password_source",
            help = "Read the new password from FILE (a single trailing \
                newline is stripped)"
        )]
        password_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "VAR",
            group = "password_source",
            help = "Read the new password from environment variable VAR"
        )]
        password_env: Option<String>,
        #[arg(
            short = 'g',
            long = "generate",
            group = "password_source",
            conflicts_with = "bulk",
            help = "Generate a new password (using the configured password \
                generation policy, overridable with the pwgen flags) and \
                store it. Nothing is printed unless --output-file is given"
        )]
        generate: bool,
        #[command(flatten)]
        pwgen: PasswordGenArgs,
        #[arg(
            long,
            value_name = "FILE",
            requires = "generate",
            requires = "yes",
            help = "With --generate, write the new password to FILE (mode \
                0600, `-` for stdout) once it has been stored, e.g. to \
                pipe it into `sops set`. Requires -y, so the file is only \
                ever written for a password that was actually saved"
        )]
        output_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            alias = "note",
            group = "notes_source",
            help = "New notes (empty string to clear)"
        )]
        notes: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            group = "notes_source",
            help = "Read the new notes from FILE (a single trailing \
                newline is stripped, internal newlines are kept; an empty \
                file clears the notes)"
        )]
        notes_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            number_of_values = 1,
            help = "Replace URIs (Login entries only; can be repeated)"
        )]
        uri: Vec<String>,
        #[arg(
            long,
            group = "totp_source",
            help = "New TOTP secret (Login entries only)"
        )]
        totp: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            group = "totp_source",
            help = "Read the new TOTP secret from FILE"
        )]
        totp_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "VAR",
            group = "totp_source",
            help = "Read the new TOTP secret from environment variable VAR"
        )]
        totp_env: Option<String>,
        #[arg(
            long,
            value_name = "NAME[=VALUE]",
            number_of_values = 1,
            help = "Set custom field NAME (replacing the first field of \
                that name, keeping its type; otherwise adding a new hidden \
                field). Without =VALUE the value is read from stdin (a \
                single trailing newline is stripped), e.g. `--field NAME \
                ENTRY <<< value`. Can be repeated"
        )]
        field: Vec<String>,
        #[arg(
            long,
            value_name = "NAME=FILE",
            number_of_values = 1,
            help = "Like --field, but read the value from FILE (a single \
                trailing newline is stripped). Can be repeated"
        )]
        field_file: Vec<String>,
        #[arg(
            long,
            value_name = "NAME=VAR",
            number_of_values = 1,
            help = "Like --field, but read the value from environment \
                variable VAR. Can be repeated"
        )]
        field_env: Vec<String>,
        #[arg(long, help = "Show old \u{2192} new diff after updating")]
        diff: bool,
        #[arg(long, number_of_values = 1, help = "File(s) to attach")]
        attachment: Vec<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "REVISION_DATE",
            conflicts_with_all = ["bulk", "from_file"],
            help = "Only update the entry if its server revision date \
                (`revision_date` in `rbw get --output json`) still equals \
                REVISION_DATE, i.e. nobody changed it in the meantime. \
                Syncs first"
        )]
        if_revision: Option<String>,
        #[arg(
            long,
            help = "Treat each needle as an independent entry to update"
        )]
        bulk: bool,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Update an entry (or, with --bulk, every matching entry) \
                directly in a `rbw export` file instead of a configured \
                account -- no config/agent/account is touched. Prompts for \
                a passphrase if the file is gpg-encrypted (`rbw export \
                --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Remove a given entry",
        visible_aliases = ["rm", "delete", "del"]
    )]
    Remove {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Permanently delete the entry instead of moving it to \
                the trash -- this cannot be undone. Falls back to a \
                trashed entry if no live one matches, so this also \
                purges something already in the trash.",
            conflicts_with = "from_file"
        )]
        force: bool,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Remove an entry directly from a `rbw export` file \
                instead of a configured account -- no config/agent/account \
                is touched. Prompts for a passphrase if the file is \
                gpg-encrypted (`rbw export --encrypt`)."
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Move an entry to another account or into collections",
        visible_alias = "mv",
        long_about = "Move an entry to another account or into collections\n\n\
            With --to-collection, the entry stays in its account and moves \
            into the given collections instead (same as `rbw collection \
            assign`): a personal entry moves into their organization, \
            re-encrypted for it, and keeps its id, history, passkeys and \
            attachments.\n\n\
            With --to, it recreates the entry in --to's vault (attachments included \
            unless --no-attachments) and then moves the original to its \
            account's trash, where `rbw restore` can bring it back. The \
            source is the account the entry is found in: --account, or \
            every account `rbw get` would search. The original is trashed by \
            default (--trash); --delete removes it permanently and --keep \
            leaves it alone (a copy). Nothing is trashed or deleted unless \
            the copy was verifiably created; an entry with the same name \
            and username already in --to stops the move."
    )]
    Move {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            value_name = "ACCOUNT",
            required_unless_present = "to_collections",
            help = "Account to move the entry to"
        )]
        to: Option<String>,
        #[arg(
            long = "to-collection",
            value_name = "COLLECTION",
            conflicts_with_all = ["to", "no_attachments", "trash", "delete", "keep", "collection", "org"],
            help = "Collection (name or ID) to move the entry into, in its \
                own account -- repeat for multiple"
        )]
        to_collections: Vec<String>,
        #[arg(long, help = "Don't copy the entry's attachments")]
        no_attachments: bool,
        #[arg(
            long,
            conflicts_with_all = ["delete", "keep"],
            help = "Move the original to the trash (default)"
        )]
        trash: bool,
        #[arg(
            long,
            conflicts_with_all = ["trash", "keep"],
            help = "Delete the original permanently"
        )]
        delete: bool,
        #[arg(
            long,
            conflicts_with_all = ["trash", "delete"],
            help = "Keep the original (copy instead of move)"
        )]
        keep: bool,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(
        about = "Copy an entry to another configured account",
        visible_alias = "cp",
        long_about = "Copy an entry to another configured account\n\n\
            Same as `rbw move --keep`: recreates the entry in --to's vault \
            (attachments included unless --no-attachments) and leaves the \
            original untouched. An entry with the same name and username \
            already in --to stops the copy."
    )]
    Copy {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            value_name = "ACCOUNT",
            help = "Account to copy the entry to"
        )]
        to: String,
        #[arg(long, help = "Don't copy the entry's attachments")]
        no_attachments: bool,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(
        about = "Archive a given entry (hidden from list/search by default)"
    )]
    Archive {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Treat each needle as matching every entry it finds, \
                archiving all of them"
        )]
        bulk: bool,
        #[arg(
            short = 'y',
            long,
            help = "Skip confirmation prompt (only asked with --bulk)"
        )]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read and update a `rbw export` file directly"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Unarchive a given entry")]
    Unarchive {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Treat each needle as matching every entry it finds, \
                unarchiving all of them"
        )]
        bulk: bool,
        #[arg(
            short = 'y',
            long,
            help = "Skip confirmation prompt (only asked with --bulk)"
        )]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read and update a `rbw export` file directly"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Restore a given entry out of the trash (undo `rbw remove`/`rbw delete`)"
    )]
    Restore {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Treat each needle as matching every entry it finds, \
                restoring all of them"
        )]
        bulk: bool,
        #[arg(
            short = 'y',
            long,
            help = "Skip confirmation prompt (only asked with --bulk)"
        )]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read and update a `rbw export` file directly"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(about = "Manage organization collections")]
    Collection {
        #[command(subcommand)]
        collection: Collection,
    },

    #[command(about = "List, create, rename and delete folders")]
    Folder {
        #[command(subcommand)]
        folder: FolderCmd,
    },

    #[command(
        about = "Print the skeleton of an item for `add --json` / `edit --json`",
        visible_alias = "get-template",
        long_about = "Print the skeleton of an item for `add --json` / \
            `edit --json`\n\n\
            This is rbw's own editable format (snake_case keys, the folder \
            by name, the item type in `data.type`), not the Bitwarden \
            CLI's: fill it in and pipe it to `rbw add --json` (or \
            `--yaml` with --yaml). The type names follow `bw get \
            template`: item (a login), item.login, item.card, \
            item.identity, item.securenote, item.sshkey, item.field, \
            item.uri, folder."
    )]
    Template {
        #[arg(value_enum, help = "Which template")]
        kind: commands::TemplateKind,
        #[arg(long, help = "Print YAML instead of JSON")]
        yaml: bool,
    },

    #[command(
        about = "Serve a local REST API over the vault, for scripts",
        long_about = "Serve a local REST API over the vault, for scripts\n\n\
            Listens on a unix socket (default, mode 0600) or, with --port, \
            on a loopback TCP port. Every request needs the bearer token, \
            which is generated at start into a 0600 file in the runtime \
            directory (or read from --token-file). It works through the \
            agent like any rbw command, so unlock the vault first; \
            --redact keeps secrets out of every response. See \
            docs/serve.md."
    )]
    Serve {
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["port", "hostname"],
            help = "Unix socket to listen on [default: serve.sock in the \
                runtime directory]"
        )]
        socket: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "PORT",
            help = "Listen on this TCP port instead of a unix socket"
        )]
        port: Option<u16>,
        #[arg(
            long,
            value_name = "ADDRESS",
            default_value = "127.0.0.1",
            requires = "port",
            help = "Address for --port (a loopback address unless \
                --insecure-bind)"
        )]
        hostname: String,
        #[arg(
            long,
            requires = "port",
            help = "Allow --hostname to be a non-loopback address. The API \
                is then reachable from the network, in plain HTTP"
        )]
        insecure_bind: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read the bearer token from this file (mode 0600, at \
                least 16 characters) instead of generating one"
        )]
        token_file: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 60,
            help = "Time limit for each request"
        )]
        timeout: u64,
    },

    #[command(about = "Manage organizations")]
    Org {
        #[command(subcommand)]
        org: Org,
    },

    #[command(
        about = "Report weak, reused and (with --hibp) breached passwords",
        long_about = "Report weak, reused, http-site and (with --hibp) \
            breached passwords\n\n\
            Checks every live Login entry of the active account. Only \
            entries are reported, never passwords. The strength check \
            estimates the guesses needed (dictionary words, repeats, \
            sequences and keyboard rows count little); logins whose URI is \
            plain http (not localhost) are flagged. --hibp additionally queries \
            Have I Been Pwned's range API, which only ever receives the \
            first 5 hex characters of each password's SHA-1 hash."
    )]
    Audit {
        #[arg(
            long,
            value_name = "BITS",
            default_value_t = 60,
            help = "Flag passwords with an estimated strength below BITS"
        )]
        min_bits: u32,
        #[arg(
            long,
            help = "Also check passwords against Have I Been Pwned \
                (k-anonymity range lookup)"
        )]
        hibp: bool,
        #[arg(long, help = "Exit non-zero if any issue was found")]
        fail: bool,
        #[arg(short, long, value_enum, help = "Output mode: json, yaml")]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },

    #[command(
        about = "Keep entries on the same password as another entry",
        long_about = "Keep entries on the same password as another entry\n\n\
            An entry that follows another one (the \
            `dev.pschmitt.rbw.follows` custom field; the old `rbw.follows` \
            still counts) gets a copy of its password whenever rbw changes it \
            (`rbw set`, `rbw edit`, the TUI, the browser extension). Use it \
            for one login known under another username on another site. \
            Changes made in other clients are caught by `rbw follows sync`. \
            Following also links the entries (`dev.pschmitt.rbw.link.N`, \
            and Keyguard's `keyguard.link.N`, so Keyguard shows them as \
            linked)."
    )]
    Follows {
        #[command(subcommand)]
        follows: Option<Follows>,
    },

    #[command(about = "View the password history for a given entry")]
    History {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            value_name = "N",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "1",
            value_parser = clap::value_parser!(u32).range(1..),
            conflicts_with = "from_file",
            help = "Make the N-th previous password (1 = most recent, the \
                default) current again, e.g. to roll back a rotation. The \
                replaced password moves to the history as usual"
        )]
        restore: Option<u32>,
        #[arg(
            short = 'y',
            long,
            requires = "restore",
            help = "With --restore, skip the confirmation prompt"
        )]
        yes: bool,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },

    #[command(
        about = "Lock the password database",
        long_about = "Lock the password database\n\n\
            With an account selected (via --account or RBW_ACCOUNT), only \
            that account is locked; otherwise every account is locked."
    )]
    Lock {
        #[arg(
            long,
            help = "Lock every configured account, even when an account \
                is selected via --account/RBW_ACCOUNT"
        )]
        all: bool,
    },

    #[command(
        visible_alias = "panic",
        about = "Remove the local database and configured Termux unlock"
    )]
    Purge {
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(
        name = "purge-vault",
        about = "PERMANENTLY delete every entry in this account's vault",
        long_about = "PERMANENTLY delete every entry in this account's \
            personal vault via the server's own purge endpoint (a single \
            call, not a loop of individual deletes). This is not the \
            same as `rbw purge`, which only clears the local database \
            cache -- this command deletes the actual data on the server \
            and cannot be undone. Prompts for the master password (to \
            prove intent, mirroring `rbw login`/`rbw unlock`) and, unless \
            --yes is given, a confirmation; --stdin supplies the password \
            without a pinentry prompt, so `--yes --stdin` (with the \
            password piped in) purges fully non-interactively. Entries \
            assigned to an organization collection aren't touched; \
            purging those needs org owner/admin privileges."
    )]
    PurgeVault {
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the master password from stdin instead of \
                prompting via pinentry"
        )]
        stdin: bool,
    },

    #[command(
        about = "Change the master password, KDF settings or account key",
        long_about = "Change the current account's master password, KDF \
            settings or account encryption key on the server. Each asks \
            for confirmation unless --yes is given and prompts for the \
            current master password via pinentry unless --stdin is given. \
            Other sessions of the account may be logged out."
    )]
    Security {
        #[command(subcommand)]
        security: SecurityCmd,
    },

    #[command(
        about = "Copy vault contents from one configured account to another",
        long_about = "Copy vault contents from one configured account to \
            another\n\n\
            Reads every entry (and collection) from --from's vault and \
            recreates it in --to's vault, using the exact same conversion \
            and entry-creation machinery `rbw export`/`rbw import` use \
            internally -- no file ever touches disk. Both accounts must \
            already be configured (see `rbw account add`) and are unlocked \
            the same way any other command unlocks a named account.\n\n\
            Named `mirror` rather than `sync` to avoid colliding with the \
            pre-existing `rbw sync` (which means \"pull the latest vault \
            from the server for the active account\" and has nothing to do \
            with copying between accounts).\n\n\
            By default the entire source vault is copied; --collection or \
            --org-id scopes it to just one collection or organization \
            instead. --dest-collection redirects every copied entry into \
            one existing collection at the destination, ignoring whatever \
            organization/collection metadata the source carries -- the \
            same semantics as `rbw import --collection`. Entries that \
            already exist at the destination (matched by name, and \
            username for logins) are left untouched unless --overwrite is \
            given -- identical semantics to `rbw import`. --attachments \
            also downloads and re-uploads attachment contents (slower, and \
            considerably more data).\n\n\
            --purge-dest wipes the destination before copying. Combined \
            with --dest-collection, it only permanently deletes entries \
            currently assigned to that one destination collection (the \
            rest of the destination is untouched) -- otherwise it wipes \
            the destination's whole personal vault via the same server- \
            side purge endpoint `rbw purge-vault` uses. --purge-dest still \
            only supports a whole-vault mirror on the *source* side (no \
            --collection/--org-id); combining those is refused with an \
            explanatory error.\n\n\
            This is destructive-adjacent (can overwrite entries, and with \
            --purge-dest can wipe the destination entirely), so it prints \
            a preview and asks for confirmation unless -y/--yes is given. \
            --purge-dest without --dest-collection additionally needs the \
            destination's master password re-proved, exactly like `rbw \
            purge-vault` (`--stdin` supplies it non-interactively); plain \
            mirroring, and --purge-dest combined with --dest-collection, \
            need no fresh password beyond having both accounts unlocked.\n\n\
            --dry-run prints that same preview and stops there -- no \
            confirmation prompt, no destination account touched at all -- \
            for previewing what a mirror would do (including how many \
            entries it would find) without risking it.\n\n\
            --config reads a YAML or JSON file containing a top-level \
            `mirrors` list and executes those specifications in order. The \
            file form is useful for unattended runs with several mirror \
            targets; --yes, --stdin, and --dry-run still apply to the run."
    )]
    Mirror {
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with_all = [
                "from",
                "to",
                "collection",
                "org_id",
                "dest_collection",
                "dest_org",
                "attachments",
                "overwrite",
                "purge_dest",
            ],
            help = "Read one or more mirror specifications from a YAML or JSON file"
        )]
        config: Option<std::path::PathBuf>,
        #[arg(
            long,
            required_unless_present = "config",
            conflicts_with = "config",
            help = "Account to copy from (must already be configured)"
        )]
        from: Option<String>,
        #[arg(
            long,
            required_unless_present = "config",
            conflicts_with = "config",
            help = "Account to copy into (must already be configured)"
        )]
        to: Option<String>,
        #[arg(
            long,
            conflicts_with = "config",
            value_name = "COLLECTION",
            help = "Only copy entries in this collection (name or ID) \
                instead of the entire source vault"
        )]
        collection: Option<String>,
        #[arg(
            long = "org-id",
            conflicts_with = "config",
            value_name = "ID",
            help = "Only copy entries belonging to this organization \
                instead of the entire source vault"
        )]
        org_id: Option<String>,
        #[arg(
            long = "dest-collection",
            conflicts_with = "config",
            value_name = "COLLECTION",
            help = "Import every copied entry into this existing \
                collection at the destination, instead of whatever \
                organization/collection metadata the source carries"
        )]
        dest_collection: Option<String>,
        #[arg(
            long = "dest-org",
            conflicts_with = "config",
            value_name = "ORG",
            help = "Resolve --dest-collection's name against only this \
                destination organization (name or ID), for when the same \
                collection name exists in more than one destination org"
        )]
        dest_org: Option<String>,
        #[arg(
            long,
            conflicts_with = "config",
            help = "Also copy attachment contents (downloaded from the \
                source, re-uploaded to the destination)"
        )]
        attachments: bool,
        #[arg(
            long,
            conflicts_with = "config",
            help = "Overwrite entries that already exist at the \
                destination (matched by name/username) instead of \
                skipping them"
        )]
        overwrite: bool,
        #[arg(
            long,
            conflicts_with = "config",
            help = "Permanently wipe the destination before copying: the \
                whole personal vault, or just --dest-collection's entries \
                if given (refused together with source-side --collection/\
                --org-id)"
        )]
        purge_dest: bool,
        #[arg(
            long,
            conflicts_with = "config",
            requires = "dest_collection",
            help = "Move copies in --dest-collection whose source entry no \
                longer exists to the trash, so the collection becomes an \
                exact copy of the source"
        )]
        prune: bool,
        #[arg(
            long,
            conflicts_with_all = ["config", "collection", "org_id"],
            help = "Copy only the source's personal vault (entries outside \
                any organization)"
        )]
        personal_only: bool,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the destination account's master password from \
                stdin instead of prompting via pinentry (only meaningful \
                with --purge-dest)"
        )]
        stdin: bool,
        #[arg(
            long,
            help = "Print the plan (accounts, scope, entry/collection \
                counts, flags) and exit without touching the destination \
                or prompting for confirmation"
        )]
        dry_run: bool,
    },

    #[command(
        about = "Run a Model Context Protocol server on stdin/stdout",
        long_about = "Run a Model Context Protocol (MCP) server on \
            stdin/stdout, so AI agents can list, search, read, create, \
            update, archive, delete and restore entries, manage \
            attachments and collections, and run other rbw commands.\n\n\
            Secrets stay masked: every tool runs rbw with --redact, secret \
            values are passed to rbw through its environment or stdin, and \
            the tools that need one (secret_to_file, generate, \
            attachment_download) write it to a file and only report its \
            size."
    )]
    Mcp {
        #[arg(
            long,
            requires_all = [
                "remote_api_url",
                "remote_api_ca",
                "remote_api_client_cert",
                "remote_api_client_key"
            ],
            help = "Run only the policy-controlled remote field API tool; local vault and CLI tools are disabled"
        )]
        policy_only: bool,
        #[arg(long, requires = "policy_only", value_name = "HTTPS_URL")]
        remote_api_url: Option<String>,
        #[arg(long, requires = "policy_only", value_name = "PEM_FILE")]
        remote_api_ca: Option<std::path::PathBuf>,
        #[arg(long, requires = "policy_only", value_name = "PEM_FILE")]
        remote_api_client_cert: Option<std::path::PathBuf>,
        #[arg(long, requires = "policy_only", value_name = "PEM_FILE")]
        remote_api_client_key: Option<std::path::PathBuf>,
        #[arg(
            long,
            help = "Let get/history/code return secrets in plain text when \
                a tool call asks for it (`reveal`), and generate return \
                passwords"
        )]
        allow_secrets: bool,
        #[arg(long, help = "Only offer tools that don't change the vault")]
        read_only: bool,
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 120,
            help = "Time limit for each rbw command a tool runs (unlock \
                waits up to 330s regardless)"
        )]
        timeout: u64,
        #[arg(
            long,
            value_name = "PATH",
            help = "rbw binary the tools run (default: this one). Point it \
                at a path an upgrade updates, such as a profile's bin/rbw, \
                so a long-running server uses the installed rbw"
        )]
        cli: Option<std::path::PathBuf>,
    },

    #[command(name = "stop-agent", about = "Terminate the background agent")]
    StopAgent {
        #[arg(
            long,
            help = "Forcefully kill the agent if it is unresponsive"
        )]
        kill: bool,
    },

    #[command(
        name = "completions",
        about = "Generate completion script for the given shell"
    )]
    Completions {
        #[arg(help = "Shell to generate completions for")]
        shell: CompletionShell,
    },
}

#[derive(Debug, clap::Subcommand)]
enum Passkey {
    #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
    #[command(
        alias = "hybrid",
        about = "Experimental: use or create a vault passkey for another nearby device (QR payload on stdin, from a picture or from a camera)"
    )]
    Remote {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            alias = "qr-image",
            value_name = "FILE",
            value_hint = clap::ValueHint::FilePath,
            conflicts_with = "camera",
            help = "Read the QR code from a PNG or JPEG picture, such as a screenshot"
        )]
        image: Option<std::path::PathBuf>,
        #[arg(
            long,
            value_enum,
            help = "Choose the interface: tui (full screen, the default in a terminal), gtk (a window), terminal (lines and prompts) or pinentry (default: the unlockUi setting)"
        )]
        ui: Option<rbw::config::UnlockUi>,
        #[arg(
            long,
            value_name = "DEVICE",
            value_hint = clap::ValueHint::FilePath,
            num_args = 0..=1,
            help = "Scan the QR code with a camera (default: the hybridCamera setting, else /dev/video0)"
        )]
        // `--camera` alone and `--camera DEVICE` differ, hence the nesting.
        #[allow(clippy::option_option)]
        camera: Option<Option<String>>,
    },
    #[command(
        about = "Show which entry and passkey would be used (JSON, no secrets; fails when locked)"
    )]
    Find {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "Select the passkey by relying party")]
        rp_id: Option<String>,
    },
    #[command(
        about = "Sign one assertion for a page's passkey request (JSON); for callers answering navigator.credentials.get() themselves"
    )]
    Assert {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "Select the passkey by relying party")]
        rp_id: Option<String>,
        #[arg(
            long,
            help = "The page's origin as the browser reports it (never from page script)"
        )]
        origin: String,
        #[arg(long, help = "The request's challenge, base64url")]
        challenge: String,
        #[arg(
            long = "allow",
            help = "Credential IDs the site accepts (base64url; repeatable)"
        )]
        allow: Vec<String>,
    },
    #[command(
        about = "Create a passkey for a page's registration request (JSON on stdin) in a vault login (JSON response); for callers answering navigator.credentials.create() themselves"
    )]
    Create {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "The page's origin as the browser reports it (never from page script)"
        )]
        origin: String,
        #[arg(
            long,
            conflicts_with = "replace",
            help = "Create a new login for the site (its user name and address) instead of using an entry"
        )]
        new: bool,
        #[arg(
            long,
            help = "Replace the entry's existing passkey for this site instead of refusing"
        )]
        replace: bool,
    },
    #[command(about = "Read or advance a passkey counter in the vault")]
    Counter {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "Select the passkey by relying party")]
        rp_id: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["reset", "all"],
            help = "Advance the counter (never decrease it)"
        )]
        set: Option<u32>,
        #[arg(
            long,
            conflicts_with = "all",
            help = "Set the counter back to 0, as Bitwarden's own clients use. Sites that already stored a higher one flag a clone until they are reset too"
        )]
        reset: bool,
        #[arg(
            long,
            help = "List every passkey in the vault with its counter (JSON, no secrets)"
        )]
        all: bool,
    },
    #[command(
        about = "Inject a passkey via CDP and sync its assertion counter"
    )]
    Inject {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(long, help = "Select the passkey by relying party")]
        rp_id: Option<String>,
        #[arg(
            long,
            help = "Chromium HTTP debugging endpoint (trusted browser only)"
        )]
        cdp_url: String,
        #[arg(long, help = "Exact target page ID from Chromium /json/list")]
        page_id: String,
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=3600), help = "Seconds to wait for one assertion")]
        timeout: u64,
    },
}

impl Passkey {
    const fn subcommand_name(&self) -> &'static str {
        match self {
            #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
            Self::Remote { .. } => "assert",
            Self::Find { .. } => "find",
            Self::Assert { .. } => "assert",
            Self::Create { .. } => "create",
            Self::Counter { .. } => "counter",
            Self::Inject { .. } => "inject",
        }
    }
}

impl Opt {
    fn audit_operation(&self) -> Option<String> {
        if let Self::Config { config } = self {
            return match config {
                Config::Set { .. } => Some("config.set".to_string()),
                Config::Unset { .. } => Some("config.unset".to_string()),
                Config::Edit => Some("config.edit".to_string()),
                Config::Show { .. } | Config::Get { .. } => None,
            };
        }
        matches!(
            self,
            Self::Register { .. }
                | Self::Login { .. }
                | Self::Unlock { .. }
                | Self::Unlocked
                | Self::Status { .. }
                | Self::Sync { .. }
                | Self::Tui { .. }
                | Self::Export { .. }
                | Self::Import { .. }
                | Self::List { .. }
                | Self::Get { .. }
                | Self::Show { .. }
                | Self::Search { .. }
                | Self::Attachment { .. }
                | Self::Send { .. }
                | Self::Code { .. }
                | Self::Inject { .. }
                | Self::Run { .. }
                | Self::Env { .. }
                | Self::Gpg { .. }
                | Self::Add { .. }
                | Self::Generate { name: Some(_), .. }
                | Self::Edit { .. }
                | Self::Passkey { .. }
                | Self::Set { .. }
                | Self::Remove { .. }
                | Self::Move { .. }
                | Self::Copy { .. }
                | Self::Archive { .. }
                | Self::Unarchive { .. }
                | Self::Restore { .. }
                | Self::Collection { .. }
                | Self::Folder { .. }
                | Self::Serve { .. }
                | Self::Org { .. }
                | Self::History { .. }
                | Self::Audit { .. }
                | Self::Follows { .. }
                | Self::Lock { .. }
                | Self::Purge { .. }
                | Self::PurgeVault { .. }
                | Self::Security { .. }
                | Self::Mirror { .. }
                | Self::Api { .. }
                | Self::Policy { .. }
                | Self::SecretService { .. }
        )
        .then(|| self.subcommand_name())
    }

    fn subcommand_name(&self) -> String {
        match self {
            Self::NativeMessaging { .. } => "native-messaging".to_string(),
            Self::Config { config } => {
                format!("config {}", config.subcommand_name())
            }
            Self::Account { .. } => "account".to_string(),
            Self::Agent { agent } => {
                format!("agent {}", agent.subcommand_name())
            }
            Self::Api { api, .. } => format!("api {}", api.subcommand_name()),
            Self::Policy { .. } => "policy show".to_owned(),
            Self::SecretService { .. } => "secret-service".to_string(),
            Self::Termux { .. } => "termux".to_string(),
            Self::Register { .. } => "register".to_string(),
            Self::Login { .. } => "login".to_string(),
            Self::Version => "version".to_string(),
            Self::Unlock { .. } => "unlock".to_string(),
            Self::Unlocked => "unlocked".to_string(),
            Self::Status { .. } => "status".to_string(),
            Self::Sync { .. } => "sync".to_string(),
            Self::Tui { .. } => "tui".to_string(),
            Self::Backup { .. } => "backup".to_string(),
            Self::Export { .. } => "export".to_string(),
            Self::ExportInfo { .. } => "export-info".to_string(),
            Self::Import { .. } => "import".to_string(),
            Self::List { .. } => "list".to_string(),
            Self::Get { .. } => "get".to_string(),
            Self::Show { .. } => "show".to_string(),
            Self::Search { .. } => "search".to_string(),
            Self::Attachment { attachment } => {
                format!("attachment {}", attachment.subcommand_name())
            }
            Self::Send { send } => {
                format!("send {}", send.subcommand_name())
            }
            Self::Code { .. } => "code".to_string(),
            Self::Inject { .. } => "inject".to_string(),
            Self::Run { .. } => "run".to_string(),
            Self::Env { .. } => "env".to_string(),
            Self::Gpg { .. } => "gpg".to_string(),
            Self::Add { .. } => "add".to_string(),
            Self::Generate { .. } => "generate".to_string(),
            Self::Edit { .. } => "edit".to_string(),
            Self::Passkey { passkey } => {
                format!("passkey {}", passkey.subcommand_name())
            }
            Self::Set { .. } => "set".to_string(),
            Self::Remove { .. } => "remove".to_string(),
            Self::Move { .. } => "move".to_string(),
            Self::Copy { .. } => "copy".to_string(),
            Self::Archive { .. } => "archive".to_string(),
            Self::Unarchive { .. } => "unarchive".to_string(),
            Self::Restore { .. } => "restore".to_string(),
            Self::Collection { collection } => {
                format!("collection {}", collection.subcommand_name())
            }
            Self::Folder { folder } => {
                format!("folder {}", folder.subcommand_name())
            }
            Self::Template { .. } => "template".to_string(),
            Self::Serve { .. } => "serve".to_string(),
            Self::Org { org } => format!("org {}", org.subcommand_name()),
            Self::History { .. } => "history".to_string(),
            Self::Audit { .. } => "audit".to_string(),
            Self::Follows { follows } => format!(
                "follows {}",
                follows.as_ref().map_or("list", Follows::subcommand_name)
            ),
            Self::Lock { .. } => "lock".to_string(),
            Self::Purge { .. } => "purge".to_string(),
            Self::PurgeVault { .. } => "purge-vault".to_string(),
            Self::Security { security } => {
                format!("security {}", security.subcommand_name())
            }
            Self::Mirror { .. } => "mirror".to_string(),
            Self::Mcp { .. } => "mcp".to_string(),
            Self::StopAgent { .. } => "stop-agent".to_string(),
            Self::Completions { .. } => "completions".to_string(),
        }
    }
}

#[derive(Debug, clap::Subcommand)]
enum AgentCmd {
    #[command(about = "Terminate the background agent")]
    Stop {
        #[arg(
            long,
            help = "Forcefully kill the agent if it is unresponsive"
        )]
        kill: bool,
    },
    #[command(
        about = "Restart the background agent with this rbw's version",
        long_about = "Replace the background agent with this rbw's \
            rbw-agent. The agent hands its unlocked keys to the new one in \
            memory, so every account stays unlocked (rbw-agent 2.45 and \
            later, on Linux). An older agent is stopped instead, which locks \
            every account, and a new one started. With --lock, always stop \
            it, like `rbw agent stop`. With --unlock, unlock right away \
            afterwards."
    )]
    Restart {
        #[arg(
            long,
            help = "Forcefully kill the agent if it is unresponsive (locks)"
        )]
        kill: bool,
        #[arg(long, help = "Unlock the vault again after the restart")]
        unlock: bool,
        #[arg(
            long,
            conflicts_with = "if_outdated",
            help = "Stop the agent, locking every account, instead of \
                replacing it unlocked"
        )]
        lock: bool,
        #[arg(
            long,
            conflicts_with_all = ["kill", "unlock"],
            help = "Only replace an agent older than this rbw, only \
                unlocked; never stop or start one (for upgrade hooks)"
        )]
        if_outdated: bool,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum StructuredOutputArg {
    Json,
    Yaml,
}

#[derive(Debug, clap::Args)]
struct StructuredOutputArgs {
    #[arg(short = 'o', long = "output", value_enum, global = true,
        conflicts_with_all = ["yaml", "json"])]
    output: Option<StructuredOutputArg>,
    #[arg(long, global = true, conflicts_with = "json")]
    yaml: bool,
    #[arg(long, global = true)]
    json: bool,
}

impl StructuredOutputArgs {
    fn mode(&self) -> commands::OutputMode {
        match self.output {
            Some(StructuredOutputArg::Json) => commands::OutputMode::Json,
            Some(StructuredOutputArg::Yaml) => commands::OutputMode::Yaml,
            None if self.yaml => commands::OutputMode::Yaml,
            None if self.json => commands::OutputMode::Json,
            None => commands::OutputMode::Default,
        }
    }
}

#[derive(Debug, clap::Subcommand)]
enum ApiCmd {
    #[command(about = "Enable HTTPS field reads (loopback by default)")]
    Enable {
        #[arg(
            long,
            help = "TCP endpoint IP:PORT or if:NAME:PORT (repeatable)"
        )]
        listen: Vec<String>,
        #[arg(
            long,
            help = "Primary HTTPS certificate DNS name or IP (default localhost)"
        )]
        hostname: Option<String>,
        #[arg(
            long = "hostname-alias",
            help = "Additional HTTPS certificate DNS name or IP (repeatable)"
        )]
        hostname_aliases: Vec<String>,
    },
    #[command(about = "Disable the API and stop its listener immediately")]
    Disable,
    #[command(about = "Show API listener status")]
    Status,
    #[command(
        name = "status-grant",
        about = "Grant a client non-secret status for configured accounts"
    )]
    StatusGrant {
        #[arg(help = "Client ID from `rbw api client create`")]
        client_id: String,
        #[arg(
            long,
            value_name = "ACCOUNT",
            num_args = 1..,
            conflicts_with = "all_configured",
            help = "Configured account name (repeatable)"
        )]
        account: Vec<String>,
        #[arg(
            long,
            conflicts_with = "account",
            help = "Grant status for every currently configured account"
        )]
        all_configured: bool,
    },
    #[command(
        name = "status-revoke",
        about = "Revoke a client's non-secret status permission"
    )]
    StatusRevoke {
        #[arg(help = "Client ID")]
        client_id: String,
        #[arg(
            long,
            help = "Revoke only this configured account's status grant"
        )]
        account: Option<String>,
    },
    #[command(
        about = "Grant a client permission to unlock one configured account"
    )]
    UnlockGrant {
        client_id: String,
        #[arg(long)]
        account: String,
    },
    #[command(about = "Revoke a client's unlock permission")]
    UnlockRevoke {
        client_id: String,
        #[arg(
            long,
            help = "Account to revoke; omit to revoke all unlock grants"
        )]
        account: Option<String>,
    },
    #[command(about = "Manage shared browser API policies")]
    Policy {
        #[command(subcommand)]
        policy: ApiPolicyCmd,
    },
    #[command(about = "Review remote browser pairing requests")]
    Pairing {
        #[command(subcommand)]
        pairing: ApiPairingCmd,
    },
    #[command(about = "Manage remote API client credentials")]
    Client {
        #[command(subcommand)]
        client: ApiClientCmd,
    },
    #[command(about = "Grant a client access to exact fields on one item")]
    Grant {
        #[arg(help = "Client ID from `rbw api client create`")]
        client_id: String,
        #[arg(long, help = "Configured account name")]
        account: String,
        #[arg(long, help = "Vault item UUID")]
        item_id: String,
        #[arg(
            long,
            required = true,
            help = "Field token; repeat to add multiple fields"
        )]
        field: Vec<String>,
    },
    #[command(about = "Remove a client's item or field grants")]
    Revoke {
        #[arg(help = "Client ID")]
        client_id: String,
        #[arg(long, help = "Vault item UUID")]
        item_id: String,
        #[arg(
            long,
            help = "Field token to remove; omit to remove the whole item grant"
        )]
        field: Vec<String>,
    },
}

#[derive(Debug, clap::Subcommand)]
enum PolicyInspectCmd {
    Show { policy: String },
}

#[derive(Debug, clap::Subcommand)]
enum ApiPolicyCmd {
    List,
    #[command(about = "Create or update an account-scoped policy from YAML")]
    Import {
        name: String,
        file: std::path::PathBuf,
    },
    Show {
        policy: String,
    },
    Set {
        name: String,
        #[arg(long = "allow", value_enum)]
        capabilities: Vec<rbw::remote_api::browser_policy::Capability>,
    },
    Assign {
        client_id: String,
        policy: String,
    },
}

#[derive(Debug, clap::Subcommand)]
enum ApiPairingCmd {
    List,
    Approve {
        request: String,
        #[arg(long)]
        account: String,
        #[arg(long)]
        policy: String,
    },
    Deny {
        request: String,
    },
}

#[derive(Debug, clap::Subcommand)]
enum ApiClientCmd {
    #[command(about = "Create a client certificate with no access grants")]
    Create {
        #[arg(help = "Human-readable client name")]
        name: String,
        #[arg(
            long,
            value_name = "DAYS",
            value_parser = clap::value_parser!(u32).range(1..=3650),
            help = "Certificate validity in days (default: api.clientCertificateDays, 365)"
        )]
        valid_days: Option<u32>,
    },
    #[command(
        about = "Issue a new certificate for a client, keeping its id and grants; the old one stops working"
    )]
    Reissue {
        #[arg(help = "Client ID")]
        id: String,
        #[arg(
            long,
            value_name = "DAYS",
            value_parser = clap::value_parser!(u32).range(1..=3650),
            help = "Certificate validity in days (default: api.clientCertificateDays, 365)"
        )]
        valid_days: Option<u32>,
    },
    #[command(
        about = "List client identities, grant counts and certificate expiry"
    )]
    List,
    #[command(
        about = "Restrict a certificate client to source IP addresses or CIDRs"
    )]
    AllowSource {
        id: String,
        #[arg(long, required_unless_present = "clear")]
        source: Vec<String>,
        #[arg(long, conflicts_with = "source")]
        clear: bool,
    },
    #[command(about = "Revoke a client and remove its local keypair")]
    Revoke {
        #[arg(help = "Client ID")]
        id: String,
    },
}

impl ApiCmd {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Enable { .. } => "enable".to_owned(),
            Self::Disable => "disable".to_owned(),
            Self::Status => "status".to_owned(),
            Self::StatusGrant { .. } => "status-grant".to_owned(),
            Self::StatusRevoke { .. } => "status-revoke".to_owned(),
            Self::UnlockGrant { .. } => "unlock-grant".to_owned(),
            Self::UnlockRevoke { .. } => "unlock-revoke".to_owned(),
            Self::Client { .. } => "client".to_owned(),
            Self::Policy { .. } => "policy".to_owned(),
            Self::Pairing { .. } => "pairing".to_owned(),
            Self::Grant { .. } => "grant".to_owned(),
            Self::Revoke { .. } => "revoke".to_owned(),
        }
    }
}

impl AgentCmd {
    fn subcommand_name(&self) -> &'static str {
        match self {
            Self::Stop { .. } => "stop",
            Self::Restart { .. } => "restart",
        }
    }
}

/// Any string, with `.0` offered to shell completion: for values rbw checks
/// itself (config keys, `--setting`), so a key rbw knows but the list
/// lacks is not refused here.
#[derive(Clone, Copy)]
struct Suggest(&'static [&'static str]);

impl clap::builder::TypedValueParser for Suggest {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        clap::builder::StringValueParser::new().parse_ref(cmd, arg, value)
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>>
    {
        Some(Box::new(
            self.0
                .iter()
                .copied()
                .map(clap::builder::PossibleValue::new),
        ))
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
    Nushell,
    Fig,
}

#[derive(Debug, clap::Parser)]
enum Config {
    #[command(about = "Show the values of all configuration settings")]
    Show {
        #[command(flatten)]
        format: StructuredOutputArgs,
    },
    #[command(about = "Print the value of a single configuration setting")]
    Get {
        #[arg(
            help = "Configuration key to print",
            value_parser = clap::builder::PossibleValuesParser::new(
                commands::CONFIG_KEYS.iter().copied(),
            )
        )]
        key: String,
    },
    #[command(about = "Set a configuration option")]
    Set {
        #[arg(
            help = "Configuration key to set",
            value_parser = Suggest(commands::CONFIG_KEYS),
            hide_possible_values = true
        )]
        key: String,
        #[arg(help = "Value to set the configuration option to")]
        value: String,
    },
    #[command(about = "Reset a configuration option to its default")]
    Unset {
        #[arg(
            help = "Configuration key to unset",
            value_parser = Suggest(commands::CONFIG_KEYS),
            hide_possible_values = true
        )]
        key: String,
    },
    #[command(
        about = "Edit the full config.yaml in $EDITOR",
        long_about = "Edit the full config.yaml in $EDITOR\n\n\
            Opens the whole configuration (every account, all global \
            settings) as YAML in the editor named by the \
            $VISUAL or $EDITOR environment variables. Saved on exit if the \
            content changed and still parses as valid config."
    )]
    Edit,
}

#[derive(Debug, clap::Subcommand)]
enum SecurityCmd {
    #[command(
        name = "change-password",
        about = "Change the master password",
        long_about = "Change the master password. Prompts via pinentry for \
            the current password and twice for the new one (at least 12 \
            characters); --stdin reads the current and the new password \
            from the first two lines of stdin instead. The account key \
            and KDF settings stay the same, so the vault is not \
            re-encrypted unless --rotate-key is given. The server replaces \
            the password hint: --hint sets a new one, leaving it out \
            clears any existing hint (except with --rotate-key, which \
            keeps it). A Secret Service unlock credential is updated \
            automatically; Termux Keystore and credential_source unlocks \
            need updating by hand."
    )]
    ChangePassword {
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the current and the new master password from the \
                first two lines of stdin instead of prompting via pinentry"
        )]
        stdin: bool,
        #[arg(
            long,
            conflicts_with = "rotate_key",
            help = "New master password hint"
        )]
        hint: Option<String>,
        #[arg(
            long,
            help = "Also rotate the account key and re-encrypt the vault \
                (see `rbw security rotate-key`)"
        )]
        rotate_key: bool,
    },
    #[command(
        name = "rotate-key",
        about = "Replace the account key and re-encrypt the vault",
        long_about = "Replace the account encryption key with a new random \
            one and re-encrypt everything in the personal vault that was \
            encrypted with the old one (items, folders, attachment and \
            send keys, the account's private key), in a single request \
            the server rejects unless it covers the whole vault. \
            Organization items are not affected. Refused while emergency \
            access is granted or the account is enrolled in an \
            organization's account recovery, and for items whose \
            attachments have no key of their own. Keeps the master \
            password; --stdin reads it from stdin."
    )]
    RotateKey {
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the master password from stdin instead of \
                prompting via pinentry"
        )]
        stdin: bool,
    },
    #[command(
        name = "upgrade-encryption",
        about = "Upgrade the account to Bitwarden's V2 encryption",
        long_about = "Upgrade your own account to Bitwarden's V2 encryption: \
            a new account key (XAES-256-GCM), a signing key (ML-DSA-44) \
            that vouches for the account's public key and settings, and \
            items that are encrypted as a whole instead of field by \
            field. Re-encrypts the whole personal vault in a single \
            request; organization items are not affected. The master \
            password stays the same and other sessions stay logged in.\n\n\
            This can't be undone, and clients that don't support V2 \
            encryption (Bitwarden's before 2026.10, rbw before 2.58) can't \
            use the account afterwards. Needs a server with support for it, \
            such as Vaultwarden 1.38. Refused in the same cases as \
            `rbw security rotate-key`; --stdin reads the master password \
            from stdin."
    )]
    UpgradeEncryption {
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the master password from stdin instead of \
                prompting via pinentry"
        )]
        stdin: bool,
    },
    #[command(
        about = "Show or change the KDF settings",
        long_about = "Show the KDF settings the master key is derived with, \
            or change them when any option is given. Switching --kdf \
            starts from Bitwarden's defaults for that algorithm (pbkdf2: \
            600000 iterations; argon2id: 3 iterations, 64 MiB, \
            parallelism 4). Keeps the master password and account key; \
            --stdin reads the password from stdin."
    )]
    Kdf {
        #[arg(long, value_parser = ["pbkdf2", "argon2id"])]
        kdf: Option<String>,
        #[arg(long)]
        iterations: Option<u32>,
        #[arg(long, help = "Argon2id memory in MiB")]
        memory: Option<u32>,
        #[arg(long, help = "Argon2id parallelism")]
        parallelism: Option<u32>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the master password from stdin instead of \
                prompting via pinentry"
        )]
        stdin: bool,
    },
    #[command(
        about = "Set up native unlock (desktop keyring/fingerprint or \
            Termux Keystore)"
    )]
    Unlock {
        #[command(subcommand)]
        unlock: NativeUnlockCmd,
    },
}

#[derive(Debug, clap::Subcommand)]
enum NativeUnlockCmd {
    #[command(
        about = "Save the master password for native unlock",
        long_about = "Verify the master password and save it for native \
            unlock of the active account: in the desktop keyring (Secret \
            Service), optionally gated by a fingerprint, or in an \
            authentication-gated Termux Android Keystore bundle. Uses \
            Termux when running inside it and the keyring otherwise; \
            --termux/--keyring choose explicitly. On the desktop the \
            fingerprint is only enforced with --broker: otherwise any \
            program running as you can read the saved password without a \
            scan."
    )]
    Enroll {
        #[arg(
            long,
            conflicts_with = "keyring",
            help = "Use the Termux Android Keystore"
        )]
        termux: bool,
        #[arg(
            long,
            visible_alias = "secret-service",
            help = "Use the desktop keyring (Secret Service)"
        )]
        keyring: bool,
        #[arg(
            long,
            conflicts_with = "termux",
            help = "Desktop: require fingerprint confirmation before retrieving the password"
        )]
        fingerprint: bool,
        #[arg(
            long,
            value_name = "STORE",
            conflicts_with = "termux",
            help = "Desktop: where to save the password: keyring (Secret \
                Service, the default), tpm2 (sealed with systemd-creds to \
                this machine's TPM) or file (unencrypted, owner-only)"
        )]
        store: Option<rbw::config::UnlockStore>,
        #[arg(
            long,
            conflicts_with = "termux",
            help = "Desktop, --store tpm2: also bind the credential to the \
                Secure Boot state (PCR 7)"
        )]
        secure_boot: bool,
        #[arg(
            long,
            conflicts_with = "termux",
            help = "Desktop: let the rbw-unlockd system service hold the \
                credential and enforce the fingerprint (implies \
                --fingerprint; --store tpm2 by default)"
        )]
        broker: bool,
        #[arg(
            long,
            conflicts_with = "keyring",
            help = "Termux: seconds after device authentication during which signing is allowed [default: 300]"
        )]
        validity: Option<u32>,
    },
    #[command(
        visible_alias = "unenroll",
        about = "Delete the saved credential and its unlock configuration"
    )]
    Remove {
        #[arg(short, long, help = "Do not ask for confirmation")]
        yes: bool,
    },
    #[command(about = "Show the configured native unlock")]
    Status,
}

impl SecurityCmd {
    fn subcommand_name(&self) -> &'static str {
        match self {
            Self::Unlock { .. } => "unlock",
            Self::ChangePassword { .. } => "change-password",
            Self::RotateKey { .. } => "rotate-key",
            Self::UpgradeEncryption { .. } => "upgrade-encryption",
            Self::Kdf { .. } => "kdf",
        }
    }
}

#[derive(Debug, Clone, Copy, clap::Subcommand)]
enum SecretServiceCmd {
    /// Save a verified master password in the desktop keyring.
    Enroll {
        /// Require fingerprint confirmation before retrieving the password.
        #[arg(long)]
        fingerprint: bool,
    },
    /// Remove the saved credential and unlock configuration.
    Remove {
        #[arg(short, long)]
        yes: bool,
    },
    /// Show configuration without retrieving the saved credential.
    Status,
}

#[derive(Debug, clap::Subcommand)]
enum TermuxCmd {
    #[command(
        about = "Generate an authentication-gated Android Keystore key"
    )]
    Generate {
        #[arg(
            help = "Android Keystore alias (defaults to RBW_TERMUX_KEY_ALIAS, config, or rbw-<account>)"
        )]
        key_alias: Option<String>,
        #[arg(
            long,
            default_value = "RSA",
            help = "Key algorithm: RSA or EC"
        )]
        algorithm: String,
        #[arg(long, help = "RSA size or EC curve size")]
        size: Option<u32>,
        #[arg(
            long,
            default_value_t = 300,
            help = "Seconds after device authentication during which signing is allowed"
        )]
        validity: u32,
    },
    #[command(
        about = "Set up native Android Keystore unlock for the active account",
        long_about = "Set up native Android Keystore unlock for the active \
            account. Prompts for the master password, generates an \
            authentication-gated key, creates the encrypted bundle, and \
            updates rbw's config.yaml automatically."
    )]
    Enroll {
        #[arg(
            long,
            default_value_t = 300,
            help = "Seconds after device authentication during which signing is allowed"
        )]
        validity: u32,
    },
    #[command(
        visible_alias = "unenroll",
        about = "Delete the active account's Termux key and unlock bundle"
    )]
    Remove {
        #[arg(short, long, help = "Do not ask for confirmation")]
        yes: bool,
    },
    #[command(about = "Show Android Keystore security properties")]
    Status {
        #[arg(help = "Only show this Android Keystore alias")]
        key_alias: Option<String>,
    },
}

#[derive(Debug, clap::Parser)]
enum AccountCmd {
    #[command(about = "List configured accounts", visible_alias = "ls")]
    List,
    #[command(about = "Add a new account")]
    Add {
        #[arg(help = "Name for the account (used with --account)")]
        name: String,
        #[arg(long, help = "Email address for the account")]
        email: Option<String>,
        #[arg(
            long,
            help = "Base URL of the server (omit for the public Bitwarden)"
        )]
        base_url: Option<String>,
        #[arg(long, help = "SSO identifier")]
        sso_id: Option<String>,
        #[arg(long, help = "Make this the primary account")]
        primary: bool,
    },
    #[command(
        about = "Remove an account",
        visible_aliases = ["rm", "delete", "del"]
    )]
    Remove {
        #[arg(help = "Name of the account to remove")]
        name: String,
    },
    #[command(about = "Set the primary account")]
    Primary {
        #[arg(help = "Name of the account to make primary")]
        name: String,
    },
    #[command(about = "Change settings for an existing account")]
    Set {
        #[arg(help = "Name of the account to modify")]
        name: String,
        #[arg(
            long,
            value_enum,
            help = "When `list`/`search`/`get` should proactively unlock \
                this account for a multi-account merge: always, never, or \
                on-demand (the default \u{2014} only if already unlocked, \
                or with --all)"
        )]
        unlock: Option<UnlockArg>,
        #[arg(
            long,
            value_enum,
            action = clap::ArgAction::Append,
            conflicts_with = "clear_exclude_from",
            help = "Skip this account for the given command(s) (repeatable), \
                even when unlocked or with --all: list, search, get, show, \
                code, sync, unlock, tui, or the magic value all. Still \
                reachable via --account. Replaces the existing list."
        )]
        exclude_from: Vec<ExcludeContextArg>,
        #[arg(
            long,
            help = "Clear this account's exclude-from list, including it \
                in every command's default merge behavior again"
        )]
        clear_exclude_from: bool,
        #[arg(
            long,
            value_name = "#RRGGBB",
            conflicts_with = "clear_color",
            help = "Color that tells this account's entries apart in the \
                browser extension"
        )]
        color: Option<String>,
        #[arg(long, help = "Remove this account's color (the UI picks one)")]
        clear_color: bool,
        #[arg(
            long,
            help = "Name of another configured account whose vault holds \
                this account's master password; optionally combine with \
                --credential-source-item to name the Login item explicitly, \
                otherwise rbw will try to find a unique URI match"
        )]
        credential_source_account: Option<String>,
        #[arg(
            long,
            alias = "credential-source-entry",
            requires = "credential_source_account",
            help = "Name of the Login item, in the \
                --credential-source-account vault, whose password field \
                holds this account's master password"
        )]
        credential_source_item: Option<String>,
        #[arg(
            long,
            conflicts_with_all = [
                "credential_source_account",
                "credential_source_item"
            ],
            help = "Remove this account's credential_source, going back to \
                a normal pinentry prompt to unlock it"
        )]
        clear_credential_source: bool,
    },
}

#[derive(Debug, clap::Parser)]
enum Attachment {
    #[command(about = "List attachments for an entry", visible_alias = "ls")]
    List {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },
    #[command(
        about = "Download and decrypt an attachment by id or filename"
    )]
    Get {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Attachment ID or filename (see `rbw attachment list \
                <entry>`); omit to download the entry's only attachment"
        )]
        attachment: Option<String>,
        #[arg(
            short,
            long,
            help = "Output file or directory ('-' writes to stdout)"
        )]
        output: Option<std::path::PathBuf>,
        #[arg(
            long,
            conflicts_with = "output",
            help = "Write attachment content to stdout"
        )]
        raw: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read a `rbw export` file directly instead of a configured account"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },
    #[command(
        about = "Upload a file as an attachment",
        visible_alias = "add"
    )]
    // Can't flatten `FindArgs` here: clap requires every positional argument
    // before a required positional (`file`) to be required itself, and
    // `FindArgs`' needles are optional. Keep the same args (and help text)
    // spelled out instead, with `required = true` on the needles.
    Create {
        #[arg(
            help = "Name, URI, UUID (or multiple terms, all required to match)",
            value_parser = commands::parse_needle,
            num_args = 1..,
            required = true,
        )]
        needles: Vec<commands::Needle>,
        #[arg(help = "File to attach")]
        file: std::path::PathBuf,
        #[arg(long, help = "Username of the entry to display")]
        user: Option<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(short, long, help = "Ignore case")]
        ignorecase: bool,
        #[arg(
            short = 'e',
            long,
            help = "Only match if needle is an exact entry name (no substring fallback)"
        )]
        exact: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read and update a `rbw export` file directly"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },
    #[command(
        about = "Delete an attachment from an entry",
        visible_aliases = ["remove", "delete"]
    )]
    Rm {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            help = "Attachment ID or filename (see `rbw attachment list \
                <entry>`); omit to delete the entry's only attachment"
        )]
        attachment: Option<String>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read and update a `rbw export` file directly"
        )]
        from_file: Option<std::path::PathBuf>,
        #[arg(
            long = "passphrase",
            alias = "from-file-passphrase",
            value_name = "PASSPHRASE",
            requires = "from_file",
            help = "Passphrase for an encrypted --from-file export; alternatively set $RBW_EXPORT_PASSPHRASE"
        )]
        from_file_passphrase: Option<String>,
    },
}

impl Attachment {
    fn subcommand_name(&self) -> String {
        match self {
            Self::List { .. } => "list",
            Self::Get { .. } => "get",
            Self::Create { .. } => "create",
            Self::Rm { .. } => "rm",
        }
        .to_string()
    }
}

#[derive(Debug, clap::Parser)]
enum SendCmd {
    #[command(
        about = "Open someone else's Send by its URL (no login needed)",
        long_about = "Open someone else's Send by its URL\n\n\
            Works without an account, a login or an unlocked vault: the \
            Send is fetched from the server in the URL and decrypted with \
            the key in the URL's fragment. Text is printed; a file is saved \
            under its own name in the current directory, or to --output \
            (`-` for standard output)."
    )]
    Receive {
        #[arg(help = "The Send's URL (https://vault.example/#/send/ID/KEY)")]
        url: String,
        #[arg(
            short = 'p',
            long,
            conflicts_with = "password_file",
            help = "The Send's password (visible in the process list; \
                prefer --password-file or $RBW_SEND_PASSWORD)"
        )]
        password: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Read the Send's password from this file"
        )]
        password_file: Option<std::path::PathBuf>,
        #[arg(
            short = 'o',
            long,
            value_name = "FILE",
            help = "Write the content here (`-` for standard output)"
        )]
        output: Option<std::path::PathBuf>,
        #[arg(long, help = "Overwrite --output (or the file) if it exists")]
        force: bool,
        #[arg(
            long,
            visible_alias = "json",
            help = "Print a JSON description (and the text of a text Send) \
                instead of the bare content"
        )]
        raw: bool,
        #[arg(
            long,
            value_name = "URL",
            help = "API URL to use instead of the one the Send URL implies"
        )]
        api_url: Option<String>,
    },

    #[command(
        about = "List existing Sends",
        visible_aliases = ["ls"]
    )]
    List {
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },

    #[command(
        about = "View a Send's details or content",
        visible_aliases = ["get", "show"]
    )]
    View {
        #[arg(help = "Send ID or name")]
        send: String,
        #[arg(
            short = 't',
            long,
            help = "Print decrypted text content directly"
        )]
        text: bool,
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },

    #[command(
        about = "Create a new Send",
        visible_aliases = ["new", "add"]
    )]
    Create {
        #[arg(
            help = "Name of the Send (required for text; defaults to filename for files)"
        )]
        name: Option<String>,
        #[arg(
            short = 't',
            long,
            help = "Text content to send (or '-' to read from stdin)"
        )]
        text: Option<String>,
        #[arg(short = 'f', long, value_name = "FILE", help = "File to send")]
        file: Option<std::path::PathBuf>,
        #[arg(long, help = "Read text content from standard input")]
        stdin: bool,
        #[arg(short = 'n', long, help = "Optional notes (encrypted)")]
        notes: Option<String>,
        #[arg(
            short = 'p',
            long,
            help = "Optional password required to access the Send"
        )]
        password: Option<String>,
        #[arg(long, help = "Hide text content by default on the web page")]
        hidden: bool,
        #[arg(
            short = 'd',
            long,
            default_value = "7",
            help = "Number of days until the Send is permanently deleted (1-30)"
        )]
        days: u64,
        #[arg(
            long,
            value_name = "DAYS",
            help = "Number of days until access to the Send expires"
        )]
        expire_in: Option<u64>,
        #[arg(
            long,
            value_name = "RFC3339",
            help = "Explicit deletion timestamp (RFC 3339 format)"
        )]
        deletion_date: Option<String>,
        #[arg(
            long,
            value_name = "RFC3339",
            help = "Explicit expiration timestamp (RFC 3339 format)"
        )]
        expiration_date: Option<String>,
        #[arg(
            short = 'm',
            long,
            value_name = "COUNT",
            help = "Maximum number of times this Send can be accessed"
        )]
        max_access_count: Option<u64>,
        #[arg(
            long,
            help = "Do not hide sender email address from recipients"
        )]
        show_email: bool,
        #[arg(
            short = 'c',
            long,
            help = "Copy the generated Send URL to the system clipboard"
        )]
        copy: bool,
    },

    #[command(
        about = "Edit an existing Send",
        visible_aliases = ["update"]
    )]
    Edit {
        #[arg(help = "Send ID or name")]
        send: String,
        #[arg(long, help = "Update the Send's name")]
        name: Option<String>,
        #[arg(short = 't', long, help = "Update the Send's text content")]
        text: Option<String>,
        #[arg(short = 'n', long, help = "Update the Send's notes")]
        notes: Option<String>,
        #[arg(short = 'p', long, help = "Set or update access password")]
        password: Option<String>,
        #[arg(long, help = "Remove password requirement from the Send")]
        remove_password: bool,
        #[arg(long, help = "Hide text content by default")]
        hidden: bool,
        #[arg(
            long,
            conflicts_with = "hidden",
            help = "Show text content by default"
        )]
        visible: bool,
        #[arg(long, help = "Disable access to the Send")]
        disable: bool,
        #[arg(
            long,
            conflicts_with = "disable",
            help = "Re-enable access to the Send"
        )]
        enable: bool,
        #[arg(long, help = "Hide email address from recipients")]
        hide_email: bool,
        #[arg(
            long,
            conflicts_with = "hide_email",
            help = "Show email address to recipients"
        )]
        show_email: bool,
        #[arg(
            short = 'd',
            long,
            value_name = "DAYS",
            help = "Reset deletion date to N days from now (1-30)"
        )]
        days: Option<u64>,
        #[arg(
            long,
            value_name = "RFC3339",
            help = "Explicit deletion timestamp (RFC 3339 format)"
        )]
        deletion_date: Option<String>,
        #[arg(
            long,
            value_name = "DAYS",
            help = "Set expiration to N days from now"
        )]
        expire_in: Option<u64>,
        #[arg(
            long,
            value_name = "RFC3339",
            help = "Set explicit expiration timestamp (RFC 3339 format)"
        )]
        expiration_date: Option<String>,
        #[arg(long, help = "Clear expiration date")]
        clear_expiration: bool,
        #[arg(
            short = 'm',
            long,
            value_name = "COUNT",
            help = "Set maximum access count"
        )]
        max_access_count: Option<u64>,
        #[arg(long, help = "Clear maximum access count limitation")]
        clear_max_access: bool,
    },

    #[command(
        about = "Delete a Send",
        visible_aliases = ["rm", "delete"]
    )]
    Remove {
        #[arg(help = "Send ID or name")]
        send: String,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(
        about = "Print or copy the shareable link for a Send",
        visible_aliases = ["url"]
    )]
    Link {
        #[arg(help = "Send ID or name")]
        send: String,
        #[arg(
            short = 'c',
            long,
            help = "Copy the link to the system clipboard"
        )]
        copy: bool,
    },
}

impl SendCmd {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Receive { .. } => "receive",
            Self::List { .. } => "list",
            Self::View { .. } => "view",
            Self::Create { .. } => "create",
            Self::Edit { .. } => "edit",
            Self::Remove { .. } => "remove",
            Self::Link { .. } => "link",
        }
        .to_string()
    }
}

#[derive(Debug, clap::Parser)]
enum FolderCmd {
    #[command(
        about = "List the folders (and how many items are in each)",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },
    #[command(
        about = "Create a folder and print its ID",
        visible_alias = "add"
    )]
    Create {
        #[arg(help = "Name of the folder")]
        name: String,
    },
    #[command(about = "Rename a folder")]
    Rename {
        #[arg(help = "Name or ID of the folder")]
        folder: String,
        #[arg(help = "New name")]
        name: String,
    },
    #[command(
        about = "Delete a folder (its items move to \"No folder\")",
        long_about = "Delete a folder\n\n\
            The items in it are not deleted: Bitwarden moves them to \
            \"No folder\". Prompts for confirmation unless -y/--yes is given.",
        visible_aliases = ["rm", "remove", "del"]
    )]
    Delete {
        #[arg(help = "Name or ID of the folder")]
        folder: String,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },
}

impl FolderCmd {
    fn subcommand_name(&self) -> String {
        match self {
            Self::List { .. } => "list",
            Self::Create { .. } => "create",
            Self::Rename { .. } => "rename",
            Self::Delete { .. } => "delete",
        }
        .to_string()
    }
}

#[derive(Debug, clap::Parser)]
enum Collection {
    #[command(
        about = "List all collections in the organization",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },
    #[command(
        about = "Create a new collection in an organization",
        visible_alias = "add"
    )]
    Create {
        #[arg(help = "Name of the collection")]
        name: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
    },
    #[command(
        about = "Delete an organization collection",
        visible_aliases = ["rm", "remove", "del"]
    )]
    Delete {
        #[arg(help = "Name or ID of the collection")]
        collection: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },
    #[command(
        about = "PERMANENTLY delete every entry in a collection",
        long_about = "PERMANENTLY delete every entry in a collection\n\n\
            The collection itself (and everything outside it) is left \
            untouched -- only its member entries are permanently deleted, \
            via the same per-cipher delete `rbw remove --force` uses (not \
            a soft/trash-recoverable delete). This cannot be undone.\n\n\
            Prompts for confirmation unless -y/--yes is given, matching \
            `rbw purge-vault`/`rbw collection delete`'s gating convention."
    )]
    Purge {
        #[arg(help = "Name or ID of the collection")]
        collection: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },
    #[command(about = "Rename an organization collection")]
    Rename {
        #[arg(help = "Name or ID of the collection")]
        collection: String,
        #[arg(help = "New name for the collection")]
        name: String,
        #[arg(
            long = "org-id",
            alias = "organizationid",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
    },
    #[command(
        about = "Assign an entry to organization collections",
        long_about = "Assign an entry to organization collections\n\n\
            Replaces the matched entry's (or, with --bulk, entries') \
            current collection list with the given --collection values. \
            Collections can be given by name or ID; names are resolved \
            against each entry's own organization. Without --bulk, \
            exactly one needle must resolve to exactly one entry (all \
            given needles must jointly match it, same as elsewhere); \
            with --bulk, every needle is matched independently \
            (`archive --bulk`'s convention), previewed, and confirmed \
            once unless -y is given. A personal entry moves into the \
            organization of the given collections (they must all belong \
            to one), re-encrypted for it; attachments uploaded before \
            per-attachment keys must be uploaded again first. Use \
            --personal instead of \
            --collection to move the entry out of the organization \
            entirely and back into your personal vault (entries with \
            attachments aren't supported yet); see `rbw collection \
            unassign` to remove specific collections without leaving the \
            organization."
    )]
    Assign {
        #[arg(
            help = "Name, URI, or UUID of the entry (or entries, with --bulk)",
            value_parser = commands::parse_needle,
            required = true,
        )]
        needles: Vec<commands::Needle>,
        #[arg(
            long = "collection",
            value_name = "COLLECTION",
            help = "A collection (name or ID) the entry should belong to \
                -- repeat for multiple",
            conflicts_with = "personal"
        )]
        collections: Vec<String>,
        #[arg(
            long,
            help = "Move the entry out of its organization and back into \
                your personal vault, instead of assigning collections"
        )]
        personal: bool,
        #[arg(long, help = "Username of the entry to display")]
        user: Option<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(short, long, help = "Ignore case")]
        ignorecase: bool,
        #[arg(
            short = 'e',
            long,
            help = "Only match if needle is an exact entry name (no substring fallback)"
        )]
        exact: bool,
        #[arg(
            long,
            help = "Treat each needle as an independent entry to assign"
        )]
        bulk: bool,
        #[arg(
            short = 'y',
            long,
            help = "Skip confirmation prompt (only asked with --bulk)"
        )]
        yes: bool,
    },
    #[command(
        about = "Remove an entry from organization collections",
        long_about = "Remove an entry from organization collections\n\n\
            The complement to `assign`: removes the given --collection \
            values from the matched entry's (or, with --bulk, entries') \
            current collection list, leaving any other collections it \
            belongs to untouched and the entry itself still owned by the \
            organization. With no --collection given at all, removes \
            every collection the entry currently belongs to. To move the \
            entry out of the organization entirely, use `rbw collection \
            assign --personal` instead. Same --bulk/preview/confirm \
            convention as `assign`."
    )]
    Unassign {
        #[arg(
            help = "Name, URI, or UUID of the entry (or entries, with --bulk)",
            value_parser = commands::parse_needle,
            required = true,
        )]
        needles: Vec<commands::Needle>,
        #[arg(
            long = "collection",
            value_name = "COLLECTION",
            help = "A collection (name or ID) to remove the entry from \
                -- repeat for multiple; omit to remove from all"
        )]
        collections: Vec<String>,
        #[arg(long, help = "Username of the entry to display")]
        user: Option<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(short, long, help = "Ignore case")]
        ignorecase: bool,
        #[arg(
            short = 'e',
            long,
            help = "Only match if needle is an exact entry name (no substring fallback)"
        )]
        exact: bool,
        #[arg(
            long,
            help = "Treat each needle as an independent entry to unassign"
        )]
        bulk: bool,
        #[arg(
            short = 'y',
            long,
            help = "Skip confirmation prompt (only asked with --bulk)"
        )]
        yes: bool,
    },
    #[command(
        about = "Grant a member access to a collection directly",
        long_about = "Grant a member access to a collection directly\n\n\
            The generic primitive underneath `propagate-permissions`, \
            without that command's hierarchy-inference policy (topmost \
            held -> edit, descendants -> manage) -- use this if you just \
            want to set one permission on one (collection, member) pair. \
            Replaces that member's existing permissions on this \
            collection entirely; omit all three flags for read/write \
            access with no restrictions."
    )]
    Grant {
        #[arg(help = "Name or ID of the collection")]
        collection: String,
        #[arg(help = "Email or user ID of the member")]
        user: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(long, help = "Grant read-only access")]
        read_only: bool,
        #[arg(long, help = "Hide passwords from this member")]
        hide_passwords: bool,
        #[arg(
            long,
            help = "Grant manage access (edit/delete the collection itself)"
        )]
        manage: bool,
    },
    #[command(
        name = "propagate-permissions",
        about = "Grant members access to nested collections (topmost held -> edit, descendants -> manage)"
    )]
    PropagatePermissions {
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a single org)"
        )]
        org_id: Option<String>,
        #[arg(long, help = "Execute the changes (default is a dry-run)")]
        apply: bool,
        #[arg(short, long, help = "Print per-run counts")]
        verbose: bool,
    },
}

impl Collection {
    fn subcommand_name(&self) -> String {
        match self {
            Self::List { .. } => "list",
            Self::Create { .. } => "create",
            Self::Delete { .. } => "delete",
            Self::Purge { .. } => "purge",
            Self::Rename { .. } => "rename",
            Self::Assign { .. } => "assign",
            Self::Unassign { .. } => "unassign",
            Self::Grant { .. } => "grant",
            Self::PropagatePermissions { .. } => "propagate-permissions",
        }
        .to_string()
    }
}

#[derive(Debug, clap::Parser)]
enum Org {
    #[command(
        about = "List all organizations this account is a member of",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            short,
            long,
            value_enum,
            help = "Output mode: name, json, yaml"
        )]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },

    #[command(
        about = "Create a new organization owned by the current account"
    )]
    Create {
        #[arg(help = "Name of the organization")]
        name: String,
    },

    #[command(
        about = "Accept an organization invite",
        long_about = "Accept an organization invite\n\n\
            Called by the invitee, using either the whole invite link \
            (--url, easiest -- pasted straight from the invite email) or \
            the organization id/member id/token from it individually \
            (not looked up automatically -- an invited-but-not-yet-\
            accepted account has no other way to know any of that). Does \
            not make the org usable by itself; the inviter still needs \
            to `rbw org confirm` afterward."
    )]
    Accept {
        #[arg(
            long,
            help = "The full invite link/URL (from the invite email), \
                e.g. \
                'https://vault.example.com/#/accept-organization/?organizationId=...&organizationUserId=...&token=...'. \
                Overrides --org-id/--user-id/--token if given."
        )]
        url: Option<String>,
        #[arg(
            long = "org-id",
            required_unless_present = "url",
            help = "Organization id (`organizationId` in the invite link)"
        )]
        org_id: Option<String>,
        #[arg(
            long = "user-id",
            required_unless_present = "url",
            help = "This account's member id in the org \
                (`organizationUserId` in the invite link)"
        )]
        user_id: Option<String>,
        #[arg(
            long,
            required_unless_present = "url",
            help = "Invite token (`token` in the invite link)"
        )]
        token: Option<String>,
    },

    #[command(about = "Invite a user into an organization by email")]
    Invite {
        #[arg(help = "Email address to invite")]
        email: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(
            long,
            default_value = "user",
            help = "Role to invite as: owner, admin, user, or manager"
        )]
        role: String,
    },

    #[command(
        about = "Remove a user from an organization",
        visible_aliases = ["rm", "remove", "del"]
    )]
    RemoveUser {
        #[arg(help = "Email or user ID of the member to remove")]
        user: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
    },

    #[command(
        about = "PERMANENTLY delete an organization and everything in it",
        long_about = "PERMANENTLY delete an organization and everything \
            in it\n\n\
            Prompts for the master password (to prove intent, like `rbw \
            purge-vault`) and, unless --yes is given, a confirmation. \
            This cannot be undone."
    )]
    Delete {
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
        #[arg(short = 'y', long, help = "Skip confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Read the master password from stdin instead of \
                prompting via pinentry"
        )]
        stdin: bool,
    },

    #[command(
        about = "Confirm a member who has accepted their invite",
        long_about = "Confirm a member who has accepted their invite\n\n\
            Required before a newly invited member can decrypt anything \
            in the org: this re-encrypts the org's key to their \
            now-known public key, which only happens once they've \
            accepted (`rbw org invite` alone isn't enough)."
    )]
    Confirm {
        #[arg(help = "Email or user ID of the member to confirm")]
        user: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
    },

    #[command(
        about = "Rename an organization",
        long_about = "Rename an organization\n\n\
            Organization names are plaintext (unlike collection names), \
            so this is a simple metadata update -- no re-encryption \
            involved. The server also requires a billing email on every \
            update; this always sends the active account's own email, \
            since there's nowhere to read the org's current billing \
            email back from locally."
    )]
    Rename {
        #[arg(help = "New name for the organization")]
        name: String,
        #[arg(
            long = "org-id",
            help = "Organization ID (auto-detected if the vault has a \
                single org)"
        )]
        org_id: Option<String>,
    },
}

#[derive(clap::Subcommand, Debug)]
enum GpgCommand {
    #[command(
        about = "Import the public keys of the vault's GPG keys into gpg's \
            keyring",
        long_about = "Import the public keys of the vault's GPG keys into \
            gpg's keyring (of $GNUPGHOME, or gpg's default home), trusted \
            ultimately like keys gpg made itself. Run `gpg --card-status` \
            afterwards so that gpg-agent knows which card holds which key."
    )]
    Import,
    #[command(
        about = "List the virtual OpenPGP cards rbw-agent offers",
        visible_alias = "ls"
    )]
    Cards,
}

#[derive(clap::Subcommand, Debug)]
enum Follows {
    #[command(
        about = "List the entries following another one's password",
        visible_alias = "ls"
    )]
    List {
        #[arg(short, long, value_enum, help = "Output mode: json, yaml")]
        output: Option<OutputArg>,
        #[arg(
            short = 'j',
            long,
            visible_alias = "json",
            help = "Display output as JSON"
        )]
        raw: bool,
        #[arg(long, help = "Display output as YAML")]
        yaml: bool,
    },
    #[command(
        about = "Make an entry follow another entry's password",
        long_about = "Make an entry follow another entry's password\n\n\
            The entry gets the leader's password right away (its old one \
            goes to its history), and from then on whenever rbw changes \
            the leader's."
    )]
    Set {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(
            long,
            value_name = "ENTRY",
            value_parser = commands::parse_needle,
            help = "The entry whose password to follow (name, URI or UUID)"
        )]
        leader: commands::Needle,
        #[arg(
            long,
            help = "Copy the password although more people can see this \
                entry than the leader: all of them get it"
        )]
        allow_wider: bool,
    },
    #[command(about = "Stop an entry from following another one's password")]
    Unset {
        #[command(flatten)]
        find_args: FindArgs,
    },
    #[command(
        about = "Give every out-of-sync follower its leader's password"
    )]
    Sync,
}

impl Follows {
    fn subcommand_name(&self) -> &'static str {
        match self {
            Self::List { .. } => "list",
            Self::Set { .. } => "set",
            Self::Unset { .. } => "unset",
            Self::Sync => "sync",
        }
    }
}

impl Org {
    fn subcommand_name(&self) -> String {
        match self {
            Self::List { .. } => "list",
            Self::Create { .. } => "create",
            Self::Accept { .. } => "accept",
            Self::Invite { .. } => "invite",
            Self::RemoveUser { .. } => "remove-user",
            Self::Delete { .. } => "delete",
            Self::Confirm { .. } => "confirm",
            Self::Rename { .. } => "rename",
        }
        .to_string()
    }
}

impl Config {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Show { .. } => "show",
            Self::Get { .. } => "get",
            Self::Set { .. } => "set",
            Self::Unset { .. } => "unset",
            Self::Edit => "edit",
        }
        .to_string()
    }
}

// Shared by `login --stdin`, `unlock --stdin`, and (twice, for client_id then
// client_secret) `register --stdin`.
fn read_stdin_password() -> String {
    let mut buf = String::new();
    let _ = std::io::stdin()
        .read_line(&mut buf)
        .context("failed to read password from stdin");
    buf.trim_end_matches('\n').to_string()
}

// Strips exactly one trailing line ending, so a file written with `echo`
// or a heredoc stores the secret itself, while any other whitespace (which
// may be part of the secret) is kept verbatim.
fn strip_one_newline(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

// Resolves `rbw set`'s mutually exclusive (enforced by clap) ways of
// passing a secret: inline, stdin, file, or environment variable. Only the
// inline form exposes the value in the process list / shell history.
fn read_secret_source(
    what: &str,
    inline: Option<String>,
    stdin: bool,
    file: Option<&std::path::Path>,
    env: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let value = if stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_line(&mut buf)
            .with_context(|| format!("failed to read {what} from stdin"))?;
        strip_one_newline(&buf).to_string()
    } else if let Some(path) = file {
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("failed to read {what} from {}", path.display())
        })?;
        strip_one_newline(&raw).to_string()
    } else if let Some(var) = env {
        std::env::var(var)
            .with_context(|| format!("failed to read {what} from ${var}"))?
    } else {
        return Ok(inline);
    };
    if value.is_empty() {
        return Err(anyhow::anyhow!("refusing to set an empty {what}"));
    }
    Ok(Some(value))
}

// Splits `NAME=REST` on the first `=` (so values may contain `=`).
fn split_field_arg<'a>(
    flag: &str,
    arg: &'a str,
) -> anyhow::Result<(&'a str, &'a str)> {
    match arg.split_once('=') {
        Some((name, rest)) if !name.is_empty() => Ok((name, rest)),
        _ => Err(anyhow::anyhow!("{flag} expects NAME=..., got '{arg}'")),
    }
}

// Resolves `rbw set --field/--field-file/--field-env` into (name, value)
// pairs, in that order. Setting the same field twice is rejected rather
// than silently letting the last one win. A bare `--field NAME` reads its
// value from stdin, so at most one may be given, and not together with
// another stdin consumer (`stdin_taken`, i.e. `--password-stdin`).
fn read_field_sources(
    inline: &[String],
    files: &[String],
    envs: &[String],
    stdin_taken: bool,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let from_stdin: Vec<&String> =
        inline.iter().filter(|arg| !arg.contains('=')).collect();
    if from_stdin.len() > 1 {
        return Err(anyhow::anyhow!(
            "only one --field NAME may read its value from stdin"
        ));
    }
    if !from_stdin.is_empty() && stdin_taken {
        return Err(anyhow::anyhow!(
            "--field NAME (value from stdin) can't be combined with \
            --password-stdin"
        ));
    }
    for arg in inline {
        if !arg.contains('=') {
            if arg.is_empty() {
                return Err(anyhow::anyhow!("--field expects NAME[=VALUE]"));
            }
            if std::io::stdin().is_terminal() {
                return Err(anyhow::anyhow!(
                    "--field {arg} without =VALUE reads the value from \
                    stdin, but stdin is a terminal"
                ));
            }
            let raw = std::io::read_to_string(std::io::stdin())
                .with_context(|| {
                    format!("failed to read field '{arg}' from stdin")
                })?;
            fields.push((arg.clone(), strip_one_newline(&raw).to_string()));
            continue;
        }
        let (name, value) = split_field_arg("--field", arg)?;
        fields.push((name.to_string(), value.to_string()));
    }
    for arg in files {
        let (name, path) = split_field_arg("--field-file", arg)?;
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("failed to read field '{name}' from {path}")
        })?;
        fields.push((name.to_string(), strip_one_newline(&raw).to_string()));
    }
    for arg in envs {
        let (name, var) = split_field_arg("--field-env", arg)?;
        let value = std::env::var(var).with_context(|| {
            format!("failed to read field '{name}' from ${var}")
        })?;
        fields.push((name.to_string(), value));
    }
    let mut seen = std::collections::HashSet::new();
    for (name, _) in &fields {
        if !seen.insert(name.as_str()) {
            return Err(anyhow::anyhow!(
                "field '{name}' given more than once"
            ));
        }
    }
    Ok(fields)
}

// `rbw set --generate --output-file`: hands the freshly stored password to
// another tool (e.g. `sops set`) without it ever appearing on a command
// line. Created 0600 from the start rather than chmod-ed afterwards.
fn write_secret_output(
    path: &std::path::Path,
    secret: &str,
) -> anyhow::Result<()> {
    use std::io::Write as _;

    if path == std::path::Path::new("-") {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{secret}")?;
        return stdout.flush().context("failed to write to stdout");
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    writeln!(file, "{secret}")
        .with_context(|| format!("failed to write {}", path.display()))
}

fn run_secret_service(
    secret_service: SecretServiceCmd,
) -> anyhow::Result<()> {
    match secret_service {
        SecretServiceCmd::Enroll { fingerprint } => {
            commands::secret_service_enroll(
                fingerprint,
                commands::DesktopStore::default(),
            )
        }
        SecretServiceCmd::Remove { yes } => {
            commands::secret_service_remove(yes)
        }
        SecretServiceCmd::Status => commands::secret_service_status(),
    }
}

fn run_termux(termux: TermuxCmd) -> anyhow::Result<()> {
    match termux {
        TermuxCmd::Generate {
            key_alias,
            algorithm,
            size,
            validity,
        } => (|| -> anyhow::Result<()> {
            let config = rbw::config::Config::load()?;
            let account_name = crate::actions::current_account()
                .unwrap_or_else(|| config.primary_account_name());
            let key_alias = key_alias.unwrap_or_else(|| {
                rbw::termux::resolve_key_alias(&config, &account_name, None)
            });
            rbw::termux::generate(&key_alias, &algorithm, size, validity)
        })(),
        TermuxCmd::Enroll { validity } => commands::termux_enroll(validity),
        TermuxCmd::Remove { yes } => commands::termux_remove(yes),
        TermuxCmd::Status { key_alias } => {
            rbw::termux::status(key_alias.as_deref())
        }
    }
}

// With `--redact`, the commands that exist to hand out a secret refuse.
// Display commands (`get`, `show`, `list`, `search`, `history`, the TUI) mask
// instead, so they aren't listed here.
fn redact_guard(opt: &Opt) -> anyhow::Result<()> {
    if !commands::redact_enabled() {
        return Ok(());
    }
    let denied = match opt {
        Opt::Code { .. } => Some("code"),
        Opt::Inject { .. } => Some("inject"),
        Opt::Run { .. } => Some("run"),
        Opt::Env { .. } => Some("env"),
        Opt::Copy { .. } => Some("copy"),
        Opt::Export { .. } => Some("export"),
        Opt::Edit {
            patch: false,
            settings,
            item_data,
            ..
        } if settings.is_empty() && item_data.is_empty() => Some("edit"),
        Opt::SecretService { .. } => Some("secret-service"),
        Opt::Generate { name: Some(_), .. } => Some("generate NAME"),
        Opt::Add { generate: true, .. } => Some("add --generate"),
        Opt::Passkey {
            passkey: Passkey::Assert { .. } | Passkey::Inject { .. },
        } => Some("passkey sign-in"),
        #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
        Opt::Passkey {
            passkey: Passkey::Remote { .. },
        } => Some("passkey sign-in"),
        Opt::Attachment {
            attachment: Attachment::Get { .. },
        } => Some("attachment get"),
        Opt::Send {
            send: SendCmd::View { .. },
        } => Some("send view"),
        Opt::Send {
            send: SendCmd::Link { .. },
        } => Some("send link"),
        Opt::Send {
            send: SendCmd::Receive { .. },
        } => Some("send receive"),
        _ => None,
    };
    denied.map_or(Ok(()), |what| {
        commands::deny_if_redacted(&format!("`rbw {what}`"))
    })
}

fn route_to_entry_account(opt: &Opt) -> anyhow::Result<()> {
    let route = |find_args: &FindArgs| {
        // --fzf prompts while resolving; don't ask twice.
        if find_args.fzf || find_args.needles.is_empty() {
            return Ok(());
        }
        commands::route_to_owning_account(
            &find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
        )
    };
    match opt {
        Opt::Edit { find_args, .. }
        | Opt::Passkey {
            passkey: Passkey::Create { find_args, .. },
        }
        | Opt::Remove { find_args, .. }
        | Opt::History { find_args, .. }
        | Opt::Follows {
            follows:
                Some(
                    Follows::Set { find_args, .. }
                    | Follows::Unset { find_args },
                ),
        }
        | Opt::Move { find_args, .. }
        | Opt::Attachment {
            attachment:
                Attachment::List { find_args, .. }
                | Attachment::Get { find_args, .. }
                | Attachment::Rm { find_args, .. },
        }
        | Opt::Set {
            find_args,
            bulk: false,
            ..
        }
        | Opt::Archive {
            find_args,
            bulk: false,
            ..
        }
        | Opt::Unarchive {
            find_args,
            bulk: false,
            ..
        } => route(find_args),
        Opt::Attachment {
            attachment:
                Attachment::Create {
                    needles,
                    user,
                    folder,
                    ignorecase,
                    exact,
                    ..
                },
        }
        | Opt::Collection {
            collection:
                Collection::Assign {
                    needles,
                    user,
                    folder,
                    ignorecase,
                    exact,
                    bulk: false,
                    ..
                }
                | Collection::Unassign {
                    needles,
                    user,
                    folder,
                    ignorecase,
                    exact,
                    bulk: false,
                    ..
                },
        } => commands::route_to_owning_account(
            needles,
            user.as_deref(),
            folder.as_deref(),
            None,
            None,
            *ignorecase,
            *exact,
        ),
        _ => Ok(()),
    }
}

fn cli_caller_client() -> Option<String> {
    if let Ok(consumer) = std::env::var("RBW_CONSUMER") {
        let trimmed = consumer.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let ppid = unsafe { libc::getppid() };
        if let Ok(exe) = std::fs::read_link(format!("/proc/{ppid}/exe")) {
            let path = exe.to_string_lossy();
            let path = path.strip_suffix(" (deleted)").unwrap_or(&path);
            let label = path
                .strip_prefix("/nix/store/")
                .and_then(|s| s.split_once('-'))
                .map_or(path, |(_, rest)| rest);
            if !label.is_empty() {
                return Some(label.to_owned());
            }
        }
    }
    None
}

fn build_cli_audit_event(
    operation: &str,
    outcome: &str,
) -> rbw::audit::Event {
    let mut event = rbw::audit::Event::new("cli", operation, outcome);
    if let Some(client) = cli_caller_client() {
        event = event.with_client(&client);
    }
    if let Some(account) = actions::current_account().or_else(|| {
        rbw::config::Config::load()
            .ok()
            .map(|c| c.primary_account_name())
    }) {
        rbw::audit::note_account(&account);
    }
    rbw::audit::apply_context(event)
}

fn record_cli_failure(operation: Option<&str>) {
    let Some(operation) = operation else {
        return;
    };
    match rbw::config::Config::load() {
        Ok(config) => rbw::audit::record_best_effort(
            &config.audit,
            &build_cli_audit_event(operation, "failure"),
        ),
        Err(_) => log::warn!("audit event could not read rbw configuration"),
    }
}

fn audit_config_after_change<'a>(
    prior: Option<&'a rbw::config::AuditConfig>,
    current: Option<&'a rbw::config::AuditConfig>,
) -> Option<&'a rbw::config::AuditConfig> {
    match (prior, current) {
        (Some(before), Some(after)) if before.enabled => {
            Some(if after.enabled { after } else { before })
        }
        (Some(before), _) if before.enabled => Some(before),
        (_, Some(after)) if after.enabled => Some(after),
        _ => None,
    }
}

fn main() {
    rbw::tls::install_default_crypto_provider();
    let cli = parse_cli();
    rbw::actions::set_item_preparer(|items| {
        actions::prepare_items(items).map_err(|e| format!("{e:#}"))
    });
    let opt = cli.command;
    let audit_operation = opt.audit_operation();
    let prior_audit_config = audit_operation
        .as_deref()
        .filter(|operation| operation.starts_with("config."))
        .and_then(|_| rbw::config::Config::load().ok())
        .map(|config| config.audit);

    // Resolve the target account: --account, else $RBW_ACCOUNT, else the
    // primary account (None). This is threaded into every request sent to the
    // agent and used to point any direct lib api calls at the right server.
    let account = cli.account.or_else(|| {
        std::env::var("RBW_ACCOUNT").ok().filter(|s| !s.is_empty())
    });
    actions::set_account(account.clone());
    // If the config can't be loaded here, downstream commands surface a clearer
    // error; there is nothing to point the api client at in that case.
    if let (Some(name), Ok(config)) = (&account, rbw::config::Config::load())
    {
        match config.account(Some(name)) {
            Ok(account) => rbw::actions::set_client_account(account),
            Err(e) => {
                eprintln!(
                    "{}",
                    commands::style_error(
                        &format!("{e:#}"),
                        std::io::stderr().is_terminal()
                            && std::env::var_os("NO_COLOR").is_none()
                    )
                );
                std::process::exit(1);
            }
        }
    }

    env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("info,rmcp=warn,tracing::span=warn"),
    )
    // D-Bus wire diagnostics may include credential message bodies. Never
    // forward them to the terminal, including under an inherited RUST_LOG.
    .filter_module("zbus", log::LevelFilter::Off)
    .filter_module("secret_service", log::LevelFilter::Off)
    .format(|buf, record| {
        if let Some((terminal_size::Width(w), _)) =
            terminal_size::terminal_size()
        {
            let out = format!("{}: {}", record.level(), record.args());
            writeln!(buf, "{}", textwrap::fill(&out, usize::from(w) - 1))
        } else {
            writeln!(buf, "{}: {}", record.level(), record.args())
        }
    })
    .init();

    commands::set_redact(cli.redact || commands::redact_requested());
    if let Err(error) = redact_guard(&opt) {
        record_cli_failure(audit_operation.as_deref());
        let c = std::io::stderr().is_terminal()
            && std::env::var_os("NO_COLOR").is_none();
        eprintln!("{}", commands::style_error(&format!("{error:#}"), c));
        std::process::exit(1);
    }

    // `get` looks in every account; the commands that act on one entry
    // should find the same entry instead of only looking in the primary one.
    if account.is_none() {
        if let Err(e) = route_to_entry_account(&opt) {
            log::debug!("couldn't pick the entry's account: {e:#}");
        }
    }

    let subcommand_name = opt.subcommand_name();
    let res = match opt {
        Opt::NativeMessaging { arguments } => browser::run(&arguments),
        Opt::Config { config } => match config {
            Config::Show { format } => commands::config_show(format.mode()),
            Config::Get { key } => commands::config_get(&key),
            Config::Set { key, value } => commands::config_set(&key, &value),
            Config::Unset { key } => commands::config_unset(&key),
            Config::Edit => commands::config_edit(),
        },
        Opt::Account { account } => match account {
            AccountCmd::List => commands::account_list(),
            AccountCmd::Add {
                name,
                email,
                base_url,
                sso_id,
                primary,
            } => {
                commands::account_add(&name, email, base_url, sso_id, primary)
            }
            AccountCmd::Remove { name } => commands::account_remove(&name),
            AccountCmd::Primary { name } => {
                commands::account_set_primary(&name)
            }
            AccountCmd::Set {
                name,
                unlock,
                exclude_from,
                clear_exclude_from,
                color,
                clear_color,
                credential_source_account,
                credential_source_item,
                clear_credential_source,
            } => commands::account_set(
                &name,
                unlock.map(std::convert::Into::into),
                exclude_from.into_iter().map(Into::into).collect(),
                clear_exclude_from,
                credential_source_account,
                credential_source_item,
                clear_credential_source,
                color,
                clear_color,
            ),
        },
        Opt::SecretService { secret_service } => {
            run_secret_service(secret_service)
        }
        Opt::Termux { termux } => run_termux(termux),
        Opt::Agent { agent } => match agent {
            AgentCmd::Stop { kill } => {
                if kill {
                    commands::kill_agent()
                } else {
                    commands::stop_agent()
                }
            }
            AgentCmd::Restart {
                kill,
                unlock,
                lock,
                if_outdated,
            } => commands::agent_restart(kill, unlock, lock, if_outdated),
        },
        Opt::Policy {
            policy: PolicyInspectCmd::Show { policy },
            format,
        } => commands::api_policy_show(&policy, format.mode()),
        Opt::Api { api, format } => {
            let output = format.mode();
            match api {
                ApiCmd::Enable {
                    listen,
                    hostname,
                    hostname_aliases,
                } => commands::api_enable(
                    listen,
                    hostname.as_deref(),
                    hostname_aliases,
                    output,
                ),
                ApiCmd::Disable => commands::api_disable(output),
                ApiCmd::Status => commands::api_status(output),
                ApiCmd::StatusGrant {
                    client_id,
                    account,
                    all_configured,
                } => commands::api_status_grant(
                    &client_id,
                    &account,
                    all_configured,
                    output,
                ),
                ApiCmd::StatusRevoke { client_id, account } => {
                    commands::api_status_revoke(
                        &client_id,
                        account.as_deref(),
                        output,
                    )
                }
                ApiCmd::UnlockGrant { client_id, account } => {
                    commands::api_unlock_grant(&client_id, &account, output)
                }
                ApiCmd::UnlockRevoke { client_id, account } => {
                    commands::api_unlock_revoke(
                        &client_id,
                        account.as_deref(),
                        output,
                    )
                }
                ApiCmd::Policy { policy } => match policy {
                    ApiPolicyCmd::List => commands::api_policy_list(output),
                    ApiPolicyCmd::Import { name, file } => {
                        commands::api_policy_import(&name, &file, output)
                    }
                    ApiPolicyCmd::Show { policy } => {
                        commands::api_policy_show(&policy, output)
                    }
                    ApiPolicyCmd::Set { name, capabilities } => {
                        commands::api_policy_set(&name, capabilities, output)
                    }
                    ApiPolicyCmd::Assign { client_id, policy } => {
                        commands::api_policy_assign(
                            &client_id, &policy, output,
                        )
                    }
                },
                ApiCmd::Pairing { pairing } => match pairing {
                    ApiPairingCmd::List => commands::api_pairing_list(output),
                    ApiPairingCmd::Approve {
                        request,
                        account,
                        policy,
                    } => commands::api_pairing_approve(
                        &request, &account, &policy, output,
                    ),
                    ApiPairingCmd::Deny { request } => {
                        commands::api_pairing_deny(&request, output)
                    }
                },
                ApiCmd::Client { client } => match client {
                    ApiClientCmd::Create { name, valid_days } => {
                        commands::api_client_create(&name, valid_days, output)
                    }
                    ApiClientCmd::Reissue { id, valid_days } => {
                        commands::api_client_reissue(&id, valid_days, output)
                    }
                    ApiClientCmd::List => commands::api_client_list(output),
                    ApiClientCmd::AllowSource {
                        id,
                        source,
                        clear: _,
                    } => commands::api_client_allow_source(
                        &id, &source, output,
                    ),
                    ApiClientCmd::Revoke { id } => {
                        commands::api_client_revoke(&id, output)
                    }
                },
                ApiCmd::Grant {
                    client_id,
                    account,
                    item_id,
                    field,
                } => commands::api_grant(
                    &client_id, &account, &item_id, &field, output,
                ),
                ApiCmd::Revoke {
                    client_id,
                    item_id,
                    field,
                } => {
                    commands::api_revoke(&client_id, &item_id, &field, output)
                }
            }
        }
        Opt::Register { stdin } => {
            let (client_id, client_secret) = if stdin {
                (Some(read_stdin_password()), Some(read_stdin_password()))
            } else {
                (None, None)
            };
            commands::register(client_id, client_secret)
        }
        Opt::Login {
            stdin,
            totp,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tui,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ui,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            pinentry,
        } => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if stdin || totp.is_some() {
                commands::login(stdin.then(read_stdin_password), totp)
            } else {
                use rbw::config::UnlockUi;
                let ui = if tui {
                    Some(UnlockUi::Terminal)
                } else if pinentry {
                    Some(UnlockUi::Pinentry)
                } else {
                    ui
                };
                commands::login_interactive(ui)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            commands::login(stdin.then(read_stdin_password), totp)
        }
        Opt::Version => {
            println!("rbw {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Opt::Unlock {
            stdin,
            totp,
            all,
            pinentry,
            ui,
            no_echo,
            no_fingerprint,
            force,
            credentials_only,
        } => {
            commands::set_unlock_ui(ui, no_echo);
            commands::set_unlock_no_fingerprint(no_fingerprint);
            commands::set_unlock_force(force);
            if credentials_only {
                commands::unlock_from_credential_source().map(|_| ())
            } else if pinentry {
                commands::unlock_pinentry()
            } else if all {
                commands::unlock_all()
            } else {
                let password = stdin.then(read_stdin_password);
                commands::unlock(password, totp)
            }
        }
        Opt::Unlocked => commands::unlocked(),
        Opt::Status { format, full } => commands::status(format.mode(), full),
        Opt::Sync { all } => commands::sync(all),
        Opt::Tui {
            term,
            all,
            from_file,
            write,
            from_file_passphrase,
            screen_lock_timeout,
        } => tui::run(
            term.as_deref(),
            all,
            from_file.as_deref(),
            write,
            from_file_passphrase.as_deref(),
            screen_lock_timeout,
        ),
        Opt::Export {
            format,
            attachments,
            skip_trash,
            skip_archived,
            encrypt,
            output,
            collection,
            org,
            from_file,
            from_file_passphrase,
        } => commands::export(
            format,
            attachments,
            skip_trash,
            skip_archived,
            encrypt.as_deref(),
            output.as_deref(),
            collection.as_deref(),
            org.as_deref(),
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Backup {
            dir,
            retention_days,
            no_attachments,
            passphrase_file,
        } => commands::backup(
            &dir,
            retention_days,
            !no_attachments,
            passphrase_file.as_deref(),
        ),
        Opt::ExportInfo {
            file,
            format,
            decrypt,
            decrypt_passphrase,
            json,
        } => export_info::run(
            file.as_deref(),
            format,
            decrypt,
            decrypt_passphrase.as_deref(),
            json,
        ),
        Opt::Import {
            file,
            format,
            decrypt,
            decrypt_passphrase,
            collection,
            org,
            overwrite,
        } => commands::import(
            file.as_deref(),
            format,
            decrypt,
            decrypt_passphrase.as_deref(),
            collection.as_deref(),
            org.as_deref(),
            overwrite,
        ),
        Opt::List {
            fields,
            term,
            with_attachments,
            output,
            raw,
            yaml,
            insecure,
            collection,
            org,
            archived,
            include_archived,
            trashed,
            include_trashed,
            older_than,
            all,
            from_file,
            from_file_passphrase,
        } => (|| -> anyhow::Result<()> {
            let output = resolve_output_mode(output, raw, yaml)?;
            let archived_filter =
                resolve_archived_filter(archived, include_archived);
            let trash_filter = resolve_trash_filter(trashed, include_trashed);
            term.map_or_else(
                || {
                    commands::list(
                        &fields,
                        with_attachments,
                        insecure,
                        collection.as_deref(),
                        org.as_deref(),
                        output,
                        all,
                        archived_filter,
                        trash_filter,
                        older_than,
                        from_file.as_deref(),
                        from_file_passphrase.as_deref(),
                    )
                },
                |term| {
                    commands::search(
                        &term,
                        &fields,
                        None,
                        collection.as_deref(),
                        org.as_deref(),
                        with_attachments,
                        insecure,
                        output,
                        all,
                        archived_filter,
                        trash_filter,
                        from_file.as_deref(),
                        from_file_passphrase.as_deref(),
                    )
                },
            )
        })(),
        Opt::Passkey { passkey } => match passkey {
            #[cfg(all(feature = "hybrid-passkey", target_os = "linux"))]
            Passkey::Remote {
                find_args,
                image,
                ui,
                camera,
            } => hybrid_passkey::source(image, camera).and_then(|source| {
                // The same interface for the unlock, the approval and the
                // preview.
                commands::set_unlock_ui(ui, false);
                hybrid_passkey::set_ui(ui);
                hybrid_passkey::run(find_args, source)
            }),
            Passkey::Find { find_args, rp_id } => {
                passkey::find(&find_args, rp_id.as_deref())
            }
            Passkey::Assert {
                find_args,
                rp_id,
                origin,
                challenge,
                allow,
            } => passkey::assert(
                &find_args,
                rp_id.as_deref(),
                &origin,
                &challenge,
                &allow,
            ),
            Passkey::Create {
                find_args,
                origin,
                new,
                replace,
            } => passkey::create(&find_args, &origin, new, replace),
            Passkey::Counter {
                find_args,
                rp_id,
                set,
                reset,
                all,
            } => passkey::counter(
                &find_args,
                rp_id.as_deref(),
                set,
                reset,
                all,
            ),
            Passkey::Inject {
                find_args,
                rp_id,
                cdp_url,
                page_id,
                timeout,
            } => passkey::inject(
                &find_args,
                rp_id.as_deref(),
                &cdp_url,
                &page_id,
                timeout,
            ),
        },
        Opt::Attachment { attachment } => match attachment {
            Attachment::List {
                find_args,
                output,
                raw,
                yaml,
                from_file,
                from_file_passphrase,
            } => (|| -> anyhow::Result<()> {
                let output = resolve_output_mode(output, raw, yaml)?;
                commands::attachment_list(
                    find_args.needles,
                    find_args.user.as_deref(),
                    find_args.folder.as_deref(),
                    find_args.collection.as_deref(),
                    find_args.org.as_deref(),
                    find_args.ignorecase,
                    output,
                    find_args.exact,
                    from_file.as_deref(),
                    from_file_passphrase.as_deref(),
                )
            })(),
            Attachment::Get {
                find_args,
                attachment,
                output,
                raw,
                from_file,
                from_file_passphrase,
            } => commands::attachment_get(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                attachment.as_deref(),
                output.as_deref(),
                raw,
                find_args.exact,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            ),
            Attachment::Create {
                needles,
                file,
                user,
                folder,
                ignorecase,
                exact,
                from_file,
                from_file_passphrase,
            } => commands::attachment_create(
                needles,
                user.as_deref(),
                folder.as_deref(),
                ignorecase,
                &file,
                exact,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            ),
            Attachment::Rm {
                find_args,
                attachment,
                yes,
                from_file,
                from_file_passphrase,
            } => commands::attachment_rm(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                attachment.as_deref(),
                find_args.exact,
                yes,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            ),
        },
        Opt::Send { send } => match send {
            SendCmd::Receive {
                url,
                password,
                password_file,
                output,
                force,
                raw,
                api_url,
            } => (|| -> anyhow::Result<()> {
                let password = match password_file {
                    Some(file) => Some(
                        std::fs::read_to_string(&file)
                            .with_context(|| {
                                format!("failed to read {}", file.display())
                            })?
                            .trim_end_matches(['\r', '\n'])
                            .to_string(),
                    ),
                    None => password
                        .or_else(|| std::env::var("RBW_SEND_PASSWORD").ok()),
                };
                send_receive::receive(&send_receive::Options {
                    url: &url,
                    password: password.as_deref(),
                    output: output.as_deref(),
                    force,
                    json: raw,
                    api_url: api_url.as_deref(),
                })
            })(),
            SendCmd::List { output, raw, yaml } => {
                (|| -> anyhow::Result<()> {
                    let output = resolve_output_mode(output, raw, yaml)?;
                    commands::send_list(output)
                })()
            }
            SendCmd::View {
                send,
                text,
                output,
                raw,
                yaml,
            } => (|| -> anyhow::Result<()> {
                let output = resolve_output_mode(output, raw, yaml)?;
                commands::send_view(&send, text, output)
            })(),
            SendCmd::Create {
                name,
                text,
                file,
                stdin,
                notes,
                password,
                hidden,
                days,
                expire_in,
                deletion_date,
                expiration_date,
                max_access_count,
                show_email,
                copy,
            } => commands::send_create(
                name.as_deref(),
                text.as_deref(),
                file.as_deref(),
                stdin,
                notes.as_deref(),
                password.as_deref(),
                hidden,
                days,
                expire_in,
                deletion_date.as_deref(),
                expiration_date.as_deref(),
                max_access_count,
                !show_email,
                copy,
            ),
            SendCmd::Edit {
                send,
                name,
                text,
                notes,
                password,
                remove_password,
                hidden,
                visible,
                disable,
                enable,
                hide_email,
                show_email,
                days,
                deletion_date,
                expire_in,
                expiration_date,
                clear_expiration,
                max_access_count,
                clear_max_access,
            } => commands::send_edit(
                &send,
                name.as_deref(),
                text.as_deref(),
                notes.as_deref(),
                password.as_deref(),
                remove_password,
                if hidden {
                    Some(true)
                } else if visible {
                    Some(false)
                } else {
                    None
                },
                if disable {
                    Some(true)
                } else if enable {
                    Some(false)
                } else {
                    None
                },
                if hide_email {
                    Some(true)
                } else if show_email {
                    Some(false)
                } else {
                    None
                },
                days,
                deletion_date.as_deref(),
                expire_in,
                expiration_date.as_deref(),
                clear_expiration,
                max_access_count,
                clear_max_access,
            ),
            SendCmd::Remove { send, yes } => {
                commands::send_remove(&send, yes)
            }
            SendCmd::Link { send, copy } => commands::send_link(&send, copy),
        },
        Opt::Get {
            find_args,
            field,
            output,
            raw,
            yaml,
            #[cfg(feature = "clipboard")]
            clipboard,
            list_fields,
            verbose,
            all,
            no_alias,
            from_file,
            from_file_passphrase,
        } => (|| -> anyhow::Result<()> {
            let output = resolve_output_mode(output, raw, yaml)?;
            commands::get(
                find_args.needles.clone(),
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                field.as_deref(),
                output,
                #[cfg(feature = "clipboard")]
                clipboard,
                #[cfg(not(feature = "clipboard"))]
                false,
                find_args.ignorecase,
                list_fields,
                verbose,
                find_args.exact,
                all,
                no_alias,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )
        })(),
        Opt::Show {
            find_args,
            output,
            raw,
            yaml,
            all,
            from_file,
            from_file_passphrase,
        } => (|| -> anyhow::Result<()> {
            let output = resolve_output_mode(output, raw, yaml)?;
            commands::show(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                output,
                find_args.exact,
                all,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )
        })(),
        Opt::Search {
            term,
            url,
            fields,
            folder,
            collection,
            org,
            with_attachments,
            output,
            raw,
            yaml,
            insecure,
            archived,
            include_archived,
            trashed,
            include_trashed,
            all,
            from_file,
            from_file_passphrase,
        } => (|| -> anyhow::Result<()> {
            let output = resolve_output_mode(output, raw, yaml)?;
            let archived_filter =
                resolve_archived_filter(archived, include_archived);
            let trash_filter = resolve_trash_filter(trashed, include_trashed);
            let term = term.unwrap_or_default();
            if let Some(url) = url {
                return commands::search_url(
                    &term,
                    &url,
                    folder.as_deref(),
                    collection.as_deref(),
                    org.as_deref(),
                    output,
                    all,
                    archived_filter,
                    trash_filter,
                );
            }
            commands::search(
                &term,
                &fields,
                folder.as_deref(),
                collection.as_deref(),
                org.as_deref(),
                with_attachments,
                insecure,
                output,
                all,
                archived_filter,
                trash_filter,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )
        })(),
        Opt::Code {
            find_args,
            #[cfg(feature = "clipboard")]
            clipboard,
            all,
            from_file,
            from_file_passphrase,
        } => commands::code(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            #[cfg(feature = "clipboard")]
            clipboard,
            #[cfg(not(feature = "clipboard"))]
            false,
            find_args.ignorecase,
            find_args.exact,
            all,
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Inject { input, output } => {
            commands::inject(input.as_deref(), output.as_deref())
        }
        Opt::Env {
            find_args,
            format,
            command,
        } => commands::env(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            format,
            &command,
        )
        .and_then(|status| {
            status.map_or(Ok(()), commands::run_status_result)
        }),
        Opt::Gpg { gpg } => match gpg {
            GpgCommand::Import => commands::gpg_import(),
            GpgCommand::Cards => commands::gpg_cards(),
        },
        Opt::Run { env_file, command } => commands::run(&env_file, &command)
            .and_then(commands::run_status_result),
        Opt::Add {
            name,
            user,
            uri,
            folder,
            collection,
            org,
            reprompt,
            json,
            yaml,
            generate,
            pwgen,
            secure_note,
            from_file,
            from_file_passphrase,
        } => {
            // Password-gen flags imply --generate, so `rbw create name -g
            // -l 24` and `rbw create name -l 24` both work as expected.
            let generate =
                generate || rbw::pwgen::GenFlags::from(&pwgen).requested();
            let generator = resolve_pwgen(&pwgen);
            commands::add(
                name.as_deref(),
                user.as_deref(),
                &uri.iter()
                    // XXX not sure what the ui for specifying the match type
                    // should be
                    .map(|uri| (uri.clone(), None))
                    .collect::<Vec<_>>(),
                folder.as_deref(),
                &collection,
                org.as_deref(),
                json,
                yaml,
                generate,
                &generator,
                secure_note,
                reprompt,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )
        }
        Opt::Generate {
            pwgen,
            name,
            user,
            uri,
            folder,
            collection,
            org,
        } => {
            // upstream rbw muscle memory: `rbw gen 24` parses `24` as the
            // entry name, not the length
            if let Some(name) = &name {
                if pwgen.length.is_none()
                    && !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_digit())
                {
                    eprintln!(
                        "note: creating an entry named \"{name}\"; if you \
                        meant a {name}-character password, use rbw gen -l \
                        {name}"
                    );
                }
            }
            let generator = resolve_pwgen(&pwgen);
            commands::generate(
                name.as_deref(),
                user.as_deref(),
                &uri.iter()
                    // XXX not sure what the ui for specifying the match type
                    // should be
                    .map(|uri| (uri.clone(), None))
                    .collect::<Vec<_>>(),
                folder.as_deref(),
                &collection,
                org.as_deref(),
                &generator,
            )
        }
        Opt::Edit {
            find_args,
            field: Some(field),
            ..
        } => commands::edit_field(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            &field,
        ),
        Opt::Edit {
            find_args,
            json,
            yaml,
            reprompt,
            no_reprompt,
            field: None,
            patch,
            from_file,
            from_file_passphrase,
            settings,
            item_data,
        } => commands::edit(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            json,
            yaml,
            patch,
            find_args.exact,
            if reprompt {
                Some(true)
            } else if no_reprompt {
                Some(false)
            } else {
                None
            },
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
            &settings,
            &item_data,
        ),
        Opt::Set {
            find_args,
            name,
            username,
            password,
            password_stdin,
            password_file,
            password_env,
            generate,
            pwgen,
            output_file,
            notes,
            notes_file,
            uri,
            totp,
            totp_file,
            totp_env,
            field,
            field_file,
            field_env,
            diff,
            attachment,
            if_revision,
            bulk,
            yes,
            from_file,
            from_file_passphrase,
        } => (|| {
            let pwgen_requested =
                rbw::pwgen::GenFlags::from(&pwgen).requested();
            if pwgen_requested && !generate {
                return Err(anyhow::anyhow!(
                    "password generation flags require --generate"
                ));
            }
            let password = if generate {
                Some(resolve_pwgen(&pwgen).generate()?)
            } else {
                read_secret_source(
                    "password",
                    password,
                    password_stdin,
                    password_file.as_deref(),
                    password_env.as_deref(),
                )?
            };
            let notes = match notes_file.as_deref() {
                Some(path) => {
                    let raw =
                        std::fs::read_to_string(path).with_context(|| {
                            format!(
                                "failed to read notes from {}",
                                path.display()
                            )
                        })?;
                    Some(strip_one_newline(&raw).to_string())
                }
                None => notes,
            };
            let totp = read_secret_source(
                "TOTP secret",
                totp,
                false,
                totp_file.as_deref(),
                totp_env.as_deref(),
            )?;
            let fields = read_field_sources(
                &field,
                &field_file,
                &field_env,
                password_stdin,
            )?;
            commands::set(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                name.as_deref(),
                username.as_deref(),
                password.as_deref(),
                notes.as_deref(),
                &uri,
                totp.as_deref(),
                &fields,
                diff,
                &attachment,
                if_revision.as_deref(),
                bulk,
                yes,
                find_args.exact,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )?;
            if let (Some(path), Some(password)) = (output_file, password) {
                write_secret_output(&path, &password).map_err(|err| {
                    if from_file.is_none() {
                        commands::write_committed_error(err)
                    } else {
                        err
                    }
                })?;
            }
            Ok(())
        })(),
        Opt::Remove {
            find_args,
            force,
            yes,
            from_file,
            from_file_passphrase,
        } => commands::remove(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            force,
            yes,
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Move {
            find_args,
            to_collections,
            yes,
            ..
        } if !to_collections.is_empty() => commands::assign_collections(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            &to_collections,
            false,
            false,
            yes,
        ),
        Opt::Move {
            find_args,
            to,
            to_collections: _,
            no_attachments,
            trash: _,
            delete,
            keep,
            yes,
        } => commands::move_entry(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            to.as_deref().unwrap_or_default(),
            !no_attachments,
            if delete {
                commands::MoveSource::Delete
            } else if keep {
                commands::MoveSource::Keep
            } else {
                commands::MoveSource::Trash
            },
            yes,
        ),
        Opt::Copy {
            find_args,
            to,
            no_attachments,
            yes,
        } => commands::move_entry(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            &to,
            !no_attachments,
            commands::MoveSource::Keep,
            yes,
        ),
        Opt::Archive {
            find_args,
            bulk,
            yes,
            from_file,
            from_file_passphrase,
        } => commands::archive(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            bulk,
            yes,
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Unarchive {
            find_args,
            bulk,
            yes,
            from_file,
            from_file_passphrase,
        } => commands::unarchive(
            find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            bulk,
            yes,
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Restore {
            find_args,
            bulk,
            yes,
            from_file,
            from_file_passphrase,
        } => commands::restore(
            &find_args.needles,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.collection.as_deref(),
            find_args.org.as_deref(),
            find_args.ignorecase,
            find_args.exact,
            bulk,
            yes,
            from_file.as_deref(),
            from_file_passphrase.as_deref(),
        ),
        Opt::Folder { folder } => match folder {
            FolderCmd::List { output, raw, yaml } => {
                (|| -> anyhow::Result<()> {
                    let output = resolve_output_mode(output, raw, yaml)?;
                    commands::list_folders(output)
                })()
            }
            FolderCmd::Create { name } => commands::create_folder(&name),
            FolderCmd::Rename { folder, name } => {
                commands::rename_folder(&folder, &name)
            }
            FolderCmd::Delete { folder, yes } => {
                commands::delete_folder(&folder, yes)
            }
        },
        Opt::Template { kind, yaml } => commands::template(
            kind,
            if yaml {
                commands::OutputMode::Yaml
            } else {
                commands::OutputMode::Json
            },
        ),
        Opt::Serve {
            socket,
            port,
            hostname,
            insecure_bind,
            token_file,
            timeout,
        } => commands::serve(&commands::ServeOptions {
            socket,
            port,
            hostname,
            insecure_bind,
            token_file,
            timeout,
        }),
        Opt::Collection { collection } => match collection {
            Collection::List { output, raw, yaml } => {
                (|| -> anyhow::Result<()> {
                    let output = resolve_output_mode(output, raw, yaml)?;
                    commands::list_collections(output)
                })()
            }
            Collection::Create { name, org_id } => {
                commands::create_collection(&name, org_id.as_deref())
            }
            Collection::Delete {
                collection,
                org_id,
                yes,
            } => commands::delete_collection(
                &collection,
                org_id.as_deref(),
                yes,
            ),
            Collection::Purge {
                collection,
                org_id,
                yes,
            } => commands::purge_collection(
                &collection,
                org_id.as_deref(),
                yes,
            ),
            Collection::Rename {
                collection,
                name,
                org_id,
            } => commands::rename_collection(
                &collection,
                org_id.as_deref(),
                &name,
            ),
            Collection::Assign {
                needles,
                collections,
                personal,
                user,
                folder,
                ignorecase,
                exact,
                bulk,
                yes,
            } => commands::assign_collections(
                needles,
                user.as_deref(),
                folder.as_deref(),
                ignorecase,
                exact,
                &collections,
                personal,
                bulk,
                yes,
            ),
            Collection::Unassign {
                needles,
                collections,
                user,
                folder,
                ignorecase,
                exact,
                bulk,
                yes,
            } => commands::unassign_collections(
                needles,
                user.as_deref(),
                folder.as_deref(),
                ignorecase,
                exact,
                &collections,
                bulk,
                yes,
            ),
            Collection::Grant {
                collection,
                user,
                org_id,
                read_only,
                hide_passwords,
                manage,
            } => commands::grant_collection_access(
                &collection,
                &user,
                org_id.as_deref(),
                read_only,
                hide_passwords,
                manage,
            ),
            Collection::PropagatePermissions {
                org_id,
                apply,
                verbose,
            } => commands::propagate_collection_permissions(
                org_id.as_deref(),
                apply,
                verbose,
            ),
        },
        Opt::Org { org } => match org {
            Org::List { output, raw, yaml } => (|| -> anyhow::Result<()> {
                let output = resolve_output_mode(output, raw, yaml)?;
                commands::list_organizations(output)
            })(),
            Org::Create { name } => commands::create_org(&name),
            Org::Accept {
                url,
                org_id,
                user_id,
                token,
            } => commands::accept_org_invite(
                url.as_deref(),
                org_id.as_deref(),
                user_id.as_deref(),
                token.as_deref(),
            ),
            Org::Invite {
                email,
                org_id,
                role,
            } => commands::invite_org_user(org_id.as_deref(), &email, &role),
            Org::RemoveUser { user, org_id, yes } => {
                commands::remove_org_user(org_id.as_deref(), &user, yes)
            }
            Org::Delete { org_id, yes, stdin } => {
                let password = stdin.then(read_stdin_password);
                commands::delete_org(org_id.as_deref(), yes, password)
            }
            Org::Confirm { user, org_id } => {
                commands::confirm_org_user(org_id.as_deref(), &user)
            }
            Org::Rename { name, org_id } => {
                commands::rename_org(org_id.as_deref(), &name)
            }
        },
        Opt::Audit {
            min_bits,
            hibp,
            fail,
            output,
            raw,
            yaml,
        } => resolve_output_mode(output, raw, yaml)
            .and_then(|output| commands::audit(min_bits, hibp, output, fail)),
        Opt::Follows { follows } => match follows.unwrap_or(Follows::List {
            output: None,
            raw: false,
            yaml: false,
        }) {
            Follows::List { output, raw, yaml } => {
                resolve_output_mode(output, raw, yaml)
                    .and_then(commands::follows_list)
            }
            Follows::Set {
                find_args,
                leader,
                allow_wider,
            } => commands::follows_set(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                find_args.exact,
                Some(leader),
                allow_wider,
            ),
            Follows::Unset { find_args } => commands::follows_set(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                find_args.exact,
                None,
                false,
            ),
            Follows::Sync => commands::follows_sync(),
        },
        Opt::History {
            find_args,
            restore,
            yes,
            output,
            raw,
            yaml,
            from_file,
            from_file_passphrase,
        } => (|| -> anyhow::Result<()> {
            let output = resolve_output_mode(output, raw, yaml)?;
            if let Some(n) = restore {
                return commands::history_restore(
                    find_args.needles,
                    find_args.user.as_deref(),
                    find_args.folder.as_deref(),
                    find_args.collection.as_deref(),
                    find_args.org.as_deref(),
                    find_args.ignorecase,
                    find_args.exact,
                    usize::try_from(n)?,
                    yes,
                );
            }
            commands::history(
                find_args.needles,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                find_args.collection.as_deref(),
                find_args.org.as_deref(),
                find_args.ignorecase,
                output,
                find_args.exact,
                from_file.as_deref(),
                from_file_passphrase.as_deref(),
            )
        })(),
        Opt::Lock { all } => commands::lock(all),
        Opt::Purge { yes } => commands::purge(yes),
        Opt::PurgeVault { yes, stdin } => {
            let password = stdin.then(read_stdin_password);
            commands::purge_vault(yes, password)
        }
        Opt::Security { security } => match security {
            SecurityCmd::Unlock { unlock } => match unlock {
                NativeUnlockCmd::Enroll {
                    termux,
                    keyring,
                    fingerprint,
                    store,
                    secure_boot,
                    broker,
                    validity,
                } => commands::native_unlock_enroll(
                    if termux {
                        Some(commands::NativeUnlock::Termux)
                    } else if keyring {
                        Some(commands::NativeUnlock::Keyring)
                    } else {
                        None
                    },
                    fingerprint,
                    validity,
                    commands::DesktopStore {
                        store,
                        secure_boot,
                        broker,
                    },
                ),
                NativeUnlockCmd::Remove { yes } => {
                    commands::native_unlock_remove(yes)
                }
                NativeUnlockCmd::Status => commands::native_unlock_status(),
            },
            SecurityCmd::ChangePassword {
                yes,
                stdin,
                hint,
                rotate_key,
            } => {
                let passwords = stdin
                    .then(|| (read_stdin_password(), read_stdin_password()));
                commands::security_change_password(
                    yes, passwords, hint, rotate_key,
                )
            }
            SecurityCmd::RotateKey { yes, stdin } => {
                commands::security_rotate_key(
                    yes,
                    stdin.then(read_stdin_password),
                )
            }
            SecurityCmd::UpgradeEncryption { yes, stdin } => {
                commands::security_upgrade_encryption(
                    yes,
                    stdin.then(read_stdin_password),
                )
            }
            SecurityCmd::Kdf {
                kdf,
                iterations,
                memory,
                parallelism,
                yes,
                stdin,
            } => commands::security_kdf(
                commands::KdfArgs {
                    kdf: kdf.map(|kdf| match kdf.as_str() {
                        "argon2id" => rbw::api::KdfType::Argon2id,
                        _ => rbw::api::KdfType::Pbkdf2,
                    }),
                    iterations,
                    memory,
                    parallelism,
                },
                yes,
                stdin.then(read_stdin_password),
            ),
        },
        Opt::Mirror {
            config,
            from,
            to,
            collection,
            org_id,
            dest_collection,
            dest_org,
            attachments,
            overwrite,
            purge_dest,
            prune,
            personal_only,
            yes,
            stdin,
            dry_run,
        } => {
            let password = stdin.then(read_stdin_password);
            match config {
                Some(path) => commands::mirror_vault_config(
                    &path,
                    yes,
                    password.as_deref(),
                    dry_run,
                ),
                None => commands::mirror_vault(
                    from.as_deref().expect("clap requires --from"),
                    to.as_deref().expect("clap requires --to"),
                    collection.as_deref(),
                    org_id.as_deref(),
                    dest_collection.as_deref(),
                    dest_org.as_deref(),
                    attachments,
                    overwrite,
                    purge_dest,
                    prune,
                    personal_only,
                    yes,
                    password,
                    dry_run,
                ),
            }
        }
        Opt::Mcp {
            policy_only,
            remote_api_url,
            remote_api_ca,
            remote_api_client_cert,
            remote_api_client_key,
            allow_secrets,
            read_only,
            timeout,
            cli,
        } => (|| -> anyhow::Result<()> {
            let remote_api = if policy_only {
                Some(mcp::PolicyApiOptions {
                    url: remote_api_url.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--policy-only requires --remote-api-url"
                        )
                    })?,
                    ca_cert: remote_api_ca.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--policy-only requires --remote-api-ca"
                        )
                    })?,
                    client_cert: remote_api_client_cert.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--policy-only requires --remote-api-client-cert"
                        )
                    })?,
                    client_key: remote_api_client_key.ok_or_else(|| {
                        anyhow::anyhow!(
                            "--policy-only requires --remote-api-client-key"
                        )
                    })?,
                })
            } else {
                None
            };
            mcp::run(
                allow_secrets,
                read_only,
                timeout,
                remote_api.as_ref(),
                cli,
            )
        })(),
        Opt::StopAgent { kill } => {
            if kill {
                commands::kill_agent()
            } else {
                commands::stop_agent()
            }
        }
        Opt::Completions { shell } => {
            match shell {
                CompletionShell::Bash => {
                    clap_complete::generate(
                        clap_complete::Shell::Bash,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                    println!("{}", include_str!("completion/rbw.bash"));
                }
                CompletionShell::Fish => {
                    clap_complete::generate(
                        clap_complete::Shell::Fish,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                    println!(
                        "{}",
                        include_str!("completion/rbw.fish")
                            .replace(
                                "@RBW_CONFIG_KEYS@",
                                &commands::CONFIG_KEYS.join(" "),
                            )
                            .replace(
                                "@RBW_SETTING_VALUES@",
                                &item_settings::SETTING_VALUES.join(" "),
                            )
                            .replace(
                                "@RBW_REF_VALUES@",
                                &item_settings::REF_VALUES.join(" "),
                            )
                    );
                }
                CompletionShell::Zsh => {
                    clap_complete::generate(
                        clap_complete::Shell::Zsh,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                    println!("{}", include_str!("completion/rbw.zsh"));
                }
                CompletionShell::Powershell => {
                    clap_complete::generate(
                        clap_complete::Shell::PowerShell,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                }
                CompletionShell::Elvish => {
                    clap_complete::generate(
                        clap_complete::Shell::Elvish,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                }
                CompletionShell::Nushell => {
                    clap_complete::generate(
                        clap_complete_nushell::Nushell,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                }
                CompletionShell::Fig => {
                    clap_complete::generate(
                        clap_complete_fig::Fig,
                        &mut Cli::command(),
                        "rbw",
                        &mut std::io::stdout(),
                    );
                }
            }
            Ok(())
        }
    }
    .with_context(|| format!("rbw {subcommand_name}"));

    if let Some(operation) = audit_operation {
        let current_audit_config =
            rbw::config::Config::load().ok().map(|config| config.audit);
        let audit_config = if operation.starts_with("config.") {
            audit_config_after_change(
                prior_audit_config.as_ref(),
                current_audit_config.as_ref(),
            )
        } else {
            current_audit_config.as_ref()
        };
        if let Some(config) = audit_config {
            let event = build_cli_audit_event(
                &operation,
                if res.is_ok() { "success" } else { "failure" },
            );
            rbw::audit::record_best_effort(config, &event);
        } else {
            log::warn!("audit event could not read rbw configuration");
        }
    }

    if let Err(e) = res {
        if !e.is::<commands::ChildExit>()
            && !e.is::<commands::NoEntriesFound>()
        {
            let c = std::io::stderr().is_terminal()
                && std::env::var_os("NO_COLOR").is_none();
            let msg = format!("{e:#}");
            eprintln!("{}", commands::style_error(&msg, c));
        }
        std::process::exit(commands::exit_status(&e));
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use clap::Parser as _;

    // Runs clap's internal consistency checks (positional ordering,
    // conflicting shorts, ...) over the whole CLI definition, which
    // otherwise only trip debug assertions at runtime.
    #[test]
    fn test_cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn audit_policy_keeps_disable_event_and_records_enable_event() {
        use rbw::config::AuditConfig;
        let on = AuditConfig {
            enabled: true,
            retention_days: 15,
        };
        let off = AuditConfig {
            enabled: false,
            retention_days: 15,
        };
        let longer = AuditConfig {
            enabled: true,
            retention_days: 30,
        };

        assert_eq!(
            audit_config_after_change(Some(&on), Some(&off)),
            Some(&on)
        );
        assert_eq!(
            audit_config_after_change(Some(&off), Some(&on)),
            Some(&on)
        );
        assert_eq!(
            audit_config_after_change(Some(&on), Some(&longer)),
            Some(&longer)
        );
        assert!(audit_config_after_change(Some(&off), Some(&off)).is_none());
        assert!(audit_config_after_change(None, Some(&off)).is_none());
    }

    #[test]
    fn audit_classifies_operations_without_recording_arguments() {
        let cli =
            Cli::try_parse_from(["rbw", "get", "private-item-name"]).unwrap();
        assert_eq!(cli.command.audit_operation().as_deref(), Some("get"));

        let cli = Cli::try_parse_from(["rbw", "generate"]).unwrap();
        assert_eq!(cli.command.audit_operation(), None);

        let cli =
            Cli::try_parse_from(["rbw", "--redact", "code", "item"]).unwrap();
        assert_eq!(cli.command.audit_operation().as_deref(), Some("code"));
    }

    #[test]
    fn policy_only_mcp_requires_all_mtls_inputs() {
        assert!(Cli::try_parse_from(["rbw", "mcp", "--policy-only"]).is_err());
        assert!(Cli::try_parse_from([
            "rbw",
            "mcp",
            "--remote-api-url",
            "https://localhost:24871",
        ])
        .is_err());
        assert!(Cli::try_parse_from(["rbw", "mcp"]).is_ok());
    }

    #[test]
    fn unlock_grant_cli_requires_an_explicit_account() {
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "unlock-grant",
            "client-1"
        ])
        .is_err());
        for action in ["unlock-grant", "unlock-revoke"] {
            assert!(Cli::try_parse_from([
                "rbw",
                "api",
                action,
                "client-1",
                "--account",
                "personal"
            ])
            .is_ok());
        }
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "unlock-revoke",
            "client-1"
        ])
        .is_ok());
    }

    #[test]
    fn status_grant_cli_accepts_multiple_accounts_or_all_configured() {
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "status-grant",
            "client-1",
            "--account",
            "personal",
            "--account",
            "work",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "status-grant",
            "client-1",
            "--all-configured",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "status-grant",
            "client-1",
            "--account",
            "personal",
            "--all-configured",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "rbw",
            "api",
            "status-revoke",
            "client-1",
            "--account",
            "personal",
        ])
        .is_ok());
    }

    #[test]
    fn test_fzf_flag_is_found_on_find_commands_only() {
        let flag = |args: &[&str]| {
            fzf_flag(&Cli::command().try_get_matches_from(args).unwrap())
        };
        assert_eq!(flag(&["rbw", "get", "--fzf", "x"]), Some(true));
        assert_eq!(flag(&["rbw", "get", "x"]), Some(false));
        assert_eq!(
            flag(&["rbw", "attachment", "get", "--fzf", "x"]),
            Some(true)
        );
        assert_eq!(flag(&["rbw", "list"]), None);
    }

    #[test]
    fn test_root_help_groups_commands() {
        let command = Cli::command();
        let grouped_names = HELP_GROUPS
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect::<std::collections::HashSet<_>>();
        let command_names = command
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
            .map(clap::Command::get_name)
            .filter(|name| *name != "help")
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(grouped_names, command_names);

        let help = configure_cli_command(command)
            .render_long_help()
            .to_string();

        assert!(help.contains("Account and server:"));
        assert!(help.contains("Import and export:"));
        assert!(help.contains("Organizations:"));
        assert!(!help.contains("\nCommands:"));
        assert!(help.contains("  export"));
        assert!(help.contains("  export-info"));
    }

    #[test]
    fn test_agent_stop_accepts_force_kill() {
        let Opt::Agent {
            agent: AgentCmd::Stop { kill },
        } = parse(&["rbw", "agent", "stop", "--kill"]).command
        else {
            panic!("expected rbw agent stop --kill");
        };
        assert!(kill);

        let Opt::StopAgent { kill } =
            parse(&["rbw", "stop-agent", "--kill"]).command
        else {
            panic!("expected rbw stop-agent --kill");
        };
        assert!(kill);
    }

    #[test]
    fn test_agent_restart_options() {
        for (arguments, want_kill, want_unlock) in [
            (&["rbw", "agent", "restart"][..], false, false),
            (&["rbw", "agent", "restart", "--unlock"][..], false, true),
            (
                &["rbw", "agent", "restart", "--kill", "--unlock"][..],
                true,
                true,
            ),
        ] {
            let Opt::Agent {
                agent: AgentCmd::Restart { kill, unlock, .. },
            } = parse(arguments).command
            else {
                panic!("expected rbw agent restart");
            };
            assert_eq!((kill, unlock), (want_kill, want_unlock));
        }
        let Opt::Agent {
            agent:
                AgentCmd::Restart {
                    lock, if_outdated, ..
                },
        } = parse(&["rbw", "agent", "restart", "--if-outdated"]).command
        else {
            panic!("expected rbw agent restart --if-outdated");
        };
        assert!(if_outdated && !lock);
        let Opt::Agent {
            agent: AgentCmd::Restart { lock, .. },
        } = parse(&["rbw", "agent", "restart", "--lock"]).command
        else {
            panic!("expected rbw agent restart --lock");
        };
        assert!(lock);
    }

    #[test]
    fn test_config_show_and_get_options() {
        let Opt::Config {
            config: Config::Show { format },
        } = parse(&["rbw", "config", "show"]).command
        else {
            panic!("expected config show");
        };
        assert_eq!(format.mode(), commands::OutputMode::Default);

        let Opt::Config {
            config: Config::Show { format },
        } = parse(&["rbw", "config", "show", "--json"]).command
        else {
            panic!("expected config show --json");
        };
        assert_eq!(format.mode(), commands::OutputMode::Json);

        for key in commands::CONFIG_KEYS {
            parse(&["rbw", "config", "get", key]);
        }
        assert!(
            Cli::try_parse_from(["rbw", "config", "get", "unknown"]).is_err()
        );
    }

    // The generator flags follow Bitwarden's options and still accept the
    // original shortcuts.
    #[test]
    fn test_gen_flags_map_onto_the_generator() {
        let flags = |args: &[&str]| -> rbw::pwgen::GenFlags {
            let Opt::Generate { pwgen, .. } = parse(args).command else {
                panic!("expected gen");
            };
            (&pwgen).into()
        };
        let f = flags(&[
            "rbw",
            "gen",
            "-l",
            "16",
            "--no-special",
            "--uppercase",
            "--min-numbers",
            "2",
            "--avoid-ambiguous",
        ]);
        assert_eq!(f.length, Some(16));
        assert_eq!(f.special, Some(false));
        assert_eq!(f.uppercase, Some(true));
        assert_eq!(f.lowercase, None);
        assert_eq!(f.min_numbers, Some(2));
        assert!(f.avoid_ambiguous && f.requested());

        let f = flags(&[
            "rbw",
            "gen",
            "--diceware",
            "--words",
            "5",
            "--separator",
            "-",
            "--capitalize",
            "--include-number",
        ]);
        assert!(f.diceware && f.capitalize && f.include_number);
        assert_eq!(f.words, Some(5));
        assert_eq!(f.separator.as_deref(), Some("-"));

        // The original flags are unchanged, and no flags means none set.
        assert!(flags(&["rbw", "gen", "--no-symbols"]).no_symbols);
        assert!(!flags(&["rbw", "gen"]).requested());
        assert!(Cli::try_parse_from([
            "rbw",
            "gen",
            "--no-symbols",
            "--diceware"
        ])
        .is_err());
    }

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).unwrap()
    }

    // Every find-based subcommand accepts `-e`/`--exact`, including the
    // attachment subcommands that used to hand-roll their find args.
    #[test]
    fn test_find_based_subcommands_accept_exact() {
        for args in [
            &["rbw", "get", "-e", "name"][..],
            &["rbw", "show", "--exact", "name"][..],
            &["rbw", "code", "-e", "name"][..],
            &["rbw", "history", "-e", "name"][..],
            &["rbw", "attachment", "list", "-e", "name"][..],
            &["rbw", "attachment", "get", "-e", "name"][..],
            &["rbw", "attachment", "create", "-e", "name", "file.txt"][..],
            &["rbw", "attachment", "rm", "-e", "name"][..],
        ] {
            parse(args);
        }
    }

    // `rbw get` accepts `--no-alias`, defaulting to `false` (alias
    // resolution enabled) when omitted.
    #[test]
    fn test_get_accepts_no_alias() {
        let Opt::Get { no_alias, .. } =
            parse(&["rbw", "get", "name"]).command
        else {
            panic!("expected Opt::Get");
        };
        assert!(!no_alias);

        let Opt::Get { no_alias, .. } =
            parse(&["rbw", "get", "--no-alias", "name"]).command
        else {
            panic!("expected Opt::Get");
        };
        assert!(no_alias);
    }

    #[test]
    fn test_find_args_accept_collection_and_org() {
        for args in [
            &[
                "rbw",
                "get",
                "--collection",
                "Infra",
                "--org",
                "acme",
                "name",
            ][..],
            &["rbw", "show", "--collection", "Infra", "name"][..],
            &["rbw", "code", "--org", "acme", "name"][..],
            &["rbw", "edit", "--collection", "Infra", "name"][..],
            &["rbw", "set", "--collection", "Infra", "name"][..],
            &["rbw", "rm", "--collection", "Infra", "name"][..],
            &["rbw", "archive", "--collection", "Infra", "name"][..],
            &["rbw", "unarchive", "--collection", "Infra", "name"][..],
            &["rbw", "restore", "--collection", "Infra", "name"][..],
            &["rbw", "history", "--collection", "Infra", "name"][..],
            &["rbw", "attachment", "list", "--collection", "Infra", "name"][..],
            &["rbw", "attachment", "get", "--collection", "Infra", "name"][..],
            &["rbw", "attachment", "rm", "--collection", "Infra", "name"][..],
            &["rbw", "list", "--collection", "Infra", "--org", "acme"][..],
            &["rbw", "list", "--collection", "Infra", "term"][..],
            &[
                "rbw",
                "search",
                "--collection",
                "Infra",
                "--org",
                "acme",
                "term",
            ][..],
        ] {
            parse(args);
        }

        let cli =
            parse(&["rbw", "list", "--collection", "Infra", "--org", "acme"]);
        let Opt::List {
            collection, org, ..
        } = cli.command
        else {
            panic!("expected Opt::List");
        };
        assert_eq!(collection.as_deref(), Some("Infra"));
        assert_eq!(org.as_deref(), Some("acme"));

        let cli = parse(&[
            "rbw",
            "search",
            "--collection",
            "Infra",
            "--org",
            "acme",
            "term",
        ]);
        let Opt::Search {
            collection, org, ..
        } = cli.command
        else {
            panic!("expected Opt::Search");
        };
        assert_eq!(collection.as_deref(), Some("Infra"));
        assert_eq!(org.as_deref(), Some("acme"));

        // `--url` makes the term optional; without it, it stays required.
        let cli = parse(&["rbw", "search", "--url", "https://example.org/a"]);
        let Opt::Search { term, url, .. } = cli.command else {
            panic!("expected Opt::Search");
        };
        assert_eq!(
            (term, url.as_deref()),
            (None, Some("https://example.org/a"))
        );
        let cli = parse(&[
            "rbw",
            "search",
            "--url",
            "https://example.org",
            "two words",
        ]);
        let Opt::Search { term, .. } = cli.command else {
            panic!("expected Opt::Search");
        };
        assert_eq!(term.as_deref(), Some("two words"));
        assert!(
            <Cli as clap::Parser>::try_parse_from(["rbw", "search"]).is_err()
        );
        assert!(<Cli as clap::Parser>::try_parse_from([
            "rbw",
            "search",
            "--url",
            "https://example.org",
            "--insecure",
            "x",
        ])
        .is_err());

        let cli = parse(&[
            "rbw",
            "get",
            "--collection",
            "Infra",
            "--org",
            "acme",
            "name",
        ]);
        let Opt::Get { find_args, .. } = cli.command else {
            panic!("expected Opt::Get");
        };
        assert_eq!(find_args.collection.as_deref(), Some("Infra"));
        assert_eq!(find_args.org.as_deref(), Some("acme"));
    }

    #[test]
    fn test_export_and_import_accept_collection_and_org() {
        let cli = parse(&[
            "rbw",
            "export",
            "--collection",
            "Infra",
            "--org",
            "acme",
        ]);
        let Opt::Export {
            collection, org, ..
        } = cli.command
        else {
            panic!("expected Opt::Export");
        };
        assert_eq!(collection.as_deref(), Some("Infra"));
        assert_eq!(org.as_deref(), Some("acme"));

        let cli = parse(&["rbw", "export"]);
        let Opt::Export {
            collection,
            org,
            skip_trash,
            skip_archived,
            ..
        } = cli.command
        else {
            panic!("expected Opt::Export");
        };
        assert_eq!(collection, None);
        assert_eq!(org, None);
        assert!(!skip_trash);
        assert!(!skip_archived);

        let cli =
            parse(&["rbw", "export", "--skip-trash", "--skip-archived"]);
        let Opt::Export {
            skip_trash,
            skip_archived,
            ..
        } = cli.command
        else {
            panic!("expected Opt::Export");
        };
        assert!(skip_trash);
        assert!(skip_archived);

        let cli = parse(&[
            "rbw",
            "import",
            "--collection",
            "Infra",
            "--org",
            "acme",
        ]);
        let Opt::Import {
            collection, org, ..
        } = cli.command
        else {
            panic!("expected Opt::Import");
        };
        assert_eq!(collection.as_deref(), Some("Infra"));
        assert_eq!(org.as_deref(), Some("acme"));

        // --org without --collection parses fine too (it's a no-op without
        // --collection, not an error -- same as --dest-org on `mirror`).
        parse(&["rbw", "import", "--org", "acme"]);
    }

    #[test]
    fn test_attachment_create_splits_needles_and_file() {
        let cli = parse(&["rbw", "attachment", "create", "entry", "f.txt"]);
        let Opt::Attachment {
            attachment: Attachment::Create { needles, file, .. },
        } = cli.command
        else {
            panic!("parsed as the wrong subcommand");
        };
        assert_eq!(needles.len(), 1);
        assert_eq!(file, std::path::PathBuf::from("f.txt"));
    }

    #[test]
    fn test_output_flags_on_show_and_history() {
        for args in [
            &["rbw", "show", "-o", "json", "name"][..],
            &["rbw", "show", "--all", "name"][..],
            &["rbw", "history", "-j", "name"][..],
            &["rbw", "history", "--yaml", "name"][..],
            &["rbw", "search", "--insecure", "term"][..],
            &["rbw", "code", "--all", "name"][..],
        ] {
            parse(args);
        }
    }

    #[test]
    fn test_collection_group_parses() {
        for args in [
            &["rbw", "collection", "list"][..],
            &["rbw", "collection", "ls", "-o", "json"][..],
            &["rbw", "collection", "create", "name"][..],
            &["rbw", "collection", "add", "name", "--org-id", "org"][..],
            &["rbw", "collection", "delete", "name", "-y"][..],
            &["rbw", "collection", "rm", "name"][..],
            &["rbw", "collection", "remove", "name"][..],
            &["rbw", "collection", "del", "name"][..],
            &["rbw", "collection", "purge", "name"][..],
            &[
                "rbw",
                "collection",
                "purge",
                "name",
                "--org-id",
                "org",
                "-y",
            ][..],
            &["rbw", "collection", "rename", "old", "new"][..],
            &[
                "rbw",
                "collection",
                "rename",
                "old",
                "new",
                "--org-id",
                "org",
            ][..],
            &[
                "rbw",
                "collection",
                "rename",
                "old",
                "new",
                "--organizationid",
                "org",
            ][..],
            &[
                "rbw",
                "collection",
                "assign",
                "entry",
                "--collection",
                "coll",
            ][..],
            &[
                "rbw",
                "collection",
                "assign",
                "-e",
                "entry",
                "--collection",
                "c1",
                "--collection",
                "c2",
            ][..],
            &[
                "rbw",
                "collection",
                "assign",
                "--bulk",
                "entry1",
                "entry2",
                "--collection",
                "c1",
                "-y",
            ][..],
            &["rbw", "collection", "assign", "entry", "--personal"][..],
            &[
                "rbw",
                "collection",
                "assign",
                "--bulk",
                "entry1",
                "entry2",
                "--personal",
                "-y",
            ][..],
            &["rbw", "collection", "unassign", "entry"][..],
            &[
                "rbw",
                "collection",
                "unassign",
                "entry",
                "--collection",
                "c1",
            ][..],
            &[
                "rbw",
                "collection",
                "unassign",
                "--bulk",
                "entry1",
                "entry2",
                "-y",
            ][..],
            &["rbw", "collection", "grant", "coll", "user@example.com"][..],
            &[
                "rbw",
                "collection",
                "grant",
                "coll",
                "user@example.com",
                "--read-only",
                "--hide-passwords",
            ][..],
            &["rbw", "collection", "propagate-permissions", "--apply"][..],
        ] {
            parse(args);
        }
    }

    #[test]
    fn test_collection_assign_personal_conflicts_with_collection() {
        let result = Cli::try_parse_from([
            "rbw",
            "collection",
            "assign",
            "entry",
            "--personal",
            "--collection",
            "c1",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn test_org_group_parses() {
        for args in [
            &["rbw", "org", "list"][..],
            &["rbw", "org", "ls", "-o", "json"][..],
            &["rbw", "org", "list", "--yaml"][..],
            &["rbw", "org", "rename", "new-name"][..],
            &["rbw", "org", "rename", "new-name", "--org-id", "some-org"][..],
        ] {
            parse(args);
        }
    }

    #[test]
    fn test_mirror_requires_from_and_to() {
        assert!(Cli::try_parse_from(["rbw", "mirror"]).is_err());
        assert!(
            Cli::try_parse_from(["rbw", "mirror", "--from", "a"]).is_err()
        );
        parse(&["rbw", "mirror", "--from", "a", "--to", "b"]);
        parse(&["rbw", "mirror", "--config", "mirrors.yaml"]);
    }

    #[test]
    fn unlock_ui_selection_is_explicit_and_rejects_conflicts() {
        let cli = parse(&["rbw", "unlock", "--ui", "gtk"]);
        assert!(matches!(
            cli.command,
            Opt::Unlock {
                ui: Some(rbw::config::UnlockUi::Gtk),
                ..
            }
        ));
        let cli = parse(&["rbw", "unlock", "--ui", "terminal", "--no-echo"]);
        assert!(matches!(cli.command, Opt::Unlock { no_echo: true, .. }));
        let cli = parse(&["rbw", "unlock"]);
        assert!(matches!(cli.command, Opt::Unlock { no_echo: false, .. }));
        let cli = parse(&["rbw", "list"]);
        assert!(
            matches!(&cli.command, Opt::List { fields, .. } if fields.is_empty())
        );
        let cli = parse(&["rbw", "list", "--fields", "name,account"]);
        assert!(
            matches!(&cli.command, Opt::List { fields, .. } if fields == &["name", "account"])
        );
        let cli = parse(&["rbw", "unlock", "--no-fingerprint"]);
        assert!(matches!(
            cli.command,
            Opt::Unlock {
                no_fingerprint: true,
                ..
            }
        ));
        for arguments in [
            vec!["rbw", "unlock", "--no-fingerprint", "--stdin"],
            vec!["rbw", "unlock", "--no-fingerprint", "--pinentry"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err());
        }
        for arguments in [
            vec!["rbw", "unlock", "--ui", "gtk", "--pinentry"],
            vec!["rbw", "unlock", "--ui", "terminal", "--stdin"],
            vec!["rbw", "unlock", "--ui", "unknown"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn unlock_credentials_only_takes_no_other_unlock_options() {
        let cli = parse(&["rbw", "unlock", "--credentials-only"]);
        assert!(matches!(
            cli.command,
            Opt::Unlock {
                credentials_only: true,
                ..
            }
        ));
        for option in ["--pinentry", "--stdin", "--all", "--no-echo"] {
            assert!(Cli::try_parse_from([
                "rbw",
                "unlock",
                "--credentials-only",
                option
            ])
            .is_err());
        }
    }

    #[test]
    fn unlock_pinentry_is_an_explicit_override() {
        let cli = parse(&["rbw", "unlock", "--pinentry"]);
        assert!(matches!(cli.command, Opt::Unlock { pinentry: true, .. }));
        assert!(Cli::try_parse_from([
            "rbw",
            "unlock",
            "--pinentry",
            "--stdin"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "rbw",
            "unlock",
            "--pinentry",
            "--all"
        ])
        .is_err());
    }

    #[test]
    fn test_mirror_parses_every_flag() {
        let cli = parse(&[
            "rbw",
            "mirror",
            "--from",
            "ai",
            "--to",
            "bw",
            "--collection",
            "some-collection",
            "--org-id",
            "some-org",
            "--dest-collection",
            "some-dest-collection",
            "--dest-org",
            "some-dest-org",
            "--attachments",
            "--overwrite",
            "--purge-dest",
            "--prune",
            "-y",
            "--stdin",
            "--dry-run",
        ]);
        let Opt::Mirror {
            config,
            from,
            to,
            collection,
            org_id,
            dest_collection,
            dest_org,
            attachments,
            overwrite,
            purge_dest,
            prune,
            personal_only,
            yes,
            stdin,
            dry_run,
        } = cli.command
        else {
            panic!("expected Opt::Mirror");
        };
        assert!(config.is_none());
        assert_eq!(from.as_deref(), Some("ai"));
        assert_eq!(to.as_deref(), Some("bw"));
        assert_eq!(collection.as_deref(), Some("some-collection"));
        assert_eq!(org_id.as_deref(), Some("some-org"));
        assert_eq!(dest_collection.as_deref(), Some("some-dest-collection"));
        assert_eq!(dest_org.as_deref(), Some("some-dest-org"));
        assert!(attachments);
        assert!(overwrite);
        assert!(purge_dest);
        assert!(prune);
        assert!(!personal_only);
        assert!(yes);
        assert!(stdin);
        assert!(dry_run);
    }

    #[test]
    fn test_add_accepts_collections_and_org() {
        let cli = parse(&[
            "rbw",
            "add",
            "entry",
            "--collection",
            "c1",
            "--collection",
            "c2",
            "--org",
            "acme",
        ]);
        let Opt::Add {
            collection, org, ..
        } = cli.command
        else {
            panic!("parsed as the wrong subcommand");
        };
        assert_eq!(collection, vec!["c1".to_string(), "c2".to_string()]);
        assert_eq!(org.as_deref(), Some("acme"));
        // --org only narrows --collection, and a file has no collections.
        assert!(Cli::try_parse_from(["rbw", "add", "e", "--org", "acme"])
            .is_err());
        assert!(Cli::try_parse_from([
            "rbw",
            "add",
            "e",
            "--collection",
            "c1",
            "--from-file",
            "x.json"
        ])
        .is_err());
    }

    #[test]
    fn test_generate_accepts_collections_only_with_a_name() {
        let cli = parse(&["rbw", "gen", "entry", "--collection", "c1"]);
        let Opt::Generate { collection, .. } = cli.command else {
            panic!("parsed as the wrong subcommand");
        };
        assert_eq!(collection, vec!["c1".to_string()]);
        // Without a name nothing is saved, so there is nowhere to put it.
        assert!(Cli::try_parse_from(["rbw", "gen", "--collection", "c1"])
            .is_err());
    }

    #[test]
    fn test_move_to_collection_parses_and_excludes_account_options() {
        let cli = parse(&[
            "rbw",
            "mv",
            "entry",
            "--to-collection",
            "c1",
            "--to-collection",
            "c2",
        ]);
        let Opt::Move {
            to, to_collections, ..
        } = cli.command
        else {
            panic!("parsed as the wrong subcommand");
        };
        assert_eq!(to, None);
        assert_eq!(to_collections, vec!["c1".to_string(), "c2".to_string()]);
        for extra in [
            &["--to", "other"][..],
            &["--keep"][..],
            &["--no-attachments"][..],
            &["--collection", "c3"][..],
        ] {
            let mut args =
                vec!["rbw", "move", "entry", "--to-collection", "c1"];
            args.extend(extra);
            assert!(Cli::try_parse_from(args).is_err(), "{extra:?}");
        }
        assert!(Cli::try_parse_from(["rbw", "move", "entry"]).is_err());
    }

    #[test]
    fn test_collection_assign_splits_entry_and_collections() {
        let cli = parse(&[
            "rbw",
            "collection",
            "assign",
            "entry",
            "--collection",
            "c1",
            "--collection",
            "c2",
        ]);
        let Opt::Collection {
            collection:
                Collection::Assign {
                    needles,
                    collections,
                    ..
                },
        } = cli.command
        else {
            panic!("parsed as the wrong subcommand");
        };
        assert_eq!(needles.len(), 1);
        assert_eq!(needles[0].to_string(), "entry");
        assert_eq!(collections, vec!["c1".to_string(), "c2".to_string()]);
    }

    #[test]
    fn test_destructive_commands_accept_yes() {
        for args in [
            &["rbw", "remove", "-y", "name"][..],
            &["rbw", "rm", "--yes", "name"][..],
            &["rbw", "remove", "--force", "-y", "name"][..],
            &["rbw", "attachment", "rm", "-y", "name"][..],
            &["rbw", "purge", "-y"][..],
            &["rbw", "collection", "delete", "name", "--yes"][..],
            &["rbw", "collection", "purge", "name", "-y"][..],
        ] {
            parse(args);
        }
    }

    #[test]
    fn test_lock_parses_with_and_without_all() {
        for args in [
            &["rbw", "lock"][..],
            &["rbw", "lock", "--all"][..],
            &["rbw", "-a", "work", "lock"][..],
            &["rbw", "-a", "work", "lock", "--all"][..],
        ] {
            parse(args);
        }
    }

    #[test]
    fn test_resolve_output_mode_layers_flags() {
        assert_eq!(
            resolve_output_mode(None, false, false).unwrap(),
            commands::OutputMode::Default
        );
        assert_eq!(
            resolve_output_mode(None, true, false).unwrap(),
            commands::OutputMode::Json
        );
        assert_eq!(
            resolve_output_mode(None, false, true).unwrap(),
            commands::OutputMode::Yaml
        );
        assert_eq!(
            resolve_output_mode(Some(OutputArg::Name), false, false).unwrap(),
            commands::OutputMode::Name
        );
        assert!(
            resolve_output_mode(Some(OutputArg::Name), true, false).is_err()
        );
        assert!(resolve_output_mode(None, true, true).is_err());
    }

    #[test]
    fn test_set_secret_source_flags_are_mutually_exclusive() {
        parse(&["rbw", "set", "e", "--password-file", "f"]);
        parse(&["rbw", "set", "e", "--password-env", "V"]);
        parse(&["rbw", "set", "e", "--notes-file", "f"]);
        parse(&["rbw", "set", "e", "--password-stdin", "-y"]);
        parse(&[
            "rbw",
            "set",
            "e",
            "-g",
            "-l",
            "32",
            "--output-file",
            "-",
            "-y",
        ]);
        for args in [
            &["rbw", "set", "e", "--password", "x", "--password-env", "V"][..],
            &["rbw", "set", "e", "--password-file", "f", "-g"][..],
            &["rbw", "set", "e", "--totp", "x", "--totp-file", "f"][..],
            &["rbw", "set", "e", "--notes", "x", "--notes-file", "f"][..],
            // stdin can't also answer the confirmation prompt
            &["rbw", "set", "e", "--password-stdin"][..],
            // never write a password that might not have been saved
            &["rbw", "set", "e", "-g", "--output-file", "f"][..],
            &["rbw", "set", "e", "--output-file", "f", "-y"][..],
            // one generated password must not land on several entries
            &["rbw", "set", "e", "f", "-g", "--bulk", "-y"][..],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_list_older_than_and_set_if_revision() {
        let Opt::List { older_than, .. } =
            parse(&["rbw", "list", "--older-than", "90d"]).command
        else {
            panic!("expected Opt::List");
        };
        assert_eq!(
            older_than,
            Some(std::time::Duration::from_hours(90 * 24))
        );
        parse(&[
            "rbw",
            "list",
            "--older-than",
            "1year",
            "--fields",
            "name,modified",
        ]);
        parse(&[
            "rbw",
            "set",
            "e",
            "-g",
            "--if-revision",
            "2026-01-01T00:00:00Z",
        ]);
        for args in [
            &["rbw", "list", "--older-than", "soon"][..],
            &["rbw", "list", "term", "--older-than", "1d"][..],
            &["rbw", "list", "--older-than", "1d", "--from-file", "f"][..],
            &["rbw", "set", "e", "--if-revision", "x", "--bulk"][..],
            &["rbw", "set", "e", "--if-revision", "x", "--from-file", "f"][..],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_history_restore_args() {
        for (args, want) in [
            (&["rbw", "history", "e"][..], None),
            (&["rbw", "history", "--restore", "e"][..], Some(1)),
            (&["rbw", "history", "e", "--restore=2", "-y"][..], Some(2)),
        ] {
            let Opt::History {
                restore, find_args, ..
            } = parse(args).command
            else {
                panic!("expected Opt::History");
            };
            assert_eq!(restore, want, "{args:?}");
            assert_eq!(find_args.needles.len(), 1, "{args:?}");
        }
        for args in [
            &["rbw", "history", "e", "-y"][..],
            &["rbw", "history", "e", "--restore=0"][..],
            &["rbw", "history", "e", "--restore", "--from-file", "f"][..],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_strip_one_newline() {
        assert_eq!(strip_one_newline("pw\n"), "pw");
        assert_eq!(strip_one_newline("pw\r\n"), "pw");
        assert_eq!(strip_one_newline("pw\n\n"), "pw\n");
        assert_eq!(strip_one_newline(" pw "), " pw ");
    }

    #[test]
    fn test_read_secret_source() {
        let dir = std::env::temp_dir()
            .join(format!("rbw-test-secret-source-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pw");
        std::fs::write(&file, "s3cr=t\n").unwrap();
        assert_eq!(
            read_secret_source("password", None, false, Some(&file), None)
                .unwrap()
                .as_deref(),
            Some("s3cr=t")
        );
        std::fs::write(&file, "\n").unwrap();
        assert!(read_secret_source(
            "password",
            None,
            false,
            Some(&file),
            None
        )
        .is_err());
        assert_eq!(
            read_secret_source(
                "password",
                Some("x".into()),
                false,
                None,
                None
            )
            .unwrap()
            .as_deref(),
            Some("x")
        );
        assert!(read_secret_source(
            "password",
            None,
            false,
            None,
            Some("RBW_TEST_SURELY_UNSET_VAR")
        )
        .is_err());

        let fields = read_field_sources(
            &["a=b=c".to_string()],
            &[format!("f={}", dir.join("missing").display())],
            &[],
            false,
        );
        assert!(fields.is_err());
        std::fs::write(&file, "from-file\n").unwrap();
        let fields = read_field_sources(
            &["a=b=c".to_string()],
            &[format!("f={}", file.display())],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            fields,
            vec![
                ("a".to_string(), "b=c".to_string()),
                ("f".to_string(), "from-file".to_string()),
            ]
        );
        // A bare NAME reads stdin; these are rejected before touching it.
        assert!(read_field_sources(
            &["a".to_string(), "b".to_string()],
            &[],
            &[],
            false
        )
        .is_err());
        assert!(
            read_field_sources(&["a".to_string()], &[], &[], true).is_err()
        );
        assert!(
            read_field_sources(&["=v".to_string()], &[], &[], false).is_err()
        );
        assert!(read_field_sources(
            &["a=1".to_string(), "a=2".to_string()],
            &[],
            &[],
            false
        )
        .is_err());

        let out = dir.join("out");
        write_secret_output(&out, "generated").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "generated\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_send_subcommands_parse() {
        let Opt::Send {
            send: SendCmd::List { raw, .. },
        } = parse(&["rbw", "send", "list", "--json"]).command
        else {
            panic!("expected SendCmd::List");
        };
        assert!(raw);

        let Opt::Send {
            send: SendCmd::List { .. },
        } = parse(&["rbw", "send", "ls"]).command
        else {
            panic!("expected SendCmd::List via alias");
        };

        let Opt::Send {
            send: SendCmd::View { send, text, .. },
        } = parse(&["rbw", "send", "view", "my-send", "--text"]).command
        else {
            panic!("expected SendCmd::View");
        };
        assert_eq!(send, "my-send");
        assert!(text);

        let Opt::Send {
            send: SendCmd::View { send, .. },
        } = parse(&["rbw", "send", "get", "my-send"]).command
        else {
            panic!("expected SendCmd::View via get");
        };
        assert_eq!(send, "my-send");

        let Opt::Send {
            send: SendCmd::View { send, .. },
        } = parse(&["rbw", "send", "show", "my-send"]).command
        else {
            panic!("expected SendCmd::View via show");
        };
        assert_eq!(send, "my-send");

        let Opt::Send {
            send:
                SendCmd::Create {
                    name,
                    text,
                    file,
                    password,
                    hidden,
                    days,
                    copy,
                    ..
                },
        } = parse(&[
            "rbw",
            "send",
            "create",
            "foo",
            "-t",
            "secret text",
            "-p",
            "mypass",
            "--hidden",
            "--days",
            "5",
            "--copy",
        ])
        .command
        else {
            panic!("expected SendCmd::Create");
        };
        assert_eq!(name.as_deref(), Some("foo"));
        assert_eq!(text.as_deref(), Some("secret text"));
        assert!(file.is_none());
        assert_eq!(password.as_deref(), Some("mypass"));
        assert!(hidden);
        assert_eq!(days, 5);
        assert!(copy);

        let Opt::Send {
            send:
                SendCmd::Edit {
                    send,
                    name,
                    clear_expiration,
                    clear_max_access,
                    remove_password,
                    ..
                },
        } = parse(&[
            "rbw",
            "send",
            "edit",
            "my-send",
            "--name",
            "new-name",
            "--clear-expiration",
            "--clear-max-access",
            "--remove-password",
        ])
        .command
        else {
            panic!("expected SendCmd::Edit");
        };
        assert_eq!(send, "my-send");
        assert_eq!(name.as_deref(), Some("new-name"));
        assert!(clear_expiration);
        assert!(clear_max_access);
        assert!(remove_password);

        let Opt::Send {
            send: SendCmd::Remove { send, yes },
        } = parse(&["rbw", "send", "remove", "my-send", "-y"]).command
        else {
            panic!("expected SendCmd::Remove");
        };
        assert_eq!(send, "my-send");
        assert!(yes);

        let Opt::Send {
            send: SendCmd::Remove { send, yes },
        } = parse(&["rbw", "send", "rm", "my-send"]).command
        else {
            panic!("expected SendCmd::Remove via rm");
        };
        assert_eq!(send, "my-send");
        assert!(!yes);

        let Opt::Send {
            send: SendCmd::Remove { send, .. },
        } = parse(&["rbw", "send", "delete", "my-send"]).command
        else {
            panic!("expected SendCmd::Remove via delete");
        };
        assert_eq!(send, "my-send");

        let Opt::Send {
            send: SendCmd::Link { send, copy },
        } = parse(&["rbw", "send", "link", "my-send", "--copy"]).command
        else {
            panic!("expected SendCmd::Link");
        };
        assert_eq!(send, "my-send");
        assert!(copy);

        let Opt::Send {
            send: SendCmd::Link { send, copy },
        } = parse(&["rbw", "send", "url", "my-send"]).command
        else {
            panic!("expected SendCmd::Link via url");
        };
        assert_eq!(send, "my-send");
        assert!(!copy);
    }
}
