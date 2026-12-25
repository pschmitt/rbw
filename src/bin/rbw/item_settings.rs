//! Settings of rbw for one item, kept as custom fields on it: they sync with
//! the item and can be set wherever a field can (the browser extension's
//! editor, Bitwarden's web vault, `rbw edit`).
//!
//! A field's name is `dev.pschmitt.rbw.<area>.<setting>`, the setting in
//! camelCase like rbw's configuration keys; it is on when its value is
//! `true` (a boolean field, or text). Other names under the prefix are left
//! alone, so a newer rbw's settings survive an older one.
//!
//! Each field rbw honours can be switched off in the config (`features.*`,
//! see [`features`]).

/// A passkey of this item is used (or one made in it) without asking for
/// the master password, also when the site requires user verification:
/// `browser.passkeyAssumeVerified` and `passkeyRemoteSkipPassword` for this
/// item alone.
pub const PASSKEY_SKIP_PASSWORD: &str =
    "dev.pschmitt.rbw.passkey.skipPassword";

/// Whether the ssh agent offers this SSH key: `true` always, `false` never;
/// once any key says `true`, only those are offered.
pub const SSH_AGENT_PRESENT: &str = rbw::config::SSH_AGENT_PRESENT_FIELD;

/// A setting rbw knows, for the shorthand (`rbw edit --setting`, the TUI's
/// settings popup, `rbw show`).
pub struct Setting {
    /// The short name: the field's name without the prefix.
    pub key: &'static str,
    /// The custom field it is kept in.
    pub field: &'static str,
    /// What it does, for the UIs.
    pub label: &'static str,
    /// `false` means something else than no field (the field is written
    /// as `false`, and `default` removes it); else off removes it.
    pub tri_state: bool,
}

/// Every setting rbw knows. A new one goes here, with its switch in
/// [`honoured`] and its values in [`SETTING_VALUES`].
pub const SETTINGS: &[Setting] = &[
    Setting {
        key: "passkey.skipPassword",
        field: PASSKEY_SKIP_PASSWORD,
        label: "No master password for passkeys",
        tri_state: false,
    },
    Setting {
        key: "sshAgent.present",
        field: SSH_AGENT_PRESENT,
        label: "Offered by rbw's SSH agent",
        tri_state: true,
    },
];

/// What `rbw edit --setting` takes, for shell completion.
pub const SETTING_VALUES: &[&str] = &[
    "passkey.skipPassword=on",
    "passkey.skipPassword=off",
    "sshAgent.present=on",
    "sshAgent.present=off",
    "sshAgent.present=default",
];

/// What `rbw edit --ref` takes, for shell completion: the fields a
/// reference may stand in for.
pub const REF_VALUES: &[&str] = &[
    "icon=",
    "ssh.certificate=",
    "gpg.privateKey=",
    "gpg.publicKey=",
    "gpg.fingerprint=",
    "gpg.passphrase=",
];

/// `NAME=on|off|default` (`true`/`false` too, and the full field name) as
/// the setting and the field's new value: `Some(value)` to write, `None` to
/// remove the field (`default`, or off for a setting that is not
/// tri-state).
pub fn parse_setting(
    arg: &str,
) -> anyhow::Result<(&'static Setting, Option<bool>)> {
    let (name, value) = arg.split_once('=').ok_or_else(|| {
        anyhow::anyhow!("--setting takes NAME=on or NAME=off")
    })?;
    let name = name.trim();
    let setting = SETTINGS
        .iter()
        .find(|setting| setting.key == name || setting.field == name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown setting {name}; known: {}",
                SETTINGS
                    .iter()
                    .map(|setting| setting.key)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let value = match value.trim() {
        "on" | "true" => Some(true),
        "off" | "false" => setting.tri_state.then_some(false),
        "default" => None,
        other => anyhow::bail!("{name}: {other} is not on, off or default"),
    };
    Ok((setting, value))
}

/// The setting kept in the custom field `name`, if rbw honours it
/// (`features.*`): the UIs show it as a setting, not as a field.
pub fn setting_of(
    features: &rbw::config::FeaturesConfig,
    name: &str,
) -> Option<&'static Setting> {
    SETTINGS
        .iter()
        .find(|setting| setting.field == name.trim())
        .filter(|setting| honoured(features, setting.field))
}

/// The `features` block of rbw's config. Read again after a few seconds,
/// so the browser's native host (which runs as long as the browser) sees a
/// change without reading the file for every item.
pub fn features() -> rbw::config::FeaturesConfig {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<(Instant, rbw::config::FeaturesConfig)>> =
        Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((read, features)) = cache.as_ref() {
        if read.elapsed() < Duration::from_secs(5) {
            return features.clone();
        }
    }
    let features = rbw::config::Config::load()
        .map(|config| config.features)
        .unwrap_or_default();
    *cache = Some((Instant::now(), features.clone()));
    features
}

/// What the item's custom fields carry for rbw (tags, an icon, an SSH
/// key's certificate and bookmarks, PRF secrets, a GPG key, an
/// environment; see `rbw::item_fields`), read with the switches of
/// `features`.
pub fn item_data(
    fields: &[crate::commands::DecryptedField],
    data: &crate::commands::DecryptedData,
    features: &rbw::config::FeaturesConfig,
) -> rbw::item_fields::ItemData {
    rbw::item_fields::decode(
        &plain_fields(fields),
        item_type(data),
        rbw::item_fields::Switches::from_features(features),
    )
}

/// The item type `rbw::item_fields` reads fields for.
pub const fn item_type(
    data: &crate::commands::DecryptedData,
) -> rbw::item_fields::ItemType {
    use crate::commands::DecryptedData;
    use rbw::item_fields::ItemType;
    match data {
        DecryptedData::Login { .. } => ItemType::Login,
        DecryptedData::Card { .. } => ItemType::Card,
        DecryptedData::Identity { .. } => ItemType::Identity,
        DecryptedData::SecureNote => ItemType::SecureNote,
        DecryptedData::SshKey { .. } => ItemType::SshKey,
        DecryptedData::BankAccount(_)
        | DecryptedData::DriversLicense(_)
        | DecryptedData::Passport(_)
        | DecryptedData::Unknown { .. } => ItemType::Other,
    }
}

/// The fields as `rbw::item_fields` reads them, at the same indexes. A
/// linked field (or one without a type) never carries data, so it is
/// given a type no decoder reads.
pub fn plain_fields(
    fields: &[crate::commands::DecryptedField],
) -> Vec<rbw::item_fields::Field> {
    fields
        .iter()
        .map(|field| rbw::item_fields::Field {
            name: field.name.clone().unwrap_or_default(),
            value: field.value.clone().unwrap_or_default(),
            ty: if field.linked_id.is_some() {
                rbw::api::FieldType::Linked
            } else {
                field.ty.unwrap_or(rbw::api::FieldType::Linked)
            },
        })
        .collect()
}

/// Whether rbw honours the item setting `name` at all.
pub fn honoured(features: &rbw::config::FeaturesConfig, name: &str) -> bool {
    match name {
        PASSKEY_SKIP_PASSWORD => features.passkey_skip_password_field,
        SSH_AGENT_PRESENT => features.ssh_agent_present_field,
        _ => true,
    }
}

/// Whether `name` is on among the fields, given as name and value.
pub fn on<'a>(
    fields: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>)>,
    name: &str,
) -> bool {
    fields.into_iter().any(|(field, value)| {
        field.map(str::trim) == Some(name)
            && value.is_some_and(|value| value.trim() == "true")
    })
}

/// Whether `name` is on for `entry` (its fields are decrypted here; one
/// that cannot be counts as off), and honoured (`features.*`).
pub fn entry_on(entry: &rbw::db::Entry, name: &str) -> bool {
    if !honoured(&features(), name) {
        return false;
    }
    let decrypt = |value: &Option<String>| {
        value.as_deref().and_then(|value| {
            crate::actions::decrypt(
                value,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .ok()
        })
    };
    let fields: Vec<(Option<String>, Option<String>)> = entry
        .fields
        .iter()
        .map(|field| (decrypt(&field.name), decrypt(&field.value)))
        .collect();
    on(
        fields
            .iter()
            .map(|(name, value)| (name.as_deref(), value.as_deref())),
        name,
    )
}

/// `rbw edit`'s flags that write item data (`rbw::item_fields`) without
/// an editor.
#[derive(clap::Args, Debug, Default, Clone)]
pub struct ItemDataArgs {
    #[arg(
        long = "tag",
        value_name = "TAG",
        help = "Set the entry's tags (repeatable; replaces its tags), kept \
            as dev.pschmitt.rbw.tag fields"
    )]
    pub tags: Vec<String>,
    #[arg(long, conflicts_with = "tags", help = "Remove the entry's tags")]
    pub no_tags: bool,
    #[arg(
        long,
        value_name = "NAME",
        help = "Set the entry's icon (a KeePass icon name such as World; \
            empty removes it)"
    )]
    pub icon: Option<String>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Set an SSH key's OpenSSH certificate from FILE (- reads \
            stdin)"
    )]
    pub ssh_certificate: Option<std::path::PathBuf>,
    #[arg(
        long,
        conflicts_with = "ssh_certificate",
        help = "Remove an SSH key's certificate"
    )]
    pub no_ssh_certificate: bool,
    #[arg(
        long = "ssh-bookmark",
        value_name = "LABEL=ssh://…",
        help = "Set an SSH key's bookmarks (repeatable; replaces them)"
    )]
    pub ssh_bookmarks: Vec<String>,
    #[arg(
        long,
        conflicts_with = "ssh_bookmarks",
        help = "Remove an SSH key's bookmarks"
    )]
    pub no_ssh_bookmarks: bool,
    #[arg(
        long,
        value_name = "FILE",
        help = "Set the GPG private key of a secure note from FILE (- reads \
            stdin), armored or binary; it is kept armored, and its public \
            key and fingerprint are set too"
    )]
    pub gpg_private_key: Option<std::path::PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Set the passphrase of a secure note's protected GPG key from \
            FILE (- reads stdin); an empty one removes it"
    )]
    pub gpg_passphrase: Option<std::path::PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Set the ASCII-armored GPG public key of a secure note from \
            FILE (- reads stdin)"
    )]
    pub gpg_public_key: Option<std::path::PathBuf>,
    #[arg(
        long,
        value_name = "FINGERPRINT",
        help = "Set the GPG key fingerprint of a secure note"
    )]
    pub gpg_fingerprint: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["gpg_private_key", "gpg_public_key", "gpg_fingerprint", "gpg_passphrase"],
        help = "Remove the GPG key of a secure note"
    )]
    pub no_gpg_key: bool,
    #[arg(
        long = "env",
        value_name = "NAME=VALUE",
        help = "Set a variable of a secure note's environment (repeatable); \
            NAME=- reads the value from stdin"
    )]
    pub env_set: Vec<String>,
    #[arg(
        long = "env-ref",
        value_name = "NAME=ITEM_ID[#FIELD]",
        help = "Set a variable to another item's password, or to its custom \
            field FIELD, read whenever the environment is used (repeatable)"
    )]
    pub env_ref: Vec<String>,
    #[arg(
        long = "env-unset",
        value_name = "NAME",
        help = "Declare a variable without a value (repeatable)"
    )]
    pub env_unset: Vec<String>,
    #[arg(
        long = "env-remove",
        value_name = "NAME",
        help = "Remove a variable from the environment (repeatable)"
    )]
    pub env_remove: Vec<String>,
    #[arg(
        long,
        conflicts_with_all = ["env_set", "env_ref", "env_unset", "env_remove"],
        help = "Remove a secure note's environment"
    )]
    pub no_env: bool,
    #[arg(
        long = "ref",
        value_name = "FIELD=REFERENCE",
        value_parser = crate::Suggest(REF_VALUES),
        hide_possible_values = true,
        help = "Give one of rbw's fields (gpg.passphrase, gpg.privateKey, \
            gpg.publicKey, gpg.fingerprint, ssh.certificate, icon) by \
            reference: #FIELD (a custom field of this item), ITEM_ID#FIELD \
            or ITEM_ID (another item's field or password), kept as \
            <field>.ref and replacing a value of its own; FIELD= removes \
            the reference (repeatable)"
    )]
    pub refs: Vec<String>,
}

impl ItemDataArgs {
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
            && !self.no_tags
            && self.icon.is_none()
            && self.ssh_certificate.is_none()
            && !self.no_ssh_certificate
            && self.ssh_bookmarks.is_empty()
            && !self.no_ssh_bookmarks
            && self.gpg_private_key.is_none()
            && self.gpg_public_key.is_none()
            && self.gpg_fingerprint.is_none()
            && self.gpg_passphrase.is_none()
            && !self.no_gpg_key
            && self.env_set.is_empty()
            && self.env_ref.is_empty()
            && self.env_unset.is_empty()
            && self.env_remove.is_empty()
            && !self.no_env
            && self.refs.is_empty()
    }

    /// Writes the requested data into `editable`'s custom fields.
    pub fn apply(
        &self,
        editable: &mut crate::commands::EditableCipher,
    ) -> anyhow::Result<()> {
        use rbw::item_fields::{Bookmark, GpgKey, Value};
        let read_bytes = |path: &std::path::Path| -> anyhow::Result<Vec<u8>> {
            if path.as_os_str() == "-" {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(
                    &mut std::io::stdin(),
                    &mut bytes,
                )?;
                Ok(bytes)
            } else {
                std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!("couldn't read {}: {e}", path.display())
                })
            }
        };
        let read = |path: &std::path::Path| -> anyhow::Result<String> {
            let text =
                String::from_utf8(read_bytes(path)?).map_err(|_| {
                    anyhow::anyhow!("{} is not text", path.display())
                })?;
            Ok(text.trim().to_string())
        };
        let mut edit = DataEdit::new(editable);
        if !self.tags.is_empty() || self.no_tags {
            edit.write(Value::Tags(&self.tags))?;
        }
        if let Some(icon) = &self.icon {
            edit.write(Value::Icon(Some(icon)))?;
        }
        if let Some(path) = &self.ssh_certificate {
            let certificate = read(path)?;
            edit.write(Value::SshCertificate(Some(&certificate)))?;
        } else if self.no_ssh_certificate {
            edit.write(Value::SshCertificate(None))?;
        }
        if !self.ssh_bookmarks.is_empty() || self.no_ssh_bookmarks {
            let bookmarks = self
                .ssh_bookmarks
                .iter()
                .map(|arg| {
                    let (name, url) = arg
                        .split_once('=')
                        .filter(|(name, url)| {
                            !name.trim().is_empty()
                                && url.trim().get(..6).is_some_and(|s| {
                                    s.eq_ignore_ascii_case("ssh://")
                                })
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "--ssh-bookmark takes LABEL=ssh://…, not {arg}"
                            )
                        })?;
                    Ok(Bookmark {
                        name: name.trim().to_string(),
                        url: url.trim().to_string(),
                    })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            edit.write(Value::SshBookmarks(&bookmarks))?;
        }
        if self.no_gpg_key {
            edit.write(Value::GpgKey(None))?;
        } else if self.gpg_private_key.is_some()
            || self.gpg_public_key.is_some()
            || self.gpg_fingerprint.is_some()
            || self.gpg_passphrase.is_some()
        {
            // Only the parts given change; the others stay. A new private
            // key (armored or binary, kept armored and as protected as it
            // is) also brings its public key and fingerprint, unless those
            // are given.
            edit.ensure_decodable(
                rbw::item_fields::Kind::GpgKey,
                "GPG key",
                "--no-gpg-key",
            )?;
            let current = edit.current().gpg_key.unwrap_or_else(|| GpgKey {
                private_key: None,
                public_key: None,
                fingerprint: None,
                passphrase: rbw::item_fields::gpg_passphrase(&edit.fields),
            });
            let private = match &self.gpg_private_key {
                Some(path) => {
                    let bytes = zeroize::Zeroizing::new(read_bytes(path)?);
                    Some((
                        rbw::gpg::armor_secret_key(&bytes)?,
                        rbw::gpg::public_key_armored(&bytes)?,
                        rbw::gpg::fingerprint(&bytes)?,
                    ))
                }
                None => None,
            };
            let (private_key, derived_public, derived_fingerprint) =
                match private {
                    Some((private, public, fingerprint)) => {
                        (Some(private), Some(public), Some(fingerprint))
                    }
                    None => (current.private_key, None, None),
                };
            let key = GpgKey {
                private_key,
                public_key: match &self.gpg_public_key {
                    Some(path) => Some(read(path)?),
                    None => derived_public.or(current.public_key),
                },
                fingerprint: self
                    .gpg_fingerprint
                    .clone()
                    .or(derived_fingerprint)
                    .or(current.fingerprint),
                passphrase: match &self.gpg_passphrase {
                    Some(path) => {
                        let text = read_bytes(path)?;
                        let text = String::from_utf8(text).map_err(|_| {
                            anyhow::anyhow!("{} is not text", path.display())
                        })?;
                        // One trailing line break, as `echo` adds.
                        let text = text
                            .strip_suffix('\n')
                            .map_or(text.as_str(), |t| {
                                t.strip_suffix('\r').unwrap_or(t)
                            })
                            .to_string();
                        Some(text).filter(|t| !t.is_empty())
                    }
                    None => current.passphrase,
                },
            };
            edit.write(Value::GpgKey(Some(&key)))?;
        }
        self.apply_environment(&mut edit)?;
        for arg in &self.refs {
            let (name, reference) = arg.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("--ref takes FIELD=REFERENCE, not {arg}")
            })?;
            let base = rbw::item_fields::referable(name.trim()).ok_or_else(
                || {
                    anyhow::anyhow!(
                        "{name} cannot be a reference; one of: {}",
                        REF_VALUES
                            .iter()
                            .map(|v| v.trim_end_matches('='))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            )?;
            let reference = if reference.trim().is_empty() {
                None
            } else {
                Some(
                    rbw::item_fields::Reference::parse(reference)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "{reference} is not a reference: #FIELD, \
                             ITEM_ID#FIELD or ITEM_ID"
                            )
                        })?,
                )
            };
            edit.set_reference(base, reference.as_ref())?;
        }
        edit.finish();
        Ok(())
    }

    fn apply_environment(
        &self,
        edit: &mut DataEdit<'_>,
    ) -> anyhow::Result<()> {
        use rbw::item_fields::{Value, Variable, VariableSource};
        if self.no_env {
            return edit.write(Value::Environment(None));
        }
        if self.env_set.is_empty()
            && self.env_ref.is_empty()
            && self.env_unset.is_empty()
            && self.env_remove.is_empty()
        {
            return Ok(());
        }
        edit.ensure_decodable(
            rbw::item_fields::Kind::Environment,
            "environment",
            "--no-env",
        )?;
        let current = edit.current().environment;
        anyhow::ensure!(
            !current.as_ref().is_some_and(|env| env
                .variables
                .iter()
                .any(|v| v.source == VariableSource::Unsupported)),
            "the environment has variables of a kind this rbw does not \
             support; edit it in Keyguard"
        );
        let mut variables: Vec<Variable> =
            current.map(|env| env.variables).unwrap_or_default();
        let mut put =
            |name: &str, source: VariableSource| -> anyhow::Result<()> {
                anyhow::ensure!(
                    valid_variable_name(name),
                    "'{name}' is not a valid variable name"
                );
                match variables.iter_mut().find(|v| v.name == name) {
                    Some(variable) => variable.source = source,
                    None => variables.push(Variable {
                        name: name.to_string(),
                        source,
                    }),
                }
                Ok(())
            };
        let pair =
            |arg: &str, flag: &str| -> anyhow::Result<(String, String)> {
                arg.split_once('=')
                    .map(|(n, v)| (n.trim().to_string(), v.to_string()))
                    .ok_or_else(|| {
                        anyhow::anyhow!("{flag} takes NAME=..., not {arg}")
                    })
            };
        for arg in &self.env_set {
            let (name, value) = pair(arg, "--env")?;
            let value = if value == "-" {
                let value = std::io::read_to_string(std::io::stdin())?;
                value.strip_suffix('\n').unwrap_or(&value).to_string()
            } else {
                value
            };
            put(&name, VariableSource::Literal { value })?;
        }
        for arg in &self.env_ref {
            let (name, target) = pair(arg, "--env-ref")?;
            let (item, field) = target
                .split_once('#')
                .map_or((target.as_str(), None), |(item, field)| {
                    (item, Some(field.to_string()))
                });
            let item = item.trim().to_ascii_lowercase();
            anyhow::ensure!(
                uuid::Uuid::parse_str(&item)
                    .is_ok_and(|id| id.hyphenated().to_string() == item),
                "--env-ref takes the item's id (rbw get --field id), not {item}"
            );
            put(
                &name,
                VariableSource::Reference {
                    item,
                    field: field.filter(|f| !f.trim().is_empty()),
                },
            )?;
        }
        for name in &self.env_unset {
            put(name.trim(), VariableSource::Unset)?;
        }
        variables
            .retain(|v| !self.env_remove.iter().any(|n| n.trim() == v.name));
        let document = rbw::item_fields::Environment::document_of(&variables)
            .ok_or_else(|| {
                anyhow::anyhow!("the environment cannot be written")
            })?;
        edit.write(Value::Environment(Some(&document)))
    }
}

/// A shell variable name: letters, digits and `_`, not starting with a
/// digit.
pub fn valid_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// An item's custom fields, being rewritten with `rbw::item_fields`.
pub struct DataEdit<'a> {
    editable: &'a mut crate::commands::EditableCipher,
    item: rbw::item_fields::ItemType,
    switches: rbw::item_fields::Switches,
    fields: Vec<rbw::item_fields::Field>,
}

impl<'a> DataEdit<'a> {
    pub fn new(editable: &'a mut crate::commands::EditableCipher) -> Self {
        use crate::commands::EditableData;
        use rbw::item_fields::ItemType;
        let item = match &editable.data {
            EditableData::Login { .. } => ItemType::Login,
            EditableData::Card { .. } => ItemType::Card,
            EditableData::Identity { .. } => ItemType::Identity,
            EditableData::SecureNote => ItemType::SecureNote,
            EditableData::SshKey { .. } => ItemType::SshKey,
            EditableData::BankAccount(_)
            | EditableData::DriversLicense(_)
            | EditableData::Passport(_)
            | EditableData::Unknown { .. } => ItemType::Other,
        };
        let fields = editable
            .fields
            .iter()
            .map(|field| rbw::item_fields::Field {
                name: field.name.clone().unwrap_or_default(),
                value: field.value.clone().unwrap_or_default(),
                ty: match field.ty.as_deref() {
                    _ if field.linked.is_some() => {
                        rbw::api::FieldType::Linked
                    }
                    Some("hidden") => rbw::api::FieldType::Hidden,
                    Some("boolean") => rbw::api::FieldType::Boolean,
                    Some("linked") => rbw::api::FieldType::Linked,
                    _ => rbw::api::FieldType::Text,
                },
            })
            .collect();
        Self {
            editable,
            item,
            switches: rbw::item_fields::Switches::from_features(&features()),
            fields,
        }
    }

    pub fn current(&self) -> rbw::item_fields::ItemData {
        rbw::item_fields::decode(&self.fields, self.item, self.switches)
    }

    /// Refuses to change a part of data that can't be read: the rest would
    /// be lost.
    fn ensure_decodable(
        &self,
        kind: rbw::item_fields::Kind,
        what: &str,
        remove_flag: &str,
    ) -> anyhow::Result<()> {
        if let Some(field) =
            rbw::item_fields::undecodable(&self.fields, self.switches, kind)
        {
            anyhow::bail!(
                "the item's {what} can't be read (the custom field {field} \
                 is damaged, or from a newer version), so changing it \
                 would destroy it; repair the field, or remove the {what} \
                 with {remove_flag} first"
            );
        }
        Ok(())
    }

    pub fn write(
        &mut self,
        value: rbw::item_fields::Value<'_>,
    ) -> anyhow::Result<()> {
        self.fields = rbw::item_fields::write(
            &self.fields,
            self.item,
            self.switches,
            value,
        )?;
        Ok(())
    }

    pub fn set_reference(
        &mut self,
        base: &str,
        reference: Option<&rbw::item_fields::Reference>,
    ) -> anyhow::Result<()> {
        self.fields = rbw::item_fields::set_reference(
            &self.fields,
            self.item,
            self.switches,
            base,
            reference,
        )?;
        Ok(())
    }

    /// Puts the fields back; linked fields keep what they stand for.
    pub fn finish(self) {
        let mut linked = self
            .editable
            .fields
            .iter()
            .filter(|field| {
                field.linked.is_some()
                    || field.ty.as_deref() == Some("linked")
            })
            .cloned()
            .collect::<std::collections::VecDeque<_>>();
        self.editable.fields = self
            .fields
            .into_iter()
            .filter_map(|field| {
                if field.ty == rbw::api::FieldType::Linked {
                    return linked.pop_front();
                }
                Some(crate::commands::EditableCustomField {
                    name: Some(field.name),
                    value: Some(field.value),
                    ty: Some(
                        match field.ty {
                            rbw::api::FieldType::Hidden => "hidden",
                            rbw::api::FieldType::Boolean => "boolean",
                            _ => "text",
                        }
                        .to_string(),
                    ),
                    linked: None,
                })
            })
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        honoured, on, parse_setting, setting_of, PASSKEY_SKIP_PASSWORD,
        SETTINGS, SETTING_VALUES,
    };

    #[test]
    fn a_setting_is_on_only_when_true() {
        let name = PASSKEY_SKIP_PASSWORD;
        assert!(name.starts_with("dev.pschmitt.rbw."));
        assert!(on([(Some(name), Some("true"))], name));
        assert!(on([(Some(name), Some(" true "))], name));
        // Only `true` counts: no other spelling.
        for loose in ["TRUE", "True", "yes", "1", "on"] {
            assert!(!on([(Some(name), Some(loose))], name));
        }
        assert!(!on([(Some(name), Some("false"))], name));
        assert!(!on([(Some(name), None)], name));
        assert!(!on([(Some("other"), Some("true"))], name));
        assert!(!on(std::iter::empty(), name));
    }

    #[test]
    fn every_setting_completes_and_parses() {
        let mut values = Vec::new();
        for setting in SETTINGS {
            assert!(setting.field.ends_with(setting.key));
            assert!(setting.field.starts_with("dev.pschmitt.rbw."));
            values.push(format!("{}=on", setting.key));
            values.push(format!("{}=off", setting.key));
            if setting.tri_state {
                values.push(format!("{}=default", setting.key));
            }
        }
        assert_eq!(values, SETTING_VALUES);
        for value in SETTING_VALUES {
            parse_setting(value).unwrap();
        }
        let (setting, value) =
            parse_setting(&format!("{PASSKEY_SKIP_PASSWORD}=true")).unwrap();
        assert_eq!(setting.field, PASSKEY_SKIP_PASSWORD);
        assert_eq!(value, Some(true));
        // Off removes a plain setting, but is written for a tri-state one.
        assert_eq!(
            parse_setting("passkey.skipPassword=off").unwrap().1,
            None
        );
        assert_eq!(
            parse_setting("sshAgent.present=off").unwrap().1,
            Some(false)
        );
        assert_eq!(
            parse_setting("sshAgent.present=default").unwrap().1,
            None
        );
        assert!(parse_setting("passkey.skipPassword").is_err());
        assert!(parse_setting("nope=on").is_err());
        assert!(parse_setting("passkey.skipPassword=maybe").is_err());
    }

    #[test]
    fn a_switched_off_setting_is_a_plain_field() {
        let mut features = rbw::config::FeaturesConfig::default();
        assert!(setting_of(&features, PASSKEY_SKIP_PASSWORD).is_some());
        features.passkey_skip_password_field = false;
        assert!(setting_of(&features, PASSKEY_SKIP_PASSWORD).is_none());
        assert!(setting_of(&features, "other").is_none());
    }

    #[test]
    fn a_setting_can_be_switched_off() {
        let mut features = rbw::config::FeaturesConfig::default();
        assert!(honoured(&features, PASSKEY_SKIP_PASSWORD));
        features.passkey_skip_password_field = false;
        assert!(!honoured(&features, PASSKEY_SKIP_PASSWORD));
    }

    fn note(
        fields: Vec<rbw::item_fields::Field>,
    ) -> crate::commands::EditableCipher {
        crate::commands::EditableCipher {
            name: "note".to_string(),
            folder: None,
            notes: None,
            data: crate::commands::EditableData::SecureNote,
            fields: fields
                .into_iter()
                .map(|field| crate::commands::EditableCustomField {
                    name: Some(field.name),
                    value: Some(field.value),
                    ty: Some("hidden".to_string()),
                    linked: None,
                })
                .collect(),
            reprompt: false,
        }
    }

    #[test]
    fn damaged_item_data_is_not_overwritten() {
        use rbw::item_fields::{chunked, ENVIRONMENT, GPG_PRIVATE_KEY};
        let hidden = rbw::api::FieldType::Hidden;
        let mut environment =
            chunked(ENVIRONMENT, r#"{"version":1,"variables":[]}"#, hidden);
        let mut good = note(environment.clone());
        let args = super::ItemDataArgs {
            env_set: vec!["A=b".to_string()],
            ..Default::default()
        };
        args.apply(&mut good).unwrap();

        environment.pop();
        let mut damaged = note(environment);
        let count = damaged.fields.len();
        assert!(args.apply(&mut damaged).is_err());
        assert_eq!(damaged.fields.len(), count);
        // The explicit way out.
        let args = super::ItemDataArgs {
            no_env: true,
            ..Default::default()
        };
        args.apply(&mut damaged).unwrap();
        assert!(damaged.fields.is_empty());

        let mut key = chunked(GPG_PRIVATE_KEY, "key", hidden);
        key.pop();
        let args = super::ItemDataArgs {
            gpg_fingerprint: Some("00".to_string()),
            ..Default::default()
        };
        assert!(args.apply(&mut note(key)).is_err());
    }
}
