// `rbw template TYPE`: the skeleton of what `rbw add --json` / `--yaml` and
// `rbw edit --json` / `--yaml` take. It is rbw's own editable format (the
// `EditableCipher` types), not Bitwarden CLI's: snake_case keys, the
// folder by name, the item's type in `data.type`.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum TemplateKind {
    #[value(name = "item")]
    Item,
    #[value(name = "item.login")]
    Login,
    #[value(name = "item.card")]
    Card,
    #[value(name = "item.identity")]
    Identity,
    #[value(name = "item.securenote")]
    SecureNote,
    #[value(name = "item.sshkey")]
    SshKey,
    #[value(name = "item.bankaccount")]
    BankAccount,
    #[value(name = "item.driverslicense")]
    DriversLicense,
    #[value(name = "item.passport")]
    Passport,
    #[value(name = "item.field")]
    Field,
    #[value(name = "item.uri")]
    Uri,
    #[value(name = "folder")]
    Folder,
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "fills Option fields of the templates"
)]
fn some() -> Option<String> {
    Some(String::new())
}

fn item(data: EditableData) -> EditableCipher {
    EditableCipher {
        name: String::new(),
        folder: some(),
        notes: some(),
        data,
        fields: vec![field()],
        reprompt: false,
    }
}

fn uri() -> EditableUri {
    EditableUri {
        uri: String::new(),
        match_type: Some("domain".to_string()),
    }
}

fn field() -> EditableCustomField {
    EditableCustomField {
        name: some(),
        value: some(),
        ty: Some("text".to_string()),
        linked: None,
    }
}

fn document(kind: rbw::document::Kind) -> EditableData {
    EditableData::from_document(
        kind,
        kind.fields()
            .iter()
            .map(|field| (field.name.to_string(), String::new()))
            .collect(),
    )
}

fn identity() -> EditableData {
    EditableData::Identity {
        title: some(),
        first_name: some(),
        middle_name: some(),
        last_name: some(),
        address1: some(),
        address2: some(),
        address3: some(),
        city: some(),
        state: some(),
        postal_code: some(),
        country: some(),
        phone: some(),
        email: some(),
        ssn: some(),
        license_number: some(),
        passport_number: some(),
        username: some(),
        company: some(),
    }
}

/// The template as a JSON value. Every key `rbw` reads is present (the
/// editors drop the empty ones), `reprompt` included.
pub fn template_value(
    kind: TemplateKind,
) -> anyhow::Result<serde_json::Value> {
    let cipher = |data| -> anyhow::Result<serde_json::Value> {
        let mut value = serde_json::to_value(item(data))?;
        if let Some(object) = value.as_object_mut() {
            object.insert("reprompt".to_string(), false.into());
        }
        Ok(value)
    };
    match kind {
        TemplateKind::Item | TemplateKind::Login => {
            cipher(EditableData::Login {
                username: some(),
                password: some(),
                uris: vec![uri()],
                totp: some(),
                fido2_credentials: Vec::new(),
            })
        }
        TemplateKind::Card => cipher(EditableData::Card {
            cardholder_name: some(),
            number: some(),
            brand: some(),
            exp_month: some(),
            exp_year: some(),
            code: some(),
        }),
        TemplateKind::Identity => cipher(identity()),
        TemplateKind::SecureNote => cipher(EditableData::SecureNote),
        TemplateKind::SshKey => cipher(EditableData::SshKey {
            private_key: some(),
            public_key: some(),
            fingerprint: some(),
        }),
        TemplateKind::BankAccount => {
            cipher(document(rbw::document::Kind::BankAccount))
        }
        TemplateKind::DriversLicense => {
            cipher(document(rbw::document::Kind::DriversLicense))
        }
        TemplateKind::Passport => {
            cipher(document(rbw::document::Kind::Passport))
        }
        TemplateKind::Field => Ok(serde_json::to_value(field())?),
        TemplateKind::Uri => Ok(serde_json::to_value(uri())?),
        TemplateKind::Folder => Ok(serde_json::json!({ "name": "" })),
    }
}

pub fn template(
    kind: TemplateKind,
    output: OutputMode,
) -> anyhow::Result<()> {
    let value = template_value(kind)?;
    match output {
        OutputMode::Yaml => write_serialized_pretty(
            &value,
            output,
            "failed to write template",
        ),
        _ => write_serialized_pretty(
            &value,
            OutputMode::Json,
            "failed to write template",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_templates_parse_as_editable_ciphers() {
        for kind in [
            TemplateKind::Item,
            TemplateKind::Login,
            TemplateKind::Card,
            TemplateKind::Identity,
            TemplateKind::SecureNote,
            TemplateKind::SshKey,
            TemplateKind::BankAccount,
            TemplateKind::DriversLicense,
            TemplateKind::Passport,
        ] {
            let value = template_value(kind).unwrap();
            let cipher: EditableCipher = serde_json::from_value(value)
                .unwrap_or_else(|e| panic!("{kind:?}: {e}"));
            assert_eq!(cipher.name, "");
        }
    }

    #[test]
    fn item_types_match_the_requested_kind() {
        let ty = |kind| {
            template_value(kind).unwrap()["data"]["type"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(ty(TemplateKind::Item), "login");
        assert_eq!(ty(TemplateKind::Card), "card");
        assert_eq!(ty(TemplateKind::Identity), "identity");
        assert_eq!(ty(TemplateKind::SecureNote), "secure_note");
        assert_eq!(ty(TemplateKind::SshKey), "ssh_key");
        assert_eq!(ty(TemplateKind::BankAccount), "bank_account");
        assert_eq!(ty(TemplateKind::DriversLicense), "drivers_license");
        assert_eq!(ty(TemplateKind::Passport), "passport");
    }

    #[test]
    fn parts_and_folder_templates() {
        assert_eq!(template_value(TemplateKind::Uri).unwrap()["uri"], "");
        assert_eq!(
            template_value(TemplateKind::Field).unwrap()["type"],
            "text"
        );
        assert_eq!(template_value(TemplateKind::Folder).unwrap()["name"], "");
    }
}
