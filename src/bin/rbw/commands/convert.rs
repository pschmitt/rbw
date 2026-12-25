use super::*;

// A match type this rbw doesn't know goes through as its number, so that
// editing the item doesn't change it.
pub(super) fn uri_match_type_str(
    mt: rbw::api::UriMatchType,
) -> std::borrow::Cow<'static, str> {
    match mt {
        rbw::api::UriMatchType::Domain => "domain".into(),
        rbw::api::UriMatchType::Host => "host".into(),
        rbw::api::UriMatchType::StartsWith => "starts_with".into(),
        rbw::api::UriMatchType::Exact => "exact".into(),
        rbw::api::UriMatchType::RegularExpression => {
            "regular_expression".into()
        }
        rbw::api::UriMatchType::Never => "never".into(),
        rbw::api::UriMatchType::Unknown(number) => number.to_string().into(),
    }
}

pub(super) fn parse_uri_match_type(
    s: &str,
) -> anyhow::Result<rbw::api::UriMatchType> {
    match s {
        "domain" => Ok(rbw::api::UriMatchType::Domain),
        "host" => Ok(rbw::api::UriMatchType::Host),
        "starts_with" => Ok(rbw::api::UriMatchType::StartsWith),
        "exact" => Ok(rbw::api::UriMatchType::Exact),
        "regular_expression" => Ok(rbw::api::UriMatchType::RegularExpression),
        "never" => Ok(rbw::api::UriMatchType::Never),
        other => other
            .parse::<u16>()
            .map(rbw::api::UriMatchType::from_number)
            .map_err(|_| {
                anyhow::anyhow!("unknown uri match type: '{other}'")
            }),
    }
}

pub(super) fn clipboard_mechanism_str(
    m: rbw::config::ClipboardMechanism,
) -> &'static str {
    match m {
        rbw::config::ClipboardMechanism::Auto => "auto",
        rbw::config::ClipboardMechanism::System => "system",
        rbw::config::ClipboardMechanism::Osc52 => "osc52",
    }
}

pub(super) fn uri_match_default_str(
    value: rbw::config::UriMatchDefault,
) -> &'static str {
    match value {
        rbw::config::UriMatchDefault::Domain => "domain",
        rbw::config::UriMatchDefault::BaseDomain => "base_domain",
        rbw::config::UriMatchDefault::Host => "host",
        rbw::config::UriMatchDefault::StartsWith => "starts_with",
        rbw::config::UriMatchDefault::Exact => "exact",
        rbw::config::UriMatchDefault::RegularExpression => {
            "regular_expression"
        }
        rbw::config::UriMatchDefault::Never => "never",
    }
}

// "domain" is rbw's host-and-subdomains matching; "base_domain" Bitwarden's.
pub fn parse_uri_match_default(
    s: &str,
) -> anyhow::Result<rbw::config::UriMatchDefault> {
    Ok(match s {
        "domain" => rbw::config::UriMatchDefault::Domain,
        "base_domain" => rbw::config::UriMatchDefault::BaseDomain,
        "host" => rbw::config::UriMatchDefault::Host,
        "starts_with" => rbw::config::UriMatchDefault::StartsWith,
        "exact" => rbw::config::UriMatchDefault::Exact,
        "regular_expression" => {
            rbw::config::UriMatchDefault::RegularExpression
        }
        "never" => rbw::config::UriMatchDefault::Never,
        other => anyhow::bail!("unknown default uri match type: '{other}'"),
    })
}

pub(super) fn parse_clipboard_mechanism(
    s: &str,
) -> anyhow::Result<rbw::config::ClipboardMechanism> {
    match s {
        "auto" => Ok(rbw::config::ClipboardMechanism::Auto),
        "system" => Ok(rbw::config::ClipboardMechanism::System),
        "osc52" => Ok(rbw::config::ClipboardMechanism::Osc52),
        other => {
            Err(anyhow::anyhow!("unknown clipboard mechanism: '{other}'"))
        }
    }
}

pub(super) fn field_type_str(
    ft: rbw::api::FieldType,
) -> std::borrow::Cow<'static, str> {
    match ft {
        rbw::api::FieldType::Text => "text".into(),
        rbw::api::FieldType::Hidden => "hidden".into(),
        rbw::api::FieldType::Boolean => "boolean".into(),
        rbw::api::FieldType::Linked => "linked".into(),
        rbw::api::FieldType::Unknown(number) => number.to_string().into(),
    }
}

pub(super) fn parse_field_type(
    s: &str,
) -> anyhow::Result<rbw::api::FieldType> {
    match s {
        "text" => Ok(rbw::api::FieldType::Text),
        "hidden" => Ok(rbw::api::FieldType::Hidden),
        "boolean" => Ok(rbw::api::FieldType::Boolean),
        "linked" => Ok(rbw::api::FieldType::Linked),
        other => other
            .parse::<u16>()
            .map(rbw::api::FieldType::from_number)
            .map_err(|_| anyhow::anyhow!("unknown field type: '{other}'")),
    }
}

// The type and link target of a custom field from its editable form. A
// `linked` name makes the field a linked one even if the type was left out.
fn parse_linked(
    field: &EditableCustomField,
    ty: Option<rbw::api::FieldType>,
    identity: bool,
) -> anyhow::Result<(
    Option<rbw::api::FieldType>,
    Option<rbw::api::LinkedIdType>,
)> {
    let Some(name) = field.linked.as_deref().filter(|n| !n.is_empty()) else {
        return Ok((ty, None));
    };
    let linked_id = rbw::api::LinkedIdType::from_name(name, identity)
        .ok_or_else(|| anyhow::anyhow!("unknown linked field: '{name}'"))?;
    Ok((ty.or(Some(rbw::api::FieldType::Linked)), Some(linked_id)))
}

// What an edit through the editable form can't carry for a login, put back
// from the item as it was: the password's revision date (stamped now if the
// edit changed the password, like the official clients do), the autofill
// setting and the uris without an address; and, if the new encrypted data
// uses the same key as the old (`keep_checksums`), the checksum of every uri
// the edit left as it was: one that doesn't match (someone swapped the uri)
// must not be replaced by one that does. Other uris keep their new checksum.
//
// `old_password` and `old_uris` are the plaintext of the old item's password
// and uris (the latter in the order of its `uris`).
pub(super) fn carry_login_extras(
    new: &mut rbw::db::EntryData,
    old: &rbw::db::EntryData,
    old_password: Option<&str>,
    old_uris: &[String],
    updated: &EditableData,
    keep_checksums: bool,
) {
    let (
        rbw::db::EntryData::Login {
            uris: new_uris,
            extras: new_extras,
            ..
        },
        rbw::db::EntryData::Login {
            uris: old_entry_uris,
            extras: old_extras,
            ..
        },
        EditableData::Login {
            password,
            uris: edited_uris,
            ..
        },
    ) = (new, old, updated)
    else {
        return;
    };

    new_extras.clone_from(old_extras);
    if !keep_checksums {
        // Under another key (a move) the old checksums can't be checked.
        for empty in &mut new_extras.empty_uris {
            empty.checksum = None;
        }
    }
    let new_password = password.as_deref().filter(|p| !p.is_empty());
    if new_password.is_some()
        && new_password != old_password.filter(|p| !p.is_empty())
    {
        new_extras.password_revision_date = Some(now_rfc3339());
    }

    if keep_checksums && old_uris.len() == old_entry_uris.len() {
        let mut used = vec![false; old_uris.len()];
        let edited = edited_uris.iter().filter(|u| !u.uri.is_empty());
        for (new_uri, edited) in new_uris.iter_mut().zip(edited) {
            let found = old_uris
                .iter()
                .enumerate()
                .position(|(i, old_uri)| !used[i] && *old_uri == edited.uri);
            if let Some(i) = found {
                used[i] = true;
                if old_entry_uris[i].checksum.is_some() {
                    new_uri.checksum.clone_from(&old_entry_uris[i].checksum);
                }
            }
        }
    }
}

// `uri` with its checksum, both encrypted.
pub(super) fn encrypt_uri(
    uri: &str,
    match_type: Option<rbw::api::UriMatchType>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<rbw::db::Uri> {
    Ok(rbw::db::Uri {
        uri: crate::actions::encrypt(uri, entry_key, org_id)?,
        match_type,
        checksum: Some(crate::actions::encrypt(
            &rbw::uri_match::checksum(uri),
            entry_key,
            org_id,
        )?),
    })
}

pub(super) fn now_rfc3339() -> String {
    rbw::timefmt::format_rfc3339_millis(std::time::SystemTime::now())
}

pub fn decrypted_to_editable(decrypted: &DecryptedCipher) -> EditableCipher {
    let data = match &decrypted.data {
        DecryptedData::Login {
            username,
            password,
            totp,
            uris,
            fido2_credentials,
        } => EditableData::Login {
            username: username.clone(),
            password: password.clone(),
            uris: uris
                .as_ref()
                .map(|v| {
                    v.iter()
                        .map(|u| EditableUri {
                            uri: u.uri.clone(),
                            match_type: u
                                .match_type
                                .map(|mt| uri_match_type_str(mt).to_string()),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            totp: totp.clone(),
            fido2_credentials: fido2_credentials
                .iter()
                .map(|c| EditableFido2Credential {
                    credential_id: c.credential_id.clone(),
                    key_type: c.key_type.clone(),
                    key_algorithm: c.key_algorithm.clone(),
                    key_curve: c.key_curve.clone(),
                    key_value: c.key_value.clone(),
                    rp_id: c.rp_id.clone(),
                    user_handle: c.user_handle.clone(),
                    user_name: c.user_name.clone(),
                    counter: c.counter.clone(),
                    rp_name: c.rp_name.clone(),
                    user_display_name: c.user_display_name.clone(),
                    discoverable: c.discoverable.clone(),
                    creation_date: c.creation_date.clone(),
                })
                .collect(),
        },
        DecryptedData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => EditableData::Card {
            cardholder_name: cardholder_name.clone(),
            number: number.clone(),
            brand: brand.clone(),
            exp_month: exp_month.clone(),
            exp_year: exp_year.clone(),
            code: code.clone(),
        },
        DecryptedData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
            company,
        } => EditableData::Identity {
            title: title.clone(),
            first_name: first_name.clone(),
            middle_name: middle_name.clone(),
            last_name: last_name.clone(),
            address1: address1.clone(),
            address2: address2.clone(),
            address3: address3.clone(),
            city: city.clone(),
            state: state.clone(),
            postal_code: postal_code.clone(),
            country: country.clone(),
            phone: phone.clone(),
            email: email.clone(),
            ssn: ssn.clone(),
            license_number: license_number.clone(),
            passport_number: passport_number.clone(),
            username: username.clone(),
            company: company.clone(),
        },
        DecryptedData::SecureNote => EditableData::SecureNote,
        DecryptedData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => EditableData::SshKey {
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            fingerprint: fingerprint.clone(),
        },
        DecryptedData::BankAccount(values) => {
            EditableData::BankAccount(values.clone())
        }
        DecryptedData::DriversLicense(values) => {
            EditableData::DriversLicense(values.clone())
        }
        DecryptedData::Passport(values) => {
            EditableData::Passport(values.clone())
        }
        DecryptedData::Unknown { cipher_type } => EditableData::Unknown {
            cipher_type: *cipher_type,
        },
    };

    let fields = decrypted
        .fields
        .iter()
        .map(|f| EditableCustomField {
            name: f.name.clone(),
            value: f.value.clone(),
            ty: f.ty.map(|t| field_type_str(t).into_owned()),
            linked: f.linked_id.map(rbw::api::LinkedIdType::name),
        })
        .collect();

    EditableCipher {
        name: decrypted.name.clone(),
        folder: decrypted.folder.clone(),
        notes: decrypted.notes.clone(),
        data,
        fields,
        reprompt: decrypted.reprompt,
    }
}

pub(super) fn editable_to_encrypted(
    editable: &EditableCipher,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<(rbw::db::EntryData, Vec<rbw::db::Field>, Option<String>)>
{
    let data = match &editable.data {
        EditableData::Login {
            username,
            password,
            uris,
            totp,
            fido2_credentials,
        } => {
            let enc = |s: &Option<String>| {
                s.as_deref()
                    .filter(|v| !v.is_empty())
                    .map(|v| crate::actions::encrypt(v, entry_key, org_id))
                    .transpose()
            };
            let username = enc(username)?;
            let password = enc(password)?;
            let uris = uris
                .iter()
                .filter(|u| !u.uri.is_empty())
                .map(|u| {
                    let match_type = u
                        .match_type
                        .as_deref()
                        .map(parse_uri_match_type)
                        .transpose()?;
                    encrypt_uri(&u.uri, match_type, entry_key, org_id)
                })
                .collect::<anyhow::Result<_>>()?;
            let totp = enc(totp)?;
            let fido2_credentials = fido2_credentials
                .iter()
                .map(|c| {
                    Ok(rbw::db::Fido2Credential {
                        credential_id: enc(&c.credential_id)?,
                        key_type: enc(&c.key_type)?,
                        key_algorithm: enc(&c.key_algorithm)?,
                        key_curve: enc(&c.key_curve)?,
                        key_value: enc(&c.key_value)?,
                        rp_id: enc(&c.rp_id)?,
                        user_handle: enc(&c.user_handle)?,
                        user_name: enc(&c.user_name)?,
                        counter: enc(&c.counter)?,
                        rp_name: enc(&c.rp_name)?,
                        user_display_name: enc(&c.user_display_name)?,
                        discoverable: enc(&c.discoverable)?,
                        // never encrypted to begin with
                        creation_date: c.creation_date.clone(),
                    })
                })
                .collect::<anyhow::Result<_>>()?;
            rbw::db::EntryData::Login {
                username,
                password,
                uris,
                totp,
                fido2_credentials,
                // see `carry_login_extras`
                extras: rbw::db::LoginExtras::default(),
            }
        }
        EditableData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            let enc = |s: &Option<String>| {
                s.as_deref()
                    .filter(|v| !v.is_empty())
                    .map(|v| crate::actions::encrypt(v, entry_key, org_id))
                    .transpose()
            };
            rbw::db::EntryData::Card {
                cardholder_name: enc(cardholder_name)?,
                number: enc(number)?,
                brand: enc(brand)?,
                exp_month: enc(exp_month)?,
                exp_year: enc(exp_year)?,
                code: enc(code)?,
            }
        }
        EditableData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
            company,
        } => {
            let enc = |s: &Option<String>| {
                s.as_deref()
                    .filter(|v| !v.is_empty())
                    .map(|v| crate::actions::encrypt(v, entry_key, org_id))
                    .transpose()
            };
            rbw::db::EntryData::Identity {
                title: enc(title)?,
                first_name: enc(first_name)?,
                middle_name: enc(middle_name)?,
                last_name: enc(last_name)?,
                address1: enc(address1)?,
                address2: enc(address2)?,
                address3: enc(address3)?,
                city: enc(city)?,
                state: enc(state)?,
                postal_code: enc(postal_code)?,
                country: enc(country)?,
                phone: enc(phone)?,
                email: enc(email)?,
                ssn: enc(ssn)?,
                license_number: enc(license_number)?,
                passport_number: enc(passport_number)?,
                username: enc(username)?,
                company: enc(company)?,
            }
        }
        EditableData::SecureNote => rbw::db::EntryData::SecureNote,
        EditableData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            let enc = |s: &Option<String>| {
                s.as_deref()
                    .filter(|v| !v.is_empty())
                    .map(|v| crate::actions::encrypt(v, entry_key, org_id))
                    .transpose()
            };
            rbw::db::EntryData::SshKey {
                private_key: enc(private_key)?,
                public_key: enc(public_key)?,
                fingerprint: enc(fingerprint)?,
            }
        }
        EditableData::BankAccount(values)
        | EditableData::DriversLicense(values)
        | EditableData::Passport(values) => {
            let kind = editable
                .data
                .document()
                .map(|(kind, _)| kind)
                .context("not a document")?;
            if let Some(name) = values.unknown_field(kind) {
                anyhow::bail!(
                    "a {} has no field '{name}' (it has: {})",
                    kind.name(),
                    kind.fields()
                        .iter()
                        .map(|field| field.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            let values = values
                .without_empty()
                .iter()
                .map(|(name, value)| {
                    Ok((
                        name.to_string(),
                        crate::actions::encrypt(value, entry_key, org_id)?,
                    ))
                })
                .collect::<anyhow::Result<_>>()?;
            rbw::db::EntryData::from_document(kind, values)
        }
        EditableData::Unknown { cipher_type } => {
            return Err(rbw::error::Error::UnsupportedCipherType {
                ty: *cipher_type,
            }
            .into());
        }
    };

    let identity = matches!(editable.data, EditableData::Identity { .. });
    let fields = editable
        .fields
        .iter()
        .map(|f| {
            let ty = f.ty.as_deref().map(parse_field_type).transpose()?;
            let (ty, linked_id) = parse_linked(f, ty, identity)?;
            let name = f
                .name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|n| crate::actions::encrypt(n, entry_key, org_id))
                .transpose()?;
            let value = f
                .value
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|v| crate::actions::encrypt(v, entry_key, org_id))
                .transpose()?;
            Ok(rbw::db::Field {
                ty,
                name,
                value,
                linked_id,
            })
        })
        .collect::<anyhow::Result<_>>()?;

    let notes = editable
        .notes
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(std::string::ToString::to_string);

    Ok((data, fields, notes))
}

// `--from-file`'s counterpart to `editable_to_encrypted`: same shape, same
// empty-string-means-unset filtering, but a plain field copy instead of
// `crate::actions::encrypt(...)` -- there's nothing to encrypt against,
// and nothing here can fail the way encryption can, so this is infallible.
pub(super) fn editable_to_decrypted(
    editable: &EditableCipher,
) -> (DecryptedData, Vec<DecryptedField>, Option<String>) {
    let unset_if_empty =
        |s: &Option<String>| s.clone().filter(|v| !v.is_empty());

    let data = match &editable.data {
        EditableData::Login {
            username,
            password,
            uris,
            totp,
            fido2_credentials,
        } => DecryptedData::Login {
            username: unset_if_empty(username),
            password: unset_if_empty(password),
            uris: (!uris.is_empty()).then(|| {
                uris.iter()
                    .filter(|u| !u.uri.is_empty())
                    .map(|u| DecryptedUri {
                        uri: u.uri.clone(),
                        match_type: u
                            .match_type
                            .as_deref()
                            .and_then(|mt| parse_uri_match_type(mt).ok()),
                    })
                    .collect()
            }),
            totp: unset_if_empty(totp),
            fido2_credentials: fido2_credentials
                .iter()
                .map(|c| DecryptedFido2Credential {
                    credential_id: c.credential_id.clone(),
                    key_type: c.key_type.clone(),
                    key_algorithm: c.key_algorithm.clone(),
                    key_curve: c.key_curve.clone(),
                    key_value: c.key_value.clone(),
                    rp_id: c.rp_id.clone(),
                    user_handle: c.user_handle.clone(),
                    user_name: c.user_name.clone(),
                    counter: c.counter.clone(),
                    rp_name: c.rp_name.clone(),
                    user_display_name: c.user_display_name.clone(),
                    discoverable: c.discoverable.clone(),
                    creation_date: c.creation_date.clone(),
                })
                .collect(),
        },
        EditableData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => DecryptedData::Card {
            cardholder_name: unset_if_empty(cardholder_name),
            number: unset_if_empty(number),
            brand: unset_if_empty(brand),
            exp_month: unset_if_empty(exp_month),
            exp_year: unset_if_empty(exp_year),
            code: unset_if_empty(code),
        },
        EditableData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
            company,
        } => DecryptedData::Identity {
            title: unset_if_empty(title),
            first_name: unset_if_empty(first_name),
            middle_name: unset_if_empty(middle_name),
            last_name: unset_if_empty(last_name),
            address1: unset_if_empty(address1),
            address2: unset_if_empty(address2),
            address3: unset_if_empty(address3),
            city: unset_if_empty(city),
            state: unset_if_empty(state),
            postal_code: unset_if_empty(postal_code),
            country: unset_if_empty(country),
            phone: unset_if_empty(phone),
            email: unset_if_empty(email),
            ssn: unset_if_empty(ssn),
            license_number: unset_if_empty(license_number),
            passport_number: unset_if_empty(passport_number),
            username: unset_if_empty(username),
            company: unset_if_empty(company),
        },
        EditableData::SecureNote => DecryptedData::SecureNote,
        EditableData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => DecryptedData::SshKey {
            private_key: unset_if_empty(private_key),
            public_key: unset_if_empty(public_key),
            fingerprint: unset_if_empty(fingerprint),
        },
        EditableData::BankAccount(values) => {
            DecryptedData::BankAccount(values.without_empty())
        }
        EditableData::DriversLicense(values) => {
            DecryptedData::DriversLicense(values.without_empty())
        }
        EditableData::Passport(values) => {
            DecryptedData::Passport(values.without_empty())
        }
        EditableData::Unknown { cipher_type } => DecryptedData::Unknown {
            cipher_type: *cipher_type,
        },
    };

    let identity = matches!(editable.data, EditableData::Identity { .. });
    let fields = editable
        .fields
        .iter()
        .map(|f| {
            let ty = f.ty.as_deref().and_then(|ty| parse_field_type(ty).ok());
            let (ty, linked_id) =
                parse_linked(f, ty, identity).unwrap_or((ty, None));
            DecryptedField {
                name: unset_if_empty(&f.name),
                value: unset_if_empty(&f.value),
                ty,
                linked_id,
            }
        })
        .collect();

    let notes = unset_if_empty(&editable.notes);

    (data, fields, notes)
}

// ===========================================================================
// TUI support
//
// Thin orchestration helpers used by the interactive `rbw tui` front-end. They
// deliberately live here so the encryption / API / save / sync logic stays in
// one place (shared with `edit`, `add`, and `remove`) instead of being
// re-implemented in the UI layer.
// ===========================================================================
