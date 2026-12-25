//! Bank accounts, driver's licenses and passports.
//!
//! These items are nothing but a list of texts. Their fields are described here once ([`Kind`]);
//! everything that shows, edits, stores or sends them goes by that.

/// The item types of this shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    BankAccount,
    DriversLicense,
    Passport,
}

/// One field of a [`Kind`].
#[derive(Debug, PartialEq, Eq)]
pub struct Field {
    /// What rbw calls it (`account_number`), in its JSON and on the command
    /// line.
    pub name: &'static str,
    /// What the server and Bitwarden's exports call it (`accountNumber`).
    pub wire: &'static str,
    pub label: &'static str,
    /// Hidden until asked for, as in Bitwarden's own clients.
    pub secret: bool,
}

const fn text(
    name: &'static str,
    wire: &'static str,
    label: &'static str,
) -> Field {
    Field {
        name,
        wire,
        label,
        secret: false,
    }
}

const fn secret(
    name: &'static str,
    wire: &'static str,
    label: &'static str,
) -> Field {
    Field {
        name,
        wire,
        label,
        secret: true,
    }
}

const BANK_ACCOUNT: &[Field] = &[
    text("bank_name", "bankName", "Bank"),
    text("name_on_account", "nameOnAccount", "Holder"),
    text("account_type", "accountType", "Kind"),
    secret("account_number", "accountNumber", "Account no."),
    text("routing_number", "routingNumber", "Routing no."),
    text("branch_number", "branchNumber", "Branch no."),
    secret("pin", "pin", "PIN"),
    secret("swift_code", "swiftCode", "SWIFT/BIC"),
    secret("iban", "iban", "IBAN"),
    text("bank_contact_phone", "bankContactPhone", "Bank phone"),
];

const DRIVERS_LICENSE: &[Field] = &[
    text("first_name", "firstName", "First name"),
    text("middle_name", "middleName", "Middle name"),
    text("last_name", "lastName", "Last name"),
    text("date_of_birth", "dateOfBirth", "Born"),
    secret("license_number", "licenseNumber", "License no."),
    text("issuing_country", "issuingCountry", "Country"),
    text("issuing_state", "issuingState", "State"),
    text("issue_date", "issueDate", "Issued"),
    text("expiration_date", "expirationDate", "Expires"),
    text("issuing_authority", "issuingAuthority", "Authority"),
    text("license_class", "licenseClass", "Class"),
];

const PASSPORT: &[Field] = &[
    text("surname", "surname", "Surname"),
    text("given_name", "givenName", "Given name"),
    text("date_of_birth", "dateOfBirth", "Born"),
    text("sex", "sex", "Sex"),
    text("birth_place", "birthPlace", "Birth place"),
    text("nationality", "nationality", "Nationality"),
    text("issuing_country", "issuingCountry", "Country"),
    secret("passport_number", "passportNumber", "Passport no."),
    text("passport_type", "passportType", "Kind"),
    secret(
        "national_identification_number",
        "nationalIdentificationNumber",
        "National ID",
    ),
    text("issuing_authority", "issuingAuthority", "Authority"),
    text("issue_date", "issueDate", "Issued"),
    text("expiration_date", "expirationDate", "Expires"),
];

impl Kind {
    pub const ALL: [Self; 3] =
        [Self::BankAccount, Self::DriversLicense, Self::Passport];

    /// The server's number for the item type.
    pub const fn number(self) -> u32 {
        match self {
            Self::BankAccount => 6,
            Self::DriversLicense => 7,
            Self::Passport => 8,
        }
    }

    pub fn from_number(number: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.number() == number)
    }

    pub const fn fields(self) -> &'static [Field] {
        match self {
            Self::BankAccount => BANK_ACCOUNT,
            Self::DriversLicense => DRIVERS_LICENSE,
            Self::Passport => PASSPORT,
        }
    }

    /// The type's name in rbw's JSON and on the command line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BankAccount => "bank_account",
            Self::DriversLicense => "drivers_license",
            Self::Passport => "passport",
        }
    }

    /// The type's name in `rbw get --json`.
    pub const fn pascal(self) -> &'static str {
        match self {
            Self::BankAccount => "BankAccount",
            Self::DriversLicense => "DriversLicense",
            Self::Passport => "Passport",
        }
    }

    /// The property of an item the server keeps the fields in.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::BankAccount => "bankAccount",
            Self::DriversLicense => "driversLicense",
            Self::Passport => "passport",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::BankAccount => "Bank account",
            Self::DriversLicense => "Driver's license",
            Self::Passport => "Passport",
        }
    }

    /// The field whose value `rbw get` prints when none is named.
    pub const fn main_fields(self) -> &'static [&'static str] {
        match self {
            Self::BankAccount => &["iban", "account_number"],
            Self::DriversLicense => &["license_number"],
            Self::Passport => &["passport_number"],
        }
    }

    /// The field called `name`, by either of its names, in any case.
    pub fn field(self, name: &str) -> Option<&'static Field> {
        self.fields().iter().find(|field| {
            field.name.eq_ignore_ascii_case(name)
                || field.wire.eq_ignore_ascii_case(name)
        })
    }

    /// The fields [`Self::subtitle`] is made of.
    pub const fn subtitle_fields(self) -> &'static [&'static str] {
        match self {
            Self::BankAccount => &["bank_name"],
            Self::DriversLicense => {
                &["first_name", "last_name", "issuing_state"]
            }
            Self::Passport => &["given_name", "surname", "issuing_country"],
        }
    }

    /// What tells one such item from another in a list, like a login's
    /// username. `value` gives a field's text.
    pub fn subtitle(
        self,
        value: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let join = |names: &[&str]| {
            let parts: Vec<String> = names
                .iter()
                .filter_map(|name| value(name))
                .filter(|part| !part.is_empty())
                .collect();
            (!parts.is_empty()).then(|| parts.join(" "))
        };
        match self.subtitle_fields() {
            [name @ .., place] if !name.is_empty() => {
                match (join(name), value(place).filter(|p| !p.is_empty())) {
                    (Some(name), Some(place)) => {
                        Some(format!("{name}, {place}"))
                    }
                    (name, place) => name.or(place),
                }
            }
            names => join(names),
        }
    }
}

/// The fields of an item that have a value, by [`Field::name`]. Encrypted or
/// not, depending on where it is.
#[derive(serde::Serialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(transparent)]
pub struct Values(std::collections::BTreeMap<String, String>);

// `null` stands for a field without a value, as in the other item types.
impl<'de> serde::Deserialize<'de> for Values {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        std::collections::BTreeMap::<String, Option<String>>::deserialize(
            deserializer,
        )
        .map(|map| {
            Self(
                map.into_iter()
                    .filter_map(|(name, value)| Some((name, value?)))
                    .collect(),
            )
        })
    }
}

/// Reads [`Values`] that share an object with other things, as in rbw's
/// exports: whatever isn't a field of a [`Kind`] is left alone.
pub fn deserialize_flattened<'de, D>(
    deserializer: D,
) -> std::result::Result<Values, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let map =
        std::collections::BTreeMap::<String, serde_json::Value>::deserialize(
            deserializer,
        )?;
    Ok(map
        .into_iter()
        .filter(|(name, _)| {
            Kind::ALL
                .iter()
                .flat_map(|kind| kind.fields())
                .any(|field| field.name == name)
        })
        .filter_map(|(name, value)| match value {
            serde_json::Value::String(value) => Some((name, value)),
            _ => None,
        })
        .collect())
}

impl Values {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// An empty value removes the field.
    pub fn set(&mut self, name: &str, value: String) {
        if value.is_empty() {
            self.0.remove(name);
        } else {
            self.0.insert(name.to_string(), value);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(name, value)| (&**name, &**value))
    }

    /// The fields of `kind` that have a value, in the order they are shown.
    pub fn fields(
        &self,
        kind: Kind,
    ) -> impl Iterator<Item = (&'static Field, &str)> {
        kind.fields()
            .iter()
            .filter_map(|field| Some((field, self.get(field.name)?)))
    }

    /// The values of the fields that are hidden by default.
    pub fn secrets(&self, kind: Kind) -> impl Iterator<Item = &str> {
        self.fields(kind)
            .filter(|(field, _)| field.secret)
            .map(|(_, value)| value)
    }

    /// Without the empty values.
    #[must_use]
    pub fn without_empty(&self) -> Self {
        self.iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    /// A name `kind` has no field for: its value would get lost.
    pub fn unknown_field(&self, kind: Kind) -> Option<&str> {
        self.0
            .keys()
            .map(String::as_str)
            .find(|name| !kind.fields().iter().any(|f| f.name == *name))
    }

    /// From the object the server or an export has for the item.
    pub fn from_wire(kind: Kind, value: &serde_json::Value) -> Self {
        let get = |wire: &str| {
            value.as_object()?.iter().find_map(|(name, value)| {
                name.eq_ignore_ascii_case(wire).then(|| value.as_str())?
            })
        };
        kind.fields()
            .iter()
            .filter_map(|field| {
                let value = get(field.wire).filter(|v| !v.is_empty())?;
                Some((field.name.to_string(), value.to_string()))
            })
            .collect()
    }

    /// The object to send to the server or to write to an export: every
    /// field of `kind`, `null` for those without a value.
    pub fn to_wire(&self, kind: Kind) -> serde_json::Value {
        kind.fields()
            .iter()
            .map(|field| {
                (
                    field.wire.to_string(),
                    self.get(field.name)
                        .map_or(serde_json::Value::Null, Into::into),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

impl FromIterator<(String, String)> for Values {
    fn from_iter<T: IntoIterator<Item = (String, String)>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// For an enum with a variant for each [`Kind`] that holds its [`Values`].
#[macro_export]
macro_rules! document_variants {
    ($enum:ident) => {
        impl $enum {
            pub fn from_document(
                kind: $crate::document::Kind,
                values: $crate::document::Values,
            ) -> Self {
                use $crate::document::Kind;
                match kind {
                    Kind::BankAccount => Self::BankAccount(values),
                    Kind::DriversLicense => Self::DriversLicense(values),
                    Kind::Passport => Self::Passport(values),
                }
            }

            pub const fn document(
                &self,
            ) -> Option<($crate::document::Kind, &$crate::document::Values)>
            {
                use $crate::document::Kind;
                match self {
                    Self::BankAccount(v) => Some((Kind::BankAccount, v)),
                    Self::DriversLicense(v) => {
                        Some((Kind::DriversLicense, v))
                    }
                    Self::Passport(v) => Some((Kind::Passport, v)),
                    _ => None,
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_are_the_names_in_camel_case() {
        for kind in Kind::ALL {
            for field in kind.fields() {
                let mut camel = String::new();
                let mut upper = false;
                for c in field.name.chars() {
                    if c == '_' {
                        upper = true;
                    } else if upper {
                        camel.push(c.to_ascii_uppercase());
                        upper = false;
                    } else {
                        camel.push(c);
                    }
                }
                assert_eq!(field.wire, camel);
            }
            for name in kind.main_fields() {
                assert!(kind.field(name).is_some());
            }
            assert_eq!(Kind::from_number(kind.number()), Some(kind));
        }
        assert_eq!(Kind::from_number(5), None);
    }

    #[test]
    fn values_survive_the_wire_format() {
        for kind in Kind::ALL {
            let values: Values = kind
                .fields()
                .iter()
                .map(|f| (f.name.to_string(), format!("value of {}", f.name)))
                .collect();
            let wire = values.to_wire(kind);
            assert_eq!(wire.as_object().unwrap().len(), kind.fields().len());
            assert_eq!(Values::from_wire(kind, &wire), values);
        }
        // Older servers' spelling; empty and missing values are none.
        let values = Values::from_wire(
            Kind::BankAccount,
            &serde_json::json!({"Iban": "x", "pin": null, "bankName": ""}),
        );
        assert_eq!(values.iter().collect::<Vec<_>>(), [("iban", "x")]);
        assert!(values.to_wire(Kind::BankAccount)["pin"].is_null());
    }

    #[test]
    fn subtitles_are_those_of_the_bitwarden_clients() {
        let of = |kind: Kind, values: &[(&str, &str)]| {
            let values: Values = values
                .iter()
                .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
                .collect();
            kind.subtitle(|name| values.get(name).map(str::to_string))
        };
        let license = [
            ("first_name", "Jane"),
            ("last_name", "Smith"),
            ("issuing_state", "CA"),
        ];
        assert_eq!(
            of(Kind::DriversLicense, &license).as_deref(),
            Some("Jane Smith, CA")
        );
        assert_eq!(
            of(Kind::Passport, &[("surname", "Smith")]).as_deref(),
            Some("Smith")
        );
        assert_eq!(of(Kind::BankAccount, &[("pin", "1")]), None);
    }
}
