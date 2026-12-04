//! `rbw send receive URL`: open somebody else's Send. It talks to the
//! server's anonymous Send access API, so it needs no account, no login and
//! no unlocked vault. The decryption key is the part of the URL after the
//! `#`; it never reaches the server, and the Send's password (if any) is
//! hashed with it before it is sent.
use anyhow::{bail, Context as _};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use std::fmt::Write as _;
use zeroize::Zeroizing;

use crate::commands::Failure;
use crate::sends;

/// What a Send URL says: where the server is, which Send, and its key.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub api_base: String,
    pub access_id: String,
    pub seed: Vec<u8>,
}

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// The API a Send's web URL belongs to: Bitwarden's hosted servers have
/// separate API hosts, a self-hosted server serves its API under `/api`.
fn api_base(url: &url::Url) -> anyhow::Result<String> {
    let host = url.host_str().context("the Send URL has no host")?;
    for tld in ["com", "eu"] {
        let bitwarden = format!("bitwarden.{tld}");
        if host == bitwarden
            || host == format!("vault.{bitwarden}")
            || host == format!("send.{bitwarden}")
        {
            return Ok(format!("https://api.{bitwarden}"));
        }
    }
    let mut base = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        let _ = write!(base, ":{port}");
    }
    base.push_str("/api");
    Ok(base)
}

/// Splits `https://vault.example/#/send/ID/KEY` (the web vault's link) or
/// `https://send.bitwarden.com/#ID/KEY` (the short link).
pub fn parse_url(raw: &str) -> anyhow::Result<Target> {
    let url = url::Url::parse(raw.trim()).context("not a valid URL")?;
    if !matches!(url.scheme(), "https" | "http") {
        bail!("a Send URL starts with https://");
    }
    let fragment = url
        .fragment()
        .context("the Send URL has no key (the part after `#`)")?;
    let fragment = fragment.trim_start_matches('/');
    let fragment = fragment.strip_prefix("send/").unwrap_or(fragment);
    let mut parts = fragment.split('/');
    let (Some(access_id), Some(key), None) =
        (parts.next(), parts.next(), parts.next())
    else {
        bail!("the Send URL must end in #/send/ID/KEY");
    };
    if access_id.is_empty() || !access_id.chars().all(is_id_char) {
        bail!("the Send URL has an invalid Send ID");
    }
    let key = key
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    let seed = B64
        .decode(key)
        .ok()
        .filter(|seed| seed.len() == 16)
        .context("the Send URL has an invalid key (is the link cut off?)")?;
    Ok(Target {
        api_base: api_base(&url)?,
        access_id: access_id.to_string(),
        seed,
    })
}

/// The password as the server expects it: PBKDF2-SHA256 over the key
/// material, 100 000 rounds, in standard base64.
pub fn hash_password(password: &str, seed: &[u8]) -> anyhow::Result<String> {
    let mut hash = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
        password.as_bytes(),
        seed,
        100_000,
        hash.as_mut(),
    )
    .map_err(|_| anyhow::anyhow!("Send password derivation failed"))?;
    Ok(rbw::base64::encode(hash.as_ref()))
}

fn access_error(err: rbw::error::Error, had_password: bool) -> anyhow::Error {
    use rbw::error::Error;
    match err {
        Error::RequestFailed { status: 404 }
        | Error::RequestFailedWithBody { status: 404, .. } => {
            Failure::not_found(
                "no such Send (it may have expired, been deleted or reached \
                 its access limit)",
            )
        }
        Error::RequestUnauthorized
        | Error::RequestFailed { status: 401 }
        | Error::RequestFailedWithBody { status: 401, .. } => {
            if had_password {
                anyhow::anyhow!("the Send password is wrong")
            } else {
                anyhow::anyhow!(
                    "this Send is protected by a password; pass --password \
                     or --password-file"
                )
            }
        }
        Error::RequestFailedWithBody { status: 400, body }
            if body.to_lowercase().contains("password") =>
        {
            anyhow::anyhow!("the Send password is wrong")
        }
        err => anyhow::Error::new(err),
    }
}

fn sanitize_file_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim()
        .trim_start_matches('.');
    if base.is_empty() {
        "send".to_string()
    } else {
        base.to_string()
    }
}

fn write_file(
    path: &std::path::Path,
    bytes: &[u8],
    force: bool,
) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).mode(0o600);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "could not create {} (use --force to overwrite)",
            path.display()
        )
    })?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))
}

pub struct Options<'a> {
    pub url: &'a str,
    pub password: Option<&'a str>,
    pub output: Option<&'a std::path::Path>,
    pub force: bool,
    pub json: bool,
    pub api_url: Option<&'a str>,
}

pub fn receive(options: &Options<'_>) -> anyhow::Result<()> {
    use std::io::Write as _;

    let target = parse_url(options.url)?;
    let api_base = options.api_url.map_or_else(
        || target.api_base.clone(),
        |url| url.trim_end_matches('/').to_string(),
    );
    let client = rbw::api::Client::new(&api_base, &api_base, &api_base, None);
    let password = options
        .password
        .filter(|p| !p.is_empty())
        .map(|p| hash_password(p, &target.seed))
        .transpose()?;
    let had_password = password.is_some();
    let access = client
        .send_access(
            &format!("/sends/access/{}", target.access_id),
            password.as_deref(),
        )
        .map_err(|e| access_error(e, had_password))?;
    let keys = sends::derive(&target.seed)?;
    let name = sends::decrypt(&keys, &access["name"])?.unwrap_or_default();
    let is_file = access["type"].as_u64() == Some(1);

    let (content, file_name) = if is_file {
        let file_id = access["file"]["id"]
            .as_str()
            .context("the server sent no file for this Send")?;
        let send_id = access["id"]
            .as_str()
            .context("the server sent no ID for this Send")?;
        let file_name = sends::decrypt(&keys, &access["file"]["fileName"])?
            .unwrap_or_default();
        let download = client
            .send_access(
                &format!("/sends/{send_id}/access/file/{file_id}"),
                password.as_deref(),
            )
            .map_err(|e| access_error(e, had_password))?;
        let url = download["url"]
            .as_str()
            .context("the server sent no download link")?;
        let encrypted = client.download_attachment(url)?;
        let bytes = rbw::cipherstring::decrypt_file_data(&encrypted, &keys)?;
        (bytes, Some(file_name))
    } else {
        let text = sends::decrypt(&keys, &access["text"]["text"])?
            .unwrap_or_default();
        (text.into_bytes(), None)
    };

    // Where the content goes: a file Send is saved (under its own name in
    // the current directory unless --output says otherwise), a text Send
    // is printed. `--output -` forces stdout for either.
    let to_stdout = options.output.is_some_and(|p| p.as_os_str() == "-");
    let destination = match (options.output, &file_name) {
        (Some(_), _) if to_stdout => None,
        (Some(path), _) => Some(path.to_path_buf()),
        (None, Some(file_name)) => {
            Some(std::path::PathBuf::from(sanitize_file_name(file_name)))
        }
        (None, None) => None,
    };

    if let Some(path) = &destination {
        write_file(path, &content, options.force)?;
    }
    if options.json {
        let text = (!is_file)
            .then(|| String::from_utf8_lossy(&content).into_owned());
        let value = serde_json::json!({
            "name": name,
            "type": if is_file { "file" } else { "text" },
            "text": text,
            "fileName": file_name,
            "size": content.len(),
            "savedTo": destination.as_ref().map(|p| p.display().to_string()),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else if let Some(path) = &destination {
        eprintln!("Saved {} bytes to {}", content.len(), path.display());
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&content)?;
        if !is_file && !content.ends_with(b"\n") {
            stdout.write_all(b"\n")?;
        }
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn parses_web_vault_and_short_links() {
        let t = parse_url(&format!(
            "https://vault.bitwarden.com/#/send/abc-1_/{KEY}"
        ))
        .unwrap();
        assert_eq!(t.api_base, "https://api.bitwarden.com");
        assert_eq!(t.access_id, "abc-1_");
        assert_eq!(t.seed, vec![0u8; 16]);
        let t = parse_url(&format!("https://send.bitwarden.eu/#abc/{KEY}"))
            .unwrap();
        assert_eq!(t.api_base, "https://api.bitwarden.eu");
        let t = parse_url(&format!(
            "https://vault.example.org:8443/#/send/abc/{KEY}"
        ))
        .unwrap();
        assert_eq!(t.api_base, "https://vault.example.org:8443/api");
    }

    #[test]
    fn rejects_bad_links() {
        assert!(parse_url("not a url").is_err());
        assert!(parse_url("ftp://x.example/#/send/a/b").is_err());
        assert!(parse_url("https://x.example/").is_err());
        assert!(parse_url("https://x.example/#/send/abc").is_err());
        assert!(parse_url("https://x.example/#/send/abc/AAAA").is_err());
        assert!(parse_url(&format!("https://x.example/#/send/a b/{KEY}"))
            .is_err());
        assert!(parse_url(&format!("https://x.example/#/send/a/{KEY}/x"))
            .is_err());
    }

    #[test]
    fn password_hash_is_pbkdf2_of_the_key_material() {
        let seed = [7u8; 16];
        let a = hash_password("secret", &seed).unwrap();
        assert_eq!(a, hash_password("secret", &seed).unwrap());
        assert_ne!(a, hash_password("secret", &[8u8; 16]).unwrap());
        assert_ne!(a, hash_password("other", &seed).unwrap());
        assert_eq!(rbw::base64::decode(&a).unwrap().len(), 32);
    }

    #[test]
    fn file_names_cannot_escape_the_directory() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name(".bashrc"), "bashrc");
        assert_eq!(sanitize_file_name("a\\b.txt"), "b.txt");
        assert_eq!(sanitize_file_name(".."), "send");
    }
}
