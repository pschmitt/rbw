use crate::prelude::*;

pub async fn register(
    email: &str,
    apikey: crate::locked::ApiKey,
) -> Result<()> {
    let (client, _account) = api_client_async().await?;
    let config = crate::config::Config::load_async().await?;

    client
        .register(email, &crate::config::device_id(&config).await?, &apikey)
        .await?;

    Ok(())
}

pub async fn login(
    email: &str,
    password: crate::locked::Password,
    two_factor_token: Option<&str>,
    two_factor_provider: Option<crate::api::TwoFactorProviderType>,
) -> Result<(
    String,
    String,
    crate::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let (client, account) = api_client_async().await?;
    let config = crate::config::Config::load_async().await?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;

    let identity = crate::identity::Identity::new(
        email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    let sso_id = account
        .sso_id
        .as_ref()
        .map(crate::config::SecretString::resolve)
        .transpose()?;
    let (access_token, refresh_token, protected_key) = client
        .login(
            email,
            sso_id.as_deref(),
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            two_factor_token,
            two_factor_provider,
        )
        .await?;

    Ok((
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    ))
}

pub async fn send_two_factor_email(
    email: &str,
    sso_email_2fa_session_token: &str,
) -> Result<()> {
    let (client, _account) = api_client_async().await?;
    let config = crate::config::Config::load_async().await?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
            sso_email_2fa_session_token,
        )
        .await
}

pub fn unlock<S: std::hash::BuildHasher>(
    email: &str,
    password: &crate::locked::Password,
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
    crate::locked::PrivateKey,
)> {
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let protected_key =
        crate::cipherstring::CipherString::new(protected_key)?;
    let key = match protected_key.unwrap_key(&identity.keys) {
        Ok(key) => key,
        Err(Error::InvalidMac) => {
            return Err(Error::IncorrectPassword {
                message: "Password is incorrect. Try again.".to_string(),
            })
        }
        Err(e) => return Err(e),
    };

    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(&key)?,
    );

    let org_keys = decrypt_org_keys(&private_key, protected_org_keys)?;

    Ok((key, org_keys, private_key))
}

// Decrypts every org key in `protected_org_keys` using `private_key` (the
// account's own RSA private key, itself only decryptable with the master
// password -- see `unlock`). Also called after every `sync`, using the
// private key retained in the agent's in-memory state from the original
// unlock, so a newly created/joined org's key becomes usable immediately
// instead of only after the next full lock+unlock cycle.
pub fn decrypt_org_keys<S: std::hash::BuildHasher>(
    private_key: &crate::locked::PrivateKey,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<std::collections::HashMap<String, crate::locked::Keys>> {
    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        // A key in a format rbw can't read (e.g. one for a post-quantum key
        // pair) only affects that organization's items.
        match crate::cipherstring::CipherString::new(protected_org_key)
            .and_then(|key| key.decrypt_locked_asymmetric(private_key))
        {
            Ok(key) => {
                org_keys
                    .insert(org_id.clone(), crate::locked::Keys::new(key));
            }
            Err(e) => {
                log::warn!("can't decrypt the key of org {org_id}: {e}");
            }
        }
    }
    Ok(org_keys)
}

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<RefreshedTokens>, crate::api::Synced)> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            Box::pin(async move { sync_once(&access_token).await })
        },
    )
    .await
}

async fn sync_once(access_token: &str) -> Result<crate::api::Synced> {
    let (client, _) = api_client_async().await?;
    client.sync(access_token).await
}

pub async fn purge_vault(
    access_token: &str,
    refresh_token: &str,
    master_password_hash: &crate::locked::PasswordHash,
) -> Result<Option<RefreshedTokens>> {
    let hash = crate::base64::encode(master_password_hash.hash());
    let (tokens, ()) = with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let hash = hash.clone();
            Box::pin(
                async move { purge_vault_once(&access_token, &hash).await },
            )
        },
    )
    .await?;
    Ok(tokens)
}

async fn purge_vault_once(
    access_token: &str,
    master_password_hash: &str,
) -> Result<()> {
    let (client, _) = api_client_async().await?;
    client.purge_vault(access_token, master_password_hash).await
}

// KDF settings as sent by `rbw security` (Argon2id memory is in MiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfSettings {
    pub kdf: crate::api::KdfType,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

impl KdfSettings {
    fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "kdfType": self.kdf.number(),
            "iterations": self.iterations,
            "memory": self.memory,
            "parallelism": self.parallelism,
        })
    }
}

// The new master password's authentication hash and user key wrapped with
// its master key, in both the current (`authenticationData`/`unlockData`)
// and the legacy (`newMasterPasswordHash`/`key`) request shapes, so
// older servers that only know the latter keep working.
fn new_master_password_fields(
    email: &str,
    kdf: KdfSettings,
    new_master_password_hash: &crate::locked::PasswordHash,
    key: &str,
) -> serde_json::Map<String, serde_json::Value> {
    let new_hash = crate::base64::encode(new_master_password_hash.hash());
    let serde_json::Value::Object(map) = serde_json::json!({
        "authenticationData": {
            "salt": email,
            "kdf": kdf.to_json(),
            "masterPasswordAuthenticationHash": new_hash,
        },
        "unlockData": {
            "salt": email,
            "kdf": kdf.to_json(),
            "masterKeyWrappedUserKey": key,
        },
        "newMasterPasswordHash": new_hash,
        "key": key,
    }) else {
        unreachable!()
    };
    map
}

// `POST /accounts/password`. `email` is the KDF salt, i.e. trimmed and
// lowercased (`Identity::email`). The server replaces the hint wholesale,
// so `None` clears an existing one.
pub fn change_password_body(
    master_password_hash: &crate::locked::PasswordHash,
    email: &str,
    kdf: KdfSettings,
    new_master_password_hash: &crate::locked::PasswordHash,
    key: &str,
    hint: Option<&str>,
) -> serde_json::Value {
    let mut body =
        new_master_password_fields(email, kdf, new_master_password_hash, key);
    body.insert(
        "masterPasswordHash".to_string(),
        crate::base64::encode(master_password_hash.hash()).into(),
    );
    body.insert("masterPasswordHint".to_string(), hint.into());
    body.into()
}

// `POST /accounts/kdf`: the same password, re-derived with new `kdf`
// settings (also sent in the legacy top-level shape).
pub fn change_kdf_body(
    master_password_hash: &crate::locked::PasswordHash,
    email: &str,
    kdf: KdfSettings,
    new_master_password_hash: &crate::locked::PasswordHash,
    key: &str,
) -> serde_json::Value {
    let mut body =
        new_master_password_fields(email, kdf, new_master_password_hash, key);
    body.insert(
        "masterPasswordHash".to_string(),
        crate::base64::encode(master_password_hash.hash()).into(),
    );
    body.insert("kdf".to_string(), kdf.kdf.number().into());
    body.insert("kdfIterations".to_string(), kdf.iterations.into());
    body.insert("kdfMemory".to_string(), kdf.memory.into());
    body.insert("kdfParallelism".to_string(), kdf.parallelism.into());
    body.into()
}

// `POST /accounts/key-management/rotate-user-account-keys`. The server
// requires every personal cipher, folder and send (and every emergency
// access grant and account recovery enrollment, which `rbw` refuses to
// rotate past) to be included, so an incomplete rotation is rejected
// rather than half-applied. The KDF settings and email can't change here,
// but the password can: `new_master_password_hash`/`key` may come from a
// new password.
pub fn rotate_user_key_body(
    master_password_hash: &crate::locked::PasswordHash,
    email: &str,
    kdf: KdfSettings,
    new_master_password_hash: &crate::locked::PasswordHash,
    key: &str,
    public_key: &str,
    vault: &crate::rotate::RotatedVault,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "oldMasterKeyAuthenticationHash":
            crate::base64::encode(master_password_hash.hash()),
        "accountUnlockData": {
            "masterPasswordUnlockData": {
                "kdfType": kdf.kdf.number(),
                "kdfIterations": kdf.iterations,
                "kdfMemory": kdf.memory,
                "kdfParallelism": kdf.parallelism,
                "email": email,
                "masterKeyAuthenticationHash":
                    crate::base64::encode(new_master_password_hash.hash()),
                "masterKeyEncryptedUserKey": key,
            },
            "emergencyAccessUnlockData": [],
            "organizationAccountRecoveryUnlockData": [],
            "passkeyUnlockData": [],
            "deviceKeyUnlockData": [],
        },
        "accountKeys": {
            "userKeyEncryptedAccountPrivateKey": vault.private_key,
            "accountPublicKey": public_key,
        },
        "accountData": vault.account_data(),
    });
    if let Some(v2) = &vault.v2 {
        let keys = v2.to_json(&vault.private_key, public_key);
        if let (Some(body), Some(keys)) =
            (body["accountKeys"].as_object_mut(), keys.as_object())
        {
            body.extend(keys.clone());
        }
        body["accountUnlockData"]["masterPasswordUnlockData"]
            ["containedKeyId"] = v2.new_key_id.clone().into();
        body["oldUserKeyId"] = v2.old_key_id.clone().into();
        body["newUserKeyId"] = v2.new_key_id.clone().into();
    }
    body
}

// `POST /accounts/key-management/rotate-user-keys`, which upgrades an
// account to V2 encryption when it gets an upgrade token. Other sessions
// stay logged in, and get to the new key with that token.
pub fn upgrade_encryption_body(
    email: &str,
    kdf: KdfSettings,
    key: &str,
    public_key: &str,
    vault: &crate::rotate::RotatedVault,
    v2: &crate::rotate::V2Keys,
    token: &crate::api::UpgradeToken,
) -> serde_json::Value {
    serde_json::json!({
        "wrappedAccountCryptographicState":
            v2.to_json(&vault.private_key, public_key),
        "unlockData": {
            "emergencyAccessUnlockData": [],
            "organizationAccountRecoveryUnlockData": [],
            "passkeyUnlockData": [],
            "deviceKeyUnlockData": [],
            "v2UpgradeToken": token,
        },
        "accountData": vault.account_data(),
        "unlockMethodData": {
            // the master password
            "unlockMethod": 1,
            "masterPasswordUnlockData": {
                "salt": email,
                "kdf": kdf.to_json(),
                "masterKeyWrappedUserKey": key,
                "containedKeyId": v2.new_key_id,
            },
            "keyConnectorKeyWrappedUserKey": null,
        },
        "oldUserKeyId": v2.old_key_id,
        "newUserKeyId": v2.new_key_id,
    })
}

pub async fn post_master_key_change(
    access_token: &str,
    refresh_token: &str,
    path: &str,
    body: serde_json::Value,
) -> Result<Option<RefreshedTokens>> {
    let (tokens, ()) = with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let path = path.to_string();
            let body = body.clone();
            Box::pin(async move {
                let (client, _) = api_client_async().await?;
                client
                    .post_master_key_change(&access_token, &path, &body)
                    .await
            })
        },
    )
    .await?;
    Ok(tokens)
}

pub async fn get_json(
    access_token: &str,
    refresh_token: &str,
    path: &str,
) -> Result<(Option<RefreshedTokens>, serde_json::Value)> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let path = path.to_string();
            Box::pin(async move {
                let (client, _) = api_client_async().await?;
                client.get_json(&access_token, &path).await
            })
        },
    )
    .await
}

pub async fn delete_org(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    master_password_hash: &crate::locked::PasswordHash,
) -> Result<Option<RefreshedTokens>> {
    let hash = crate::base64::encode(master_password_hash.hash());
    let (tokens, ()) = with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let org_id = org_id.to_string();
            let hash = hash.clone();
            Box::pin(async move {
                delete_org_once(&access_token, &org_id, &hash).await
            })
        },
    )
    .await?;
    Ok(tokens)
}

async fn delete_org_once(
    access_token: &str,
    org_id: &str,
    master_password_hash: &str,
) -> Result<()> {
    let (client, _) = api_client_async().await?;
    client
        .delete_org(access_token, org_id, master_password_hash)
        .await
}

pub async fn create_org(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    billing_email: &str,
    encrypted_key: &str,
    encrypted_collection_name: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let name = name.to_string();
            let billing_email = billing_email.to_string();
            let encrypted_key = encrypted_key.to_string();
            let encrypted_collection_name =
                encrypted_collection_name.to_string();
            Box::pin(async move {
                create_org_once(
                    &access_token,
                    &name,
                    &billing_email,
                    &encrypted_key,
                    &encrypted_collection_name,
                )
                .await
            })
        },
    )
    .await
}

async fn create_org_once(
    access_token: &str,
    name: &str,
    billing_email: &str,
    encrypted_key: &str,
    encrypted_collection_name: &str,
) -> Result<String> {
    let (client, _) = api_client_async().await?;
    client
        .create_org(
            access_token,
            name,
            billing_email,
            encrypted_key,
            encrypted_collection_name,
        )
        .await
}

pub fn add(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> Result<(Option<RefreshedTokens>, String)> {
    add_with_reprompt(
        access_token,
        refresh_token,
        name,
        data,
        fields,
        notes,
        folder_id,
        false,
    )
}

// `add`, creating the item with master password reprompt on or off.
pub fn add_with_reprompt(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    reprompt: bool,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.add_with_reprompt(
            access_token,
            name,
            data,
            fields,
            notes,
            folder_id,
            reprompt,
        )
    })
}

// `add_with_reprompt`, creating the item in organization `org_id`'s
// collections `collection_ids` (at least one; the fields encrypted with the
// organization's key) instead of the personal vault.
#[allow(clippy::too_many_arguments)]
pub fn add_to_collections(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    reprompt: bool,
    org_id: &str,
    collection_ids: &[String],
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.add_in(
            access_token,
            name,
            data,
            fields,
            notes,
            folder_id,
            reprompt,
            Some((org_id, collection_ids)),
        )
    })
}

// One cipher to bulk-create via `import_ciphers`/`import_organization_ciphers`.
// `folder_id`/`collection_ids` must already be existing, resolved-or-
// created ids -- neither bulk endpoint is asked to create a new folder or
// collection, since that needs the caller's own dedup/reuse bookkeeping
// (and, for a new collection, elevated org permissions rbw doesn't assume).
pub struct ImportCipherEntry {
    pub name: String,
    pub data: crate::db::EntryData,
    pub fields: Vec<crate::db::Field>,
    pub notes: Option<String>,
    pub history: Vec<crate::db::HistoryEntry>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub reprompt: bool,
    pub favorite: bool,
}

pub fn import_ciphers(
    access_token: &str,
    refresh_token: &str,
    entries: &[ImportCipherEntry],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.import_ciphers(access_token, entries)
    })
}

pub fn import_organization_ciphers(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    entries: &[ImportCipherEntry],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.import_organization_ciphers(access_token, org_id, entries)
    })
}

pub fn edit(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    org_id: Option<&str>,
    key: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    meta: &crate::db::CipherWriteMeta<'_>,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        edit_once(
            access_token,
            id,
            org_id,
            key,
            name,
            data,
            fields,
            notes,
            folder_uuid,
            history,
            meta,
        )
    })
}

fn edit_once(
    access_token: &str,
    id: &str,
    org_id: Option<&str>,
    key: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    meta: &crate::db::CipherWriteMeta<'_>,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.edit(
        access_token,
        id,
        org_id,
        key,
        name,
        data,
        fields,
        notes,
        folder_uuid,
        history,
        meta,
    )?;
    Ok(())
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_once(access_token, id)
    })
}

fn remove_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove(access_token, id)?;
    Ok(())
}

pub fn delete_permanently(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        delete_permanently_once(access_token, id)
    })
}

fn delete_permanently_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.delete_permanently(access_token, id)?;
    Ok(())
}

pub fn archive(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        archive_once(access_token, id)
    })
}

fn archive_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.archive(access_token, id)?;
    Ok(())
}

pub fn unarchive(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        unarchive_once(access_token, id)
    })
}

fn unarchive_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.unarchive(access_token, id)?;
    Ok(())
}

pub fn archive_multiple(
    access_token: &str,
    refresh_token: &str,
    ids: &[String],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        archive_multiple_once(access_token, ids)
    })
}

fn archive_multiple_once(access_token: &str, ids: &[String]) -> Result<()> {
    let (client, _) = api_client()?;
    client.archive_multiple(access_token, ids)?;
    Ok(())
}

pub fn unarchive_multiple(
    access_token: &str,
    refresh_token: &str,
    ids: &[String],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        unarchive_multiple_once(access_token, ids)
    })
}

fn unarchive_multiple_once(access_token: &str, ids: &[String]) -> Result<()> {
    let (client, _) = api_client()?;
    client.unarchive_multiple(access_token, ids)?;
    Ok(())
}

pub fn restore(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        restore_once(access_token, id)
    })
}

fn restore_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.restore(access_token, id)?;
    Ok(())
}

pub fn restore_multiple(
    access_token: &str,
    refresh_token: &str,
    ids: &[String],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        restore_multiple_once(access_token, ids)
    })
}

fn restore_multiple_once(access_token: &str, ids: &[String]) -> Result<()> {
    let (client, _) = api_client()?;
    client.restore_multiple(access_token, ids)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn share(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    org_id: &str,
    key: Option<&str>,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_uuid: Option<&str>,
    history: &[crate::db::HistoryEntry],
    meta: &crate::db::CipherWriteMeta<'_>,
    attachments: &[crate::db::SharedAttachment],
    collection_ids: &[String],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.share(
            id,
            access_token,
            Some(org_id),
            key,
            name,
            data,
            fields,
            notes,
            folder_uuid,
            history,
            meta,
            attachments,
            collection_ids,
        )?;
        Ok(())
    })
}

pub fn edit_collections(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    collection_ids: &[String],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        edit_collections_once(access_token, id, collection_ids)
    })
}

fn edit_collections_once(
    access_token: &str,
    id: &str,
    collection_ids: &[String],
) -> Result<()> {
    let (client, _) = api_client()?;
    client.edit_collections(access_token, id, collection_ids)?;
    Ok(())
}

pub fn attachment_url(
    access_token: &str,
    refresh_token: &str,
    cipher_id: &str,
    attachment_id: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        attachment_url_once(access_token, cipher_id, attachment_id)
    })
}

fn attachment_url_once(
    access_token: &str,
    cipher_id: &str,
    attachment_id: &str,
) -> Result<String> {
    let (client, _) = api_client()?;
    client.attachment_url(access_token, cipher_id, attachment_id)
}

pub fn download_attachment(url: &str) -> Result<Vec<u8>> {
    let (client, _) = api_client()?;
    client.download_attachment(url)
}

pub fn delete_attachment(
    access_token: &str,
    refresh_token: &str,
    cipher_id: &str,
    attachment_id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        delete_attachment_once(access_token, cipher_id, attachment_id)
    })
}

fn delete_attachment_once(
    access_token: &str,
    cipher_id: &str,
    attachment_id: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.delete_attachment(access_token, cipher_id, attachment_id)
}

pub fn create_attachment(
    access_token: &str,
    refresh_token: &str,
    cipher_id: &str,
    encrypted_filename: &str,
    encrypted_key: &str,
    encrypted_data: &[u8],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_attachment_once(
            access_token,
            cipher_id,
            encrypted_filename,
            encrypted_key,
            encrypted_data.to_vec(),
        )
    })
}

fn create_attachment_once(
    access_token: &str,
    cipher_id: &str,
    encrypted_filename: &str,
    encrypted_key: &str,
    encrypted_data: Vec<u8>,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.create_attachment(
        access_token,
        cipher_id,
        encrypted_filename,
        encrypted_key,
        encrypted_data,
    )?;
    Ok(())
}

pub fn rename_org(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    name: &str,
    billing_email: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        rename_org_once(access_token, org_id, name, billing_email)
    })
}

fn rename_org_once(
    access_token: &str,
    org_id: &str,
    name: &str,
    billing_email: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.rename_org(access_token, org_id, name, billing_email)?;
    Ok(())
}

pub fn rename_collection(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    collection_id: &str,
    encrypted_name: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        rename_collection_once(
            access_token,
            org_id,
            collection_id,
            encrypted_name,
        )
    })
}

fn rename_collection_once(
    access_token: &str,
    org_id: &str,
    collection_id: &str,
    encrypted_name: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.rename_collection(
        access_token,
        org_id,
        collection_id,
        encrypted_name,
    )?;
    Ok(())
}

pub fn create_collection(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    encrypted_name: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_collection_once(access_token, org_id, encrypted_name)
    })
}

fn create_collection_once(
    access_token: &str,
    org_id: &str,
    encrypted_name: &str,
) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_collection(access_token, org_id, encrypted_name)
}

pub fn delete_collection(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    collection_id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        delete_collection_once(access_token, org_id, collection_id)
    })
}

fn delete_collection_once(
    access_token: &str,
    org_id: &str,
    collection_id: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.delete_collection(access_token, org_id, collection_id)
}

pub fn org_users(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
) -> Result<(Option<RefreshedTokens>, Vec<crate::api::OrgUser>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        org_users_once(access_token, org_id)
    })
}

fn org_users_once(
    access_token: &str,
    org_id: &str,
) -> Result<Vec<crate::api::OrgUser>> {
    let (client, _) = api_client()?;
    client.org_users(access_token, org_id)
}

pub fn invite_org_user(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    email: &str,
    role: i32,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        invite_org_user_once(access_token, org_id, email, role)
    })
}

fn invite_org_user_once(
    access_token: &str,
    org_id: &str,
    email: &str,
    role: i32,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.invite_org_user(access_token, org_id, email, role)
}

pub fn remove_org_user(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    user_id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_org_user_once(access_token, org_id, user_id)
    })
}

fn remove_org_user_once(
    access_token: &str,
    org_id: &str,
    user_id: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove_org_user(access_token, org_id, user_id)
}

pub fn accept_org_invite(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    user_id: &str,
    token: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        accept_org_invite_once(access_token, org_id, user_id, token)
    })
}

fn accept_org_invite_once(
    access_token: &str,
    org_id: &str,
    user_id: &str,
    token: &str,
) -> Result<()> {
    let (client, _) = api_client()?;
    client.accept_org_invite(access_token, org_id, user_id, token)
}

pub fn user_public_key(
    access_token: &str,
    refresh_token: &str,
    user_id: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        user_public_key_once(access_token, user_id)
    })
}

fn user_public_key_once(access_token: &str, user_id: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.user_public_key(access_token, user_id)
}

pub async fn confirm_org_user(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    user_id: &str,
    encrypted_key: &str,
) -> Result<Option<RefreshedTokens>> {
    let (tokens, ()) = with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        move |access_token| {
            let access_token = access_token.to_string();
            let org_id = org_id.to_string();
            let user_id = user_id.to_string();
            let encrypted_key = encrypted_key.to_string();
            Box::pin(async move {
                confirm_org_user_once(
                    &access_token,
                    &org_id,
                    &user_id,
                    &encrypted_key,
                )
                .await
            })
        },
    )
    .await?;
    Ok(tokens)
}

async fn confirm_org_user_once(
    access_token: &str,
    org_id: &str,
    user_id: &str,
    encrypted_key: &str,
) -> Result<()> {
    let (client, _) = api_client_async().await?;
    client
        .confirm_org_user(access_token, org_id, user_id, encrypted_key)
        .await
}

pub fn collections_details(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
) -> Result<(Option<RefreshedTokens>, Vec<crate::api::CollectionDetail>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        collections_details_once(access_token, org_id)
    })
}

fn collections_details_once(
    access_token: &str,
    org_id: &str,
) -> Result<Vec<crate::api::CollectionDetail>> {
    let (client, _) = api_client()?;
    client.collections_details(access_token, org_id)
}

pub fn set_collection_users(
    access_token: &str,
    refresh_token: &str,
    org_id: &str,
    collection_id: &str,
    encrypted_name: &str,
    external_id: Option<&str>,
    groups: &[serde_json::Value],
    users: &[crate::api::CollectionUser],
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        set_collection_users_once(
            access_token,
            org_id,
            collection_id,
            encrypted_name,
            external_id,
            groups,
            users,
        )
    })
}

fn set_collection_users_once(
    access_token: &str,
    org_id: &str,
    collection_id: &str,
    encrypted_name: &str,
    external_id: Option<&str>,
    groups: &[serde_json::Value],
    users: &[crate::api::CollectionUser],
) -> Result<()> {
    let (client, _) = api_client()?;
    client.set_collection_users(
        access_token,
        org_id,
        collection_id,
        encrypted_name,
        external_id,
        groups,
        users,
    )
}

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<RefreshedTokens>, Vec<(String, String)>)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        list_folders_once(access_token)
    })
}

fn list_folders_once(access_token: &str) -> Result<Vec<(String, String)>> {
    let (client, _) = api_client()?;
    client.folders(access_token)
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> Result<(Option<RefreshedTokens>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_folder_once(access_token, name)
    })
}

fn create_folder_once(access_token: &str, name: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_folder(access_token, name)
}

pub fn rename_folder(
    access_token: &str,
    refresh_token: &str,
    folder_id: &str,
    encrypted_name: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.rename_folder(access_token, folder_id, encrypted_name)
    })
}

pub fn delete_folder(
    access_token: &str,
    refresh_token: &str,
    folder_id: &str,
) -> Result<(Option<RefreshedTokens>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.delete_folder(access_token, folder_id)
    })
}

/// Tokens returned by a successful refresh.
///
/// `refresh_token` is `None` against servers that do not rotate it, in which
/// case the stored one stays valid and should be left alone.
#[derive(Debug, Clone)]
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
}

fn with_exchange_refresh_token<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, T)>
where
    F: Fn(&str) -> Result<T>,
{
    match f(access_token) {
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let tokens = exchange_refresh_token(refresh_token)?;
            let t = f(&tokens.access_token)?;
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<RefreshedTokens>, T)>
where
    F: Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T>> + Send>,
        > + Send
        + Sync,
    T: Send,
{
    match f(access_token).await {
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let tokens = exchange_refresh_token_async(refresh_token).await?;
            let t = f(&tokens.access_token).await?;
            Ok((Some(tokens), t))
        }
        Err(e) => Err(e),
    }
}

fn exchange_refresh_token(refresh_token: &str) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token(refresh_token)?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

async fn exchange_refresh_token_async(
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token_async(refresh_token).await?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

tokio::task_local! {
    // Set by the agent around each request (via `AGENT_ACCOUNT.scope`) so that
    // `api_client`/`api_client_async` target the right account's server. It is
    // readable from both async and sync code running within that task.
    pub static AGENT_ACCOUNT: crate::config::Account;
}

// Set by the CLI (from --account / RBW_ACCOUNT, or per-operation by the
// multi-account TUI) so that the synchronous api calls it makes target the
// right account's server. `None` falls back to the primary account.
static CLIENT_ACCOUNT: std::sync::RwLock<Option<crate::config::Account>> =
    std::sync::RwLock::new(None);

pub fn set_client_account(account: crate::config::Account) {
    *CLIENT_ACCOUNT.write().unwrap() = Some(account);
}

// Clear the CLI-selected account, reverting api calls to the primary account.
pub fn clear_client_account() {
    *CLIENT_ACCOUNT.write().unwrap() = None;
}

// Which account the current api call targets: the agent's per-request account,
// else the CLI's selected account, else the primary account.
fn resolve_account(config: &crate::config::Config) -> crate::config::Account {
    if let Ok(account) = AGENT_ACCOUNT.try_with(Clone::clone) {
        return account;
    }
    // Clone out of the lock before matching so the read guard is dropped
    // immediately (clippy::significant_drop_in_scrutinee).
    let selected = CLIENT_ACCOUNT.read().unwrap().clone();
    if let Some(account) = selected {
        return account;
    }
    config.primary()
}

fn api_client() -> Result<(crate::api::Client, crate::config::Account)> {
    let config = crate::config::Config::load()?;
    let account = resolve_account(&config);
    let client = crate::api::Client::new(
        &account.base_url()?,
        &account.identity_url()?,
        &account.ui_url()?,
        account.client_cert_path.as_deref(),
    );
    Ok((client, account))
}

async fn api_client_async(
) -> Result<(crate::api::Client, crate::config::Account)> {
    let config = crate::config::Config::load_async().await?;
    let account = resolve_account(&config);
    let client = crate::api::Client::new(
        &account.base_url()?,
        &account.identity_url()?,
        &account.ui_url()?,
        account.client_cert_path.as_deref(),
    );
    Ok((client, account))
}

type ItemPreparer = dyn Fn(
        Vec<(Option<String>, serde_json::Value)>,
    ) -> std::result::Result<Vec<serde_json::Value>, String>
    + Send
    + Sync;

static ITEM_PREPARER: std::sync::OnceLock<Box<ItemPreparer>> =
    std::sync::OnceLock::new();

/// What to do with personal items right before they are sent.
///
/// It gets the bodies of the requests, with the ids of the items that exist
/// already. A V2 account's are encrypted as a whole, for which it takes the
/// keys only the agent has, so each binary says how to get that done.
pub fn set_item_preparer(
    prepare: impl Fn(
            Vec<(Option<String>, serde_json::Value)>,
        ) -> std::result::Result<Vec<serde_json::Value>, String>
        + Send
        + Sync
        + 'static,
) {
    let _ = ITEM_PREPARER.set(Box::new(prepare));
}

pub(crate) fn prepare_items(
    items: Vec<(Option<String>, serde_json::Value)>,
) -> Result<Vec<serde_json::Value>> {
    let Some(prepare) = ITEM_PREPARER.get() else {
        return Ok(items.into_iter().map(|(_, item)| item).collect());
    };
    let count = items.len();
    let items =
        prepare(items).map_err(|reason| Error::SealItem { reason })?;
    if items.len() != count {
        return Err(Error::SealItem {
            reason: "unexpected number of items".to_string(),
        });
    }
    Ok(items)
}

/// The version in a V2 account's security state, which says what the account
/// may use. Fails unless the account's own key signed it.
pub fn security_version(
    user_key: &crate::locked::Keys,
    protected_signing_key: &str,
    security_state: &str,
) -> Result<u32> {
    let mut signing_key =
        crate::cipherstring::CipherString::new(protected_signing_key)?
            .decrypt_symmetric(user_key, None)?;
    let key = crate::cose::SigningKey::from_cose(&signing_key);
    zeroize::Zeroize::zeroize(&mut signing_key);
    key?.verify_security_state(
        &crate::base64::decode(security_state)
            .map_err(|source| Error::InvalidBase64 { source })?,
    )
}

/// The new user key of an account that was upgraded to V2 encryption
/// elsewhere, for a session that has the old one.
pub fn upgraded_user_key(
    token: &crate::api::UpgradeToken,
    old: &crate::locked::Keys,
) -> Result<crate::locked::Keys> {
    let new =
        crate::cipherstring::CipherString::new(&token.wrapped_user_key2)?
            .unwrap_key(old)?;
    let back =
        crate::cipherstring::CipherString::new(&token.wrapped_user_key1)?
            .unwrap_key(&new)?;
    if !new.is_v2() || back.as_bytes() != old.as_bytes() {
        return Err(Error::InvalidKey);
    }
    Ok(new)
}

pub fn send_request(
    access_token: &str,
    refresh_token: &str,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
    file: Option<(&[u8], &str)>,
) -> Result<(Option<RefreshedTokens>, serde_json::Value)> {
    with_exchange_refresh_token(access_token, refresh_token, |token| {
        let (client, _) = api_client()?;
        client.send_request(token, method, path, body, file)
    })
}
