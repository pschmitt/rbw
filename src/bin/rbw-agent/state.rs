use sha2::Digest as _;

// Decrypted key material for a single unlocked account. Present in
// `State::accounts` only while that account is unlocked.
#[derive(Default)]
pub struct AccountKeys {
    pub priv_key: Option<rbw::locked::Keys>,
    pub org_keys:
        Option<std::collections::HashMap<String, rbw::locked::Keys>>,
    // Retained from unlock (never from `login`'s own re-derivation) so a
    // later `sync` that discovers a newly created/joined org can decrypt
    // its key immediately, without needing the master password again --
    // see `refresh_org_keys` and its caller in `actions::sync`.
    pub rsa_private_key: Option<rbw::locked::PrivateKey>,
    pub master_password_reprompt: std::collections::HashSet<[u8; 32]>,
    pub master_password_reprompt_initialized: bool,
}

impl AccountKeys {
    fn key(&self, org_id: Option<&str>) -> Option<&rbw::locked::Keys> {
        org_id.map_or(self.priv_key.as_ref(), |id| {
            self.org_keys.as_ref().and_then(|h| h.get(id))
        })
    }

    fn needs_unlock(&self) -> bool {
        self.priv_key.is_none() || self.org_keys.is_none()
    }
}

// One mutex per account that serialises unlocking it (see `unlock_gate`).
// Process-wide rather than part of `State`, because it must be held across
// pinentry prompts, which happen without the state lock.
static UNLOCK_GATES: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::HashMap<
            String,
            std::sync::Arc<tokio::sync::Mutex<()>>,
        >,
    >,
> = std::sync::LazyLock::new(Default::default);

pub fn unlock_gate(account: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    UNLOCK_GATES
        .lock()
        .unwrap()
        .entry(account.to_string())
        .or_default()
        .clone()
}

pub struct State {
    // Per-account key material, keyed by account name. A single global timeout
    // (below) locks all of them at once.
    pub accounts: std::collections::HashMap<String, AccountKeys>,
    pub timeout: crate::timeout::Timeout,
    pub timeout_duration: std::time::Duration,
    pub sync_timeout: crate::timeout::Timeout,
    pub sync_timeout_duration: std::time::Duration,
    pub notifications_handler: crate::notifications::Handler,

    // this is stored here specifically for the use of the ssh agent, because
    // requests made to the ssh agent don't include an environment, and so we
    // can't properly initialize the pinentry process. we work around this by
    // just reusing the last environment we saw being sent to the main agent
    // (there should be at least one in most cases because you need to start
    // the rbw agent in order to make it start serving on the ssh agent
    // socket, and that initial request should come with an environment).
    //
    // we should not use this for any requests on the main agent, those
    // should all send their own environment over.
    pub last_environment: rbw::protocol::Environment,

    #[cfg(feature = "clipboard")]
    pub clipboard: Option<arboard::Clipboard>,
}

// The hashes of the encrypted values in `entries` that need a reprompt.
fn reprompt_hashes(
    entries: &[rbw::db::Entry],
) -> std::collections::HashSet<[u8; 32]> {
    let mut set = std::collections::HashSet::new();

    let mut hasher = sha2::Sha256::new();
    let mut insert = |s: Option<&str>| {
        if let Some(s) = s {
            if !s.is_empty() {
                hasher.update(s);
                set.insert(hasher.finalize_reset().into());
            }
        }
    };

    for entry in entries {
        if !entry.master_password_reprompt() {
            continue;
        }

        match &entry.data {
            rbw::db::EntryData::Login {
                password,
                totp,
                fido2_credentials,
                ..
            } => {
                insert(password.as_deref());
                insert(totp.as_deref());
                for credential in fido2_credentials {
                    insert(credential.key_value.as_deref());
                }
            }
            rbw::db::EntryData::Card { number, code, .. } => {
                insert(number.as_deref());
                insert(code.as_deref());
            }
            rbw::db::EntryData::Identity {
                ssn,
                passport_number,
                ..
            } => {
                insert(ssn.as_deref());
                insert(passport_number.as_deref());
            }
            rbw::db::EntryData::BankAccount(_)
            | rbw::db::EntryData::DriversLicense(_)
            | rbw::db::EntryData::Passport(_) => {
                if let Some((kind, values)) = entry.data.document() {
                    for value in values.secrets(kind) {
                        insert(Some(value));
                    }
                }
            }
            rbw::db::EntryData::SecureNote
            | rbw::db::EntryData::Unknown { .. } => {}
            rbw::db::EntryData::SshKey { private_key, .. } => {
                insert(private_key.as_deref());
            }
        }

        insert(entry.notes.as_deref());
        for history in &entry.history {
            insert(history.has_password().then_some(&*history.password));
        }
        for field in &entry.fields {
            if field.ty == Some(rbw::api::FieldType::Hidden) {
                insert(field.value.as_deref());
            }
        }
    }
    set
}

impl State {
    pub fn account(&self, account: &str) -> Option<&AccountKeys> {
        self.accounts.get(account)
    }

    // Get (creating if absent) the mutable key slot for an account.
    pub fn account_mut(&mut self, account: &str) -> &mut AccountKeys {
        self.accounts.entry(account.to_string()).or_default()
    }

    pub fn key(
        &self,
        account: &str,
        org_id: Option<&str>,
    ) -> Option<&rbw::locked::Keys> {
        self.accounts.get(account).and_then(|a| a.key(org_id))
    }

    pub fn needs_unlock(&self, account: &str) -> bool {
        self.accounts
            .get(account)
            .is_none_or(AccountKeys::needs_unlock)
    }

    pub fn set_unlocked(
        &mut self,
        account: &str,
        keys: rbw::locked::Keys,
        org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
        rsa_private_key: rbw::locked::PrivateKey,
    ) {
        let acct = self.account_mut(account);
        acct.priv_key = Some(keys);
        acct.org_keys = Some(org_keys);
        acct.rsa_private_key = Some(rsa_private_key);
    }

    // Re-derives `account`'s cached org keys from a freshly synced
    // `protected_org_keys`, using the RSA private key retained from its
    // original unlock -- so a newly created/joined org (or a rotated org
    // key) becomes usable right after a `sync`, not just after the next
    // full lock+unlock. A no-op if the account isn't currently unlocked
    // (nothing retained to decrypt with).
    pub fn refresh_org_keys(
        &mut self,
        account: &str,
        protected_org_keys: &std::collections::HashMap<String, String>,
    ) {
        let Some(rsa_private_key) = self
            .account(account)
            .and_then(|a| a.rsa_private_key.clone())
        else {
            return;
        };
        if let Ok(org_keys) = rbw::actions::decrypt_org_keys(
            &rsa_private_key,
            protected_org_keys,
        ) {
            self.account_mut(account).org_keys = Some(org_keys);
        }
    }

    pub fn set_timeout(&self) {
        self.timeout.set(self.timeout_duration);
    }

    // Lock every account (the single global timeout clears them all at once).
    pub fn clear(&mut self) {
        self.accounts.clear();
        self.timeout.clear();
        // A secret copied from the vault doesn't outlive the lock.
        #[cfg(feature = "clipboard")]
        crate::clipboard::locked(&mut self.clipboard);
    }

    // Lock a single account (the others stay unlocked, so the global
    // timeout is left running for them).
    pub fn clear_account(&mut self, account: &str) {
        self.accounts.remove(account);
    }

    pub fn set_sync_timeout(&self) {
        self.sync_timeout.set(self.sync_timeout_duration);
    }

    // the way we structure the client/agent split in rbw makes the master
    // password reprompt feature a bit complicated to implement - it would be
    // a lot easier to just have the client do the prompting, but that would
    // leave it open to someone reading the cipherstring from the local
    // database and passing it to the agent directly, bypassing the client.
    // the agent is the thing that holds the unlocked secrets, so it also
    // needs to be the thing guarding access to master password reprompt
    // entries. we only pass individual cipherstrings to the agent though, so
    // the agent needs to be able to recognize the cipherstrings that need
    // reprompting, without the additional context of the entry they came
    // from. in addition, because the reprompt state is stored in the sync db
    // in plaintext, we can't just read it from the db directly, because
    // someone could just edit the file on disk before making the request.
    //
    // therefore, the solution we choose here is to keep an in-memory set of
    // cipherstrings that we know correspond to entries with master password
    // reprompt enabled. this set is only updated when the agent itself does
    // a sync, so it can't be bypassed by editing the on-disk file directly.
    // if the agent gets a request for any of those cipherstrings that it saw
    // marked as master password reprompt during the most recent sync, it
    // forces a reprompt. this is tracked per account.
    pub fn set_master_password_reprompt(
        &mut self,
        account: &str,
        entries: &[rbw::db::Entry],
    ) {
        // A locked account has no entry: don't create an empty one (it
        // would count as unlocked for a re-exec handover). The set is
        // rebuilt from the db when the account is next used.
        let Some(acct) = self.accounts.get_mut(account) else {
            return;
        };
        acct.master_password_reprompt = reprompt_hashes(entries);
        acct.master_password_reprompt_initialized = true;
    }

    // Also ask for these entries' values, besides those already known.
    pub fn add_master_password_reprompt(
        &mut self,
        account: &str,
        entries: &[rbw::db::Entry],
    ) {
        if let Some(acct) = self.accounts.get_mut(account) {
            acct.master_password_reprompt
                .extend(reprompt_hashes(entries));
        }
    }

    pub fn master_password_reprompt_initialized(
        &self,
        account: &str,
    ) -> bool {
        self.account(account)
            .is_some_and(|a| a.master_password_reprompt_initialized)
    }

    pub fn master_password_reprompt_contains(
        &self,
        account: &str,
        hash: &[u8; 32],
    ) -> bool {
        self.account(account)
            .is_some_and(|a| a.master_password_reprompt.contains(hash))
    }

    pub fn last_environment(&self) -> &rbw::protocol::Environment {
        &self.last_environment
    }

    pub fn set_last_environment(
        &mut self,
        environment: rbw::protocol::Environment,
    ) {
        self.last_environment = environment;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unlock_gate_serialises_per_account() {
        let first = unlock_gate("gate-test-a").lock_owned().await;
        // a second unlock of the same account must wait ...
        let second = unlock_gate("gate-test-a");
        assert!(second.try_lock().is_err());
        // ... while another account is independent
        assert!(unlock_gate("gate-test-b").try_lock().is_ok());
        drop(first);
        assert!(unlock_gate("gate-test-a").try_lock().is_ok());
    }

    #[tokio::test]
    async fn reprompt_set_does_not_create_locked_accounts() {
        let (timeout, _t) = crate::timeout::Timeout::new();
        let (sync_timeout, _s) = crate::timeout::Timeout::new();
        let mut state = State {
            accounts: std::collections::HashMap::new(),
            timeout,
            timeout_duration: std::time::Duration::ZERO,
            sync_timeout,
            sync_timeout_duration: std::time::Duration::ZERO,
            notifications_handler: crate::notifications::Handler::new(),
            last_environment: rbw::protocol::Environment::default(),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        };
        state.set_master_password_reprompt("locked", &[]);
        assert!(state.accounts.is_empty());
        assert!(!state.master_password_reprompt_initialized("locked"));
    }
}
