//! rbw-agent's virtual OpenPGP cards (`rbw::openpgp_card`): one per GPG key
//! of the vault, each on its own vpcd slot (a TCP port on 127.0.0.1 that
//! pcscd's vpcd reader connects to).
//!
//! The cards' public data comes from `rbw::dirs::gpg_cards_file`, so they
//! are there while the vault is locked; it is read again after each unlock
//! and sync. The PIN is the master password, which also unlocks a locked
//! vault.

use rbw::openpgp_card::{CardInfo, Slot, Verified};

struct Cards {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    list: std::sync::RwLock<Vec<CardInfo>>,
    tries: std::sync::Mutex<
        std::collections::HashMap<
            String,
            std::sync::Arc<std::sync::atomic::AtomicU8>,
        >,
    >,
}

impl Cards {
    fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        let list = std::fs::read(rbw::dirs::gpg_cards_file())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();
        Self {
            state,
            list: std::sync::RwLock::new(list),
            tries: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn get(&self, index: usize) -> Option<CardInfo> {
        self.list
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(index)
            .cloned()
    }

    /// Unblocks cards whose PIN was mistyped: after an unlock or with the
    /// right PIN, and not when only the vault's content changed.
    fn reset_tries(&self) {
        for tries in self
            .tries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
        {
            tries.store(
                rbw::openpgp_card::PIN_TRIES,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    }

    /// Reads the cards from the vault (which must be unlocked) and keeps
    /// their public data. Asks nothing and is no activity: it runs after
    /// every sync, which must not keep the vault from locking.
    async fn refresh(&self) -> anyhow::Result<()> {
        let keys = crate::actions::gpg_keys(
            self.state.clone(),
            crate::actions::GpgKeysFor::PublicData,
        )
        .await?;
        let mut list: Vec<CardInfo> = keys
            .iter()
            .filter_map(|key| {
                let parts = match rbw::gpg::parts(&key.key) {
                    Ok(parts) => parts,
                    Err(e) => {
                        log::warn!("gpg card: skipping {}: {e:#}", key.name);
                        return None;
                    }
                };
                let holder = rbw::gpg::holder(&key.key).unwrap_or_default();
                let card = CardInfo::new(&key.item_id, &holder, &parts);
                card.slots.iter().any(Option::is_some).then_some(card)
            })
            .collect();
        list.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        let changed = {
            let mut current = self
                .list
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = *current != list;
            current.clone_from(&list);
            changed
        };
        if changed {
            let file = rbw::dirs::gpg_cards_file();
            if let Some(dir) = file.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = std::fs::write(&file, serde_json::to_vec(&list)?)
            {
                log::warn!("could not write {}: {e}", file.display());
            }
        }
        Ok(())
    }
}

/// The card of one vpcd slot.
struct SlotOwner {
    cards: std::sync::Arc<Cards>,
    index: usize,
}

async fn audit(
    operation: &str,
    success: bool,
    key: Option<&crate::actions::GpgKey>,
) {
    let Ok(config) = rbw::config::Config::load_async().await else {
        log::warn!("audit event could not read rbw configuration");
        return;
    };
    let mut event = rbw::audit::Event::new(
        "gpg-card",
        operation,
        if success { "success" } else { "failure" },
    );
    if let Some(key) = key {
        event = event
            .with_account(&key.account)
            .with_item_id(&key.item_id)
            .with_item_name(&key.name)
            .with_field("gpg_private_key");
    }
    rbw::audit::record_async_best_effort(config.audit, event).await;
}

impl SlotOwner {
    async fn check(&self, pin: zeroize::Zeroizing<Vec<u8>>) -> Verified {
        let checked = crate::actions::check_master_password(
            self.cards.state.clone(),
            &pin,
        )
        .await;
        audit("verify", matches!(checked, Ok(true)), None).await;
        match checked {
            Ok(true) => {
                self.cards.reset_tries();
                if let Err(e) = self.cards.refresh().await {
                    log::warn!("gpg card: could not read the keys: {e:#}");
                }
                Verified::Correct
            }
            Ok(false) => Verified::Wrong,
            Err(e) => {
                log::warn!("gpg card: could not check the PIN: {e:#}");
                Verified::Failed
            }
        }
    }

    async fn run(
        &self,
        item_id: String,
        slot: Slot,
        keygrip: [u8; 20],
        data: zeroize::Zeroizing<Vec<u8>>,
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let operation = match slot {
            Slot::Sign => "sign",
            Slot::Decrypt => "decrypt",
            Slot::Authenticate => "authenticate",
        };
        let keys = match crate::actions::gpg_keys(
            self.cards.state.clone(),
            crate::actions::GpgKeysFor::Use(&item_id),
        )
        .await
        {
            Ok(keys) => keys,
            Err(e) => {
                log::warn!("gpg card: could not read the keys: {e:#}");
                audit(operation, false, None).await;
                return None;
            }
        };
        let key = keys.into_iter().find(|key| key.item_id == item_id)?;
        let secret = key.key.clone();
        let passphrase = key.passphrase.clone();
        let result = tokio::task::spawn_blocking(move || {
            let passphrase = passphrase.as_deref().map(String::as_str);
            if slot == Slot::Decrypt {
                rbw::gpg::decipher(&secret, passphrase, &keygrip, &data)
            } else {
                rbw::gpg::sign(&secret, passphrase, &keygrip, &data)
                    .map(zeroize::Zeroizing::new)
            }
        })
        .await;
        let result = match result {
            Ok(Ok(result)) => Some(result),
            Ok(Err(e)) => {
                log::warn!("gpg card: {operation} failed: {e:#}");
                None
            }
            Err(e) => {
                log::warn!("gpg card: {e}");
                None
            }
        };
        audit(operation, result.is_some(), Some(&key)).await;
        result
    }
}

impl rbw::openpgp_card::Owner for SlotOwner {
    fn card(&self) -> Option<CardInfo> {
        self.cards.get(self.index)
    }

    fn tries(
        &self,
        item_id: &str,
    ) -> std::sync::Arc<std::sync::atomic::AtomicU8> {
        self.cards
            .tries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(item_id.to_string())
            .or_insert_with(|| {
                std::sync::Arc::new(std::sync::atomic::AtomicU8::new(
                    rbw::openpgp_card::PIN_TRIES,
                ))
            })
            .clone()
    }

    fn verify(
        &self,
        pin: zeroize::Zeroizing<Vec<u8>>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Verified> + Send + '_>,
    > {
        Box::pin(self.check(pin))
    }

    fn operate(
        &self,
        item_id: String,
        slot: Slot,
        keygrip: [u8; 20],
        data: zeroize::Zeroizing<Vec<u8>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Option<zeroize::Zeroizing<Vec<u8>>>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(self.run(item_id, slot, keygrip, data))
    }
}

/// The owner (uid) of the local socket at `peer` connected to our `port`,
/// from `/proc/net/tcp`.
fn peer_uid(peer: std::net::SocketAddr, port: u16) -> Option<u32> {
    let std::net::SocketAddr::V4(peer) = peer else {
        return None;
    };
    let address = |ip: std::net::Ipv4Addr, port: u16| {
        format!("{:08X}:{port:04X}", u32::from_le_bytes(ip.octets()))
    };
    let local = address(*peer.ip(), peer.port());
    let remote = address(std::net::Ipv4Addr::LOCALHOST, port);
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.get(1) == Some(&local.as_str())
            && fields.get(2) == Some(&remote.as_str()))
        .then(|| fields.get(7)?.parse().ok())
        .flatten()
    })
}

/// Only pcscd (root) and our own user may talk to the cards: every other
/// local user could reach the port too.
/// The uid of the system user `name`, from `/etc/passwd`.
fn system_uid(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(name))
            .then(|| fields.nth(1)?.parse().ok())
            .flatten()
    })
}

/// pcscd (root, or its own `pcscd` user as on NixOS and Debian) and the
/// user itself may talk to the cards.
fn allowed(peer: std::net::SocketAddr, port: u16) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let own = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    let pcscd = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|passwd| system_uid(&passwd, "pcscd"));
    match peer_uid(peer, port) {
        Some(uid) if uid == 0 || Some(uid) == own || Some(uid) == pcscd => {
            true
        }
        uid => {
            log::warn!(
                "gpg card: refusing a connection from {peer} (uid {uid:?})"
            );
            false
        }
    }
}

async fn listen(cards: std::sync::Arc<Cards>, index: usize, port: u16) {
    let listener = match tokio::net::TcpListener::bind((
        std::net::Ipv4Addr::LOCALHOST,
        port,
    ))
    .await
    {
        Ok(listener) => listener,
        Err(e) => {
            log::warn!("gpg card: could not listen on port {port}: {e}");
            return;
        }
    };
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                log::warn!("gpg card: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };
        if !allowed(peer, port) {
            continue;
        }
        let owner = SlotOwner {
            cards: cards.clone(),
            index,
        };
        tokio::spawn(async move {
            let _ = rbw::openpgp_card::serve(stream, &owner).await;
        });
    }
}

/// After each unlock and sync, reads the cards from the vault again.
async fn watch(cards: std::sync::Arc<Cards>) {
    let mut seen = None;
    let mut locked = true;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        let changed =
            crate::actions::primary_vault_changed_at(cards.state.clone())
                .await;
        if changed.is_none() {
            locked = true;
            continue;
        }
        if std::mem::replace(&mut locked, false) {
            // Unlocked since: whoever did that knows the master password.
            cards.reset_tries();
        } else if changed == seen {
            continue;
        }
        seen = changed;
        if let Err(e) = cards.refresh().await {
            log::warn!("gpg card: could not read the keys: {e:#}");
        }
    }
}

pub async fn run(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let Ok(config) = rbw::config::Config::load_async().await else {
        return Ok(());
    };
    if !config.gpg_card.enable {
        return Ok(());
    }
    let cards = std::sync::Arc::new(Cards::new(state));
    tokio::spawn(watch(cards.clone()));
    let base = config.gpg_card.port();
    for index in 0..config.gpg_card.cards() {
        let Some(port) = base.checked_add(u16::from(index)) else {
            break;
        };
        tokio::spawn(listen(cards.clone(), usize::from(index), port));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_uid_reads_passwd() {
        let passwd = "root:x:0:0::/root:/bin/sh\npcscd:x:983:983::/var/empty:/bin/false\n";
        assert_eq!(super::system_uid(passwd, "pcscd"), Some(983));
        assert_eq!(super::system_uid(passwd, "nobody"), None);
    }
}

#[cfg(test)]
mod refresh_tests {
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn only_an_unlock_or_the_right_pin_unblocks_a_card() {
        let vault =
            crate::actions::tests::Vault::new("https://card.example.com")
                .await;
        vault.unlock().await;
        let cards = super::Cards::new(vault.state.clone());
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
        cards
            .tries
            .lock()
            .unwrap()
            .insert("card".to_string(), tries.clone());
        cards.refresh().await.unwrap();
        assert_eq!(tries.load(Ordering::SeqCst), 0);
        cards.reset_tries();
        assert_eq!(
            tries.load(Ordering::SeqCst),
            rbw::openpgp_card::PIN_TRIES
        );
    }
}
