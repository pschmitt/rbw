// Links between entries and entries whose password follows another one.
//
// Both live in plain text custom fields, so they survive every Bitwarden
// client. rbw's own (`item_settings.rs` has the naming scheme):
//
//   dev.pschmitt.rbw.link.N  = <uuid>   linked items
//   dev.pschmitt.rbw.follows = <uuid>   this entry's password is a copy of
//                                       that entry's one
//   dev.pschmitt.rbw.follower.N = <uuid>   on the leader: that entry gets
//                                       the password although more people
//                                       can see it
//
// and the ones it also reads, with rbw's own taking precedence:
//
//   keyguard.link.N = keyguard://cipher/<uuid>   Keyguard's "Linked items"
//   rbw.follows     = <the same>                 rbw's name before the scheme
//
// Keyguard's links are rbw's own convention too: Keyguard shows "Linked
// items" and "Referenced by" for them, so rbw keeps writing them next to
// its own. Values may be a bare id or a `keyguard://cipher/` one. Whenever
// rbw changes the password of an entry, it copies the new password into
// every entry that follows it (and on, to theirs). Changes made in another
// client are caught by `rbw follows sync`, which `rbw audit` and the UIs
// point to when a follower drifted.

use super::*;

pub const FOLLOWS_FIELD: &str = "dev.pschmitt.rbw.follows";
pub const LEGACY_FOLLOWS_FIELD: &str = "rbw.follows";
pub const FOLLOWER_FIELD_PREFIX: &str = "dev.pschmitt.rbw.follower.";
pub const LINK_FIELD_PREFIX: &str = "dev.pschmitt.rbw.link.";
pub const KEYGUARD_LINK_PREFIX: &str = "keyguard.link.";
pub const CIPHER_URI_PREFIX: &str = "keyguard://cipher/";

// `keyguard://cipher/<uuid>` for an entry id.
pub fn cipher_uri(id: &str) -> String {
    format!("{CIPHER_URI_PREFIX}{}", id.to_ascii_lowercase())
}

// The entry id a `keyguard://cipher/<uuid>` value points at, the way
// Keyguard parses it: trimmed, and the id must be a UUID.
pub fn parse_cipher_uri(value: &str) -> Option<String> {
    let id = value.trim().strip_prefix(CIPHER_URI_PREFIX)?;
    if id.is_empty() || id.contains(['/', '?', '#']) {
        return None;
    }
    uuid::Uuid::parse_str(id)
        .ok()
        .map(|uuid| uuid.hyphenated().to_string())
}

// The entry id a relation field's value points at: a bare id (rbw's own
// fields) or `keyguard://cipher/<uuid>`.
pub fn parse_reference(value: &str) -> Option<String> {
    parse_cipher_uri(value).or_else(|| {
        uuid::Uuid::parse_str(value.trim())
            .ok()
            .map(|uuid| uuid.hyphenated().to_string())
    })
}

// The 1-based index of a link field name under `prefix`.
fn indexed(name: &str, prefix: &str) -> Option<u32> {
    let digits = name.strip_prefix(prefix)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&index| index > 0)
}

fn is_follows_name(name: &str) -> bool {
    name == FOLLOWS_FIELD || name == LEGACY_FOLLOWS_FIELD
}

type Features = rbw::config::FeaturesConfig;

fn is_text(field: &DecryptedField) -> bool {
    matches!(field.ty, None | Some(rbw::api::FieldType::Text))
}

// Whether a field is one of the relation fields rbw honours (shown as
// relations, not as plain custom fields, by the UIs). A switched-off one
// (`features.*`) is a plain field.
pub fn is_relation_field(field: &DecryptedField) -> bool {
    is_relation_field_with(field, &crate::item_settings::features())
}

fn is_relation_field_with(
    field: &DecryptedField,
    features: &Features,
) -> bool {
    is_text(field)
        && field.name.as_deref().is_some_and(|name| {
            let honoured = (features.follows
                && (is_follows_name(name)
                    || indexed(name, FOLLOWER_FIELD_PREFIX).is_some()))
                || (features.links
                    && indexed(name, LINK_FIELD_PREFIX).is_some())
                || (features.keyguard_links()
                    && indexed(name, KEYGUARD_LINK_PREFIX).is_some());
            honoured
                && field.value.as_deref().and_then(parse_reference).is_some()
        })
}

// The entry this one's password follows: rbw's field, else its old name
// (none when `features.follows` is off).
pub fn follows_target(fields: &[DecryptedField]) -> Option<String> {
    follows_target_with(fields, &crate::item_settings::features())
}

fn follows_target_with(
    fields: &[DecryptedField],
    features: &Features,
) -> Option<String> {
    if !features.follows {
        return None;
    }
    [FOLLOWS_FIELD, LEGACY_FOLLOWS_FIELD]
        .iter()
        .find_map(|wanted| {
            fields
                .iter()
                .filter(|field| is_text(field))
                .filter(|field| field.name.as_deref() == Some(*wanted))
                .find_map(|field| {
                    field.value.as_deref().and_then(parse_reference)
                })
        })
}

// The followers this entry's password may be copied into although more
// people can see them (`rbw follows set --allow-wider`). It says so on the
// leader: whoever can edit the shared follower can't grant it to themselves.
pub fn allowed_followers(fields: &[DecryptedField]) -> Vec<String> {
    fields
        .iter()
        .filter(|field| is_text(field))
        .filter(|field| {
            field.name.as_deref().is_some_and(|name| {
                indexed(name, FOLLOWER_FIELD_PREFIX).is_some()
            })
        })
        .filter_map(|field| parse_reference(field.value.as_deref()?))
        .collect()
}

// The entries this one links to, in index order, without duplicates: rbw's
// own links when there are any, else Keyguard's (each only when its
// `features.*` switch is on).
pub fn linked_ids(fields: &[DecryptedField]) -> Vec<String> {
    linked_ids_with(fields, &crate::item_settings::features())
}

fn linked_ids_with(
    fields: &[DecryptedField],
    features: &Features,
) -> Vec<String> {
    let under = |prefix: &str| -> Vec<(u32, String)> {
        fields
            .iter()
            .filter(|field| is_text(field))
            .filter_map(|field| {
                let index = indexed(field.name.as_deref()?, prefix)?;
                let id = parse_reference(field.value.as_deref()?)?;
                Some((index, id))
            })
            .collect()
    };
    let own = if features.links {
        under(LINK_FIELD_PREFIX)
    } else {
        Vec::new()
    };
    let mut links = if !own.is_empty() {
        own
    } else if features.keyguard_links() {
        under(KEYGUARD_LINK_PREFIX)
    } else {
        Vec::new()
    };
    links.sort_by_key(|(index, _)| *index);
    let mut ids: Vec<String> = Vec::new();
    for (_, id) in links {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowStatus {
    // Same password as the entry it follows.
    InSync,
    // A different password: `rbw follows sync` copies the leader's.
    Drifted,
    // The entry it follows is gone (deleted, or not in this account).
    MissingLeader,
    // More people can see the follower than the entry it follows, so the
    // password is not copied unless the leader allows it; see
    // `password_may_follow`.
    Refused,
    // The entries follow each other, so none of them leads.
    Loop,
}

// Whether `leader`'s password may be copied into `follower`: only if nobody
// gets to see it who can't see the leader. Anyone who can edit a shared
// entry can make it follow another one (it is a custom field), so without
// this they could have a personal password sent to them.
//
// Into the personal vault is always fine. Into an organization, the leader
// has to be in the same one, and in every collection the follower is in, or
// name the follower itself (`allowed_followers`).
pub fn password_may_follow(
    leader: &rbw::db::Entry,
    follower: &rbw::db::Entry,
) -> bool {
    follower.org_id.is_none()
        || (leader.org_id == follower.org_id
            && follower
                .collection_ids
                .iter()
                .all(|id| leader.collection_ids.contains(id)))
}

impl std::fmt::Display for FollowStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InSync => "in sync",
            Self::Drifted => "drifted",
            Self::MissingLeader => "leader missing",
            Self::Refused => "refused: shared more widely than its leader",
            Self::Loop => "loop: follows itself through others",
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntryRef {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FollowRelation {
    pub follower: EntryRef,
    pub leader_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader: Option<EntryRef>,
    pub status: FollowStatus,
}

// What the UIs show about one entry: what it follows, what follows it,
// what it links to and what links to it.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EntryRelations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follows: Option<FollowRelation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub followers: Vec<FollowRelation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<EntryRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked_from: Vec<EntryRef>,
}

impl EntryRelations {
    pub fn is_empty(&self) -> bool {
        self.follows.is_none()
            && self.followers.is_empty()
            && self.links.is_empty()
            && self.linked_from.is_empty()
    }
}

// SHA-256 of a password: enough to tell whether two entries share one,
// without keeping the passwords around (the TUI keeps an index per vault).
fn digest(password: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(password.as_bytes()).into()
}

// Every live entry of the db with what the relations need from it.
#[derive(Clone)]
struct Node {
    entry: rbw::db::Entry,
    name: String,
    user: Option<String>,
    password: Option<[u8; 32]>,
    follows: Option<String>,
    allowed: Vec<String>,
    links: Vec<String>,
}

impl Node {
    // Whether `follower` may have this entry's password.
    fn may_lead(&self, follower: &Self) -> bool {
        self.allowed.contains(&follower.entry.id)
            || password_may_follow(&self.entry, &follower.entry)
    }

    fn entry_ref(&self) -> EntryRef {
        EntryRef {
            id: self.entry.id.clone(),
            name: self.name.clone(),
            user: self.user.clone(),
        }
    }
}

// The relations of a whole vault, built once from its decrypted entries.
#[derive(Clone, Default)]
pub struct RelationIndex {
    nodes: Vec<Node>,
}

impl RelationIndex {
    pub fn build(db: &rbw::db::Db) -> Self {
        let live: Vec<&rbw::db::Entry> =
            db.entries.iter().filter(|entry| !entry.deleted).collect();
        let _prefetched = prefetch_cipher_decrypts(live.iter().copied());
        let nodes = live
            .into_iter()
            .filter_map(|entry| match decrypt_cipher(entry) {
                Ok(cipher) => Some((entry, cipher)),
                Err(e) => {
                    log::warn!("failed to decrypt entry: {e}");
                    None
                }
            })
            .map(|(entry, cipher)| {
                let (user, password) = match &cipher.data {
                    DecryptedData::Login {
                        username, password, ..
                    } => (username.clone(), password.as_deref().map(digest)),
                    _ => (None, None),
                };
                Node {
                    entry: entry.clone(),
                    follows: follows_target(&cipher.fields),
                    allowed: allowed_followers(&cipher.fields),
                    links: linked_ids(&cipher.fields),
                    name: cipher.name,
                    user,
                    password,
                }
            })
            .collect();
        Self { nodes }
    }

    fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|node| node.entry.id == id)
    }

    fn relation(&self, follower: &Node, leader_id: &str) -> FollowRelation {
        let leader = self.node(leader_id);
        let status = match leader {
            None => FollowStatus::MissingLeader,
            Some(leader) if !leader.may_lead(follower) => {
                FollowStatus::Refused
            }
            Some(_) if self.depth(follower).is_none() => FollowStatus::Loop,
            Some(leader) if leader.password == follower.password => {
                FollowStatus::InSync
            }
            Some(_) => FollowStatus::Drifted,
        };
        FollowRelation {
            follower: follower.entry_ref(),
            leader_id: leader_id.to_string(),
            leader: leader.map(Node::entry_ref),
            status,
        }
    }

    // How many entries lead to `node` along the chain it follows; `None`
    // when the chain runs in a circle through `node`.
    fn depth(&self, node: &Node) -> Option<usize> {
        let mut current = node;
        for depth in 0..=self.nodes.len() {
            let next = current
                .follows
                .as_deref()
                .and_then(|leader| self.node(leader));
            match next {
                None => return Some(depth),
                Some(next) if next.entry.id == node.entry.id => return None,
                Some(next) => current = next,
            }
        }
        // Behind a circle, but not part of it.
        Some(self.nodes.len())
    }

    // Every follow relation of the vault.
    pub fn follow_relations(&self) -> Vec<FollowRelation> {
        let mut relations: Vec<FollowRelation> = self
            .nodes
            .iter()
            .filter_map(|node| {
                node.follows
                    .as_deref()
                    .map(|leader| self.relation(node, leader))
            })
            .collect();
        relations.sort_by(|a, b| {
            a.leader
                .as_ref()
                .map(|l| l.name.as_str())
                .cmp(&b.leader.as_ref().map(|l| l.name.as_str()))
                .then_with(|| a.follower.name.cmp(&b.follower.name))
        });
        relations
    }

    // For each entry that follows another one (directly or along a chain),
    // the entry at the start of the chain. Entries sharing a root share
    // their password on purpose, so password reuse checks skip them.
    pub fn follow_roots(&self) -> std::collections::HashMap<String, String> {
        let follows: std::collections::HashMap<&str, &str> = self
            .nodes
            .iter()
            .filter_map(|node| {
                Some((node.entry.id.as_str(), node.follows.as_deref()?))
            })
            .collect();
        follows
            .keys()
            .map(|&id| {
                let mut current = id;
                for _ in 0..=follows.len() {
                    match follows.get(current) {
                        Some(leader) => current = leader,
                        None => break,
                    }
                }
                (id.to_string(), current.to_string())
            })
            .collect()
    }

    // The relations of one entry, for `rbw show`, the TUI and the
    // extension.
    pub fn relations(&self, id: &str) -> EntryRelations {
        let Some(this) = self.node(id) else {
            return EntryRelations::default();
        };
        let by_id = |id: &String| -> EntryRef {
            self.node(id).map_or_else(
                || EntryRef {
                    id: id.clone(),
                    name: id.clone(),
                    user: None,
                },
                Node::entry_ref,
            )
        };
        let mut followers: Vec<FollowRelation> = self
            .nodes
            .iter()
            .filter(|node| node.follows.as_deref() == Some(id))
            .map(|node| self.relation(node, id))
            .collect();
        followers.sort_by(|a, b| a.follower.name.cmp(&b.follower.name));
        let mut linked_from: Vec<EntryRef> = self
            .nodes
            .iter()
            .filter(|node| node.links.iter().any(|link| link == id))
            .map(Node::entry_ref)
            .collect();
        linked_from.sort_by(|a, b| a.name.cmp(&b.name));
        EntryRelations {
            follows: this
                .follows
                .as_deref()
                .map(|leader| self.relation(this, leader)),
            followers,
            links: this.links.iter().map(by_id).collect(),
            linked_from,
        }
    }

    // The logins an entry could follow (for the UIs' pickers): every live
    // login but itself and the ones that (indirectly) follow it.
    pub fn leader_candidates(&self, id: &str) -> Vec<EntryRef> {
        let roots_at = |start: &str| -> bool {
            let mut current = Some(start.to_string());
            for _ in 0..=self.nodes.len() {
                let Some(c) = current else { return false };
                if c == id {
                    return true;
                }
                current = self.node(&c).and_then(|n| n.follows.clone());
            }
            false
        };
        let mut candidates: Vec<EntryRef> = self
            .nodes
            .iter()
            .filter(|node| {
                matches!(node.entry.data, rbw::db::EntryData::Login { .. })
            })
            .filter(|node| !node.entry.archived)
            .filter(|node| !roots_at(&node.entry.id))
            .filter(|node| {
                self.node(id).is_none_or(|follower| node.may_lead(follower))
            })
            .map(Node::entry_ref)
            .collect();
        candidates.sort_by(|a, b| {
            a.name.to_lowercase().cmp(&b.name.to_lowercase())
        });
        candidates
    }
}

// Every follow relation of the active account's vault.
pub fn follow_relations(db: &rbw::db::Db) -> Vec<FollowRelation> {
    RelationIndex::build(db).follow_relations()
}

pub fn entry_relations(db: &rbw::db::Db, id: &str) -> EntryRelations {
    RelationIndex::build(db).relations(id)
}

// What copying passwords into followers did.
#[derive(Debug)]
pub struct Propagation<T> {
    pub updated: Vec<T>,
    // The names of the followers that couldn't be written, with why.
    pub failed: Vec<(String, anyhow::Error)>,
    // The names of the followers skipped because more people can see them.
    pub refused: Vec<String>,
}

impl<T> Default for Propagation<T> {
    fn default() -> Self {
        Self {
            updated: Vec::new(),
            failed: Vec::new(),
            refused: Vec::new(),
        }
    }
}

impl<T> Propagation<T> {
    // The updated followers, or an error naming every one that failed.
    pub fn into_result(self) -> anyhow::Result<Vec<T>> {
        failures_error(&self.failed).map_or(Ok(self.updated), Err)
    }
}

fn failures_error(
    failed: &[(String, anyhow::Error)],
) -> Option<anyhow::Error> {
    if failed.is_empty() {
        return None;
    }
    let list: Vec<String> = failed
        .iter()
        .map(|(name, e)| format!("{name} ({e:#})"))
        .collect();
    Some(anyhow::anyhow!(
        "couldn't update {} of the followers: {}",
        failed.len(),
        list.join(", ")
    ))
}

fn write_follower(
    db: &mut rbw::db::Db,
    follower: &Node,
    password: &str,
) -> anyhow::Result<()> {
    // The writes before this one may have refreshed the db.
    let entry = db
        .entries
        .iter()
        .find(|entry| entry.id == follower.entry.id)
        .cloned()
        .context("the entry is gone")?;
    write_entry_update(
        db,
        &entry,
        None,
        None,
        Some(password),
        None,
        &[],
        None,
        &[],
        true,
        &[],
    )?;
    rbw::audit::note_item(None, &entry.id, Some(&follower.name));
    Ok(())
}

// Give `wanted` (a password's digest) to every entry that follows
// `leader_id`, and on to the ones following those, with `write`. One that
// fails or is refused doesn't stop the others, only those that follow it.
fn propagate_nodes(
    index: &RelationIndex,
    leader_id: &str,
    wanted: [u8; 32],
    write: &mut dyn FnMut(&Node) -> anyhow::Result<()>,
) -> Propagation<String> {
    let mut result = Propagation::default();
    let mut visited = std::collections::HashSet::from([leader_id]);
    let mut queue = std::collections::VecDeque::from([leader_id]);
    while let Some(leader_id) = queue.pop_front() {
        let Some(leader) = index.node(leader_id) else {
            continue;
        };
        for node in &index.nodes {
            if node.follows.as_deref() != Some(leader_id)
                || !matches!(
                    node.entry.data,
                    rbw::db::EntryData::Login { .. }
                )
                || !visited.insert(&node.entry.id)
            {
                continue;
            }
            if !leader.may_lead(node) {
                result.refused.push(node.name.clone());
                continue;
            }
            if node.password != Some(wanted) {
                if let Err(e) = write(node) {
                    result.failed.push((node.name.clone(), e));
                    continue;
                }
                result.updated.push(node.name.clone());
            }
            queue.push_back(&node.entry.id);
        }
    }
    result
}

// Copy `password` into every entry that follows `leader_id` (and on, to the
// entries following those). Followers that already have it are left alone.
pub fn propagate_password(
    db: &mut rbw::db::Db,
    leader_id: &str,
    password: &str,
) -> Propagation<String> {
    let index = RelationIndex::build(db);
    propagate_nodes(&index, leader_id, digest(password), &mut |node| {
        write_follower(db, node, password)
    })
}

// After rbw changed an entry's password: copy it to the followers and say
// so on stderr. The entry itself is already written, so a failure here is
// reported as a committed write.
pub(super) fn after_password_change(
    db: &mut rbw::db::Db,
    leader_id: &str,
    password: &str,
    quiet: bool,
) -> anyhow::Result<Vec<String>> {
    let result = propagate_password(db, leader_id, password);
    let updated = &result.updated;
    if !quiet && !updated.is_empty() {
        eprintln!(
            "Also updated the password of {}: {}",
            if updated.len() == 1 {
                "1 entry following it".to_string()
            } else {
                format!("{} entries following it", updated.len())
            },
            updated.join(", ")
        );
    }
    if !quiet && !result.refused.is_empty() {
        eprintln!(
            "{} the password was not copied to {}: more people can see {} \
             than the entry changed",
            style::warning("Warning:", stdout_supports_color()),
            result.refused.join(", "),
            if result.refused.len() == 1 {
                "it"
            } else {
                "them"
            },
        );
    }
    result.into_result().map_err(write_committed_error)
}

// Bring every drifted follower in line with `write(leader, follower)`,
// leaders first, so a password is only passed on from an entry that is up
// to date itself. Entries in a loop are left alone: nothing tells which of
// their passwords is the current one.
fn sync_nodes(
    index: &RelationIndex,
    write: &mut dyn FnMut(&Node, &Node) -> anyhow::Result<()>,
) -> Propagation<FollowRelation> {
    let mut result = Propagation::default();
    let mut passwords: std::collections::HashMap<&str, Option<[u8; 32]>> =
        index
            .nodes
            .iter()
            .map(|node| (node.entry.id.as_str(), node.password))
            .collect();
    // Followers that still have an old password.
    let mut outdated = std::collections::HashSet::new();
    let mut followers: Vec<(usize, &Node, &Node)> = index
        .nodes
        .iter()
        .filter(|node| {
            matches!(node.entry.data, rbw::db::EntryData::Login { .. })
        })
        .filter_map(|node| {
            let leader = index.node(node.follows.as_deref()?)?;
            Some((index.depth(node)?, leader, node))
        })
        .collect();
    followers.sort_by_key(|(depth, _, _)| *depth);
    for (_, leader, node) in followers {
        let relation = index.relation(node, &leader.entry.id);
        if relation.status == FollowStatus::Refused {
            result.refused.push(node.name.clone());
            continue;
        }
        let id = node.entry.id.as_str();
        if outdated.contains(leader.entry.id.as_str()) {
            outdated.insert(id);
            result.failed.push((
                node.name.clone(),
                anyhow::anyhow!("{} is out of date itself", leader.name),
            ));
            continue;
        }
        let Some(&Some(wanted)) = passwords.get(leader.entry.id.as_str())
        else {
            // The leader has no password to copy.
            continue;
        };
        if passwords.get(id) == Some(&Some(wanted)) {
            continue;
        }
        match write(leader, node) {
            Ok(()) => {
                passwords.insert(id, Some(wanted));
                result.updated.push(relation);
            }
            Err(e) => {
                outdated.insert(id);
                result.failed.push((node.name.clone(), e));
            }
        }
    }
    result
}

// Copy each drifted follower's leader password into it.
pub fn sync_followers_report(
    db: &mut rbw::db::Db,
) -> Propagation<FollowRelation> {
    let index = RelationIndex::build(db);
    sync_nodes(&index, &mut |leader, follower| {
        let entry = db
            .entries
            .iter()
            .find(|entry| entry.id == leader.entry.id)
            .cloned()
            .context("the entry it follows is gone")?;
        let DecryptedData::Login {
            password: Some(password),
            ..
        } = decrypt_cipher(&entry)?.data
        else {
            anyhow::bail!("the entry it follows has no password");
        };
        write_follower(db, follower, &password)
    })
}

// `sync_followers_report` for the UIs: the relations it fixed, or an error
// naming the followers it couldn't update.
pub fn sync_followers(
    db: &mut rbw::db::Db,
) -> anyhow::Result<Vec<FollowRelation>> {
    sync_followers_report(db).into_result()
}

// Rewrite an entry's custom fields: drop its follows fields (rbw's and the
// old name) and, with a leader, add rbw's follows field and a link to the
// leader under both rbw's and Keyguard's names where it is missing. When
// rbw's links start here, Keyguard's are copied to them first: rbw's take
// precedence once there are any.
fn relation_fields(
    entry: &rbw::db::Entry,
    leader_id: Option<&str>,
) -> anyhow::Result<Vec<rbw::db::Field>> {
    let features = crate::item_settings::features();
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    let mut fields = Vec::new();
    // Per link convention: the highest index and the ids linked to.
    let mut own: (u32, Vec<String>) = (0, Vec::new());
    let mut keyguard: (u32, Vec<String>) = (0, Vec::new());
    for field in &entry.fields {
        let name = field
            .name
            .as_deref()
            .map(|name| crate::actions::decrypt(name, key, org_id))
            .transpose()?;
        let value = field
            .value
            .as_deref()
            .map(|value| crate::actions::decrypt(value, key, org_id))
            .transpose()?;
        let text = matches!(field.ty, None | Some(rbw::api::FieldType::Text));
        if text && name.as_deref().is_some_and(is_follows_name) {
            continue;
        }
        let target = value.as_deref().and_then(parse_reference);
        for (prefix, links) in [
            (LINK_FIELD_PREFIX, &mut own),
            (KEYGUARD_LINK_PREFIX, &mut keyguard),
        ] {
            if let Some(index) =
                name.as_deref().and_then(|name| indexed(name, prefix))
            {
                links.0 = links.0.max(index);
                if let (true, Some(target)) = (text, target.clone()) {
                    links.1.push(target);
                }
            }
        }
        fields.push(field.clone());
    }
    if let Some(leader_id) = leader_id {
        let text_field =
            |name: &str, value: &str| -> anyhow::Result<rbw::db::Field> {
                Ok(rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Text),
                    name: Some(crate::actions::encrypt(name, key, org_id)?),
                    value: Some(crate::actions::encrypt(value, key, org_id)?),
                    linked_id: None,
                })
            };
        fields.push(text_field(FOLLOWS_FIELD, leader_id)?);
        // rbw's links start here: Keyguard's are copied to them, or they
        // would stop counting once rbw's own take precedence.
        if features.keyguard_links() && own.1.is_empty() {
            for id in &keyguard.1 {
                own.0 += 1;
                own.1.push(id.clone());
                fields.push(text_field(
                    &format!("{LINK_FIELD_PREFIX}{}", own.0),
                    id,
                )?);
            }
        }
        if features.links && !own.1.iter().any(|id| id == leader_id) {
            fields.push(text_field(
                &format!("{LINK_FIELD_PREFIX}{}", own.0 + 1),
                leader_id,
            )?);
        }
        if features.keyguard_links()
            && !keyguard.1.iter().any(|id| id == leader_id)
        {
            fields.push(text_field(
                &format!("{KEYGUARD_LINK_PREFIX}{}", keyguard.0 + 1),
                &cipher_uri(leader_id),
            )?);
        }
    }
    Ok(fields)
}

// An entry's custom fields with `follower` allowed to have its password
// although more people can see it, or no longer allowed to.
fn allowance_fields(
    entry: &rbw::db::Entry,
    follower_id: &str,
    allow: bool,
) -> anyhow::Result<Vec<rbw::db::Field>> {
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    let mut fields = Vec::new();
    let mut last = 0;
    for field in &entry.fields {
        let name = field
            .name
            .as_deref()
            .map(|name| crate::actions::decrypt(name, key, org_id))
            .transpose()?;
        if let Some(index) = name
            .as_deref()
            .and_then(|name| indexed(name, FOLLOWER_FIELD_PREFIX))
        {
            let value = field
                .value
                .as_deref()
                .map(|value| crate::actions::decrypt(value, key, org_id))
                .transpose()?;
            if value.as_deref().and_then(parse_reference).as_deref()
                == Some(follower_id)
            {
                continue;
            }
            last = last.max(index);
        }
        fields.push(field.clone());
    }
    if allow {
        fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: Some(crate::actions::encrypt(
                &format!("{FOLLOWER_FIELD_PREFIX}{}", last + 1),
                key,
                org_id,
            )?),
            value: Some(crate::actions::encrypt(follower_id, key, org_id)?),
            linked_id: None,
        });
    }
    Ok(fields)
}

fn write_fields(
    db: &mut rbw::db::Db,
    entry: &rbw::db::Entry,
    fields: &[rbw::db::Field],
) -> anyhow::Result<()> {
    let access_token = db.access_token.clone().context("not logged in")?;
    let refresh_token = db.refresh_token.clone().context("not logged in")?;
    let (tokens, ()) = rbw::actions::edit(
        &access_token,
        &refresh_token,
        &entry.id,
        entry.org_id.as_deref(),
        entry.key.as_deref(),
        &entry.name,
        &entry.data,
        fields,
        entry.notes.as_deref(),
        entry.folder_id.as_deref(),
        &entry.history,
        &entry.cipher_write_meta(),
    )?;
    after_server_write(db, tokens)
}

// Make `follower` follow `leader` (or, without one, stop following) and,
// when following, give it the leader's password right away. `allow_wider`
// has the leader allow a follower that more people can see.
pub fn set_follows(
    db: &mut rbw::db::Db,
    follower: &rbw::db::Entry,
    leader: Option<&rbw::db::Entry>,
    allow_wider: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(follower.data, rbw::db::EntryData::Login { .. }),
        "only a login can follow another entry's password"
    );
    anyhow::ensure!(
        crate::item_settings::features().follows,
        "following is switched off (features.follows)"
    );
    let nodes = RelationIndex::build(db).nodes;
    // Has to be allowed by the new leader before anything follows it.
    let mut allow = false;
    if let Some(leader) = leader {
        anyhow::ensure!(
            leader.id != follower.id,
            "an entry can't follow itself"
        );
        anyhow::ensure!(
            matches!(leader.data, rbw::db::EntryData::Login { .. }),
            "only a login's password can be followed"
        );
        let allowed = password_may_follow(leader, follower)
            || nodes.iter().any(|node| {
                node.entry.id == leader.id
                    && node.allowed.contains(&follower.id)
            });
        anyhow::ensure!(
            allowed || allow_wider,
            "more people can see this entry than the one it would follow. \
             Everyone who can see it would get that password: if you want \
             that, use `rbw follows set --allow-wider`"
        );
        allow = !allowed;
        // Following must not close a loop (a follows b follows a).
        let mut current = Some(leader.id.clone());
        let mut steps = 0;
        while let Some(id) = current {
            anyhow::ensure!(
                id != follower.id,
                "that would make the entries follow each other"
            );
            steps += 1;
            if steps > nodes.len() {
                break;
            }
            current = nodes
                .iter()
                .find(|node| node.entry.id == id)
                .and_then(|node| node.follows.clone());
        }
    }
    let fields = relation_fields(follower, leader.map(|l| l.id.as_str()))?;
    if let (Some(leader), true) = (leader, allow) {
        let allowance = allowance_fields(leader, &follower.id, true)?;
        write_fields(db, leader, &allowance)?;
    }
    write_fields(db, follower, &fields)?;
    // Entries it no longer follows don't allow it any more.
    for node in nodes.iter().filter(|node| {
        node.allowed.contains(&follower.id)
            && leader.is_none_or(|leader| leader.id != node.entry.id)
    }) {
        allowance_fields(&node.entry, &follower.id, false)
            .and_then(|fields| write_fields(db, &node.entry, &fields))
            .with_context(|| {
                format!("couldn't withdraw what {} allowed", node.name)
            })
            .map_err(write_committed_error)?;
    }
    if let Some(leader) = leader {
        let leader = db
            .entries
            .iter()
            .find(|entry| entry.id == leader.id)
            .cloned()
            .context("leader disappeared")?;
        if let DecryptedData::Login {
            password: Some(password),
            ..
        } = decrypt_cipher(&leader)?.data
        {
            propagate_password(db, &leader.id, &password)
                .into_result()
                .map_err(write_committed_error)?;
        }
    }
    Ok(())
}

// `rbw follows list`: every follow relation and whether it is in sync.
pub fn follows_list(output: OutputMode) -> anyhow::Result<()> {
    unlock(None, None)?;
    let db = load_db()?;
    let relations = follow_relations(&db);
    if output_is_structured(output) {
        return write_serialized_pretty(
            &relations,
            output,
            "failed to write follow relations to stdout",
        );
    }
    if relations.is_empty() {
        eprintln!("No entry follows another one's password.");
        return Ok(());
    }
    let columns = [
        TableColumn {
            header: "follower",
            style: TableColumnStyle::Name,
        },
        TableColumn {
            header: "user",
            style: TableColumnStyle::User,
        },
        TableColumn {
            header: "follows",
            style: TableColumnStyle::Name,
        },
        TableColumn {
            header: "status",
            style: TableColumnStyle::Default,
        },
    ];
    let rows: Vec<Vec<String>> = relations
        .iter()
        .map(|relation| {
            vec![
                relation.follower.name.clone(),
                relation.follower.user.clone().unwrap_or_default(),
                relation.leader.as_ref().map_or_else(
                    || relation.leader_id.clone(),
                    |leader| leader.name.clone(),
                ),
                relation.status.to_string(),
            ]
        })
        .collect();
    print_table(&columns, &rows, "")?;
    let drifted = relations
        .iter()
        .filter(|relation| relation.status == FollowStatus::Drifted)
        .count();
    if drifted > 0 {
        eprintln!("{drifted} out of sync; `rbw follows sync` fixes that");
    }
    warn_not_followed(&relations);
    Ok(())
}

// Says which followers never get their leader's password, and why.
fn warn_not_followed(relations: &[FollowRelation]) {
    for (status, why) in [
        (
            FollowStatus::Refused,
            "more people can see them than the entry they follow, so its \
             password is not copied into them (`rbw follows set \
             --allow-wider` allows it)",
        ),
        (
            FollowStatus::Loop,
            "the entries follow each other; `rbw follows unset` one of them",
        ),
    ] {
        let names: Vec<&str> = relations
            .iter()
            .filter(|relation| relation.status == status)
            .map(|relation| relation.follower.name.as_str())
            .collect();
        if !names.is_empty() {
            eprintln!(
                "{} {}: {why}",
                style::warning("Not followed:", stdout_supports_color()),
                names.join(", "),
            );
        }
    }
}

// `rbw follows set`/`unset`: make the entry follow `leader`'s password, or
// stop following.
#[allow(clippy::too_many_arguments)]
pub fn follows_set(
    needles: Vec<Needle>,
    username: Option<&str>,
    folder: Option<&str>,
    collection: Option<&str>,
    org: Option<&str>,
    ignore_case: bool,
    force_exact: bool,
    leader: Option<Needle>,
    allow_wider: bool,
) -> anyhow::Result<()> {
    unlock(None, None)?;
    crate::actions::sync()?;
    let mut db = load_db()?;
    let (follower, follower_cipher) = find_entry(
        &db,
        needles,
        username,
        folder,
        collection,
        org,
        ignore_case,
        force_exact,
    )
    .context("couldn't find the entry")?;
    let leader = leader
        .map(|needle| {
            let desc = needle.to_string();
            find_entry(
                &db,
                vec![needle],
                None,
                None,
                None,
                None,
                false,
                false,
            )
            .with_context(|| format!("couldn't find entry for '{desc}'"))
        })
        .transpose()?;
    let c = stdout_supports_color();
    if let Some((leader, leader_cipher)) = &leader {
        set_follows(&mut db, &follower, Some(leader), allow_wider)?;
        println!(
            "{} now follows the password of {}",
            style::name(&follower_cipher.name, c),
            style::name(&leader_cipher.name, c)
        );
    } else {
        anyhow::ensure!(
            follows_target(&follower_cipher.fields).is_some(),
            "{} doesn't follow another entry",
            follower_cipher.name
        );
        set_follows(&mut db, &follower, None, false)?;
        println!(
            "{} no longer follows another entry's password",
            style::name(&follower_cipher.name, c)
        );
    }
    Ok(())
}

// `rbw follows sync`: copy the leader's password into every drifted
// follower.
pub fn follows_sync() -> anyhow::Result<()> {
    unlock(None, None)?;
    crate::actions::sync()?;
    let mut db = load_db()?;
    let report = sync_followers_report(&mut db);
    let relations = follow_relations(&db);
    if report.updated.is_empty()
        && relations
            .iter()
            .all(|relation| relation.status == FollowStatus::InSync)
    {
        eprintln!("All followers are in sync.");
    }
    for relation in &report.updated {
        println!(
            "{}: copied the password of {}",
            relation.follower.name,
            relation
                .leader
                .as_ref()
                .map_or(relation.leader_id.as_str(), |l| l.name.as_str())
        );
    }
    warn_not_followed(&relations);
    let missing = relations
        .iter()
        .filter(|r| r.status == FollowStatus::MissingLeader)
        .count();
    if missing > 0 {
        eprintln!(
            "{missing} follow an entry that is gone; see `rbw follows list`"
        );
    }
    failures_error(&report.failed).map_or(Ok(()), |e| {
        Err(if report.updated.is_empty() {
            e
        } else {
            write_committed_error(e)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &str) -> DecryptedField {
        DecryptedField {
            name: Some(name.to_string()),
            value: Some(value.to_string()),
            ty: Some(rbw::api::FieldType::Text),
            linked_id: None,
        }
    }

    const A: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const B: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    fn node(
        id: &str,
        follows: Option<&str>,
        password: &str,
        owner: Option<(&str, &[&str])>,
    ) -> Node {
        let entry = serde_json::from_value(serde_json::json!({
            "id": id,
            "org_id": owner.map(|(org, _)| org),
            "folder": null, "folder_id": null, "name": "",
            "data": {"Login": {
                "username": null, "password": null, "totp": null,
                "uris": [],
            }},
            "fields": [], "notes": null, "history": [], "key": null,
            "master_password_reprompt": 0,
            "collection_ids": owner.map_or(&[][..], |(_, ids)| ids),
        }))
        .unwrap();
        Node {
            entry,
            name: id.to_string(),
            user: None,
            password: Some(digest(password)),
            follows: follows.map(str::to_string),
            allowed: Vec::new(),
            links: Vec::new(),
        }
    }

    fn status(index: &RelationIndex, id: &str) -> FollowStatus {
        index.relations(id).follows.unwrap().status
    }

    #[test]
    fn a_password_never_reaches_more_people() {
        let entry = |owner| node("x", None, "", owner).entry;
        let personal = entry(None);
        let ab = entry(Some(("org", &["a", "b"])));
        let a = entry(Some(("org", &["a"])));
        let other = entry(Some(("other", &["a"])));
        assert!(password_may_follow(&personal, &personal));
        assert!(password_may_follow(&a, &personal));
        assert!(password_may_follow(&ab, &a));
        assert!(password_may_follow(&a, &a));
        assert!(!password_may_follow(&a, &ab));
        assert!(!password_may_follow(&personal, &a));
        assert!(!password_may_follow(&other, &a));
    }

    #[test]
    fn only_the_leader_can_allow_a_wider_follower() {
        let mut lead = node("lead", None, "new", None);
        lead.allowed = vec!["shared".to_string()];
        let mut other =
            node("other", Some("lead"), "old", Some(("org", &[])));
        // Allowing itself is worth nothing.
        other.allowed = vec!["other".to_string()];
        let index = RelationIndex {
            nodes: vec![
                lead,
                node("shared", Some("lead"), "old", Some(("org", &["a"]))),
                node("wider", Some("shared"), "old", Some(("two", &["b"]))),
                other,
            ],
        };
        assert_eq!(status(&index, "shared"), FollowStatus::Drifted);
        assert_eq!(status(&index, "other"), FollowStatus::Refused);
        // Allowed for one step, not for the ones after it.
        assert_eq!(status(&index, "wider"), FollowStatus::Refused);
        let result =
            propagate_nodes(&index, "lead", digest("new"), &mut |_| Ok(()));
        assert_eq!(result.updated, ["shared"]);
        assert_eq!(result.refused, ["other", "wider"]);
        let result = sync_nodes(&index, &mut |_, _| Ok(()));
        assert_eq!(result.updated.len(), 1);

        let fields = [
            field("dev.pschmitt.rbw.follower.1", A),
            field("dev.pschmitt.rbw.follower.x", B),
            field("dev.pschmitt.rbw.follower.2", "nobody"),
        ];
        assert_eq!(allowed_followers(&fields), [A]);
    }

    #[test]
    fn refused_followers_are_shown_and_skipped() {
        let index = RelationIndex {
            nodes: vec![
                node("lead", None, "new", None),
                node("shared", Some("lead"), "old", Some(("org", &["a"]))),
                node("behind", Some("shared"), "old", None),
                node("mine", Some("lead"), "old", None),
            ],
        };
        assert_eq!(status(&index, "shared"), FollowStatus::Refused);
        assert_eq!(
            serde_json::to_value(FollowStatus::Refused).unwrap(),
            "refused"
        );
        let mut written = Vec::new();
        let result =
            propagate_nodes(&index, "lead", digest("new"), &mut |node| {
                written.push(node.name.clone());
                Ok(())
            });
        assert_eq!(written, ["mine"]);
        assert_eq!(result.refused, ["shared"]);
        // Not offered as a leader either.
        assert!(index
            .leader_candidates("shared")
            .iter()
            .all(|entry| entry.id != "lead" && entry.id != "mine"));
        let result = sync_nodes(&index, &mut |_, _| Ok(()));
        assert_eq!(result.updated.len(), 1);
        assert_eq!(result.updated[0].follower.id, "mine");
    }

    #[test]
    fn one_failing_follower_does_not_stop_the_others() {
        let index = RelationIndex {
            nodes: vec![
                node("lead", None, "new", None),
                node("one", Some("lead"), "old", None),
                node("two", Some("lead"), "old", None),
                node("same", Some("lead"), "new", None),
            ],
        };
        let result =
            propagate_nodes(&index, "lead", digest("new"), &mut |node| {
                anyhow::ensure!(node.name != "one", "no");
                Ok(())
            });
        assert_eq!(result.updated, ["two"]);
        let err = result.into_result().unwrap_err().to_string();
        assert!(err.contains("one (no)"), "{err}");

        let result = sync_nodes(&index, &mut |_, node| {
            anyhow::ensure!(node.name != "one", "no");
            Ok(())
        });
        let updated: Vec<&str> = result
            .updated
            .iter()
            .map(|relation| relation.follower.id.as_str())
            .collect();
        assert_eq!(updated, ["two"]);
        assert_eq!(result.failed.len(), 1);
    }

    #[test]
    fn sync_goes_down_the_chain_and_never_passes_on_an_old_password() {
        // Listed last to first.
        let index = RelationIndex {
            nodes: vec![
                node("c", Some("b"), "new", None),
                node("b", Some("a"), "old", None),
                node("a", None, "new", None),
            ],
        };
        let mut written = Vec::new();
        let result = sync_nodes(&index, &mut |leader, node| {
            written.push(format!("{}->{}", leader.name, node.name));
            Ok(())
        });
        assert_eq!(written, ["a->b"]);
        assert_eq!(result.updated.len(), 1);
        // b keeps the old password: c must not get it.
        let result =
            sync_nodes(&index, &mut |_, _| Err(anyhow::anyhow!("no")));
        assert!(result.updated.is_empty());
        assert_eq!(result.failed.len(), 2);
    }

    #[test]
    fn a_loop_is_reported_and_not_synced() {
        let index = RelationIndex {
            nodes: vec![
                node("a", Some("b"), "new", None),
                node("b", Some("a"), "old", None),
                node("tail", Some("a"), "old", None),
            ],
        };
        assert_eq!(status(&index, "a"), FollowStatus::Loop);
        assert_eq!(status(&index, "b"), FollowStatus::Loop);
        assert_eq!(status(&index, "tail"), FollowStatus::Drifted);
        let mut written = Vec::new();
        sync_nodes(&index, &mut |leader, node| {
            written.push(format!("{}->{}", leader.name, node.name));
            Ok(())
        });
        assert_eq!(written, ["a->tail"]);
        // A change made in rbw is the newest one: it goes round once.
        let result =
            propagate_nodes(&index, "a", digest("x"), &mut |_| Ok(()));
        assert_eq!(result.updated, ["b", "tail"]);
    }

    #[test]
    fn cipher_uris_parse_like_keyguard() {
        assert_eq!(parse_cipher_uri(&cipher_uri(A)).as_deref(), Some(A));
        assert_eq!(
            parse_cipher_uri(&format!(
                " {CIPHER_URI_PREFIX}{} ",
                A.to_uppercase()
            ))
            .as_deref(),
            Some(A)
        );
        assert_eq!(parse_cipher_uri("keyguard://cipher/"), None);
        assert_eq!(parse_cipher_uri("keyguard://cipher/nope"), None);
        assert_eq!(parse_cipher_uri(&format!("{}/x", cipher_uri(A))), None);
        assert_eq!(parse_cipher_uri(A), None);
    }

    #[test]
    fn follows_and_links_are_read_from_text_fields() {
        let mut hidden = field(FOLLOWS_FIELD, &cipher_uri(B));
        hidden.ty = Some(rbw::api::FieldType::Hidden);
        let fields = vec![
            field("keyguard.link.2", &cipher_uri(B)),
            hidden,
            field("keyguard.link.1", &cipher_uri(A)),
            field("keyguard.link.3", &cipher_uri(A)),
            field("keyguard.link.0", &cipher_uri(B)),
            field("keyguard.link.x", &cipher_uri(B)),
            field(FOLLOWS_FIELD, &cipher_uri(A)),
            field("Related", &cipher_uri(B)),
        ];
        assert_eq!(follows_target(&fields).as_deref(), Some(A));
        assert_eq!(linked_ids(&fields), vec![A.to_string(), B.to_string()]);
        assert!(is_relation_field(&fields[0]));
        assert!(!is_relation_field(&fields[1]));
        assert!(!is_relation_field(&fields[4]));
        assert!(!is_relation_field(&fields[7]));
    }

    #[test]
    fn own_fields_take_precedence_over_keyguard_and_the_old_name() {
        let fields = vec![
            field(LEGACY_FOLLOWS_FIELD, &cipher_uri(B)),
            field("keyguard.link.1", &cipher_uri(B)),
            field(FOLLOWS_FIELD, A),
            field("dev.pschmitt.rbw.link.1", A),
        ];
        assert_eq!(follows_target(&fields).as_deref(), Some(A));
        assert_eq!(linked_ids(&fields), vec![A.to_string()]);
        assert!(fields.iter().all(is_relation_field));
        // Only the old names: they still count.
        assert_eq!(follows_target(&fields[..2]).as_deref(), Some(B));
        assert_eq!(linked_ids(&fields[..2]), vec![B.to_string()]);
        assert_eq!(parse_reference(&A.to_uppercase()).as_deref(), Some(A));
        assert_eq!(parse_reference("nope"), None);
    }

    #[test]
    fn switched_off_relations_are_plain_fields() {
        let fields = vec![
            field(FOLLOWS_FIELD, A),
            field("dev.pschmitt.rbw.link.1", A),
            field("keyguard.link.1", &cipher_uri(B)),
        ];
        let mut features = Features {
            follows: false,
            ..Features::default()
        };
        assert_eq!(follows_target_with(&fields, &features), None);
        assert!(!is_relation_field_with(&fields[0], &features));
        assert_eq!(linked_ids_with(&fields, &features), vec![A.to_string()]);
        // All of Keyguard's fields off, or only its links.
        for (enabled, links) in [(false, true), (true, false)] {
            features.keyguard_compat.enabled = enabled;
            features.keyguard_compat.links = links;
            assert_eq!(
                linked_ids_with(&fields, &features),
                vec![A.to_string()]
            );
            assert!(!is_relation_field_with(&fields[2], &features));
        }
        // Keyguard's links are links: off with them.
        features.keyguard_compat =
            rbw::config::KeyguardCompatConfig::default();
        features.links = false;
        assert_eq!(linked_ids_with(&fields, &features), Vec::<String>::new());
        assert!(!is_relation_field_with(&fields[1], &features));
        assert!(!is_relation_field_with(&fields[2], &features));
    }
}
