//! A virtual OpenPGP card (version 3.4 of the OpenPGP smart card
//! specification) holding a GPG key of the vault.
//!
//! rbw-agent offers one such card per vault GPG key to pcscd through
//! vsmartcard's `vpcd` reader driver, so GnuPG's own scdaemon and gpg-agent
//! use the vault's keys exactly as they use a key on a `YubiKey`: gpg-agent
//! and its configuration stay as they are, and real cards keep working next
//! to the virtual ones.
//!
//! [`Card`] answers the card's commands (APDUs). It holds only public data;
//! for a PIN check or a private key operation it hands a [`Step`] back to
//! its owner, which answers with [`Card::verified`] or [`Card::operated`].
//! The PIN of the card is the master password of the vault.
//!
//! [`serve`] speaks vpcd's protocol on a TCP connection: each message is a
//! two-byte big-endian length and a payload, either a one-byte control code
//! (power off, power on, reset, ATR) or a command APDU.

use sha1::Digest as _;

/// The port of vpcd's first reader (`0x8C7B`); its second slot is the next
/// port.
pub const DEFAULT_PORT: u16 = 35963;

/// How many wrong PINs block the card.
pub const PIN_TRIES: u8 = 3;
/// The most data one command may carry, over all its chained parts. The
/// longest real one is an RSA cryptogram, 513 bytes for RSA 4096.
const MAX_COMMAND_DATA: usize = 4096;

const OPENPGP_AID: &[u8] = &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

/// Version 3.4; manufacturer 0xFF00 (the range for randomly assigned serial
/// numbers).
const AID_VERSION_AND_MANUFACTURER: [u8; 4] = [0x03, 0x04, 0xFF, 0x00];

/// The historical bytes: no card service data of interest, and card
/// capabilities saying command chaining works (but not extended lengths).
const HISTORICAL: [u8; 10] =
    [0x00, 0x31, 0xC5, 0x73, 0xC0, 0x01, 0x80, 0x00, 0x90, 0x00];

const ED25519_OID: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const CV25519_OID: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

/// The answer to reset of every card: T=1, with the historical bytes.
pub fn atr() -> Vec<u8> {
    let mut atr =
        vec![0x3B, 0xDA, 0x18, 0xFF, 0x81, 0xB1, 0xFE, 0x75, 0x1F, 0x03];
    atr.extend_from_slice(&HISTORICAL);
    let check = atr[1..].iter().fold(0, |check, b| check ^ b);
    atr.push(check);
    atr
}

/// The three key slots of an OpenPGP card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Sign = 0,
    Decrypt = 1,
    Authenticate = 2,
}

/// What a card holds: the public parts of one vault GPG key.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize,
)]
pub struct CardInfo {
    /// The vault item the key comes from.
    pub item_id: String,
    /// The cardholder's name (from the key's first user id).
    pub holder: String,
    /// The key parts in the signature, decryption and authentication slots.
    pub slots: [Option<crate::gpg::Part>; 3],
}

impl CardInfo {
    /// A card for the parts of a key: each slot gets the newest part that
    /// may be used for it, as gpg picks the newest usable subkey.
    pub fn new(
        item_id: &str,
        holder: &str,
        parts: &[crate::gpg::Part],
    ) -> Self {
        let newest = |usable: fn(&crate::gpg::Part) -> bool| {
            parts
                .iter()
                .filter(|part| usable(part))
                .max_by_key(|part| part.created)
                .cloned()
        };
        Self {
            item_id: item_id.to_string(),
            holder: holder.to_string(),
            slots: [
                newest(|part| part.sign),
                newest(|part| part.encrypt),
                newest(|part| part.authenticate),
            ],
        }
    }

    /// The serial number, derived from the item id so that a card keeps it
    /// (and gpg-agent's key stubs keep pointing at it).
    pub fn serial(&self) -> [u8; 4] {
        let hash = sha1::Sha1::digest(self.item_id.as_bytes());
        [hash[0], hash[1], hash[2], hash[3]]
    }

    fn aid(&self) -> Vec<u8> {
        let mut aid = OPENPGP_AID.to_vec();
        aid.extend_from_slice(&AID_VERSION_AND_MANUFACTURER);
        aid.extend_from_slice(&self.serial());
        aid.extend_from_slice(&[0, 0]);
        aid
    }

    fn slot(&self, slot: Slot) -> Option<&crate::gpg::Part> {
        let index = match slot {
            Slot::Sign => 0,
            Slot::Decrypt => 1,
            Slot::Authenticate => 2,
        };
        self.slots[index].as_ref()
    }
}

/// What the owner of a card has to do for a command.
pub enum Step {
    /// Send this response APDU.
    Reply(Vec<u8>),
    /// Check `pin` (the master password), then call [`Card::verified`].
    Verify { pin: zeroize::Zeroizing<Vec<u8>> },
    /// Sign, authenticate or decrypt `data` with the key part `keygrip`
    /// (see [`crate::gpg::sign`] and [`crate::gpg::decipher`]), then call
    /// [`Card::operated`].
    Operate {
        slot: Slot,
        keygrip: [u8; 20],
        data: zeroize::Zeroizing<Vec<u8>>,
    },
}

/// The result of a PIN check.
pub enum Verified {
    Correct,
    Wrong,
    /// The check itself failed (the vault could not be read, say).
    Failed,
}

const SW_OK: [u8; 2] = [0x90, 0x00];
const SW_WRONG_LENGTH: [u8; 2] = [0x67, 0x00];
const SW_SECURITY: [u8; 2] = [0x69, 0x82];
const SW_BLOCKED: [u8; 2] = [0x69, 0x83];
const SW_CONDITIONS: [u8; 2] = [0x69, 0x85];
const SW_WRONG_DATA: [u8; 2] = [0x6A, 0x80];
const SW_NOT_FOUND: [u8; 2] = [0x6A, 0x82];
const SW_WRONG_P1P2: [u8; 2] = [0x6B, 0x00];
const SW_NO_DATA: [u8; 2] = [0x6A, 0x88];
const SW_INS: [u8; 2] = [0x6D, 0x00];
const SW_CLA: [u8; 2] = [0x6E, 0x00];
const SW_UNKNOWN: [u8; 2] = [0x6F, 0x00];

/// One connection's view of a card: its security state and the parts of
/// chained commands and responses.
pub struct Card {
    info: CardInfo,
    /// PW1 verified for signing (`81`) and for the other operations (`82`).
    verified: [bool; 2],
    verifying: Option<usize>,
    operating: Option<Slot>,
    /// Wrong PINs left, shared by every connection to the card.
    tries: std::sync::Arc<std::sync::atomic::AtomicU8>,
    signatures: u32,
    chained: zeroize::Zeroizing<Vec<u8>>,
    /// The current chain was refused; so is the rest of it.
    chain_too_long: bool,
    pending: zeroize::Zeroizing<Vec<u8>>,
    /// Whether the command in flight takes its response in short chunks.
    short: bool,
}

/// A command APDU.
struct Apdu<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &'a [u8],
    /// Whether Lc/Le are extended (more than 256 bytes per response).
    extended: bool,
}

fn parse(apdu: &[u8]) -> Option<Apdu<'_>> {
    let [cla, ins, p1, p2, rest @ ..] = apdu else {
        return None;
    };
    let (data, extended) = match rest {
        [] | [_] => (&[][..], false),
        [0, hi, lo, body @ ..] if !body.is_empty() || rest.len() == 3 => {
            let lc = usize::from(u16::from_be_bytes([*hi, *lo]));
            if body.is_empty() {
                // Case 2E: only Le.
                (&[][..], true)
            } else {
                (body.get(..lc)?, true)
            }
        }
        [lc, body @ ..] => (body.get(..usize::from(*lc))?, false),
    };
    Some(Apdu {
        cla: *cla,
        ins: *ins,
        p1: *p1,
        p2: *p2,
        data,
        extended,
    })
}

/// A BER-TLV with a one- or two-byte tag.
fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    if tag > 0xFF {
        out.extend_from_slice(&tag.to_be_bytes());
    } else {
        out.push(tag.to_be_bytes()[1]);
    }
    // Values are at most a few hundred bytes.
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    match u8::try_from(len) {
        Ok(len) if len < 0x80 => out.push(len),
        Ok(len) => out.extend_from_slice(&[0x81, len]),
        Err(_) => {
            out.push(0x82);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

fn status(sw: [u8; 2]) -> Vec<u8> {
    sw.to_vec()
}

impl Card {
    pub fn new(
        info: CardInfo,
        tries: std::sync::Arc<std::sync::atomic::AtomicU8>,
    ) -> Self {
        Self {
            info,
            verified: [false; 2],
            verifying: None,
            operating: None,
            tries,
            signatures: 0,
            chained: zeroize::Zeroizing::new(Vec::new()),
            chain_too_long: false,
            pending: zeroize::Zeroizing::new(Vec::new()),
            short: true,
        }
    }

    pub fn info(&self) -> &CardInfo {
        &self.info
    }

    /// Power off, power on or reset: forgets the verified PINs.
    pub fn reset(&mut self) {
        self.verified = [false; 2];
        self.chained.clear();
        self.chain_too_long = false;
        self.pending.clear();
    }

    fn tries(&self) -> u8 {
        self.tries.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The first part of `data` with the status word, the rest kept for
    /// GET RESPONSE (`61xx`) when it does not fit a short response.
    fn respond(&mut self, data: &[u8]) -> Vec<u8> {
        if !self.short || data.len() <= 256 {
            let mut out = data.to_vec();
            out.extend_from_slice(&SW_OK);
            return out;
        }
        let mut out = data[..256].to_vec();
        self.pending = zeroize::Zeroizing::new(data[256..].to_vec());
        // 61 00: 256 bytes or more are left.
        let left = u8::try_from(self.pending.len()).unwrap_or(0);
        out.extend_from_slice(&[0x61, left]);
        out
    }

    fn algorithm_attributes(&self, slot: Slot) -> Vec<u8> {
        match self.info.slot(slot).map(|part| &part.algorithm) {
            Some(crate::gpg::Algorithm::Rsa { n, .. }) => {
                let bits = u16::try_from(n.len() * 8).unwrap_or(u16::MAX);
                let mut out = vec![0x01];
                out.extend_from_slice(&bits.to_be_bytes());
                out.extend_from_slice(&[0x00, 0x20, 0x00]);
                out
            }
            Some(crate::gpg::Algorithm::Ed25519 { .. }) => {
                let mut out = vec![0x16];
                out.extend_from_slice(ED25519_OID);
                out
            }
            Some(crate::gpg::Algorithm::Cv25519 { .. }) => {
                let mut out = vec![0x12];
                out.extend_from_slice(CV25519_OID);
                out
            }
            // An empty slot still has attributes: RSA 2048.
            None => vec![0x01, 0x08, 0x00, 0x00, 0x20, 0x00],
        }
    }

    fn pw_status(&self) -> Vec<u8> {
        // PW1 stays verified for several signatures; PIN lengths up to
        // 127; no reset code; the admin PIN is blocked.
        vec![0x01, 0x7F, 0x7F, 0x7F, self.tries(), 0x00, 0x00]
    }

    fn fingerprints(&self) -> Vec<u8> {
        self.info
            .slots
            .iter()
            .flat_map(|part| {
                part.as_ref().map_or([0; 20], |part| part.fingerprint)
            })
            .collect()
    }

    fn times(&self) -> Vec<u8> {
        self.info
            .slots
            .iter()
            .flat_map(|part| {
                part.as_ref().map_or(0, |part| part.created).to_be_bytes()
            })
            .collect()
    }

    fn discretionary(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for tag in [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xCD] {
            if let Some(value) = self.data_object(tag) {
                out.extend(tlv(tag, &value));
            }
        }
        tlv(0x73, &out)
    }

    fn holder_name(&self) -> Vec<u8> {
        // The name is at most 39 bytes, in ISO 8859-1.
        self.info
            .holder
            .chars()
            .filter_map(|c| u8::try_from(u32::from(c)).ok())
            .take(39)
            .collect()
    }

    fn data_object(&self, tag: u16) -> Option<Vec<u8>> {
        Some(match tag {
            0x004F => self.info.aid(),
            0x005E | 0x5F50 => Vec::new(),
            0x5F52 => HISTORICAL.to_vec(),
            0x0065 => tlv(
                0x65,
                &[
                    tlv(0x5B, &self.holder_name()),
                    tlv(0x5F2D, b"en"),
                    tlv(0x5F35, b"9"),
                ]
                .concat(),
            ),
            0x005B => self.holder_name(),
            0x5F2D => b"en".to_vec(),
            0x5F35 => b"9".to_vec(),
            0x006E => tlv(
                0x6E,
                &[
                    tlv(0x4F, &self.info.aid()),
                    tlv(0x5F52, &HISTORICAL),
                    self.discretionary(),
                ]
                .concat(),
            ),
            0x0073 => self.discretionary(),
            // No secure messaging, challenges, key import, changeable PW
            // status, private DOs, changeable attributes, AES or KDF; the
            // maximum length of special DOs is 255.
            0x00C0 => vec![
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00,
            ],
            0x00C1 => self.algorithm_attributes(Slot::Sign),
            0x00C2 => self.algorithm_attributes(Slot::Decrypt),
            0x00C3 => self.algorithm_attributes(Slot::Authenticate),
            0x00C4 => self.pw_status(),
            0x00C5 => self.fingerprints(),
            0x00C6 => vec![0; 60],
            0x00CD => self.times(),
            0x007A => tlv(0x7A, &tlv(0x93, &self.counter())),
            0x0093 => self.counter(),
            _ => return None,
        })
    }

    fn counter(&self) -> Vec<u8> {
        self.signatures.to_be_bytes()[1..].to_vec()
    }

    /// The public key of a slot, as GENERATE ASYMMETRIC KEY PAIR answers
    /// when asked to read it.
    fn public_key(&self, slot: Slot) -> Option<Vec<u8>> {
        let value = match &self.info.slot(slot)?.algorithm {
            crate::gpg::Algorithm::Rsa { n, e } => {
                [tlv(0x81, n), tlv(0x82, e)].concat()
            }
            crate::gpg::Algorithm::Ed25519 { point }
            | crate::gpg::Algorithm::Cv25519 { point } => tlv(0x86, point),
        };
        Some(tlv(0x7F49, &value))
    }

    /// Handles a command APDU.
    pub fn command(&mut self, apdu: &[u8]) -> Step {
        let Some(apdu) = parse(apdu) else {
            return Step::Reply(status(SW_WRONG_LENGTH));
        };
        if apdu.cla & !0x10 != 0 {
            return Step::Reply(status(SW_CLA));
        }
        if apdu.ins != 0xC0 {
            self.pending.clear();
        }
        // Command chaining: collect the data until the last command.
        let last = apdu.cla & 0x10 == 0;
        if self.chain_too_long
            || self.chained.len() + apdu.data.len() > MAX_COMMAND_DATA
        {
            // Refuse the whole chain, not just up to here: its rest must
            // not run as a command of its own.
            self.chained.clear();
            self.chain_too_long = !last;
            return Step::Reply(status(SW_WRONG_LENGTH));
        }
        if !last {
            self.chained.extend_from_slice(apdu.data);
            return Step::Reply(status(SW_OK));
        }
        let data = if self.chained.is_empty() {
            zeroize::Zeroizing::new(apdu.data.to_vec())
        } else {
            let mut data = std::mem::take(&mut self.chained);
            data.extend_from_slice(apdu.data);
            data
        };
        self.short = !apdu.extended;
        match (apdu.ins, apdu.p1, apdu.p2) {
            // SELECT by AID: only the OpenPGP application.
            (0xA4, 0x04, _) => {
                Step::Reply(status(if data.starts_with(OPENPGP_AID) {
                    SW_OK
                } else {
                    SW_NOT_FOUND
                }))
            }
            (0xA4, ..) => Step::Reply(status(SW_NOT_FOUND)),
            // GET DATA
            (0xCA, p1, p2) => {
                let tag = u16::from_be_bytes([p1, p2]);
                let reply = self.data_object(tag).map_or_else(
                    || status(SW_NO_DATA),
                    |value| self.respond(&value),
                );
                Step::Reply(reply)
            }
            // GET RESPONSE
            (0xC0, ..) => {
                if self.pending.is_empty() {
                    return Step::Reply(status(SW_CONDITIONS));
                }
                let pending = std::mem::take(&mut self.pending);
                Step::Reply(self.respond(&pending))
            }
            // VERIFY: reset the status, ask for it, or check a PIN.
            (0x20, 0xFF, 0x81 | 0x82) => {
                self.verified[usize::from(apdu.p2 - 0x81)] = false;
                Step::Reply(status(SW_OK))
            }
            (0x20, 0x00, 0x81 | 0x82) => {
                let index = usize::from(apdu.p2 - 0x81);
                if self.tries() == 0 {
                    Step::Reply(status(SW_BLOCKED))
                } else if data.is_empty() {
                    Step::Reply(if self.verified[index] {
                        status(SW_OK)
                    } else {
                        vec![0x63, 0xC0 | self.tries()]
                    })
                } else {
                    self.verifying = Some(index);
                    Step::Verify { pin: data }
                }
            }
            // The admin PIN: there is nothing to administer.
            (0x20, _, 0x83) => Step::Reply(status(SW_BLOCKED)),
            (0x20, ..) => Step::Reply(status(SW_WRONG_P1P2)),
            // PSO: COMPUTE DIGITAL SIGNATURE
            (0x2A, 0x9E, 0x9A) => self.operate(Slot::Sign, 0, data),
            // PSO: DECIPHER
            (0x2A, 0x80, 0x86) => {
                let Some(data) = cryptogram(&data) else {
                    return Step::Reply(status(SW_WRONG_DATA));
                };
                self.operate(Slot::Decrypt, 1, data)
            }
            // INTERNAL AUTHENTICATE
            (0x88, 0x00, 0x00) => self.operate(Slot::Authenticate, 1, data),
            // GENERATE ASYMMETRIC KEY PAIR, reading the public key.
            (0x47, 0x81, 0x00) => {
                let slot = match data.first() {
                    Some(0xB6) => Slot::Sign,
                    Some(0xB8) => Slot::Decrypt,
                    Some(0xA4) => Slot::Authenticate,
                    _ => return Step::Reply(status(SW_WRONG_DATA)),
                };
                let reply = self.public_key(slot).map_or_else(
                    || status(SW_NO_DATA),
                    |key| self.respond(&key),
                );
                Step::Reply(reply)
            }
            // Generating or importing keys, changing PINs, PUT DATA and
            // the like: the vault holds the keys.
            (0x47 | 0xDA | 0xDB | 0x24 | 0x2C | 0xE6 | 0x44, ..) => {
                Step::Reply(status(SW_SECURITY))
            }
            _ => Step::Reply(status(SW_INS)),
        }
    }

    fn operate(
        &mut self,
        slot: Slot,
        pin: usize,
        data: zeroize::Zeroizing<Vec<u8>>,
    ) -> Step {
        let Some(part) = self.info.slot(slot) else {
            return Step::Reply(status(SW_NO_DATA));
        };
        if !self.verified[pin] {
            return Step::Reply(status(SW_SECURITY));
        }
        let keygrip = part.keygrip;
        self.operating = Some(slot);
        Step::Operate {
            slot,
            keygrip,
            data,
        }
    }

    /// The result of the PIN check a [`Step::Verify`] asked for.
    pub fn verified(&mut self, result: &Verified) -> Vec<u8> {
        let Some(index) = self.verifying.take() else {
            return status(SW_CONDITIONS);
        };
        match result {
            Verified::Correct => {
                self.tries
                    .store(PIN_TRIES, std::sync::atomic::Ordering::SeqCst);
                self.verified[index] = true;
                status(SW_OK)
            }
            Verified::Wrong => {
                self.verified[index] = false;
                let left = self.tries().saturating_sub(1);
                self.tries.store(left, std::sync::atomic::Ordering::SeqCst);
                if left == 0 {
                    status(SW_BLOCKED)
                } else {
                    vec![0x63, 0xC0 | left]
                }
            }
            Verified::Failed => status(SW_UNKNOWN),
        }
    }

    /// The result of the operation a [`Step::Operate`] asked for.
    pub fn operated(&mut self, result: Option<&[u8]>) -> Vec<u8> {
        let Some(slot) = self.operating.take() else {
            return status(SW_CONDITIONS);
        };
        let Some(result) = result else {
            return status(SW_UNKNOWN);
        };
        if slot == Slot::Sign {
            self.signatures = self.signatures.wrapping_add(1) & 0x00FF_FFFF;
        }
        self.respond(result)
    }
}

/// The data of a PSO:DECIPHER: an RSA cryptogram after its padding
/// indicator byte `00`, or the ephemeral point of an ECDH cipher DO
/// (`A6 { 7F49 { 86 point } }`), without the `40` prefix of Curve25519.
fn cryptogram(data: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    match data.first()? {
        0x00 => Some(zeroize::Zeroizing::new(data[1..].to_vec())),
        0xA6 => {
            let inner = tlv_value(data, &[0xA6])?;
            let key = tlv_value(inner, &[0x7F, 0x49])?;
            let point = tlv_value(key, &[0x86])?;
            let point = match point {
                [0x40, rest @ ..] if rest.len() == 32 => rest,
                _ => point,
            };
            Some(zeroize::Zeroizing::new(point.to_vec()))
        }
        _ => None,
    }
}

/// The value of a BER-TLV at the start of `data` with the tag `tag`.
fn tlv_value<'a>(data: &'a [u8], tag: &[u8]) -> Option<&'a [u8]> {
    let rest = data.strip_prefix(tag)?;
    let (len, rest) = match rest.first()? {
        0x81 => (usize::from(*rest.get(1)?), rest.get(2..)?),
        0x82 => (
            usize::from(u16::from_be_bytes([*rest.get(1)?, *rest.get(2)?])),
            rest.get(3..)?,
        ),
        len @ 0..=0x7F => (usize::from(*len), rest.get(1..)?),
        _ => return None,
    };
    rest.get(..len)
}

/// vpcd's control codes.
const POWER_OFF: u8 = 0;
const POWER_ON: u8 = 1;
const RESET: u8 = 2;
const GET_ATR: u8 = 4;

/// What [`serve`] needs from the agent.
pub trait Owner: Send + Sync {
    /// The card at the slot now, or `None` when there is none: vpcd then
    /// sees no card.
    fn card(&self) -> Option<CardInfo>;
    /// Wrong PINs left for the card of an item.
    fn tries(
        &self,
        item_id: &str,
    ) -> std::sync::Arc<std::sync::atomic::AtomicU8>;
    /// Checks the master password.
    fn verify(
        &self,
        pin: zeroize::Zeroizing<Vec<u8>>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Verified> + Send + '_>,
    >;
    /// Signs or decrypts with the key of an item (see [`Step::Operate`]).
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
    >;
}

async fn read_message(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let mut len = [0; 2];
    stream.read_exact(&mut len).await?;
    let mut message =
        zeroize::Zeroizing::new(vec![
            0;
            usize::from(u16::from_be_bytes(len))
        ]);
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(
    stream: &mut tokio::net::TcpStream,
    message: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let len = u16::try_from(message.len())
        .map_err(|_| std::io::Error::other("response too long"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(message).await?;
    stream.flush().await
}

/// Serves one vpcd connection for the card `owner` has at this slot. It
/// ends when vpcd hangs up, or when the card goes away or becomes another
/// one: vpcd then sees the card removed and connects again.
pub async fn serve(
    mut stream: tokio::net::TcpStream,
    owner: &dyn Owner,
) -> std::io::Result<()> {
    let Some(info) = owner.card() else {
        return Ok(());
    };
    let tries = owner.tries(&info.item_id);
    let mut card = Card::new(info, tries);
    loop {
        let message = read_message(&mut stream).await?;
        if owner.card().as_ref() != Some(card.info()) {
            return Ok(());
        }
        match message.as_slice() {
            [POWER_OFF | POWER_ON | RESET] => card.reset(),
            [GET_ATR] => write_message(&mut stream, &atr()).await?,
            [_] => {}
            apdu => {
                let reply = match card.command(apdu) {
                    Step::Reply(reply) => reply,
                    Step::Verify { pin } => {
                        let result = owner.verify(pin).await;
                        card.verified(&result)
                    }
                    Step::Operate {
                        slot,
                        keygrip,
                        data,
                    } => {
                        let item = card.info().item_id.clone();
                        let result =
                            owner.operate(item, slot, keygrip, data).await;
                        card.operated(result.as_deref().map(Vec::as_slice))
                    }
                };
                let reply = zeroize::Zeroizing::new(reply);
                write_message(&mut stream, &reply).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> CardInfo {
        let part =
            |created: u32, algorithm, sign, encrypt| crate::gpg::Part {
                keygrip: [created.to_be_bytes()[3]; 20],
                fingerprint: [created.to_be_bytes()[3] + 1; 20],
                created,
                algorithm,
                sign,
                encrypt,
                authenticate: false,
            };
        CardInfo::new(
            "item",
            "Jane Doe",
            &[
                part(
                    10,
                    crate::gpg::Algorithm::Ed25519 { point: vec![7; 32] },
                    true,
                    false,
                ),
                part(
                    20,
                    crate::gpg::Algorithm::Cv25519 { point: vec![8; 32] },
                    false,
                    true,
                ),
                part(
                    30,
                    crate::gpg::Algorithm::Rsa {
                        n: vec![0xC5; 512],
                        e: vec![1, 0, 1],
                    },
                    false,
                    true,
                ),
            ],
        )
    }

    fn card() -> Card {
        Card::new(
            info(),
            std::sync::Arc::new(std::sync::atomic::AtomicU8::new(PIN_TRIES)),
        )
    }

    fn reply(card: &mut Card, apdu: &[u8]) -> Vec<u8> {
        match card.command(apdu) {
            Step::Reply(reply) => reply,
            _ => panic!("expected a reply"),
        }
    }

    #[test]
    fn slots_take_the_newest_usable_part() {
        let info = info();
        assert_eq!(info.slots[0].as_ref().unwrap().created, 10);
        assert_eq!(info.slots[1].as_ref().unwrap().created, 30);
        assert!(info.slots[2].is_none());
    }

    #[test]
    fn atr_check_byte_is_right() {
        let atr = atr();
        assert_eq!(atr[1..].iter().fold(0, |check, b| check ^ b), 0);
    }

    #[test]
    fn selects_only_openpgp() {
        let mut card = card();
        assert_eq!(
            reply(&mut card, &[0, 0xA4, 4, 0, 6, 0xD2, 0x76, 0, 1, 0x24, 1]),
            SW_OK
        );
        assert_eq!(
            reply(&mut card, &[0, 0xA4, 4, 0, 5, 0xA0, 0, 0, 3, 8]),
            SW_NOT_FOUND
        );
    }

    #[test]
    fn answers_data_objects() {
        let mut card = card();
        let aid = reply(&mut card, &[0, 0xCA, 0, 0x4F, 0]);
        assert_eq!(&aid[..6], OPENPGP_AID);
        assert_eq!(&aid[6..10], &AID_VERSION_AND_MANUFACTURER);
        assert_eq!(&aid[16..], &SW_OK);
        let sig = reply(&mut card, &[0, 0xCA, 0, 0xC1, 0]);
        assert_eq!(sig[0], 0x16);
        let dec = reply(&mut card, &[0, 0xCA, 0, 0xC2, 0]);
        assert_eq!(&dec[..3], &[0x01, 0x10, 0x00]);
        let pw = reply(&mut card, &[0, 0xCA, 0, 0xC4, 0]);
        assert_eq!(pw[4], PIN_TRIES);
        let related = reply(&mut card, &[0, 0xCA, 0, 0x6E, 0]);
        assert_eq!(related[0], 0x6E);
        assert_eq!(&related[related.len() - 2..], &SW_OK);
        assert_eq!(reply(&mut card, &[0, 0xCA, 0x7F, 0x74, 0]), SW_NO_DATA);
    }

    #[test]
    fn long_responses_come_in_chunks() {
        let mut card = card();
        let first = reply(&mut card, &[0, 0x47, 0x81, 0, 2, 0xB8, 0, 0]);
        assert_eq!(first.len(), 258);
        assert_eq!(first[256], 0x61);
        let mut key = first[..256].to_vec();
        let mut last = first;
        while last[last.len() - 2] == 0x61 {
            last = reply(&mut card, &[0, 0xC0, 0, 0, last[last.len() - 1]]);
            key.extend_from_slice(&last[..last.len() - 2]);
        }
        assert_eq!(&last[last.len() - 2..], &SW_OK);
        assert_eq!(&key[..2], &[0x7F, 0x49]);
        assert_eq!(
            tlv_value(&key, &[0x7F, 0x49]).unwrap().len(),
            4 + 512 + 5
        );
    }

    #[test]
    fn operations_need_the_pin() {
        let mut card = card();
        assert_eq!(
            reply(&mut card, &[0, 0x2A, 0x9E, 0x9A, 1, 0xAB]),
            SW_SECURITY
        );
        let Step::Verify { pin } =
            card.command(&[0, 0x20, 0, 0x81, 3, b'p', b'w', b'd'])
        else {
            panic!("expected a PIN check");
        };
        assert_eq!(pin.as_slice(), b"pwd");
        assert_eq!(card.verified(&Verified::Wrong), [0x63, 0xC2]);
        let Step::Verify { .. } =
            card.command(&[0, 0x20, 0, 0x81, 3, b'p', b'w', b'd'])
        else {
            panic!("expected a PIN check");
        };
        assert_eq!(card.verified(&Verified::Correct), SW_OK);
        assert_eq!(reply(&mut card, &[0, 0x20, 0, 0x81]), SW_OK);
        assert_eq!(reply(&mut card, &[0, 0xCA, 0, 0xC4, 0])[4], PIN_TRIES);
        let Step::Operate {
            slot,
            keygrip,
            data,
        } = card.command(&[0, 0x2A, 0x9E, 0x9A, 1, 0xAB])
        else {
            panic!("expected an operation");
        };
        assert_eq!(slot, Slot::Sign);
        assert_eq!(keygrip, [10; 20]);
        assert_eq!(data.as_slice(), &[0xAB]);
        assert_eq!(card.operated(Some(&[1, 2][..])), [1, 2, 0x90, 0x00]);
        // Decryption needs PW1 for the other operations.
        assert_eq!(
            reply(&mut card, &[0, 0x2A, 0x80, 0x86, 2, 0, 1]),
            SW_SECURITY
        );
        card.reset();
        assert_eq!(
            reply(&mut card, &[0, 0x2A, 0x9E, 0x9A, 1, 0xAB]),
            SW_SECURITY
        );
    }

    #[test]
    fn wrong_pins_block_the_card() {
        let mut card = card();
        for left in (0..PIN_TRIES).rev() {
            let Step::Verify { .. } =
                card.command(&[0, 0x20, 0, 0x82, 1, b'x'])
            else {
                panic!("expected a PIN check");
            };
            let reply = card.verified(&Verified::Wrong);
            if left == 0 {
                assert_eq!(reply, SW_BLOCKED);
            } else {
                assert_eq!(reply, [0x63, 0xC0 | left]);
            }
        }
        assert_eq!(
            reply(&mut card, &[0, 0x20, 0, 0x82, 1, b'x']),
            SW_BLOCKED
        );
    }

    #[test]
    fn chains_have_a_maximum_length() {
        let mut card = card();
        card.verified = [true; 2];
        let mut part = vec![0x10, 0x2A, 0x9E, 0x9A, 255];
        part.extend_from_slice(&[1; 255]);
        for _ in 0..MAX_COMMAND_DATA / 255 {
            assert_eq!(reply(&mut card, &part), SW_OK);
        }
        for _ in 0..3 {
            assert_eq!(reply(&mut card, &part), SW_WRONG_LENGTH);
            assert!(card.chained.is_empty());
        }
        // The last part does not run as a command of its own ...
        let last = [0, 0x2A, 0x9E, 0x9A, 1, 1, 0];
        assert_eq!(reply(&mut card, &last), SW_WRONG_LENGTH);
        // ... and the command after the chain works again.
        assert!(matches!(card.command(&last), Step::Operate { .. }));
    }

    #[test]
    fn decipher_takes_chained_ecdh_points() {
        let mut card = card();
        card.verified = [true; 2];
        let mut cipher = vec![0x40];
        cipher.extend_from_slice(&[9; 32]);
        let cipher = tlv(0xA6, &tlv(0x7F49, &tlv(0x86, &cipher)));
        let (head, tail) = cipher.split_at(10);
        let mut first = vec![0x10, 0x2A, 0x80, 0x86, 10];
        first.extend_from_slice(head);
        assert_eq!(reply(&mut card, &first), SW_OK);
        let mut last = vec![0, 0x2A, 0x80, 0x86];
        last.push(u8::try_from(tail.len()).unwrap());
        last.extend_from_slice(tail);
        last.push(0);
        let Step::Operate { slot, data, .. } = card.command(&last) else {
            panic!("expected an operation");
        };
        assert_eq!(slot, Slot::Decrypt);
        assert_eq!(data.as_slice(), &[9; 32]);
    }
}
