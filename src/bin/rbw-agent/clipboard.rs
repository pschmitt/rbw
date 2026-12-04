#![cfg_attr(not(feature = "clipboard"), allow(dead_code))]

// Clearing what the agent put on the system clipboard (`ClipboardStore`:
// `rbw get -c`, `rbw code -c`, the TUI's copies, the browser host's copies).
//
// After `clipboardClearAfter` seconds (default 30, `0` never) and when the
// agent locks, the clipboard is emptied, but only if it still holds what the
// agent put there: whatever the user copied in the meantime stays. To tell,
// the agent keeps a keyed hash of the value, not the value: the key is
// random and lives only in this process, so the hash says nothing about the
// secret to anyone who reads the agent's memory later, and the plaintext
// doesn't stay in the agent after the copy.
//
// Only the system clipboard can be cleared. OSC 52 (the client writing to
// its terminal) has no read-back, so the client can't know whether the
// clipboard still holds its value; it is documented as not cleared.

use sha2::Digest as _;

// What the agent copied last and not yet cleared.
struct Pending {
    digest: [u8; 32],
    // Which copy this is, so a timer of an earlier copy doesn't clear the
    // clipboard early for a later one.
    generation: u64,
}

static PENDING: std::sync::Mutex<Option<Pending>> =
    std::sync::Mutex::new(None);
static GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

fn key() -> &'static [u8; 32] {
    KEY.get_or_init(|| {
        use rand::Rng as _;
        let mut key = [0_u8; 32];
        rand::rng().fill_bytes(&mut key);
        key
    })
}

// SHA-256 over the key and the text. The key comes first and the text
// follows to its end, so the length-extension weakness of the construction
// doesn't matter here (nothing is ever authenticated with it).
fn digest(key: &[u8; 32], text: &str) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(key);
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

// Whether to clear: the clipboard must hold exactly the copied value. An
// empty clipboard, an image, or anything else that can't be read as text is
// not ours.
fn still_ours(
    key: &[u8; 32],
    expected: &[u8; 32],
    current: Option<&str>,
) -> bool {
    current.is_some_and(|current| digest(key, current) == *expected)
}

fn lock() -> std::sync::MutexGuard<'static, Option<Pending>> {
    PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Note a copy and return its generation. `after == 0` turns clearing off,
// also for this copy at lock time.
fn remember(text: &str, after: u64) -> Option<u64> {
    let mut pending = lock();
    if after == 0 {
        *pending = None;
        return None;
    }
    let generation =
        GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    *pending = Some(Pending {
        digest: digest(key(), text),
        generation,
    });
    Some(generation)
}

// The value to compare against, if there is one for this clearing:
// `generation` is the copy a timer belongs to, `None` is the lock (whatever
// is pending). A timer whose copy was replaced does nothing.
fn take(generation: Option<u64>) -> Option<[u8; 32]> {
    let mut pending = lock();
    if generation
        .is_some_and(|g| pending.as_ref().map(|p| p.generation) != Some(g))
    {
        return None;
    }
    pending.take().map(|p| p.digest)
}

#[cfg(feature = "clipboard")]
fn clear_if_unchanged(
    clipboard: &mut Option<arboard::Clipboard>,
    generation: Option<u64>,
) {
    let Some(expected) = take(generation) else {
        return;
    };
    let Some(clipboard) = clipboard.as_mut() else {
        return;
    };
    if still_ours(key(), &expected, clipboard.get_text().ok().as_deref()) {
        match clipboard.clear() {
            Ok(()) => log::debug!("cleared the clipboard"),
            Err(e) => log::warn!("couldn't clear the clipboard: {e}"),
        }
    }
}

/// Note that `text` was just put on the clipboard and clear it after the
/// configured time (unless it was changed meanwhile).
#[cfg(feature = "clipboard")]
pub fn copied(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
    after: u64,
) {
    let Some(generation) = remember(text, after) else {
        return;
    };
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(after)).await;
        let mut state = state.lock().await;
        clear_if_unchanged(&mut state.clipboard, Some(generation));
    });
}

/// The agent locked: clear what it copied, if it is still there.
#[cfg(feature = "clipboard")]
pub fn locked(clipboard: &mut Option<arboard::Clipboard>) {
    clear_if_unchanged(clipboard, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_copied_value_is_cleared() {
        let key = [7_u8; 32];
        let expected = digest(&key, "hunter2");
        assert!(still_ours(&key, &expected, Some("hunter2")));
        // The user copied something else meanwhile.
        assert!(!still_ours(&key, &expected, Some("something else")));
        assert!(!still_ours(&key, &expected, Some("hunter2 ")));
        // Empty, or not text at all.
        assert!(!still_ours(&key, &expected, Some("")));
        assert!(!still_ours(&key, &expected, None));
    }

    #[test]
    fn the_digest_is_keyed() {
        let a = digest(&[1; 32], "value");
        assert_ne!(a, digest(&[2; 32], "value"));
        assert_eq!(a, digest(&[1; 32], "value"));
        // Not the plain hash of the text.
        assert_ne!(a, <[u8; 32]>::from(sha2::Sha256::digest(b"value")));
    }

    // One test: the state is process-wide.
    #[test]
    fn a_newer_copy_cancels_older_timers_and_zero_turns_it_off() {
        let first = remember("one", 30).unwrap();
        let second = remember("two", 30).unwrap();
        assert!(second > first);
        // The first copy's timer finds a newer copy and leaves it alone.
        assert!(take(Some(first)).is_none());
        let expected = take(Some(second)).unwrap();
        assert!(still_ours(key(), &expected, Some("two")));
        // Taken: a second clearing (e.g. the lock after the timer) is a
        // no-op.
        assert!(take(None).is_none());

        // The lock takes whatever is pending.
        remember("three", 30).unwrap();
        assert!(take(None).is_some());

        // `0` means never, also at lock time.
        remember("four", 30).unwrap();
        assert!(remember("five", 0).is_none());
        assert!(take(None).is_none());
    }
}
