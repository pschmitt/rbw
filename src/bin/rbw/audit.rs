// Pure logic behind `rbw audit`: password strength estimate, reuse
// detection and the Have I Been Pwned range lookup. Nothing here prints or
// returns a password -- findings only reference entries.

use sha1::Digest as _;
use std::fmt::Write as _;

const HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Issue {
    Weak { estimated_bits: u32 },
    Reused { with: Vec<String> },
    Breached { count: u64 },
    Insecure { uri: String },
    // Follows another entry's password (`dev.pschmitt.rbw.follows`) but has a different
    // one; `rbw follows sync` copies it over.
    Drifted { follows: String },
    // Follows an entry that is gone.
    FollowsMissing { follows: String },
    // Follows an entry that fewer people can see, so rbw doesn't copy its
    // password.
    FollowsRefused { follows: String },
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Weak { estimated_bits } => {
                write!(f, "weak (~{estimated_bits} bits)")
            }
            Self::Reused { with } => {
                write!(f, "reused ({} other)", with.len())
            }
            Self::Breached { count } => write!(f, "breached ({count}x)"),
            Self::Insecure { .. } => write!(f, "http site"),
            Self::Drifted { follows } => {
                write!(f, "out of sync with {follows}")
            }
            Self::FollowsMissing { .. } => {
                write!(f, "follows a missing entry")
            }
            Self::FollowsRefused { follows } => {
                write!(f, "shared more widely than {follows}, not followed")
            }
        }
    }
}

// Passwords below this estimate are reported as weak (`rbw audit`'s default
// and the vault health page).
pub const WEAK_BITS: u32 = 60;

// Passwords seen in every leak list; guessed before anything else.
const COMMON: &[&str] = &[
    "password",
    "passw0rd",
    "letmein",
    "welcome",
    "admin",
    "administrator",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "login",
    "princess",
    "football",
    "baseball",
    "sunshine",
    "shadow",
    "superman",
    "trustno1",
    "changeme",
    "secret",
    "hunter",
    "hunter2",
    "qwerty",
    "qwertz",
    "azerty",
    "abc123",
    "test",
    "guest",
    "root",
    "default",
    "pass",
    "user",
    "freedom",
    "whatever",
    "starwars",
    "batman",
    "michael",
    "charlie",
    "mustang",
    "summer",
    "winter",
    "spring",
    "autumn",
    "hallo",
    "passwort",
];

const KEYBOARD_ROWS: &[&str] = &[
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwertzuiop",
    "yxcvbnm",
];

// Longest password analysed for patterns; the rest counts per character.
const PATTERN_LIMIT: usize = 128;

fn lg(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX)).log2()
}

fn words() -> &'static std::collections::HashSet<&'static str> {
    static WORDS: std::sync::OnceLock<
        std::collections::HashSet<&'static str>,
    > = std::sync::OnceLock::new();
    WORDS.get_or_init(|| {
        rbw::wordlist::EFF_LONG
            .iter()
            .copied()
            .filter(|word| word.len() >= 4)
            .chain(COMMON.iter().copied())
            .collect()
    })
}

// The letter a look-alike stands for (`P@ssw0rd` is `password`).
fn unleet(c: char) -> char {
    match c {
        '0' => 'o',
        '1' => 'l',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        '!' => 'i',
        _ => c.to_ascii_lowercase(),
    }
}

// The password, prepared once so that judging a segment allocates nothing.
struct Prepared {
    chars: Vec<char>,
    // Lowercase ASCII per character; 0 for anything else (matches nothing).
    lower: Vec<u8>,
    // The letter each character stands for (`unleet`), as ASCII; 0 if none.
    plain: Vec<u8>,
}

impl Prepared {
    fn new(chars: Vec<char>) -> Self {
        let byte = |c: char| u8::try_from(c).ok().filter(u8::is_ascii);
        let lower = chars
            .iter()
            .map(|c| byte(c.to_ascii_lowercase()).unwrap_or(0))
            .collect();
        let plain = chars
            .iter()
            .map(|&c| byte(unleet(c)).unwrap_or(0))
            .collect();
        Self {
            chars,
            lower,
            plain,
        }
    }
}

// Longest pattern recognised in one piece; a longer one is several pieces
// (this bounds the work per character, whatever the password's length).
const SEGMENT_LIMIT: usize = 24;
// Longest dictionary entry (`administrator`).
const WORD_LIMIT: usize = 13;

// What guessing the segment `start..end` costs, in bits, if it is a pattern
// an attacker tries before brute force; None if it is not one. Everything
// before `start` is the context for repeats; `pool_bits` is log2 of the
// alphabet.
fn pattern_bits(
    p: &Prepared,
    start: usize,
    end: usize,
    pool_bits: f64,
) -> Option<f64> {
    let chars = &p.chars[start..end];
    let before = &p.chars[..start];
    let len = chars.len();
    if len >= 3 {
        // Repeats of the text just before: "aaaa", "abcabc".
        for block in 1..=len.min(8) {
            let repeats = before.len() >= block && {
                let from = before.len() - block;
                chars
                    .iter()
                    .enumerate()
                    .all(|(i, c)| *c == before[from + (i % block)])
            };
            if repeats {
                return Some(2.0 + lg(block) + lg(len));
            }
        }
        // Runs like "abcd" or "4321" (letters and digits only).
        let step =
            i64::from(u32::from(chars[1])) - i64::from(u32::from(chars[0]));
        if (step == 1 || step == -1)
            && chars.windows(2).all(|w| {
                i64::from(u32::from(w[1])) - i64::from(u32::from(w[0]))
                    == step
            })
            && chars.iter().all(char::is_ascii_alphanumeric)
        {
            return Some(pool_bits + lg(len) + 1.0);
        }
        // Keyboard rows, either direction.
        let lower = &p.lower[start..end];
        if KEYBOARD_ROWS.iter().any(|row| {
            row.as_bytes()
                .windows(len)
                .any(|w| w == lower || w.iter().eq(lower.iter().rev()))
        }) {
            return Some(pool_bits + lg(len) + 2.0);
        }
    }
    // A plausible year.
    if len == 4
        && chars.iter().all(char::is_ascii_digit)
        && ((chars[0] == '1' && chars[1] == '9')
            || (chars[0] == '2' && chars[1] == '0'))
    {
        return Some(7.0);
    }
    // A dictionary word, with the usual capitals and look-alikes.
    if (4..=WORD_LIMIT).contains(&len) {
        let plain = &p.plain[start..end];
        if !plain.iter().all(u8::is_ascii_lowercase) {
            return None;
        }
        let normal = std::str::from_utf8(plain).ok()?;
        if words().contains(normal) {
            let size = lg(words().len());
            let upper = chars.iter().filter(|c| c.is_uppercase()).count();
            let leet = chars
                .iter()
                .zip(plain)
                .filter(|(c, n)| c.to_ascii_lowercase() != char::from(**n))
                .count();
            let case = if upper == 0 {
                0.0
            } else if upper == 1 && chars[0].is_uppercase() {
                1.0
            } else {
                lg(len) + 1.0
            };
            let leet = if leet == 0 { 0.0 } else { 1.0 + lg(leet) };
            return Some(size + case + leet);
        }
    }
    None
}

// An estimate of the guesses an attacker needs, in bits: the cheapest way
// to write the password as a sequence of guessable pieces (dictionary words
// with capitals and look-alike characters, repeats, runs like "abcd" or
// "1234", keyboard rows, years) and single characters at the cost of the
// alphabet the password uses. Short of a real guesser (zxcvbn), but it sees
// what a length-and-classes count cannot: "Password1!" is nothing.
pub fn estimate_bits(password: &str) -> u32 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0;
    }
    let prepared = Prepared::new(chars);
    let chars = &prepared.chars;
    let mut pool = 0_u32;
    let mut seen = [false; 5];
    for &c in chars {
        let class = if c.is_ascii_lowercase() {
            0
        } else if c.is_ascii_uppercase() {
            1
        } else if c.is_ascii_digit() {
            2
        } else if c.is_ascii() {
            3
        } else {
            4
        };
        if !seen[class] {
            seen[class] = true;
            pool += [26, 26, 10, 33, 100][class];
        }
    }
    let pool_bits = f64::from(pool).log2();
    let analysed = chars.len().min(PATTERN_LIMIT);
    // best[i]: the cheapest guess count for the first i characters.
    let mut best = vec![f64::INFINITY; analysed + 1];
    best[0] = 0.0;
    for end in 1..=analysed {
        let mut cheapest = best[end - 1] + pool_bits;
        let (first, last) =
            (end.saturating_sub(SEGMENT_LIMIT), end.saturating_sub(2));
        for (start, base) in best.iter().enumerate().take(last).skip(first) {
            if let Some(bits) = pattern_bits(&prepared, start, end, pool_bits)
            {
                cheapest = cheapest.min(base + bits);
            }
        }
        best[end] = cheapest;
    }
    let rest = u32::try_from(chars.len() - analysed).unwrap_or(u32::MAX);
    let total = pool_bits.mul_add(f64::from(rest), best[analysed]);
    // `total` is finite and non-negative; f64 -> u32 has no lossless
    // conversion trait, and `as` saturates anyway.
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let bits = total.floor() as u32;
    bits
}

// Whether a login URI sends the password over plain HTTP. Local addresses
// (`localhost`, loopback IPs) never leave the machine and are fine.
pub fn is_insecure_uri(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri.trim()) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            domain != "localhost" && !domain.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        None => false,
    }
}

// Groups entry indices sharing the same password; only groups of two or
// more are returned.
pub fn reused_groups<'a>(
    passwords: impl IntoIterator<Item = &'a str>,
) -> Vec<Vec<usize>> {
    let mut by_password: std::collections::HashMap<&str, Vec<usize>> =
        std::collections::HashMap::new();
    for (index, password) in passwords.into_iter().enumerate() {
        by_password.entry(password).or_default().push(index);
    }
    let mut groups: Vec<Vec<usize>> = by_password
        .into_values()
        .filter(|indices| indices.len() > 1)
        .collect();
    groups.sort();
    groups
}

// Uppercase hex SHA-1, split into the 5-character prefix sent to the API
// and the 35-character suffix matched locally (k-anonymity).
pub fn hibp_hash(password: &str) -> (String, String) {
    let digest = sha1::Sha1::digest(password.as_bytes());
    let hex = digest.iter().fold(String::with_capacity(40), |mut hex, b| {
        let _ = write!(hex, "{b:02X}");
        hex
    });
    let (prefix, suffix) = hex.split_at(5);
    (prefix.to_string(), suffix.to_string())
}

// Parses a range response (`SUFFIX:COUNT` per line). Padding entries
// (`Add-Padding: true`) have a count of 0 and therefore never match.
pub fn hibp_count(range_body: &str, suffix: &str) -> u64 {
    range_body
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, count)| count.trim().parse().ok())
        .unwrap_or(0)
}

pub fn hibp_range(
    client: &reqwest::blocking::Client,
    prefix: &str,
) -> anyhow::Result<String> {
    let response = client
        .get(format!("{HIBP_RANGE_URL}{prefix}"))
        .header("Add-Padding", "true")
        .header("User-Agent", concat!("rbw/", env!("CARGO_PKG_VERSION")))
        .send()?
        .error_for_status()?;
    Ok(response.text()?)
}

// Range answers kept in memory for a while, by hash prefix only: a body is
// the list of hash suffixes HIBP knows under that prefix, nothing of ours.
const RANGE_CACHE_TTL: std::time::Duration =
    std::time::Duration::from_hours(1);
const RANGE_CACHE_MAX: usize = 4096;
// Give up after this many failed lookups (offline, blocked, rate limited).
const MAX_FAILED_LOOKUPS: usize = 3;
const LOOKUP_THREADS: usize = 6;

#[derive(Default)]
pub struct RangeCache {
    ranges: std::sync::Mutex<
        std::collections::HashMap<
            String,
            (std::time::Instant, std::sync::Arc<str>),
        >,
    >,
}

impl RangeCache {
    pub fn global() -> &'static Self {
        static CACHE: std::sync::OnceLock<RangeCache> =
            std::sync::OnceLock::new();
        CACHE.get_or_init(Self::default)
    }

    fn get(&self, prefix: &str) -> Option<std::sync::Arc<str>> {
        let ranges = self.ranges.lock().ok()?;
        let (stored, body) = ranges.get(prefix)?;
        (stored.elapsed() < RANGE_CACHE_TTL).then(|| body.clone())
    }

    fn put(&self, prefix: &str, body: &str) {
        let Ok(mut ranges) = self.ranges.lock() else {
            return;
        };
        ranges.retain(|_, (stored, _)| stored.elapsed() < RANGE_CACHE_TTL);
        if ranges.len() >= RANGE_CACHE_MAX {
            ranges.clear();
        }
        ranges.insert(
            prefix.to_owned(),
            (std::time::Instant::now(), body.into()),
        );
    }
}

pub struct ExposedReport {
    // Per password, in order: how often it appears in known breaches, or
    // None if it could not be checked.
    pub counts: Vec<Option<u64>>,
    pub failed: bool,
}

// A client for the range API. Plain on purpose: no Bitwarden headers and no
// client certificate (those belong to the vault server); it honours the
// standard proxy variables like any reqwest client.
pub fn hibp_client() -> anyhow::Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15))
        .build()?)
}

// Looks every password up through `fetch` (the range API: only the hash
// prefix goes in), several prefixes at a time. Prefixes shared by passwords
// are fetched once, and answers are kept in `cache`.
pub fn check_exposed<F>(
    passwords: &[&str],
    cache: &RangeCache,
    fetch: F,
) -> ExposedReport
where
    F: Fn(&str) -> anyhow::Result<String> + Sync,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hashes: Vec<(String, String)> =
        passwords.iter().map(|pw| hibp_hash(pw)).collect();
    let mut prefixes: Vec<&str> =
        hashes.iter().map(|(prefix, _)| prefix.as_str()).collect();
    prefixes.sort_unstable();
    prefixes.dedup();
    let bodies = std::sync::Mutex::new(std::collections::HashMap::<
        &str,
        std::sync::Arc<str>,
    >::new());
    let next = AtomicUsize::new(0);
    let failures = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..LOOKUP_THREADS.min(prefixes.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::SeqCst);
                let Some(&prefix) = prefixes.get(index) else {
                    break;
                };
                if failures.load(Ordering::SeqCst) >= MAX_FAILED_LOOKUPS {
                    break;
                }
                let body = cache.get(prefix).or_else(|| {
                    fetch(prefix).map_or_else(
                        |_| {
                            failures.fetch_add(1, Ordering::SeqCst);
                            None
                        },
                        |body| {
                            cache.put(prefix, &body);
                            Some(body.into())
                        },
                    )
                });
                if let (Some(body), Ok(mut bodies)) = (body, bodies.lock()) {
                    bodies.insert(prefix, body);
                }
            });
        }
    });
    let bodies = bodies.into_inner().unwrap_or_default();
    let counts = hashes
        .iter()
        .map(|(prefix, suffix)| {
            bodies
                .get(prefix.as_str())
                .map(|body| hibp_count(body, suffix))
        })
        .collect::<Vec<_>>();
    ExposedReport {
        failed: counts.iter().any(Option::is_none),
        counts,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_estimate_bits() {
        assert_eq!(estimate_bits(""), 0);
        assert!(estimate_bits("aaaaaaaaaaaaaaaaaaaa") < 20);
        assert!(estimate_bits("hunter2") < 40);
        assert!(estimate_bits("xK9#mQ2$vL7!pR4@wT6&") > 100);
        // diceware-style passphrase
        assert!(estimate_bits("correct horse battery staple") > 60);
        // random but ordinary: not weak
        assert!(estimate_bits("tG7vQ2mZ9xL4") >= WEAK_BITS);
    }

    #[test]
    fn test_estimate_bits_patterns() {
        // sequences and keyboard rows
        assert!(estimate_bits("abcdefghijkl") < 30);
        assert!(estimate_bits("987654321") < 30);
        assert!(estimate_bits("qwertyuiop") < 30);
        // a repeated block
        assert!(estimate_bits("abXY9abXY9abXY9") < 45);
        // common words with capitals, digits and look-alikes
        assert!(estimate_bits("Password1!") < 35);
        assert!(estimate_bits("P@ssw0rd") < 30);
        assert!(estimate_bits("Summer2024") < 35);
        // patterns cost less than the same length of random characters
        assert!(
            estimate_bits("abcdefghijkl") < estimate_bits("kqzvmxjwpbty")
        );
        // very long input stays cheap to analyse and keeps growing
        let long = "xK9#mQ2$vL7!".repeat(40);
        assert!(estimate_bits(&long) > estimate_bits("xK9#mQ2$vL7!"));
    }

    #[test]
    fn test_generated_passwords_are_not_weak() {
        // The generator's default policy (every class) at ordinary lengths.
        for length in 16..=32 {
            for _ in 0..20 {
                let generated =
                    rbw::pwgen::generate(&rbw::pwgen::Generator::Password(
                        rbw::pwgen::PasswordOptions {
                            length,
                            ..rbw::pwgen::PasswordOptions::default()
                        },
                    ))
                    .unwrap();
                assert!(
                    estimate_bits(&generated) >= WEAK_BITS,
                    "{length} chars scored {}",
                    estimate_bits(&generated)
                );
            }
        }
        for _ in 0..100 {
            let phrase =
                rbw::pwgen::generate(&rbw::pwgen::Generator::Passphrase(
                    rbw::pwgen::PassphraseOptions::default(),
                ))
                .unwrap();
            assert!(
                estimate_bits(&phrase) >= WEAK_BITS,
                "passphrase scored {}",
                estimate_bits(&phrase)
            );
        }
    }

    #[test]
    fn test_estimate_bits_is_fast_on_long_passwords() {
        let passwords: Vec<String> = (0..2000)
            .map(|_| {
                rbw::pwgen::generate(&rbw::pwgen::Generator::Password(
                    rbw::pwgen::PasswordOptions {
                        length: 64,
                        ..rbw::pwgen::PasswordOptions::default()
                    },
                ))
                .unwrap()
            })
            .collect();
        let start = std::time::Instant::now();
        let total: u64 =
            passwords.iter().map(|p| u64::from(estimate_bits(p))).sum();
        let elapsed = start.elapsed();
        assert!(total > 0);
        // Generous: an unoptimised build took ~100x longer before the
        // segment cap and allocation-free matching.
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "2000 passwords took {elapsed:?}"
        );
    }

    #[test]
    fn test_is_insecure_uri() {
        assert!(is_insecure_uri("http://example.com/login"));
        assert!(is_insecure_uri(" HTTP://Example.com:8080 "));
        assert!(is_insecure_uri("http://192.168.1.10/"));
        assert!(is_insecure_uri("http://[2001:db8::1]/"));
        assert!(!is_insecure_uri("https://example.com"));
        assert!(!is_insecure_uri("http://localhost:3000"));
        assert!(!is_insecure_uri("http://app.localhost/"));
        assert!(!is_insecure_uri("http://127.0.0.1:8080/"));
        assert!(!is_insecure_uri("http://127.1.2.3/"));
        assert!(!is_insecure_uri("http://[::1]/"));
        assert!(!is_insecure_uri("androidapp://com.example"));
        assert!(!is_insecure_uri("example.com"));
        assert!(!is_insecure_uri(""));
    }

    #[test]
    fn test_check_exposed_sends_only_prefixes_and_caches() {
        let calls = std::sync::Mutex::new(Vec::<String>::new());
        let cache = RangeCache::default();
        let (prefix, suffix) = hibp_hash("password");
        let body = format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n{suffix}:42\r\n"
        );
        let fetch = |p: &str| -> anyhow::Result<String> {
            calls.lock().unwrap().push(p.to_owned());
            if p == prefix {
                Ok(body.clone())
            } else {
                Ok(String::from("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\r\n"))
            }
        };
        let passwords = ["password", "password", "a long unlikely one"];
        let report = check_exposed(&passwords, &cache, fetch);
        assert!(!report.failed);
        assert_eq!(report.counts, vec![Some(42), Some(42), Some(0)]);
        {
            let calls = calls.lock().unwrap();
            // each prefix once, never a suffix or a password
            assert_eq!(calls.len(), 2);
            assert!(calls.iter().all(|p| p.len() == 5));
            assert!(calls.contains(&prefix));
        }
        // the second run is served from memory
        let again = check_exposed(&passwords, &cache, |_| {
            anyhow::bail!("must not be called")
        });
        assert!(!again.failed);
        assert_eq!(again.counts, report.counts);
    }

    #[test]
    fn test_check_exposed_offline() {
        let cache = RangeCache::default();
        let passwords: Vec<String> =
            (0..20).map(|n| format!("password number {n}")).collect();
        let refs: Vec<&str> = passwords.iter().map(String::as_str).collect();
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let report = check_exposed(&refs, &cache, |_| {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            anyhow::bail!("offline")
        });
        assert!(report.failed);
        assert!(report.counts.iter().all(Option::is_none));
        // gives up early instead of trying every prefix
        assert!(attempts.load(std::sync::atomic::Ordering::SeqCst) < 20);
    }

    #[test]
    fn test_reused_groups() {
        let groups = reused_groups(["a", "b", "a", "c", "b", "a"]);
        assert_eq!(groups, vec![vec![0, 2, 5], vec![1, 4]]);
        assert_eq!(reused_groups(["a", "b"]).len(), 0);
    }

    #[test]
    fn test_hibp_hash_and_count() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (prefix, suffix) = hibp_hash("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                    1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(hibp_count(body, &suffix), 9_545_824);
        assert_eq!(hibp_count(body, &suffix.to_lowercase()), 9_545_824);
        assert_eq!(
            hibp_count(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            0
        );
        assert_eq!(
            hibp_count(body, "0000000000000000000000000000000000A"),
            0
        );
    }
}
