// Password and passphrase generation, modelled on Bitwarden's generator.
//
// A password has a length, four character sets that can each be switched
// off (uppercase, lowercase, numbers, special), a minimum number of digits
// and special characters, and an "avoid ambiguous characters" option.
// A passphrase has a number of words, a separator, and options to
// capitalize the words and to append a number to one of them.
//
// The minimums are guaranteed by construction (the required characters are
// drawn first, the rest from the whole pool, then everything is shuffled),
// never by retrying, so impossible settings are reported as errors instead
// of hanging. Everything is drawn from the operating system's CSPRNG
// (`rand::rng`).
//
// The older flag set (`no_symbols`, `only_numbers`, `nonconfusables`,
// `diceware`) keeps working: `GenFlags` maps it onto this model.

use rand::seq::{
    IndexedMutRandom as _, IndexedRandom as _, SliceRandom as _,
};

use crate::config::PasswordGenPolicy;

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const NUMBERS: &[u8] = b"0123456789";
const SPECIAL: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
// Bitwarden's "avoid ambiguous characters" set.
const AMBIGUOUS: &[u8] = b"Il1O0";
// The legacy `--nonconfusables` alphabet: lowercase letters and digits
// that cannot be mistaken for one another when written down.
const NONCONFUSABLE_LOWER: &[u8] = b"abcdefhjkmnpqrtuwxy";
const NONCONFUSABLE_NUMBERS: &[u8] = b"34678";

// Hardcoded fallbacks, used only when neither an explicit CLI flag nor the
// configured policy sets a value.
pub const DEFAULT_LEN: usize = 20;
pub const DEFAULT_WORDS: usize = 6;
pub const DEFAULT_SEPARATOR: &str = " ";
// A sanity bound, so a typo cannot ask for gigabytes.
pub const MAX_LEN: usize = 4096;

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum GenError {
    #[error("the password length must be at least 1")]
    ZeroLength,
    #[error("the length may not exceed {MAX_LEN}")]
    TooLong,
    #[error(
        "no character set is enabled: enable at least one of uppercase, \
         lowercase, numbers and special characters"
    )]
    NoCharacterSet,
    #[error("the minimum number of digits is {0}, but numbers are disabled")]
    MinNumbersWithoutNumbers(usize),
    #[error(
        "the minimum number of special characters is {0}, but special \
         characters are disabled"
    )]
    MinSpecialWithoutSpecial(usize),
    #[error(
        "the minimum digits ({min_numbers}) plus the minimum special \
         characters ({min_special}) exceed the length ({length})"
    )]
    MinimumsExceedLength {
        min_numbers: usize,
        min_special: usize,
        length: usize,
    },
    #[error("a passphrase needs at least 1 word")]
    NoWords,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: usize,
    pub min_special: usize,
    pub avoid_ambiguous: bool,
    // The legacy `--nonconfusables` alphabet (24 characters); it replaces
    // the letter and digit sets and has no uppercase or special characters.
    pub nonconfusables: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: DEFAULT_LEN,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 0,
            min_special: 0,
            avoid_ambiguous: false,
            nonconfusables: false,
        }
    }
}

struct Sets {
    upper: Vec<u8>,
    lower: Vec<u8>,
    numbers: Vec<u8>,
    special: Vec<u8>,
}

impl Sets {
    fn pool(&self) -> Vec<u8> {
        [&self.upper, &self.lower, &self.numbers, &self.special]
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }
}

impl PasswordOptions {
    fn sets(&self) -> Sets {
        let pick = |on: bool, set: &[u8]| -> Vec<u8> {
            if !on {
                return Vec::new();
            }
            set.iter()
                .copied()
                .filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(c)))
                .collect()
        };
        if self.nonconfusables {
            return Sets {
                upper: Vec::new(),
                lower: pick(self.lowercase, NONCONFUSABLE_LOWER),
                numbers: pick(self.numbers, NONCONFUSABLE_NUMBERS),
                special: Vec::new(),
            };
        }
        Sets {
            upper: pick(self.uppercase, UPPER),
            lower: pick(self.lowercase, LOWER),
            numbers: pick(self.numbers, NUMBERS),
            special: pick(self.special, SPECIAL),
        }
    }

    /// Size of the alphabet the password is drawn from.
    pub fn pool_size(&self) -> usize {
        self.sets().pool().len()
    }

    pub fn validate(&self) -> Result<(), GenError> {
        if self.length == 0 {
            return Err(GenError::ZeroLength);
        }
        if self.length > MAX_LEN {
            return Err(GenError::TooLong);
        }
        let sets = self.sets();
        if sets.pool().is_empty() {
            return Err(GenError::NoCharacterSet);
        }
        if self.min_numbers > 0 && sets.numbers.is_empty() {
            return Err(GenError::MinNumbersWithoutNumbers(self.min_numbers));
        }
        if self.min_special > 0 && sets.special.is_empty() {
            return Err(GenError::MinSpecialWithoutSpecial(self.min_special));
        }
        if self.min_numbers.saturating_add(self.min_special) > self.length {
            return Err(GenError::MinimumsExceedLength {
                min_numbers: self.min_numbers,
                min_special: self.min_special,
                length: self.length,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: DEFAULT_WORDS,
            separator: DEFAULT_SEPARATOR.to_string(),
            capitalize: false,
            include_number: false,
        }
    }
}

impl PassphraseOptions {
    pub fn validate(&self) -> Result<(), GenError> {
        if self.words == 0 {
            return Err(GenError::NoWords);
        }
        if self.words > MAX_LEN {
            return Err(GenError::TooLong);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Generator {
    Password(PasswordOptions),
    Passphrase(PassphraseOptions),
}

impl Generator {
    pub fn validate(&self) -> Result<(), GenError> {
        match self {
            Self::Password(o) => o.validate(),
            Self::Passphrase(o) => o.validate(),
        }
    }

    pub fn generate(&self) -> Result<String, GenError> {
        generate(self)
    }

    /// Approximate strength in bits: the number of random draws times the
    /// size of what is drawn from. The minimums are ignored (they only
    /// constrain where characters go).
    pub fn entropy_bits(&self) -> f64 {
        match self {
            Self::Password(o) => {
                float(o.length) * float(o.pool_size().max(1)).log2()
            }
            Self::Passphrase(o) => {
                let mut bits = float(o.words)
                    * float(crate::wordlist::EFF_LONG.len()).log2();
                if o.include_number {
                    bits += 10_f64.log2() + float(o.words).log2();
                }
                bits
            }
        }
    }
}

// Sizes here are far below `u32::MAX`; the clamp only avoids a bare cast.
fn float(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

pub fn generate(generator: &Generator) -> Result<String, GenError> {
    generator.validate()?;
    let mut rng = rand::rng();
    Ok(match generator {
        Generator::Password(o) => password(&mut rng, o),
        Generator::Passphrase(o) => passphrase(&mut rng, o),
    })
}

// `validate` has run, so every set drawn from is non-empty.
fn password(rng: &mut impl rand::Rng, o: &PasswordOptions) -> String {
    let sets = o.sets();
    let pool = sets.pool();
    let mut chars: Vec<u8> = Vec::with_capacity(o.length);
    for _ in 0..o.min_numbers {
        chars.extend(sets.numbers.choose(&mut *rng));
    }
    for _ in 0..o.min_special {
        chars.extend(sets.special.choose(&mut *rng));
    }
    while chars.len() < o.length {
        chars.extend(pool.choose(&mut *rng));
    }
    chars.shuffle(rng);
    // All sets are ASCII.
    String::from_utf8_lossy(&chars).into_owned()
}

fn passphrase(rng: &mut impl rand::Rng, o: &PassphraseOptions) -> String {
    let mut words: Vec<String> = (0..o.words)
        .map(|_| {
            let word = crate::wordlist::EFF_LONG
                .choose(&mut *rng)
                .copied()
                .unwrap_or_default();
            if o.capitalize {
                let mut chars = word.chars();
                chars.next().map_or_else(String::new, |first| {
                    first.to_ascii_uppercase().to_string() + chars.as_str()
                })
            } else {
                word.to_string()
            }
        })
        .collect();
    if o.include_number {
        let digit = char::from(*NUMBERS.choose(&mut *rng).unwrap_or(&b'0'));
        if let Some(word) = words.choose_mut(&mut *rng) {
            word.push(digit);
        }
    }
    words.join(&o.separator)
}

// Which of the older mutually exclusive types a flag set asks for.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
enum Legacy {
    NoSymbols,
    OnlyNumbers,
    NonConfusables,
}

impl Legacy {
    // What the old type implies for a character set, if anything.
    fn implies(self, set: Set) -> Option<bool> {
        match (self, set) {
            (Self::OnlyNumbers, Set::Numbers) => Some(true),
            (Self::NoSymbols, Set::Special) | (Self::OnlyNumbers, _) => {
                Some(false)
            }
            _ => None,
        }
    }
}

#[derive(Copy, Clone)]
enum Set {
    Upper,
    Lower,
    Numbers,
    Special,
}

// Generation flags, independent of where they came from (explicit CLI
// flags, or the configured default policy). `resolve` layers a CLI-sourced
// instance over a config-sourced one over the hardcoded fallbacks, so
// `rbw gen`, `rbw create --generate`, the TUI and the browser host share one
// priority order.
//
// `no_symbols`, `only_numbers`, `nonconfusables` and `diceware` are the
// original flags: the first three are mutually exclusive character-set
// shortcuts (priority in that order), and `diceware` selects a passphrase
// whose word count is `length`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenFlags {
    pub length: Option<usize>,
    pub no_symbols: bool,
    pub only_numbers: bool,
    pub nonconfusables: bool,
    pub diceware: bool,
    pub uppercase: Option<bool>,
    pub lowercase: Option<bool>,
    pub numbers: Option<bool>,
    pub special: Option<bool>,
    pub min_numbers: Option<usize>,
    pub min_special: Option<usize>,
    pub avoid_ambiguous: bool,
    pub words: Option<usize>,
    pub separator: Option<String>,
    pub capitalize: bool,
    pub include_number: bool,
}

impl GenFlags {
    fn legacy(&self) -> Option<Legacy> {
        if self.no_symbols {
            Some(Legacy::NoSymbols)
        } else if self.only_numbers {
            Some(Legacy::OnlyNumbers)
        } else if self.nonconfusables {
            Some(Legacy::NonConfusables)
        } else {
            None
        }
    }

    fn toggle(&self, set: Set) -> Option<bool> {
        match set {
            Set::Upper => self.uppercase,
            Set::Lower => self.lowercase,
            Set::Numbers => self.numbers,
            Set::Special => self.special,
        }
    }

    // Flags that only make sense for a password.
    fn password_specific(&self) -> bool {
        self.legacy().is_some()
            || self.uppercase.is_some()
            || self.lowercase.is_some()
            || self.numbers.is_some()
            || self.special.is_some()
            || self.min_numbers.is_some()
            || self.min_special.is_some()
            || self.avoid_ambiguous
    }

    fn passphrase_specific(&self) -> bool {
        self.diceware
            || self.words.is_some()
            || self.separator.is_some()
            || self.capitalize
            || self.include_number
    }

    /// Whether any generation flag is set at all (for the commands where a
    /// flag implies `--generate`).
    pub fn requested(&self) -> bool {
        self.length.is_some()
            || self.password_specific()
            || self.passphrase_specific()
    }
}

impl From<&PasswordGenPolicy> for GenFlags {
    fn from(policy: &PasswordGenPolicy) -> Self {
        Self {
            length: policy.length,
            no_symbols: policy.no_symbols,
            only_numbers: policy.only_numbers,
            nonconfusables: policy.nonconfusables,
            diceware: policy.diceware,
            uppercase: policy.uppercase,
            lowercase: policy.lowercase,
            numbers: policy.numbers,
            special: policy.special,
            min_numbers: policy.min_numbers,
            min_special: policy.min_special,
            avoid_ambiguous: policy.avoid_ambiguous,
            words: policy.words,
            separator: policy.separator.clone(),
            capitalize: policy.capitalize,
            include_number: policy.include_number,
        }
    }
}

// The generator to actually use: an explicit `cli` flag wins, then the
// configured default `policy`, then the hardcoded fallbacks (a
// `DEFAULT_LEN` password from every character set).
pub fn resolve(cli: &GenFlags, policy: &GenFlags) -> Generator {
    let passphrase = if cli.passphrase_specific() {
        true
    } else if cli.password_specific() {
        false
    } else {
        policy.diceware
    };
    if passphrase {
        // The original `--diceware` counts words with `length`. A policy's
        // length only counts words when that policy asked for a passphrase
        // (it is a password length otherwise).
        let words = cli
            .words
            .or(cli.length)
            .or(policy.words)
            .or_else(|| policy.diceware.then_some(policy.length).flatten())
            .unwrap_or(DEFAULT_WORDS);
        return Generator::Passphrase(PassphraseOptions {
            words,
            separator: cli
                .separator
                .clone()
                .or_else(|| policy.separator.clone())
                .unwrap_or_else(|| DEFAULT_SEPARATOR.to_string()),
            capitalize: cli.capitalize || policy.capitalize,
            include_number: cli.include_number || policy.include_number,
        });
    }
    // A CLI-given type replaces the policy's type entirely.
    let cli_legacy = cli.legacy();
    let legacy = cli_legacy.or_else(|| policy.legacy());
    let policy_legacy = if cli_legacy.is_some() {
        None
    } else {
        policy.legacy()
    };
    let set = |s: Set| {
        cli.toggle(s)
            .or_else(|| cli_legacy.and_then(|l| l.implies(s)))
            .or_else(|| policy.toggle(s))
            .or_else(|| policy_legacy.and_then(|l| l.implies(s)))
            .unwrap_or(true)
    };
    Generator::Password(PasswordOptions {
        length: cli.length.or(policy.length).unwrap_or(DEFAULT_LEN),
        uppercase: set(Set::Upper),
        lowercase: set(Set::Lower),
        numbers: set(Set::Numbers),
        special: set(Set::Special),
        min_numbers: cli.min_numbers.or(policy.min_numbers).unwrap_or(0),
        min_special: cli.min_special.or(policy.min_special).unwrap_or(0),
        avoid_ambiguous: cli.avoid_ambiguous || policy.avoid_ambiguous,
        nonconfusables: legacy == Some(Legacy::NonConfusables),
    })
}

/// Resolve `cli` over `policy` and generate.
pub fn generate_with(
    cli: &GenFlags,
    policy: &PasswordGenPolicy,
) -> Result<String, GenError> {
    generate(&resolve(cli, &GenFlags::from(policy)))
}

#[cfg(test)]
mod test {
    use super::*;

    fn pw(f: impl FnOnce(&mut PasswordOptions)) -> PasswordOptions {
        let mut o = PasswordOptions::default();
        f(&mut o);
        o
    }

    fn gen_pw(o: &PasswordOptions) -> String {
        generate(&Generator::Password(o.clone())).unwrap()
    }

    fn count(s: &str, set: &[u8]) -> usize {
        s.bytes().filter(|c| set.contains(c)).count()
    }

    #[test]
    fn default_length_and_alphabet() {
        let s = gen_pw(&PasswordOptions::default());
        assert_eq!(s.len(), DEFAULT_LEN);
        assert!(s.is_ascii());
        let s = gen_pw(&pw(|o| o.length = 100));
        assert_eq!(s.len(), 100);
        // technically this could fail, but the chances are negligible
        let unique: std::collections::HashSet<_> = s.chars().collect();
        assert!(unique.len() < s.len());
    }

    #[test]
    fn minimums_are_honored() {
        for _ in 0..200 {
            let s = gen_pw(&pw(|o| {
                o.length = 12;
                o.min_numbers = 4;
                o.min_special = 3;
            }));
            assert_eq!(s.len(), 12);
            assert!(count(&s, NUMBERS) >= 4, "{s}");
            assert!(count(&s, SPECIAL) >= 3, "{s}");
        }
        // Minimums equal to the length leave nothing free.
        let s = gen_pw(&pw(|o| {
            o.length = 6;
            o.min_numbers = 2;
            o.min_special = 4;
        }));
        assert_eq!(count(&s, NUMBERS), 2);
        assert_eq!(count(&s, SPECIAL), 4);
    }

    #[test]
    fn minimums_are_shuffled() {
        // If the required characters stayed at the front, the first
        // character would never be a letter.
        let letters_first = (0..300)
            .filter(|_| {
                let s = gen_pw(&pw(|o| {
                    o.length = 10;
                    o.min_numbers = 2;
                    o.min_special = 2;
                }));
                s.as_bytes()[0].is_ascii_alphabetic()
            })
            .count();
        assert!(letters_first > 0);
    }

    #[test]
    fn character_sets_can_be_excluded() {
        let s = gen_pw(&pw(|o| {
            o.length = 300;
            o.uppercase = false;
        }));
        assert_eq!(count(&s, UPPER), 0);
        let s = gen_pw(&pw(|o| {
            o.length = 300;
            o.lowercase = false;
        }));
        assert_eq!(count(&s, LOWER), 0);
        let s = gen_pw(&pw(|o| {
            o.length = 300;
            o.numbers = false;
        }));
        assert_eq!(count(&s, NUMBERS), 0);
        let s = gen_pw(&pw(|o| {
            o.length = 300;
            o.special = false;
        }));
        assert_eq!(count(&s, SPECIAL), 0);
        let s = gen_pw(&pw(|o| {
            o.length = 300;
            o.uppercase = false;
            o.lowercase = false;
            o.special = false;
        }));
        assert!(s.bytes().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn ambiguous_characters_are_avoided() {
        let s = gen_pw(&pw(|o| {
            o.length = 2000;
            o.avoid_ambiguous = true;
            o.min_numbers = 50;
        }));
        assert_eq!(count(&s, AMBIGUOUS), 0, "{s}");
        // Something else of each kind is still there.
        assert!(count(&s, UPPER) > 0 && count(&s, NUMBERS) > 0);
        assert_eq!(
            pw(|o| o.avoid_ambiguous = true).pool_size(),
            94 - AMBIGUOUS.len()
        );
    }

    #[test]
    fn legacy_nonconfusables_alphabet() {
        let o = pw(|o| o.nonconfusables = true);
        assert_eq!(o.pool_size(), 24);
        let s = gen_pw(&pw(|o| {
            o.length = 500;
            o.nonconfusables = true;
        }));
        assert!(s.bytes().all(|c| b"34678abcdefhjkmnpqrtuwxy".contains(&c)));
    }

    #[test]
    fn validation_errors() {
        let err = |o: PasswordOptions| {
            generate(&Generator::Password(o)).unwrap_err()
        };
        assert_eq!(err(pw(|o| o.length = 0)), GenError::ZeroLength);
        assert_eq!(err(pw(|o| o.length = MAX_LEN + 1)), GenError::TooLong);
        assert_eq!(
            err(pw(|o| {
                o.uppercase = false;
                o.lowercase = false;
                o.numbers = false;
                o.special = false;
            })),
            GenError::NoCharacterSet
        );
        assert_eq!(
            err(pw(|o| {
                o.numbers = false;
                o.min_numbers = 1;
            })),
            GenError::MinNumbersWithoutNumbers(1)
        );
        assert_eq!(
            err(pw(|o| {
                o.special = false;
                o.min_special = 2;
            })),
            GenError::MinSpecialWithoutSpecial(2)
        );
        let e = err(pw(|o| {
            o.length = 5;
            o.min_numbers = 3;
            o.min_special = 3;
        }));
        assert_eq!(
            e,
            GenError::MinimumsExceedLength {
                min_numbers: 3,
                min_special: 3,
                length: 5
            }
        );
        assert!(e.to_string().contains("exceed the length (5)"));
        assert_eq!(
            generate(&Generator::Passphrase(PassphraseOptions {
                words: 0,
                ..PassphraseOptions::default()
            }))
            .unwrap_err(),
            GenError::NoWords
        );
    }

    #[test]
    fn passphrase_format() {
        let words = |s: &str, sep: &str| -> Vec<String> {
            s.split(sep).map(str::to_string).collect()
        };
        let s = Generator::Passphrase(PassphraseOptions {
            words: 5,
            separator: "|".into(),
            capitalize: false,
            include_number: false,
        })
        .generate()
        .unwrap();
        let parts = words(&s, "|");
        assert_eq!(parts.len(), 5);
        assert!(parts
            .iter()
            .all(|w| crate::wordlist::EFF_LONG.contains(&w.as_str())));

        let s = Generator::Passphrase(PassphraseOptions {
            words: 4,
            separator: ".".into(),
            capitalize: true,
            include_number: true,
        })
        .generate()
        .unwrap();
        let parts = words(&s, ".");
        assert_eq!(parts.len(), 4);
        assert!(parts
            .iter()
            .all(|w| w.starts_with(|c: char| c.is_ascii_uppercase())));
        assert_eq!(s.chars().filter(char::is_ascii_digit).count(), 1, "{s}");
        // The word lists have no digits, so stripping the digit and
        // lowercasing gives list words back.
        for w in parts {
            let w: String = w
                .chars()
                .filter(|c| !c.is_ascii_digit())
                .collect::<String>()
                .to_lowercase();
            assert!(crate::wordlist::EFF_LONG.contains(&w.as_str()), "{w}");
        }

        // An empty separator is allowed.
        let s = Generator::Passphrase(PassphraseOptions {
            words: 3,
            separator: String::new(),
            capitalize: false,
            include_number: false,
        })
        .generate()
        .unwrap();
        assert!(s.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
    }

    #[test]
    fn entropy_hint() {
        let bits = Generator::Password(pw(|o| o.length = 10)).entropy_bits();
        assert!((bits / 10.0 - 94_f64.log2()).abs() < 1e-9);
        let bits = Generator::Passphrase(PassphraseOptions {
            words: 6,
            ..PassphraseOptions::default()
        })
        .entropy_bits();
        assert!((bits / 6.0 - 7776_f64.log2()).abs() < 1e-9);
    }

    fn flags(f: impl FnOnce(&mut GenFlags)) -> GenFlags {
        let mut g = GenFlags::default();
        f(&mut g);
        g
    }

    fn password_of(g: &Generator) -> &PasswordOptions {
        match g {
            Generator::Password(o) => o,
            Generator::Passphrase(_) => panic!("expected a password"),
        }
    }

    #[test]
    fn resolve_length_priority() {
        let cli = flags(|g| g.length = Some(12));
        let policy = flags(|g| g.length = Some(32));
        assert_eq!(password_of(&resolve(&cli, &policy)).length, 12);
        assert_eq!(
            password_of(&resolve(&GenFlags::default(), &policy)).length,
            32
        );
        assert_eq!(
            resolve(&GenFlags::default(), &GenFlags::default()),
            Generator::Password(PasswordOptions::default())
        );
    }

    #[test]
    fn resolve_legacy_flags_map_onto_the_model() {
        let r = |g: GenFlags| resolve(&g, &GenFlags::default());
        let o = r(flags(|g| g.no_symbols = true));
        assert_eq!(
            password_of(&o),
            &pw(|o| {
                o.special = false;
            })
        );
        let o = r(flags(|g| g.only_numbers = true));
        let o = password_of(&o);
        assert!(!o.uppercase && !o.lowercase && !o.special && o.numbers);
        let o = r(flags(|g| g.nonconfusables = true));
        assert!(password_of(&o).nonconfusables);
        assert_eq!(password_of(&o).pool_size(), 24);
        // `diceware`: `length` counts words, the separator is a space.
        let o = r(flags(|g| {
            g.diceware = true;
            g.length = Some(7);
        }));
        assert_eq!(
            o,
            Generator::Passphrase(PassphraseOptions {
                words: 7,
                ..PassphraseOptions::default()
            })
        );
        assert_eq!(
            r(flags(|g| g.diceware = true)),
            Generator::Passphrase(PassphraseOptions::default())
        );
    }

    #[test]
    fn resolve_type_priority() {
        let cli = flags(|g| g.diceware = true);
        let policy = flags(|g| g.no_symbols = true);
        // An explicit CLI type wins over the configured policy.
        assert!(matches!(resolve(&cli, &policy), Generator::Passphrase(_)));
        // The policy type wins over the fallback.
        assert!(
            !password_of(&resolve(&GenFlags::default(), &policy)).special
        );
        // A CLI character-set shortcut replaces the policy's one entirely.
        let cli = flags(|g| g.no_symbols = true);
        let policy = flags(|g| g.only_numbers = true);
        let o = resolve(&cli, &policy);
        let o = password_of(&o);
        assert!(o.uppercase && o.lowercase && o.numbers && !o.special);
        // A password-only CLI flag overrides a passphrase policy.
        let policy = flags(|g| g.diceware = true);
        assert!(matches!(
            resolve(&flags(|g| g.min_numbers = Some(2)), &policy),
            Generator::Password(_)
        ));
        // A policy passphrase length counts words; a password policy's
        // length does not leak into an explicit CLI passphrase.
        let policy = flags(|g| {
            g.diceware = true;
            g.length = Some(9);
        });
        assert!(matches!(
            resolve(&GenFlags::default(), &policy),
            Generator::Passphrase(PassphraseOptions { words: 9, .. })
        ));
        let policy = flags(|g| g.length = Some(32));
        assert!(matches!(
            resolve(&flags(|g| g.capitalize = true), &policy),
            Generator::Passphrase(PassphraseOptions { words: 6, .. })
        ));
    }

    #[test]
    fn resolve_new_options_layer_cli_over_policy() {
        let policy = flags(|g| {
            g.special = Some(false);
            g.min_numbers = Some(3);
            g.avoid_ambiguous = true;
        });
        let o = resolve(&GenFlags::default(), &policy);
        let o = password_of(&o);
        assert!(!o.special && o.avoid_ambiguous && o.min_numbers == 3);
        let cli = flags(|g| {
            g.special = Some(true);
            g.min_numbers = Some(1);
        });
        let o = resolve(&cli, &policy);
        let o = password_of(&o);
        assert!(o.special && o.min_numbers == 1);
    }

    #[test]
    fn requested_detects_any_flag() {
        assert!(!GenFlags::default().requested());
        assert!(flags(|g| g.length = Some(3)).requested());
        assert!(flags(|g| g.avoid_ambiguous = true).requested());
        assert!(flags(|g| g.separator = Some("-".into())).requested());
        assert!(flags(|g| g.special = Some(false)).requested());
    }

    #[test]
    fn policy_deserializes_old_and_new_configs() {
        // An old config only has the original keys.
        let policy: PasswordGenPolicy = serde_json::from_str(
            r#"{"length": 30, "noSymbols": true, "diceware": false}"#,
        )
        .unwrap();
        assert_eq!(policy.length, Some(30));
        assert!(policy.no_symbols);
        assert_eq!(policy.uppercase, None);
        assert_eq!(policy.min_numbers, None);
        let o = resolve(&GenFlags::default(), &GenFlags::from(&policy));
        let o = password_of(&o);
        assert_eq!(o.length, 30);
        assert!(!o.special && o.uppercase);
        // An empty policy is the default.
        let policy: PasswordGenPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(policy, PasswordGenPolicy::default());
        // The new keys round trip, and unset ones are not written.
        let policy: PasswordGenPolicy = serde_json::from_str(
            r#"{"uppercase": false, "minNumbers": 2, "minSpecial": 1,
                "avoidAmbiguous": true, "words": 5, "separator": "-",
                "capitalize": true, "includeNumber": true}"#,
        )
        .unwrap();
        let back = serde_json::to_value(&policy).unwrap();
        assert_eq!(back["minNumbers"], 2);
        assert_eq!(back["separator"], "-");
        assert!(back.get("lowercase").is_none());
        assert_eq!(
            serde_json::from_value::<PasswordGenPolicy>(back).unwrap(),
            policy
        );
    }

    #[test]
    fn generate_with_policy() {
        let policy = PasswordGenPolicy {
            length: Some(31),
            only_numbers: true,
            ..PasswordGenPolicy::default()
        };
        let s = generate_with(&GenFlags::default(), &policy).unwrap();
        assert_eq!(s.len(), 31);
        assert!(s.bytes().all(|c| c.is_ascii_digit()));
        let bad = PasswordGenPolicy {
            length: Some(2),
            min_numbers: Some(5),
            ..PasswordGenPolicy::default()
        };
        assert!(generate_with(&GenFlags::default(), &bad).is_err());
    }
}
