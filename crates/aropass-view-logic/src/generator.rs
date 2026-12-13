//! Cryptographically secure password and passphrase generation.
//!
//! All randomness comes from the operating system CSPRNG via
//! [`rand_core::OsRng`]; selections use unbiased rejection sampling so every
//! character position and word choice is uniformly distributed.

use rand_core::{OsRng, RngCore};
use thiserror::Error;

/// Upper bound for generated password length, protecting against accidental
/// multi-megabyte allocations from a bad UI value.
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Upper bound for passphrase word count.
pub const MAX_WORD_COUNT: usize = 32;

const UPPERCASE_SET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE_SET: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGIT_SET: &str = "0123456789";
const SYMBOL_SET: &str = "!@#$%^&*()-_=+[]{};:,.<>/?";

/// Characters that are easily confused when read aloud or on screen.
const AMBIGUOUS_CHARS: &[char] = &['O', '0', 'o', 'I', 'l', '1', '|', '`', 'S', '5', 'B', '8', 'Z', '2'];

/// Built-in clean word list used for passphrases.
///
/// Every entry is lowercase ASCII, three to nine letters, unambiguous when
/// spelled out, and unique within the list.
pub const PASSPHRASE_WORDLIST: &[&str] = &[
    "amber", "anchor", "apex", "arrow", "aspen", "atlas", "bamboo", "basil", "beacon", "berry",
    "birch", "bison", "blade", "bloom", "bolt", "boulder", "breeze", "brick", "bridge", "brook",
    "brush", "cabin", "cactus", "canyon", "carbon", "castle", "cedar", "chalk", "cherry", "cider",
    "clay", "cliff", "cloud", "clover", "coal", "coast", "comet", "copper", "coral", "crane",
    "crater", "creek", "crest", "crow", "crystal", "dawn", "delta", "denim", "desert",
    "dew", "dune", "dusk", "eagle", "earth", "ebony", "edge", "ember", "emerald", "fable",
    "falcon", "feather", "fern", "fiber", "field", "fig", "finch", "flame", "flint", "foam",
    "forest", "fox", "frost", "garnet", "geyser", "glacier", "glade", "glass", "globe", "gold",
    "granite", "grape", "gravel", "grove", "gull", "hazel", "heath", "heron", "hill", "hollow",
    "horizon", "iceberg", "indigo", "iron", "ivory", "jade", "jasper", "juniper", "kelp", "lagoon",
    "lake", "lantern", "larch", "lava", "leaf", "ledge", "lemon", "lichen", "lilac", "lily",
    "linden", "lotus", "lunar", "magnet", "mango", "maple", "marble", "marrow", "marsh", "meadow",
    "mesa", "meteor", "mint", "mist", "moss", "mountain", "mural", "nectar", "nickel", "night",
    "north", "oak", "oasis", "ocean", "olive", "onyx", "opal", "orbit", "orchid", "otter",
    "pebble", "pepper", "petal", "pine", "plum", "pond", "poplar", "prairie", "prism", "quartz",
    "quill", "rain", "raven", "reef", "ridge", "river", "robin", "rock", "root", "rose",
    "ruby", "rust", "sable", "sage", "sand", "sapphire", "sea", "shale", "shell", "shore",
    "silver", "sky", "slate", "snow", "solar", "spruce", "star", "steel", "stone", "storm",
    "stream", "summit", "sun", "swan", "tide", "timber", "topaz", "trail", "tulip", "tundra",
    "turf", "twig", "vale", "valley", "vapor", "velvet", "vine", "violet", "wave", "willow",
    "wind", "wood", "wren", "yarrow", "zinc",
];

/// Errors returned by the password and passphrase generators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeneratorError {
    /// Requested password length is zero or exceeds [`MAX_PASSWORD_LEN`].
    #[error("password length must be between 1 and {MAX_PASSWORD_LEN} (got {0})")]
    InvalidLength(usize),
    /// Every character class was disabled, leaving no alphabet to draw from.
    #[error("at least one character class (uppercase, lowercase, digits, symbols) must be enabled")]
    NoCharacterClassEnabled,
    /// The requested length cannot hold one character from each enabled class.
    #[error("password length {length} is shorter than the {classes} enabled character classes")]
    LengthShorterThanClasses {
        /// Requested output length.
        length: usize,
        /// Number of enabled character classes.
        classes: usize,
    },
    /// Requested word count is zero or exceeds [`MAX_WORD_COUNT`].
    #[error("passphrase word count must be between 1 and {MAX_WORD_COUNT} (got {0})")]
    InvalidWordCount(usize),
}

/// Character-class and length settings for [`generate_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordGenOptions {
    /// Total number of characters in the generated password.
    pub length: usize,
    /// Include `A-Z`.
    pub uppercase: bool,
    /// Include `a-z`.
    pub lowercase: bool,
    /// Include `0-9`.
    pub digits: bool,
    /// Include punctuation symbols.
    pub symbols: bool,
    /// Drop visually ambiguous characters such as `O`/`0` and `I`/`l`/`1`.
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

impl PasswordGenOptions {
    /// Number of character classes currently enabled.
    #[must_use]
    pub const fn enabled_class_count(&self) -> usize {
        self.uppercase as usize + self.lowercase as usize + self.digits as usize + self.symbols as usize
    }

    fn charsets(&self) -> Vec<Vec<char>> {
        let raw = [
            (self.uppercase, UPPERCASE_SET),
            (self.lowercase, LOWERCASE_SET),
            (self.digits, DIGIT_SET),
            (self.symbols, SYMBOL_SET),
        ];
        raw.iter()
            .filter(|(enabled, _)| *enabled)
            .map(|(_, set)| {
                set.chars()
                    .filter(|c| !self.exclude_ambiguous || !AMBIGUOUS_CHARS.contains(c))
                    .collect::<Vec<char>>()
            })
            .filter(|chars: &Vec<char>| !chars.is_empty())
            .collect()
    }
}

/// Uniformly random value in `0..bound` using rejection sampling.
fn random_below(bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let bound_u32 = u32::try_from(bound).unwrap_or(u32::MAX);
    let usable = u32::MAX - (u32::MAX % bound_u32);
    loop {
        let draw = OsRng.next_u32();
        if draw < usable {
            return (draw % bound_u32) as usize;
        }
    }
}

/// In-place Fisher-Yates shuffle driven by OS entropy.
fn shuffle(items: &mut [char]) {
    if items.len() < 2 {
        return;
    }
    for i in (1..items.len()).rev() {
        let j = random_below(i + 1);
        items.swap(i, j);
    }
}

fn pick<T: Copy>(items: &[T]) -> Option<T> {
    if items.is_empty() {
        None
    } else {
        items.get(random_below(items.len())).copied()
    }
}

/// Generate a random password guaranteeing at least one character from every
/// enabled class.
pub fn generate_password(options: &PasswordGenOptions) -> Result<String, GeneratorError> {
    if options.length == 0 || options.length > MAX_PASSWORD_LEN {
        return Err(GeneratorError::InvalidLength(options.length));
    }

    let charsets = options.charsets();
    if charsets.is_empty() {
        return Err(GeneratorError::NoCharacterClassEnabled);
    }
    if options.length < charsets.len() {
        return Err(GeneratorError::LengthShorterThanClasses {
            length: options.length,
            classes: charsets.len(),
        });
    }

    let union: Vec<char> = charsets.iter().flatten().copied().collect();
    let mut out: Vec<char> = Vec::with_capacity(options.length);

    for class in &charsets {
        if let Some(c) = pick(class) {
            out.push(c);
        }
    }
    while out.len() < options.length {
        if let Some(c) = pick(&union) {
            out.push(c);
        }
    }

    shuffle(&mut out);
    Ok(out.into_iter().collect())
}

/// Settings for [`generate_passphrase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words to draw from [`PASSPHRASE_WORDLIST`].
    pub word_count: usize,
    /// String inserted between words (for example `-` or `.`).
    pub separator: String,
    /// Capitalize the first letter of every word.
    pub capitalize: bool,
    /// Append a random two-digit number as the final segment.
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 4,
            separator: "-".to_owned(),
            capitalize: false,
            include_number: false,
        }
    }
}

fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(word.len());
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
            out
        }
        None => String::new(),
    }
}

/// Generate a diceware-style passphrase from the built-in clean word list.
pub fn generate_passphrase(options: &PassphraseOptions) -> Result<String, GeneratorError> {
    if options.word_count == 0 || options.word_count > MAX_WORD_COUNT {
        return Err(GeneratorError::InvalidWordCount(options.word_count));
    }

    let mut segments: Vec<String> = Vec::with_capacity(options.word_count + 1);
    for _ in 0..options.word_count {
        let word: &str = match PASSPHRASE_WORDLIST.get(random_below(PASSPHRASE_WORDLIST.len())) {
            Some(w) => w,
            None => return Err(GeneratorError::InvalidWordCount(options.word_count)),
        };
        segments.push(if options.capitalize {
            capitalize_word(word)
        } else {
            word.to_owned()
        });
    }

    if options.include_number {
        let value = random_below(90) + 10;
        segments.push(value.to_string());
    }

    Ok(segments.join(&options.separator))
}

/// Estimated entropy in bits for a randomly generated password.
#[must_use]
pub fn password_entropy_bits(options: &PasswordGenOptions) -> f64 {
    let alphabet: usize = options
        .charsets()
        .iter()
        .map(Vec::len)
        .sum::<usize>();
    if alphabet == 0 || options.length == 0 {
        return 0.0;
    }
    let alphabet = alphabet as f64;
    alphabet.log2() * options.length as f64
}

/// Estimated entropy in bits for a randomly generated passphrase.
#[must_use]
pub fn passphrase_entropy_bits(options: &PassphraseOptions) -> f64 {
    if options.word_count == 0 || PASSPHRASE_WORDLIST.is_empty() {
        return 0.0;
    }
    let per_word = (PASSPHRASE_WORDLIST.len() as f64).log2() * options.word_count as f64;
    if options.include_number {
        per_word + 90f64.log2()
    } else {
        per_word
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn all_classes() -> PasswordGenOptions {
        PasswordGenOptions::default()
    }

    #[test]
    fn word_list_is_clean_and_unique() {
        assert!(PASSPHRASE_WORDLIST.len() >= 150);
        let mut seen = std::collections::BTreeSet::new();
        for word in PASSPHRASE_WORDLIST {
            assert!(seen.insert(*word), "duplicate word in list: {word}");
            assert!(
                word.chars().all(|c| c.is_ascii_lowercase()),
                "word must be lowercase ascii: {word}"
            );
            assert!((3..=9).contains(&word.len()), "word length out of range: {word}");
        }
    }

    #[test]
    fn password_respects_requested_length() {
        for length in [8usize, 12, 20, 64, 200] {
            let options = PasswordGenOptions {
                length,
                ..all_classes()
            };
            let password = generate_password(&options).unwrap();
            assert_eq!(password.chars().count(), length);
        }
    }

    #[test]
    fn password_contains_every_enabled_class() {
        for _ in 0..64 {
            let password = generate_password(&all_classes()).unwrap();
            assert!(password.chars().any(|c| c.is_ascii_uppercase()));
            assert!(password.chars().any(|c| c.is_ascii_lowercase()));
            assert!(password.chars().any(|c| c.is_ascii_digit()));
            assert!(password.chars().any(|c| !c.is_alphanumeric()));
        }
    }

    #[test]
    fn password_uses_only_enabled_classes() {
        let options = PasswordGenOptions {
            length: 24,
            uppercase: false,
            lowercase: true,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        let password = generate_password(&options).unwrap();
        assert!(password.chars().all(|c| c.is_ascii_lowercase()));
    }

    #[test]
    fn ambiguous_characters_can_be_excluded() {
        let options = PasswordGenOptions {
            length: 128,
            exclude_ambiguous: true,
            ..all_classes()
        };
        let password = generate_password(&options).unwrap();
        for c in password.chars() {
            assert!(!AMBIGUOUS_CHARS.contains(&c), "ambiguous char leaked: {c}");
        }
    }

    #[test]
    fn password_generation_is_not_deterministic() {
        let options = PasswordGenOptions {
            length: 24,
            ..all_classes()
        };
        let first = generate_password(&options).unwrap();
        let second = generate_password(&options).unwrap();
        let third = generate_password(&options).unwrap();
        assert!(first != second || second != third);
    }

    #[test]
    fn password_rejects_invalid_options() {
        let zero = PasswordGenOptions {
            length: 0,
            ..all_classes()
        };
        assert_eq!(generate_password(&zero), Err(GeneratorError::InvalidLength(0)));

        let too_long = PasswordGenOptions {
            length: MAX_PASSWORD_LEN + 1,
            ..all_classes()
        };
        assert!(matches!(
            generate_password(&too_long),
            Err(GeneratorError::InvalidLength(_))
        ));

        let none_enabled = PasswordGenOptions {
            length: 16,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        assert_eq!(
            generate_password(&none_enabled),
            Err(GeneratorError::NoCharacterClassEnabled)
        );

        let too_short = PasswordGenOptions {
            length: 2,
            ..all_classes()
        };
        assert_eq!(
            generate_password(&too_short),
            Err(GeneratorError::LengthShorterThanClasses {
                length: 2,
                classes: 4
            })
        );
    }

    #[test]
    fn password_exactly_matching_class_count_is_valid() {
        let options = PasswordGenOptions {
            length: 4,
            ..all_classes()
        };
        let password = generate_password(&options).unwrap();
        assert_eq!(password.chars().count(), 4);
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(password.chars().any(|c| !c.is_alphanumeric()));
    }

    #[test]
    fn passphrase_respects_word_count_and_separator() {
        let options = PassphraseOptions {
            word_count: 5,
            separator: ".".to_owned(),
            capitalize: false,
            include_number: false,
        };
        let phrase = generate_passphrase(&options).unwrap();
        let parts: Vec<&str> = phrase.split('.').collect();
        assert_eq!(parts.len(), 5);
        for part in parts {
            assert!(PASSPHRASE_WORDLIST.contains(&part));
        }
    }

    #[test]
    fn passphrase_capitalizes_and_appends_number() {
        let options = PassphraseOptions {
            word_count: 3,
            separator: "-".to_owned(),
            capitalize: true,
            include_number: true,
        };
        let phrase = generate_passphrase(&options).unwrap();
        let parts: Vec<&str> = phrase.split('-').collect();
        assert_eq!(parts.len(), 4);
        for part in &parts[..3] {
            let first = part.chars().next().unwrap();
            assert!(first.is_ascii_uppercase(), "expected capitalized word: {part}");
        }
        let number: u32 = parts[3].parse().unwrap();
        assert!((10..=99).contains(&number));
    }

    #[test]
    fn passphrase_rejects_invalid_word_count() {
        let zero = PassphraseOptions {
            word_count: 0,
            ..PassphraseOptions::default()
        };
        assert_eq!(
            generate_passphrase(&zero),
            Err(GeneratorError::InvalidWordCount(0))
        );

        let huge = PassphraseOptions {
            word_count: MAX_WORD_COUNT + 1,
            ..PassphraseOptions::default()
        };
        assert!(matches!(
            generate_passphrase(&huge),
            Err(GeneratorError::InvalidWordCount(_))
        ));
    }

    #[test]
    fn entropy_estimates_are_positive_and_monotonic() {
        let short = PasswordGenOptions {
            length: 12,
            ..all_classes()
        };
        let long = PasswordGenOptions {
            length: 24,
            ..all_classes()
        };
        assert!(password_entropy_bits(&short) > 50.0);
        assert!(password_entropy_bits(&long) > password_entropy_bits(&short));

        let phrase = PassphraseOptions::default();
        assert!(passphrase_entropy_bits(&phrase) > 30.0);

        let disabled = PasswordGenOptions {
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            ..all_classes()
        };
        assert_eq!(password_entropy_bits(&disabled), 0.0);
    }

    #[test]
    fn random_below_stays_in_bounds() {
        for bound in [1usize, 2, 7, 26, 256] {
            for _ in 0..32 {
                assert!(random_below(bound) < bound.max(1));
            }
        }
    }
}
