//! The port of `name_that_hash/hash_namer.py`: names the hash types a hash can be.

use crate::hashes::{HashInfo, Prototype, PROTOTYPES};

/// The class which deals with hash identification (Python: `Name_That_Hash`).
#[derive(Debug, Clone, Copy)]
pub struct NameThatHash {
    pub prototypes: &'static [Prototype],
}

impl Default for NameThatHash {
    /// Python: `Name_That_Hash(hashes.prototypes)`.
    fn default() -> Self {
        NameThatHash::new(&PROTOTYPES)
    }
}

impl NameThatHash {
    pub fn new(prototypes: &'static [Prototype]) -> Self {
        NameThatHash { prototypes }
    }

    /// The hash types of every prototype whose regex matches the start of the stripped
    /// `chash` (Python: `regex.match`), minus the hash types whose validator rejects it.
    pub fn identify(&self, chash: &str) -> Vec<HashInfo> {
        log::debug!("{chash}");
        let chash = strip(chash);
        let mut output = Vec::new();
        for prototype in self.prototypes {
            if prototype.is_match(chash) {
                output.extend(
                    prototype
                        .modes
                        .iter()
                        .copied()
                        .filter(|info| info.accepts(chash)),
                );
            }
        }
        output
    }

    /// `--extreme`: the hash types of every prototype whose regex matches anywhere in the
    /// stripped `chash` (Python: `regex.findall` is not empty). A validator checks the text
    /// the regex matched, not the whole line.
    pub fn identify_all(&self, chash: &str) -> Vec<HashInfo> {
        log::debug!("In identify all with {chash}");
        let chash = strip(chash);
        let mut output = Vec::new();
        for prototype in self.prototypes {
            if let Some(matched) = prototype.find_anywhere(chash) {
                log::debug!("Found all matched a regex {}", prototype.regex());
                output.extend(
                    prototype
                        .modes
                        .iter()
                        .copied()
                        .filter(|info| info.accepts(&matched)),
                );
            }
        }
        output
    }
}

/// Python's `str.strip()`: removes the characters `str.isspace()` is true for from both ends.
/// That is Unicode's White_Space (`char::is_whitespace`) and the separators `\x1c`-`\x1f`.
pub fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_like_python() {
        assert_eq!(strip("\x1c\t md5 \u{3000}\x1f\n"), "md5");
        assert_eq!(strip("\u{feff}x\u{200b}"), "\u{feff}x\u{200b}");
        assert_eq!(strip(""), "");
    }

    #[test]
    fn identify_strips_the_hash() {
        let nth = NameThatHash::default();
        let md5 = "5f4dcc3b5aa765d61d8327deb882cf99";
        let names = |v: Vec<HashInfo>| v.iter().map(|h| h.name).collect::<Vec<_>>();
        assert_eq!(names(nth.identify(&format!(" {md5}\n")))[0], "MD5");
        // What name-that-hash 1.11.0 gives: most regexes are anchored at both ends, so
        // identify_all finds no more in this one than identify
        assert_eq!(nth.identify(&format!("#{md5}#")), []);
        assert_eq!(nth.identify_all(&format!("#{md5}#")), []);
        assert_eq!(
            names(nth.identify(&format!("x{md5}"))),
            [
                "BigCrypt",
                "Bitcoin WIF private key (P2PKH), compressed",
                "Bitcoin WIF private key (P2PKH), uncompressed",
                "Bitcoin raw private key (P2PKH), compressed",
                "Bitcoin raw private key (P2PKH), uncompressed",
            ]
        );
        assert_eq!(
            names(nth.identify_all(&format!("x{md5}"))),
            [
                "Haval-128",
                "RIPEMD-128",
                "BigCrypt",
                "Bitcoin WIF private key (P2PKH), compressed",
                "Bitcoin WIF private key (P2PKH), uncompressed",
                "Bitcoin raw private key (P2PKH), compressed",
                "Bitcoin raw private key (P2PKH), uncompressed",
            ]
        );
    }
}
