//! The hash types Name That Hash knows: the port of `name_that_hash/hashes.py`.
//!
//! Every [`Prototype`] is a regex and the hash types ([`HashInfo`]) a hash matching it can
//! be, in the order of the Python list (the order is the output order).

use std::borrow::Cow;
use std::sync::{LazyLock, OnceLock};

use regex::{Regex, RegexBuilder};
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::Look;
use regex_syntax::ParserBuilder;

/// The `hashcat` field: a hashcat mode number, or (yescrypt) a note that hashcat has no
/// mode for it, which the Python version also kept in this field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashcat {
    Mode(u32),
    Text(&'static str),
}

/// One hash type (Python: the `HashInfo` dataclass).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashInfo {
    pub name: &'static str,
    pub hashcat: Option<Hashcat>,
    pub john: Option<&'static str>,
    pub extended: bool,
    pub description: Option<&'static str>,
}

/// A regex and the hash types of the hashes it matches (Python: the `Prototype` namedtuple).
///
/// The regex is the Python pattern, with one syntax change: Python reads a `{` that does not
/// start a repetition (`^{SHA}...`) as a literal, `regex` needs it escaped (`^\{SHA\}...`).
/// Python's `$` also matches before a trailing newline and `regex`'s does not; that never
/// matters because hashes are stripped before they are matched (as in Python).
#[derive(Debug)]
pub struct Prototype {
    /// The Python pattern, compiled on first use.
    pattern: &'static str,
    /// Python compiled the regex with `re.IGNORECASE` (all but the four KeePass ones).
    pub ignore_case: bool,
    pub modes: Vec<HashInfo>,
    regex: OnceLock<Regex>,
    /// What the pattern says about its matches, to skip it without compiling or running it.
    prefilter: Prefilter,
}

impl Prototype {
    /// The compiled regex, compiled the first time it is needed.
    pub fn regex(&self) -> &Regex {
        self.regex.get_or_init(|| {
            RegexBuilder::new(self.pattern)
                .case_insensitive(self.ignore_case)
                // Some patterns repeat up to 2720 times; the default limit is too small for them
                .size_limit(1 << 26)
                .build()
                .expect("every hash regex compiles")
        })
    }

    /// Python's `prototype.regex.match(chash)`: a match starting at the beginning of `chash`.
    ///
    /// The leftmost match starts at 0 whenever any match starting at 0 exists, so this is
    /// `re.match` without an anchored copy of every regex.
    pub fn is_match(&self, chash: &str) -> bool {
        let chash = self.fold(chash);
        if !self.prefilter.may_match(&chash, false) {
            return false;
        }
        self.regex().find(&chash).is_some_and(|m| m.start() == 0)
    }

    /// Python's `prototype.regex.findall(chash)` being non-empty (`--extreme`): a match
    /// anywhere in `chash`.
    pub fn is_match_anywhere(&self, chash: &str) -> bool {
        let chash = self.fold(chash);
        if !self.prefilter.may_match(&chash, true) {
            return false;
        }
        self.regex().is_match(&chash)
    }

    /// Python's `re.IGNORECASE` also matches `İ` and `ı` with `i`; `regex`'s case folding does
    /// not. The patterns are all ASCII, so reading both as `i` gives Python's result.
    fn fold<'a>(&self, chash: &'a str) -> Cow<'a, str> {
        if self.ignore_case && chash.contains(['\u{130}', '\u{131}']) {
            Cow::Owned(chash.replace(['\u{130}', '\u{131}'], "i"))
        } else {
            Cow::Borrowed(chash)
        }
    }
}

/// A cheap test that must pass before a prototype's regex can match, read from the pattern
/// without compiling it. Most patterns cannot match a given hash (wrong length, wrong
/// prefix), and compiling all 740 regexes up front takes seconds in WebAssembly.
#[derive(Debug, Default)]
struct Prefilter {
    /// The shortest match, in bytes.
    min_len: usize,
    /// The longest match, in bytes, when there is one.
    max_len: Option<usize>,
    /// Every match starts at the start of the text (`^`).
    start_anchored: bool,
    /// Every match ends at the end of the text (`$`).
    end_anchored: bool,
    /// Every match starts with one of these byte strings; empty when the pattern says nothing.
    prefixes: Vec<Vec<u8>>,
}

impl Prefilter {
    fn from_pattern(pattern: &str, ignore_case: bool) -> Prefilter {
        let Ok(hir) = ParserBuilder::new()
            .case_insensitive(ignore_case)
            .build()
            .parse(pattern)
        else {
            // The regex crate compiles it, so this should not happen: no prefilter.
            return Prefilter::default();
        };
        let properties = hir.properties();
        let mut extractor = Extractor::new();
        extractor.kind(ExtractKind::Prefix);
        let prefixes = extractor
            .extract(&hir)
            .literals()
            .map(|lits| lits.iter().map(|l| l.as_bytes().to_vec()).collect())
            .unwrap_or_default();
        Prefilter {
            min_len: properties.minimum_len().unwrap_or(0),
            max_len: properties.maximum_len(),
            start_anchored: properties.look_set_prefix().contains(Look::Start),
            end_anchored: properties.look_set_suffix().contains(Look::End),
            prefixes,
        }
    }

    /// Whether the pattern could match `chash`: `anywhere` is `--extreme`, where a match may
    /// start anywhere in the text.
    fn may_match(&self, chash: &str, anywhere: bool) -> bool {
        let len = chash.len();
        if len < self.min_len {
            return false;
        }
        // A match that must start at 0 and end at the end is the whole text
        let whole_text = self.end_anchored && (self.start_anchored || !anywhere);
        if whole_text && self.max_len.is_some_and(|max| len > max) {
            return false;
        }
        if !self.prefixes.is_empty() && (self.start_anchored || !anywhere) {
            let bytes = chash.as_bytes();
            if !self.prefixes.iter().any(|p| bytes.starts_with(p)) {
                return false;
            }
        }
        true
    }
}

fn p(pattern: &'static str, ignore_case: bool, modes: Vec<HashInfo>) -> Prototype {
    Prototype {
        pattern,
        ignore_case,
        modes,
        regex: OnceLock::new(),
        prefilter: Prefilter::from_pattern(pattern, ignore_case),
    }
}

/// Every prototype, in the order of the Python list; compiled on first use.
pub static PROTOTYPES: LazyLock<Vec<Prototype>> = LazyLock::new(|| {
    vec![
        p(
            "^[a-f0-9]{4}$",
            true,
            vec![
                HashInfo {
                    name: "CRC-16",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CRC-16-CCITT",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FCS-16",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Adler-32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CRC-32B",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FCS-32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GHash-32-3",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GHash-32-5",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FNV-132",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Fletcher-32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Joaat",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ELF-32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "XOR-32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Java Object hashCode()",
                    hashcat: Some(Hashcat::Mode(18700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MurmurHash64A truncated (zero seed)",
                    hashcat: Some(Hashcat::Mode(34211)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FNV-1A32",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{6}$",
            true,
            vec![
                HashInfo {
                    name: "CRC-24",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$crc32\$)?([a-f0-9]{8}.)?[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "CRC-32",
                    hashcat: Some(Hashcat::Mode(11500)),
                    john: Some("crc32"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CRC-32C",
                    hashcat: Some(Hashcat::Mode(27900)),
                    john: Some("crc32"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\+[a-z0-9\/.]{12}$",
            true,
            vec![
                HashInfo {
                    name: "Eggdrop IRC Bot",
                    hashcat: None,
                    john: Some("bfegg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/.]{12}[.26AEIMQUYcgkosw]{1}$",
            true,
            vec![
                HashInfo {
                    name: "DES(Unix)",
                    hashcat: Some(Hashcat::Mode(1500)),
                    john: Some("descrypt"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Traditional DES",
                    hashcat: Some(Hashcat::Mode(1500)),
                    john: Some("descrypt"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "DEScrypt",
                    hashcat: Some(Hashcat::Mode(1500)),
                    john: Some("descrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "MySQL323",
                    hashcat: Some(Hashcat::Mode(200)),
                    john: Some("mysql"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Half MD5",
                    hashcat: Some(Hashcat::Mode(5100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FNV-164",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CRC-64",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MurmurHash64A (zero seed)",
                    hashcat: Some(Hashcat::Mode(34201)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HighwayHash",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{16}:[a-f0-9]{0,30}$",
            true,
            vec![
                HashInfo {
                    name: "Oracle H: Type (Oracle 7+), DES(Oracle)",
                    hashcat: Some(Hashcat::Mode(3100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/.]{16}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco-PIX(MD5)",
                    hashcat: Some(Hashcat::Mode(2400)),
                    john: Some("pix-md5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\([a-z0-9\/+]{20}\)$",
            true,
            vec![
                HashInfo {
                    name: "Lotus Notes/Domino 6",
                    hashcat: Some(Hashcat::Mode(8700)),
                    john: Some("dominosec"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^_[a-z0-9\/.]{19}$",
            true,
            vec![
                HashInfo {
                    name: "BSDi Crypt",
                    hashcat: Some(Hashcat::Mode(12400)),
                    john: Some("bsdicrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{24}$",
            true,
            vec![
                HashInfo {
                    name: "CRC-96(ZIP)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PKZIP Master Key",
                    hashcat: Some(Hashcat::Mode(20500)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PKZIP Master Key (6 byte optimization)",
                    hashcat: Some(Hashcat::Mode(20510)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*1\*50000\*(0|1)\*([a-f0-9]{32})\*([a-f0-9]{64})\*([a-f0-9]{32})\*([a-f0-9]{64})\*1\*(192|1360)\*([a-f0-9]{384})$",
            false,
            vec![
                HashInfo {
                    name: "Keepass 1 AES / without keyfile",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*1\*6000\*(0|1)\*([a-f0-9]{32})\*([a-f0-9]{64})\*([a-f0-9]{32})\*([a-f0-9]{64})\*1\*(192|1360)\*([a-f0-9]{2720})\*1\*64\*([a-f0-9]{64})$",
            false,
            vec![
                HashInfo {
                    name: "Keepass 1 Twofish / with keyfile",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*2\*6000\*222(\*[a-f0-9]{64}){2}(\*[a-f0-9]{32}){1}(\*[a-f0-9]{64}){2}\*1\*64(\*[a-f0-9]{64}){1}$",
            false,
            vec![
                HashInfo {
                    name: "Keepass 2 AES / with keyfile",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*2\*6000\*222\*(([a-f0-9]{32,64})(\*)?)+$",
            false,
            vec![
                HashInfo {
                    name: "Keepass 2 AES / without keyfile",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/.]{24}$",
            true,
            vec![
                HashInfo {
                    name: "Crypt16",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MD5",
                    hashcat: Some(Hashcat::Mode(0)),
                    john: Some("raw-md5"),
                    extended: false,
                    description: Some("Used for Linux Shadow files."),
                },
                HashInfo {
                    name: "MD4",
                    hashcat: Some(Hashcat::Mode(900)),
                    john: Some("raw-md4"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Double MD5",
                    hashcat: Some(Hashcat::Mode(2600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger-128",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-256(128)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512(128)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Lotus Notes/Domino 5",
                    hashcat: Some(Hashcat::Mode(8600)),
                    john: Some("lotus5"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5($pass)))",
                    hashcat: Some(Hashcat::Mode(3500)),
                    john: None,
                    extended: true,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "md5(uppercase(md5($pass)))",
                    hashcat: Some(Hashcat::Mode(4300)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1($pass))",
                    hashcat: Some(Hashcat::Mode(4400)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(utf16($pass))",
                    hashcat: None,
                    john: Some("dynamic_29"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md4(utf16($pass))",
                    hashcat: None,
                    john: Some("dynamic_33"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(md4($pass))",
                    hashcat: None,
                    john: Some("dynamic_34"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(70)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1($pass).md5($pass).sha1($pass))",
                    hashcat: Some(Hashcat::Mode(20900)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MD2",
                    hashcat: Some(Hashcat::Mode(40084)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RIPEMD-128",
                    hashcat: Some(Hashcat::Mode(40086)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger-128",
                    hashcat: Some(Hashcat::Mode(40090)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Snefru-128",
                    hashcat: Some(Hashcat::Mode(40094)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MDC-2",
                    hashcat: Some(Hashcat::Mode(40101)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-128 (3 passes)",
                    hashcat: Some(Hashcat::Mode(40102)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-128 (4 passes)",
                    hashcat: Some(Hashcat::Mode(40103)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-128 (5 passes)",
                    hashcat: Some(Hashcat::Mode(40104)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MD6-128",
                    hashcat: Some(Hashcat::Mode(40168)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RadioGatun[32] (first 128 bits)",
                    hashcat: Some(Hashcat::Mode(40171)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RIPEMD (original)",
                    hashcat: Some(Hashcat::Mode(40173)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "NT-long",
                    hashcat: None,
                    john: Some("NT-long"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Raw-MD5u",
                    hashcat: None,
                    john: Some("Raw-MD5u"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p) (raw-md5)",
                    hashcat: None,
                    john: Some("dynamic_0"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md4($p) (raw-md4)",
                    hashcat: None,
                    john: Some("dynamic_30"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128($p)",
                    hashcat: None,
                    john: Some("dynamic_120"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128(ripemd128($p))",
                    hashcat: None,
                    john: Some("dynamic_123"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128(ripemd128_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_124"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128(ripemd128($p).ripemd128($p))",
                    hashcat: None,
                    john: Some("dynamic_128"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3(haval128_3($p))",
                    hashcat: None,
                    john: Some("dynamic_163"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3(haval128_3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_164"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3(haval128_3($p).haval128_3($p))",
                    hashcat: None,
                    john: Some("dynamic_168"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4($p)",
                    hashcat: None,
                    john: Some("dynamic_170"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4(haval128_4($p))",
                    hashcat: None,
                    john: Some("dynamic_173"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4(haval128_4_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_174"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4(haval128_4($p).haval128_4($p))",
                    hashcat: None,
                    john: Some("dynamic_178"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5(haval128_5($p))",
                    hashcat: None,
                    john: Some("dynamic_183"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5(haval128_5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_184"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5(haval128_5($p).haval128_5($p))",
                    hashcat: None,
                    john: Some("dynamic_188"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2($p)",
                    hashcat: None,
                    john: Some("dynamic_310"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2(md2($p))",
                    hashcat: None,
                    john: Some("dynamic_313"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2(md2_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_314"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2(md2($p).md2($p))",
                    hashcat: None,
                    john: Some("dynamic_318"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5(md5($p))))",
                    hashcat: None,
                    john: Some("dynamic_1001"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5(md5(md5($p)))))",
                    hashcat: None,
                    john: Some("dynamic_1002"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($p).md5($p))",
                    hashcat: None,
                    john: Some("dynamic_1003"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5(md5(md5(md5($p))))))",
                    hashcat: None,
                    john: Some("dynamic_1004"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5(md5(md5(md5(md5($p)))))))",
                    hashcat: None,
                    john: Some("dynamic_1005"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5(md5(md5(md5(md5(md5($p))))))))",
                    hashcat: None,
                    john: Some("dynamic_1006"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p null_padded_to_len_100) RAdmin v2.x MD5",
                    hashcat: None,
                    john: Some("dynamic_1010"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1(sha1($p)))",
                    hashcat: None,
                    john: Some("dynamic_1018"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1(sha1(md5($p))))",
                    hashcat: None,
                    john: Some("dynamic_1019"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1(md5($p)))",
                    hashcat: None,
                    john: Some("dynamic_1020"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1(md5(sha1($p))))",
                    hashcat: None,
                    john: Some("dynamic_1021"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1(md5(sha1(md5($p)))))",
                    hashcat: None,
                    john: Some("dynamic_1022"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1($p) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1023"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(md5($p)) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1024"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(md5(md5($p))) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1025"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1($p)) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1026"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1(sha1($p))) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1027"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1_raw($p)) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1028"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256($p) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1029"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool($p) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1030"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost($p) (hash truncated to length 32)",
                    hashcat: None,
                    john: Some("dynamic_1031"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.$u) (PostgreSQL MD5)",
                    hashcat: None,
                    john: Some("dynamic_1034"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_1300"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($u.:XDB:.$p) (Oracle 12c \"H\" hash)",
                    hashcat: None,
                    john: Some("dynamic_1506"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1($p).md5($p).sha1($p))",
                    hashcat: None,
                    john: Some("dynamic_1518"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p) (PW > 55 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2000"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($p)) (e107) (PW > 55 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2002"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5($p))) (PW > 55 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2003"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"(?:\$haval\$)?[a-f0-9]{32,64}$",
            true,
            vec![
                HashInfo {
                    name: "Haval-128",
                    hashcat: None,
                    john: Some("haval-128-4"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"(?:\$ripemd\$)?[a-f0-9]{32,40}$",
            true,
            vec![
                HashInfo {
                    name: "RIPEMD-128",
                    hashcat: None,
                    john: Some("ripemd-128"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "LM",
                    hashcat: Some(Hashcat::Mode(3000)),
                    john: Some("lm"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"(?:\$dynamic_39\$)?[a-f0-9]{32}\$[a-z0-9]{1,32}\$?[a-z0-9]{1,500}",
            true,
            vec![
                HashInfo {
                    name: "net-md5",
                    hashcat: None,
                    john: Some("dynamic_39"),
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-z0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "Skype",
                    hashcat: Some(Hashcat::Mode(23)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ZipMonster",
                    hashcat: None,
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5($pass)))",
                    hashcat: Some(Hashcat::Mode(3500)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(uppercase(md5($pass)))",
                    hashcat: Some(Hashcat::Mode(4300)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(sha1($pass))",
                    hashcat: Some(Hashcat::Mode(4400)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(10)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(20)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(unicode($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(30)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($salt.unicode($pass))",
                    hashcat: Some(Hashcat::Mode(40)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-MD5 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(50)),
                    john: Some("hmac-md5"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-MD5 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(60)),
                    john: Some("hmac-md5"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($salt).$pass)",
                    hashcat: Some(Hashcat::Mode(3610)),
                    john: None,
                    extended: true,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "md5($salt.md5($pass))",
                    hashcat: Some(Hashcat::Mode(3710)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($pass.md5($salt))",
                    hashcat: Some(Hashcat::Mode(3720)),
                    john: None,
                    extended: true,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "WebEdition CMS",
                    hashcat: Some(Hashcat::Mode(3721)),
                    john: None,
                    extended: false,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "md5($username.0.$pass)",
                    hashcat: Some(Hashcat::Mode(4210)),
                    john: None,
                    extended: true,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "md5($salt.$pass.$salt)",
                    hashcat: Some(Hashcat::Mode(3800)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($pass).md5($salt))",
                    hashcat: Some(Hashcat::Mode(3910)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($salt.md5($salt.$pass))",
                    hashcat: Some(Hashcat::Mode(4010)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($salt.md5($pass.$salt))",
                    hashcat: Some(Hashcat::Mode(4110)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md4($salt.$pass)",
                    hashcat: None,
                    john: Some("dynamic_31"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md4($pass.$salt)",
                    hashcat: None,
                    john: Some("dynamic_32"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "md5($salt.pad16($pass))",
                    hashcat: None,
                    john: Some("dynamic_39"),
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-z0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "PrestaShop",
                    hashcat: Some(Hashcat::Mode(11000)),
                    john: None,
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$md2\$)?[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MD2",
                    hashcat: None,
                    john: Some("md2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$snefru\$)?[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Snefru-128",
                    hashcat: None,
                    john: Some("snefru-128"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$NT\$)?[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "NTLM",
                    hashcat: Some(Hashcat::Mode(1000)),
                    john: Some("nt"),
                    extended: false,
                    description: Some("Often used in Windows Active Directory."),
                },
            ],
        ),
        p(
            r#"^([^\\\/:*?"<>|]{1,20}:)?[a-f0-9]{32}(:[^\\\/:*?"<>|]{1,20})?$"#,
            true,
            vec![
                HashInfo {
                    name: "Domain Cached Credentials",
                    hashcat: Some(Hashcat::Mode(1100)),
                    john: Some("mscash"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^([^\\\/:*?"<>|]{1,20}:)?(\$DCC2\$10240#[^\\\/:*?"<>|]{1,20}#)?[a-f0-9]{32}$"#,
            true,
            vec![
                HashInfo {
                    name: "Domain Cached Credentials 2",
                    hashcat: Some(Hashcat::Mode(2100)),
                    john: Some("mscash2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{SHA\}[a-z0-9\/+]{27}=$",
            true,
            vec![
                HashInfo {
                    name: "SHA-1(Base64)",
                    hashcat: Some(Hashcat::Mode(101)),
                    john: Some("nsldap"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Netscape LDAP SHA",
                    hashcat: Some(Hashcat::Mode(101)),
                    john: Some("nsldap"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$1\$[a-z0-9\/.]{0,8}\$[a-z0-9\/.]{22}(:.*)?$",
            true,
            vec![
                HashInfo {
                    name: "MD5 Crypt",
                    hashcat: Some(Hashcat::Mode(500)),
                    john: Some("md5crypt"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Cisco-IOS(MD5)",
                    hashcat: Some(Hashcat::Mode(500)),
                    john: Some("md5crypt"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "FreeBSD MD5",
                    hashcat: Some(Hashcat::Mode(500)),
                    john: Some("md5crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Lineage II C4",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$H\$[a-z0-9\/.]{31}$",
            true,
            vec![
                HashInfo {
                    name: "phpBB v3.x",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Wordpress v2.6.0/2.6.1",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PHPass' Portable Hash",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$P\$[a-z0-9\/.]{31}$",
            true,
            vec![
                HashInfo {
                    name: "Wordpress ≥ v2.6.2",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Joomla ≥ v2.5.18",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PHPass' Portable Hash",
                    hashcat: Some(Hashcat::Mode(400)),
                    john: Some("phpass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-z0-9]{2}$",
            true,
            vec![
                HashInfo {
                    name: "osCommerce",
                    hashcat: Some(Hashcat::Mode(21)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "xt:Commerce",
                    hashcat: Some(Hashcat::Mode(21)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$apr1\$[a-z0-9\/.]{0,8}\$[a-z0-9\/.]{22}$",
            true,
            vec![
                HashInfo {
                    name: "MD5(APR)",
                    hashcat: Some(Hashcat::Mode(1600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Apache MD5",
                    hashcat: Some(Hashcat::Mode(1600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5apr1",
                    hashcat: Some(Hashcat::Mode(1600)),
                    john: None,
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{smd5\}[a-z0-9$\/.]{31}$",
            true,
            vec![
                HashInfo {
                    name: "AIX(smd5)",
                    hashcat: Some(Hashcat::Mode(6300)),
                    john: Some("aix-smd5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:.{5}$",
            true,
            vec![
                HashInfo {
                    name: "IP.Board ≥ v2+",
                    hashcat: Some(Hashcat::Mode(2811)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:.{8}$",
            true,
            vec![
                HashInfo {
                    name: "MyBB ≥ v1.2+",
                    hashcat: Some(Hashcat::Mode(2811)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{34}$",
            true,
            vec![
                HashInfo {
                    name: "CryptoCurrency(Adress)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin WIF private key (P2SH(P2WPKH)), compressed",
                    hashcat: Some(Hashcat::Mode(28505)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin WIF private key (P2SH(P2WPKH)), uncompressed",
                    hashcat: Some(Hashcat::Mode(28506)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2SH(P2WPKH)), compressed",
                    hashcat: Some(Hashcat::Mode(30905)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2SH(P2WPKH)), uncompressed",
                    hashcat: Some(Hashcat::Mode(30906)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}(:.+)?$",
            true,
            vec![
                HashInfo {
                    name: "SHA-1",
                    hashcat: Some(Hashcat::Mode(100)),
                    john: Some("raw-sha1"),
                    extended: false,
                    description: Some("Used for checksums.[link=https://en.wikipedia.org/wiki/SHA-1]See more[/link]"),
                },
                HashInfo {
                    name: "Double SHA-1",
                    hashcat: Some(Hashcat::Mode(4500)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RIPEMD-160",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("ripemd-160"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-160 (3 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_190"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-160 (4 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_200"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-160 (5 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_210"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-192 (3 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_220"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-192 (4 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_230"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-192 (5 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_240"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-224 (4 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_260"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-224 (5 rounds)",
                    hashcat: Some(Hashcat::Mode(6000)),
                    john: Some("dynamic_270"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-160",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger-160",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAS-160",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LinkedIn",
                    hashcat: Some(Hashcat::Mode(190)),
                    john: Some("raw-sha1-linkedin"),
                    extended: false,
                    description: Some("Hashcat mode is only supported in oclHashcat."),
                },
                HashInfo {
                    name: "Skein-256(160)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512(160)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MangosWeb Enhanced CMS",
                    hashcat: None,
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1(sha1($pass)))",
                    hashcat: Some(Hashcat::Mode(4600)),
                    john: None,
                    extended: true,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
                HashInfo {
                    name: "sha1(md5($pass))",
                    hashcat: Some(Hashcat::Mode(4700)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(110)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(120)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1(unicode($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(130)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1($salt.unicode($pass))",
                    hashcat: Some(Hashcat::Mode(140)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA1 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(150)),
                    john: Some("hmac-sha1"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA1 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(160)),
                    john: Some("hmac-sha1"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha1($salt.$pass.$salt)",
                    hashcat: Some(Hashcat::Mode(4710)),
                    john: None,
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "MySQL5.x",
                    hashcat: Some(Hashcat::Mode(300)),
                    john: Some("mysql-sha1"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MySQL4.1",
                    hashcat: Some(Hashcat::Mode(300)),
                    john: Some("mysql-sha1"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(170)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(md5(md5($pass)))",
                    hashcat: Some(Hashcat::Mode(40039)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHA-0",
                    hashcat: Some(Hashcat::Mode(40085)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger-160",
                    hashcat: Some(Hashcat::Mode(40091)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-160 (3 passes)",
                    hashcat: Some(Hashcat::Mode(40105)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-160 (4 passes)",
                    hashcat: Some(Hashcat::Mode(40106)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-160 (5 passes)",
                    hashcat: Some(Hashcat::Mode(40107)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAS-160",
                    hashcat: Some(Hashcat::Mode(40165)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Raw-SHA1-AxCrypt",
                    hashcat: None,
                    john: Some("Raw-SHA1-AxCrypt"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1($p) raw-sha1",
                    hashcat: None,
                    john: Some("dynamic_26"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160($p)",
                    hashcat: None,
                    john: Some("dynamic_130"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160(ripemd160($p))",
                    hashcat: None,
                    john: Some("dynamic_133"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160(ripemd160_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_134"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160(ripemd160($p).ripemd160($p))",
                    hashcat: None,
                    john: Some("dynamic_138"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3(haval160_3($p))",
                    hashcat: None,
                    john: Some("dynamic_193"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3(haval160_3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_194"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3(haval160_3($p).haval160_3($p))",
                    hashcat: None,
                    john: Some("dynamic_198"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4(haval160_4($p))",
                    hashcat: None,
                    john: Some("dynamic_203"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4(haval160_4_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_204"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4(haval160_4($p).haval160_4($p))",
                    hashcat: None,
                    john: Some("dynamic_208"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5(haval160_5($p))",
                    hashcat: None,
                    john: Some("dynamic_213"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5(haval160_5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_214"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5(haval160_5($p).haval160_5($p))",
                    hashcat: None,
                    john: Some("dynamic_218"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(utf16($p)) (Microsoft CREDHIST)",
                    hashcat: None,
                    john: Some("dynamic_1400"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($u.\\nskyper\\n.$p) (Skype MD5)",
                    hashcat: None,
                    john: Some("dynamic_1401"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(utf16($const.$p)) (Mcafee master pass)",
                    hashcat: None,
                    john: Some("dynamic_1507"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1($p null_padded_to_len_32) (DeepSound)",
                    hashcat: None,
                    john: Some("dynamic_1529"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{43}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco-IOS(SHA-256)",
                    hashcat: Some(Hashcat::Mode(5700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{SSHA\}[a-z0-9\/+]{38}==$",
            true,
            vec![
                HashInfo {
                    name: "SSHA-1(Base64)",
                    hashcat: Some(Hashcat::Mode(111)),
                    john: Some("nsldaps"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Netscape LDAP SSHA",
                    hashcat: Some(Hashcat::Mode(111)),
                    john: Some("nsldaps"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "nsldaps",
                    hashcat: Some(Hashcat::Mode(111)),
                    john: Some("nsldaps"),
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9=]{47}$",
            true,
            vec![
                HashInfo {
                    name: "Fortigate(FortiOS)",
                    hashcat: Some(Hashcat::Mode(7000)),
                    john: Some("fortigate"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "Haval-192",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger-192",
                    hashcat: None,
                    john: Some("tiger"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHA-1(Oracle)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "OSX v10.4",
                    hashcat: Some(Hashcat::Mode(122)),
                    john: Some("xsha"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "OSX v10.5",
                    hashcat: Some(Hashcat::Mode(122)),
                    john: Some("xsha"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "OSX v10.6",
                    hashcat: Some(Hashcat::Mode(122)),
                    john: Some("xsha"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger",
                    hashcat: Some(Hashcat::Mode(40089)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Tiger2",
                    hashcat: Some(Hashcat::Mode(40092)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TTH (Tiger Tree Hash, single leaf)",
                    hashcat: Some(Hashcat::Mode(40093)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-192 (3 passes)",
                    hashcat: Some(Hashcat::Mode(40108)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-192 (4 passes)",
                    hashcat: Some(Hashcat::Mode(40109)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-192 (5 passes)",
                    hashcat: Some(Hashcat::Mode(40110)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger($p)",
                    hashcat: None,
                    john: Some("dynamic_110"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger(tiger($p))",
                    hashcat: None,
                    john: Some("dynamic_113"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger(tiger_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_114"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger(tiger($p).tiger($p))",
                    hashcat: None,
                    john: Some("dynamic_118"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3(haval192_3($p))",
                    hashcat: None,
                    john: Some("dynamic_223"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3(haval192_3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_224"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3(haval192_3($p).haval192_3($p))",
                    hashcat: None,
                    john: Some("dynamic_228"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4(haval192_4($p))",
                    hashcat: None,
                    john: Some("dynamic_233"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4(haval192_4_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_234"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4(haval192_4($p).haval192_4($p))",
                    hashcat: None,
                    john: Some("dynamic_238"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5(haval192_5($p))",
                    hashcat: None,
                    john: Some("dynamic_243"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5(haval192_5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_244"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5(haval192_5($p).haval192_5($p))",
                    hashcat: None,
                    john: Some("dynamic_248"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{51}$",
            true,
            vec![
                HashInfo {
                    name: "Palshop CMS",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{51}$",
            true,
            vec![
                HashInfo {
                    name: "CryptoCurrency(PrivateKey)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{ssha1\}[0-9]{2}\$[a-z0-9$\/.]{44}$",
            true,
            vec![
                HashInfo {
                    name: "AIX(ssha1)",
                    hashcat: Some(Hashcat::Mode(6700)),
                    john: Some("aix-ssha1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x0100[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "MSSQL(2005)",
                    hashcat: Some(Hashcat::Mode(132)),
                    john: Some("mssql05"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MSSQL(2008)",
                    hashcat: Some(Hashcat::Mode(132)),
                    john: Some("mssql05"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$md5,rounds=[0-9]+\$|\$md5\$rounds=[0-9]+\$|\$md5\$)[a-z0-9\/.]{0,16}(\$|\$\$)[a-z0-9\/.]{22}$",
            true,
            vec![
                HashInfo {
                    name: "Sun MD5 Crypt",
                    hashcat: Some(Hashcat::Mode(3300)),
                    john: Some("sunmd5"),
                    extended: false,
                    description: Some("Hashcat mode is only supported in hashcat-legacy."),
                },
            ],
        ),
        p(
            "^[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "SHA-224",
                    hashcat: Some(Hashcat::Mode(1300)),
                    john: Some("raw-sha224"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha224($salt.$pass)",
                    hashcat: None,
                    john: Some("dynamic_51"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224($pass.$salt))",
                    hashcat: None,
                    john: Some("dynamic_52"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224(sha224($pass))",
                    hashcat: None,
                    john: Some("dynamic_53"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224(sha224_raw($pass))",
                    hashcat: None,
                    john: Some("dynamic_54"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224(sha224($pass).$salt)",
                    hashcat: None,
                    john: Some("dynamic_55"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224($salt.sha224($pass))",
                    hashcat: None,
                    john: Some("dynamic_56"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224(sha224($salt).sha224($pass))",
                    hashcat: None,
                    john: Some("dynamic_57"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha224(sha224($pass).sha224($pass))",
                    hashcat: None,
                    john: Some("dynamic_58"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "Haval-224",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHA3-224",
                    hashcat: Some(Hashcat::Mode(17300)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-256(224)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512(224)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-224",
                    hashcat: None,
                    john: Some("dynamic_330"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Keccak-224",
                    hashcat: Some(Hashcat::Mode(17700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512-224",
                    hashcat: Some(Hashcat::Mode(40096)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-224 (3 passes)",
                    hashcat: Some(Hashcat::Mode(40111)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-224 (4 passes)",
                    hashcat: Some(Hashcat::Mode(40112)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-224 (5 passes)",
                    hashcat: Some(Hashcat::Mode(40113)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE-224",
                    hashcat: Some(Hashcat::Mode(40117)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BMW-224",
                    hashcat: Some(Hashcat::Mode(40121)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CubeHash-224",
                    hashcat: Some(Hashcat::Mode(40125)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ECHO-224",
                    hashcat: Some(Hashcat::Mode(40129)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Fugue-224",
                    hashcat: Some(Hashcat::Mode(40133)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Groestl-224",
                    hashcat: Some(Hashcat::Mode(40137)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Hamsi-224",
                    hashcat: Some(Hashcat::Mode(40141)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "JH-224",
                    hashcat: Some(Hashcat::Mode(40145)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Luffa-224",
                    hashcat: Some(Hashcat::Mode(40149)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shabal-224",
                    hashcat: Some(Hashcat::Mode(40153)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHAvite-3-224",
                    hashcat: Some(Hashcat::Mode(40157)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SIMD-224",
                    hashcat: Some(Hashcat::Mode(40161)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha224($p)",
                    hashcat: None,
                    john: Some("dynamic_50"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3(haval224_3($p))",
                    hashcat: None,
                    john: Some("dynamic_253"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3(haval224_3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_254"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3(haval224_3($p).haval224_3($p))",
                    hashcat: None,
                    john: Some("dynamic_258"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4(haval224_4($p))",
                    hashcat: None,
                    john: Some("dynamic_263"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4(haval224_4_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_264"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4(haval224_4($p).haval224_4($p))",
                    hashcat: None,
                    john: Some("dynamic_268"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5(haval224_5($p))",
                    hashcat: None,
                    john: Some("dynamic_273"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5(haval224_5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_274"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5(haval224_5($p).haval224_5($p))",
                    hashcat: None,
                    john: Some("dynamic_278"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224(skein224($p))",
                    hashcat: None,
                    john: Some("dynamic_333"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224(skein224_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_334"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224(skein224($p).skein224($p))",
                    hashcat: None,
                    john: Some("dynamic_338"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224(sha3_224($p))",
                    hashcat: None,
                    john: Some("dynamic_373"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224(sha3_224_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_374"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224(sha3_224($p).sha3_224($p))",
                    hashcat: None,
                    john: Some("dynamic_378"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224(keccak_224($p))",
                    hashcat: None,
                    john: Some("dynamic_433"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224(keccak_224_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_434"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224(keccak_224($p).keccak_224($p))",
                    hashcat: None,
                    john: Some("dynamic_438"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$2[abxy]?|\$2)\$[0-9]{2}\$[a-z0-9\/.]{53}$",
            true,
            vec![
                HashInfo {
                    name: "Blowfish(OpenBSD)",
                    hashcat: Some(Hashcat::Mode(3200)),
                    john: Some("bcrypt"),
                    extended: false,
                    description: Some("Can be used in Linux Shadow Files."),
                },
                HashInfo {
                    name: "Woltlab Burning Board 4.x",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "bcrypt",
                    hashcat: Some(Hashcat::Mode(3200)),
                    john: Some("bcrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$y\$[.\/A-Za-z0-9]+\$[.\/a-zA-Z0-9]+\$[.\/A-Za-z0-9]{43}$",
            true,
            vec![
                HashInfo {
                    name: "yescrypt",
                    hashcat: Some(Hashcat::Text("Not yet supported, see notes in summary.")),
                    john: Some("On systems that use libxcrypt, you may use --format=crypt to use JtR in passthrough mode which uses the system's crypt function."),
                    extended: false,
                    description: Some("Can be used in Linux Shadow Files in modern Linux distributions like Ubuntu 22.04, Debian 11, Fedora 35. On hashcat this is not yet implemented, please vote (👍 \"thumbs up\") on this issue: https://github.com/hashcat/hashcat/issues/2816."),
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "Android PIN",
                    hashcat: Some(Hashcat::Mode(5800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^(S:)?[a-f0-9]{40}(:)?[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "Oracle 11g/12c",
                    hashcat: Some(Hashcat::Mode(112)),
                    john: Some("oracle11"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bcrypt-sha256\$(2[axy]|2)\,[0-9]+\$[a-z0-9\/.]{22}\$[a-z0-9\/.]{31}$",
            true,
            vec![
                HashInfo {
                    name: "bcrypt(SHA-256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:.{3}$",
            true,
            vec![
                HashInfo {
                    name: "vBulletin < v3.8.5",
                    hashcat: Some(Hashcat::Mode(2611)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:.{30}$",
            true,
            vec![
                HashInfo {
                    name: "vBulletin ≥ v3.8.5",
                    hashcat: Some(Hashcat::Mode(2711)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$snefru\$)?[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Snefru-256",
                    hashcat: None,
                    john: Some("snefru-256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}(:.+)?$",
            true,
            vec![
                HashInfo {
                    name: "SHA-256",
                    hashcat: Some(Hashcat::Mode(1400)),
                    john: Some("raw-sha256"),
                    extended: false,
                    description: Some("256-bit key and is a good partner-function for AES. Can be used in Shadow files."),
                },
                HashInfo {
                    name: "RIPEMD-256",
                    hashcat: None,
                    john: Some("dynamic_140"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-256 (3 rounds)",
                    hashcat: None,
                    john: Some("dynamic_140"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-256 (4 rounds)",
                    hashcat: None,
                    john: Some("dynamic_290"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Haval-256 (5 rounds)",
                    hashcat: None,
                    john: Some("dynamic_300"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GOST R 34.11-94",
                    hashcat: Some(Hashcat::Mode(6900)),
                    john: Some("gost"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GOST CryptoPro S-Box",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Blake2b-256",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHA3-256",
                    hashcat: Some(Hashcat::Mode(17400)),
                    john: Some("dynamic_380"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PANAMA",
                    hashcat: None,
                    john: Some("dynamic_320"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE2-256",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE2-384",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-256",
                    hashcat: None,
                    john: Some("skein-256"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512(256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Ventrilo",
                    hashcat: None,
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(1410)),
                    john: Some("dynamic_62"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_61"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256($pass))",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_63"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256_raw($pass)))",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_64"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_65"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256($salt.sha256($pass))",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_66"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256($salt).sha256($pass))",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_67"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256($pass).sha256($pass))",
                    hashcat: Some(Hashcat::Mode(1420)),
                    john: Some("dynamic_68"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256(unicode($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(1430)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha256($salt.unicode($pass))",
                    hashcat: Some(Hashcat::Mode(1440)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA256 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(1450)),
                    john: Some("hmac-sha256"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA256 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(1460)),
                    john: Some("hmac-sha256"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE3",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MD6-256",
                    hashcat: Some(Hashcat::Mode(34600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-128 (256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-256 (256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-512 (256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Streebog-256",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-z0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Joomla < v2.5.18",
                    hashcat: Some(Hashcat::Mode(11)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SAM(LM_Hash:NT_Hash)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$chap\$0\*)?[a-f0-9]{32}[\*:][a-f0-9]{32}(:[0-9]{2})?$",
            true,
            vec![
                HashInfo {
                    name: "MD5(Chap)",
                    hashcat: Some(Hashcat::Mode(4800)),
                    john: Some("chap"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "iSCSI CHAP Authentication",
                    hashcat: Some(Hashcat::Mode(4800)),
                    john: Some("chap"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$episerver\$\*0\*[a-z0-9\/=+]+\*[a-z0-9\/=+]{27,28}$",
            true,
            vec![
                HashInfo {
                    name: "EPiServer 6.x < v4",
                    hashcat: Some(Hashcat::Mode(141)),
                    john: Some("episerver"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{ssha256\}[0-9]{2}\$[a-z0-9$\/.]{60}$",
            true,
            vec![
                HashInfo {
                    name: "AIX(ssha256)",
                    hashcat: Some(Hashcat::Mode(6400)),
                    john: Some("aix-ssha256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "RIPEMD-320",
                    hashcat: None,
                    john: Some("dynamic_150"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RIPEMD-320",
                    hashcat: Some(Hashcat::Mode(33600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320(ripemd320($p))",
                    hashcat: None,
                    john: Some("dynamic_153"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320(ripemd320_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_154"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320(ripemd320($p).ripemd320($p))",
                    hashcat: None,
                    john: Some("dynamic_158"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$episerver\$\*1\*[a-z0-9\/=+]+\*[a-z0-9\/=+]{42,43}$",
            true,
            vec![
                HashInfo {
                    name: "EPiServer 6.x ≥ v4",
                    hashcat: Some(Hashcat::Mode(1441)),
                    john: Some("episerver"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x0100[a-f0-9]{88}$",
            true,
            vec![
                HashInfo {
                    name: "MSSQL(2000)",
                    hashcat: Some(Hashcat::Mode(131)),
                    john: Some("mssql"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "SHA-384",
                    hashcat: Some(Hashcat::Mode(10800)),
                    john: Some("raw-sha384"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHA3-384",
                    hashcat: None,
                    john: Some("dynamic_390"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512(384)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-1024(384)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha384($salt.$pass)",
                    hashcat: None,
                    john: Some("dynamic_71"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384($pass.$salt)",
                    hashcat: None,
                    john: Some("dynamic_72"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(sha384($pass))",
                    hashcat: None,
                    john: Some("dynamic_73"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(sha384_raw($pass))",
                    hashcat: None,
                    john: Some("dynamic_74"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(sha384($pass).$salt)",
                    hashcat: None,
                    john: Some("dynamic_75"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384($salt.sha384($pass))",
                    hashcat: None,
                    john: Some("dynamic_76"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(sha384($salt).sha384($pass))",
                    hashcat: None,
                    john: Some("dynamic_77"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(sha384($pass).sha384($pass))",
                    hashcat: None,
                    john: Some("dynamic_78"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "Skein-384",
                    hashcat: None,
                    john: Some("dynamic_350"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha384(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(10870)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512-384",
                    hashcat: Some(Hashcat::Mode(40098)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE-384",
                    hashcat: Some(Hashcat::Mode(40119)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BMW-384",
                    hashcat: Some(Hashcat::Mode(40123)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CubeHash-384",
                    hashcat: Some(Hashcat::Mode(40127)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ECHO-384",
                    hashcat: Some(Hashcat::Mode(40131)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Fugue-384",
                    hashcat: Some(Hashcat::Mode(40135)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Groestl-384",
                    hashcat: Some(Hashcat::Mode(40139)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Hamsi-384",
                    hashcat: Some(Hashcat::Mode(40143)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "JH-384",
                    hashcat: Some(Hashcat::Mode(40147)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Luffa-384",
                    hashcat: Some(Hashcat::Mode(40151)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shabal-384",
                    hashcat: Some(Hashcat::Mode(40155)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHAvite-3-384",
                    hashcat: Some(Hashcat::Mode(40159)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SIMD-384",
                    hashcat: Some(Hashcat::Mode(40163)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha384($p)",
                    hashcat: None,
                    john: Some("dynamic_70"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384(skein384($p))",
                    hashcat: None,
                    john: Some("dynamic_353"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384(skein384_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_354"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384(skein384($p).skein384($p))",
                    hashcat: None,
                    john: Some("dynamic_358"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384(sha3_384($p))",
                    hashcat: None,
                    john: Some("dynamic_393"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384(sha3_384_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_394"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384(sha3_384($p).sha3_384($p))",
                    hashcat: None,
                    john: Some("dynamic_398"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384(keccak_384($p))",
                    hashcat: None,
                    john: Some("dynamic_443"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384(keccak_384_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_444"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384(keccak_384($p).keccak_384($p))",
                    hashcat: None,
                    john: Some("dynamic_448"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{SSHA512\}[a-z0-9\/+]{96}$",
            true,
            vec![
                HashInfo {
                    name: "SSHA-512(Base64)",
                    hashcat: Some(Hashcat::Mode(1711)),
                    john: Some("ssha512"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LDAP(SSHA-512)",
                    hashcat: Some(Hashcat::Mode(1711)),
                    john: Some("ssha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{ssha512\}[0-9]{2}\$[a-z0-9\/.]{16,48}\$[a-z0-9\/.]{86}$",
            true,
            vec![
                HashInfo {
                    name: "AIX(ssha512)",
                    hashcat: Some(Hashcat::Mode(6500)),
                    john: Some("aix-ssha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{128}(:.+)?$",
            true,
            vec![
                HashInfo {
                    name: "SHA-512",
                    hashcat: Some(Hashcat::Mode(1700)),
                    john: Some("raw-sha512"),
                    extended: false,
                    description: Some("Used in Bitcoin Blockchain and Shadow Files."),
                },
                HashInfo {
                    name: "Keccak-512",
                    hashcat: Some(Hashcat::Mode(1800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Whirlpool",
                    hashcat: Some(Hashcat::Mode(6100)),
                    john: Some("whirlpool"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Salsa10",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: Some("Not considered a hash function.[link = https://bugs.php.net/bug.php?id=60783]See more[/link]"),
                },
                HashInfo {
                    name: "Salsa20",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: Some("Not considered a hash function.[link = https://bugs.php.net/bug.php?id=60783]See more[/link]"),
                },
                HashInfo {
                    name: "Blake2",
                    hashcat: Some(Hashcat::Mode(600)),
                    john: Some("raw-blake2"),
                    extended: false,
                    description: Some("Used in Wireguard, Zcash, IPFS and more.[link = https://en.wikipedia.org/wiki/BLAKE_(hash_function)#Users_of_BLAKE2]See more[/link]"),
                },
                HashInfo {
                    name: "SHA3-512",
                    hashcat: Some(Hashcat::Mode(17600)),
                    john: Some("raw-sha3"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512",
                    hashcat: None,
                    john: Some("skein-512"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-1024(512)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha512($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(1710)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha512($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(1720)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha512(unicode($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(1730)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "sha512($salt.unicode($pass))",
                    hashcat: Some(Hashcat::Mode(1740)),
                    john: None,
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA512 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(1750)),
                    john: Some("hmac-sha512"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE2-224",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-SHA512 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(1760)),
                    john: Some("hmac-sha512"),
                    extended: true,
                    description: None,
                },
                HashInfo {
                    name: "CubeCart",
                    hashcat: Some(Hashcat::Mode(40069)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MD6-512",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-128 (512)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-256 (512)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shake-512 (512)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Streebog-512",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha512(sha512($pass).sha512($pass))",
                    hashcat: None,
                    john: Some("dynamic_88"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha512(sha512($salt).sha512($pass))",
                    hashcat: None,
                    john: Some("dynamic_87"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Keccak-256",
                    hashcat: Some(Hashcat::Mode(17800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(1470)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GOST R 34.11-2012 (Streebog) 256-bit, big-endian",
                    hashcat: Some(Hashcat::Mode(11700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256(md5($pass))",
                    hashcat: Some(Hashcat::Mode(20800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ShangMi 3 (SM3)",
                    hashcat: Some(Hashcat::Mode(31100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RIPEMD-256",
                    hashcat: Some(Hashcat::Mode(40087)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GOST R 34.11-94 (CryptoPro)",
                    hashcat: Some(Hashcat::Mode(40088)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Snefru-256",
                    hashcat: Some(Hashcat::Mode(40095)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512-256",
                    hashcat: Some(Hashcat::Mode(40097)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PANAMA",
                    hashcat: Some(Hashcat::Mode(40100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-256 (3 passes)",
                    hashcat: Some(Hashcat::Mode(40114)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-256 (4 passes)",
                    hashcat: Some(Hashcat::Mode(40115)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HAVAL-256 (5 passes)",
                    hashcat: Some(Hashcat::Mode(40116)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE-256",
                    hashcat: Some(Hashcat::Mode(40118)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BMW-256",
                    hashcat: Some(Hashcat::Mode(40122)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CubeHash-256",
                    hashcat: Some(Hashcat::Mode(40126)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ECHO-256",
                    hashcat: Some(Hashcat::Mode(40130)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Fugue-256",
                    hashcat: Some(Hashcat::Mode(40134)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Groestl-256",
                    hashcat: Some(Hashcat::Mode(40138)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Hamsi-256",
                    hashcat: Some(Hashcat::Mode(40142)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "JH-256",
                    hashcat: Some(Hashcat::Mode(40146)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Luffa-256",
                    hashcat: Some(Hashcat::Mode(40150)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shabal-256",
                    hashcat: Some(Hashcat::Mode(40154)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHAvite-3-256",
                    hashcat: Some(Hashcat::Mode(40158)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SIMD-256",
                    hashcat: Some(Hashcat::Mode(40162)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "EDON-R-256",
                    hashcat: Some(Hashcat::Mode(40166)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "RadioGatun[64]",
                    hashcat: Some(Hashcat::Mode(40172)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "po",
                    hashcat: None,
                    john: Some("po"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Raw-SM3",
                    hashcat: None,
                    john: Some("Raw-SM3"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256($p)",
                    hashcat: None,
                    john: Some("dynamic_60"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost($p)",
                    hashcat: None,
                    john: Some("dynamic_90"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost(gost($p))",
                    hashcat: None,
                    john: Some("dynamic_93"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost(gost_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_94"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost(gost($p).gost($p))",
                    hashcat: None,
                    john: Some("dynamic_98"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256(ripemd256($p))",
                    hashcat: None,
                    john: Some("dynamic_143"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256(ripemd256_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_144"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256(ripemd256($p).ripemd256($p))",
                    hashcat: None,
                    john: Some("dynamic_148"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3($p)",
                    hashcat: None,
                    john: Some("dynamic_280"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3(haval256_3($p))",
                    hashcat: None,
                    john: Some("dynamic_283"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3(haval256_3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_284"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3(haval256_3($p).haval256_3($p))",
                    hashcat: None,
                    john: Some("dynamic_288"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4(haval256_4($p))",
                    hashcat: None,
                    john: Some("dynamic_293"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4(haval256_4_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_294"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4(haval256_4($p).haval256_4($p))",
                    hashcat: None,
                    john: Some("dynamic_298"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5(haval256_5($p))",
                    hashcat: None,
                    john: Some("dynamic_303"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5(haval256_5_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_304"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5(haval256_5($p).haval256_5($p))",
                    hashcat: None,
                    john: Some("dynamic_308"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama(panama($p))",
                    hashcat: None,
                    john: Some("dynamic_323"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama(panama_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_324"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama(panama($p).panama($p))",
                    hashcat: None,
                    john: Some("dynamic_328"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256($p)",
                    hashcat: None,
                    john: Some("dynamic_340"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256(skein256($p))",
                    hashcat: None,
                    john: Some("dynamic_343"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256(skein256_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_344"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256(skein256($p).skein256($p))",
                    hashcat: None,
                    john: Some("dynamic_348"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256(sha3_256($p))",
                    hashcat: None,
                    john: Some("dynamic_383"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256(sha3_256_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_384"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256(sha3_256($p).sha3_256($p))",
                    hashcat: None,
                    john: Some("dynamic_388"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256($p)",
                    hashcat: None,
                    john: Some("dynamic_410"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256(keccak_256($p))",
                    hashcat: None,
                    john: Some("dynamic_413"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256(keccak_256_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_414"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256(keccak_256($p).keccak_256($p))",
                    hashcat: None,
                    john: Some("dynamic_418"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3($p)",
                    hashcat: None,
                    john: Some("dynamic_450"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3(sm3($p))",
                    hashcat: None,
                    john: Some("dynamic_453"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3(sm3_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_454"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3(sm3($p).sm3($p))",
                    hashcat: None,
                    john: Some("dynamic_458"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256(sha256_raw(sha256_raw($p))) (Neo Wallet)",
                    hashcat: None,
                    john: Some("dynamic_1608"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Keccak-384",
                    hashcat: Some(Hashcat::Mode(17900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{136}$",
            true,
            vec![
                HashInfo {
                    name: "OSX v10.7",
                    hashcat: Some(Hashcat::Mode(1722)),
                    john: Some("xsha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x0200[a-f0-9]{136}$",
            true,
            vec![
                HashInfo {
                    name: "MSSQL(2012)",
                    hashcat: Some(Hashcat::Mode(1731)),
                    john: Some("mssql12"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MSSQL(2014)",
                    hashcat: Some(Hashcat::Mode(1731)),
                    john: Some("mssql12"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ml\$[0-9]+\$[a-f0-9]{64}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "OSX v10.8",
                    hashcat: Some(Hashcat::Mode(7100)),
                    john: Some("pbkdf2-hmac-sha512"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "OSX v10.9",
                    hashcat: Some(Hashcat::Mode(7100)),
                    john: Some("pbkdf2-hmac-sha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "Skein-1024",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^grub\.pbkdf2\.sha512\.[0-9]+\.([a-f0-9]{128,2048}\.|[0-9]+\.)?[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "GRUB 2",
                    hashcat: Some(Hashcat::Mode(7200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha1\$[a-z0-9]+\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Django(SHA-1)",
                    hashcat: Some(Hashcat::Mode(124)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{49}$",
            true,
            vec![
                HashInfo {
                    name: "Citrix Netscaler",
                    hashcat: Some(Hashcat::Mode(8100)),
                    john: Some("citrix_ns10"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$S\$[a-z0-9\/.]{52}$",
            true,
            vec![
                HashInfo {
                    name: "Drupal > v7.x",
                    hashcat: Some(Hashcat::Mode(7900)),
                    john: Some("drupal7"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$5\$(rounds=[0-9]+\$)?[a-z0-9\/.]{0,16}\$[a-z0-9\/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "SHA-256 Crypt",
                    hashcat: Some(Hashcat::Mode(7400)),
                    john: Some("sha256crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x[a-f0-9]{4}[a-f0-9]{16}[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Sybase ASE",
                    hashcat: Some(Hashcat::Mode(8000)),
                    john: Some("sybasease"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$6\$(rounds=[0-9]+\$)?[a-z0-9\/.]{0,16}\$[a-z0-9\/.]{86}$",
            true,
            vec![
                HashInfo {
                    name: "SHA-512 Crypt",
                    hashcat: Some(Hashcat::Mode(1800)),
                    john: Some("sha512crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sha\$[a-z0-9]{1,16}\$([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128}|[a-f0-9]{140})$",
            true,
            vec![
                HashInfo {
                    name: "Minecraft(AuthMe Reloaded)",
                    hashcat: Some(Hashcat::Mode(20711)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha256\$[a-z0-9]+\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Django(SHA-256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha384\$[a-z0-9]+\$[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Django(SHA-384)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^crypt1:[a-z0-9+=]{12}:[a-z0-9+=]{12}$",
            true,
            vec![
                HashInfo {
                    name: "Clavister Secure Gateway",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{112}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco VPN Client(PCF-File)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "lotus85",
                    hashcat: None,
                    john: Some("lotus85"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{1329}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft MSTSC(RDP-File)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^[^\\\/:*?"<>|]{1,20}[:]{2,3}([^\\\/:*?"<>|]{1,20})?:[a-f0-9]{48}:[a-f0-9]{48}:[a-f0-9]{16}$"#,
            true,
            vec![
                HashInfo {
                    name: "NetNTLMv1-VANILLA / NetNTLMv1+ESS",
                    hashcat: Some(Hashcat::Mode(5500)),
                    john: Some("netntlm"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^([^\\\/:*?"<>|]{1,20}\\)?[^\\\/:*?"<>|]{1,20}[:]{2,3}([^\\\/:*?"<>|]{1,20}:)?[^\\\/:*?"<>|]{1,20}:[a-f0-9]{32}:[a-f0-9]+$"#,
            true,
            vec![
                HashInfo {
                    name: "NetNTLMv2",
                    hashcat: Some(Hashcat::Mode(5600)),
                    john: Some("netntlmv2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$(krb5pa|mskrb5)\$(23)?\$.+\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 AS-REQ Pre-Auth",
                    hashcat: Some(Hashcat::Mode(7500)),
                    john: Some("krb5pa-md5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$scram\$[0-9]+\$[a-z0-9\/.]{16}\$sha-1=[a-z0-9\/.]{27},sha-256=[a-z0-9\/.]{43},sha-512=[a-z0-9\/.]{86}$",
            true,
            vec![
                HashInfo {
                    name: "SCRAM Hash",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{0,32}$",
            true,
            vec![
                HashInfo {
                    name: "Redmine Project Management Web App",
                    hashcat: Some(Hashcat::Mode(4521)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^([^$]+)?\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN B (BCODE)",
                    hashcat: Some(Hashcat::Mode(7700)),
                    john: Some("sapb"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(.+)?\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN F/G (PASSCODE)",
                    hashcat: Some(Hashcat::Mode(7800)),
                    john: Some("sapg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(.+\$)?[a-z0-9\/.+]{30}(:.+)?$",
            true,
            vec![
                HashInfo {
                    name: "Juniper Netscreen/SSG(ScreenOS)",
                    hashcat: Some(Hashcat::Mode(22)),
                    john: Some("md5ns"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x(?:[a-f0-9]{60}|[a-f0-9]{40})$",
            true,
            vec![
                HashInfo {
                    name: "EPi",
                    hashcat: Some(Hashcat::Mode(123)),
                    john: None,
                    extended: false,
                    description: Some("Hashcat mode is no longer supported."),
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[^*]{1,25}$",
            true,
            vec![
                HashInfo {
                    name: "SMF ≥ v1.1",
                    hashcat: Some(Hashcat::Mode(121)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$wbb3\$\*1\*)?[a-f0-9]{40}[:*][a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Woltlab Burning Board 3.x",
                    hashcat: Some(Hashcat::Mode(8400)),
                    john: Some("wbb3"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{130}(:[a-f0-9]{40})?$",
            true,
            vec![
                HashInfo {
                    name: "IPMI2 RAKP HMAC-SHA1",
                    hashcat: Some(Hashcat::Mode(7300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}:[0-9]+:[a-z0-9_.+-]+@[a-z0-9-]+\.[a-z0-9-.]+$",
            true,
            vec![
                HashInfo {
                    name: "Lastpass",
                    hashcat: Some(Hashcat::Mode(6800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/.]{16}([:$].{1,})?$",
            true,
            vec![
                HashInfo {
                    name: "Cisco-ASA(MD5)",
                    hashcat: Some(Hashcat::Mode(2410)),
                    john: Some("asa-md5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vnc\$\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "VNC",
                    hashcat: None,
                    john: Some("vnc"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9]{32}(:([a-z0-9-]+\.)?[a-z0-9-.]+\.[a-z]{2,7}:.+:[0-9]+)?$",
            true,
            vec![
                HashInfo {
                    name: "DNSSEC(NSEC3)",
                    hashcat: Some(Hashcat::Mode(8300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(user-.+:)?\$racf\$\*.+\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "RACF",
                    hashcat: Some(Hashcat::Mode(8500)),
                    john: Some("racf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$3\$\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "NTHash(FreeBSD Variant)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sha1\$[0-9]+\$[a-z0-9\/.]{0,64}\$[a-z0-9\/.]{28}$",
            true,
            vec![
                HashInfo {
                    name: "SHA-1 Crypt",
                    hashcat: Some(Hashcat::Mode(15100)),
                    john: Some("sha1crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{70}$",
            true,
            vec![
                HashInfo {
                    name: "hMailServer",
                    hashcat: Some(Hashcat::Mode(1421)),
                    john: Some("hmailserver"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[:\$][AB][:\$]([a-f0-9]{1,8}[:\$])?[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MediaWiki",
                    hashcat: Some(Hashcat::Mode(3711)),
                    john: Some("mediawiki"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{140}$",
            true,
            vec![
                HashInfo {
                    name: "Minecraft(xAuth)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2(-sha1)?\$[0-9]+\$[a-z0-9\/.]+\$[a-z0-9\/.]{27}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-SHA1(Generic)",
                    hashcat: Some(Hashcat::Mode(20400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-sha256\$[0-9]+\$[a-z0-9\/.]+\$[a-z0-9\/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-SHA256(Generic)",
                    hashcat: Some(Hashcat::Mode(20300)),
                    john: Some("pbkdf2-hmac-sha256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-sha512\$[0-9]+\$[a-z0-9\/.]+\$[a-z0-9\/.]{86}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-SHA512(Generic)",
                    hashcat: Some(Hashcat::Mode(20200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$p5k2\$[0-9]+\$[a-z0-9\/+=-]+\$[a-z0-9\/+-]{27}=$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2(Cryptacular)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$p5k2\$[0-9]+\$[a-z0-9\/.]+\$[a-z0-9\/.]{32}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2(Dwayne Litzenberger)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{FSHP[0123]\|[0-9]+\|[0-9]+\}[a-z0-9\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "Fairly Secure Hashed Password",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$PHPS\$.+\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "PHPS",
                    hashcat: Some(Hashcat::Mode(2612)),
                    john: Some("phps"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[0-9]{4}:[a-f0-9]{16}:[a-f0-9]{2080}$",
            true,
            vec![
                HashInfo {
                    name: "1Password(Agile Keychain)",
                    hashcat: Some(Hashcat::Mode(6600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-f0-9]{32}:[0-9]{5}:[a-f0-9]{608}$",
            true,
            vec![
                HashInfo {
                    name: "1Password(Cloud Keychain)",
                    hashcat: Some(Hashcat::Mode(8200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{256}:[a-f0-9]{256}:[a-f0-9]{16}:[a-f0-9]{16}:[a-f0-9]{320}:[a-f0-9]{16}:[a-f0-9]{40}:[a-f0-9]{40}:[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "IKE-PSK MD5",
                    hashcat: Some(Hashcat::Mode(5300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{256}:[a-f0-9]{256}:[a-f0-9]{16}:[a-f0-9]{16}:[a-f0-9]{320}:[a-f0-9]{16}:[a-f0-9]{40}:[a-f0-9]{40}:[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "IKE-PSK SHA1",
                    hashcat: Some(Hashcat::Mode(5400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/+]{27}=$",
            true,
            vec![
                HashInfo {
                    name: "PeopleSoft",
                    hashcat: Some(Hashcat::Mode(133)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^crypt\$[a-f0-9]{5}\$[a-z0-9\/.]{13}$",
            true,
            vec![
                HashInfo {
                    name: "Django(DES Crypt Wrapper)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$django\$\*1\*)?pbkdf2_sha256\$[0-9]+\$[a-z0-9]+\$[a-z0-9\/+=]{44}$",
            true,
            vec![
                HashInfo {
                    name: "Django(PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(10000)),
                    john: Some("django"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2_sha1\$[0-9]+\$[a-z0-9]+\$[a-z0-9\/+=]{28}$",
            true,
            vec![
                HashInfo {
                    name: "Django(PBKDF2-HMAC-SHA1)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^bcrypt(\$2[axy]|\$2)\$[0-9]{2}\$[a-z0-9\/.]{53}$",
            true,
            vec![
                HashInfo {
                    name: "Django(bcrypt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^md5\$[a-f0-9]+\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Django(MD5)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{PKCS5S2\}[a-z0-9\/+]{64}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2(Atlassian)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^md5[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "PostgreSQL MD5",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\([a-z0-9\/+]{49}\)$",
            true,
            vec![
                HashInfo {
                    name: "Lotus Notes/Domino 8",
                    hashcat: Some(Hashcat::Mode(9100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^SCRYPT:[0-9]{1,}:[0-9]{1}:[0-9]{1}:[a-z0-9:\/+=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "scrypt",
                    hashcat: Some(Hashcat::Mode(8900)),
                    john: None,
                    extended: false,
                    description: Some("Used in Dogecoin and Litecoin."),
                },
            ],
        ),
        p(
            r"^\$8\$[a-z0-9\/.]{14}\$[a-z0-9\/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco Type 8",
                    hashcat: Some(Hashcat::Mode(9200)),
                    john: Some("cisco8"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$9\$[a-z0-9\/.]{14}\$[a-z0-9\/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco Type 9",
                    hashcat: Some(Hashcat::Mode(9300)),
                    john: Some("cisco9"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$office\$\*2007\*[0-9]{2}\*[0-9]{3}\*[0-9]{2}\*[a-z0-9]{32}\*[a-z0-9]{32}\*[a-z0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office 2007",
                    hashcat: Some(Hashcat::Mode(9400)),
                    john: Some("office"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$office\$\*2010\*[0-9]{6}\*[0-9]{3}\*[0-9]{2}\*[a-z0-9]{32}\*[a-z0-9]{32}\*[a-z0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office 2010",
                    hashcat: Some(Hashcat::Mode(9500)),
                    john: Some("office"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\\$office\\$2016\\$[0-9]\\$[0-9]{6}\\$[^$]{24}\\$[^$]{88}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office 2016 - SheetProtection",
                    hashcat: Some(Hashcat::Mode(25300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$office\$\*2013\*[0-9]{6}\*[0-9]{3}\*[0-9]{2}\*[a-z0-9]{32}\*[a-z0-9]{32}\*[a-z0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office 2013",
                    hashcat: Some(Hashcat::Mode(9600)),
                    john: Some("office"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$fde\$[0-9]{2}\$[a-f0-9]{32}\$[0-9]{2}\$[a-f0-9]{32}\$[a-f0-9]{3072}$",
            true,
            vec![
                HashInfo {
                    name: "Android FDE ≤ 4.3",
                    hashcat: Some(Hashcat::Mode(8800)),
                    john: Some("fde"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$krb5tgs\$23\$\*[^*]*\*\$[a-f0-9]{32}\$[a-f0-9]{64,40960}",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 TGS-REP etype 23",
                    hashcat: Some(Hashcat::Mode(13100)),
                    john: Some("krb5tgs"),
                    extended: false,
                    description: Some("Used in Windows Active Directory."),
                },
            ],
        ),
        p(
            r"^\$oldoffice\$[01]\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office ≤ 2003 (MD5+RC4)",
                    hashcat: Some(Hashcat::Mode(9700)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Microsoft Office ≤ 2003 (MD5+RC4) collider-mode #1",
                    hashcat: Some(Hashcat::Mode(9710)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$oldoffice\$[34]\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Office ≤ 2003 (SHA1+RC4)",
                    hashcat: Some(Hashcat::Mode(9800)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Microsoft Office ≤ 2003 (SHA1+RC4) collider-mode #1",
                    hashcat: Some(Hashcat::Mode(9810)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$oldoffice\$[34]\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{40}:[a-f0-9]{10}",
            true,
            vec![
                HashInfo {
                    name: "MS Office ⇐ 2003 $3, SHA1 + RC4, collider #2",
                    hashcat: Some(Hashcat::Mode(9820)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$radmin2\$)?[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "RAdmin v2.x",
                    hashcat: Some(Hashcat::Mode(9900)),
                    john: Some("radmin"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{x-issha,\s[0-9]{4}\}[a-z0-9\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN H (PWDSALTEDHASH) iSSHA-1",
                    hashcat: Some(Hashcat::Mode(10300)),
                    john: Some("saph"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cram_md5\$[a-z0-9\/+=-]+\$[a-z0-9\/+=-]{52}$",
            true,
            vec![
                HashInfo {
                    name: "CRAM-MD5",
                    hashcat: Some(Hashcat::Mode(10200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{16}:2:4:[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SipHash",
                    hashcat: Some(Hashcat::Mode(10100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{4,}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco Type 7",
                    hashcat: None,
                    john: None,
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\/.]{13,}$",
            true,
            vec![
                HashInfo {
                    name: "BigCrypt",
                    hashcat: None,
                    john: Some("bcrypt"),
                    extended: true,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$cisco4\$)?[a-z0-9\/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco Type 4",
                    hashcat: None,
                    john: Some("cisco4"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^bcrypt_sha256\$\$(2[axy]|2)\$[0-9]+\$[a-z0-9\/.]{53}$",
            true,
            vec![
                HashInfo {
                    name: "Django(bcrypt-SHA256)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$postgres\$.[^\*]+[*:][a-f0-9]{1,32}[*:][a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "PostgreSQL Challenge-Response Authentication (MD5)",
                    hashcat: Some(Hashcat::Mode(11100)),
                    john: Some("postgres"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$siemens-s7\$[0-9]{1}\$[a-f0-9]{40}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Siemens-S7",
                    hashcat: None,
                    john: Some("siemens-s7"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$pst\$)?[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Outlook PST",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha256[:$][0-9]+[:$][a-z0-9\/+=]+[:$][a-z0-9\/+]{32,128}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-SHA256(PHP)",
                    hashcat: Some(Hashcat::Mode(10900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$dahua\$)?[a-z0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Dahua",
                    hashcat: None,
                    john: Some("dahua"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mysqlna\$[a-f0-9]{40}[:*][a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "MySQL Challenge-Response Authentication (SHA1)",
                    hashcat: Some(Hashcat::Mode(11200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$pdf\$1\*[2|3]\*[0-9]{2}\*[-0-9]{1,6}\*[0-9]\*[0-9]{2}\*[a-f0-9]{32,32}\*[0-9]{2}\*[a-f0-9]{64}\*[0-9]{2}\*[a-f0-9]{64}",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.1 - 1.3 (Acrobat 2 - 4)",
                    hashcat: Some(Hashcat::Mode(10400)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "PDF 1.1 - 1.3 (Acrobat 2 - 4), collider #1",
                    hashcat: Some(Hashcat::Mode(10410)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$pdf\$1\*[2|3]\*[0-9]{2}\*[-0-9]{1,6}\*[0-9]\*[0-9]{2}\*[a-f0-9]{32}\*[0-9]{2}\*[a-f0-9]{64}\*[0-9]{2}\*[a-f0-9]{64}:[a-f0-9]{10}",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.1 - 1.3 (Acrobat 2 - 4), collider #2",
                    hashcat: Some(Hashcat::Mode(10420)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pdf\$[24]\*[34]\*128\*[0-9-]{1,5}\*1\*(16|32)\*[a-f0-9]{32,64}\*32\*[a-f0-9]{64}\*(8|16|32)\*[a-f0-9]{16,64}$",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.4 - 1.6 (Acrobat 5 - 8)",
                    hashcat: Some(Hashcat::Mode(10500)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$pdf\$5\*[5|6]\*[0-9]{3}\*[-0-9]{1,6}\*[0-9]\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.7 Level 3 (Acrobat 9)",
                    hashcat: Some(Hashcat::Mode(10600)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$pdf\$5\*[5|6]\*[0-9]{3}\*[-0-9]{1,6}\*[0-9]\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}\*[0-9]{1,4}\*[a-f0-9]{0,1024}",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.7 Level 8 (Acrobat 10 - 11)",
                    hashcat: Some(Hashcat::Mode(10700)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$23\$[^:]+:[a-f0-9]{32,32}\$[a-f0-9]{64,40960}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 AS-REP etype 23",
                    hashcat: Some(Hashcat::Mode(18200)),
                    john: Some("krb5pa-sha1"),
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$17\$[^$]{1,512}\$[^$]{1,512}\$[^$]{1,4}?\$?[a-f0-9]{1,32}\$[a-f0-9]{64,40960}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 TGS-REP etype 17 (AES128-CTS-HMAC-SHA1-96)",
                    hashcat: Some(Hashcat::Mode(19600)),
                    john: None,
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$18\$[^$]{1,512}\$[^$]{1,512}\$[^$]{1,4}?\$?[a-f0-9]{1,32}\$[a-f0-9]{64,40960}",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 TGS-REP etype 18 (AES256-CTS-HMAC-SHA1-96)",
                    hashcat: Some(Hashcat::Mode(19700)),
                    john: None,
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5pa\$17\$[^$]{1,512}\$[^$]{1,512}\$[a-f0-9]{104,112}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 17, Pre-Auth",
                    hashcat: Some(Hashcat::Mode(19800)),
                    john: None,
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5pa\$17\$[^$]{1,512}\$[^$]{1,512}\$[^$]{0,512}\$[a-f0-9]{104,112}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 17, Pre-Auth (with salt)",
                    hashcat: None,
                    john: Some("krb5pa-sha1"),
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5pa\$18\$[^$]{1,512}\$[^$]{1,512}\$[^$]{0,512}\$[a-f0-9]{104,112}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 18, Pre-Auth (with salt)",
                    hashcat: None,
                    john: Some("krb5pa-sha1"),
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"^\$krb5pa\$18\$[^$]{1,512}\$[^$]{1,512}\$[a-f0-9]{104,112}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 18, Pre-Auth",
                    hashcat: Some(Hashcat::Mode(19900)),
                    john: None,
                    extended: false,
                    description: Some("Used for Windows Active Directory"),
                },
            ],
        ),
        p(
            r"\$bitcoin\$[0-9]{2,4}\$[a-f0-9$]{250,350}",
            true,
            vec![
                HashInfo {
                    name: "Bitcoin / Litecoin",
                    hashcat: Some(Hashcat::Mode(11300)),
                    john: Some("bitcoin"),
                    extended: false,
                    description: Some("Use Bitcoin2John.py to extract the hash for cracking."),
                },
            ],
        ),
        p(
            r"\$ethereum\$[a-z0-9*]{150,250}",
            true,
            vec![
                HashInfo {
                    name: "Ethereum Wallet, PBKDF2-HMAC-SHA256",
                    hashcat: Some(Hashcat::Mode(15600)),
                    john: Some("ethereum-opencl"),
                    extended: false,
                    description: Some("Use ethereum2john.py to crack."),
                },
                HashInfo {
                    name: "Ethereum Pre-Sale Wallet, PBKDF2-HMAC-SHA256",
                    hashcat: Some(Hashcat::Mode(16300)),
                    john: Some("ethereum-presale-opencl"),
                    extended: false,
                    description: Some("Use ethereum2john.py to crack."),
                },
            ],
        ),
        p(
            r"\$monero\$(0)\*[a-f0-9]{32,3196}",
            true,
            vec![
                HashInfo {
                    name: "Monero",
                    hashcat: None,
                    john: Some("monero"),
                    extended: false,
                    description: Some("Use monero2john.py to crack."),
                },
            ],
        ),
        p(
            r"^\$electrum\$[1-3]\*[a-f0-9]{32,32}\*[a-f0-9]{32,32}$",
            true,
            vec![
                HashInfo {
                    name: "Electrum Wallet (Salt-Type 1-3)",
                    hashcat: Some(Hashcat::Mode(16600)),
                    john: Some("electrum"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$electrum\$4\*[a-f0-9]{1,66}\*[a-f0-9]{128,32768}\*[a-f0-9]{64,64}$",
            true,
            vec![
                HashInfo {
                    name: "Electrum Wallet (Salt-Type 4)",
                    hashcat: Some(Hashcat::Mode(21700)),
                    john: Some("electrum"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$electrum\$5\*[a-f0-9]{66,66}\*[a-f0-9]{2048,2048}\*[a-f0-9]{64,64}$",
            true,
            vec![
                HashInfo {
                    name: "Electrum Wallet (Salt-Type 5)",
                    hashcat: Some(Hashcat::Mode(21800)),
                    john: Some("electrum"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$ab\$[0-9]{1}\*[0-9]{1}\*[0-9]{1,6}\*[a-f0-9]{128}\*[a-f0-9]{128}\*[a-f0-9]{32}\*[a-f0-9]{192}",
            true,
            vec![
                HashInfo {
                    name: "Android Backup",
                    hashcat: Some(Hashcat::Mode(18900)),
                    john: Some("androidbackup"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$zip2\$\*[0-9]{1}\*[0-9]{1}\*[0-9]{1}\*[a-f0-9]{16,32}\*[a-f0-9]{1,6}\*[a-f0-9]{1,6}\*[a-f0-9]+\*[a-f0-9]{20}\*\$\/zip2\$",
            true,
            vec![
                HashInfo {
                    name: "WinZip",
                    hashcat: Some(Hashcat::Mode(13600)),
                    john: Some("zip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$itunes_backup\$\*[0-9]{1,2}\*[a-f0-9]{80}\*[0-9]{1,6}\*[a-f0-9]{40}\*[0-9]{0,10}\*[a-f0-9]{0,40}",
            true,
            vec![
                HashInfo {
                    name: "iTunes backup >= 10.0",
                    hashcat: Some(Hashcat::Mode(14800)),
                    john: Some("itunes-backup"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "iTunes backup < 10.0",
                    hashcat: Some(Hashcat::Mode(14700)),
                    john: Some("itunes-backup"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$telegram\$[a-f0-9*]{99}",
            true,
            vec![
                HashInfo {
                    name: "Telegram Mobile App Passcode (SHA256)",
                    hashcat: Some(Hashcat::Mode(22301)),
                    john: Some("Telegram"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\\$telegram\\$1\\*4000\\*[a-f0-9]{64}\\*[a-f0-9]{576}$",
            true,
            vec![
                HashInfo {
                    name: "Telegram Desktop 1.3.9",
                    hashcat: None,
                    john: Some("telegram"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\\$telegram\\$2\\*100000\\*[a-f0-9]{64}\\*[a-f0-9]{576}$",
            true,
            vec![
                HashInfo {
                    name: "Telegram Desktop >= 2.1.14-beta / 2.2.0",
                    hashcat: None,
                    john: Some("telegram"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$BLAKE2\$[a-f0-9]{128}",
            true,
            vec![
                HashInfo {
                    name: "BLAKE2b-512",
                    hashcat: Some(Hashcat::Mode(600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$oldoffice\$[a-f0-9*]{100}:[a-f0-9]{10}",
            true,
            vec![
                HashInfo {
                    name: "MS Office ⇐ 2003 $0/$1, MD5 + RC4, collider #2",
                    hashcat: Some(Hashcat::Mode(9720)),
                    john: Some("oldoffice"),
                    extended: false,
                    description: Some("Use office2john.py to grab the hash."),
                },
            ],
        ),
        p(
            r"\$office\$2016\$[0-9]\$[0-9]{6}\$[^$]{24}\$[^$]{88}",
            true,
            vec![
                HashInfo {
                    name: "MS Office 2016 - SheetProtection",
                    hashcat: Some(Hashcat::Mode(25300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$7z\$[0-9]\$[0-9]{1,2}\$[0-9]{1}\$[^$]{0,64}\$[0-9]{1,2}\$[a-f0-9]{32}\$[0-9]{1,10}\$[0-9]{1,6}\$[0-9]{1,6}\$[a-f0-9]{2,}",
            true,
            vec![
                HashInfo {
                    name: "7-zip",
                    hashcat: Some(Hashcat::Mode(11600)),
                    john: Some("7z"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$zip3\$\*[0-9]\*[0-9]\*256\*[0-9]\*[a-f0-9]{0,32}\*[a-f0-9]{288}\*[0-9]\*[0-9]\*[0-9]\*[^\s]{0,64}",
            true,
            vec![
                HashInfo {
                    name: "SecureZIP AES-256",
                    hashcat: Some(Hashcat::Mode(23003)),
                    john: Some("securezip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$zip3\$\*[0-9]\*[0-9]\*192\*[0-9]\*[a-f0-9]{0,32}\*[a-f0-9]{288}\*[0-9]\*[0-9]\*[0-9]\*[^\s]{0,64}",
            true,
            vec![
                HashInfo {
                    name: "SecureZIP AES-192",
                    hashcat: Some(Hashcat::Mode(23002)),
                    john: Some("securezip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$zip3\$\*[0-9]\*[0-9]\*128\*[0-9]\*[a-f0-9]{0,32}\*[a-f0-9]{288}\*[0-9]\*[0-9]\*[0-9]\*[^\s]{0,64}",
            true,
            vec![
                HashInfo {
                    name: "SecureZIP AES-128",
                    hashcat: Some(Hashcat::Mode(23001)),
                    john: Some("securezip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkzip2?\$(1)\*[0-9]{1}\*[0-9]{1}\*[0-9a-f]{1,3}\*[0-9a-f]{1,8}\*[0-9a-f]{1,4}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*(8)\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[a-f0-9]+\*\$\/pkzip2?\$$",
            true,
            vec![
                HashInfo {
                    name: "PKZIP (Compressed)",
                    hashcat: Some(Hashcat::Mode(17200)),
                    john: Some("pkzip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkzip2?\$(1)\*[0-9]{1}\*[0-9]{1}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}\*(0)\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[a-f0-9]+\*\$\/pkzip2?\$$",
            true,
            vec![
                HashInfo {
                    name: "PKZIP (Uncompressed)",
                    hashcat: Some(Hashcat::Mode(17210)),
                    john: Some("pkzip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkzip2?\$([2-8])\*[0-9]{1}(\*[0-9]{1}\*[0-9a-f]{1,3}\*([^0*][0-9a-f]{0,2})\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[0-9a-f]+)+\*(8)\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[a-f0-9]+\*\$\/pkzip2?\$$",
            true,
            vec![
                HashInfo {
                    name: "PKZIP (Compressed Multi-File)",
                    hashcat: Some(Hashcat::Mode(17220)),
                    john: Some("pkzip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkzip2?\$([2-8])\*[0-9]{1}(\*[0-9]{1}\*[0-9a-f]{1,8}\*([0-9a-f]{1,8})\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[0-9a-f]+)+\*([08])\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[a-f0-9]+\*\$\/pkzip2?\$$",
            true,
            vec![
                HashInfo {
                    name: "PKZIP (Mixed Multi-File)",
                    hashcat: Some(Hashcat::Mode(17225)),
                    john: Some("pkzip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkzip2?\$([2-8])\*[0-9]{1}(\*[0-9]{1}\*[0-9a-f]{1,3}\*[0-9a-f]{1,8}\*[0-9a-f]{1,8}(\*[0-9a-f]{1,8})?\*[0-9a-f]{1,8}\*[0-9a-f]+)+\*\$\/pkzip2?\$$",
            true,
            vec![
                HashInfo {
                    name: "PKZIP (Mixed Multi-File Checksum-Only)",
                    hashcat: Some(Hashcat::Mode(17230)),
                    john: Some("pkzip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$argon2i\$v=19\$m=[0-9]{1,6},t=[0-9]{1,2},p=[0-9]{1,2}\$[^$]+\$[^\s]{6,134}$",
            true,
            vec![
                HashInfo {
                    name: "Argon2i",
                    hashcat: None,
                    john: Some("argon2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$argon2id\$v=19\$m=[0-9]{1,6},t=[0-9]{1,2},p=[0-9]{1,2}\$[^$]+\$[^\s]{6,134}$",
            true,
            vec![
                HashInfo {
                    name: "Argon2id",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$argon2d\$v=19\$m=[0-9]{1,6},t=[0-9]{1,2},p=[0-9]{1,2}\$[^$]+\$[^\s]{6,134}$",
            true,
            vec![
                HashInfo {
                    name: "Argon2d",
                    hashcat: None,
                    john: Some("argon2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$bitlocker\$[0-9]\$[0-9]{2}\$[a-f0-9]{32}\$[a-f0-9]{7}\$[a-f0-9]{2}\$[a-f0-9]{24}\$[a-f0-9]{2}\$[a-f0-9]{120}",
            true,
            vec![
                HashInfo {
                    name: "BitLocker",
                    hashcat: Some(Hashcat::Mode(22100)),
                    john: Some("bitlocker"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"\$racf\$\*.{1,}\*[A-F0-9]{16}",
            true,
            vec![
                HashInfo {
                    name: "RACF",
                    hashcat: Some(Hashcat::Mode(8500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sshng\$4\$16\$[0-9]{32}\$1232\$[a-f0-9]{2464}$",
            true,
            vec![
                HashInfo {
                    name: "RSA/DSA/EC/OpenSSH Private Keys ($4$)",
                    hashcat: Some(Hashcat::Mode(22941)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$RAR3\$\*(1)\*[0-9a-f]{1,16}\*[0-9a-f]{1,8}\*[0-9a-f]{1,16}\*[0-9a-f]{1,16}\*[01]\*([0-9a-f]+|[^*]{1,64}\*[0-9a-f]{1,16})\*30$",
            true,
            vec![
                HashInfo {
                    name: "RAR3-p (Uncompressed)",
                    hashcat: Some(Hashcat::Mode(23700)),
                    john: Some("rar"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$RAR3\$\*(1)\*[0-9a-f]{1,16}\*[0-9a-f]{1,8}\*[0-9a-f]{1,16}\*[0-9a-f]{1,16}\*[01]\*([0-9a-f]+|[^*]{1,64}\*[0-9a-f]{1,16})\*(31|32|33|34|35)$",
            true,
            vec![
                HashInfo {
                    name: "RAR3-p (Compressed)",
                    hashcat: Some(Hashcat::Mode(23800)),
                    john: Some("rar"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$RAR3\$\*0\*[0-9a-f]{1,16}\*[0-9a-f]+$",
            true,
            vec![
                HashInfo {
                    name: "RAR3-hp",
                    hashcat: Some(Hashcat::Mode(12500)),
                    john: Some("rar"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rar5\$[0-9a-f]{1,2}\$[0-9a-f]{1,32}\$[0-9a-f]{1,2}\$[0-9a-f]{1,32}\$[0-9a-f]{1,2}\$[0-9a-f]{1,16}$",
            true,
            vec![
                HashInfo {
                    name: "RAR5",
                    hashcat: Some(Hashcat::Mode(13000)),
                    john: Some("rar5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*1\*\d+\*\d\*[0-9a-f]{32}\*[0-9a-f]{64}\*[0-9a-f]{32}\*[0-9a-f]{64}\*\d\*[^*]*(\*[0-9a-f]+)?$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 1 AES (without keyfile)",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: Some("KeePass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*1\*\d+\*\d\*[0-9a-f]{32}\*[0-9a-f]{64}\*[0-9a-f]{32}\*[0-9a-f]{64}\*\d\*[^*]*(\*[0-9a-f]+)?\*\d+\*\d+\*[0-9a-f]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 1 TwoFish (with keyfile)",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: Some("KeePass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*2\*\d+\*\d+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 AES (without keyfile)",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: Some("KeePass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*2\*\d+\*\d+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+\*[0-9a-f]+\*\d+\*\d+\*[0-9a-f]+$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 AES (with keyfile)",
                    hashcat: Some(Hashcat::Mode(13400)),
                    john: Some("KeePass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$odf\$\*1\*1\*100000\*32\*[a-f0-9]{64}\*16\*[a-f0-9]{32}\*16\*[a-f0-9]{32}\*0\*[a-f0-9]{2048}$",
            true,
            vec![
                HashInfo {
                    name: "Open Document Format (ODF) 1.2 (SHA-256, AES)",
                    hashcat: Some(Hashcat::Mode(18400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*\.[A-Za-z0-9-_]*$",
            true,
            vec![
                HashInfo {
                    name: "JWT (JSON Web Token)",
                    hashcat: Some(Hashcat::Mode(16500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"WPA\*0[12]\*([0-9a-fA-F]+)\*",
            true,
            vec![
                HashInfo {
                    name: "WPA-PBKDF2-PMKID+EAPOL",
                    hashcat: Some(Hashcat::Mode(22000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),        p(
            "^[a-f0-9]{32}:[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SolarWinds Serv-U",
                    hashcat: Some(Hashcat::Mode(24)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{50}$",
            true,
            vec![
                HashInfo {
                    name: "ArubaOS",
                    hashcat: Some(Hashcat::Mode(125)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{104}$",
            true,
            vec![
                HashInfo {
                    name: "Juniper IVE",
                    hashcat: Some(Hashcat::Mode(501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "sha512(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(1770)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "GOST R 34.11-2012 (Streebog) 512-bit, big-endian",
                    hashcat: Some(Hashcat::Mode(11800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BitShares v0.x - sha512(sha512_bin(pass))",
                    hashcat: Some(Hashcat::Mode(21000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Skein-512-512",
                    hashcat: Some(Hashcat::Mode(40099)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE-512",
                    hashcat: Some(Hashcat::Mode(40120)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BMW-512",
                    hashcat: Some(Hashcat::Mode(40124)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CubeHash-512",
                    hashcat: Some(Hashcat::Mode(40128)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ECHO-512",
                    hashcat: Some(Hashcat::Mode(40132)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Fugue-512",
                    hashcat: Some(Hashcat::Mode(40136)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Groestl-512",
                    hashcat: Some(Hashcat::Mode(40140)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Hamsi-512",
                    hashcat: Some(Hashcat::Mode(40144)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "JH-512",
                    hashcat: Some(Hashcat::Mode(40148)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Luffa-512",
                    hashcat: Some(Hashcat::Mode(40152)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Shabal-512",
                    hashcat: Some(Hashcat::Mode(40156)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SHAvite-3-512",
                    hashcat: Some(Hashcat::Mode(40160)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "SIMD-512",
                    hashcat: Some(Hashcat::Mode(40164)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "EDON-R-512",
                    hashcat: Some(Hashcat::Mode(40167)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MD6-512",
                    hashcat: Some(Hashcat::Mode(40170)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Whirlpool-0",
                    hashcat: Some(Hashcat::Mode(40174)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Whirlpool-T",
                    hashcat: Some(Hashcat::Mode(40175)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Iterated-SHA256",
                    hashcat: None,
                    john: Some("Iterated-SHA256"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool0",
                    hashcat: None,
                    john: Some("whirlpool0"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool1",
                    hashcat: None,
                    john: Some("whirlpool1"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha512($p)",
                    hashcat: None,
                    john: Some("dynamic_80"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha512(sha512_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_84"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool($p)",
                    hashcat: None,
                    john: Some("dynamic_100"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool(whirlpool($p))",
                    hashcat: None,
                    john: Some("dynamic_103"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool(whirlpool_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_104"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool(whirlpool($p).whirlpool($p))",
                    hashcat: None,
                    john: Some("dynamic_108"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512($p)",
                    hashcat: None,
                    john: Some("dynamic_360"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512(skein512($p))",
                    hashcat: None,
                    john: Some("dynamic_363"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512(skein512_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_364"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512(skein512($p).skein512($p))",
                    hashcat: None,
                    john: Some("dynamic_368"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512(sha3_512($p))",
                    hashcat: None,
                    john: Some("dynamic_403"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512(sha3_512_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_404"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512(sha3_512($p).sha3_512($p))",
                    hashcat: None,
                    john: Some("dynamic_408"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512($p)",
                    hashcat: None,
                    john: Some("dynamic_420"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512(keccak_512($p))",
                    hashcat: None,
                    john: Some("dynamic_423"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512(keccak_512_raw($p))",
                    hashcat: None,
                    john: Some("dynamic_424"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512(keccak_512($p).keccak_512($p))",
                    hashcat: None,
                    john: Some("dynamic_428"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Cisco-ISE Hashed Password (SHA256)",
                    hashcat: Some(Hashcat::Mode(40012)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^hashcat$",
            true,
            vec![
                HashInfo {
                    name: "STDOUT",
                    hashcat: Some(Hashcat::Mode(2000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Plaintext",
                    hashcat: Some(Hashcat::Mode(99999)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$openssl\-pbkdf2\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{64}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{96}\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSL enc (AES-CBC, PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(2310)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^N/A$",
            true,
            vec![
                HashInfo {
                    name: "Hash Recipe, see --hash-recipe",
                    hashcat: Some(Hashcat::Mode(4000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sha1(sha1($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(4510)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Huawei sha1(md5($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(4711)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($salt.sha1($pass))",
                    hashcat: Some(Hashcat::Mode(4520)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{12}$",
            true,
            vec![
                HashInfo {
                    name: "PunBB",
                    hashcat: Some(Hashcat::Mode(4522)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1($salt.$pass.$salt))",
                    hashcat: Some(Hashcat::Mode(5000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($salt.$pass.$salt)",
                    hashcat: Some(Hashcat::Mode(4900)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(md5($pass.$salt))",
                    hashcat: Some(Hashcat::Mode(21100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mysql\$A\$[0-9]{1,}\*[a-f0-9]{40}\*[a-f0-9]{86}$",
            true,
            vec![
                HashInfo {
                    name: "MySQL $A$ (sha256crypt)",
                    hashcat: Some(Hashcat::Mode(7401)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{336}$",
            true,
            vec![
                HashInfo {
                    name: "Password Safe v2",
                    hashcat: Some(Hashcat::Mode(9000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}:[a-f0-9]{25}$",
            true,
            vec![
                HashInfo {
                    name: "sha384($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(10810)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}:[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sha384($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(10820)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}:[a-f0-9]{15}$",
            true,
            vec![
                HashInfo {
                    name: "sha384(utf16le($pass).$salt)",
                    hashcat: Some(Hashcat::Mode(10830)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{96}:[a-f0-9]{9}$",
            true,
            vec![
                HashInfo {
                    name: "sha384($salt.utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(10840)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ecryptfs\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "eCryptfs",
                    hashcat: Some(Hashcat::Mode(12200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "ColdFusion 10+",
                    hashcat: Some(Hashcat::Mode(12600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Symfony Legacy SHA256",
                    hashcat: Some(Hashcat::Mode(35800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{160}$",
            true,
            vec![
                HashInfo {
                    name: "Android FDE (Samsung DEK)",
                    hashcat: Some(Hashcat::Mode(12900)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Oracle T: Type (Oracle 12+)",
                    hashcat: Some(Hashcat::Mode(40036)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$axcrypt\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "AxCrypt 1",
                    hashcat: Some(Hashcat::Mode(13200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$axcrypt_sha1\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "AxCrypt 1 in-memory SHA1",
                    hashcat: Some(Hashcat::Mode(13300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{262}$",
            true,
            vec![
                HashInfo {
                    name: "PeopleSoft PS_TOKEN",
                    hashcat: Some(Hashcat::Mode(13500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "Windows Phone 8+ PIN/password",
                    hashcat: Some(Hashcat::Mode(13800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{9}$",
            true,
            vec![
                HashInfo {
                    name: "OpenCart",
                    hashcat: Some(Hashcat::Mode(13900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{16}:[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "DES (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(14000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "3DES (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(14100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MurmurHash64A",
                    hashcat: Some(Hashcat::Mode(34200)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "3DES (2 key)",
                    hashcat: Some(Hashcat::Mode(14300)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "CRC64Jones",
                    hashcat: Some(Hashcat::Mode(28000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Jenkins lookup8",
                    hashcat: Some(Hashcat::Mode(44400)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "xxHash64",
                    hashcat: Some(Hashcat::Mode(39500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "sha1(CX)",
                    hashcat: Some(Hashcat::Mode(14400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cryptoapi\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Linux Kernel Crypto API (2.4)",
                    hashcat: Some(Hashcat::Mode(14500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{8}:[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Skip32 (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(14900)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "xxHash32",
                    hashcat: Some(Hashcat::Mode(39600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{128}:[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "FileZilla Server >= 0.9.55",
                    hashcat: Some(Hashcat::Mode(15000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$chacha20\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "ChaCha20",
                    hashcat: Some(Hashcat::Mode(15400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$jksprivk\$\*[a-f0-9]{40}\*[0-9]{1,}\*[a-f0-9]{2236}\*[0-9]{1,}\*[a-f0-9]{28}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "JKS Java Key Store Private Keys (SHA1)",
                    hashcat: Some(Hashcat::Mode(15500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$xchain\$\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{150}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "xchain-crypto Keystore (THORChain, THORSwap)",
                    hashcat: Some(Hashcat::Mode(15800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{10}$",
            true,
            vec![
                HashInfo {
                    name: "Tripcode",
                    hashcat: Some(Hashcat::Mode(16000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tripcode",
                    hashcat: None,
                    john: Some("tripcode"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$tacacs\-plus\$[0-9]{1,}\$[a-f0-9]{8}\$[a-f0-9]{12}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "TACACS+",
                    hashcat: Some(Hashcat::Mode(16100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tacacs-plus",
                    hashcat: None,
                    john: Some("tacacs-plus"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ASN\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "Apple Secure Notes",
                    hashcat: Some(Hashcat::Mode(16200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{CRAM\-MD5\}[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "CRAM-MD5 Dovecot",
                    hashcat: Some(Hashcat::Mode(16400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[0-9]{1,}:[0-9]{1,}:[0-9]{1,}:[0-9]{1,}:[0-9]{1,}:[a-f0-9]{10}$",
            true,
            vec![
                HashInfo {
                    name: "TOTP (HMAC-SHA1)",
                    hashcat: Some(Hashcat::Mode(18100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$fvde\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "Apple File System (APFS)",
                    hashcat: Some(Hashcat::Mode(18300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$odf\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{24}\*[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "Open Document Format (ODF) wholesome encryption (SHA-256, Argon2id, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(18410)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^@m@[a-f0-9]{32}@[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "QNX /etc/shadow (MD5)",
                    hashcat: Some(Hashcat::Mode(19000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "qnx",
                    hashcat: None,
                    john: Some("qnx"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^@s@[a-f0-9]{64}@[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "QNX /etc/shadow (SHA256)",
                    hashcat: Some(Hashcat::Mode(19100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^@S@[a-f0-9]{128}@[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "QNX /etc/shadow (SHA512)",
                    hashcat: Some(Hashcat::Mode(19200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[0-9]{1,}:[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($salt1.$pass.$salt2)",
                    hashcat: Some(Hashcat::Mode(19300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[0-9]{1,}:[a-f0-9]{19}$",
            true,
            vec![
                HashInfo {
                    name: "Ruby on Rails Restful-Authentication",
                    hashcat: Some(Hashcat::Mode(19500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$diskcryptor\$[0-9]{1,}\*[a-f0-9]{4096}$",
            true,
            vec![
                HashInfo {
                    name: "DiskCryptor SHA512 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(20011)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "DiskCryptor SHA512 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(20012)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "DiskCryptor SHA512 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(20013)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "diskcryptor",
                    hashcat: None,
                    john: Some("diskcryptor"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-f0-9]{19}$",
            true,
            vec![
                HashInfo {
                    name: "md5(sha1($salt).md5($pass))",
                    hashcat: Some(Hashcat::Mode(21200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$solarwinds\$[0-9]{1,}\$admin\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SolarWinds Orion",
                    hashcat: Some(Hashcat::Mode(21500)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "solarwinds",
                    hashcat: None,
                    john: Some("solarwinds"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$solarwinds\$[0-9]{1,}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SolarWinds Orion v2",
                    hashcat: Some(Hashcat::Mode(21501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sha256($salt.$pass.$salt)",
                    hashcat: Some(Hashcat::Mode(22300)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-BLAKE2S (key = $pass)",
                    hashcat: Some(Hashcat::Mode(40072)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$aescrypt\$[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "AES Crypt (SHA256)",
                    hashcat: Some(Hashcat::Mode(22400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$multibit\$[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "MultiBit Classic .key (MD5)",
                    hashcat: Some(Hashcat::Mode(22500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$multibit\$[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MultiBit HD (scrypt)",
                    hashcat: Some(Hashcat::Mode(22700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-server\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{28}\*[A-Za-z0-9+/=]{88}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden Server / Vaultwarden (PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(23410)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-server\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{28}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden Server (PBKDF2-HMAC-SHA512)",
                    hashcat: Some(Hashcat::Mode(23411)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-pin\$[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{28}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{108}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden PIN (PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(23420)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-pin\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{28}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{108}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden PIN (Argon2id)",
                    hashcat: Some(Hashcat::Mode(23421)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-pin\-envelope\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{16}\*[A-Za-z0-9+/=]{56}\*[A-Za-z0-9+/=]{92}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden PIN envelope (Argon2id)",
                    hashcat: Some(Hashcat::Mode(23422)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\-pin\-envelope\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{16}\*[A-Za-z0-9+/=]{56}\*[A-Za-z0-9+/=]{92}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden PIN envelope (PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(23423)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$axcrypt\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{128}\*[a-f0-9]{288}\*[0-9]{1,}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "AxCrypt 2 AES-256",
                    hashcat: Some(Hashcat::Mode(23600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkcs12\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[0-9]{1,}\$[a-f0-9]{200}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "PKCS#12 (.pfx, .p12) (SHA1 + HMAC-SHA1)",
                    hashcat: Some(Hashcat::Mode(24430)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pkcs12\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[0-9]{1,}\$[a-f0-9]{200}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "PKCS#12 (.pfx, .p12) (SHA256 + HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(24440)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[A-Za-z0-9+/=]{9}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SQLCipher",
                    hashcat: Some(Hashcat::Mode(24600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pdf\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*\-[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[0-9]{1,}\*[a-f0-9]{64}\*[0-9]{1,}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.1 - 1.6 (Acrobat 2 - 8) w/ RC4-40 - user and owner pass",
                    hashcat: Some(Hashcat::Mode(25410)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mozilla\$\*AES\*[a-f0-9]{96}\*[a-f0-9]{64}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Mozilla key4.db SHA384",
                    hashcat: Some(Hashcat::Mode(26150)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$metamask\-short\$[A-Za-z0-9+/=]{44}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MetaMask Wallet (short hash, plaintext check)",
                    hashcat: Some(Hashcat::Mode(26610)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MetaMask Wallet (short hash, 32 byte vault)",
                    hashcat: Some(Hashcat::Mode(37240)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$veracrypt\$[a-f0-9]{128}\$[a-f0-9]{896}$",
            true,
            vec![
                HashInfo {
                    name: "VeraCrypt Argon2id + XTS 512/1024/1536 bit",
                    hashcat: Some(Hashcat::Mode(29400)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29423)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1536 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29443)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29451)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt BLAKE2s-256 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29491)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt BLAKE2s-256 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29492)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt BLAKE2s-256 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29493)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29412)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1024 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29442)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29413)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29411)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 512 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29441)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29452)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1024 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29462)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29453)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1536 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29463)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 512 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29461)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29422)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29421)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29472)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1024 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29482)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29473)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1536 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29483)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29471)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 512 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29481)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29432)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29433)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29431)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^https:[A-Za-z0-9+/=]{9}\.[A-Za-z0-9+/=]{16}_[A-Za-z0-9+/=]{14}_luks_testfiles\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "LUKS v1 RIPEMD-160 + Blowfish",
                    hashcat: Some(Hashcat::Mode(29544)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass (KDBX v2/v3) - keyfile only",
                    hashcat: Some(Hashcat::Mode(29700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$tronlink\$[0-9]{1,}\*[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "TronLink Wallet (PBKDF2-HMAC-SHA512, AES-256-CTR)",
                    hashcat: Some(Hashcat::Mode(30800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$BLAKE2\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "BLAKE2s-256",
                    hashcat: Some(Hashcat::Mode(31000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$[0-9]{1,}\$user\$EXAMPLE\.COM\$[a-f0-9]{24}\$[a-f0-9]{484}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 17, AS-REP",
                    hashcat: Some(Hashcat::Mode(32100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$[0-9]{1,}\$user\$EXAMPLE\.COM\$[a-f0-9]{24}\$[a-f0-9]{516}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 18, AS-REP",
                    hashcat: Some(Hashcat::Mode(32200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dogechain\$[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{308}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Dogechain.info Wallet (AES-GCM)",
                    hashcat: Some(Hashcat::Mode(32501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/=]{22}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Argon2",
                    hashcat: Some(Hashcat::Mode(34000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Argon2id [Bridged: reference implementation + tunings]",
                    hashcat: Some(Hashcat::Mode(70000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$[0-9]{1,}\$\*user\$realm\$[A-Za-z0-9+/=]{8}\*\$[a-f0-9]{32}\$[a-f0-9]{374}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 23, TGS-REP (NT)",
                    hashcat: Some(Hashcat::Mode(35300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$[0-9]{1,}\$user@domain\.com:[a-f0-9]{32}\$[a-f0-9]{468}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 23, AS-REP (NT)",
                    hashcat: Some(Hashcat::Mode(35400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$hashids\$[0-9]{1,}\*\*[0-9]{1,},[0-9]{1,},[0-9]{1,}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Hashids (salt search)",
                    hashcat: Some(Hashcat::Mode(35900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ abandon\ about:[A-Za-z0-9+/=]{34}:m/49'/0'/0'[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "BIP39 Passphrase Recovery (ASCII, P2SH/P2PKH/P2WPKH)",
                    hashcat: Some(Hashcat::Mode(36000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^abstract\ lunar\ skin\ valve\ feed\ \?\ argue\ nut\ dinner\ hood\ carbon\ excuse:[A-Za-z0-9+/=]{34}:m/44'/0'/0'[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "BIP39 Seed Recovery (ASCII, P2SH/P2PKH/P2WPKH)",
                    hashcat: Some(Hashcat::Mode(36001)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$kwallet\$[0-9]{1,}\$[a-f0-9]{128}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{112}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "KDE KWallet 4.13+ (PBKDF2-HMAC-SHA512, Blowfish)",
                    hashcat: Some(Hashcat::Mode(36400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$kwallet\$[0-9]{1,}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "KDE KWallet < 4.13 (SHA-1, Blowfish)",
                    hashcat: Some(Hashcat::Mode(36410)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keyring\$[a-f0-9]{16}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{768}$",
            true,
            vec![
                HashInfo {
                    name: "GNOME Keyring (SHA-256 iterated, AES-128-CBC)",
                    hashcat: Some(Hashcat::Mode(36420)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^sha512utf16le:[0-9]{1,}:NzY2:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-SHA512(utf16le($pass))",
                    hashcat: Some(Hashcat::Mode(36600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x[a-f0-9]{140}$",
            true,
            vec![
                HashInfo {
                    name: "MSSQL (2025)",
                    hashcat: Some(Hashcat::Mode(36601)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cardano\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{68}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Cardano Daedalus Wallet (Byron era, spending password)",
                    hashcat: Some(Hashcat::Mode(36700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$iclass\$[a-f0-9]{16}\$[a-f0-9]{24}\$[a-f0-9]{8}\$[a-f0-9]{24}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "iClass Standard (DES + hash0 + iClass Cipher, dual-MAC)",
                    hashcat: Some(Hashcat::Mode(36900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$iclass_leg\$[0-9]{1,}\$[a-f0-9]{24}\$[a-f0-9]{8}\$[a-f0-9]{24}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "iClass Legacy (partial div_key + iClass Cipher, dual-MAC)",
                    hashcat: Some(Hashcat::Mode(36901)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mfulc\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{16}\$[a-f0-9]{16}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MIFARE Ultralight C 3DES Key Recovery",
                    hashcat: Some(Hashcat::Mode(37000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$copay\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Copay Wallet Backup (sjcl, AES-CCM)",
                    hashcat: Some(Hashcat::Mode(37230)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitgo\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "BitGo Wallet Key (sjcl, AES-CCM)",
                    hashcat: Some(Hashcat::Mode(37231)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$blockio\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*\-\*\-\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Block.io Wallet Key (Secret PIN)",
                    hashcat: Some(Hashcat::Mode(37232)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^HASHCAT\*[a-f0-9]{18}$",
            true,
            vec![
                HashInfo {
                    name: "RACF DES Passphrase",
                    hashcat: Some(Hashcat::Mode(37400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$racf\-kdfaes\$\*HASHCAT\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "RACF KDFAES Passphrase",
                    hashcat: Some(Hashcat::Mode(37500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sasl\$DIGEST\-MD5\$[A-Za-z0-9+/=]{9}\$admin\$[A-Za-z0-9+/=]{14}\$[A-Za-z0-9+/=]{32}\$[0-9]{1,}\$auth\$[A-Za-z0-9+/=]{9}\.workgroup\.local\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SASL DIGEST-MD5",
                    hashcat: Some(Hashcat::Mode(37600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$apop\$<[0-9]{1,}\.[0-9]{1,}@DESKTOP\-[A-Za-z0-9+/=]{9}>\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "POP3 APOP",
                    hashcat: Some(Hashcat::Mode(37601)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^ETERNL:[a-f0-9]{450}$",
            true,
            vec![
                HashInfo {
                    name: "Cardano Eternl Wallet (PBKDF2-HMAC-SHA512, ChaCha20)",
                    hashcat: Some(Hashcat::Mode(37700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ppk\$[0-9]{1,}\*[a-f0-9]{14}\*[a-f0-9]{20}\*[a-f0-9]{24}\*[0-9]{1,}\*[a-f0-9]{558}\*[0-9]{1,}\*[a-f0-9]{1344}\*[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "PuTTY Private Key (PPK) v2, AES-256-CBC",
                    hashcat: Some(Hashcat::Mode(37800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ppk\$[0-9]{1,}\*[a-f0-9]{14}\*[a-f0-9]{20}\*[a-f0-9]{24}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[0-9]{1,}\*[a-f0-9]{558}\*[0-9]{1,}\*[a-f0-9]{1344}\*[a-f0-9]{64}\*[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PuTTY Private Key (PPK) v3, Argon2 + AES-256-CBC",
                    hashcat: Some(Hashcat::Mode(37801)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[A-Za-z0-9+/=]{9}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{64}\$[0-9]{1,}\$[a-f0-9]{512}$",
            true,
            vec![
                HashInfo {
                    name: "BestCrypt Container (.jbc), SHA-256 + AES-CBC",
                    hashcat: Some(Hashcat::Mode(37900)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BestCrypt Container (.jbc), SHA-256 + AES-XTS",
                    hashcat: Some(Hashcat::Mode(37901)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[A-Za-z0-9+/=]{9}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{128}\$[0-9]{1,}\$[a-f0-9]{512}$",
            true,
            vec![
                HashInfo {
                    name: "BestCrypt Container (.jbc), SHA-512",
                    hashcat: Some(Hashcat::Mode(37902)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BestCrypt Container (.jbc), Whirlpool-512",
                    hashcat: Some(Hashcat::Mode(37903)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mikrotik\$hashcat\$[a-f0-9]{32}\$[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "Mikrotik RouterOS EC-SRP5 (Curve25519)",
                    hashcat: Some(Hashcat::Mode(38000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dmg\$[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{40}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{128}\*[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Apple DMG (encrcdsa v2, PBKDF2-HMAC-SHA1 + AES-192 key)",
                    hashcat: Some(Hashcat::Mode(38300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dmg\$[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{40}\*[0-9]{1,}\*[a-f0-9]{64}\*[0-9]{1,}\*[a-f0-9]{96}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[0-9]{1,}\*[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Apple DMG (encrcdsa v2, PBKDF2-HMAC-SHA1 + 3DES key)",
                    hashcat: Some(Hashcat::Mode(38301)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dmg\$[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{40}\*[0-9]{1,}\*[a-f0-9]{80}\*[0-9]{1,}\*[a-f0-9]{96}\*[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Apple DMG (cdsaencr v1, PBKDF2-HMAC-SHA1 + 3DES key wrap)",
                    hashcat: Some(Hashcat::Mode(38302)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5db\$[0-9]{1,}\$test\$TEST\.LOCAL\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 1/2/3, DB",
                    hashcat: Some(Hashcat::Mode(38400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$[0-9]{1,}\$\*user\$realm\$[A-Za-z0-9+/=]{8}\*\$[a-f0-9]{32}\$[a-f0-9]{384}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 3, TGS-REP",
                    hashcat: Some(Hashcat::Mode(38500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$[0-9]{1,}\$user\$realm\$[a-f0-9]{32}\$[a-f0-9]{480}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 3, AS-REP",
                    hashcat: Some(Hashcat::Mode(38600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$geli\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{128}\$[a-f0-9]{768}$",
            true,
            vec![
                HashInfo {
                    name: "FreeBSD GELI",
                    hashcat: Some(Hashcat::Mode(38700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "geli",
                    hashcat: None,
                    john: Some("geli"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$openbsd\-softraid\$[0-9]{1,}\$[a-f0-9]{256}\$[a-f0-9]{4096}\$[a-f0-9]{40}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "OpenBSD softraid FDE (PBKDF2-HMAC-SHA1)",
                    hashcat: Some(Hashcat::Mode(38800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "OpenBSD softraid FDE (bcrypt-pbkdf)",
                    hashcat: Some(Hashcat::Mode(38810)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$fscrypt\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Google fscrypt (Argon2id)",
                    hashcat: Some(Hashcat::Mode(38900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$[0-9]{1,}\$user\$realm\$[a-f0-9]{32}\$[a-f0-9]{352}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 1, TGS-REP",
                    hashcat: Some(Hashcat::Mode(39100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$[0-9]{1,}\$user\$realm\$[a-f0-9]{32}\$[a-f0-9]{448}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 1, AS-REP",
                    hashcat: Some(Hashcat::Mode(39200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5pa\$[0-9]{1,}\$user\$realm\$[a-f0-9]{32}\$[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 1, AS-REQ Pre-Auth",
                    hashcat: Some(Hashcat::Mode(39300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5pa\$[0-9]{1,}\$user\$realm\$[a-f0-9]{32}\$[a-f0-9]{72}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5, etype 23, AS-REQ Pre-Auth (NT)",
                    hashcat: Some(Hashcat::Mode(39400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{145}$",
            true,
            vec![
                HashInfo {
                    name: "XCA database password",
                    hashcat: Some(Hashcat::Mode(40000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$netmd5\$[a-f0-9]{88}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "OSPFv2/RIPv2 MD5 authentication",
                    hashcat: Some(Hashcat::Mode(40001)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{8}\-13e0\-3b0a\-81e2\-[a-f0-9]{12}:[a-f0-9]{8}\-9dad\-11d1\-80b4\-[a-f0-9]{12}$",
            true,
            vec![
                HashInfo {
                    name: "UUID v3 (RFC 4122 name-based, MD5)",
                    hashcat: Some(Hashcat::Mode(40004)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{8}\-793e\-[0-9]{1,}\-a328\-[a-f0-9]{12}:[a-f0-9]{8}\-9dad\-11d1\-80b4\-[a-f0-9]{12}$",
            true,
            vec![
                HashInfo {
                    name: "UUID v5 (RFC 4122 name-based, SHA-1)",
                    hashcat: Some(Hashcat::Mode(40005)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mysqlsha2\$[a-f0-9]{40}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "MySQL caching_sha2_password challenge-response (fast auth)",
                    hashcat: Some(Hashcat::Mode(40006)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^uncrypt>[a-f0-9]{40}:[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MODX Evolution (uncrypt)",
                    hashcat: Some(Hashcat::Mode(40007)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$o5logon\$[a-f0-9]{96}\*[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "Oracle o5logon (AUTH_SESSKEY padding check)",
                    hashcat: Some(Hashcat::Mode(40008)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "o5logon",
                    hashcat: None,
                    john: Some("o5logon"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{720}$",
            true,
            vec![
                HashInfo {
                    name: "Password Safe v3",
                    hashcat: Some(Hashcat::Mode(40011)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{14}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-RIPEMD160 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(40013)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]{17}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-RIPEMD160 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(40014)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-Streebog-256 (key = $pass), big-endian",
                    hashcat: Some(Hashcat::Mode(40027)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-Streebog-256 (key = $salt), big-endian",
                    hashcat: Some(Hashcat::Mode(40028)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{128}:[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-Streebog-512 (key = $pass), big-endian",
                    hashcat: Some(Hashcat::Mode(40029)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "HMAC-Streebog-512 (key = $salt), big-endian",
                    hashcat: Some(Hashcat::Mode(40030)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^otm_sha256:[0-9]{1,}:[0-9]{1,}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Oracle Transportation Management (SHA256)",
                    hashcat: Some(Hashcat::Mode(40045)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-f0-9]{14}$",
            true,
            vec![
                HashInfo {
                    name: "md5($salt.sha1($salt.$pass))",
                    hashcat: Some(Hashcat::Mode(40048)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^PBKDF1:sha1:[0-9]{1,}:[A-Za-z0-9+/=]{20}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF1-SHA1",
                    hashcat: Some(Hashcat::Mode(40070)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{80}:[a-f0-9]{23}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-RIPEMD320 (key = $pass)",
                    hashcat: Some(Hashcat::Mode(40073)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{80}:[a-f0-9]{19}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-RIPEMD320 (key = $salt)",
                    hashcat: Some(Hashcat::Mode(40074)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$H\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "phpass(md5($pass))",
                    hashcat: Some(Hashcat::Mode(40079)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[A-Za-z0-9+/=]{20}_[A-Za-z0-9+/=]{9}\-[A-Za-z0-9+/=]{8}\-[A-Za-z0-9+/=]{18}\-[A-Za-z0-9+/=]{47}\-\-[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Fernet (key = SHA256($pass))",
                    hashcat: Some(Hashcat::Mode(40083)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sccm\$aes128\$[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft ConfigMgr (SCCM) Media Variables (AES-128)",
                    hashcat: Some(Hashcat::Mode(40177)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sccm\$aes256\$[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft ConfigMgr (SCCM) Media Variables (AES-256)",
                    hashcat: Some(Hashcat::Mode(40178)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$shiro1\$SHA\-[0-9]{1,}\$[0-9]{1,}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Apache Shiro 1 SHA-256",
                    hashcat: Some(Hashcat::Mode(40179)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$androidfde\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[a-f0-9]{3072}$",
            true,
            vec![
                HashInfo {
                    name: "Android FDE >= 4.4 (scrypt)",
                    hashcat: Some(Hashcat::Mode(44000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$androidfde\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{64}\$[a-f0-9]{512}\$[a-f0-9]{512}$",
            true,
            vec![
                HashInfo {
                    name: "Android FDE >= 5.0 (scrypt, keymaster RSA)",
                    hashcat: Some(Hashcat::Mode(44100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sollet\$[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{48}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Sollet Wallet (PBKDF2-SHA256, XSalsa20)",
                    hashcat: Some(Hashcat::Mode(44200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{58}$",
            true,
            vec![
                HashInfo {
                    name: "Bitcoin BIP38 Private Key (no EC multiply)",
                    hashcat: Some(Hashcat::Mode(44300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$tezos\$[0-9]{1,}\*[0-9]{1,}\*legal\ winner\ thank\ year\ wave\ sausage\ worth\ useful\ legal\ winner\ thank\ year\ wave\ sausage\ worth\ useful\ legal\ winner\ thank\*hashcat\.research@example\.com\*[A-Za-z0-9+/=]{36}\*[a-f0-9]{44}$",
            true,
            vec![
                HashInfo {
                    name: "Tezos Presale Wallet (PBKDF2-SHA512, ed25519)",
                    hashcat: Some(Hashcat::Mode(44500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$monero\$[0-9]{1,}\*[a-f0-9]{578}$",
            true,
            vec![
                HashInfo {
                    name: "Monero Wallet",
                    hashcat: Some(Hashcat::Mode(45500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$subwallet\$[0-9]{1,},[0-9]{1,},[0-9]{1,}\$[A-Za-z0-9+/=]{44}\$[A-Za-z0-9+/=]{32}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SubWallet / polkadot-js keyring (scrypt + XSalsa20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(45600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$jaxx\$[A-Za-z0-9+/=]{16}\$[A-Za-z0-9+/=]{16}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Jaxx Liberty Wallet (PBKDF2-SHA256 5000, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(45700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$brave\$\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{24}\*[a-f0-9]{182}$",
            true,
            vec![
                HashInfo {
                    name: "Brave Wallet (PBKDF2-HMAC-SHA256, AES-256-GCM-SIV)",
                    hashcat: Some(Hashcat::Mode(45800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sparrow\$[0-9]{1,}\$[a-f0-9]{32}\$[a-f0-9]{16}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Sparrow Wallet (SPRW1, Argon2id 256MiB + XTS-AES-128)",
                    hashcat: Some(Hashcat::Mode(45900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$phantom\$s\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{32}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Phantom Wallet (scrypt + XSalsa20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(46000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$phantom\$p\*[0-9]{1,}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{32}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Phantom Wallet (PBKDF2-HMAC-SHA256 + XSalsa20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(46001)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sbv1\$[a-f0-9]{192}$",
            true,
            vec![
                HashInfo {
                    name: "Lace Wallet (SBV1, Argon2id + ChaCha20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(46002)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$emip3\$[0-9]{1,}\$[a-f0-9]{184}$",
            true,
            vec![
                HashInfo {
                    name: "Cardano EMIP-003 Wallet (PBKDF2-HMAC-SHA512, ChaCha20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(46003)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$osdp\$[a-f0-9]{16}\*[0-9]{1,}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "OSDP Secure Channel (SCBK)",
                    hashcat: Some(Hashcat::Mode(47000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$osdp\-mk\$[a-f0-9]{16}\*[a-f0-9]{16}\*[0-9]{1,}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "OSDP Secure Channel (MK)",
                    hashcat: Some(Hashcat::Mode(47001)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sqlanywhere17\$\*[A-Za-z0-9+/=]{9}\*[a-f0-9]{74}$",
            true,
            vec![
                HashInfo {
                    name: "SAP SQL Anywhere 17",
                    hashcat: Some(Hashcat::Mode(47100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$wdsec\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "WD Security (JMS538S, INIC-1607E, OXUF943SE bridge)",
                    hashcat: Some(Hashcat::Mode(47200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$restic\$scrypt\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{128}\*[a-f0-9]{320}$",
            true,
            vec![
                HashInfo {
                    name: "restic Repository (scrypt, Poly1305-AES)",
                    hashcat: Some(Hashcat::Mode(47300)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "restic",
                    hashcat: None,
                    john: Some("restic"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$borg\$\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]{444}$",
            true,
            vec![
                HashInfo {
                    name: "BorgBackup 1.x (PBKDF2-HMAC-SHA256, AES-256-CTR, HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(47400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rclone\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "rclone Configuration (SHA-256, XSalsa20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(47500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cryptomator\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{80}\*[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "Cryptomator Vault (scrypt, AES Key Wrap)",
                    hashcat: Some(Hashcat::Mode(47600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mremoteng\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "mRemoteNG Connections File (PBKDF2-HMAC-SHA1, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(47700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$age\$\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "age Encrypted File, passphrase (scrypt, ChaCha20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(47800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$aegis\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{24}\*[a-f0-9]{64}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Aegis Authenticator Vault (scrypt, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(47900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$2fas\$\*[0-9]{1,}\*[a-f0-9]{512}\*[a-f0-9]{24}\*[a-f0-9]{512}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "2FAS Authenticator Backup (PBKDF2-HMAC-SHA256, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(48000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$kopia\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{24}\*[a-f0-9]{404}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Kopia Repository (scrypt, HKDF-SHA256, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(48100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$matrix\-ssss\$\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{32}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Matrix Secret Storage Passphrase (PBKDF2-HMAC-SHA512, AES-256-CTR, HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(48200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$filezilla\$\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "FileZilla Client Master Password (PBKDF2-HMAC-SHA256, X25519)",
                    hashcat: Some(Hashcat::Mode(48300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$winscp\$\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "WinSCP Master Password (PBKDF2-HMAC-SHA1, AES-256-CTR, HMAC-SHA1)",
                    hashcat: Some(Hashcat::Mode(48400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$andotp\$\*[0-9]{1,}\*[a-f0-9]{24}\*[a-f0-9]{24}\*[a-f0-9]{468}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "andOTP Backup (PBKDF2-HMAC-SHA1, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(48500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$megolm\$\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{1152}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Matrix Megolm Key Export (PBKDF2-HMAC-SHA512, AES-256-CTR, HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(48600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$joplin\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{24}\*[a-f0-9]{512}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Joplin E2EE Master Key (PBKDF2-HMAC-SHA512, AES-256-GCM)",
                    hashcat: Some(Hashcat::Mode(48700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$innosetup\$\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{48}\*[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Inno Setup 6.4+ (PBKDF2-HMAC-SHA256, XChaCha20)",
                    hashcat: Some(Hashcat::Mode(48800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$evernote\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Evernote Encrypted Note Text (PBKDF2-HMAC-SHA256, AES-128-CBC, HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(48900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$threema\$\*[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{84}$",
            true,
            vec![
                HashInfo {
                    name: "Threema ID Backup (PBKDF2-HMAC-SHA256, XSalsa20)",
                    hashcat: Some(Hashcat::Mode(49000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$standardnotes\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{48}\*[A-Za-z0-9+/=]{328}\*[a-f0-9]{128}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Standard Notes 004 Root Key (Argon2id, XChaCha20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(49100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$threemasafe\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{8}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Threema Safe (scrypt)",
                    hashcat: Some(Hashcat::Mode(49200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$wire\$\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{48}\*[a-f0-9]{326}$",
            true,
            vec![
                HashInfo {
                    name: "Wire Backup (Argon2id, XChaCha20-Poly1305)",
                    hashcat: Some(Hashcat::Mode(49300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$signalbackup\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{64}\*[a-f0-9]{18}\*[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "Signal Android Backup (SHA512, HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(49400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^SCRYPT:[0-9]{1,}:[0-9]{1,}:[0-9]{1,}:[A-Za-z0-9+/=]{12}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "scrypt [Bridged: Scrypt-Jane SMix]",
                    hashcat: Some(Hashcat::Mode(70100)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "scrypt [Bridged: Scrypt-Yescrypt]",
                    hashcat: Some(Hashcat::Mode(70200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "Generic Hash [Bridged: Python]",
                    hashcat: Some(Hashcat::Mode(73000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Generic Hash [Bridged: Rust]",
                    hashcat: Some(Hashcat::Mode(74000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$2a\$[0-9]{1,}\$[A-Za-z0-9+/=]{14}\.[A-Za-z0-9+/=]{22}\.[A-Za-z0-9+/=]{12}\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "bcrypt $2*$, Blowfish (Unix) [Bridged: FPGA]",
                    hashcat: Some(Hashcat::Mode(75000)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "bcrypt $2*$, Blowfish (Unix) [Bridged: FPGA fleet sim]",
                    hashcat: Some(Hashcat::Mode(79000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$K4\$[a-f0-9]{16},[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "AFS",
                    hashcat: None,
                    john: Some("AFS"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$adxcrypt\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "adxcrypt",
                    hashcat: None,
                    john: Some("adxcrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$agilekeychain\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[0-9]{1,}\*[a-f0-9]{2080}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[0-9]{1,}\*[a-f0-9]{2080}$",
            true,
            vec![
                HashInfo {
                    name: "agilekeychain",
                    hashcat: None,
                    john: Some("agilekeychain"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$andotp\$[0-9]{1,}\*[a-f0-9]{24}\*2fa0\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "andOTP",
                    hashcat: None,
                    john: Some("andOTP"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{156}$",
            true,
            vec![
                HashInfo {
                    name: "armory",
                    hashcat: None,
                    john: Some("armory"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$as400des\$AAAAAAA\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "as400-des",
                    hashcat: None,
                    john: Some("as400-des"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$as400ssha1\$[a-f0-9]{40}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "as400-ssha1",
                    hashcat: None,
                    john: Some("as400-ssha1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bcve\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{48}\$[a-f0-9]{192}$",
            true,
            vec![
                HashInfo {
                    name: "BestCryptVE4",
                    hashcat: None,
                    john: Some("BestCryptVE4"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[A-Za-z0-9+/=]{9}\$[0-9]{1,}\*[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "bitshares",
                    hashcat: None,
                    john: Some("bitshares"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bks\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{40}\$[a-f0-9]{2350}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "BKS",
                    hashcat: None,
                    john: Some("BKS"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bbes10\$[a-f0-9]{128}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Blackberry-ES10",
                    hashcat: None,
                    john: Some("Blackberry-ES10"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^SOLAR:\$WoWSRP\$[a-f0-9]{64}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "WoWSRP",
                    hashcat: None,
                    john: Some("WoWSRP"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$blockchain\$v2\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{1088}$",
            true,
            vec![
                HashInfo {
                    name: "Blockchain",
                    hashcat: None,
                    john: Some("Blockchain"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cardano\$[0-9]{1,}\$[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "cardano",
                    hashcat: None,
                    john: Some("cardano"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$clipperz\$[a-f0-9]{64}\$[a-f0-9]{64}\*hackme@mailinator\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Clipperz",
                    hashcat: None,
                    john: Some("Clipperz"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cloudkeychain\$[0-9]{1,}\$[a-f0-9]{32}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[0-9]{1,}\$[a-f0-9]{544}\$[0-9]{1,}\$[a-f0-9]{64}\$[0-9]{1,}\$[a-f0-9]{608}$",
            true,
            vec![
                HashInfo {
                    name: "cloudkeychain",
                    hashcat: None,
                    john: Some("cloudkeychain"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cq\$admin\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "cq",
                    hashcat: None,
                    john: Some("cq"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$cryptosafe\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "cryptoSafe",
                    hashcat: None,
                    john: Some("cryptoSafe"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^scrypt\$[A-Za-z0-9+/=]{12}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "django-scrypt",
                    hashcat: None,
                    john: Some("django-scrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$DIGEST\-MD5\$chris\$elwood\.innosoft\.com\$[A-Za-z0-9+/=]{14}\$[A-Za-z0-9+/=]{11}\.innosoft\.com\$[A-Za-z0-9+/=]{14}\$[0-9]{1,}\$auth\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "dmd5",
                    hashcat: None,
                    john: Some("dmd5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dmg\$[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{40}\*[0-9]{1,}\*[a-f0-9]{64}\*[0-9]{1,}\*[a-f0-9]{128}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16384}\*[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "dmg",
                    hashcat: None,
                    john: Some("dmg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\([A-Za-z0-9+/=]{49}\)$",
            true,
            vec![
                HashInfo {
                    name: "dominosec8",
                    hashcat: None,
                    john: Some("dominosec8"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[0-9]{1,}\$z\$[A-Za-z0-9+/=]{40}\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "dragonfly3-32",
                    hashcat: None,
                    john: Some("dragonfly3-32"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[0-9]{1,}\$z\$[A-Za-z0-9+/=]{40}\.Y\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "dragonfly3-64",
                    hashcat: None,
                    john: Some("dragonfly3-64"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[0-9]{1,}\$7E48ul\$[A-Za-z0-9+/=]{29}\.[A-Za-z0-9+/=]{8}\.[A-Za-z0-9+/=]{25}\.[A-Za-z0-9+/=]{15}\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "dragonfly4-32",
                    hashcat: None,
                    john: Some("dragonfly4-32"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[0-9]{1,}\$7E48ul\$9or6\.L/T\.[A-Za-z0-9+/=]{9}\.[A-Za-z0-9+/=]{27}\.wu3\.[A-Za-z0-9+/=]{29}\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "dragonfly4-64",
                    hashcat: None,
                    john: Some("dragonfly4-64"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ecryptfs\$[0-9]{1,}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "eCryptfs",
                    hashcat: None,
                    john: Some("eCryptfs"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$eigrp\$[0-9]{1,}\$[a-f0-9]{88}\$[0-9]{1,}\$x\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "eigrp",
                    hashcat: None,
                    john: Some("eigrp"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "ENCDataVault-MD5",
                    hashcat: None,
                    john: Some("ENCDataVault-MD5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv\-pbkdf2\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{16}\$[0-9]{1,}\$[a-f0-9]{64}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "ENCDataVault-PBKDF2",
                    hashcat: None,
                    john: Some("ENCDataVault-PBKDF2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$enpass\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{2048}$",
            true,
            vec![
                HashInfo {
                    name: "enpass",
                    hashcat: None,
                    john: Some("enpass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "FormSpring",
                    hashcat: None,
                    john: Some("FormSpring"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_91"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_92"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost(gost($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_95"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost($s.gost($p))",
                    hashcat: None,
                    john: Some("dynamic_96"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "gost(gost($s).gost($p))",
                    hashcat: None,
                    john: Some("dynamic_97"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_141"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_142"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256(ripemd256($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_145"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256($s.ripemd256($p))",
                    hashcat: None,
                    john: Some("dynamic_146"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd256(ripemd256($s).ripemd256($p))",
                    hashcat: None,
                    john: Some("dynamic_147"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gost12256hash\$password\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "streebog256crypt",
                    hashcat: None,
                    john: Some("streebog256crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gost94hash\$salt\$sG\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "gost94crypt",
                    hashcat: None,
                    john: Some("gost94crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$hsrp\$[a-f0-9]{100}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "hsrp",
                    hashcat: None,
                    john: Some("hsrp"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ike\$\*[0-9]{1,}\*[a-f0-9]{256}\*[a-f0-9]{256}\*[a-f0-9]{16}\*[a-f0-9]{16}\*[a-f0-9]{104}\*[a-f0-9]{16}\*[a-f0-9]{40}\*[a-f0-9]{40}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "IKE",
                    hashcat: None,
                    john: Some("IKE"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keplr\$[a-f0-9]{64}\*[a-f0-9]{154}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "keplr",
                    hashcat: None,
                    john: Some("keplr"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keyring\$[a-f0-9]{16}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "keyring",
                    hashcat: None,
                    john: Some("keyring"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keystore\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{4252}\$[a-f0-9]{40}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{2562}$",
            true,
            vec![
                HashInfo {
                    name: "keystore",
                    hashcat: None,
                    john: Some("keystore"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$known_hosts\$\|[0-9]{1,}\|[A-Za-z0-9+/=]{28}\|[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "known_hosts",
                    hashcat: None,
                    john: Some("known_hosts"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5tgs\$[0-9]{1,}\$user\$realm\$[a-f0-9]{24}\$[a-f0-9]{390}$",
            true,
            vec![
                HashInfo {
                    name: "krb5tgs-sha1",
                    hashcat: None,
                    john: Some("krb5tgs-sha1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$kwallet\$[0-9]{1,}\$[a-f0-9]{224}$",
            true,
            vec![
                HashInfo {
                    name: "kwallet",
                    hashcat: None,
                    john: Some("kwallet"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^salt\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "leet",
                    hashcat: None,
                    john: Some("leet"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mdc2\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "mdc2",
                    hashcat: None,
                    john: Some("mdc2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$money\$[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "money",
                    hashcat: None,
                    john: Some("money"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[A-Za-z0-9+/=]{8}\$[a-f0-9]{32}\$[a-f0-9]{48}\$[a-f0-9]{32}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MSCHAPv2",
                    hashcat: None,
                    john: Some("MSCHAPv2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^testuser1:::[a-f0-9]{32}:[a-f0-9]{48}:[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "mschapv2-naive",
                    hashcat: None,
                    john: Some("mschapv2-naive"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mysqlna\$[a-f0-9]{40}\*[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "mysqlna",
                    hashcat: None,
                    john: Some("mysqlna"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$net\-ah\$[0-9]{1,}\$[a-f0-9]{128}\$[a-f0-9]{24}$",
            true,
            vec![
                HashInfo {
                    name: "net-ah",
                    hashcat: None,
                    john: Some("net-ah"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^domain\\username:::[a-f0-9]{48}::[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "nethalflm",
                    hashcat: None,
                    john: Some("nethalflm"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^User:::[a-f0-9]{48}:ntlm\-hash:[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "netlm",
                    hashcat: None,
                    john: Some("netlm"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^FOODOM\\[A-Za-z0-9+/=]{13}:::[0-9]{1,}:[a-f0-9]{32}:[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "netlmv2",
                    hashcat: None,
                    john: Some("netlmv2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$NETNTLM\$[0-9]{1,}\$[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "netntlm",
                    hashcat: None,
                    john: Some("netntlm"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^User:::lm\-hash:[a-f0-9]{48}:[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "netntlm-naive",
                    hashcat: None,
                    john: Some("netntlm-naive"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$netsha1\$[a-f0-9]{64}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "net-sha1",
                    hashcat: None,
                    john: Some("net-sha1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$nk\$\*[a-f0-9]{40}\*\#[a-f0-9]{33}$",
            true,
            vec![
                HashInfo {
                    name: "nk",
                    hashcat: None,
                    john: Some("nk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ASN\$\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "notes",
                    hashcat: None,
                    john: Some("notes"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$NSEC3\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{40}\$example\.com\.$",
            true,
            vec![
                HashInfo {
                    name: "nsec3",
                    hashcat: None,
                    john: Some("nsec3"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$o10glogon\$jimf\$[a-f0-9]{64}\$[a-f0-9]{64}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "o10glogon",
                    hashcat: None,
                    john: Some("o10glogon"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$o3logon\$[A-Za-z0-9+/=]{9}\$[a-f0-9]{32}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "o3logon",
                    hashcat: None,
                    john: Some("o3logon"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$openbsd\-softraid\$[0-9]{1,}\$[a-f0-9]{256}\$[a-f0-9]{4096}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "OpenBSD-SoftRAID",
                    hashcat: None,
                    john: Some("OpenBSD-SoftRAID"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^O\$SYSTEM\#[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "oracle",
                    hashcat: None,
                    john: Some("oracle"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$oracle12c\$[a-f0-9]{160}$",
            true,
            vec![
                HashInfo {
                    name: "Oracle12C",
                    hashcat: None,
                    john: Some("Oracle12C"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$OSC\$[0-9]{1,}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "osc",
                    hashcat: None,
                    john: Some("osc"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ospf\$[0-9]{1,}\$[a-f0-9]{96}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "ospf",
                    hashcat: None,
                    john: Some("ospf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$oubliette\-blowfish\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Oubliette-Blowfish",
                    hashcat: None,
                    john: Some("Oubliette-Blowfish"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$oubliette\-idea\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Oubliette-IDEA",
                    hashcat: None,
                    john: Some("Oubliette-IDEA"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$padlock\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[a-f0-9]{32}\$[0-9]{1,}\$[a-f0-9]{32}\$[0-9]{1,}\$[a-f0-9]{20}$",
            true,
            vec![
                HashInfo {
                    name: "Padlock",
                    hashcat: None,
                    john: Some("Padlock"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$palshop\$[a-f0-9]{51}$",
            true,
            vec![
                HashInfo {
                    name: "Palshop",
                    hashcat: None,
                    john: Some("Palshop"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pgpdisk\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "pgpdisk",
                    hashcat: None,
                    john: Some("pgpdisk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pgpsda\$[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{16}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "pgpsda",
                    hashcat: None,
                    john: Some("pgpsda"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pgpwde\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{32}\*[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "pgpwde",
                    hashcat: None,
                    john: Some("pgpwde"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$PHPS\$[0-9]{1,}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "PHPS2",
                    hashcat: None,
                    john: Some("PHPS2"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pst\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "PST",
                    hashcat: None,
                    john: Some("PST"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$putty\$[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[0-9]{1,}\*[a-f0-9]{40}\*[0-9]{1,}\*[a-f0-9]{864}\*[0-9]{1,}\*[a-f0-9]{64}\*ssh\-dss\*aes256\-cbc\*dsa\-key\-[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "PuTTY",
                    hashcat: None,
                    john: Some("PuTTY"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pwsafe\$\*[0-9]{1,}\*[a-f0-9]{64}\*[0-9]{1,}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "pwsafe",
                    hashcat: None,
                    john: Some("pwsafe"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$racf\$\*USER1\*[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "RACF-KDFAES",
                    hashcat: None,
                    john: Some("RACF-KDFAES"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$radius\$[0-9]{1,}\*[0-9]{1,}\*[A-Za-z0-9+/=]{9}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "radius",
                    hashcat: None,
                    john: Some("radius"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rakp\$[a-f0-9]{124}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "RAKP-MD5",
                    hashcat: None,
                    john: Some("RAKP-MD5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rakp\$[a-f0-9]{124}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "RAKP-SHA1",
                    hashcat: None,
                    john: Some("RAKP-SHA1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rakp\$[a-f0-9]{124}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "RAKP-SHA256",
                    hashcat: None,
                    john: Some("RAKP-SHA256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rsvp\$[0-9]{1,}\$[a-f0-9]{344}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "rsvp",
                    hashcat: None,
                    john: Some("rsvp"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rvary\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "RVARY",
                    hashcat: None,
                    john: Some("RVARY"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pse\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$\$[0-9]{1,}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "sappse",
                    hashcat: None,
                    john: Some("sappse"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$xmpp\-scram\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{72}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "SCRAM-PBKDF2-SHA1",
                    hashcat: None,
                    john: Some("SCRAM-PBKDF2-SHA1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$scram\$someadmin\$[0-9]{1,}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SCRAM-PBKDF2-SHA1-MongoDB",
                    hashcat: None,
                    john: Some("SCRAM-PBKDF2-SHA1-MongoDB"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$scram\-pbkdf2\-sha256\$[0-9]{1,}\$[A-Za-z0-9+/=]{40}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "SCRAM-PBKDF2-SHA256",
                    hashcat: None,
                    john: Some("SCRAM-PBKDF2-SHA256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sisha1\$[0-9]{1,}\$[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "Iterated-SHA1",
                    hashcat: None,
                    john: Some("Iterated-SHA1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$signal\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[a-f0-9]{32}\$[a-f0-9]{136}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Signal",
                    hashcat: None,
                    john: Some("Signal"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[0-9]{1,}\ luky451004\ \ [a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "skey",
                    hashcat: None,
                    john: Some("skey"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sl3\$[0-9]{1,}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "SL3",
                    hashcat: None,
                    john: Some("SL3"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sm3\$short\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sm3crypt",
                    hashcat: None,
                    john: Some("sm3crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{360}\$[a-f0-9]{26}\$[a-f0-9]{24}$",
            true,
            vec![
                HashInfo {
                    name: "SNMP",
                    hashcat: None,
                    john: Some("SNMP"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$[0-9]{1,}\$[0-9]{1,}\$NONE\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "sspr",
                    hashcat: None,
                    john: Some("sspr"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$stribog256\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Stribog-256",
                    hashcat: None,
                    john: Some("Stribog-256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$stribog512\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Stribog-512",
                    hashcat: None,
                    john: Some("Stribog-512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$strip\$\*[a-f0-9]{2048}$",
            true,
            vec![
                HashInfo {
                    name: "STRIP",
                    hashcat: None,
                    john: Some("STRIP"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^0x[a-f0-9]{60}$",
            true,
            vec![
                HashInfo {
                    name: "Sybase-PROP",
                    hashcat: None,
                    john: Some("Sybase-PROP"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$tcpmd5\$[a-f0-9]{64}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "tcp-md5",
                    hashcat: None,
                    john: Some("tcp-md5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$tezos\$[0-9]{1,}\*[0-9]{1,}\*put\ guide\ flat\ machine\ express\ cave\ hello\ connect\ stay\ local\ spike\ ski\ romance\ express\ brass\*jbzbdybr\.vpbdbxnn@tezos\.example\.org\*[A-Za-z0-9+/=]{36}\*[a-f0-9]{44}$",
            true,
            vec![
                HashInfo {
                    name: "tezos",
                    hashcat: None,
                    john: Some("tezos"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_SHA_[0-9]{1,}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "tc_aes_xts",
                    hashcat: None,
                    john: Some("tc_aes_xts"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_[A-Za-z0-9+/=]{9}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "tc_whirlpool",
                    hashcat: None,
                    john: Some("tc_whirlpool"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vdi\$aes\-xts256\$sha256\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{64}\$[a-f0-9]{64}\$[a-f0-9]{128}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "vdi",
                    hashcat: None,
                    john: Some("vdi"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$V\$[A-Za-z0-9+/=]{11}\-[A-Za-z0-9+/=]{9}\-\-\-\-\-$",
            true,
            vec![
                HashInfo {
                    name: "OpenVMS",
                    hashcat: None,
                    john: Some("OpenVMS"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vmx\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{32}\$[a-f0-9]{232}$",
            true,
            vec![
                HashInfo {
                    name: "vmx",
                    hashcat: None,
                    john: Some("vmx"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vtp\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{392}\$[0-9]{1,}\$[a-f0-9]{160}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "vtp",
                    hashcat: None,
                    john: Some("vtp"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$WPAPSK\$Coherer\#\.\.l/Uf7J\.\.[A-Za-z0-9+/=]{94}\.5I0\.Ec\.[0-9]{1,}\.\.\.\.\.\.\.\.\.\.\.[A-Za-z0-9+/=]{43}\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.3X\.I\.E\.\.1uk0\.E\.\.1uk2\.E\.\.1uk0\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\.\./t\.\.\.\.\.U\.\.\.[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "wpapsk",
                    hashcat: None,
                    john: Some("wpapsk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$zed\$[0-9]{1,}\$[0-9]{1,}\$[0-9]{1,}\$[a-f0-9]{16}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "zed",
                    hashcat: None,
                    john: Some("zed"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$[0-9]{1,}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "plaintext",
                    hashcat: None,
                    john: Some("plaintext"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^what\ do\ ya\ want\ for\ nothing\?\#[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-SHA224",
                    hashcat: None,
                    john: Some("HMAC-SHA224"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^what\ do\ ya\ want\ for\ nothing\?\#[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "HMAC-SHA384",
                    hashcat: None,
                    john: Some("HMAC-SHA384"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dummy\$[a-f0-9]{10}$",
            true,
            vec![
                HashInfo {
                    name: "dummy",
                    hashcat: None,
                    john: Some("dummy"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{13}$",
            true,
            vec![
                HashInfo {
                    name: "crypt",
                    hashcat: None,
                    john: Some("crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$HEX\$[a-f0-9]{50}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($s.utf16($p))",
                    hashcat: None,
                    john: Some("dynamic_41"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{128}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "whirlpool($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_101"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_102"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool(whirlpool($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_105"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool($s.whirlpool($p))",
                    hashcat: None,
                    john: Some("dynamic_106"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "whirlpool(whirlpool($s).whirlpool($p))",
                    hashcat: None,
                    john: Some("dynamic_107"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{48}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "tiger($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_111"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_112"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger(tiger($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_115"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger($s.tiger($p))",
                    hashcat: None,
                    john: Some("dynamic_116"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "tiger(tiger($s).tiger($p))",
                    hashcat: None,
                    john: Some("dynamic_117"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "ripemd128($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_121"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_122"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128(ripemd128($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_125"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128($s.ripemd128($p))",
                    hashcat: None,
                    john: Some("dynamic_126"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd128(ripemd128($s).ripemd128($p))",
                    hashcat: None,
                    john: Some("dynamic_127"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($p).$s) (vBulletin)",
                    hashcat: None,
                    john: Some("dynamic_1007"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.$s) (RADIUS User-Password)",
                    hashcat: None,
                    john: Some("dynamic_1008"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.$p) (RADIUS Responses)",
                    hashcat: None,
                    john: Some("dynamic_1009"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.md5($s)) (webEdition CMS)",
                    hashcat: None,
                    john: Some("dynamic_1011"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.md5($s)) (webEdition CMS)",
                    hashcat: None,
                    john: Some("dynamic_1012"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.$p) (long salt)",
                    hashcat: None,
                    john: Some("dynamic_1017"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.$s.md5($p.$s))",
                    hashcat: None,
                    john: Some("dynamic_1505"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($p.$s) (joomla) (PW > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2001"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($p).$s) (vBulletin, PW > 55 bytes or/and salt > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2006"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5($s).$p) (PW > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2008"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.md5($p)) (salt > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2009"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.md5($s.$p)) (PW > 32 or salt > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2010"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.md5($p.$s)) (PW > 32 or salt > 23 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2011"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.md5($p).$s) (PW > 55 or salt > 11 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2014"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "ripemd160($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_131"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_132"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160(ripemd160($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_135"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160($s.ripemd160($p))",
                    hashcat: None,
                    john: Some("dynamic_136"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd160(ripemd160($s).ripemd160($p))",
                    hashcat: None,
                    john: Some("dynamic_137"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(sha1($p).$s) (XenForo SHA-1)",
                    hashcat: None,
                    john: Some("dynamic_1502"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1($s.$p.$s)",
                    hashcat: None,
                    john: Some("dynamic_1504"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{80}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "ripemd320($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_151"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_152"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320(ripemd320($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_155"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320($s.ripemd320($p))",
                    hashcat: None,
                    john: Some("dynamic_156"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "ripemd320(ripemd320($s).ripemd320($p))",
                    hashcat: None,
                    john: Some("dynamic_157"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "haval128_3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_161"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_162"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3(haval128_3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_165"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3($s.haval128_3($p))",
                    hashcat: None,
                    john: Some("dynamic_166"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_3(haval128_3($s).haval128_3($p))",
                    hashcat: None,
                    john: Some("dynamic_167"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_171"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_172"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4(haval128_4($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_175"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4($s.haval128_4($p))",
                    hashcat: None,
                    john: Some("dynamic_176"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_4(haval128_4($s).haval128_4($p))",
                    hashcat: None,
                    john: Some("dynamic_177"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_181"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_182"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5(haval128_5($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_185"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5($s.haval128_5($p))",
                    hashcat: None,
                    john: Some("dynamic_186"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval128_5(haval128_5($s).haval128_5($p))",
                    hashcat: None,
                    john: Some("dynamic_187"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_311"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_312"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2(md2($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_315"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2($s.md2($p))",
                    hashcat: None,
                    john: Some("dynamic_316"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md2(md2($s).md2($p))",
                    hashcat: None,
                    john: Some("dynamic_317"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "haval160_3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_191"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_192"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3(haval160_3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_195"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3($s.haval160_3($p))",
                    hashcat: None,
                    john: Some("dynamic_196"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_3(haval160_3($s).haval160_3($p))",
                    hashcat: None,
                    john: Some("dynamic_197"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_201"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_202"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4(haval160_4($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_205"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4($s.haval160_4($p))",
                    hashcat: None,
                    john: Some("dynamic_206"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_4(haval160_4($s).haval160_4($p))",
                    hashcat: None,
                    john: Some("dynamic_207"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_211"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_212"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5(haval160_5($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_215"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5($s.haval160_5($p))",
                    hashcat: None,
                    john: Some("dynamic_216"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval160_5(haval160_5($s).haval160_5($p))",
                    hashcat: None,
                    john: Some("dynamic_217"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{48}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "haval192_3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_221"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_222"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3(haval192_3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_225"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3($s.haval192_3($p))",
                    hashcat: None,
                    john: Some("dynamic_226"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_3(haval192_3($s).haval192_3($p))",
                    hashcat: None,
                    john: Some("dynamic_227"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_231"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_232"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4(haval192_4($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_235"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4($s.haval192_4($p))",
                    hashcat: None,
                    john: Some("dynamic_236"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_4(haval192_4($s).haval192_4($p))",
                    hashcat: None,
                    john: Some("dynamic_237"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_241"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_242"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5(haval192_5($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_245"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5($s.haval192_5($p))",
                    hashcat: None,
                    john: Some("dynamic_246"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval192_5(haval192_5($s).haval192_5($p))",
                    hashcat: None,
                    john: Some("dynamic_247"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{56}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "haval224_3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_251"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_252"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3(haval224_3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_255"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3($s.haval224_3($p))",
                    hashcat: None,
                    john: Some("dynamic_256"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_3(haval224_3($s).haval224_3($p))",
                    hashcat: None,
                    john: Some("dynamic_257"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_261"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_262"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4(haval224_4($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_265"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4($s.haval224_4($p))",
                    hashcat: None,
                    john: Some("dynamic_266"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_4(haval224_4($s).haval224_4($p))",
                    hashcat: None,
                    john: Some("dynamic_267"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_271"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_272"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5(haval224_5($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_275"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5($s.haval224_5($p))",
                    hashcat: None,
                    john: Some("dynamic_276"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval224_5(haval224_5($s).haval224_5($p))",
                    hashcat: None,
                    john: Some("dynamic_277"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_331"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_332"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224(skein224($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_335"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224($s.skein224($p))",
                    hashcat: None,
                    john: Some("dynamic_336"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein224(skein224($s).skein224($p))",
                    hashcat: None,
                    john: Some("dynamic_337"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_371"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_372"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224(sha3_224($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_375"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224($s.sha3_224($p))",
                    hashcat: None,
                    john: Some("dynamic_376"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_224(sha3_224($s).sha3_224($p))",
                    hashcat: None,
                    john: Some("dynamic_377"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_431"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_432"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224(keccak_224($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_435"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224($s.keccak_224($p))",
                    hashcat: None,
                    john: Some("dynamic_436"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_224(keccak_224($s).keccak_224($p))",
                    hashcat: None,
                    john: Some("dynamic_437"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "haval256_3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_281"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_282"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3(haval256_3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_285"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3($s.haval256_3($p))",
                    hashcat: None,
                    john: Some("dynamic_286"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_3(haval256_3($s).haval256_3($p))",
                    hashcat: None,
                    john: Some("dynamic_287"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_291"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_292"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4(haval256_4($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_295"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4($s.haval256_4($p))",
                    hashcat: None,
                    john: Some("dynamic_296"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_4(haval256_4($s).haval256_4($p))",
                    hashcat: None,
                    john: Some("dynamic_297"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_301"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_302"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5(haval256_5($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_305"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5($s.haval256_5($p))",
                    hashcat: None,
                    john: Some("dynamic_306"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "haval256_5(haval256_5($s).haval256_5($p))",
                    hashcat: None,
                    john: Some("dynamic_307"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_321"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_322"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama(panama($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_325"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama($s.panama($p))",
                    hashcat: None,
                    john: Some("dynamic_326"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "panama(panama($s).panama($p))",
                    hashcat: None,
                    john: Some("dynamic_327"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_341"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_342"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256(skein256($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_345"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256($s.skein256($p))",
                    hashcat: None,
                    john: Some("dynamic_346"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein256(skein256($s).skein256($p))",
                    hashcat: None,
                    john: Some("dynamic_347"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_381"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_382"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256(sha3_256($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_385"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256($s.sha3_256($p))",
                    hashcat: None,
                    john: Some("dynamic_386"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_256(sha3_256($s).sha3_256($p))",
                    hashcat: None,
                    john: Some("dynamic_387"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_411"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_412"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256(keccak_256($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_415"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256($s.keccak_256($p))",
                    hashcat: None,
                    john: Some("dynamic_416"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_256(keccak_256($s).keccak_256($p))",
                    hashcat: None,
                    john: Some("dynamic_417"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_451"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_452"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3(sm3($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_455"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3($s.sm3($p))",
                    hashcat: None,
                    john: Some("dynamic_456"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sm3(sm3($s).sm3($p))",
                    hashcat: None,
                    john: Some("dynamic_457"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{96}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "skein384($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_351"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_352"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384(skein384($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_355"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384($s.skein384($p))",
                    hashcat: None,
                    john: Some("dynamic_356"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein384(skein384($s).skein384($p))",
                    hashcat: None,
                    john: Some("dynamic_357"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_391"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_392"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384(sha3_384($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_395"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384($s.sha3_384($p))",
                    hashcat: None,
                    john: Some("dynamic_396"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_384(sha3_384($s).sha3_384($p))",
                    hashcat: None,
                    john: Some("dynamic_397"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_441"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_442"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384(keccak_384($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_445"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384($s.keccak_384($p))",
                    hashcat: None,
                    john: Some("dynamic_446"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_384(keccak_384($s).keccak_384($p))",
                    hashcat: None,
                    john: Some("dynamic_447"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{128}\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "skein512($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_361"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_362"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512(skein512($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_365"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512($s.skein512($p))",
                    hashcat: None,
                    john: Some("dynamic_366"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "skein512(skein512($s).skein512($p))",
                    hashcat: None,
                    john: Some("dynamic_367"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_401"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_402"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512(sha3_512($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_405"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512($s.sha3_512($p))",
                    hashcat: None,
                    john: Some("dynamic_406"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha3_512(sha3_512($s).sha3_512($p))",
                    hashcat: None,
                    john: Some("dynamic_407"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512($s.$p)",
                    hashcat: None,
                    john: Some("dynamic_421"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512($p.$s)",
                    hashcat: None,
                    john: Some("dynamic_422"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512(keccak_512($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_425"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512($s.keccak_512($p))",
                    hashcat: None,
                    john: Some("dynamic_426"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "keccak_512(keccak_512($s).keccak_512($p))",
                    hashcat: None,
                    john: Some("dynamic_427"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "md5($p.PMD5(username)) (webEdition CMS)",
                    hashcat: None,
                    john: Some("dynamic_1013"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{119}$",
            true,
            vec![
                HashInfo {
                    name: "md5($p.$s) (long salt)",
                    hashcat: None,
                    john: Some("dynamic_1014"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$HEX\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "md5(md5($p.$u).$s) (PostgreSQL 'pass the hash')",
                    hashcat: None,
                    john: Some("dynamic_1015"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$HEX\$[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "md5($p.$s) (long salt)",
                    hashcat: None,
                    john: Some("dynamic_1016"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{28}$",
            true,
            vec![
                HashInfo {
                    name: "sha1_64(utf16($p)) (PeopleSoft)",
                    hashcat: None,
                    john: Some("dynamic_1032"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Umbraco HMAC-SHA1",
                    hashcat: Some(Hashcat::Mode(24800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[A-Za-z0-9+/=]{27}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "sha1_64(utf16($p).$s)",
                    hashcat: None,
                    john: Some("dynamic_1033"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "md5(md5($s.$p):$s)",
                    hashcat: None,
                    john: Some("dynamic_1350"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.$p) (OSC) (PW > 31 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2004"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5($s.$p.$s) (PW > 31 bytes)",
                    hashcat: None,
                    john: Some("dynamic_2005"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($s.sha1($p)) (Redmine)",
                    hashcat: None,
                    john: Some("dynamic_1501"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "sha256(sha256($p).$s) (XenForo SHA-256)",
                    hashcat: None,
                    john: Some("dynamic_1503"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha256($s.sha1($p)) (ColdFusion 11)",
                    hashcat: None,
                    john: Some("dynamic_1588"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\$HEX\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "sha256($s.$p.$s) (Telegram for Android)",
                    hashcat: None,
                    john: Some("dynamic_1528"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "md5($u.:mongo:.$p) (MONGODB-CR system hash)",
                    hashcat: None,
                    john: Some("dynamic_1550"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{16}\$\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "md5($s.$u.(md5($u.:mongo:.$p)) (MONGODB-CR network hash)",
                    hashcat: None,
                    john: Some("dynamic_1551"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[0-9]{1,}\$\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "md5($s.$u.(md5($u.:mongo:.$p)) (MONGODB-CR network hash)",
                    hashcat: None,
                    john: Some("dynamic_1552"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{32}\$[a-f0-9]{32}\$\$[a-f0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "md5($s.$p.$s2) (SocialEngine)",
                    hashcat: None,
                    john: Some("dynamic_1560"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$HEX\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "sha1(utf16be(space_pad_10(uc($s)).$p)) (IBM AS/400 SHA1)",
                    hashcat: None,
                    john: Some("dynamic_1590"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($s.sha1($s.sha1($p))) (wbb3)",
                    hashcat: None,
                    john: Some("dynamic_1592"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{40}\$HEX\$[a-f0-9]{226}$",
            true,
            vec![
                HashInfo {
                    name: "sha1($s.utf16le($p)) (Oracle PeopleSoft PS_TOKEN)",
                    hashcat: None,
                    john: Some("dynamic_1600"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-f0-9]{64}\$[a-f0-9]{8}\-8C33\-473D\-A9B4\-[a-f0-9]{12}$",
            true,
            vec![
                HashInfo {
                    name: "sha256(#.$salt.-.$pass) (QAS vas_auth)",
                    hashcat: None,
                    john: Some("dynamic_1602"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:.+$",
            true,
            vec![
                HashInfo {
                    name: "AES-128-ECB NOKDF (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(26401)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "AES-192-ECB NOKDF (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(26402)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "AES-256-ECB NOKDF (PT = $salt, key = $pass)",
                    hashcat: Some(Hashcat::Mode(26403)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$as400\$des\$\*.{0,8}\*[a-f0-9]{2,16}$",
            true,
            vec![
                HashInfo {
                    name: "AS/400 DES",
                    hashcat: Some(Hashcat::Mode(8501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$as400\$ssha1\$\*.{0,10}\*[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "AS/400 SSHA1",
                    hashcat: Some(Hashcat::Mode(35200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$3\$1000\$[a-f0-9]{16}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Adobe AEM (SSPR, SHA-256 with Salt)",
                    hashcat: Some(Hashcat::Mode(40061)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$4\$1000\$[a-f0-9]{16}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Adobe AEM (SSPR, SHA-512 with Salt)",
                    hashcat: Some(Hashcat::Mode(40063)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$AWS-Sig-v4\$0\$[^$]{16}\$[^$]{1,16}\$[^$]{1,16}\$[a-f0-9]{64}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Amazon AWS4-HMAC-SHA256",
                    hashcat: Some(Hashcat::Mode(28700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^sha256:[a-f0-9]{64}:[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Anope IRC Services (enc_sha256)",
                    hashcat: Some(Hashcat::Mode(30700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ansible\$[0-9]\*[0-9]\*[a-f0-9]{64}\*(?:[a-f0-9]{2}){16,16384}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Ansible Vault",
                    hashcat: Some(Hashcat::Mode(16900)),
                    john: Some("ansible"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$shiro1\$SHA-512\$\d+\$[a-z0-9=+\/]{0,345}\$[a-z0-9=+\/]{88}$",
            true,
            vec![
                HashInfo {
                    name: "Apache Shiro 1 SHA-512",
                    hashcat: Some(Hashcat::Mode(40035)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$iwork\$\d\$\d\$\d\$\d{4,6}\$[a-f0-9]{16,32}\$[a-f0-9]{32}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Apple iWork",
                    hashcat: Some(Hashcat::Mode(23300)),
                    john: Some("iwork"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keychain\$\*[a-f0-9]{40}\*[a-f0-9]{16}\*[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Apple macOS Keychain",
                    hashcat: Some(Hashcat::Mode(23100)),
                    john: Some("keychain"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$axcrypt\$\*1\*\d{1,7}\*[a-f0-9]{32}\*[a-f0-9]{48}(?:\*[a-z0-9]+)?$",
            true,
            vec![
                HashInfo {
                    name: "AxCrypt 1",
                    hashcat: None,
                    john: Some("axcrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$axcrypt\$\*2\*\d{1,7}\*[a-f0-9]{128}\*[a-f0-9]{288}\*\d{1,7}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "AxCrypt 2",
                    hashcat: Some(Hashcat::Mode(23500)),
                    john: Some("axcrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^v1;PPH1_MD4,[a-f0-9]{20},\d{1,6},[a-f0-9]{64};?$",
            true,
            vec![
                HashInfo {
                    name: "AzureAD (MS-AzureSync) PBKDF2-HMAC-SHA256",
                    hashcat: Some(Hashcat::Mode(40037)),
                    john: Some("azuread"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$BLAKE2\$[a-f0-9]{128}(?::.+)$",
            true,
            vec![
                HashInfo {
                    name: "BLAKE2-512($pass.$salt)",
                    hashcat: Some(Hashcat::Mode(610)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "BLAKE2-512($salt.$pass)",
                    hashcat: Some(Hashcat::Mode(620)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{8}$",
            true,
            vec![
                HashInfo {
                    name: "Besder Authentication MD5",
                    hashcat: Some(Hashcat::Mode(24901)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bcve\$4\$[a-f0-9]{2}\$[a-f0-9]{48}\$[a-f0-9]{192}$",
            true,
            vec![
                HashInfo {
                    name: "BestCrypt v4 Volume Encryption",
                    hashcat: Some(Hashcat::Mode(24000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bisq\$\d\*\d{1,10}\*\d{1,2}\*\d\*[a-f0-9]{16}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Bisq .wallet (scrypt)",
                    hashcat: Some(Hashcat::Mode(29800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{26,34}$",
            true,
            vec![
                HashInfo {
                    name: "Bitcoin WIF private key (P2PKH), compressed",
                    hashcat: Some(Hashcat::Mode(28501)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin WIF private key (P2PKH), uncompressed",
                    hashcat: Some(Hashcat::Mode(28502)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2PKH), compressed",
                    hashcat: Some(Hashcat::Mode(30901)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2PKH), uncompressed",
                    hashcat: Some(Hashcat::Mode(30902)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^bc1[a-z0-9]{39}$",
            true,
            vec![
                HashInfo {
                    name: "Bitcoin WIF private key (P2WPKH, Bech32), compressed",
                    hashcat: Some(Hashcat::Mode(28503)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin WIF private key (P2WPKH, Bech32), uncompressed",
                    hashcat: Some(Hashcat::Mode(28504)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2WPKH, Bech32), compressed",
                    hashcat: Some(Hashcat::Mode(30903)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Bitcoin raw private key (P2WPKH, Bech32), uncompressed",
                    hashcat: Some(Hashcat::Mode(30904)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bitwarden\$\d\*\d{1,7}\*(?:(?:.+\*[a-f0-9]{32}\*[a-f0-9]{160})|(?:(?:[a-z0-9+\/]{4})*(?:|(?:[a-z0-9+\/]{3}=)|(?:[a-z0-9+\/]{2}==)|(?:[a-z0-9+\/]{1}===))\*(?:[a-z0-9+\/]{4})*(?:|(?:[a-z0-9+\/]{3}=)|(?:[a-z0-9+\/]{2}==)|(?:[a-z0-9+\/]{1}===))))$",
            true,
            vec![
                HashInfo {
                    name: "Bitwarden",
                    hashcat: Some(Hashcat::Mode(23400)),
                    john: Some("bitwarden"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$blockchain\$\d{1,6}\$[a-f0-9]{144,65536}$",
            true,
            vec![
                HashInfo {
                    name: "Blockchain, My Wallet",
                    hashcat: Some(Hashcat::Mode(12700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Blockchain, My Wallet, Legacy Wallets",
                    hashcat: Some(Hashcat::Mode(34700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9=+\/]{80}$",
            true,
            vec![
                HashInfo {
                    name: "Blockchain, My Wallet, Second Password (SHA256)",
                    hashcat: Some(Hashcat::Mode(40040)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$blockchain\$v2\$\d{1,6}\$\d{1,6}\$[a-f0-9]{144,}$",
            true,
            vec![
                HashInfo {
                    name: "Blockchain, My Wallet, V2",
                    hashcat: Some(Hashcat::Mode(15200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$14\$[a-z0-9\/.=]{1,6}\$[a-z0-9\/.=]{14}\$[a-z0-9\/.=]{43}$",
            true,
            vec![
                HashInfo {
                    name: "Cisco-IOS $14$ (MD5 (Type 5) + scrypt, Convoluted)",
                    hashcat: Some(Hashcat::Mode(38200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{56}(?::.+)?$",
            true,
            vec![
                HashInfo {
                    name: "DANE RFC7929/RFC8162 SHA2-256",
                    hashcat: Some(Hashcat::Mode(30420)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$DPAPImk\$1\*[12]\*[S\-0-9]{10,60}\*[^*]{4,6}\*[^*]{4,6}\*\d{1,6}\*[a-f0-9]{32}\*\d{1,6}\*[a-f0-9]{0,1024}$",
            true,
            vec![
                HashInfo {
                    name: "DPAPI masterkey file v1 (context 1 and 2)",
                    hashcat: Some(Hashcat::Mode(15300)),
                    john: Some("DPAPImk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$DPAPImk\$1\*3\*[S\-0-9]{10,60}\*[^*]{4,6}\*[^*]{4,6}\*\d{1,6}\*[a-f0-9]{32}\*\d{1,6}\*[a-f0-9]{0,1024}$",
            true,
            vec![
                HashInfo {
                    name: "DPAPI masterkey file v1 (context 3)",
                    hashcat: Some(Hashcat::Mode(15310)),
                    john: Some("DPAPImk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$DPAPImk\$2\*[12]\*[S\-0-9]{10,60}\*[^*]{4,6}\*[^*]{4,6}\*\d{1,6}\*[a-f0-9]{32}\*\d{1,6}\*[a-f0-9]{0,1024}$",
            true,
            vec![
                HashInfo {
                    name: "DPAPI masterkey file v2 (context 1 and 2)",
                    hashcat: Some(Hashcat::Mode(15900)),
                    john: Some("DPAPImk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$DPAPImk\$2\*3\*[S\-0-9]{10,60}\*[^*]{4,6}\*[^*]{4,6}\*\d{1,6}\*[a-f0-9]{32}\*\d{1,6}\*[a-f0-9]{0,1024}$",
            true,
            vec![
                HashInfo {
                    name: "DPAPI masterkey file v2 (context 3)",
                    hashcat: Some(Hashcat::Mode(15910)),
                    john: Some("DPAPImk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dashlane\$\d\*[a-f0-9]{64}\*\d{1,4}\*[a-f0-9]{32,1024}$",
            true,
            vec![
                HashInfo {
                    name: "Dashlane (legacy, local master password)",
                    hashcat: Some(Hashcat::Mode(34900)),
                    john: Some("dashlane"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$dogechain\$0\*\d{1,10}\*[a-z0-9=+\/]{320}\*[a-z0-9=+\/]{24}$",
            true,
            vec![
                HashInfo {
                    name: "Dogechain.info Wallet",
                    hashcat: Some(Hashcat::Mode(32500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^(([^\\:*?"<>|\n]+:)|(M\$.+#))?[a-f0-9]{32}(:[^\\\/:*?"<>|\n]+)?$"#,
            true,
            vec![
                HashInfo {
                    name: "Domain Cached Credentials (DCC), MS Cache (NT)",
                    hashcat: Some(Hashcat::Mode(31500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^([^\\:*?"<>|\n]+:)?(\$DCC2\$(\d+#)?[^\\:*?"<>|\n]*#)?[a-f0-9]{32}$"#,
            true,
            vec![
                HashInfo {
                    name: "Domain Cached Credentials 2 (DCC2), MS Cache 2, (NT)",
                    hashcat: Some(Hashcat::Mode(31600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv\$\d\$\d\$[a-f0-9]{16}\$[a-f0-9]{16}\$[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "ENCsecurity Datavault (MD5/keychain)",
                    hashcat: Some(Hashcat::Mode(29940)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv\$\d\$\d\$[a-f0-9]{16}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "ENCsecurity Datavault (MD5/no keychain)",
                    hashcat: Some(Hashcat::Mode(29930)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv-pbkdf2\$\d\$\d\$[a-f0-9]{16}\$[a-f0-9]{16}\$\d{2}\$[a-f0-9]{64}\$\d{1,10}\$[a-f0-9]{256}$",
            true,
            vec![
                HashInfo {
                    name: "ENCsecurity Datavault (PBKDF2/keychain)",
                    hashcat: Some(Hashcat::Mode(29920)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encdv-pbkdf2\$\d\$\d\$[a-f0-9]{16}\$[a-f0-9]{16}\$\d{2}\$[a-f0-9]{64}\$\d{1,10}$",
            true,
            vec![
                HashInfo {
                    name: "ENCsecurity Datavault (PBKDF2/no keychain)",
                    hashcat: Some(Hashcat::Mode(29910)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[^:]+:[^:]+$",
            true,
            vec![
                HashInfo {
                    name: "Empire CMS (Admin password)",
                    hashcat: Some(Hashcat::Mode(32300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$encfs\$\d{3}\*\d{1,10}\*\d\*\d{1,2}\*[a-f0-9]{2,80}\*\d{2}\*[a-f0-9]{72,104}$",
            true,
            vec![
                HashInfo {
                    name: "EncFS (AES)",
                    hashcat: Some(Hashcat::Mode(2200)),
                    john: Some("encfs"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ethereum\$s\*\d{1,6}\*\d{1,6}\*\d{1,6}\*[a-z0-9]{64}\*[a-z0-9]{64}\*[a-z0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Ethereum Wallet (SCRYPT)",
                    hashcat: Some(Hashcat::Mode(15700)),
                    john: Some("ethereum"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^EXODUS:[0-9]{1,}:[0-9]{1,}:[0-9]{1,}:[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Exodus Desktop Wallet (scrypt)",
                    hashcat: Some(Hashcat::Mode(28200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$fvde\$\d{1,10}\$\d{1,6}\$[a-f0-9]{32}\$\d{1,6}\$[a-f0-9]{48}$",
            true,
            vec![
                HashInfo {
                    name: "FileVault 2",
                    hashcat: Some(Hashcat::Mode(16700)),
                    john: Some("fvde"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^[a-z0-9\-_]+\.[a-z0-9\-_]{1,6}\.[a-z0-9\-_]{20,27}$",
            true,
            vec![
                HashInfo {
                    name: "Flask Session Cookie ($salt.$salt.$pass)",
                    hashcat: Some(Hashcat::Mode(40056)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{63}$",
            true,
            vec![
                HashInfo {
                    name: "FortiGate256 (FortiOS256)",
                    hashcat: Some(Hashcat::Mode(40054)),
                    john: Some("fortigate256"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*1\*\d{3,4}\*\d{3,4}\*[a-f0-9]{256,3072}\*3\*254\*2\*(?:7|9)\*16\*[a-f0-9]{32}\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-128/AES-256 (SHA-1($pass)))",
                    hashcat: Some(Hashcat::Mode(17010)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*1\*\d{3,4}\*\d{3,4}\*[a-f0-9]{256,3072}\*3\*254\*8\*(?:7|9)\*16\*[a-f0-9]{32}\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-128/AES-256 (SHA-256($pass)))",
                    hashcat: Some(Hashcat::Mode(17030)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*1\*\d{3,4}\*\d{3,4}\*[a-f0-9]{256,3072}\*3\*254\*10\*(?:7|9)\*16\*[a-f0-9]{32}\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-128/AES-256 (SHA-512($pass)))",
                    hashcat: Some(Hashcat::Mode(17020)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*0\*\d{2,4}\*[a-f0-9]{80,3072}\*\d\*\d{2}\*\d\*\d\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-256 (SHA-1($pass)), Symmetric, MDC)",
                    hashcat: Some(Hashcat::Mode(17060)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*0\*\d{2,4}\*[a-f0-9]{80,3072}\*3\*18\*8\*9\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-256 (SHA-256($pass)), Symmetric, MDC)",
                    hashcat: Some(Hashcat::Mode(17070)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*0\*\d{2,4}\*[a-f0-9]{80,3072}\*3\*18\*10\*9\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-256 (SHA-512($pass)), Symmetric, MDC)",
                    hashcat: Some(Hashcat::Mode(17080)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*1\*\d{2,4}\*\d{2,4}\*[a-f0-9]{50,3072}\*1\*254\*2\*7\*12\*[a-f0-9]{24}\*\d{1,9}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (AES-OCB-128 (SHA-1($pass)))",
                    hashcat: Some(Hashcat::Mode(17050)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gpg\$\*1\*\d{3,4}\*\d{3,4}\*[a-f0-9]{256,3072}\*(?:1|3)\*254\*2\*3\*(?:8|16)\*[a-f0-9]{16,32}\*\d{1,8}\*[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "GPG (CAST5 (SHA-1($pass)))",
                    hashcat: Some(Hashcat::Mode(17040)),
                    john: Some("gpg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$response\$[a-f0-9]{32}\$.+\$.+\$.+\$.+\$.+(?:\$\d{8}\$[a-f0-9]{4,16}\$.+)?$",
            true,
            vec![
                HashInfo {
                    name: "HTTP Digest access authentication",
                    hashcat: None,
                    john: Some("hdaa"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$h\$6\$[^$]{1,256}\$[a-z0-9\/+=]{88}$",
            true,
            vec![
                HashInfo {
                    name: "Huawei / H3C / HPE Comware $h$6$",
                    hashcat: Some(Hashcat::Mode(40002)),
                    john: Some("h3c"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{128}:[a-f0-9]{128}:[0-9]{1,}:[a-f0-9]{16}:[a-f0-9]{104}:[a-f0-9]{16}:[a-f0-9]{64}:[a-f0-9]{32}:[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "IKE-PSK SHA256",
                    hashcat: Some(Hashcat::Mode(38100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}(:[a-f0-9]{116,148})?$",
            true,
            vec![
                HashInfo {
                    name: "IPMI 2.0 RAKP HMAC-MD5",
                    hashcat: Some(Hashcat::Mode(7350)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$BestCrypt\$\d\$\d\$\d\$\d{1,5}\$\d{1,3}\$\d+\$\d{1,3}\$\d{1,2}\$[a-f0-9]{64,128}\$\d\$[a-f0-9]{512}$",
            true,
            vec![
                HashInfo {
                    name: "Jetico BestCrypt Container Encryption (.jbc)",
                    hashcat: None,
                    john: Some("bestcrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bcve\$\d\$[a-f0-9]{2}\$[a-f0-9]{16}\$[a-f0-9]{192}$",
            true,
            vec![
                HashInfo {
                    name: "Jetico BestCrypt v3 Volume Encryption",
                    hashcat: Some(Hashcat::Mode(23900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$knx-ip-secure-device-authentication-code\$\*[a-f0-9]{4}\*[a-f0-9]{64}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "KNX IP Secure - Device Authentication Code",
                    hashcat: Some(Hashcat::Mode(25900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$keepass\$\*1\*\d{1,10}\*\d{1,3}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{32}\*[a-f0-9]{64}\*\d\*\d{1,8}\*[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 1 Twofish / without keyfile",
                    hashcat: None,
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*2\*\d+\*0\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 3) / AES 256 enc. / AES-KDF / without keyfile",
                    hashcat: None,
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*2\*\d+\*2\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]{24}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 3) / ChaCha20 256 enc. / AES-KDF / without keyfile",
                    hashcat: None,
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*2\*\d+\*1\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]{32}\*[a-f0-9]{64}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 3) / Twofish 256 enc. / AES-KDF / without keyfile",
                    hashcat: None,
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d+\*c9d9f39a\*0\*0\*0\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}\*\d\*\d{2}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / AES-KDF / with keyfile",
                    hashcat: Some(Hashcat::Mode(34301)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d+\*c9d9f39a\*0\*0\*0\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / AES-KDF / without keyfile",
                    hashcat: Some(Hashcat::Mode(34301)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d{1,5}\*ef636ddf\*\d{3,12}\*\d{1,3}\*\d{1,3}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}\*\d\*\d{2}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / Argon2d KDF / with keyfile",
                    hashcat: Some(Hashcat::Mode(34300)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d{1,5}\*ef636ddf\*\d{3,12}\*\d{1,3}\*\d{1,3}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / Argon2d KDF / without keyfile",
                    hashcat: Some(Hashcat::Mode(34300)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d{1,5}\*9e298b19\*\d{3,12}\*\d{1,3}\*\d{1,3}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}\*\d\*\d{2}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / Argon2id KDF / with keyfile",
                    hashcat: Some(Hashcat::Mode(34300)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$keepass\$\*4\*\d{1,5}\*9e298b19\*\d{3,12}\*\d{1,3}\*\d{1,3}\*[a-f0-9]{64}\*[a-f0-9]{64}\*[a-f0-9]+\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "KeePass 2 (KDBX 4) / AES-Twofish-ChaCha20 256 enc. / Argon2id KDF / without keyfile",
                    hashcat: Some(Hashcat::Mode(34300)),
                    john: Some("keepass"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$(?:af|k4)\$[^$]+\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 4 TGT",
                    hashcat: None,
                    john: Some("krb4"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$17\$[^$]+\$[a-f0-9]{542}\$[a-f0-9]{24}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 AS-REP etype 17",
                    hashcat: None,
                    john: Some("krb5asrep"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5asrep\$18\$[^$]+\$[a-f0-9]{542}\$[a-f0-9]{24}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 AS-REP etype 18",
                    hashcat: None,
                    john: Some("krb5asrep"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5pa\$3\$(?:[^$]{1,511}\$[^$]{1,511}\$[a-f0-9]{32}\$[a-f0-9]{32}(?:[a-f0-9]{16}){0,12}|[^$]{1,511}\$[^$]{1,511}\$[a-f0-9]{64}(?:[a-f0-9]{16}){0,12})$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 AS-REQ Pre-Auth etype 3",
                    hashcat: Some(Hashcat::Mode(39000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5db\$17\$[^$]{1,512}\$[^$]{1,512}(?:\$[^$]*)?\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 DB etype 17",
                    hashcat: Some(Hashcat::Mode(28800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5db\$18\$[^$]{1,512}\$[^$]{1,512}(?:\$[^$]{1,512})?\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 DB etype 18",
                    hashcat: Some(Hashcat::Mode(28900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb3\$[^$]{1,512}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 DB etype 3",
                    hashcat: None,
                    john: Some("krb5-3"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$krb5\$[^$]+\$[^$]+\$[a-f0-9]{456}$",
            true,
            vec![
                HashInfo {
                    name: "Kerberos 5 TGT",
                    hashcat: None,
                    john: Some("krb5"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$kgb\$[a-f0-9]{16}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Kremlin Encrypt 3.0 w/NewDES",
                    hashcat: Some(Hashcat::Mode(32700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$luks\$1\$(?:(?:sha1|sha256|sha512)\$(?:aes|serpent|twofish|blowfish)|ripemd160\$(?:aes|serpent|twofish))\$[a-z0-9:-]{9,16}\$(?:128|256|512)\$\d{1,10}\$[a-f0-9]{64}\$(?:[a-f0-9]{1000}){128,512}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "LUKS v1 (RIPEMD-160 + AES)",
                    hashcat: Some(Hashcat::Mode(29541)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (RIPEMD-160 + Serpent)",
                    hashcat: Some(Hashcat::Mode(29542)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (RIPEMD-160 + Twofish)",
                    hashcat: Some(Hashcat::Mode(29543)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-1 + AES)",
                    hashcat: Some(Hashcat::Mode(29511)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-1 + Blowfish)",
                    hashcat: Some(Hashcat::Mode(29514)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-1 + Serpent)",
                    hashcat: Some(Hashcat::Mode(29512)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-1 + Twofish)",
                    hashcat: Some(Hashcat::Mode(29513)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-256 + AES)",
                    hashcat: Some(Hashcat::Mode(29521)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-256 + Blowfish)",
                    hashcat: Some(Hashcat::Mode(29524)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-256 + Serpent)",
                    hashcat: Some(Hashcat::Mode(29522)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-256 + Twofish)",
                    hashcat: Some(Hashcat::Mode(29523)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-512 + AES)",
                    hashcat: Some(Hashcat::Mode(29531)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-512 + Blowfish)",
                    hashcat: Some(Hashcat::Mode(29534)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-512 + Serpent)",
                    hashcat: Some(Hashcat::Mode(29532)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "LUKS v1 (SHA-512 + Twofish)",
                    hashcat: Some(Hashcat::Mode(29533)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$luks\$1\$\d+\$[a-f0-9]+\$\d+\$[a-z0-9+/]+={0,2}$",
            true,
            vec![
                HashInfo {
                    name: "LUKS v1 legacy (PBKDF2 + SHA1)",
                    hashcat: Some(Hashcat::Mode(14600)),
                    john: Some("luks"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$luks\$2\$argon2i\$sha256\$aes\$[a-z0-9-]{9,16}\$(?:128|256|512)\$m=\d{3,12},t=\d{1,3},p=\d{1,3}\$[a-f0-9]{64}\$(?:[a-f0-9]{1000}){128,512}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "LUKS v2 (argon2i + SHA-256 + AES)",
                    hashcat: Some(Hashcat::Mode(34100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$luks\$2\$argon2id\$sha256\$aes\$[a-z0-9-]{9,16}\$(?:128|256|512)\$m=\d{3,12},t=\d{1,3},p=\d{1,3}\$[a-f0-9]{64}\$(?:[a-f0-9]{1000}){128,512}\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "LUKS v2 (argon2id + SHA-256 + AES)",
                    hashcat: Some(Hashcat::Mode(34100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$lpcli\$\d\$[a-z0-9_.+\-@]+\$\d{1,4}\$[a-f0-9]{32}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "LastPass CLI",
                    hashcat: None,
                    john: Some("lpcli"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}(?::.+)?$",
            true,
            vec![
                HashInfo {
                    name: "MD6-128",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5($pass).$salt1).$salt2)",
                    hashcat: Some(Hashcat::Mode(31700)),
                    john: Some("dynamic_16"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "md5(md5(md5($pass.$salt1)).$salt2)",
                    hashcat: Some(Hashcat::Mode(21900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:\d+:)?\$sntp-ms\$[a-f0-9]{32}\$[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "MS SNTP (TimeRoast)",
                    hashcat: Some(Hashcat::Mode(31300)),
                    john: Some("timeroast"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$metamaskMobile\$(?:rounds=\d+\$)?[a-z0-9+/=]{0,60}\$[a-f0-9]{32}\$[a-z0-9+/=]{44}$",
            true,
            vec![
                HashInfo {
                    name: "MetaMask Mobile Wallet",
                    hashcat: Some(Hashcat::Mode(31900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$metamask\$[A-Za-z0-9+/=]{44}\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MetaMask Wallet",
                    hashcat: Some(Hashcat::Mode(26600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$MSONLINEACCOUNT\$0\$\d{1,5}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Microsoft Online Account (PBKDF2-HMAC-SHA256 + AES256)",
                    hashcat: Some(Hashcat::Mode(33700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mongodb\$(?:(?:0\$.+\$[a-f0-9]{32})|(?:1\$.+\$[a-f0-9]{16}\$[a-f0-9]{32}))$",
            true,
            vec![
                HashInfo {
                    name: "MongoDB (system / network)",
                    hashcat: None,
                    john: Some("mongodb"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$scram\$.+\$\d{1,5}\$(?:[a-z0-9+\/]{4})*(?:|(?:[a-z0-9+\/]{3}=)|(?:[a-z0-9+\/]{2}==)|(?:[a-z0-9+\/]{1}===))\$(?:[a-z0-9+\/]{4})*(?:|(?:[a-z0-9+\/]{3}=)|(?:[a-z0-9+\/]{2}==)|(?:[a-z0-9+\/]{1}===))$",
            true,
            vec![
                HashInfo {
                    name: "MongoDB SCRAM PBKDF2-SHA1",
                    hashcat: None,
                    john: Some("scram"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mongodb\-scram\$\*[0-9]{1,}\*[A-Za-z0-9+/=]{8}\*[0-9]{1,}\*[A-Za-z0-9+/=]{24}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MongoDB ServerKey SCRAM-SHA-1",
                    hashcat: Some(Hashcat::Mode(24100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mongodb\-scram\$\*[0-9]{1,}\*[A-Za-z0-9+/=]{8}\*[0-9]{1,}\*[A-Za-z0-9+/=]{40}\*[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "MongoDB ServerKey SCRAM-SHA-256",
                    hashcat: Some(Hashcat::Mode(40053)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mozilla\$\*(?:(?:3DES\*[a-f0-9]{40}\*[a-f0-9]{40}\*[a-f0-9]{32})|(?:\d\*\d{2}\*\d\*[a-f0-9]{40}\*\d{2}\*[a-f0-9]{22}\*\d{2}\*[a-f0-9]{32}\*\d{2}\*[a-f0-9]{40}))$",
            true,
            vec![
                HashInfo {
                    name: "Mozilla key3.db",
                    hashcat: Some(Hashcat::Mode(26000)),
                    john: Some("mozilla"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$mozilla\$\*AES\*[a-f0-9]{40}\*[a-f0-9]{64}\*\d{1,6}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Mozilla key4.db",
                    hashcat: Some(Hashcat::Mode(26100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$multibit\$\d\*[a-f0-9]{16}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "MultiBit Classic =< 0.5.18 .wallet",
                    hashcat: None,
                    john: Some("multibit"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$multibit\$\d\*\d{5}\*\d\*\d\*[a-f0-9]{16}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "MultiBit Classic >= 0.5.19 .wallet",
                    hashcat: Some(Hashcat::Mode(27700)),
                    john: Some("multibit"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$multibit\$\d\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "MultiBit HD wallet >= 0.5.0",
                    hashcat: None,
                    john: Some("multibit"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z0-9]{8}(?::[a-z0-9]{8})?$",
            true,
            vec![
                HashInfo {
                    name: "MurmurHash",
                    hashcat: Some(Hashcat::Mode(25700)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "MurmurHash3",
                    hashcat: Some(Hashcat::Mode(27800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$(?:0\$100000\$NONE\$[a-f0-9]{32}|1\$100000\$NONE\$[a-f0-9]{40})$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (MD5)",
                    hashcat: Some(Hashcat::Mode(40057)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "NetIQ SSPR (SHA1)",
                    hashcat: Some(Hashcat::Mode(40058)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-hmac-sha1\$100000\$[a-f0-9]{64}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (PBKDF2WithHmacSHA1)",
                    hashcat: Some(Hashcat::Mode(40064)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-sha256\$\d{1,6}\$[a-z0-9\/.=]+\$[a-z0-9\/.=]{43}$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (PBKDF2WithHmacSHA256)",
                    hashcat: Some(Hashcat::Mode(40065)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "Python passlib (PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(40043)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-hmac-sha512\$\d{1,6}\.[a-f0-9]+\.[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (PBKDF2WithHmacSHA512)",
                    hashcat: Some(Hashcat::Mode(40066)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$2\$100000\$[a-z0-9./=]{32}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (SHA-1 with Salt)",
                    hashcat: Some(Hashcat::Mode(40059)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$3\$100000\$[a-z0-9./=]{32}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (SHA-256 with Salt)",
                    hashcat: Some(Hashcat::Mode(40060)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sspr\$4\$100000\$[a-z0-9./=]{32}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "NetIQ SSPR (SHA-512 with Salt)",
                    hashcat: Some(Hashcat::Mode(40062)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^[^\/:*?"<>|]{0,60}::[^\/:*?"<>|]{0,45}:[a-f0-9]{0,48}:[a-f0-9]{48}:[a-f0-9]{16}$"#,
            true,
            vec![
                HashInfo {
                    name: "NetNTLMv1 / NetNTLMv1+ESS (NT)",
                    hashcat: Some(Hashcat::Mode(27000)),
                    john: Some("netntlm / netntlm-naive"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{SSHA\}[a-z0-9\/+]{26,}(?:[=]{1,2})?$",
            true,
            vec![
                HashInfo {
                    name: "OPENLDAPS (openssha)",
                    hashcat: None,
                    john: Some("salted-sha1"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$odf\$\*0\*0\*\d{4,6}\*\d{2}\*[a-f0-9]{40}\*\d\*[a-f0-9]{16}\*\d{2}\*[a-f0-9]{32}\*\d\*[a-f0-9]{2048}$",
            true,
            vec![
                HashInfo {
                    name: "Open Document Format (ODF) 1.1 (SHA-1, Blowfish)",
                    hashcat: Some(Hashcat::Mode(18600)),
                    john: Some("odf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sxc\$\*0\*0\*\d{4,6}\*\d{2}\*[a-f0-9]{40}\*\d\*[a-f0-9]{16}\*\d{2}\*[a-f0-9]{32}\*\d{1,4}\*\d{1,4}\*[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "Open Document Format (ODF) 1.1 (SHA-1, Blowfish) (buggy StarOffice)",
                    hashcat: None,
                    john: Some("odf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-z]{16}$",
            true,
            vec![
                HashInfo {
                    name: "OpenEdge Progress 4GL Encode",
                    hashcat: Some(Hashcat::Mode(26200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$3\$\d{2}\$[a-f0-9]{32}\$\d{1,8}\$[a-f0-9]{64,65536}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (EC + AES-128)",
                    hashcat: Some(Hashcat::Mode(22931)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$0\$\d\$[a-f0-9]{16}\$\d{1,8}\$[a-f0-9]{64,65536}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA + 3DES)",
                    hashcat: Some(Hashcat::Mode(22911)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$1\$\d{2}\$[a-f0-9]{32}\$\d{1,8}\$[a-f0-9]{64,65536}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA + AES-128)",
                    hashcat: Some(Hashcat::Mode(22931)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$5\$\d{2}\$[a-f0-9]{32}\$\d{1,8}\$[a-f0-9]{64,65536}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA + AES-256)",
                    hashcat: Some(Hashcat::Mode(22951)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$2\$\d{2}\$[a-f0-9]{32}\$\d{1,8}\$[a-f0-9]{64,65536}\$\d{1,8}\$\d{1,8}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA/EC + Bcrypt PBKDF + AES-256-CBC)",
                    hashcat: Some(Hashcat::Mode(36800)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$6\$\d{2}\$[a-f0-9]{32}\$\d{1,8}\$[a-f0-9]{64,65536}\$\d{1,8}\$\d{1,8}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA/EC + Bcrypt PBKDF + AES-256-CTR)",
                    hashcat: Some(Hashcat::Mode(36800)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:.+:)?\$sshng\$6\$\d\$[a-f0-9]{16}\$\d{1,8}\$[a-f0-9]{64,65536}$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSH private key (RSA/DSA/EC + DES)",
                    hashcat: Some(Hashcat::Mode(22921)),
                    john: Some("ssh"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$openssl\$\d\$\d\$\d{1,2}\$[a-f0-9]{16}\$[a-f0-9]{32,64}\$(?:0\$\d{2,3}\$[a-f0-9]{32,512}|1)\$\d(?:\$[^\r\n]{1,255})?$",
            true,
            vec![
                HashInfo {
                    name: "OpenSSL enc (AES-CBC, EVP_BytesToKey)",
                    hashcat: Some(Hashcat::Mode(2300)),
                    john: Some("openssl-enc"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-hmac-md4\$\d{1,6}\$[a-f0-9]+\$[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-MD4",
                    hashcat: None,
                    john: Some("pbkdf2-hmac-md4"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^md5:[0-9]{1,}:[A-Za-z0-9+/=]{8}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-MD5",
                    hashcat: Some(Hashcat::Mode(40031)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^sha1:[0-9]{1,}:[A-Za-z0-9+/=]{20}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-SHA1",
                    hashcat: Some(Hashcat::Mode(40032)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^sha512:[0-9]{1,}:[A-Za-z0-9+/=]{16}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PBKDF2-HMAC-SHA512",
                    hashcat: Some(Hashcat::Mode(40034)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pdf\$\d\*\d\*\d{2}\*[-0-9]{1,11}\*\d\*\d{2}\*[a-f0-9]{32,64}\*\d{2}\*[a-f0-9]{64}\*\d{2}\*[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.3 - 1.6 (Acrobat 4 - 8) w/ RC4-40",
                    hashcat: Some(Hashcat::Mode(10510)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pdf\$[24]\*[34]\*128\*[0-9\-]{1,6}\*1\*(16|32)\*[a-f0-9]{32,64}\*32\*[a-f0-9]{64}\*(8|16|32)\*[a-f0-9]{16,64}$",
            true,
            vec![
                HashInfo {
                    name: "PDF 1.4 - 1.6 (Acrobat 5 - 8) - edit password",
                    hashcat: Some(Hashcat::Mode(25400)),
                    john: Some("pdf"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pfxng\$\d+\$\d+\$\d+\$\d+\$[a-f0-9]+\$[a-f0-9]+\$[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "PFX (PKCS#12 PBE) (SHA1/SHA2)",
                    hashcat: None,
                    john: Some("pfx"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$PEM\$1\$\d\$[a-f0-9]{16}\$\d{1,8}\$[a-f0-9]{16,32}\$\d{1,8}\$[a-f0-9]{64,}$",
            true,
            vec![
                HashInfo {
                    name: "PKCS#8 Private Keys (PBKDF2-HMAC-SHA1 + 3DES/AES)",
                    hashcat: Some(Hashcat::Mode(24410)),
                    john: Some("pem"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$PEM\$2\$\d\$[a-f0-9]{16}\$\d{1,8}\$[a-f0-9]{16,32}\$\d{1,8}\$[a-f0-9]{64,}$",
            true,
            vec![
                HashInfo {
                    name: "PKCS#8 Private Keys (PBKDF2-HMAC-SHA256 + 3DES/AES)",
                    hashcat: Some(Hashcat::Mode(24420)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[^=]{1,128}=[a-z0-9+/_-]{1368}--[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Perl Mojolicious session cookie (HMAC-SHA256, >= v9.19)",
                    hashcat: Some(Hashcat::Mode(16501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^SCRAM\-SHA\-[0-9]{1,}\$[0-9]{1,}:[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "PostgreSQL SCRAM-SHA-256",
                    hashcat: Some(Hashcat::Mode(40055)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:md5:\d+\$.{0,256}\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-MD5 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:sha1:\d+\$.{0,256}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-SHA1 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:sha224:\d+\$.{0,256}\$[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-SHA224 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:sha256:\d+\$.{0,256}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-SHA256 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:sha384:\d+\$.{0,256}\$[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-SHA384 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2:sha512:\d+\$.{0,256}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug PBKDF2-HMAC-SHA512 (key = $salt)",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha224\$.{0,256}\$[a-f0-9]{56}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug SHA224 (HMAC-SHA224 (key = $salt))",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^sha384\$.{0,256}\$[a-f0-9]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug SHA384 (HMAC-SHA384 (key = $salt))",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^scrypt:\d+:\d+:\d+\$.{0,256}\$[a-f0-9]{128}$",
            true,
            vec![
                HashInfo {
                    name: "Python Werkzeug scrypt (scrypt (key = $salt))",
                    hashcat: None,
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2\$\d{1,6}\$[a-z0-9\/.=]+\$[a-z0-9\/.=]{27}$",
            true,
            vec![
                HashInfo {
                    name: "Python passlib (PBKDF2-HMAC-SHA1)",
                    hashcat: Some(Hashcat::Mode(40044)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$pbkdf2-sha512\$\d+\$[a-z0-9\/.=]+\$[a-z0-9\/.=]{86}$",
            true,
            vec![
                HashInfo {
                    name: "Python passlib (PBKDF2-HMAC-SHA512)",
                    hashcat: Some(Hashcat::Mode(40042)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^@S(?:,\d+)?@[a-z0-9+/=]{64,100}@[a-z0-9+/=]{16,60}$",
            true,
            vec![
                HashInfo {
                    name: "QNX 7 /etc/shadow (SHA512)",
                    hashcat: Some(Hashcat::Mode(40041)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$racf-kdfaes\$\*[^*]{0,8}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "RACF KDFAES",
                    hashcat: Some(Hashcat::Mode(14200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rc4\$104\$\d{1,3}\$[a-f0-9]{2,128}\$\d+\$[a-f0-9]{2,16}$",
            true,
            vec![
                HashInfo {
                    name: "RC4 104-bit DropN",
                    hashcat: Some(Hashcat::Mode(33502)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rc4\$40\$\d{1,3}\$[a-f0-9]{2,128}\$\d+\$[a-f0-9]{2,16}$",
            true,
            vec![
                HashInfo {
                    name: "RC4 40-bit DropN",
                    hashcat: Some(Hashcat::Mode(33500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$rc4\$72\$\d{1,3}\$[a-f0-9]{2,128}\$\d+\$[a-f0-9]{2,16}$",
            true,
            vec![
                HashInfo {
                    name: "RC4 72-bit DropN",
                    hashcat: Some(Hashcat::Mode(33501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{64}:[a-z0-9+/=]*$",
            true,
            vec![
                HashInfo {
                    name: "RSA Security Analytics / NetWitness (sha256)",
                    hashcat: Some(Hashcat::Mode(20712)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$radmin3\$[^*]{0,511}\*[a-f0-9]{64}\*[a-f0-9]{512}$",
            true,
            vec![
                HashInfo {
                    name: "Radmin3",
                    hashcat: Some(Hashcat::Mode(29200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{PBKDF2_SHA256\}[a-z0-9/+]+$",
            true,
            vec![
                HashInfo {
                    name: "RedHat 389-DS LDAP (PBKDF2-HMAC-SHA256)",
                    hashcat: Some(Hashcat::Mode(40025)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}(:[^:]+)?$",
            true,
            vec![
                HashInfo {
                    name: "Ruby on Rails Restful Auth (one round, no sitekey)",
                    hashcat: Some(Hashcat::Mode(27200)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "net-sha1",
                    hashcat: None,
                    john: Some("dynamic_40"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(lowercase($username).$pass)",
                    hashcat: None,
                    john: Some("dynamic_37"),
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "sha1(uppercase($username).:.$pass)",
                    hashcat: None,
                    john: Some("dynamic_35"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^.{1,40}\$[a-f0-9]{16}$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN B (BCODE) from RFC_READ_TABLE",
                    hashcat: Some(Hashcat::Mode(7701)),
                    john: Some("sapb"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^.{1,40}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN F/G (PASSCODE) from RFC_READ_TABLE",
                    hashcat: Some(Hashcat::Mode(7801)),
                    john: Some("sapg"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{x-isSHA256,\s\d{1,6}\}[a-z0-9\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN H (PWDSALTEDHASH) iSSHA-256",
                    hashcat: Some(Hashcat::Mode(40081)),
                    john: Some("saph"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{x-isSHA384,\s\d{1,6}\}[a-z0-9\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN H (PWDSALTEDHASH) iSSHA-384",
                    hashcat: Some(Hashcat::Mode(40082)),
                    john: Some("saph"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{x-isSHA512,\s\d{1,6}\}[a-z0-9\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "SAP CODVN H (PWDSALTEDHASH) iSSHA-512",
                    hashcat: Some(Hashcat::Mode(40078)),
                    john: Some("saph"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sip\$\*[^*]{0,512}\*[^*]{0,512}\*[^*]{0,116}\*[^*]{0,116}\*[^*]{0,246}\*[^*]{0,245}\*[^*]{0,246}\*[^*]{0,245}\*[^*]{1,1024}\*[^*]{0,1024}\*[^*]{0,1024}\*[^*]{0,1024}\*[^*]{3}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SIP digest authentication (MD5)",
                    hashcat: Some(Hashcat::Mode(11400)),
                    john: Some("sip"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$1\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-MD5-96",
                    hashcat: Some(Hashcat::Mode(25100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$0\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-MD5-96/HMAC-SHA1-96",
                    hashcat: Some(Hashcat::Mode(25000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$2\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-SHA1-96",
                    hashcat: Some(Hashcat::Mode(25200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$3\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-SHA224-128",
                    hashcat: Some(Hashcat::Mode(26700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$4\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-SHA256-192",
                    hashcat: Some(Hashcat::Mode(26800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$5\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-SHA384-256",
                    hashcat: Some(Hashcat::Mode(26900)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$SNMPv3\$6\$\d{1,8}\$[a-f0-9]{2,}\$[a-f0-9]{26,}\$[a-f0-9]{2,}$",
            true,
            vec![
                HashInfo {
                    name: "SNMPv3 HMAC-SHA512-384",
                    hashcat: Some(Hashcat::Mode(27300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^SQLCIPHER\*\d\*\d{1,6}\*[a-f0-9]{32}\*[a-f0-9]{32}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "SQLCipher",
                    hashcat: Some(Hashcat::Mode(24610)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\{ssha256\}[a-z0-9\/+]{43,}(?:[=]{1,2})?$",
            true,
            vec![
                HashInfo {
                    name: "SSHA-256 (Base64)",
                    hashcat: Some(Hashcat::Mode(1411)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ScryptKDF\.pm\$\d{1,5}\*\d\*\d\*[a-z0-9:\/+=]+\*[a-z0-9:\/+=]+$",
            true,
            vec![
                HashInfo {
                    name: "ScryptKDF",
                    hashcat: None,
                    john: Some("scrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r#"^S:"Config Passphrase"=02:[a-f0-9]{96,224}$"#,
            true,
            vec![
                HashInfo {
                    name: "SecureCRT MasterPassphrase v2",
                    hashcat: Some(Hashcat::Mode(31400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}:[a-f0-9]{1,64}$",
            true,
            vec![
                HashInfo {
                    name: "Simpla CMS - md5($salt.$pass.md5($pass))",
                    hashcat: Some(Hashcat::Mode(40051)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$stellar\$[a-z0-9+/=]{24}\$[a-z0-9+/=]{16}\$[a-z0-9+/=]{96}$",
            true,
            vec![
                HashInfo {
                    name: "Stargazer Stellar Wallet XLM",
                    hashcat: Some(Hashcat::Mode(25500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{10}$",
            true,
            vec![
                HashInfo {
                    name: "Stuffit5",
                    hashcat: Some(Hashcat::Mode(24700)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$teamspeak\$[0-9]{1,}\$[A-Za-z0-9+/=]{28}\$[A-Za-z0-9+/=]{1,}$",
            true,
            vec![
                HashInfo {
                    name: "Teamspeak 3 (channel hash)",
                    hashcat: Some(Hashcat::Mode(28300)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[A-Za-z0-9+/=]{172}$",
            true,
            vec![
                HashInfo {
                    name: "Terra Station Wallet (AES256-CBC(PBKDF2($pass)))",
                    hashcat: Some(Hashcat::Mode(29600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$truecrypt\$[a-f0-9]{128}\$[a-f0-9]{896}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29312)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1024 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29342)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29313)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1536 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29343)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29311)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 512 bit + boot-mode",
                    hashcat: Some(Hashcat::Mode(29341)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29322)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29323)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29321)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 1024 bit",
                    hashcat: Some(Hashcat::Mode(29332)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 1536 bit",
                    hashcat: Some(Hashcat::Mode(29333)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 512 bit",
                    hashcat: Some(Hashcat::Mode(29331)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6212)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1024 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(6242)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6213)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 1536 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(6243)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6211)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 512 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(6241)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6222)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6223)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6221)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6232)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6233)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(6231)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13712)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1024 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13742)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13713)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 1536 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13743)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13711)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt RIPEMD160 + XTS 512 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13741)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13752)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1024 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13762)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13753)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 1536 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13763)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13751)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA256 + XTS 512 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13761)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13722)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13723)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt SHA512 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13721)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13772)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1024 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13782)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13773)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 1536 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13783)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13771)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Streebog-512 + XTS 512 bit + boot-mode (legacy)",
                    hashcat: Some(Hashcat::Mode(13781)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 1024 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13732)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 1536 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13733)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "VeraCrypt Whirlpool + XTS 512 bit (legacy)",
                    hashcat: Some(Hashcat::Mode(13731)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_RIPEMD_160\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 256 bit",
                    hashcat: None,
                    john: Some("tc_ripemd160"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_RIPEMD_160_BOOT\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt RIPEMD160 + XTS 256 bit + boot-mode",
                    hashcat: None,
                    john: Some("tc_ripemd160boot"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_SHA_512\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt SHA512 + XTS 256 bit",
                    hashcat: None,
                    john: Some("tc_sha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^truecrypt_WHIRLPOOL\$[a-f0-9]{1024}$",
            true,
            vec![
                HashInfo {
                    name: "TrueCrypt Whirlpool + XTS 256 bit",
                    hashcat: None,
                    john: Some("tc_sha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vmx\$0\$\d{1,9}\$[a-f0-9]{32}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "VMware VMX (PBKDF2-HMAC-SHA1 + AES-256-CBC)",
                    hashcat: Some(Hashcat::Mode(27400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vbk\$\*[a-f0-9]{128}\*\d{1,10}\*[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "Veeam VBK",
                    hashcat: Some(Hashcat::Mode(31200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vbox\$0\$\d{1,9}\$[a-f0-9]{64}\$\d{1,2}\$[a-f0-9]{64}\$\d{1,9}\$[a-f0-9]{64}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "VirtualBox (PBKDF2-HMAC-SHA256 & AES-128-XTS)",
                    hashcat: Some(Hashcat::Mode(27500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$vbox\$0\$\d{1,9}\$[a-f0-9]{64}\$\d{1,2}\$[a-f0-9]{128}\$\d{1,9}\$[a-f0-9]{64}\$[a-f0-9]{64}$",
            true,
            vec![
                HashInfo {
                    name: "VirtualBox (PBKDF2-HMAC-SHA256 & AES-256-XTS)",
                    hashcat: Some(Hashcat::Mode(27600)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "WPA-EAPOL-PBKDF2",
                    hashcat: Some(Hashcat::Mode(2500)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "WPA-EAPOL-PMK",
                    hashcat: Some(Hashcat::Mode(2501)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(?:[a-f0-9]{32}\*[a-f0-9]{12}\*[a-f0-9]{12}\*[a-f0-9]{0,64})|(?:WPA\*[a-f0-9]{2}\*[a-f0-9]{32}\*[a-f0-9]{12}\*[a-f0-9]{12}\*[a-f0-9]{0,64}\*[a-f0-9]{0,64}\*[a-f0-9]{0,512}\*[a-f0-9]{0,2})$",
            true,
            vec![
                HashInfo {
                    name: "WPA-PMK-PMKID+EAPOL",
                    hashcat: Some(Hashcat::Mode(22001)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}[*:][a-f0-9]{12}[*:][a-f0-9]{12}[*:][a-f0-9]{0,64}$",
            true,
            vec![
                HashInfo {
                    name: "WPA-PMKID-PBKDF2",
                    hashcat: Some(Hashcat::Mode(16800)),
                    john: Some("wpapsk-pmk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{32}[*:][a-f0-9]{12}[*:][a-f0-9]{12}$",
            true,
            vec![
                HashInfo {
                    name: "WPA-PMKID-PMK",
                    hashcat: Some(Hashcat::Mode(16801)),
                    john: Some("wpapsk-pmk"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^pbkdf2\(\d{1,8},20,sha512\)\$.{0,256}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "Web2py (PBKDF2-HMAC-SHA512)",
                    hashcat: Some(Hashcat::Mode(40050)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$WINHELLO\$\*SHA512\*10000\*[a-f0-9]{8}\*[a-f0-9]{128}\*[a-f0-9]{128}\*[a-f0-9]{64}\*[a-f0-9]{1384}\*[a-f0-9]{34}$",
            true,
            vec![
                HashInfo {
                    name: "Windows Hello PIN/Password",
                    hashcat: Some(Hashcat::Mode(28100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$wp\$2[abxy]\$\d{2}\$[a-z0-9\/.=]{53}$",
            true,
            vec![
                HashInfo {
                    name: "Wordpress bcrypt(hmac-sha384($pass))",
                    hashcat: Some(Hashcat::Mode(35500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$xmpp-scram\$\d\$\d{1,8}\$\d{1,8}\$[a-f0-9]{0,512}\$[a-f0-9]{40}$",
            true,
            vec![
                HashInfo {
                    name: "XMPP SCRAM PBKDF2-SHA1",
                    hashcat: Some(Hashcat::Mode(40052)),
                    john: Some("xmpp-scram"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bfe\$\d\$\d\$[a-f0-9]{32}$",
            true,
            vec![
                HashInfo {
                    name: "bcrypt file encryption (.bfe)",
                    hashcat: Some(Hashcat::Mode(44800)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$bcrypt-sha256\$v=2,t=2b,r=\d{1,2}\$[a-z0-9/.]{22}\$[a-z0-9/.]{31}$",
            true,
            vec![
                HashInfo {
                    name: "bcrypt(HMAC-SHA256($pass)) / bcryptsha256 v2",
                    hashcat: Some(Hashcat::Mode(30601)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^(\$2[abxy]|\$2)\$\d{2}\$[a-z0-9\/.=]{53}$",
            true,
            vec![
                HashInfo {
                    name: "bcrypt(md5($pass)) / bcryptmd5",
                    hashcat: Some(Hashcat::Mode(25600)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "bcrypt(sha1($pass)) / bcryptsha1",
                    hashcat: Some(Hashcat::Mode(25800)),
                    john: None,
                    extended: false,
                    description: None,
                },
                HashInfo {
                    name: "bcrypt(sha512($pass)) / bcryptsha512",
                    hashcat: Some(Hashcat::Mode(28400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gocryptfs\$\d\*\d\*\d{1,7}\*\d{1,3}\*\d{1,3}\*[a-f0-9]{64}\*[a-f0-9]{120,128}$",
            true,
            vec![
                HashInfo {
                    name: "gocryptfs",
                    hashcat: Some(Hashcat::Mode(37200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gy\$[.\/a-z0-9]+\$[.\/a-z0-9]{0,86}\$[.\/a-z0-9]{43}$",
            true,
            vec![
                HashInfo {
                    name: "gost-yescrypt",
                    hashcat: Some(Hashcat::Mode(36200)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$gost12512hash\$(?:rounds=\d+\$)?[a-z0-9\/.=]{0,16}\$[a-z0-9\/.=]{86}$",
            true,
            vec![
                HashInfo {
                    name: "gost12512crypt [$gost12512hash$] (Unix)",
                    hashcat: Some(Hashcat::Mode(35600)),
                    john: Some("streebog512crypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$uido\$[a-f0-9]{32}\$[a-f0-9]{40}\$\d{1,7}\$[a-f0-9]{80}$",
            true,
            vec![
                HashInfo {
                    name: "iPhone passcode (UID key + System Keybag)",
                    hashcat: Some(Hashcat::Mode(26500)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$ml\$\d{1,6}\$[a-f0-9]{64}\$[a-f0-9]{128,256}$",
            true,
            vec![
                HashInfo {
                    name: "macOS v10.8+ (PBKDF2-HMAC-SHA512)",
                    hashcat: Some(Hashcat::Mode(40018)),
                    john: Some("pbkdf2-hmac-sha512"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^(?:P![a-z0-9_-]{118}|P![a-z0-9_-]{139})$",
            true,
            vec![
                HashInfo {
                    name: "mega.nz password-protected link (PBKDF2-HMAC-SHA512)",
                    hashcat: Some(Hashcat::Mode(33400)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$monero\$(0)\*[a-f0-9]{32,4096}$",
            true,
            vec![
                HashInfo {
                    name: "monero Wallet",
                    hashcat: None,
                    john: Some("monero"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$7\$[.\/\\a-z0-9]{11,97}\$[.\/a-z0-9]{43}$",
            true,
            vec![
                HashInfo {
                    name: "scrypt Crypt",
                    hashcat: Some(Hashcat::Mode(36300)),
                    john: Some("scrypt"),
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            "^[a-f0-9]{40}:[a-f0-9]+:[a-f0-9]+$",
            true,
            vec![
                HashInfo {
                    name: "sha1($salt.sha1(utf16le($username).':'.utf16le($pass)))",
                    hashcat: Some(Hashcat::Mode(29000)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),
        p(
            r"^\$sm3\$.{0,20}\$[a-z0-9/.]{43}$",
            true,
            vec![
                HashInfo {
                    name: "sm3crypt, SM3 (Unix)",
                    hashcat: Some(Hashcat::Mode(35100)),
                    john: None,
                    extended: false,
                    description: None,
                },
            ],
        ),

    ]
});

#[cfg(test)]
mod tests {
    use super::*;

    fn names(chash: &str, extreme: bool) -> Vec<&'static str> {
        PROTOTYPES
            .iter()
            .filter(|p| match extreme {
                false => p.is_match(chash),
                true => p.is_match_anywhere(chash),
            })
            .flat_map(|p| p.modes.iter().map(|m| m.name))
            .collect()
    }

    #[test]
    fn same_size_as_python() {
        // 213 prototypes and 388 hash types of name_that_hash/hashes.py, plus the 324
        // prototypes and 831 hash types of hashcat and John the Ripper that it lacked, plus
        // the 203 prototypes and 334 hash types of the other identifier that it lacked
        assert_eq!(PROTOTYPES.len(), 740);
        assert_eq!(
            PROTOTYPES.iter().map(|p| p.modes.len()).sum::<usize>(),
            1553
        );
        assert_eq!(PROTOTYPES.iter().filter(|p| !p.ignore_case).count(), 4);
    }

    // Expected values are what name-that-hash 1.11.0 (Python) gives
    #[test]
    fn matches_like_python() {
        let md5 = "5f4dcc3b5aa765d61d8327deb882cf99";
        assert_eq!(names(md5, false)[..3], ["MD5", "MD4", "Double MD5"]);
        assert_eq!(
            names(&md5.to_uppercase(), false)[..3],
            ["MD5", "MD4", "Double MD5"]
        );
        // re.match anchors only at the start; findall (--extreme) searches anywhere
        let x = format!("x{md5}");
        assert_eq!(
            names(&x, false),
            [
                "BigCrypt",
                "Bitcoin WIF private key (P2PKH), compressed",
                "Bitcoin WIF private key (P2PKH), uncompressed",
                "Bitcoin raw private key (P2PKH), compressed",
                "Bitcoin raw private key (P2PKH), uncompressed",
            ]
        );
        assert_eq!(
            names(&x, true),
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
        // literal braces, escaped for `regex`
        assert_eq!(
            names("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=", false),
            ["SHA-1(Base64)", "Netscape LDAP SHA"]
        );
        // Python's IGNORECASE reads İ and ı as i
        let des = ["DES(Unix)", "Traditional DES", "DEScrypt", "BigCrypt"];
        assert_eq!(names("abcdefgh\u{131}jkl.", false), des);
        assert_eq!(names("abcdefgh\u{130}jkl.", false), des);
    }

    #[test]
    fn prefilter_skips_what_cannot_match() {
        let hex4 = p("^[a-f0-9]{4}$", true, vec![]);
        assert!(hex4.prefilter.may_match("abcd", false));
        assert!(!hex4.prefilter.may_match("abc", false));
        assert!(!hex4.prefilter.may_match("abcde", false));
        // --extreme searches anywhere, so a longer text can still hold a match
        let hex4_start = p("^[a-f0-9]{4}", true, vec![]);
        assert!(hex4_start.prefilter.may_match("abcdxxxx", false));
        assert!(hex4_start.prefilter.may_match("xabcdx", true));
        // anchored at both ends, a match is the whole text even with --extreme
        assert!(!hex4.prefilter.may_match("xabcdx", true));
        let prefix = p(r"^\$2[aby]\$", true, vec![]);
        assert!(prefix.prefilter.may_match("$2y$12$", false));
        assert!(!prefix.prefilter.may_match("5f4dcc3b", false));
        // a prefix only rules out --extreme when the pattern is anchored at the start
        let anywhere = p(r"abc", true, vec![]);
        assert!(anywhere.prefilter.may_match("xabc", true));
        assert!(!anywhere.prefilter.may_match("xabc", false));
    }

    #[test]
    fn yescrypt_keeps_its_hashcat_note() {
        let yescrypt = PROTOTYPES
            .iter()
            .flat_map(|p| &p.modes)
            .find(|m| m.name == "yescrypt")
            .unwrap();
        assert_eq!(
            yescrypt.hashcat,
            Some(Hashcat::Text("Not yet supported, see notes in summary."))
        );
    }
}
