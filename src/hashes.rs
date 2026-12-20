//! The hash types Name That Hash knows: the port of `name_that_hash/hashes.py`.
//!
//! Every [`Prototype`] is a regex and the hash types ([`HashInfo`]) a hash matching it can
//! be, in the order of the Python list (the order is the output order).

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};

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
    pub regex: Regex,
    /// Python compiled the regex with `re.IGNORECASE` (all but the four KeePass ones).
    pub ignore_case: bool,
    pub modes: Vec<HashInfo>,
}

impl Prototype {
    /// Python's `prototype.regex.match(chash)`: a match starting at the beginning of `chash`.
    ///
    /// The leftmost match starts at 0 whenever any match starting at 0 exists, so this is
    /// `re.match` without an anchored copy of every regex.
    pub fn is_match(&self, chash: &str) -> bool {
        self.regex
            .find(&self.fold(chash))
            .is_some_and(|m| m.start() == 0)
    }

    /// Python's `prototype.regex.findall(chash)` being non-empty (`--extreme`): a match
    /// anywhere in `chash`.
    pub fn is_match_anywhere(&self, chash: &str) -> bool {
        self.regex.is_match(&self.fold(chash))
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

fn p(pattern: &str, ignore_case: bool, modes: Vec<HashInfo>) -> Prototype {
    let regex = RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        // Some patterns repeat up to 2720 times; the default limit is too small for them
        .size_limit(1 << 26)
        .build()
        .expect("every hash regex compiles");
    Prototype {
        regex,
        ignore_case,
        modes,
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
        assert_eq!(PROTOTYPES.len(), 213);
        assert_eq!(PROTOTYPES.iter().map(|p| p.modes.len()).sum::<usize>(), 388);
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
        assert_eq!(names(&x, false), ["BigCrypt"]);
        assert_eq!(names(&x, true), ["Haval-128", "RIPEMD-128", "BigCrypt"]);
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
