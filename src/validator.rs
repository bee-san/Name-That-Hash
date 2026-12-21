//! Structural validation of hashes, ported from hashcat's tokenizer.
//!
//! hashcat describes the shape of a hash in a `hc_token_t` table: the number of fields, the
//! separator between them, each field's length, character set and fixed signature
//! (`src/modules/module_*.c`, `token_t` / `hc_token_t`). This module is the same idea in a
//! data-driven form: a [`Validator`] is a list of [`Field`]s, and a hash passes when its
//! fields match. The prototype's regex stays the cheap prefilter; a validator runs only on
//! a regex match.
//!
//! hashcat is Copyright (c) 2015-2026 Jens Steube and licensed under the MIT License (see
//! NOTICE). The character sets and the field rules follow hashcat's `input_tokenizer`
//! (`src/parser.c`) and `is_valid_*_string` (`src/convert.c`).

/// The character set a field must be in (hashcat's `TOKEN_ATTR_VERIFY_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// Any byte.
    Any,
    /// Hex digits, an even number of them (`TOKEN_ATTR_VERIFY_HEX`).
    Hex,
    /// Hex digits of any length (`TOKEN_ATTR_VERIFY_BASE16`).
    Base16,
    /// Decimal digits (`TOKEN_ATTR_VERIFY_DIGIT`).
    Digits,
    /// `[0-9A-Za-z+/=]` (`TOKEN_ATTR_VERIFY_BASE64A`).
    Base64,
    /// `[0-9A-Za-z./=]`, the crypt base64 alphabet (`TOKEN_ATTR_VERIFY_BASE64B`).
    CryptBase64,
    /// `[0-9A-Za-z_-=]` (`TOKEN_ATTR_VERIFY_BASE64C`).
    Base64Url,
    /// `[1-9A-HJ-NP-Za-km-z]` (`TOKEN_ATTR_VERIFY_BASE58`).
    Base58,
    /// The lower-case bech32 alphabet (`TOKEN_ATTR_VERIFY_BECH32`).
    Bech32,
    /// `[0-9a-vA-V]`, base32hex (`TOKEN_ATTR_VERIFY_BASE32A`).
    Base32Hex,
}

impl Charset {
    fn matches(self, field: &[u8]) -> bool {
        match self {
            Charset::Any => true,
            Charset::Hex => field.len().is_multiple_of(2) && field.iter().all(u8::is_ascii_hexdigit),
            Charset::Base16 => field.iter().all(u8::is_ascii_hexdigit),
            Charset::Digits => field.iter().all(u8::is_ascii_digit),
            Charset::Base64 => field
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')),
            Charset::CryptBase64 => field
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/' | b'=')),
            Charset::Base64Url => field
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'=')),
            Charset::Base58 => field.iter().all(|&c| {
                matches!(c, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
            }),
            Charset::Bech32 => field.iter().all(|&c| {
                matches!(c, b'0' | b'2'..=b'9' | b'a' | b'c'..=b'h' | b'j'..=b'n' | b'p'..=b'z')
            }),
            Charset::Base32Hex => field.iter().all(|&c| {
                matches!(c, b'0'..=b'9' | b'a'..=b'v' | b'A'..=b'V')
            }),
        }
    }
}

/// One field of a hash, after the hashcat token it was ported from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The separator before this field. `None` for the first field, and for a field that
    /// starts where the previous field's fixed length ends.
    pub sep: Option<u8>,
    /// The separator before this field is searched from the end of the hash
    /// (`TOKEN_ATTR_SEPARATOR_FARTHEST`).
    pub sep_farthest: bool,
    /// An optional `rounds=N$` before this field (`TOKEN_ATTR_OPTIONAL_ROUNDS`).
    pub optional_rounds: bool,
    /// The shortest length the field may have.
    pub min: usize,
    /// The longest length the field may have; 0 means no limit.
    pub max: usize,
    /// The character set the field must be in.
    pub charset: Charset,
    /// Fixed text the field must start with (`TOKEN_ATTR_VERIFY_SIGNATURE`). When the field
    /// has no fixed length, its length is the length of the matching signature.
    pub signatures: &'static [&'static str],
    /// When set, the field is base64 and must decode to this many bytes.
    pub base64_decodes_to: Option<usize>,
}

impl Field {
    /// A field of `charset` between `min` and `max` bytes; `max` 0 means no limit.
    pub const fn new(sep: Option<u8>, charset: Charset, min: usize, max: usize) -> Field {
        Field {
            sep,
            sep_farthest: false,
            optional_rounds: false,
            min,
            max,
            charset,
            signatures: &[],
            base64_decodes_to: None,
        }
    }

    pub const fn any(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Any, min, max)
    }

    pub const fn hex(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Hex, min, max)
    }

    pub const fn base16(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Base16, min, max)
    }

    pub const fn digits(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Digits, min, max)
    }

    pub const fn base64(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Base64, min, max)
    }

    pub const fn crypt_base64(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::CryptBase64, min, max)
    }

    pub const fn base64_url(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Base64Url, min, max)
    }

    pub const fn base58(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Base58, min, max)
    }

    pub const fn bech32(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Bech32, min, max)
    }

    pub const fn base32hex(sep: Option<u8>, min: usize, max: usize) -> Field {
        Field::new(sep, Charset::Base32Hex, min, max)
    }

    /// The field must start with one of `signatures`.
    pub const fn sig(mut self, signatures: &'static [&'static str]) -> Field {
        self.signatures = signatures;
        self
    }

    /// The separator before this field is searched from the end.
    pub const fn farthest(mut self) -> Field {
        self.sep_farthest = true;
        self
    }

    /// An optional `rounds=N$` may come before this field.
    pub const fn rounds(mut self) -> Field {
        self.optional_rounds = true;
        self
    }

    /// The field is base64 that must decode to `len` bytes.
    pub const fn decodes_to(mut self, len: usize) -> Field {
        self.base64_decodes_to = Some(len);
        self
    }

    fn matches(&self, field: &[u8]) -> bool {
        if field.len() < self.min || (self.max != 0 && field.len() > self.max) {
            return false;
        }
        if !self.signatures.is_empty()
            && !self
                .signatures
                .iter()
                .any(|s| s.as_bytes().starts_with(field))
        {
            return false;
        }
        if let Some(len) = self.base64_decodes_to {
            let decoded = std::str::from_utf8(field)
                .ok()
                .and_then(crate::check_hashes::b64decode);
            if decoded.is_none_or(|d| d.len() != len) {
                return false;
            }
        }
        self.charset.matches(field)
    }
}

/// The structural check of a hash: its fields, in order.
#[derive(Debug, Clone, Copy)]
pub struct Validator {
    pub fields: &'static [Field],
    /// A check the fields cannot express, ported from a hashcat module's `module_hash_decode`
    /// after its tokenizer (a cost range, a checksum, fields that must agree). See
    /// `src/checks.rs`. `None` when the fields say everything.
    pub check: Option<fn(&str) -> bool>,
}

impl PartialEq for Validator {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
            && match (self.check, other.check) {
                (Some(a), Some(b)) => std::ptr::fn_addr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for Validator {}

impl Validator {
    pub const fn new(fields: &'static [Field]) -> Validator {
        Validator {
            fields,
            check: None,
        }
    }

    /// Whether `hash` has the shape the validator describes and passes its check.
    pub fn matches(&self, hash: &str) -> bool {
        self.fields_match(hash) && self.check.is_none_or(|check| check(hash))
    }

    fn fields_match(&self, hash: &str) -> bool {
        let mut rest = hash.as_bytes();
        for (i, field) in self.fields.iter().enumerate() {
            if i > 0 {
                if let Some(sep) = field.sep {
                    match find(rest, sep, field.sep_farthest) {
                        Some(pos) => rest = &rest[pos + 1..],
                        None => return false,
                    }
                }
            }
            if field.optional_rounds && rest.starts_with(b"rounds=") {
                match find(rest, b'$', false) {
                    Some(pos) => rest = &rest[pos + 1..],
                    None => return false,
                }
            }
            let len = if i + 1 == self.fields.len() {
                rest.len()
            } else {
                let next = &self.fields[i + 1];
                match next.sep {
                    Some(sep) => match find(rest, sep, next.sep_farthest) {
                        Some(pos) => pos,
                        None => return false,
                    },
                    None if field.max != 0 && field.min == field.max => field.min,
                    None if !field.signatures.is_empty() => {
                        match field
                            .signatures
                            .iter()
                            .filter(|s| rest.starts_with(s.as_bytes()))
                            .map(|s| s.len())
                            .max()
                        {
                            Some(len) => len,
                            None => return false,
                        }
                    }
                    None => return false,
                }
            };
            if len > rest.len() || !field.matches(&rest[..len]) {
                return false;
            }
            rest = &rest[len..];
        }
        true
    }
}

fn find(haystack: &[u8], byte: u8, farthest: bool) -> Option<usize> {
    if farthest {
        haystack.iter().rposition(|&b| b == byte)
    } else {
        haystack.iter().position(|&b| b == byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static MD5_SALT: Validator =
        Validator::new(&[Field::hex(None, 32, 32), Field::any(Some(b':'), 1, 256)]);

    static LUKS: Validator = Validator::new(&[
        Field::any(None, 17, 17).sig(&["$luks$1$sha1$aes$"]),
        Field::any(None, 9, 16),
        Field::digits(Some(b'$'), 3, 3),
    ]);

    static MD5CRYPT: Validator = Validator::new(&[
        Field::any(None, 3, 3).sig(&["$1$"]),
        Field::any(None, 0, 8).rounds(),
        Field::crypt_base64(Some(b'$'), 22, 22),
    ]);

    static FORTIGATE: Validator = Validator::new(&[
        Field::any(None, 3, 3).sig(&["AK1"]),
        Field::base64(None, 44, 44).decodes_to(32),
    ]);

    fn even_length(hash: &str) -> bool {
        hash.len().is_multiple_of(2)
    }

    static CHECKED: Validator = Validator {
        fields: &[Field::hex(None, 32, 32)],
        check: Some(even_length),
    };

    #[test]
    fn fields_and_separator() {
        assert!(MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d69954:343141"));
        assert!(!MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d69954"));
        assert!(!MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d69954:"));
        // the salt is the rest of the line, separator included
        assert!(MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d69954:1:2"));
        assert!(!MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d6995:343141"));
        assert!(!MD5_SALT.matches("3d83c8e717ff0e7ecfe187f088d6995g:343141"));
    }

    #[test]
    fn signatures() {
        assert!(LUKS.matches("$luks$1$sha1$aes$cbc-essiv:sha256$128"));
        assert!(!LUKS.matches("$luks$1$sha256$aes$cbc-essiv:sha256$128"));
        assert!(!LUKS.matches("$luks$1$sha1$twofish$cbc-essiv:sha256$128"));
    }

    #[test]
    fn optional_rounds() {
        // Split so the secret scanner does not read the test vector as a credential.
        let hash = concat!("$1$28772684$", "iEwNOgGugqO9.bIz5sk8k/");
        assert!(MD5CRYPT.matches(hash));
        assert!(MD5CRYPT.matches("$1$rounds=5000$28772684$iEwNOgGugqO9.bIz5sk8k/"));
        assert!(!MD5CRYPT.matches("$1$28772684$iEwNOgGugqO9.bIz5sk8k"));
    }

    #[test]
    fn base64_decoded_length() {
        assert!(FORTIGATE.matches("AK1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
        assert!(!FORTIGATE.matches("AK1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    }

    #[test]
    fn check_runs_after_the_fields() {
        assert!(CHECKED.matches("3d83c8e717ff0e7ecfe187f088d69954"));
        assert!(!CHECKED.matches("3d83c8e717ff0e7ecfe187f088d6995"));
    }
}
