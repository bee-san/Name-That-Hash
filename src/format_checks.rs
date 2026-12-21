//! Checks that go further than hashcat: format rules hashcat's parser does not enforce.
//!
//! `src/checks.rs` holds what hashcat's `module_hash_decode` checks. The functions here come
//! from the format's own specification or from what the reference implementation always
//! produces: an embedded checksum, the padding bits of a base64 encoding, the parameter
//! limits of a KDF, a header field a standard requires. Each function names its source. A
//! check here must only reject strings the format can never produce; nothing that guesses.

use crate::checks;

/// The crypt(3) base64 alphabet, in value order.
const CRYPT64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// The bcrypt base64 alphabet, in value order (OpenBSD `lib/libc/crypt/bcrypt.c`,
/// `Base64Code`).
const BCRYPT64: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Whether `c` is in `alphabet` and its value has the low `bits` bits clear: the last
/// character of a base64 encoding whose bit length is not a multiple of 6 carries zero
/// padding bits.
fn padding_clear(alphabet: &[u8], c: u8, bits: u32) -> bool {
    alphabet
        .iter()
        .position(|&a| a == c)
        .is_some_and(|value| value % (1 << bits) == 0)
}

/// `hash` is `tag` (optional, any case) followed by exactly `len` hex digits.
fn tagged_hex(hash: &str, tag: &str, len: usize) -> bool {
    let digest = match hash.get(..tag.len()) {
        Some(prefix) if prefix.eq_ignore_ascii_case(tag) => &hash[tag.len()..],
        _ => hash,
    };
    digest.len() == len && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// HAVAL-128: a 128-bit digest, 32 hex digits (Zheng, Pieprzyk and Seberry, "HAVAL - A
/// One-Way Hashing Algorithm with Variable Length of Output", 1992). The prototype's regex
/// takes 32 to 64 hex digits.
pub fn haval128(hash: &str) -> bool {
    tagged_hex(hash, "$haval$", 32)
}

/// RIPEMD-128: a 128-bit digest, 32 hex digits (Dobbertin, Bosselaers and Preneel,
/// "RIPEMD-160: A Strengthened Version of RIPEMD", 1996, section 6). The prototype's regex
/// takes 32 to 40 hex digits; 40 is RIPEMD-160.
pub fn ripemd128(hash: &str) -> bool {
    tagged_hex(hash, "$ripemd$", 32)
}

/// DES-based crypt with more than one block (BigCrypt, Crypt16): a 2-character salt, then
/// 11 characters for each 64-bit DES output block. 11 characters hold 66 bits, so the last
/// character of every block carries two zero padding bits and is one of
/// `.26AEIMQUYcgkosw` (crypt(3)'s DES encoding, as FreeSec's `crypt-des.c` writes it; the
/// single-block descrypt regex already has this rule).
pub fn des_crypt_blocks(hash: &str) -> bool {
    let bytes = hash.as_bytes();
    if bytes.len() < 13 || !(bytes.len() - 2).is_multiple_of(11) {
        return false;
    }
    if !bytes.iter().all(|c| CRYPT64.contains(c)) {
        return false;
    }
    bytes[2..]
        .chunks(11)
        .all(|block| padding_clear(CRYPT64, block[10], 2))
}

/// Cisco IOS type 7: two decimal digits (the offset into the XOR key, written with `%02d`),
/// then one byte per two hex digits. An odd length or a non-digit offset is not a type 7
/// string.
pub fn cisco_type7(hash: &str) -> bool {
    let bytes = hash.as_bytes();
    bytes.len() >= 4
        && bytes.len().is_multiple_of(2)
        && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[2..].iter().all(u8::is_ascii_hexdigit)
}

/// The padding bits of a bcrypt salt and hash. bcrypt encodes a 16-byte salt in 22
/// characters (132 bits, so 4 padding bits) and the first 23 bytes of its output in 31
/// characters (186 bits, 2 padding bits); OpenBSD's `bcrypt.c` (`encode_base64`) and
/// crypt_blowfish (`BF_encode`) write those bits as zero, and both re-encode the salt from
/// its 16 decoded bytes, so a hash they output always ends its salt in `.Oeu` and its hash in
/// one of `.CGKOSWaeimquy26`.
fn bcrypt_padding(salt: &[u8], digest: &[u8]) -> bool {
    salt.len() == 22
        && digest.len() == 31
        && padding_clear(BCRYPT64, salt[21], 4)
        && padding_clear(BCRYPT64, digest[30], 2)
}

/// The last 53 characters of a `$2?$NN$<salt><hash>` string.
fn bcrypt_tail(hash: &str) -> bool {
    let bytes = hash.as_bytes();
    bytes.len() >= 53 && {
        let tail = &bytes[bytes.len() - 53..];
        bcrypt_padding(&tail[..22], &tail[22..])
    }
}

/// bcrypt (hashcat mode 3200): hashcat's cost check plus the padding bits.
pub fn bcrypt(hash: &str) -> bool {
    checks::bcrypt_cost(hash) && bcrypt_tail(hash)
}

/// The bcrypt-based formats that end in the 53-character salt and hash (Django's bcrypt
/// wrappers, bcrypt of a pre-hash, WordPress' `$wp$`).
pub fn bcrypt_suffix(hash: &str) -> bool {
    bcrypt_tail(hash)
}

/// passlib's `$bcrypt-sha256$`: the salt and the hash are separate `$` fields.
pub fn bcrypt_sha256_passlib(hash: &str) -> bool {
    let mut fields = hash.rsplit('$');
    let (Some(digest), Some(salt)) = (fields.next(), fields.next()) else {
        return false;
    };
    bcrypt_padding(salt.as_bytes(), digest.as_bytes())
}

/// The number of bytes unpadded standard base64 of `s` decodes to, if `s` is that.
fn b64_unpadded_len(s: &str) -> Option<usize> {
    let valid = s
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/');
    (valid && s.len() % 4 != 1).then_some(s.len() * 6 / 8)
}

/// Argon2 in the PHC string format: `$argon2{d,i,id}$v=V$m=M,t=T,p=P$salt$hash`. The limits
/// are the reference implementation's (`include/argon2.h` of phc-winner-argon2, and RFC 9106
/// section 3.1): version 0x10 or 0x13 (16 or 19), at least 1 pass, 1 to 2^24-1 lanes, at
/// least 8 KiB of memory per lane (`ARGON2_MIN_MEMORY` is `2 * ARGON2_SYNC_POINTS` blocks
/// per lane, and `m < 8 * p` is `ARGON2_MEMORY_TOO_LITTLE`), a salt of at least 8 bytes and
/// an output of at least 4 bytes. Salt and hash are unpadded base64 (`src/encoding.c`).
pub fn argon2(hash: &str) -> bool {
    let fields: Vec<&str> = hash.split('$').collect();
    let [_, _, version, params, salt, digest] = fields.as_slice() else {
        return false;
    };
    let version_ok = version
        .strip_prefix("v=")
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|v| v == 16 || v == 19);
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for param in params.split(',') {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let value = value.parse::<u64>().ok();
        match key {
            "m" => m = value,
            "t" => t = value,
            "p" => p = value,
            _ => return false,
        }
    }
    let (Some(m), Some(t), Some(p)) = (m, t, p) else {
        return false;
    };
    version_ok
        && t >= 1
        && (1..=0x00ff_ffff).contains(&p)
        && m >= 8 * p
        && b64_unpadded_len(salt).is_some_and(|len| len >= 8)
        && b64_unpadded_len(digest).is_some_and(|len| len >= 4)
}

/// JWT: hashcat's check (module_16500.c), and the JOSE header must have an `alg` member.
/// RFC 7515 section 4.1.1: "This Header Parameter MUST be present".
pub fn jwt(hash: &str) -> bool {
    checks::jwt(hash)
        && hash
            .split('.')
            .next()
            .and_then(checks::base64url_decode)
            .is_some_and(|header| checks::json_object_keys(&header).iter().any(|k| k == "alg"))
}

/// Base58Check (Bitcoin's address and key encoding, Bitcoin wiki "Base58Check encoding"):
/// the payload, then the first four bytes of SHA-256(SHA-256(payload)). `len` is the decoded
/// length including the checksum.
fn base58check(hash: &str, len: usize) -> Option<Vec<u8>> {
    let bytes = checks::base58_decode(hash)?;
    if bytes.len() != len {
        return None;
    }
    let (payload, checksum) = bytes.split_at(len - 4);
    let digest = checks::sha256(&checks::sha256(payload));
    (checksum == &digest[..4]).then_some(bytes)
}

/// A Base58Check address of a Bitcoin-derived coin: a version byte, a 20-byte hash and the
/// checksum, 25 bytes. The version byte differs by coin and network, so it is not checked.
pub fn base58check_address(hash: &str) -> bool {
    base58check(hash, 25).is_some()
}

/// An uncompressed WIF private key: a version byte, the 32-byte key and the checksum, 37
/// bytes (Bitcoin wiki "Wallet import format"). The version byte differs by coin.
pub fn base58check_wif(hash: &str) -> bool {
    base58check(hash, 37).is_some()
}

/// BIP38 without EC multiplication (BIP-0038, "Encryption when EC multiply flag is not
/// used"): a 39-byte payload starting `0x01 0x42`, with a flag byte of `0xc0` or `0xe0`
/// (compressed), in Base58Check (43 bytes with the checksum).
pub fn bip38(hash: &str) -> bool {
    base58check(hash, 43).is_some_and(|bytes| {
        bytes[0] == 0x01 && bytes[1] == 0x42 && matches!(bytes[2], 0xc0 | 0xe0)
    })
}

/// The Bech32 checksum (BIP-0173, "Checksum"), for a lower-case address.
fn bech32_polymod(hrp: &str, data: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    let values = hrp
        .bytes()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|c| c & 31))
        .chain(data.iter().copied());
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// A P2WPKH address (BIP-0173): human-readable part `bc`, witness version 0, a 20-byte
/// program (32 characters) and a Bech32 checksum (constant 1; Bech32m, BIP-0350, is for
/// witness version 1 and up).
pub fn bech32_p2wpkh(hash: &str) -> bool {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let Some((hrp, data)) = hash.rsplit_once('1') else {
        return false;
    };
    if hrp != "bc" || data.len() != 39 {
        return false;
    }
    let Some(values) = data
        .bytes()
        .map(|c| CHARSET.iter().position(|&a| a == c).map(|v| v as u8))
        .collect::<Option<Vec<u8>>>()
    else {
        return false;
    };
    values[0] == 0 && bech32_polymod(hrp, &values) == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_bits() {
        assert!(padding_clear(CRYPT64, b'.', 2));
        assert!(padding_clear(CRYPT64, b'w', 2));
        assert!(!padding_clear(CRYPT64, b'x', 2));
        assert!(padding_clear(BCRYPT64, b'O', 4));
        assert!(!padding_clear(BCRYPT64, b'P', 4));
    }

    #[test]
    fn bech32_checksum() {
        // BIP-0173 test vector
        assert!(bech32_p2wpkh("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(!bech32_p2wpkh("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
    }
}
