//! Semantic checks ported from hashcat's `module_hash_decode`.
//!
//! The structural validators in `src/validator.rs` cover what hashcat's tokenizer tables say:
//! field counts, separators, lengths, character sets, signatures and base64 decoded lengths.
//! This module holds the checks the modules make after the tokenizer: a cost or iteration
//! range, a version byte, a checksum, length fields that must agree with the data, or a
//! decoded payload that must parse. Each function names the hashcat module it comes from.
//!
//! hashcat is Copyright (c) 2015-2026 Jens Steube and licensed under the MIT License (see
//! NOTICE).

/// The `index`th field of `hash` split on `sep`, parsed as a decimal number.
fn field_u64(hash: &str, sep: char, index: usize) -> Option<u64> {
    hash.split(sep).nth(index)?.parse().ok()
}

/// Whether the `index`th field is a decimal number in `min..=max`.
fn field_in_range(hash: &str, sep: char, index: usize, min: u64, max: u64) -> bool {
    field_u64(hash, sep, index).is_some_and(|n| (min..=max).contains(&n))
}

/// bcrypt cost: hashcat module_03200.c (and module_79000.c) rejects a cost above 31
/// (`iter > 31`).
pub fn bcrypt_cost(hash: &str) -> bool {
    field_in_range(hash, '$', 2, 0, 31)
}

/// bcrypt cost for the FPGA bridge: module_75000.c rejects a cost above 19.
pub fn bcrypt_cost_fpga(hash: &str) -> bool {
    field_in_range(hash, '$', 2, 0, 19)
}

/// Base58Check address: 25 bytes, the version byte, and the first four bytes of
/// SHA-256(SHA-256(payload)) as the checksum. hashcat module_28501.c (and 28502, 30901,
/// 30902) checks version 0x00 for P2PKH; module_28505.c (and 28506, 30905, 30906) checks
/// version 0x05 for P2SH-P2WPKH.
fn base58check_25(hash: &str, version: u8) -> bool {
    let Some(bytes) = base58_decode(hash) else {
        return false;
    };
    if bytes.len() != 25 || bytes[0] != version {
        return false;
    }
    let first = sha256(&bytes[..21]);
    let second = sha256(&first);
    bytes[21..] == second[..4]
}

pub fn bitcoin_p2pkh(hash: &str) -> bool {
    base58check_25(hash, 0x00)
}

pub fn bitcoin_p2sh_p2wpkh(hash: &str) -> bool {
    base58check_25(hash, 0x05)
}

/// The `index`th `*`-separated field of a PDF hash. The first field holds `$pdf$` and the
/// version number together (`$pdf$1`), because the separator after `$pdf$` is `$`, not `*`.
fn pdf_field(hash: &str, index: usize) -> Option<&str> {
    hash.split('*').nth(index)
}

fn pdf_number(hash: &str, index: usize) -> Option<u64> {
    pdf_field(hash, index)?.parse().ok()
}

fn pdf_version(hash: &str) -> Option<u64> {
    pdf_field(hash, 0)?.strip_prefix("$pdf$")?.parse().ok()
}

/// The length fields of a PDF hash must agree with the data they describe: `id_len`,
/// `u_len` and `o_len` are byte counts, and the hex fields hold two characters per byte.
fn pdf_lengths_agree(hash: &str) -> bool {
    let (Some(id_len), Some(u_len), Some(o_len)) = (
        pdf_number(hash, 5),
        pdf_number(hash, 7),
        pdf_number(hash, 9),
    ) else {
        return false;
    };
    let (Some(id), Some(u), Some(o)) =
        (pdf_field(hash, 6), pdf_field(hash, 8), pdf_field(hash, 10))
    else {
        return false;
    };
    // 10420 appends `:<10 hex>` to the owner hash.
    let o = o.split(':').next().unwrap_or(o);
    id.len() as u64 == id_len * 2 && u.len() as u64 == u_len * 2 && o.len() as u64 == o_len * 2
}

/// PDF 1.1-1.3: hashcat module_10400.c (and 10410, 10420) checks V in {1, 2}, R == 2,
/// enc_md in {0, 1}, id_len == 16, u_len == 32, o_len == 32 and bits == 40.
pub fn pdf_v1(hash: &str) -> bool {
    let (Some(v), Some(r), Some(bits), Some(enc_md)) = (
        pdf_version(hash),
        pdf_number(hash, 1),
        pdf_number(hash, 2),
        pdf_number(hash, 4),
    ) else {
        return false;
    };
    matches!(v, 1 | 2)
        && r == 2
        && matches!(enc_md, 0 | 1)
        && bits == 40
        && pdf_number(hash, 5) == Some(16)
        && pdf_number(hash, 7) == Some(32)
        && pdf_number(hash, 9) == Some(32)
        && pdf_lengths_agree(hash)
}

/// PDF 1.4-1.6: hashcat module_10500.c checks (V, R) is (2, 3) or (4, 4), id_len in
/// {0, 16, 32}, u_len == 32, o_len == 32 and bits == 128.
pub fn pdf_v2(hash: &str) -> bool {
    let (Some(v), Some(r), Some(bits)) =
        (pdf_version(hash), pdf_number(hash, 1), pdf_number(hash, 2))
    else {
        return false;
    };
    ((v == 2 && r == 3) || (v == 4 && r == 4))
        && bits == 128
        && matches!(pdf_number(hash, 5), Some(0 | 16 | 32))
        && pdf_number(hash, 7) == Some(32)
        && pdf_number(hash, 9) == Some(32)
        && pdf_lengths_agree(hash)
}

/// PDF 1.3-1.6 with RC4-40: hashcat module_10510.c checks (V, R) is (1, 3), (2, 3) or
/// (4, 4), id_len in {16, 32}, u_len == 32, o_len == 32 and bits == 40.
pub fn pdf_rc4_40(hash: &str) -> bool {
    let (Some(v), Some(r), Some(bits)) =
        (pdf_version(hash), pdf_number(hash, 1), pdf_number(hash, 2))
    else {
        return false;
    };
    ((matches!(v, 1 | 2) && r == 3) || (v == 4 && r == 4))
        && bits == 40
        && matches!(pdf_number(hash, 5), Some(16 | 32))
        && pdf_number(hash, 7) == Some(32)
        && pdf_number(hash, 9) == Some(32)
        && pdf_lengths_agree(hash)
}

/// PDF 1.4-1.6 user and owner password: hashcat module_25400.c checks (V, R) is (2, 3) or
/// (4, 4), id_len in {16, 32}, u_len == 32, o_len == 32 and bits == 128.
pub fn pdf_25400(hash: &str) -> bool {
    let (Some(v), Some(r), Some(bits)) =
        (pdf_version(hash), pdf_number(hash, 1), pdf_number(hash, 2))
    else {
        return false;
    };
    ((v == 2 && r == 3) || (v == 4 && r == 4))
        && bits == 128
        && matches!(pdf_number(hash, 5), Some(16 | 32))
        && pdf_number(hash, 7) == Some(32)
        && pdf_number(hash, 9) == Some(32)
        && pdf_lengths_agree(hash)
}

/// PDF 1.1-1.6 with RC4-40, user and owner password. hashcat 8.1.0 has no module_25410.c;
/// the checks follow module_10510.c (the same RC4-40 rules) and module_25400.c (the
/// user-and-owner layout).
pub fn pdf_25410(hash: &str) -> bool {
    pdf_rc4_40(hash)
}

/// SAP user names: hashcat module_07701.c trims trailing spaces from the user name (before
/// the last `$`), requires 1..12 bytes, and rejects a leading `!` or `?`.
pub fn sap_user_bytes(hash: &str) -> bool {
    let Some((user, _)) = hash.rsplit_once('$') else {
        return false;
    };
    let user = user.trim_end_matches(' ');
    !user.is_empty() && user.len() <= 12 && !user.starts_with(['!', '?'])
}

/// SAP CODVN F/G: hashcat module_07800.c and module_07801.c apply the same rules, but the
/// 12-character limit counts UTF-8 characters (bytes that do not continue a character).
pub fn sap_user_chars(hash: &str) -> bool {
    let Some((user, _)) = hash.rsplit_once('$') else {
        return false;
    };
    let user = user.trim_end_matches(' ');
    let chars = user.bytes().filter(|b| b & 0xc0 != 0x80).count();
    chars > 0 && chars <= 12 && !user.starts_with(['!', '?'])
}

/// iTunes backup < 10.0: hashcat module_14700.c checks version 9, an iteration count of at
/// least 1, and empty dpic and dpsl fields.
pub fn itunes_14700(hash: &str) -> bool {
    let fields: Vec<&str> = hash.split('*').collect();
    fields.len() == 7
        && fields[1] == "9"
        && fields[3].parse::<u64>().is_ok_and(|iter| iter >= 1)
        && fields[5].is_empty()
        && fields[6].is_empty()
}

/// iTunes backup >= 10.0: hashcat module_14800.c checks version 10, an iteration count of
/// at least 1, a dpic of 1..9 digits whose value is at least 1, and a 40-character dpsl.
pub fn itunes_14800(hash: &str) -> bool {
    let fields: Vec<&str> = hash.split('*').collect();
    fields.len() == 7
        && fields[1] == "10"
        && fields[3].parse::<u64>().is_ok_and(|iter| iter >= 1)
        && (1..=9).contains(&fields[5].len())
        && fields[5].parse::<u64>().is_ok_and(|dpic| dpic >= 1)
        && fields[6].len() == 40
}

/// BestCrypt containers: hashcat module_37900.c (and 37901, 37902, 37903) checks the
/// version fields 1, 5, 3, an iteration count of at least 1, the cipher and mode ids, the
/// hash id, a salt size of 1..64 whose hex field is twice that long, and a trailing `1`.
fn bestcrypt(hash: &str, mode: &str, hash_id: &str) -> bool {
    let fields: Vec<&str> = hash.split('$').collect();
    if fields.len() != 13 {
        return false;
    }
    if fields[2] != "1" || fields[3] != "5" || fields[4] != "3" {
        return false;
    }
    if !fields[5].parse::<u64>().is_ok_and(|iter| iter >= 1) {
        return false;
    }
    if fields[6] != "240" || fields[7] != mode || fields[8] != hash_id {
        return false;
    }
    let Some(salt_size) = fields[9].parse::<usize>().ok() else {
        return false;
    };
    if !(1..=64).contains(&salt_size) || fields[10].len() != salt_size * 2 {
        return false;
    }
    fields[11] == "1"
}

/// BestCrypt SHA-256 + AES-CBC: module_37900.c.
pub fn bestcrypt_cbc_sha256(hash: &str) -> bool {
    bestcrypt(hash, "3154116610", "128")
}

/// BestCrypt SHA-256 + AES-XTS: module_37901.c.
pub fn bestcrypt_xts_sha256(hash: &str) -> bool {
    bestcrypt(hash, "3154116612", "128")
}

/// BestCrypt SHA-512 (CBC or XTS): module_37902.c.
pub fn bestcrypt_sha512(hash: &str) -> bool {
    let fields: Vec<&str> = hash.split('$').collect();
    let mode = fields.get(7).copied().unwrap_or("");
    (mode == "3154116610" || mode == "3154116612") && bestcrypt(hash, mode, "10")
}

/// BestCrypt Whirlpool-512 (CBC or XTS): module_37903.c.
pub fn bestcrypt_whirlpool(hash: &str) -> bool {
    let fields: Vec<&str> = hash.split('$').collect();
    let mode = fields.get(7).copied().unwrap_or("");
    (mode == "3154116610" || mode == "3154116612") && bestcrypt(hash, mode, "129")
}

/// OpenBSD softraid: hashcat module_38800.c (PBKDF2-HMAC-SHA1) and module_38810.c
/// (bcrypt-pbkdf) check the KDF id and an iteration count of 1..u32::MAX.
fn openbsd_softraid(hash: &str, kdf: &str) -> bool {
    let fields: Vec<&str> = hash.split('$').collect();
    if fields.len() != 7 || fields[6] != kdf {
        return false;
    }
    fields[2]
        .parse::<u64>()
        .is_ok_and(|iter| (1..=u64::from(u32::MAX)).contains(&iter))
}

pub fn openbsd_pbkdf2(hash: &str) -> bool {
    openbsd_softraid(hash, "1")
}

pub fn openbsd_bcrypt(hash: &str) -> bool {
    openbsd_softraid(hash, "3")
}

/// JWT: hashcat module_16500.c takes three base64url fields and decodes the signature,
/// which is 32, 48 or 64 bytes (43, 64 or 86 characters). The header and payload must
/// decode to JSON objects.
pub fn jwt(hash: &str) -> bool {
    let mut parts = hash.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let signature_ok = matches!(signature.len(), 43 | 64 | 86)
        && base64url_decode(signature).is_some_and(|bytes| matches!(bytes.len(), 32 | 48 | 64));
    signature_ok && json_part(header) && json_part(payload)
}

fn json_part(part: &str) -> bool {
    base64url_decode(part).is_some_and(|bytes| json_valid(&bytes))
}

/// The optional `rounds=N` of md5crypt, sha256crypt and sha512crypt. hashcat's
/// module_00500.c, module_07400.c and module_01800.c parse it with hc_strtoul; crypt(3)
/// only accepts 1000..999999999, and a value outside that range is not a hash crypt(3)
/// produces.
fn crypt_rounds(hash: &str) -> bool {
    let Some(field) = hash.split('$').nth(2) else {
        return false;
    };
    match field.strip_prefix("rounds=") {
        Some(rounds) => rounds
            .parse::<u64>()
            .is_ok_and(|n| (1000..=999_999_999).contains(&n)),
        None => true,
    }
}

pub fn md5crypt_rounds(hash: &str) -> bool {
    crypt_rounds(hash)
}

pub fn sha256crypt_rounds(hash: &str) -> bool {
    crypt_rounds(hash)
}

pub fn sha512crypt_rounds(hash: &str) -> bool {
    crypt_rounds(hash)
}

/// PBKDF2-HMAC-SHA256 (PHP): hashcat module_40024.c rejects an iteration count below 1.
pub fn pbkdf2_iter(hash: &str) -> bool {
    hash.split([':', '$'])
        .nth(1)
        .and_then(|field| field.parse::<u64>().ok())
        .is_some_and(|iter| iter >= 1)
}

/// Python passlib PBKDF2: hashcat module_40042.c, module_40043.c and module_40044.c
/// reject an iteration count below 1.
pub fn passlib_iter(hash: &str) -> bool {
    field_in_range(hash, '$', 2, 1, u64::MAX)
}

/// Django PBKDF2: hashcat module_40022.c rejects an iteration count below 1.
pub fn django_iter(hash: &str) -> bool {
    let Some((_, rest)) = hash.split_once("pbkdf2_sha256$") else {
        return false;
    };
    rest.split('$')
        .next()
        .and_then(|field| field.parse::<u64>().ok())
        .is_some_and(|iter| iter >= 1)
}

/// macOS v10.8+: hashcat module_40018.c rejects an iteration count below 1.
pub fn macos_iter(hash: &str) -> bool {
    field_in_range(hash, '$', 2, 1, u64::MAX)
}

/// GRUB 2: hashcat module_40019.c rejects an iteration count below 1.
pub fn grub_iter(hash: &str) -> bool {
    field_in_range(hash, '.', 3, 1, u64::MAX)
}

/// NetBSD/Juniper sha1crypt: hashcat module_40038.c rejects an iteration count below 99.
pub fn sha1crypt_iter(hash: &str) -> bool {
    field_in_range(hash, '$', 2, 99, u64::MAX)
}

/// Drupal 7: hashcat module_40020.c rejects a cost character above 31 in the crypt base64
/// alphabet.
pub fn drupal7_cost(hash: &str) -> bool {
    const ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let Some(cost) = hash.as_bytes().get(3) else {
        return false;
    };
    ALPHABET
        .iter()
        .position(|c| c == cost)
        .is_some_and(|value| value <= 31)
}

/// Web2py: hashcat module_40050.c rejects an iteration count below 1.
pub fn web2py_iter(hash: &str) -> bool {
    let Some(rest) = hash.split_once('(').map(|(_, rest)| rest) else {
        return false;
    };
    rest.split(',')
        .next()
        .and_then(|field| field.parse::<u64>().ok())
        .is_some_and(|iter| iter >= 1)
}

/// QNX 7 /etc/shadow: hashcat module_40041.c takes `@S@...` (default 4096 rounds) or
/// `@S,<iterations>@...`, and rejects an iteration count below 1.
pub fn qnx_iter(hash: &str) -> bool {
    let Some(field) = hash.split('@').nth(1) else {
        return false;
    };
    if field == "S" {
        return true;
    }
    let Some(rest) = field.strip_prefix("S,") else {
        return false;
    };
    rest.parse::<u64>().is_ok_and(|iter| iter >= 1)
}

/// Blockchain, My Wallet, Second Password: hashcat module_40040.c base64-decodes the
/// 80-character hash to 59 bytes, requires the `bs:` signature and an iteration count of
/// at least 1 (a little-endian u32 at offset 51).
pub fn blockchain_second_password(hash: &str) -> bool {
    let Some(bytes) = crate::check_hashes::b64decode(hash) else {
        return false;
    };
    if bytes.len() != 59 || &bytes[..3] != b"bs:" {
        return false;
    }
    u32::from_le_bytes([bytes[51], bytes[52], bytes[53], bytes[54]]) >= 1
}

/// Apache Shiro 1: hashcat module_40035.c (SHA-512; 40179 is the SHA-256 mode under its old
/// mode number) rejects an iteration count below 1.
pub fn shiro_iter(hash: &str) -> bool {
    field_in_range(hash, '$', 3, 1, u64::MAX)
}

/// Base58 decode (Bitcoin alphabet).
pub(crate) fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// Base64url decode without padding, as JWT uses it.
pub(crate) fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut padded = String::with_capacity(s.len() + 3);
    for c in s.chars() {
        padded.push(match c {
            '-' => '+',
            '_' => '/',
            other => other,
        });
    }
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    crate::check_hashes::b64decode(&padded)
}

/// SHA-256 (FIPS 180-4), for the Base58Check checksum.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// A small JSON syntax check, for the JWT header and payload.
fn json_valid(bytes: &[u8]) -> bool {
    let mut parser = Json::new(bytes);
    parser.document()
}

/// The member names of a JSON object, when `bytes` is one (escapes in the names decoded);
/// empty when it is not valid JSON or not an object.
pub(crate) fn json_object_keys(bytes: &[u8]) -> Vec<String> {
    let mut parser = Json::new(bytes);
    parser.skip_ws();
    if parser.bytes.get(parser.pos) != Some(&b'{') || !parser.document() {
        return Vec::new();
    }
    parser.keys
}

struct Json<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// Nesting depth of the object or array being parsed.
    depth: usize,
    /// The member names of the outermost object.
    keys: Vec<String>,
}

impl<'a> Json<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Json {
            bytes,
            pos: 0,
            depth: 0,
            keys: Vec::new(),
        }
    }

    fn document(&mut self) -> bool {
        self.skip_ws();
        self.value() && {
            self.skip_ws();
            self.pos == self.bytes.len()
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> bool {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string(),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => false,
        }
    }

    fn literal(&mut self, word: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(word) {
            self.pos += word.len();
            true
        } else {
            false
        }
    }

    fn object(&mut self) -> bool {
        self.depth += 1;
        let ok = self.members();
        self.depth -= 1;
        ok
    }

    fn members(&mut self) -> bool {
        self.pos += 1;
        self.skip_ws();
        if self.eat(b'}') {
            return true;
        }
        loop {
            self.skip_ws();
            let start = self.pos;
            if !self.string() {
                return false;
            }
            if self.depth == 1 {
                if let Some(key) = json_string_value(&self.bytes[start + 1..self.pos - 1]) {
                    self.keys.push(key);
                }
            }
            self.skip_ws();
            if !self.eat(b':') {
                return false;
            }
            if !self.value() {
                return false;
            }
            self.skip_ws();
            if self.eat(b'}') {
                return true;
            }
            if !self.eat(b',') {
                return false;
            }
        }
    }

    fn array(&mut self) -> bool {
        self.depth += 1;
        let ok = self.elements();
        self.depth -= 1;
        ok
    }

    fn elements(&mut self) -> bool {
        self.pos += 1;
        self.skip_ws();
        if self.eat(b']') {
            return true;
        }
        loop {
            if !self.value() {
                return false;
            }
            self.skip_ws();
            if self.eat(b']') {
                return true;
            }
            if !self.eat(b',') {
                return false;
            }
        }
    }

    fn string(&mut self) -> bool {
        if !self.eat(b'"') {
            return false;
        }
        while let Some(&byte) = self.bytes.get(self.pos) {
            self.pos += 1;
            match byte {
                b'"' => return true,
                b'\\' => {
                    let Some(&escape) = self.bytes.get(self.pos) else {
                        return false;
                    };
                    self.pos += 1;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let end = self.pos + 4;
                            if end > self.bytes.len()
                                || !self.bytes[self.pos..end].iter().all(u8::is_ascii_hexdigit)
                            {
                                return false;
                            }
                            self.pos = end;
                        }
                        _ => return false,
                    }
                }
                0x00..=0x1f => return false,
                _ => {}
            }
        }
        false
    }

    fn number(&mut self) -> bool {
        self.eat(b'-');
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return false,
        }
        if self.eat(b'.') {
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        true
    }
}

/// The text of a JSON string's contents (between the quotes, already checked by the
/// parser), with its escapes decoded; `None` for an escaped surrogate pair.
fn json_string_value(raw: &[u8]) -> Option<String> {
    let mut out = String::new();
    let text = std::str::from_utf8(raw).ok()?;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            other => out.push(other),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        let digest = sha256(b"abc");
        assert_eq!(
            digest[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(\"abc\") starts ba7816bf"
        );
    }

    #[test]
    fn base58check() {
        assert!(bitcoin_p2pkh("1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zj"));
        assert!(bitcoin_p2sh_p2wpkh("3H1YvmSdrjEfj9LvtiKJ8XiYq5htJRuejA"));
        assert!(!bitcoin_p2pkh("3H1YvmSdrjEfj9LvtiKJ8XiYq5htJRuejA"));
        assert!(!bitcoin_p2sh_p2wpkh("1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zj"));
        // one character changed: the checksum no longer matches
        assert!(!bitcoin_p2pkh("1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zk"));
    }

    #[test]
    fn json() {
        assert!(json_valid(br#"{"alg":"HS256"}"#));
        assert!(json_valid(br#"{"a":[1,-2.5e3,true,false,null,"x"]}"#));
        assert!(!json_valid(br#"{"alg":"HS256""#));
        assert!(!json_valid(b"not json"));
        assert!(!json_valid(br#"{"a":}"#));
    }

    #[test]
    fn json_keys() {
        assert_eq!(
            json_object_keys(br#"{"alg":"HS256","x":{"y":1}}"#),
            ["alg", "x"]
        );
        assert_eq!(json_object_keys(br#"{"\u0061lg":"none"}"#), ["alg"]);
        assert!(json_object_keys(br#"["alg"]"#).is_empty());
        assert!(json_object_keys(br#"{"alg":"#).is_empty());
    }
}
