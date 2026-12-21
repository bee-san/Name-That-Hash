//! The checks in src/format_checks.rs, which go further than hashcat: for each check, a
//! valid hash is identified and a near miss is not.

use name_that_hash::api_return_hashes_as_json;
use name_that_hash::hashes::Hashcat;
use name_that_hash::runner::compute_hashes_for_api;
use name_that_hash::Args;

fn names(hash: &str) -> Vec<&'static str> {
    compute_hashes_for_api([hash], Args::default())
        .first()
        .map(|h| h.prototypes.iter().map(|i| i.name).collect())
        .unwrap_or_default()
}

fn check(name: &str, valid: &str, near_miss: &str) {
    assert!(
        names(valid).contains(&name),
        "{name}: should be identified: {valid}"
    );
    assert!(
        !names(near_miss).contains(&name),
        "{name}: the near miss should be rejected: {near_miss}"
    );
}

fn check_mode(mode: u32, valid: &str, near_miss: &str) {
    let has = |hash: &str| {
        api_return_hashes_as_json([hash], Args::default())
            .contains(&format!("\"hashcat\": {mode},"))
    };
    assert!(has(valid), "{mode}: should be identified: {valid}");
    assert!(
        !has(near_miss),
        "{mode}: the near miss should be rejected: {near_miss}"
    );
}

#[test]
fn unsalted_digests_have_no_salt_field() {
    let digests: &[(&str, usize)] = &[
        ("RIPEMD-256", 64),
        ("Haval-256 (3 rounds)", 64),
        ("Haval-256 (4 rounds)", 64),
        ("Haval-256 (5 rounds)", 64),
        ("GOST CryptoPro S-Box", 64),
        ("Blake2b-256", 64),
        ("PANAMA", 64),
        ("BLAKE2-256", 64),
        ("BLAKE2-384", 64),
        ("Skein-256", 64),
        ("Skein-512(256)", 64),
        ("BLAKE3", 64),
        ("Shake-128 (256)", 64),
        ("Shake-256 (256)", 64),
        ("Shake-512 (256)", 64),
        ("Streebog-256", 64),
        ("sm3", 64),
        ("Salsa10", 128),
        ("Salsa20", 128),
        ("Skein-512", 128),
        ("Skein-1024(512)", 128),
        ("BLAKE2-224", 128),
        ("MD6-512", 128),
        ("Shake-128 (512)", 128),
        ("Shake-256 (512)", 128),
        ("Shake-512 (512)", 128),
        ("Streebog-512", 128),
        ("sha512(sha512($pass).sha512($pass))", 128),
        ("Haval-160", 40),
        ("Tiger-160", 40),
        ("HAS-160", 40),
        ("LinkedIn", 40),
        ("Skein-256(160)", 40),
        ("Skein-512(160)", 40),
        ("MD6-128", 32),
    ];
    for (name, len) in digests {
        let digest = "0123456789abcdef".repeat(8)[..*len].to_string();
        check(name, &digest, &format!("{digest}:1234"));
    }
}

#[test]
fn haval128_and_ripemd128_are_32_hex() {
    let hex32 = "0123456789abcdef0123456789abcdef";
    check("Haval-128", hex32, &format!("{hex32}01234567"));
    check(
        "Haval-128",
        &format!("$haval${hex32}"),
        &format!("$haval${hex32}01234567"),
    );
    check("RIPEMD-128", hex32, &format!("{hex32}01234567"));
}

#[test]
fn des_crypt_blocks() {
    // crypt("password", "ab"), then a second 11-character DES block
    check("BigCrypt", "abJnggxhB/yWI", "abJnggxhB/yWIx");
    check(
        "BigCrypt",
        "abJnggxhB/yWI8NTHMQt1Cew",
        "abJnggxhB/yWI8NTHMQt1Cex",
    );
    check(
        "Crypt16",
        "abJnggxhB/yWI8NTHMQt1Cew",
        "abJnggxhB/yWx8NTHMQt1Cew",
    );
}

#[test]
fn cisco_type7() {
    // "cisco" at key offset 08
    check("Cisco Type 7", "0822455D0A16", "A822455D0A16");
    check("Cisco Type 7", "0822455D0A16", "0822455D0A1");
}

#[test]
fn bcrypt_padding_bits() {
    let hash = concat!(
        "$2a$05$MBCzKhG1KhezLh.0LRa0Ku",
        "w12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"
    );
    // the salt's 22nd character carries 4 padding bits: u -> v sets one
    let salt = concat!(
        "$2a$05$MBCzKhG1KhezLh.0LRa0Kv",
        "w12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"
    );
    // the hash's 31st character carries 2 padding bits: u -> v sets one
    let digest = concat!(
        "$2a$05$MBCzKhG1KhezLh.0LRa0Ku",
        "w12nLJtpHy6DIaU.JAnqJUDYspHC.Ov"
    );
    check_mode(3200, hash, salt);
    check_mode(3200, hash, digest);
    check(
        "Django(bcrypt)",
        &format!("bcrypt{hash}"),
        &format!("bcrypt{salt}"),
    );
    check(
        "bcrypt(SHA-256)",
        concat!(
            "$bcrypt-sha256$2a,12$LrmaIX5x4TRtAwEfwJZa1.$",
            "2ehnw6LvuIUTM0iz4iz9hTxv21B6KFO"
        ),
        concat!(
            "$bcrypt-sha256$2a,12$LrmaIX5x4TRtAwEfwJZa1/$",
            "2ehnw6LvuIUTM0iz4iz9hTxv21B6KFO"
        ),
    );
}

#[test]
fn argon2_parameters() {
    let valid =
        "$argon2id$v=19$m=4096,t=3,p=1$U2FMdHNBbFQ$Djwdq8LGcBSmvJAX8TPqELq0N8YVHEdk5bWb4tRy70k";
    // less than 8 KiB per lane
    check(
        "Argon2id",
        valid,
        "$argon2id$v=19$m=4,t=3,p=1$U2FMdHNBbFQ$Djwdq8LGcBSmvJAX8TPqELq0N8YVHEdk5bWb4tRy70k",
    );
    // no passes
    check(
        "Argon2id",
        valid,
        "$argon2id$v=19$m=4096,t=0,p=1$U2FMdHNBbFQ$Djwdq8LGcBSmvJAX8TPqELq0N8YVHEdk5bWb4tRy70k",
    );
    // a salt shorter than 8 bytes
    check(
        "Argon2i",
        "$argon2i$v=19$m=4096,t=3,p=1$ZGFtYWdlX2RvbmU$N59QwnpxDQZRj1/cO6bqm408dD6Z2Z9LKYpwFJSPVKA",
        "$argon2i$v=19$m=4096,t=3,p=1$ZGFtYWc$N59QwnpxDQZRj1/cO6bqm408dD6Z2Z9LKYpwFJSPVKA",
    );
    check(
        "Argon2d",
        "$argon2d$v=19$m=4096,t=3,p=1$ZGFtYWdlX2RvbmU$w9w3s5/zV8+PcAZlJhnTCOE+vBkZssmZf6jOq3dKv50",
        "$argon2d$v=19$m=4096,t=3,p=0$ZGFtYWdlX2RvbmU$w9w3s5/zV8+PcAZlJhnTCOE+vBkZssmZf6jOq3dKv50",
    );
}

#[test]
fn jwt_header_has_alg() {
    let payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ";
    let signature = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    // {"alg":"HS256","typ":"JWT"} and {"typ":"JWT"}
    check_mode(
        16500,
        &format!("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{payload}.{signature}"),
        &format!("eyJ0eXAiOiJKV1QifQ.{payload}.{signature}"),
    );
}

#[test]
fn base58check() {
    check(
        "CryptoCurrency(Adress)",
        "1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zj",
        "1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zk",
    );
    // the Bitcoin wiki's WIF example
    check(
        "CryptoCurrency(PrivateKey)",
        "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
        "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK",
    );
    check_mode(
        44300,
        "6PYWpAH8W1hiFNRSPh7zWc1oD6LbAhk2JqdQMBfn57JDCABLnnsghkwzL8",
        "6PYWpAH8W1hiFNRSPh7zWc1oD6LbAhk2JqdQMBfn57JDCABLnnsghkwzL9",
    );
}

#[test]
fn bech32_checksum() {
    for mode in [28503, 28504, 30903, 30904] {
        check_mode(
            mode,
            "bc1qxd76a5zamfyw0g2d2rxkdh0zt9m0uzmxmwjf0q",
            "bc1qxd76a5zamfyw0g2d2rxkdh0zt9m0uzmxmwjf0p",
        );
    }
}

#[test]
fn pwdump_line_ranks_nt_then_lm() {
    let line =
        "Administrator:500:AAD3B435B51404EEAAD3B435B51404EE:31D6CFE0D16AE931B73C59D7E0C089C0:::";
    let results = compute_hashes_for_api([line], Args::default());
    let modes: Vec<Option<Hashcat>> = results[0].prototypes.iter().map(|i| i.hashcat).collect();
    assert_eq!(
        modes,
        [Some(Hashcat::Mode(1000)), Some(Hashcat::Mode(3000))]
    );
    assert!(
        names("Administrator:500:AAD3B435B51404EE:31D6CFE0D16AE931B73C59D7E0C089C0:::").is_empty()
    );
}
