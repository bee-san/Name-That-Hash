//! The popular hash types: the output lists them first ("Most Likely") and the `popular_only`
//! API option keeps only them.
//!
//! This was the port of `name_that_hash/hash_info.py`'s 15 names. That list was stale: it
//! named `SHA-338`, which no hash type has, and it predated the database's growth to 1,553
//! hash types. It is now the hash types people need to identify most often. Every name is a
//! `name` in `src/hashes.rs`, which `tests/popular.rs` checks.

/// The names of the popular hash types, each a `name` in `src/hashes.rs`.
pub const POPULAR: [&str; 40] = [
    // Raw hashes.
    "MD5",
    "MD4",
    "NTLM",
    "SHA-1",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "Keccak-256",
    // A 40-hex hash with a salt: the only popular type that matches that shape.
    "HMAC-SHA1 (key = $salt)",
    // Unix password hashes and password-based key derivation.
    "MD5 Crypt",
    "SHA-256 Crypt",
    "SHA-512 Crypt",
    "bcrypt",
    "yescrypt",
    "scrypt",
    "Argon2",
    "Argon2id",
    // PBKDF2: PHP's `sha256:`, and the `$pbkdf2-*$` format.
    "PBKDF2-HMAC-SHA256(PHP)",
    "PBKDF2-SHA1(Generic)",
    "PBKDF2-SHA256(Generic)",
    "PBKDF2-SHA512(Generic)",
    // Web frameworks.
    "Django(PBKDF2-HMAC-SHA256)",
    "Django(PBKDF2-HMAC-SHA1)",
    "Wordpress ≥ v2.6.2",
    "phpBB v3.x",
    "Drupal > v7.x",
    // Windows and Active Directory.
    "NetNTLMv1-VANILLA / NetNTLMv1+ESS",
    "NetNTLMv2",
    "Kerberos 5 TGS-REP etype 23",
    "Kerberos 5 AS-REP etype 23",
    "Domain Cached Credentials",
    "Domain Cached Credentials 2",
    // Wi-Fi.
    "WPA-PBKDF2-PMKID+EAPOL",
    // Databases.
    "MySQL4.1",
    "MySQL5.x",
    "MSSQL(2005)",
    "MSSQL(2012)",
    "PostgreSQL MD5",
    "PostgreSQL SCRAM-SHA-256",
];

/// Whether `name` is one of [`POPULAR`] (Python: `name in HashInformation().popular`).
pub fn is_popular(name: &str) -> bool {
    POPULAR.contains(&name)
}
