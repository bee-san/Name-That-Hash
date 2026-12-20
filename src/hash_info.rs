//! The port of `name_that_hash/hash_info.py`: the popular hash types, which the output lists
//! first ("Most Likely") and `--popular-only` keeps.

/// The names of the popular hash types, as in the Python set (`SHA-338` included: no hash
/// type has that name, so it never matches, as in Python).
pub const POPULAR: [&str; 15] = [
    "MD5",
    "MD4",
    "NTLM",
    "SHA-256",
    "SHA-512",
    "Keccak-256",
    "Keccak-512",
    "Blake2",
    "bcrypt",
    "SHA-1",
    "HMAC-SHA1 (key = $salt)",
    "CryptoCurrency(PrivateKey)",
    "SHA-338",
    "Domain Cached Credentials",
    "Domain Cached Credentials 2",
];

/// Python's `name in HashInformation().popular`.
pub fn is_popular(name: &str) -> bool {
    POPULAR.contains(&name)
}
