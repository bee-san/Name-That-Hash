//! The popular hash list (`src/hash_info.rs`): every name is a hash type in the database, and
//! the hashes people paste most often come out with the right type first.

use name_that_hash::hash_info::POPULAR;
use name_that_hash::hashes::PROTOTYPES;
use name_that_hash::{api_return_hashes_as_dict, Args};

const MD5: &str = "5f4dcc3b5aa765d61d8327deb882cf99";
const SHA1: &str = "b89eaac7e61417341b710b727768294d0e6a277b";
const SHA256: &str = "127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935";
const BCRYPT: &str = "$2y$12$Dwt1BZj6pcyc3Dy1FWZ5ieeUznr71EeNkJkUlypTsgbX1H68wsRom";
const SHA512_CRYPT: &str = "$6$52450745$k5ka2p8bFuSmoVT1tzOyyuaREkkKBcCNqoDKzYiJL9RaE8yMnPgh2XzzF0NDrUhgrcLwg78xs1w5pJiypEdFX/";

/// The hash types of `hash`, in output order.
fn names(hash: &str, popular_only: bool) -> Vec<&'static str> {
    let args = Args {
        popular_only,
        ..Args::default()
    };
    api_return_hashes_as_dict([hash], args)
        .get(hash)
        .map(|types| types.iter().map(|t| t.name).collect())
        .unwrap_or_default()
}

#[test]
fn every_popular_name_exists() {
    let names: Vec<&str> = PROTOTYPES
        .iter()
        .flat_map(|p| p.modes.iter().map(|m| m.name))
        .collect();
    for name in POPULAR {
        assert!(
            names.contains(&name),
            "POPULAR entry {name:?} is not a hash type in src/hashes.rs"
        );
    }
}

#[test]
fn popular_names_are_unique() {
    for (i, name) in POPULAR.iter().enumerate() {
        assert!(!POPULAR[..i].contains(name), "POPULAR lists {name:?} twice");
    }
}

#[test]
fn common_hashes_rank_the_expected_type_first() {
    let cases = [
        (MD5, "MD5"),
        (SHA1, "SHA-1"),
        (SHA256, "SHA-256"),
        (BCRYPT, "bcrypt"),
        (SHA512_CRYPT, "SHA-512 Crypt"),
    ];
    for (hash, expected) in cases {
        assert_eq!(
            names(hash, false).first().copied(),
            Some(expected),
            "{hash}"
        );
    }
}

#[test]
fn ntlm_is_with_the_raw_hashes() {
    assert_eq!(names(MD5, false)[..3], ["MD5", "MD4", "NTLM"]);
}

#[test]
fn popular_only_keeps_the_common_types() {
    assert_eq!(names(MD5, true), ["MD5", "MD4", "NTLM"]);
    assert_eq!(names(SHA1, true), ["SHA-1", "MySQL5.x", "MySQL4.1"]);
    assert_eq!(names(SHA256, true), ["SHA-256", "SHA3-256", "Keccak-256"]);
    assert_eq!(names(BCRYPT, true), ["bcrypt"]);
    assert_eq!(names(SHA512_CRYPT, true), ["SHA-512 Crypt"]);
}
