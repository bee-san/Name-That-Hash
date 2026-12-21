//! The summaries (`description` in `src/hashes.rs`): a summary says what a hash type is used
//! for, so a hash type whose use its name already says has none. Every popular hash type has
//! one except those in `NO_SUMMARY`, and the CLI, the JSON API and the wasm output carry them
//! through.

use std::process::Command;

use name_that_hash::hash_info::POPULAR;
use name_that_hash::hashes::PROTOTYPES;
use name_that_hash::{api_return_hashes_as_dict, api_return_hashes_as_json, Args};

const MD5: &str = "5f4dcc3b5aa765d61d8327deb882cf99";
const MD5_DESCRIPTION: &str = "General-purpose checksum, also used for unsalted password storage";
const BCRYPT: &str = "$2y$12$Dwt1BZj6pcyc3Dy1FWZ5ieeUznr71EeNkJkUlypTsgbX1H68wsRom";
const BCRYPT_DESCRIPTION: &str =
    "Unix password hash based on Blowfish, used in shadow files and web apps";

/// Popular hash types with no summary: their names already say what they are, and there is no
/// one place they are used.
const NO_SUMMARY: [&str; 6] = [
    "SHA3-256",
    "PBKDF2-HMAC-SHA256(PHP)",
    "PBKDF2-SHA1(Generic)",
    "PBKDF2-SHA256(Generic)",
    "PBKDF2-SHA512(Generic)",
    "Django(PBKDF2-HMAC-SHA1)",
];

#[test]
fn every_popular_type_has_a_description() {
    for name in POPULAR.iter().filter(|n| !NO_SUMMARY.contains(n)) {
        let info = PROTOTYPES
            .iter()
            .flat_map(|p| p.modes.iter())
            .find(|m| m.name == *name)
            .unwrap_or_else(|| panic!("{name} is not a hash type"));
        let description = info
            .description
            .unwrap_or_else(|| panic!("{name} has no description"));
        assert!(!description.is_empty(), "{name} has an empty description");
    }
}

#[test]
fn json_has_the_descriptions() {
    let json = api_return_hashes_as_json([MD5], Args::default());
    assert!(json.contains(&format!("\"description\": \"{MD5_DESCRIPTION}\"")));
    let json = api_return_hashes_as_json([BCRYPT], Args::default());
    assert!(json.contains(&format!("\"description\": \"{BCRYPT_DESCRIPTION}\"")));
}

#[test]
fn dict_has_the_descriptions() {
    let dict = api_return_hashes_as_dict([MD5], Args::default());
    let types = dict.get(MD5).expect("MD5 is identified");
    let md5 = types
        .iter()
        .find(|t| t.name == "MD5")
        .expect("MD5 is listed");
    assert_eq!(md5.description, Some(MD5_DESCRIPTION));
}

#[test]
fn cli_prints_the_summary() {
    let out = Command::new(env!("CARGO_BIN_EXE_nth"))
        .args(["-t", BCRYPT, "--no-banner"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("Summary: {BCRYPT_DESCRIPTION}")));
}

#[test]
fn cli_greppable_prints_the_description() {
    let out = Command::new(env!("CARGO_BIN_EXE_nth"))
        .args(["-t", MD5, "-g"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("\"description\": \"{MD5_DESCRIPTION}\"")));
}
