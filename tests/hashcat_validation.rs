//! Regression test: Name-That-Hash identifies hashcat's own self-test hashes.
//!
//! The vectors are the `ST_HASH` strings of hashcat's modules
//! (`tests/fixtures/hashcat_st_hashes.tsv`, extracted from hashcat v8.1.0 by
//! `scripts/extract_hashcat_st_hashes.py`). `docs/hashcat-validation.md` has the numbers and
//! the list of misses.

use name_that_hash::hashes::Hashcat;
use name_that_hash::runner::compute_hashes_for_api;
use name_that_hash::Args;

const FIXTURE: &str = include_str!("fixtures/hashcat_st_hashes.tsv");

/// The 17 LUKS header vectors are 129-513 KB each and take minutes to identify in a debug
/// build, so this test leaves them out. `examples/hashcat_validation.rs` runs all 784.
const MAX_HASH_LEN: usize = 100_000;

/// hashcat modes whose self-test hash Name-That-Hash does not identify yet.
const KNOWN_MISSES: &[u32] = &[
    12, 1711, 2630, 3711, 3730, 4410, 4420, 4430, 4800, 5500, 6800, 7300, 13600, 17240, 17500,
    18000, 20710, 21310, 21400, 22200, 22600, 23400, 24300, 24500, 24900, 27100, 30000, 30120,
    30500, 30600, 31800, 32800, 33000, 33800, 34800, 34810, 34820, 36100, 40009, 40010, 40015,
    40016, 40017, 40019, 40020, 40021, 40022, 40023, 40024, 40026, 40031, 40033, 40034, 40038,
    40046, 40047, 40049, 40067, 40068, 40071, 40075, 40076, 40077, 40176,
];

struct Vector {
    mode: u32,
    name: String,
    hash: String,
}

fn vectors() -> Vec<Vector> {
    FIXTURE
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            let mode = fields.next().unwrap().parse().unwrap();
            let name = fields.next().unwrap().to_string();
            let hash = fields.next().unwrap().to_string();
            Vector { mode, name, hash }
        })
        .collect()
}

/// The hashcat mode is among the hash types Name-That-Hash returns for `hash`.
fn identifies(hash: &str, mode: u32) -> bool {
    let results = compute_hashes_for_api([hash], Args::default());
    results.first().is_some_and(|h| {
        h.prototypes
            .iter()
            .any(|p| p.hashcat == Some(Hashcat::Mode(mode)))
    })
}

fn misses() -> Vec<(u32, String)> {
    vectors()
        .into_iter()
        .filter(|v| v.hash.len() <= MAX_HASH_LEN)
        .filter(|v| !identifies(&v.hash, v.mode))
        .map(|v| (v.mode, v.name))
        .collect()
}

#[test]
fn fixture_has_hashcat_self_test_hashes() {
    assert_eq!(vectors().len(), 784);
    assert_eq!(
        vectors()
            .iter()
            .filter(|v| v.hash.len() <= MAX_HASH_LEN)
            .count(),
        767
    );
}

/// The misses are pinned: a new one fails this test, and so does a fix, which should drop the
/// mode from KNOWN_MISSES.
#[test]
fn only_the_known_hashcat_modes_are_missed() {
    let missed = misses();
    let new: Vec<(u32, &str)> = missed
        .iter()
        .filter(|(mode, _)| !KNOWN_MISSES.contains(mode))
        .map(|(mode, name)| (*mode, name.as_str()))
        .collect();
    let fixed: Vec<u32> = KNOWN_MISSES
        .iter()
        .copied()
        .filter(|mode| !missed.iter().any(|(m, _)| m == mode))
        .collect();
    assert!(
        new.is_empty() && fixed.is_empty(),
        "new misses: {new:?}; now identified, remove from KNOWN_MISSES: {fixed:?}"
    );
}

/// The strict check: every hashcat self-test hash is identified. Ignored because of
/// KNOWN_MISSES; run with `cargo test --test hashcat_validation -- --ignored` to see the
/// misses.
#[test]
#[ignore = "64 hashcat modes are not identified yet: see docs/hashcat-validation.md"]
fn every_hashcat_self_test_hash_is_identified() {
    let missed = misses();
    assert!(missed.is_empty(), "not identified: {missed:?}");
}
