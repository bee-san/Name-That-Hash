//! Runs Name-That-Hash on hashcat's self-test hashes and reports how well it does.
//!
//! The vectors are the `ST_HASH` strings of hashcat's modules
//! (`tests/fixtures/hashcat_st_hashes.tsv`, extracted by
//! `scripts/extract_hashcat_st_hashes.py` from hashcat v8.1.0). For every vector the report
//! records whether Name-That-Hash returns the hashcat mode, where that mode ranks, how many
//! candidates came back, and which of those candidates `hashcat --identify` rejects
//! (`tests/fixtures/hashcat_identify.tsv`, written by `scripts/hashcat_identify.py`).
//!
//! Usage:
//!   cargo run --release --example hashcat_validation                  # per-vector TSV
//!   cargo run --release --example hashcat_validation -- --summary     # aggregate numbers
//!   cargo run --release --example hashcat_validation -- --prototypes  # prototype table
//!   cargo run --release --example hashcat_validation -- --identify FILE

use std::collections::HashMap;
use std::path::PathBuf;

use name_that_hash::hashes::{HashInfo, Hashcat, PROTOTYPES};
use name_that_hash::runner::compute_hashes_for_api;
use name_that_hash::Args;

const FIXTURE: &str = include_str!("../tests/fixtures/hashcat_st_hashes.tsv");

struct Vector {
    mode: u32,
    name: String,
    hash: String,
}

/// One vector and what Name-That-Hash made of it.
struct Row {
    mode: u32,
    name: String,
    /// The hashcat mode is among the results.
    found: bool,
    /// Position of the hashcat mode in the results, 1-based; 0 when it is not there.
    rank: usize,
    candidates: usize,
    /// `hashcat --identify` accepts the mode's own self-test hash.
    hashcat_accepts: Option<bool>,
    /// Modes Name-That-Hash returned that `hashcat --identify` rejects for this hash.
    false_positives: Vec<u32>,
    /// The prototypes that produced those modes, one per false positive.
    fp_prototypes: Vec<usize>,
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

/// mode -> the modes `hashcat --identify` accepts for that mode's self-test hash.
fn hashcat_identify(path: Option<PathBuf>) -> Option<HashMap<u32, Vec<u32>>> {
    let path = path.unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hashcat_identify.tsv")
    });
    let text = std::fs::read_to_string(path).ok()?;
    let mut map = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (mode, modes) = line.split_once('\t').unwrap();
        let modes: Vec<u32> = modes
            .split(',')
            .filter(|m| !m.is_empty())
            .map(|m| m.parse().unwrap())
            .collect();
        map.insert(mode.parse().unwrap(), modes);
    }
    Some(map)
}

/// The index in PROTOTYPES of the prototype that returned `info` for `hash`: the first
/// prototype that has the hash type and matches the hash.
fn prototype_index(info: &HashInfo, hash: &str) -> usize {
    PROTOTYPES
        .iter()
        .position(|p| p.modes.contains(info) && p.is_match(hash))
        .or_else(|| PROTOTYPES.iter().position(|p| p.modes.contains(info)))
        .expect("hash type without a prototype")
}

/// hashcat mode -> the name Name-That-Hash gives it.
fn mode_names() -> HashMap<u32, &'static str> {
    let mut names = HashMap::new();
    for prototype in PROTOTYPES.iter() {
        for info in &prototype.modes {
            if let Some(Hashcat::Mode(mode)) = info.hashcat {
                names.entry(mode).or_insert(info.name);
            }
        }
    }
    names
}

fn rows(identify: Option<&HashMap<u32, Vec<u32>>>) -> Vec<Row> {
    vectors()
        .into_iter()
        .map(|vector| {
            let results = compute_hashes_for_api([&vector.hash], Args::default());
            let prototypes = results
                .first()
                .map(|h| h.prototypes.as_slice())
                .unwrap_or(&[]);
            let rank = prototypes
                .iter()
                .position(|p| p.hashcat == Some(Hashcat::Mode(vector.mode)))
                .map(|i| i + 1)
                .unwrap_or(0);
            let (hashcat_accepts, false_positives, fp_prototypes) = match identify {
                None => (None, Vec::new(), Vec::new()),
                Some(map) => {
                    let accepted = map.get(&vector.mode).map(Vec::as_slice).unwrap_or(&[]);
                    let mut modes = Vec::new();
                    let mut protos = Vec::new();
                    for info in prototypes {
                        if let Some(Hashcat::Mode(mode)) = info.hashcat {
                            if !accepted.contains(&mode) {
                                modes.push(mode);
                                protos.push(prototype_index(info, &vector.hash));
                            }
                        }
                    }
                    (Some(accepted.contains(&vector.mode)), modes, protos)
                }
            };
            Row {
                mode: vector.mode,
                name: vector.name,
                found: rank > 0,
                rank,
                candidates: prototypes.len(),
                hashcat_accepts,
                false_positives,
                fp_prototypes,
            }
        })
        .collect()
}

fn print_report(rows: &[Row], identify: bool) {
    println!(
        "# mode\tname\tfound\trank\tcandidates\thashcat_accepts\tfalse_positives\tfp_prototypes"
    );
    for row in rows {
        let accepts = match row.hashcat_accepts {
            None => "unknown".to_string(),
            Some(true) => "1".to_string(),
            Some(false) => "0".to_string(),
        };
        let modes = match identify {
            true => row
                .false_positives
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
            false => "unknown".to_string(),
        };
        let protos = match identify {
            true => row
                .fp_prototypes
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(","),
            false => "unknown".to_string(),
        };
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            row.mode,
            row.name,
            u8::from(row.found),
            row.rank,
            row.candidates,
            accepts,
            modes,
            protos
        );
    }
}

fn print_summary(rows: &[Row], identify: bool) {
    let total = rows.len();
    let found = rows.iter().filter(|r| r.found).count();
    println!("vectors: {total}");
    println!(
        "identified: {found} ({:.1}%), missed: {}",
        100.0 * found as f64 / total as f64,
        total - found
    );
    let rank = |f: &dyn Fn(usize) -> bool| rows.iter().filter(|r| f(r.rank)).count();
    println!("rank 1: {}", rank(&|r| r == 1));
    println!("rank 2-3: {}", rank(&|r| (2..=3).contains(&r)));
    println!("rank 4-10: {}", rank(&|r| (4..=10).contains(&r)));
    println!("rank > 10: {}", rank(&|r| r > 10));
    println!("not found: {}", rank(&|r| r == 0));

    let mut candidates: Vec<usize> = rows.iter().map(|r| r.candidates).collect();
    candidates.sort_unstable();
    let sum: usize = candidates.iter().sum();
    println!(
        "candidates: total {sum}, mean {:.1}, median {}, max {}, none {}",
        sum as f64 / total as f64,
        candidates[total / 2],
        candidates[total - 1],
        candidates.iter().filter(|c| **c == 0).count()
    );

    if !identify {
        println!("hashcat --identify: unknown (no tests/fixtures/hashcat_identify.tsv)");
        return;
    }
    let accepts = rows
        .iter()
        .filter(|r| r.hashcat_accepts == Some(true))
        .count();
    println!("hashcat --identify accepts its own self-test hash: {accepts} of {total}");

    let fp_total: usize = rows.iter().map(|r| r.false_positives.len()).sum();
    let fp_vectors = rows
        .iter()
        .filter(|r| !r.false_positives.is_empty())
        .count();
    let mut by_prototype: HashMap<usize, usize> = HashMap::new();
    let mut by_mode: HashMap<u32, usize> = HashMap::new();
    for row in rows {
        for prototype in &row.fp_prototypes {
            *by_prototype.entry(*prototype).or_default() += 1;
        }
        for mode in &row.false_positives {
            *by_mode.entry(*mode).or_default() += 1;
        }
    }
    println!(
        "false positives: {fp_total} in {fp_vectors} of {total} vectors, from {} prototypes",
        by_prototype.len()
    );

    let mut leaders: Vec<(usize, usize)> = by_prototype.into_iter().map(|(p, c)| (c, p)).collect();
    leaders.sort_unstable_by(|a, b| b.cmp(a));
    println!("\nfalse-positive leaders by prototype (false positives, hash types, regex):");
    for (count, index) in leaders.iter().take(10) {
        let prototype = &PROTOTYPES[*index];
        println!(
            "  {count}\t{}\t{}",
            prototype.modes.len(),
            prototype.regex()
        );
    }

    let names = mode_names();
    let mut modes: Vec<(usize, u32)> = by_mode.into_iter().map(|(m, c)| (c, m)).collect();
    modes.sort_unstable_by(|a, b| b.cmp(a));
    println!("\nfalse-positive leaders by hashcat mode (false positives, mode, name):");
    for (count, mode) in modes.iter().take(10) {
        let name = names.get(mode).copied().unwrap_or("?");
        println!("  {count}\t{mode}\t{name}");
    }
}

fn print_prototypes() {
    println!("# index\tregex\tmodes");
    for (i, prototype) in PROTOTYPES.iter().enumerate() {
        let modes: Vec<String> = prototype
            .modes
            .iter()
            .map(|m| match m.hashcat {
                Some(Hashcat::Mode(mode)) => format!("{}={mode}", m.name),
                _ => format!("{}=", m.name),
            })
            .collect();
        println!("{i}\t{}\t{}", prototype.regex(), modes.join(","));
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut identify_path = None;
    let mut prototypes = false;
    let mut summary = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prototypes" => prototypes = true,
            "--summary" => summary = true,
            "--identify" => {
                identify_path = Some(PathBuf::from(args.next().expect("--identify FILE")))
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    if prototypes {
        print_prototypes();
        return;
    }

    let identify = hashcat_identify(identify_path);
    let rows = rows(identify.as_ref());
    match summary {
        true => print_summary(&rows, identify.is_some()),
        false => print_report(&rows, identify.is_some()),
    }
}
