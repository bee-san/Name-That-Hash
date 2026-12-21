//! Prints the hash types Name-That-Hash returns for each line of stdin.
//!
//! Input: `label<TAB>hash` per line. Output: `label<TAB>hash<TAB>candidates`, where the
//! candidates are `name<US>hashcat mode<US>john format`, separated by `<RS>` (0x1f and 0x1e),
//! in result order. `scripts/compare_candidates.py` builds the input from the test vectors and
//! compares two runs of this, to check that a new check removes only wrong candidates.
//!
//! Usage: cargo run --release --example candidates < vectors.tsv > candidates.tsv

use std::io::{BufRead, Write};

use name_that_hash::hashes::Hashcat;
use name_that_hash::runner::compute_hashes_for_api;
use name_that_hash::Args;

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin is UTF-8");
        let Some((label, hash)) = line.split_once('\t') else {
            continue;
        };
        let results = compute_hashes_for_api([hash], Args::default());
        let candidates: Vec<String> = results
            .first()
            .map(|h| h.prototypes.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|info| {
                let mode = match info.hashcat {
                    Some(Hashcat::Mode(mode)) => mode.to_string(),
                    _ => String::new(),
                };
                format!(
                    "{}\u{1f}{mode}\u{1f}{}",
                    info.name,
                    info.john.unwrap_or_default()
                )
            })
            .collect();
        writeln!(out, "{label}\t{hash}\t{}", candidates.join("\u{1e}")).expect("stdout");
    }
}
