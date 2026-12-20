//! The Rust API over the parity corpus, for tests/parity/run.py: for every hash of HASHES
//! (one per line) writes `hash\0json\0` to OUT, the JSON being `api_return_hashes_as_json`.
//!
//! Usage: cargo run --release --example parity -- HASHES OUT

use std::io::Write;

use name_that_hash::{api_return_hashes_as_json, Args};

fn main() {
    let mut args = std::env::args().skip(1);
    let hashes_path = args.next().expect("usage: parity HASHES OUT");
    let out_path = args.next().expect("usage: parity HASHES OUT");
    let hashes = std::fs::read_to_string(hashes_path).expect("read HASHES");
    let mut out = std::io::BufWriter::new(std::fs::File::create(out_path).expect("create OUT"));
    for hash in hashes.lines() {
        let json = api_return_hashes_as_json([hash], Args::default());
        out.write_all(hash.as_bytes()).unwrap();
        out.write_all(b"\0").unwrap();
        out.write_all(json.as_bytes()).unwrap();
        out.write_all(b"\0").unwrap();
    }
}
