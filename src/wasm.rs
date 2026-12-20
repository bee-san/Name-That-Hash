//! The WebAssembly API, for the web page in web/ (feature `wasm`).

use wasm_bindgen::prelude::wasm_bindgen;

use crate::{api_return_hashes_as_json, Args};

/// Names every hash in `hashes` (one per line, blank lines skipped) and returns the JSON of
/// `nth --greppable`.
#[wasm_bindgen]
pub fn identify(hashes: &str, extreme: bool, base64: bool, popular_only: bool) -> String {
    let args = Args {
        popular_only,
        base64,
        extreme,
    };
    api_return_hashes_as_json(hashes.lines().filter(|l| !l.trim().is_empty()), args)
}

/// The version of the crate.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
