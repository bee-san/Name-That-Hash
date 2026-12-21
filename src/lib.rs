//! Name That Hash: the modern hash identification system.
//!
//! The Rust port of the Python package `name-that-hash` 1.x. The Python package (2.x) is
//! this crate, through the extension module `name_that_hash._nth` (py/).

pub mod check_hashes;
pub mod checks;
pub mod cli;
pub mod format_checks;
pub mod hash_info;
pub mod hash_namer;
pub mod hash_type_obj;
pub mod hashes;
pub mod prettifier;
pub mod runner;
pub mod validator;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use runner::{api_return_hashes_as_dict, api_return_hashes_as_json, Args};

pub use cli::cli_main;
