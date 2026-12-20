//! Name That Hash: the modern hash identification system.
//!
//! The Rust port of the Python package `name-that-hash` 1.x. The Python package (2.x) is
//! this crate, through the extension module `name_that_hash._nth` (py/).

pub mod check_hashes;
pub mod hash_info;
pub mod hash_namer;
pub mod hash_type_obj;
pub mod hashes;
pub mod prettifier;
pub mod runner;

pub use runner::{api_return_hashes_as_dict, api_return_hashes_as_json, Args};

/// Runs the `nth`/`name-that-hash` command with `argv` (the program name, then the
/// arguments) and returns its exit code.
pub fn cli_main<I, T>(argv: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    // Skeleton: the CLI is ported from name_that_hash/runner.py by a later change.
    let _argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    0
}
