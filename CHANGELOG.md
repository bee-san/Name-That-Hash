# Changelog

## 2.0.0-alpha.2 (2026-12-20)

- 741 more hash types: 314 hashcat modes, 109 John the Ripper formats and 318 John dynamic
  subformats that 1.11.0 and 2.0.0-alpha.1 did not know (240 new prototypes: 444 in all, 1129
  hash types). Each regex is made from the example hash of the hashcat module (`ST_HASH`) or the
  John test vector, so a hash of that format is identified as it. The hashcat modes are the ones
  missing from hashcat, except STDOUT (2000), Hash Recipe (4000) and Plaintext (99999), which are
  not hashes.
- `tests/added_hashes.rs` checks the example hash of each of the 741, and `tests/hashcat.rs` has
  a test for each of the 314 new modes.

## 2.0.0-alpha.1 (2026-12-20)

The first alpha, 2.0.0-alpha.1, is released (2026-12-20) with everything below; 2.0.0a1 on
PyPI will be the same commit.

Name-That-Hash 2 is written in Rust: the crate `name-that-hash` is the hash database, the
identification and the `nth` and `name-that-hash` commands, with the same options, output and
behaviour as 1.11.0. The Python package is a layer over the crate with 1.x's API, and no
dependencies. docs/releasing.md says how Name-That-Hash is released.

### In the browser

- The feature `wasm` builds the crate for WebAssembly (`identify` and `version`), and
  web/index.html runs it in the browser, on GitHub Pages:
  https://bee-san.github.io/Name-That-Hash/ (workflow pages.yml).

### The Rust crate

- The crate `name-that-hash` holds the hash database of `name_that_hash/hashes.py` (213
  prototypes and 388 hash types, in the same order), the popularity ranking of
  `hash_info.py`, the regex matching of `hash_namer.py` and `check_hashes.py` (including
  base64 decoding and file input), and the JSON and dict API of `runner.py`
  (`api_return_hashes_as_json`, `api_return_hashes_as_dict`).
- Rust tests check everything the Python tests checked: `tests/api.rs` (57 tests from
  `test_main.py`), `tests/hashcat.rs` (215 definitions from `test_hashcat.py`) and
  `tests/cli.rs` (7 tests from `test_click.py`, against the `nth` binary). A golden parity test
  (`tests/parity/run.py` and `examples/parity.rs`) compared the crate with the Python
  implementation on 224 hashes from the Python tests: the same JSON, byte for byte.
- 3 tests are ignored because they fail on `main`'s Python too: `test_hashcat_16700` and
  `test_filevault_2` (`hashes.py` has no FileVault 2 prototype) and `test_if_all_tests_exist`
  (mode 22000, WPA-PBKDF2-PMKID+EAPOL, is in `hashes.py` with no test). `cargo test -- --ignored`
  reproduces the failures.

### The Python package on the crate

- `pip install name-that-hash` installs the crate's extension module (`py/`, PyO3, abi3) and
  modules that re-export it: `name_that_hash.runner.api_return_hashes_as_json`,
  `api_return_hashes_as_dict` and `main` keep their names and behaviour, and `nth`,
  `name-that-hash` and `python -m name_that_hash` run the crate's CLI.
- Removed: the dependencies on click and rich, and the modules of the Python implementation
  (`name_that_hash.hash_namer`, `hash_info`, `hashes`, `check_hashes`, `prettifier`,
  `HashTypeObj`).
- `tests/test_binding.py` (10 tests) tests the Python layer; the identification is tested in
  Rust.

### The `nth` command in Rust

- `nth` and `name-that-hash`, from `pip install name-that-hash` or
  `cargo install name-that-hash`, run the crate's CLI: the options, defaults, help, error
  messages and exit codes of 1.11.0, and the same output. `nth --version` prints the crate's
  version.
