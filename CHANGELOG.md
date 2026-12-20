# Changelog

## 2.0.0-alpha.3 (2026-12-20)

### The hash database

- 334 more hash types, the ones the database still lacked. It is now 740 prototypes and
  1,553 hash types (was 537 and 1,219).
- They are the disk-encryption, wallet and protocol families: VeraCrypt and TrueCrypt, LUKS
  v1 and v2, KeePass 1 and 2 (KDBX 3 and 4), GPG, FileVault 2, Apple Keychain, gocryptfs,
  Ansible Vault, Bitwarden, DPAPI, SQLCipher, MongoDB, SNMPv3, OpenSSH private keys, NetIQ
  SSPR, SAP CODVN, Kerberos, WPA, Bitcoin WIF and raw keys, MetaMask, MultiBit, Electrum,
  Dashlane, Streebog, Shake, MD6, xxHash, MurmurHash3, HighwayHash and more.
- `tests/added_hashes.rs` checks the sample of each of the 310 that have one, and
  `tests/hashcat.rs` gains a test for each of the 254 new hashcat modes.

## 2.0.0-alpha.2 (2026-12-20)

### The hash database

- 831 hash types that Name-That-Hash lacked, from hashcat and John the Ripper: the 313
  hashcat modes and 518 John formats that haiti does not have either. The database is now
  537 prototypes and 1,219 hash types (was 213 and 388).
- Each new hash type is placed by its example hash: the example of
  `docs/hashcat-example-hashes.md` for a hashcat mode, or the first test vector of the John
  format (`john --list=format-tests`). Its regex is the shape of that example: hex and
  base64 runs become character classes and the rest is literal. A hash type whose example
  already matched a prototype joins that prototype.
- `tests/added_hashes.rs` checks that the example of each of the 831 is identified as it,
  and `tests/hashcat.rs` has a test for each of the 313 new hashcat modes.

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
