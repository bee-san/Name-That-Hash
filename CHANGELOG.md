# Changelog

## 2.0.0 (2026-12-21)

Name-That-Hash 2: the Rust rewrite, released. It is everything in the alphas below, plus the
web app work since 2.0.0-alpha.4. Compared with 1.11.0:

- Written in Rust. The Python package is a thin layer over the crate with the same API, and
  `nth` takes the same options. On a 4-core Linux machine, one hash takes 0.06 s (1.11.0:
  0.3 s) and 1,000 hashes from a file 1.1 s (1.11.0: 57 s).
- 1,553 hash types (1.11.0: 388), and 689 of them check the structure hashcat's tokenizer
  checks, plus checks hashcat does not make (`docs/hashcat-validation.md`).
- 541 one-line summaries of what a hash type is used for (1.11.0: 33), and 40 popular hash
  types listed first (1.11.0: 15).

### The web app

- https://bee-san.github.io/Name-That-Hash/ compiles each hash type's regex the first time it
  is needed, so the first answer takes 66 ms instead of 5.9 s, and it names hashes in a Web
  Worker, so the page never freezes.
- A service worker caches the site after the first visit: later visits load from the cache and
  it works with no network. The cache is named after the version and commit, so a new deploy
  replaces it.
- A social card for links to the site, a shorter intro, a GitHub link under the title, and a
  small box asking for a GitHub star after a hash you typed is named. Nothing is stored in the
  browser (no cookies, no localStorage).

## 2.0.0-alpha.4 (2026-12-21)

### The hash database

- 689 of the 1,553 hash types now check the shape of the string their regex matched: the
  fields, the separator before each, their lengths and character sets, fixed signatures and
  the length a base64 field decodes to (`src/validator.rs`). They are ports of hashcat's
  tokenizer tables (`scripts/extract_hashcat_tokenizers.py`,
  `scripts/add_hashcat_validators.py`). 53 of them (48 hashcat modes) also check a cost,
  version, checksum or length field (`src/checks.rs`).
- On hashcat's 784 self-test hashes, the hashcat modes Name-That-Hash returns that
  `hashcat --identify` rejects drop from 4,265 to 1,592, and the candidates returned from
  17,384 to 14,711. The right mode ranks first for 341 vectors (was 308), and no example
  hash that was found before is lost. `docs/hashcat-validation.md` has the numbers and
  `examples/hashcat_validation.rs` reproduces them.
- The popular hash list (`src/hash_info.rs`) is 40 hash types (was 15): raw MD5, MD4, NTLM,
  SHA-1, SHA-2, SHA3-256 and Keccak-256; the Unix crypt hashes, Argon2, scrypt and yescrypt;
  PBKDF2; Django, WordPress, phpBB and Drupal; NetNTLM, Kerberos, DCC and DCC2; WPA; MySQL,
  MSSQL and PostgreSQL; HMAC-SHA1. The old list named SHA-338, which no hash type has.
- 541 of the 1,553 hash types have a one-line description (was 33): the `Summary` line in
  the CLI and the web app, and the `description` field of the JSON. A description says what
  the hash type is used for or where you meet it; hash types whose name already says that
  (a salted `sha1($p.$s)`, a VeraCrypt or LUKS variant) have none. Two old descriptions were wrong and are
  fixed: raw MD5 is not what Linux shadow files hold, and Bitcoin uses SHA-256, not SHA-512.
- Checks hashcat does not make, from each format's specification or reference implementation
  (`src/format_checks.rs`): unsalted digests have no salt field, HAVAL-128 and RIPEMD-128 are
  32 hex digits, BigCrypt and Crypt16 are whole DES blocks with clear padding bits, Cisco type
  7 starts with a two-digit offset, bcrypt's salt and hash end in characters with clear
  padding bits, Argon2's parameters are within the reference implementation's limits, a JWT
  header has `alg`, and crypto addresses and keys pass their Base58Check or Bech32 checksum.
  On 8,662 test vectors (hashcat's, John the Ripper's and the test suite's) they remove 3,643
  wrong candidates and no right one; on hashcat's self-test hashes the right mode ranks first
  for 350 vectors (was 341).
- A pwdump line (`user:RID:LM:NT:::`) is identified as NTLM, then LM. It returned nothing.

### Credit

- The validators, the checks, the self-test hashes and the descriptions are taken from
  hashcat (MIT), John the Ripper and the vendors' documentation. `NOTICE` and `LICENSE` say
  which files.

### Tests

- `tests/hashcat_validation.rs` pins the hashcat vectors Name-That-Hash still misses,
  `tests/semantic_checks.rs` checks each semantic check accepts its example and rejects a
  near miss, `tests/popular.rs` checks the popular list and `tests/descriptions.rs` checks
  the descriptions in the CLI, JSON and wasm output.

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
  hashcat modes and 518 John formats that were still missing. The database is now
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
