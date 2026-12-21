# Name-That-Hash against hashcat's self-test hashes

How well Name-That-Hash identifies the example hash of every hashcat mode, and how many
hashcat modes it returns that hashcat itself rejects. The harness is
`examples/hashcat_validation.rs`; every number here comes from it.

## Vectors

- hashcat v8.1.0, commit `b09d6f32499d820a69fbf52c762e3f941dc19d2b`.
- 786 modules (`src/modules/module_*.c`), 784 with a pasteable `ST_HASH`. Skipped: mode 4000
  (Hash Recipe, `MODULE_OWN_ST_HASH`, computed from `--hash-recipe`) and mode 14600 (LUKS v1
  legacy, `ST_HASH` is NULL, file-based). They are listed in
  `tests/fixtures/hashcat_st_hashes_skipped.tsv`.
- `tests/fixtures/hashcat_st_hashes.tsv`: mode, name, hash. The names come from hashcat's
  `docs/hashcat-example-hashes.md`. 17 of the hashes are LUKS headers (129-513 KB each), which
  is why the file is 4.6 MB.
- `tests/fixtures/hashcat_identify.tsv`: for every vector, the modes `hashcat --identify`
  reports for it. From the hashcat v8.1.0 release binary (`hashcat-8.1.0.7z`, sha256
  `876b8f03c980580a5293334476ddf9ebf5781c4f730c87373c1b4d44eeea97a0`, the digest GitHub
  publishes for that asset).
- Database: 1,553 hash types in 740 prototypes (2.0.0-alpha.3 plus the 334 types added in
  #164). 689 of the hash types carry a structural validator; 53 of those (48 modes) also
  carry a semantic check.

## Results

784 vectors, 719 identified (91.7%), 65 missed. The same 719 as before the validators: no
hashcat example hash that was found is lost.

Where the right hashcat mode ranks when it is found (719 vectors):

| rank | before | after |
| ---- | ------ | ----- |
| 1 | 308 | 341 |
| 2-3 | 88 | 77 |
| 4-10 | 81 | 79 |
| >10 | 242 | 222 |
| not found | 65 | 65 |

The "after" column is the branch tip, which includes the refreshed popular hash list
(`src/hash_info.rs`). That moved two vectors into the top 3: mode 300 (MySQL4.1/MySQL5.x,
rank 23 -> 2) and mode 17400 (SHA3-256, rank 12 -> 2). Keccak-256 (mode 17800) went from rank
2 to 3. No vector lost rank 1.

Candidates returned: 17,384 before, 14,711 after (mean 22.2 -> 18.8, median 4 -> 3, max 106
-> 92). 12 vectors return nothing before, 16 after.

`hashcat --identify` accepts the mode's own self-test hash for 719 of the 784 vectors; it
rejects 65 of its own example hashes (for example mode 2000's `ST_HASH` is the word
`hashcat`, mode 2500's is an hccapx hex blob, mode 99999 is plaintext). The two sets of 65
are not the same: only modes 17240 and 27100 are in both.

## Structural validation

A hash type can carry a `Validator` (`src/validator.rs`): the fields of the hash, the
separator before each field, each field's length range, its character set (hex, base16,
digits, base64, crypt base64, base64url, base58, bech32, base32hex), fixed signatures, an
optional `rounds=N$`, and the length a base64 field must decode to. The prototype's regex is
still the prefilter: a validator runs only on a regex match, and a hash type whose validator
fails is dropped from the results even when another hash type of the same prototype passes.
With `--extreme`, the validator checks the text the regex matched.

The validators are ports of hashcat's tokenizer tables (`hc_token_t` in each
`src/modules/module_*.c`): the field count, separators, lengths, `TOKEN_ATTR_VERIFY_*`
character sets and signatures, and the decoded-length checks a module makes after
`base64_decode`. `scripts/extract_hashcat_tokenizers.py` reads the tables out of a hashcat
checkout; `scripts/add_hashcat_validators.py` writes them into `src/hashes.rs`. 689 hash
types have a validator: 674 from the tokenizer tables, 3 hand-written for modes hashcat 8.1.0
no longer ships a module for (2500 and 2501 WPA hccapx, 4600 triple SHA-1), and 15 for modes
whose tokenizer table the extractor cannot split (25400, 25410 and 38800 have hand-written
fields; the 11 check-only modes have 12 hash types, 7100 has two).

## Semantic checks

Some checks are not about shape: a cost or iteration range, a version byte, a checksum,
length fields that must agree with the data, or a decoded payload that must parse. Those
live in `src/checks.rs` and are attached to the validator as `check: Option<fn(&str) -> bool>`
(`src/validator.rs`). The check runs only after the fields pass.

Ported from hashcat's `module_hash_decode` after the tokenizer:

| check | modes | hashcat module |
| ----- | ----- | -------------- |
| bcrypt cost <= 31 (<= 19 for the FPGA bridge) | 3200, 75000, 79000 | module_03200.c, module_75000.c, module_79000.c |
| Base58Check: 25 bytes, version 0x00 or 0x05, double-SHA-256 checksum | 28501, 28502, 30901, 30902 (0x00); 28505, 28506, 30905, 30906 (0x05) | module_28501.c, module_28505.c, module_30901.c, module_30905.c |
| PDF version/revision, bits, id/u/o lengths and hex lengths that agree | 10400, 10410, 10420, 10500, 10510, 25400, 25410 | module_10400.c, module_10500.c, module_10510.c, module_25400.c |
| SAP user name: 1..12 characters, no leading `!` or `?` | 7701, 7800, 7801 | module_07701.c, module_07800.c, module_07801.c |
| iTunes version, iteration >= 1, dpic/dpsl rules | 14700, 14800 | module_14700.c, module_14800.c |
| BestCrypt version fields, iteration, cipher/mode/hash ids, salt size vs hex length | 37900, 37901, 37902, 37903 | module_37900.c, module_37901.c, module_37902.c, module_37903.c |
| OpenBSD softraid KDF id and iteration 1..u32::MAX | 38800, 38810 | module_38800.c, module_38810.c |
| JWT: signature decodes to 32/48/64 bytes; header and payload decode to JSON objects | 16500 | module_16500.c |
| md5crypt/sha256crypt/sha512crypt `rounds=N` in 1000..999999999 | 500, 1800, 7400 | module_00500.c, module_01800.c, module_07400.c |
| PBKDF2/passlib/Django/macOS/GRUB/Web2py/QNX/Shiro iteration >= 1; sha1crypt >= 99; Drupal 7 cost <= 31; Blockchain second password `bs:` and iteration >= 1 | 10900, 20200, 20300, 20400, 10000, 7100, 40018, 7200, 15100, 7900, 40050, 40041, 40179, 40035, 40040 | module_40024.c, module_40042.c, module_40043.c, module_40044.c, module_40022.c, module_40018.c, module_40019.c, module_40038.c, module_40020.c, module_40050.c, module_40041.c, module_40035.c, module_40040.c |

Left on purpose:

- Mode 29400 (VeraCrypt Argon2id) has no module in hashcat 8.1.0, so there is no
  `module_hash_decode` to port; its 27 false positives stay.
- Mode 25410 has no module in 8.1.0 either; its check follows module_10510.c (the same
  RC4-40 rules) and module_25400.c (the user-and-owner layout).
- The sha*crypt modules parse `rounds=N` with `hc_strtoul` and do not bound it; the
  1000..999999999 range is crypt(3)'s.
- The md5crypt prototype's regex does not match `rounds=N` (hashcat's module_00500.c does),
  so the 500 check only runs on hashes the regex matches; the 1800 and 7400 checks run on
  `rounds=` hashes.
- The 40xxx modes hashcat 8.1.0 renumbered (AIX, GRUB, Drupal 7, Cisco, Django, SAP CODVN H,
  PBKDF2-HMAC-SHA256, PrestaShop, sha1crypt, passlib, Shiro, macOS) are still in the
  database under their old mode numbers; the checks are attached to those types, so the
  mode-number false positives stay.
- Binary modules, dropped modes and the `OPTS_TYPE_AUTODETECT_DISABLE` ones are unchanged
  (see below).

Modes left without a validator, because hashcat 8.1.0's tokenizer is narrower than the
prototype's regex and a validator would drop hashes Name-That-Hash identifies today:

| mode | why |
| ---- | --- |
| 6800 Lastpass | hashcat takes the 4-field sniffed format, the regex also takes the 3-field format |
| 10700 PDF 1.7 Level 8 | hashcat takes 16 fields, the test hash has 11 |
| 22911, 22921, 22931, 22941, 22951, 36800 OpenSSH | hashcat wants `$sshng$` first, the regex also takes John's `id_ed25519:` prefix |
| 23400 Bitwarden | hashcat takes the 6-field v2 format, the regex also takes the 5-field v1 format |
| 29544 LUKS v1 RIPEMD-160 + Blowfish | its hashcat example hash is a link to hashcat's LUKS test files, which the prototype matches |

190 LinkedIn is left out too: its example hash is a bare 40-hex string, which the regex
already matches.

## False positives

A false positive here is a hashcat mode Name-That-Hash returns for a vector that
`hashcat --identify` rejects for that same string.

| | before | after |
| - | ------ | ----- |
| false positives | 4,265 | 1,592 |
| vectors with any | 450 | 200 |
| prototypes producing any | 88 | 48 |
| candidates | 17,384 | 14,711 |

Leaders by prototype before (false positives, hash types, regex):

| false positives | hash types | regex |
| --------------- | ---------- | ----- |
| 1296 | 36 | `^[a-f0-9]{1024}$` |
| 537 | 27 | `^[a-f0-9]{40}(:.+)?$` |
| 472 | 34 | `^[a-f0-9]{64}(:.+)?$` |
| 396 | 2 | `^[a-f0-9]+$` |
| 297 | 24 | `^[a-f0-9]{128}(:.+)?$` |
| 216 | 23 | `^[a-f0-9]{32}:[a-z0-9]+$` |
| 210 | 15 | `^\\$luks\\$1\\$...` (the LUKS v1 prototype) |
| 120 | 3 | `^[a-f0-9]{32}:.+$` |
| 118 | 3 | `^[a-f0-9]{32}(?::.+)?$` |
| 108 | 4 | `^[a-z0-9]{26,34}$` |

Leaders by prototype after:

| false positives | hash types | regex |
| --------------- | ---------- | ----- |
| 1296 | 36 | `^[a-f0-9]{1024}$` |
| 108 | 23 | `^[a-f0-9]{32}:[a-z0-9]+$` |
| 55 | 27 | `^[a-f0-9]{40}(:.+)?$` |
| 37 | 1 | `^(([^\\:*?"<>|\n]+:)|(M\$.+#))?[a-f0-9]{32}(:[^\\\/:*?"<>|\n]+)?$` |
| 27 | 28 | `^\$veracrypt\$[a-f0-9]{128}\$[a-f0-9]{896}$` |
| 6 | 2 | `^\$2a\$[0-9]{1,}\$...` (bcrypt) |
| 4 | 2 | `^[a-f0-9]+$` |
| 4 | 2 | `^[a-f0-9]{64}\*[a-f0-9]{16}$` |
| 4 | 2 | `^hashcat$` |
| 2 | 1 | `^(?:[a-f0-9]{32}\*...` (WPA-PMKID) |

Leaders by hashcat mode before (false positives, mode, name):

| false positives | mode | name |
| --------------- | ---- | ---- |
| 261 | 6000 | RIPEMD-160 |
| 231 | 1420 | sha256($salt.$pass) |
| 198 | 2501 | WPA-EAPOL-PMK |
| 198 | 2500 | WPA-EAPOL-PBKDF2 |
| 61 | 31500 | Domain Cached Credentials (DCC), MS Cache (NT) |
| 59 | 31700 | md5(md5(md5($pass).$salt1).$salt2) |
| 59 | 21900 | md5(md5(md5($pass.$salt1)).$salt2) |
| 42 | 4600 | sha1(sha1(sha1($pass))) |
| 42 | 190 | LinkedIn |
| 40 | 26403 | AES-256-ECB NOKDF (PT = $salt, key = $pass) |

Leaders by hashcat mode after:

| false positives | mode | name |
| --------------- | ---- | ---- |
| 42 | 190 | LinkedIn |
| 37 | 31500 | Domain Cached Credentials (DCC), MS Cache (NT) |
| 36 | 13783 | VeraCrypt Streebog-512 + XTS 1536 bit + boot-mode (legacy) |
| 36 | 13782 | VeraCrypt Streebog-512 + XTS 1024 bit + boot-mode (legacy) |
| 36 | 13781 | VeraCrypt Streebog-512 + XTS 512 bit + boot-mode (legacy) |
| 36 | 13773 | VeraCrypt Streebog-512 + XTS 1536 bit (legacy) |
| 36 | 13772 | VeraCrypt Streebog-512 + XTS 1024 bit (legacy) |
| 36 | 13771 | VeraCrypt Streebog-512 + XTS 512 bit (legacy) |
| 36 | 13763 | VeraCrypt SHA256 + XTS 1536 bit + boot-mode (legacy) |
| 36 | 13762 | VeraCrypt SHA256 + XTS 1024 bit + boot-mode (legacy) |

What the validators removed, by mode: 6000 RIPEMD-160 261 -> 0, 1420 sha256($salt.$pass)
231 -> 0, 2500 and 2501 198 each -> 2 each, 31500 61 -> 37, 31700 and 21900 59 each -> 0,
4600 42 -> 13, 26401-26403 40 each -> 0. By prototype: the 64-hex and 128-hex prototypes
472 and 297 -> 0, the LUKS v1 prototype 210 -> 0, `^[a-f0-9]{32}:.+$` 120 -> 0,
`^[a-f0-9]{32}(?::.+)?$` 118 -> 0, `^[a-f0-9]+$` 396 -> 4, `^[a-f0-9]{40}(:.+)?$` 537 -> 55.

What the semantic checks removed: Bitcoin 28501/28502/30901/30902 7 each -> 0 and
28505/28506/30905/30906 4 each -> 0, SAP 7701/7800/7801 3 each -> 0, 25410 5 -> 1, 10510
2 -> 0, 10410 3 -> 2, 10400 1 -> 0, 37900-37903 1 each -> 0, 14700/14800 1 each -> 0,
38800/38810 1 each -> 0, 40040 1 -> 0, 40041 1 -> 0. That is 71 of the 1,663, and it moves
6 vectors to rank 1 (the Bitcoin, BestCrypt, iTunes, OpenBSD and Web2py examples).

Most of the validator cut is the field count. A salted hash type such as
sha256($salt.$pass) (1410/1420) is in the same prototype as the unsalted SHA-256 (1400), and
the prototype's regex makes the salt optional; its validator needs the second field, so it
is no longer returned for a bare 64-hex hash. The same holds for the 40-hex and 128-hex
prototypes, for the `32hex:salt` prototypes (the 3-field modes 31700 and 21900 no longer
match a 2-field hash), for the LUKS v1 modes (each needs its own hash and cipher in the
signature) and for the WPA hccapx modes (786 hex characters, `48435058` then `04000000`).

## What validation cannot fix

The 1,592 that remain:

| false positives | cause |
| --------------- | ----- |
| 1,296 | TrueCrypt and VeraCrypt legacy headers (36 modes, 36 vectors each). Binary modules (`OPTS_TYPE_BINARY_HASHFILE`), which `hashcat --identify` skips, so it accepts none of them. |
| 108 | modes 3720, 3721 and 4210, which only hashcat-legacy has; 8.1.0 has no module for them. |
| 55 | 190 LinkedIn (42) and 4600 triple SHA-1 (13), dropped from hashcat 8.1.0. |
| 37 | 31500 DCC MS Cache (NT), `OPTS_TYPE_AUTODETECT_DISABLE`, which `--identify` skips. |
| 27 | 29400 VeraCrypt Argon2id: hashcat 8.1.0 has no module for it, so there is no `module_hash_decode` to port. |
| 6 | bcrypt's bridged duplicates 75000 and 79000. |
| 4 | WPA 2500 and 2501 on the two hccapx vectors (binary, `--identify` accepts nothing for them). |
| 4 | Generic Hash bridged duplicates 73000 and 74000. |
| 4 | Plaintext 2000 and 99999 on the `hashcat` vectors. |
| 4 | 10410 and 25400: same shape as 10400 and 10500. |
| 4 | 7100 macOS and 20300 passlib: old mode numbers; 8.1.0 reports 40018 and 40043. |
| 16 | Same-shape pairs where `--identify` accepts only one: 31600 DCC2, 27000 NetNTLMv1, 9710 and 9810 oldoffice colliders, 35300 and 35400 Kerberos, 20510 PKZIP Master Key, 22001 WPA-PMK. |
| 27 | Single-vector false positives: old mode numbers (6400/6500/6700, 7200, 7900, 9200, 10000, 10300, 10900, 11000, 15100, 20200, 20400, 40179) and own-vector rejections (10420, 25410, 16800, 16801, 17060, 24610, 16000, 32300, 39400, 40011, 9000, 9720, 9820). |

Raw hex families are indistinguishable by shape. A 32-hex string is MD5, NTLM, MD4, Double
MD5 and 95 other hash types in Name-That-Hash's database, and `hashcat --identify` accepts 23
modes for the MD5 example hash (0, 900, 1000, 70, 2600, ...). Validation of field counts,
lengths and charsets cannot separate MD5 from NTLM from MD4 because they have the same shape;
only the order of the results can. The same holds for 40-hex (SHA-1 and friends), 64-hex
(SHA-256 and friends) and 128-hex (SHA-512 and friends).

## Performance

Release build, `compute_hashes_for_api`, best of 2-5 runs on the same machine (load average
about 1.2-1.5). "Before" is 215d311, the harness commit; "main" is cc349a9, which merged the
web app's lazy regexes and prefilter (#169); "card 2" is 21d5b5d, the structural validators;
"checks" is this branch.

| | before | main | card 2 | checks |
| - | ------ | ---- | ------ | ------ |
| 32-hex MD5 example, first call | 2.44 s | 56 ms | 52 ms | 43 ms |
| 32-hex MD5 example, warm call | 80 us | 91 us | 89 us | 64 us |
| 767 fixture hashes under 100 KB | 407 ms | 499 ms | 475 ms | 475 ms |
| all 784 fixture hashes (17 LUKS headers, 129-513 KB each) | 5.93 s | 7.15 s | 7.02 s | 7.07 s |

The checks add nothing measurable. Measured back to back with 21d5b5d on the same machine,
21d5b5d gave 56 ms, 62 us, 502 ms and 7.17 s and this branch gave 43 ms, 64 us, 475 ms and
7.07 s; the difference is inside the run-to-run noise. The first call dropped from 2.44 s to
about 50 ms with #169, not here. The 17 LUKS headers dominate the full fixture in every
column.

## Beyond hashcat

The validators and semantic checks above do what hashcat does. `src/format_checks.rs` adds
checks hashcat does not make, each taken from the format's specification or from what the
reference implementation always outputs. A check only rejects strings the format can never
produce; none of them guesses.

### How they were checked

A second harness covers more than hashcat's examples: `examples/candidates.rs` prints the
candidates for each vector and `scripts/compare_candidates.py` compares two runs. The vectors
are 8,662 hashes: the 784 hashcat self-test hashes, the 780 hashes of `tests/hashcat.rs`, the
1,140 of `tests/added_hashes.rs`, and the 5,958 test vectors of John the Ripper
1.9.0-jumbo-1+bleeding-0ec9c550f2 (`john --list=format-tests`). A removed candidate whose
hashcat mode, John format or name matches the vector's label is a lost hash.

Before and after: 3,983 vectors are identified as their label both times, and 0 candidates
that match their vector's label are removed. The candidates returned drop from 72,779 to
69,136.

```bash
john --list=format-tests > john-tests.tsv
python3 scripts/compare_candidates.py vectors --john john-tests.tsv > vectors.tsv
cargo run --release --example candidates < vectors.tsv > before.tsv
# ... change the database ...
cargo run --release --example candidates < vectors.tsv > after.tsv
python3 scripts/compare_candidates.py compare before.tsv after.tsv
```

### The checks

"Removed" is the number of wrong candidates the check takes off the 8,662 vectors; the
hashcat column is the share of that on the 1,564 hashcat vectors (`hc:` labels).

| check | hash types | where the rule comes from | removed | of which hashcat |
| ----- | ---------- | ------------------------- | ------- | ---------------- |
| An unsalted digest is exactly its digest length, with no `:salt` field | 35 types in the `^[a-f0-9]{N}(:.+)?$` prototypes: RIPEMD-256, HAVAL-160/256, Tiger-160, HAS-160, LinkedIn, BLAKE2/BLAKE3, Skein, Shake, Streebog, SM3, PANAMA, GOST, Salsa10/20, MD6-128/512, `sha512(sha512($pass).sha512($pass))` | the digest size in each algorithm's specification; the prototype's regex makes the salt optional for its salted members | 1,568 | 1,268 |
| HAVAL-128 and RIPEMD-128 are 32 hex digits (after an optional `$haval$` or `$ripemd$`) | 2 | 128-bit digests (HAVAL paper, 1992; RIPEMD-160 paper, 1996, section 6); the regexes took 32-64 and 32-40 hex digits | 492 | 180 |
| DES crypt blocks: a 2-character salt then 11 characters per DES block, and the last character of each block has its two padding bits clear (`.26AEIMQUYcgkosw`) | BigCrypt, Crypt16 | crypt(3)'s DES encoding of a 64-bit block in 11 six-bit characters (FreeSec `crypt-des.c`); descrypt's regex already had the padding rule | 1,032 | 434 |
| Cisco type 7: two decimal digits (the key offset), then whole bytes of hex | Cisco Type 7 | the type 7 layout: `%02d` offset into the XOR key, one hex pair per byte | 550 | 221 |
| Base58Check: 25 bytes for an address, 37 for an uncompressed WIF key, with the double-SHA-256 checksum | CryptoCurrency(Adress), CryptoCurrency(PrivateKey) | Bitcoin wiki, "Base58Check encoding" and "Wallet import format" | 1 | 0 |
| BIP38: Base58Check of 43 bytes starting `01 42`, flag byte `c0` or `e0` | 44300 | BIP-0038, "Encryption when EC multiply flag is not used" | 0 | 0 |
| Bech32 checksum, `bc` prefix, witness version 0, 20-byte program | 28503, 28504, 30903, 30904 | BIP-0173 | 0 | 0 |
| bcrypt padding bits: the salt's 22nd character is one of `.Oeu`, the hash's 31st one of `.CGKOSWaeimquy26` | 3200, Blowfish(OpenBSD), Woltlab, Django bcrypt and bcrypt-SHA256, passlib bcrypt-sha256, 25600, 25800, 28400, 30601, 35500 | OpenBSD `lib/libc/crypt/bcrypt.c` (`encode_base64`) and crypt_blowfish (`BF_encode`) write the unused bits as zero and re-encode the salt from its 16 decoded bytes | 0 | 0 |
| Argon2 PHC string: `v` is 16 or 19, `t` >= 1, `p` in 1..2^24-1, `m` >= 8 * `p`, salt >= 8 bytes, hash >= 4 bytes | Argon2i, Argon2d, Argon2id | phc-winner-argon2 `include/argon2.h` (`ARGON2_MIN_*`, `ARGON2_MAX_LANES`), RFC 9106 section 3.1 | 0 | 0 |
| JWT: the JOSE header has an `alg` member | 16500 | RFC 7515 section 4.1.1 ("MUST be present") | 0 | 0 |

The last five remove nothing on the example set because every example of those types is a
real hash. They reject near misses: a mistyped address or key, a bcrypt string with a
changed last character, an Argon2 string with impossible parameters, a JWT-shaped string
whose header is not a JOSE header. `tests/format_checks.rs` has a valid hash and a rejected
near miss for every check.

On hashcat's 784 self-test hashes (the harness above):

| | before | after |
| - | ------ | ----- |
| identified | 719 | 719 |
| rank 1 | 341 | 350 |
| rank 2-3 | 77 | 86 |
| rank 4-10 | 79 | 87 |
| rank > 10 | 222 | 196 |
| candidates | 14,711 | 13,603 |
| false positives (`--identify` rejects) | 1,592 | 1,563 |

The false positives move less than the candidates because most of the types these checks
narrow (BigCrypt, Cisco type 7, HAVAL, Skein, BLAKE2...) have no hashcat mode, so the
hashcat metric never counted them. 29 of the 1,592 go: LinkedIn (190) on salted 40-hex
vectors, 42 -> 13.

### A pwdump line

`user:RID:LM:NT:::` (pwdump, secretsdump, the SAM dump layout John reads) returned nothing
before. It now has its own prototype and returns NTLM (1000, `nt`) then LM (3000, `lm`). The
layout says which field is which, so the order is certain. A bare `LM:NT` pair
(`32hex:32hex`) keeps its order: `md5($pass.$salt)` with a 32-hex salt has the same shape.

### Performance

`nth -f` on 1,000 hashes (250 each of 32, 40, 64 and 128 hex digits), release build, 10
alternating runs on the same machine (load average about 3.5-4): main 1.07 s median, this
branch 1.03 s. The output is smaller (on that file the branch drops BigCrypt from all 1,000
hashes, Cisco type 7 from 608, HAVAL-128 from 500 and RIPEMD-128 from 250), which is where
the small gain comes from. The checks run only after a prototype's regex has matched.

WebAssembly, in Node 20 (`initSync`, then the first `identify` of an MD5 hash), 15
alternating runs: main 241 ms median (min 181 ms), this branch 247 ms (min 170 ms). The
difference is inside the run-to-run noise. `scripts/wasm_smoke.mjs` passes 6/6 against the
native build.

### What is still ambiguous

Hashes made only of hex characters are ambiguous by nature. A bare 32-hex string can be MD5,
NTLM, MD4, RIPEMD-128, HAVAL-128, Tiger-128, MD2 and about 90 other types, and nothing in
the string tells them apart; the same holds for 40, 64 and 128 hex digits. The John dynamic
formats written as `hash$salt` (`haval256_3($s.$p)`, `ripemd128($p.$s)` and the rest) share
one shape per digest length in the same way. These checks remove the candidates whose
length or field layout is wrong; they do not, and cannot, pick between same-shape types.
Most of the remaining wrong candidates on the example set are of this kind.

Not done: DER header checks for PKCS#12 and keystore blobs (no wrong candidates on the
example set to remove), EIP-55 (the database has no Ethereum address type), and Cisco type 4,
whose padding bits depend on a bit order not confirmed from a primary source.

## Reproduce

```bash
# hashcat v8.1.0 checkout at b09d6f32499d820a69fbf52c762e3f941dc19d2b
python3 scripts/extract_hashcat_st_hashes.py /path/to/hashcat

# hashcat v8.1.0 release binary (hashcat-8.1.0.7z); about 75 minutes with --jobs 4
python3 scripts/hashcat_identify.py /path/to/hashcat-8.1.0/hashcat.bin --jobs 4

# the validators in src/hashes.rs, from the same checkout
python3 scripts/extract_hashcat_tokenizers.py /path/to/hashcat
python3 scripts/add_hashcat_validators.py /path/to/hashcat

# the numbers above
cargo run --release --example hashcat_validation -- --summary

# the per-vector table (mode, name, found, rank, candidates, hashcat_accepts,
# false_positives, fp_prototypes)
cargo run --release --example hashcat_validation

# the regression test
cargo test --test hashcat_validation

# the semantic checks: example passes, near miss rejected
cargo test --test semantic_checks

# the checks beyond hashcat: valid hash passes, near miss rejected
cargo test --test format_checks
```

## Summaries

541 of the 1,553 hash types have a one-line `description`: the `Summary` line in the CLI and
the web app, and the `description` field of the JSON. A description says what the hash type is
used for or where you meet it, written from hashcat's `HASH_CATEGORY`, John's source comments
and the vendors' documentation. Hash types whose name already says that (`sha1($p.$s)`, the
VeraCrypt and LUKS variants) have none. Two old descriptions were wrong
and are fixed: raw MD5 is not what Linux shadow files hold, and Bitcoin does not use SHA-512.

`tests/hashcat_validation.rs` pins the misses: a new miss fails the test, and so does a fix,
which should drop the mode from `KNOWN_MISSES`. It runs the 767 vectors whose hash is under
100 KB; the 17 LUKS headers are left out because they take minutes to identify in a debug
build (mode 29544 is one of them, so it is in the table above but not in `KNOWN_MISSES`).
The strict check over those 767 vectors is `#[ignore]`d; run it with
`cargo test --test hashcat_validation -- --ignored`.
