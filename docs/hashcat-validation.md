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
  #164). 674 of the hash types carry a structural validator.

## Results

784 vectors, 719 identified (91.7%), 65 missed. The same 719 as before the validators: no
hashcat example hash that was found is lost.

Where the right hashcat mode ranks when it is found (719 vectors):

| rank | before | after |
| ---- | ------ | ----- |
| 1 | 308 | 335 |
| 2-3 | 88 | 79 |
| 4-10 | 81 | 81 |
| >10 | 242 | 224 |
| not found | 65 | 65 |

Candidates returned: 17,384 before, 14,782 after (mean 22.2 -> 18.9, median 4 -> 3, max 106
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
checkout; `scripts/add_hashcat_validators.py` writes them into `src/hashes.rs`. 674 hash
types have a validator: 671 from the hashcat 8.1.0 modules whose tokenizer table the script
can read, and 3 hand-written for modes hashcat 8.1.0 no longer ships a module for (2500 and
2501 WPA hccapx, 4600 triple SHA-1).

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
| false positives | 4,265 | 1,663 |
| vectors with any | 450 | 227 |
| prototypes producing any | 88 | 60 |
| candidates | 17,384 | 14,782 |

Leaders by prototype before (false positives, hash types, regex):

| false positives | hash types | regex |
| --------------- | ---------- | ----- |
| 1296 | 36 | `^[a-f0-9]{1024}$` |
| 537 | 27 | `^[a-f0-9]{40}(:.+)?$` |
| 472 | 34 | `^[a-f0-9]{64}(:.+)?$` |
| 396 | 2 | `^[a-f0-9]+$` |
| 297 | 24 | `^[a-f0-9]{128}(:.+)?$` |
| 216 | 23 | `^[a-f0-9]{32}:[a-z0-9]+$` |
| 210 | 15 | `^\$luks\$1\$...` (the LUKS v1 prototype) |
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
| 28 | 4 | `^[a-z0-9]{26,34}$` |
| 27 | 28 | `^\$veracrypt\$[a-f0-9]{128}\$[a-f0-9]{896}$` |
| 16 | 5 | `^[a-z0-9]{34}$` |
| 6 | 2 | `^\$2a\$[0-9]{1,}\$...` (bcrypt) |
| 5 | 1 | `^\$pdf\$[0-9]{1,}\*...` (PDF 1.1-1.3) |
| 4 | 2 | `^[a-f0-9]+$` |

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

Most of that is the field count. A salted hash type such as sha256($salt.$pass) (1410/1420)
is in the same prototype as the unsalted SHA-256 (1400), and the prototype's regex makes
the salt optional; its validator needs the second field, so it is no longer returned for a
bare 64-hex hash. The same holds for the 40-hex and 128-hex prototypes, for the
`32hex:salt` prototypes (the 3-field modes 31700 and 21900 no longer match a 2-field hash),
for the LUKS v1 modes (each needs its own hash and cipher in the signature) and for the WPA
hccapx modes (786 hex characters, `48435058` then `04000000`).

## What validation cannot fix

The 1,663 that remain:

| false positives | cause |
| --------------- | ----- |
| 1,296 | TrueCrypt and VeraCrypt legacy headers (36 modes, 36 vectors each). Binary modules (`OPTS_TYPE_BINARY_HASHFILE`), which `hashcat --identify` skips, so it accepts none of them. |
| 108 | modes 3720, 3721 and 4210, which only hashcat-legacy has; 8.1.0 has no module for them. |
| 55 | 190 LinkedIn (42) and 4600 triple SHA-1 (13), dropped from hashcat 8.1.0. |
| 44 | Bitcoin WIF (28501/28502/30901/30902, 28505/28506/30905/30906): base58 that must decode to a 25-byte key with a valid checksum and version byte. |
| 37 | 31500 DCC MS Cache (NT), `OPTS_TYPE_AUTODETECT_DISABLE`, which `--identify` skips. |
| 27 | VeraCrypt legacy (28 modes): same tokenizer, the module checks the header's parameters after it. |
| 6 | bcrypt's bridged duplicates 75000 and 79000. |
| 5 | PDF 10410, 10510 and 25400: same shape as 10400 and 10500. |
| 4 | WPA 2500 and 2501 on the two hccapx vectors (binary, `--identify` accepts nothing for them). |
| 81 | single-vector false positives from prototypes whose hash types hashcat rejects for that one string. |

Raw hex families are indistinguishable by shape. A 32-hex string is MD5, NTLM, MD4, Double
MD5 and 95 other hash types in Name-That-Hash's database, and `hashcat --identify` accepts 23
modes for the MD5 example hash (0, 900, 1000, 70, 2600, ...). Validation of field counts,
lengths and charsets cannot separate MD5 from NTLM from MD4 because they have the same shape;
only the order of the results can. The same holds for 40-hex (SHA-1 and friends), 64-hex
(SHA-256 and friends) and 128-hex (SHA-512 and friends).

## Performance

Release build, `compute_hashes_for_api`, best of 2-5 runs on the same machine (load average
about 1.5). "Before" is 215d311, the harness commit; "main" is cc349a9, which merged the web
app's lazy regexes and prefilter (#169); "after" is this branch on top of main.

| | before | main | after |
| - | ------ | ---- | ----- |
| 32-hex MD5 example, first call | 2.44 s | 56 ms | 52 ms |
| 32-hex MD5 example, warm call | 80 us | 91 us | 89 us |
| 767 fixture hashes under 100 KB | 407 ms | 499 ms | 475 ms |
| all 784 fixture hashes (17 LUKS headers, 129-513 KB each) | 5.93 s | 7.15 s | 7.02 s |

The validators add nothing measurable: the difference between main and after is inside the
run-to-run noise. The first call dropped from 2.44 s to about 50 ms with #169, not here.
The 17 LUKS headers dominate the full fixture in every column.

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
```

`tests/hashcat_validation.rs` pins the misses: a new miss fails the test, and so does a fix,
which should drop the mode from `KNOWN_MISSES`. It runs the 767 vectors whose hash is under
100 KB; the 17 LUKS headers are left out because they take minutes to identify in a debug
build (mode 29544 is one of them, so it is in the table above but not in `KNOWN_MISSES`).
The strict check over those 767 vectors is `#[ignore]`d; run it with
`cargo test --test hashcat_validation -- --ignored`.
