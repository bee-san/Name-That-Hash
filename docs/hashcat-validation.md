# Name-That-Hash against hashcat's self-test hashes

How well Name-That-Hash identifies the example hash of every hashcat mode. The harness is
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
  #164).

## Results

784 vectors, 719 identified (91.7%), 65 missed.

Where the right hashcat mode ranks when it is found (719 vectors):

| rank | vectors |
| ---- | ------- |
| 1 | 308 |
| 2-3 | 88 |
| 4-10 | 81 |
| >10 | 242 |
| not found | 65 |

Candidates returned: 17,384 in total, mean 22.2, median 4, max 106. 12 vectors return
nothing.

`hashcat --identify` accepts the mode's own self-test hash for 719 of the 784 vectors; it
rejects 65 of its own example hashes (for example mode 2000's `ST_HASH` is the word
`hashcat`, mode 2500's is an hccapx hex blob, mode 99999 is plaintext). The two sets of 65
are not the same: only modes 17240 and 27100 are in both.

## False positives

A false positive here is a hashcat mode Name-That-Hash returns for a vector that
`hashcat --identify` rejects for that same string.

4,265 false positives over 450 of the 784 vectors, from 89 prototypes. 334 vectors have none.
Name-That-Hash returns more candidates than hashcat accepts for 469 vectors, fewer for 42,
and the same number for 273. hashcat itself accepts 8.9 modes per vector on average (median
1, max 34).

Leaders by prototype (false positives, hash types in the prototype, regex):

| false positives | hash types | regex |
| --------------- | ---------- | ----- |
| 1296 | 36 | `^[a-f0-9]{1024}$` |
| 537 | 27 | `^[a-f0-9]{40}(:.+)?$` |
| 472 | 34 | `^[a-f0-9]{64}(:.+)?$` |
| 396 | 2 | `^[a-f0-9]+$` |
| 297 | 24 | `^[a-f0-9]{128}(:.+)?$` |
| 210 | 15 | `^\$luks\$1\$(?:(?:sha1\|sha256\|sha512)\$(?:aes\|serpent\|twofish\|blowfish)\|ripemd160\$(?:aes\|serpent\|twofish))\$[a-z0-9:-]{9,16}\$(?:128\|256\|512)\$\d{1,10}\$[a-f0-9]{64}\$(?:[a-f0-9]{1000}){128,512}\$[a-f0-9]{1024}$` |
| 144 | 23 | `^[a-f0-9]{32}:[a-z0-9]+$` |
| 120 | 3 | `^[a-f0-9]{32}:.+$` |
| 118 | 3 | `^[a-f0-9]{32}(?::.+)?$` |
| 108 | 4 | `^[a-z0-9]{26,34}$` |

Leaders by hashcat mode (false positives, mode, name):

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

The raw-hex prototypes lead. `^[a-f0-9]{1024}$` has 36 hash types and matches the 36
TrueCrypt and VeraCrypt legacy headers; `hashcat --identify` accepts none of those headers,
so all 1,296 are false positives. `^[a-f0-9]+$` (WPA-EAPOL-PBKDF2 and WPA-EAPOL-PMK)
matches every all-hex vector: 198 of them. The 40-, 64- and 128-hex prototypes match 42, 51
and 38 vectors. The LUKS v1 prototype has 15 hash types and matches 15 of the 17 LUKS
headers; hashcat accepts one mode per header, so the other 14 count as false positives (210).

## Misses (65)

54 modes are not in the database at all; 11 are in the database but the regex does not match
hashcat's example hash.

| mode | hashcat name | why |
| ---- | ------------ | --- |
| 12 | PostgreSQL | not in the database |
| 2630 | md5(md5($pass.$salt)) | not in the database |
| 3730 | md5($salt1.strtoupper(md5($salt2.$pass))) | not in the database |
| 4410 | md5(sha1($pass).$salt) | not in the database |
| 4420 | md5(sha1($pass.$salt)) | not in the database |
| 4430 | md5(sha1($salt.$pass)) | not in the database |
| 17240 | PKZIP (Streaming) | not in the database |
| 17500 | SHA3-384 | not in the database |
| 18000 | Keccak-512 | not in the database |
| 20710 | sha256(sha256($pass).$salt) | not in the database |
| 21310 | md5($salt1.sha1($salt2.$pass)) | not in the database |
| 21400 | sha256(sha256_bin($pass)) | not in the database |
| 22200 | Citrix NetScaler (SHA512) | not in the database |
| 22600 | Telegram Desktop < v2.1.14 (PBKDF2-HMAC-SHA1) | not in the database |
| 24300 | sha1($salt.sha1($pass.$salt)) | not in the database |
| 24500 | Telegram Desktop >= v2.1.14 (PBKDF2-HMAC-SHA512) | not in the database |
| 24900 | Dahua Authentication MD5 | not in the database |
| 27100 | NetNTLMv2 (NT) | not in the database |
| 30000 | Python Werkzeug MD5 (HMAC-MD5 (key = $salt)) | not in the database |
| 30120 | Python Werkzeug SHA256 (HMAC-SHA256 (key = $salt)) | not in the database |
| 30500 | md5(md5($salt).md5(md5($pass))) | not in the database |
| 30600 | bcrypt(sha256($pass)) | not in the database |
| 31800 | 1Password, mobilekeychain (1Password 8) | not in the database |
| 32800 | md5(sha1(md5($pass))) | not in the database |
| 33000 | md5($salt1.$pass.$salt2) | not in the database |
| 33800 | WBB4 (Woltlab Burning Board) [bcrypt(bcrypt($pass))] | not in the database |
| 34800 | BLAKE2b-256 | not in the database |
| 34810 | BLAKE2b-256($pass.$salt) | not in the database |
| 34820 | BLAKE2b-256($salt.$pass) | not in the database |
| 36100 | yescrypt | not in the database |
| 40009 | sha224($pass.$salt) | not in the database |
| 40010 | sha224($salt.$pass) | not in the database |
| 40015 | AIX {ssha256} | not in the database |
| 40016 | AIX {ssha512} | not in the database |
| 40017 | AIX {ssha1} | not in the database |
| 40019 | GRUB 2 | not in the database |
| 40020 | Drupal7 | not in the database |
| 40021 | Cisco-IOS $8$ (PBKDF2-SHA256) | not in the database |
| 40022 | Django (PBKDF2-SHA256) | not in the database |
| 40023 | SAP CODVN H (PWDSALTEDHASH) iSSHA-1 | not in the database |
| 40024 | PBKDF2-HMAC-SHA256 | not in the database |
| 40026 | PrestaShop | not in the database |
| 40033 | Atlassian (PBKDF2-HMAC-SHA1) | not in the database |
| 40038 | Juniper/NetBSD sha1crypt | not in the database |
| 40046 | sha256($salt.sha256($pass)) | not in the database |
| 40047 | sha256(sha256($pass.$salt)) | not in the database |
| 40049 | sha256($salt.sha256_bin($pass)) | not in the database |
| 40067 | sha512(sha512($pass).$salt) | not in the database |
| 40068 | sha512(sha512_bin($pass).$salt) | not in the database |
| 40071 | md5($salt.md5($pass).$salt) | not in the database |
| 40075 | Citrix NetScaler (PBKDF2-HMAC-SHA256) | not in the database |
| 40076 | sha224(sha224($pass)) | not in the database |
| 40077 | sha224(sha1($pass)) | not in the database |
| 40176 | Tiger-192,4 | not in the database |
| 1711 | SSHA-512(Base64), LDAP {SSHA512} | regex does not match (SSHA-512(Base64), LDAP(SSHA-512)) |
| 3711 | MediaWiki B type | regex does not match (MediaWiki) |
| 4800 | iSCSI CHAP authentication, MD5(CHAP) | regex does not match (MD5(Chap), iSCSI CHAP Authentication) |
| 5500 | NetNTLMv1 / NetNTLMv1+ESS | regex does not match (NetNTLMv1-VANILLA / NetNTLMv1+ESS) |
| 6800 | LastPass + LastPass sniffed | regex does not match (Lastpass) |
| 7300 | IPMI2 RAKP HMAC-SHA1 | regex does not match (IPMI2 RAKP HMAC-SHA1) |
| 13600 | WinZip | regex does not match (WinZip) |
| 23400 | Bitwarden | regex does not match (Bitwarden) |
| 29544 | LUKS v1 RIPEMD-160 + Blowfish | regex does not match (LUKS v1 RIPEMD-160 + Blowfish) |
| 40031 | PBKDF2-HMAC-MD5 | regex does not match (PBKDF2-HMAC-MD5) |
| 40034 | PBKDF2-HMAC-SHA512 | regex does not match (PBKDF2-HMAC-SHA512) |

## What validation cannot fix

Raw hex families are indistinguishable by shape. A 32-hex string is MD5, NTLM, MD4, Double
MD5 and 95 other hash types in Name-That-Hash's database, and `hashcat --identify` accepts 23
modes for the MD5 example hash (0, 900, 1000, 70, 2600, ...). Name-That-Hash returns 99
candidates for it, 14 of which hashcat rejects. Validation of field counts, lengths and
charsets cannot separate MD5 from NTLM from MD4 because they have the same shape; only the
order of the results can. The same holds for 40-hex (SHA-1 and friends), 64-hex (SHA-256 and
friends) and 128-hex (SHA-512 and friends).

## Reproduce

```bash
# hashcat v8.1.0 checkout at b09d6f32499d820a69fbf52c762e3f941dc19d2b
python3 scripts/extract_hashcat_st_hashes.py /path/to/hashcat

# hashcat v8.1.0 release binary (hashcat-8.1.0.7z); about 75 minutes with --jobs 4
python3 scripts/hashcat_identify.py /path/to/hashcat-8.1.0/hashcat.bin --jobs 4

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
