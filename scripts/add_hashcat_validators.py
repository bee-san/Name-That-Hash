#!/usr/bin/env python3
"""Write the hashcat tokenizer validators into src/hashes.rs.

Every hash type with a hashcat mode gets a `validator` field built from that mode's
tokenizer table (`scripts/extract_hashcat_tokenizers.py` reads it from hashcat's
`src/modules/module_*.c`). Hash types without a mode, or whose module has no tokenizer
table this script can read, get `validator: None`.

Modes hashcat 8.1.0 no longer ships a module for are listed in EXTRA below, with the
shape their hashcat documentation gives them.

Usage: python3 scripts/add_hashcat_validators.py /path/to/hashcat [src/hashes.rs]
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_hashcat_tokenizers as extract  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HASHES = os.path.join(ROOT, "src", "hashes.rs")

CHARSETS = {
    "TOKEN_ATTR_VERIFY_HEX": "hex",
    "TOKEN_ATTR_VERIFY_BASE16": "base16",
    "TOKEN_ATTR_VERIFY_DIGIT": "digits",
    "TOKEN_ATTR_VERIFY_BASE64A": "base64",
    "TOKEN_ATTR_VERIFY_BASE64B": "crypt_base64",
    "TOKEN_ATTR_VERIFY_BASE64C": "base64_url",
    "TOKEN_ATTR_VERIFY_BASE58": "base58",
    "TOKEN_ATTR_VERIFY_BECH32": "bech32",
    "TOKEN_ATTR_VERIFY_BASE32A": "base32hex",
}

# Modes whose hashcat 8.1.0 tokenizer is narrower than the prototype's regex, so a
# validator would drop hashes Name-That-Hash identifies today (the tests pin each one):
#   6800  Lastpass: hashcat takes the 4-field sniffed format, the regex also takes the
#         3-field format
#   10700 PDF 1.7 Level 8: hashcat takes 16 fields, the test's hash has 11
#   22911, 22921, 22931, 22941, 22951, 36800 OpenSSH: hashcat wants `$sshng$` first, the
#         regex also takes John's `id_ed25519:` prefix
#   23400 Bitwarden: hashcat takes the 6-field v2 format, the regex also takes the
#         5-field v1 format
#   29544 LUKS v1 RIPEMD-160 + Blowfish: its hashcat example hash is a link to hashcat's
#         LUKS test files, which the prototype matches
SKIP = {6800, 10700, 22911, 22921, 22931, 22941, 22951, 23400, 29544, 36800}

# hashcat 8.1.0 has no src/modules/module_*.c for these modes (it dropped them, or only
# hashcat-legacy has them); the shapes are the ones hashcat's documentation gives them.
# 190 LinkedIn is left out: its example hash is a bare 40-hex string, which the regex
# already matches.
EXTRA = {
    # hccapx: 393 bytes, signature 0x58504348 ("HCPX") and version 4, hex-encoded.
    2500: "Validator { fields: &[Field::hex(None, 8, 8).sig(&[\"48435058\"]), Field::hex(None, 8, 8).sig(&[\"04000000\"]), Field::hex(None, 770, 770)], check: None }",
    2501: "Validator { fields: &[Field::hex(None, 8, 8).sig(&[\"48435058\"]), Field::hex(None, 8, 8).sig(&[\"04000000\"]), Field::hex(None, 770, 770)], check: None }",
    # sha1(sha1(sha1($pass)))
    4600: "Validator { fields: &[Field::hex(None, 40, 40)], check: None }",
    # PDF 1.4-1.6 user and owner password: the tokenizer table has two layouts, so the
    # extractor cannot split it; the fields follow module_25400.c's second table.
    25400: "Validator { fields: &[Field::any(None, 5, 5).sig(&[\"$pdf$\"]), Field::digits(None, 1, 1), Field::digits(Some(b'*'), 1, 1), Field::digits(Some(b'*'), 3, 3), Field::any(Some(b'*'), 1, 6), Field::digits(Some(b'*'), 1, 1), Field::digits(Some(b'*'), 2, 2), Field::hex(Some(b'*'), 32, 64), Field::digits(Some(b'*'), 2, 2), Field::hex(Some(b'*'), 64, 64), Field::digits(Some(b'*'), 2, 2), Field::hex(Some(b'*'), 16, 64)], check: Some(checks::pdf_25400) }",
    # PDF 1.1-1.6 w/ RC4-40, user and owner password: no module in 8.1.0; the fields follow
    # module_10510.c and the check follows module_10510.c and module_25400.c.
    25410: "Validator { fields: &[Field::any(None, 5, 5).sig(&[\"$pdf$\"]), Field::digits(None, 1, 0), Field::digits(Some(b'*'), 1, 0), Field::digits(Some(b'*'), 1, 0), Field::any(Some(b'*'), 2, 0), Field::digits(Some(b'*'), 1, 0), Field::digits(Some(b'*'), 1, 0), Field::hex(Some(b'*'), 32, 32), Field::digits(Some(b'*'), 1, 0), Field::hex(Some(b'*'), 64, 64), Field::digits(Some(b'*'), 1, 0), Field::hex(Some(b'*'), 64, 64)], check: Some(checks::pdf_25410) }",
    # OpenBSD softraid FDE (PBKDF2-HMAC-SHA1): the token table is conditional on the field
    # count, so the extractor cannot split it; the fields follow module_38800.c.
    38800: "Validator { fields: &[Field::any(None, 18, 18).sig(&[\"$openbsd-softraid$\"]), Field::digits(None, 1, 10), Field::hex(Some(b'$'), 256, 256), Field::hex(Some(b'$'), 4096, 4096), Field::hex(Some(b'$'), 40, 40), Field::base16(Some(b'$'), 1, 0)], check: Some(checks::openbsd_pbkdf2) }",
}

# The checks in src/checks.rs (hashcat's module_hash_decode after the tokenizer), by mode.
CHECKS = {
    3200: "bcrypt_cost",
    75000: "bcrypt_cost_fpga",
    79000: "bcrypt_cost",
    28501: "bitcoin_p2pkh",
    28502: "bitcoin_p2pkh",
    30901: "bitcoin_p2pkh",
    30902: "bitcoin_p2pkh",
    28505: "bitcoin_p2sh_p2wpkh",
    28506: "bitcoin_p2sh_p2wpkh",
    30905: "bitcoin_p2sh_p2wpkh",
    30906: "bitcoin_p2sh_p2wpkh",
    10400: "pdf_v1",
    10410: "pdf_v1",
    10420: "pdf_v1",
    10500: "pdf_v2",
    10510: "pdf_rc4_40",
    7701: "sap_user_bytes",
    7800: "sap_user_chars",
    7801: "sap_user_chars",
    14700: "itunes_14700",
    14800: "itunes_14800",
    37900: "bestcrypt_cbc_sha256",
    37901: "bestcrypt_xts_sha256",
    37902: "bestcrypt_sha512",
    37903: "bestcrypt_whirlpool",
    38810: "openbsd_bcrypt",
    16500: "jwt",
    500: "md5crypt_rounds",
    1800: "sha512crypt_rounds",
    7400: "sha256crypt_rounds",
    40040: "blockchain_second_password",
    40041: "qnx_iter",
    40050: "web2py_iter",
    40035: "shiro_iter",
}

# Modes whose tokenizer table the extractor cannot read (their module is absent or the table
# is conditional) but whose regex is the structural check; they get the hook only.
CHECKS_ONLY = {
    10900: "pbkdf2_iter",
    20200: "passlib_iter",
    20300: "passlib_iter",
    20400: "passlib_iter",
    10000: "django_iter",
    7100: "macos_iter",
    7200: "grub_iter",
    40018: "macos_iter",
    15100: "sha1crypt_iter",
    7900: "drupal7_cost",
    40179: "shiro_iter",
}


def rust_byte(c):
    if c == ord("\\"):
        return "b'\\\\'"
    if c == ord("'"):
        return "b'\\''"
    if 32 <= c < 127:
        return f"b'{chr(c)}'"
    return f"0x{c:02x}"


def rust_string(s):
    out = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
    return f'"{out}"'


def field_expr(index, tokens):
    """The Rust expression for field `index` of a hashcat token table."""
    token = tokens[index]
    _, length, len_min, len_max, attrs, sigs, decoded = token
    if index > 0:
        sep = tokens[index - 1][0]
        farthest = "TOKEN_ATTR_SEPARATOR_FARTHEST" in tokens[index - 1][4]
    else:
        sep, farthest = 0, False
    sep_expr = f"Some({rust_byte(sep)})" if sep else "None"
    if "TOKEN_ATTR_FIXED_LENGTH" in attrs:
        min_len = max_len = length
    elif "TOKEN_ATTR_VERIFY_LENGTH" in attrs:
        min_len, max_len = len_min, len_max
    else:
        min_len = max_len = 0
    charset = "any"
    for attr, name in CHARSETS.items():
        if attr in attrs:
            charset = name
            break
    expr = f"Field::{charset}({sep_expr}, {min_len}, {max_len})"
    if sigs:
        expr += ".sig(&[" + ", ".join(rust_string(s) for s in sigs) + "])"
    if farthest:
        expr += ".farthest()"
    if "TOKEN_ATTR_OPTIONAL_ROUNDS" in attrs:
        expr += ".rounds()"
    if decoded:
        expr += f".decodes_to({decoded})"
    return expr


def validator_expr(tokens, check=None):
    fields = ", ".join(field_expr(i, tokens) for i in range(len(tokens)))
    check_expr = f"Some(checks::{check})" if check else "None"
    return f"Validator {{ fields: &[{fields}], check: {check_expr} }}"


def usable(tokens):
    """A token table this model can split: every field but the last needs a separator,
    a fixed length or a signature to find its end."""
    for i, (_, length, _, _, attrs, sigs, _) in enumerate(tokens[:-1]):
        sep = tokens[i][0]
        fixed = "TOKEN_ATTR_FIXED_LENGTH" in attrs and length
        if not sep and not fixed and not sigs:
            return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hashcat", help="hashcat checkout")
    ap.add_argument("hashes", nargs="?", default=HASHES)
    args = ap.parse_args()

    env = extract.load_defines(args.hashcat)
    validators = {}
    skipped = []
    for path in sorted(
        os.path.join(args.hashcat, "src", "modules", f)
        for f in os.listdir(os.path.join(args.hashcat, "src", "modules"))
        if f.startswith("module_") and f.endswith(".c")
    ):
        mode = int(re.search(r"module_(\d+)\.c$", path).group(1))
        status, _, tokens = extract.extract_module(path, env)
        if status != "ok":
            continue
        tokens = json.loads(tokens)
        if not usable(tokens):
            skipped.append(mode)
            continue
        validators[mode] = validator_expr(tokens, CHECKS.get(mode))
    for mode in SKIP:
        validators.pop(mode, None)
    for mode, expr in EXTRA.items():
        validators[mode] = expr
    for mode, check in CHECKS_ONLY.items():
        validators[mode] = f"Validator {{ fields: &[], check: Some(checks::{check}) }}"

    src = open(args.hashes).read()
    pat = re.compile(
        r"(                HashInfo \{\n(?:.*?\n)*?                    description: [^\n]*,\n)(?:                    validator: [^\n]*,\n)?(                \},)",
    )
    count = {"some": 0, "none": 0}

    def repl(m):
        block = m.group(1)
        mode = re.search(r"hashcat: Some\(Hashcat::Mode\((\d+)\)\)", block)
        expr = validators.get(int(mode.group(1))) if mode else None
        if expr:
            count["some"] += 1
            line = f"                    validator: Some(&const {{ {expr} }}),\n"
        else:
            count["none"] += 1
            line = "                    validator: None,\n"
        return block + line + m.group(2)

    out, n = pat.subn(repl, src)
    if n == 0:
        sys.exit("no HashInfo blocks found")
    open(args.hashes, "w").write(out)
    print(f"{n} hash types: {count['some']} with a validator, {count['none']} without")
    if skipped:
        print(f"token tables this model cannot split (left without a validator): {skipped}")


if __name__ == "__main__":
    main()
