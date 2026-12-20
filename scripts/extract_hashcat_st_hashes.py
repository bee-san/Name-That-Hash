#!/usr/bin/env python3
"""Extract hashcat's self-test hashes (ST_HASH) from a hashcat checkout.

Writes two TSV files:

  tests/fixtures/hashcat_st_hashes.tsv          mode, name, hash
  tests/fixtures/hashcat_st_hashes_skipped.tsv  mode, name, reason

The hashcat checkout must be at the pinned commit (see HASH_CAT_COMMIT below).
The names come from docs/hashcat-example-hashes.md, which hashcat generates from
the same modules.

Usage: python3 scripts/extract_hashcat_st_hashes.py /path/to/hashcat
"""

import argparse
import glob
import os
import re
import subprocess
import sys

# hashcat v8.1.0
HASHCAT_COMMIT = "b09d6f32499d820a69fbf52c762e3f941dc19d2b"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "hashcat_st_hashes.tsv")
SKIPPED = os.path.join(ROOT, "tests", "fixtures", "hashcat_st_hashes_skipped.tsv")


def c_unescape(s):
    """Decode the escapes of a C string literal body."""
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        i += 1
        e = s[i]
        if e == "n":
            out.append("\n")
            i += 1
        elif e == "t":
            out.append("\t")
            i += 1
        elif e == "r":
            out.append("\r")
            i += 1
        elif e == "0":
            out.append("\0")
            i += 1
        elif e == "x":
            out.append(chr(int(s[i + 1 : i + 3], 16)))
            i += 3
        elif e in "\\\"'?":
            out.append(e)
            i += 1
        else:
            raise ValueError("unknown escape \\" + e)
    return "".join(out)


def parse_c_strings(expr):
    """The value of a C expression made of adjacent string literals, or None for NULL."""
    expr = expr.strip()
    if expr.startswith("NULL"):
        return None
    out = []
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == '"':
            i += 1
            start = i
            while expr[i] != '"':
                i += 2 if expr[i] == "\\" else 1
            out.append(c_unescape(expr[start:i]))
            i += 1
        elif c.isspace():
            i += 1
        else:
            break
    return "".join(out)


def st_hash(src):
    """The ST_HASH of a module source, or None if it has none (or it is NULL)."""
    m = re.search(r"^\s*static\s+const\s+char\s*\*\s*ST_HASH\s*=\s*", src, re.M)
    if not m:
        return None
    rest = src[m.end() :]
    # The statement ends at the first ';' outside a string literal.
    end = 0
    in_str = False
    while end < len(rest):
        c = rest[end]
        if in_str:
            if c == "\\":
                end += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == ";":
            break
        end += 1
    return parse_c_strings(rest[:end])


def module_names(docs_path):
    """mode -> name, from docs/hashcat-example-hashes.md."""
    names = {}
    with open(docs_path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"\|\s*\[`(\d+)`\][^|]*\|\s*`([^`]*)`", line)
            if m:
                name = re.sub(r"\[\^\d+\]", "", m.group(2))
                names[int(m.group(1))] = name
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hashcat", help="path to the hashcat checkout")
    parser.add_argument("--out", default=FIXTURE)
    parser.add_argument("--skipped", default=SKIPPED)
    args = parser.parse_args()

    hc = args.hashcat
    head = subprocess.run(
        ["git", "-C", hc, "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    if head != HASHCAT_COMMIT:
        print(
            f"warning: {hc} is at {head}, expected {HASHCAT_COMMIT} (hashcat v8.1.0)",
            file=sys.stderr,
        )

    names = module_names(os.path.join(hc, "docs", "hashcat-example-hashes.md"))
    rows = []
    skipped = []
    for path in sorted(glob.glob(os.path.join(hc, "src", "modules", "module_*.c"))):
        mode = int(re.search(r"module_(\d+)\.c$", path).group(1))
        name = names.get(mode, "?")
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
        value = st_hash(src)
        if value is None:
            if "MODULE_OWN_ST_HASH" in src:
                reason = "computed from --hash-recipe"
            elif re.search(r"ST_HASH\s*=\s*NULL", src):
                reason = "ST_HASH is NULL (file-based)"
            else:
                reason = "no ST_HASH"
            skipped.append((mode, name, reason))
            continue
        if any(not (0x20 <= ord(c) <= 0x7E) for c in value):
            skipped.append((mode, name, "ST_HASH is binary"))
            continue
        rows.append((mode, name, value))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(f"# hashcat v8.1.0 ({HASHCAT_COMMIT})\n")
        f.write("# mode\tname\thash\n")
        for mode, name, value in rows:
            f.write(f"{mode}\t{name}\t{value}\n")
    with open(args.skipped, "w", encoding="utf-8") as f:
        f.write(f"# hashcat v8.1.0 ({HASHCAT_COMMIT})\n")
        f.write("# mode\tname\treason\n")
        for mode, name, reason in skipped:
            f.write(f"{mode}\t{name}\t{reason}\n")

    print(f"{len(rows)} hashes -> {args.out}")
    print(f"{len(skipped)} skipped -> {args.skipped}")


if __name__ == "__main__":
    main()
