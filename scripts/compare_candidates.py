#!/usr/bin/env python3
"""Checks that new validators and checks remove only wrong candidates.

    python3 scripts/compare_candidates.py vectors [--john FORMAT_TESTS] > vectors.tsv
    cargo run --release --example candidates < vectors.tsv > before.tsv
    # ... change the database ...
    cargo run --release --example candidates < vectors.tsv > after.tsv
    python3 scripts/compare_candidates.py compare before.tsv after.tsv

The vectors are hashcat's self-test hashes (tests/fixtures/hashcat_st_hashes.tsv), the
hashes of tests/hashcat.rs and tests/added_hashes.rs, and, with --john, John the Ripper's
own test vectors (`john --list=format-tests`). Each vector carries a label saying what it
is: `hc:<mode>`, `john:<format>` or `name:<hash type name>`.

`compare` lists every candidate the second run no longer returns. A removed candidate that
matches the vector's label (same hashcat mode, John format or name) is a lost hash and
makes the script exit 1. Other removals are counted by hash type name.
"""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STRING = r'"((?:[^"\\]|\\.)*)"'


def unescape(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        n = s[i + 1]
        if n == "u":
            end = s.index("}", i)
            out.append(chr(int(s[i + 3 : end], 16)))
            i = end + 1
            continue
        if n == "x":
            out.append(chr(int(s[i + 2 : i + 4], 16)))
            i += 4
            continue
        out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(n, n))
        i += 2
    return "".join(out)


def vectors(john):
    rows = []
    for line in (ROOT / "tests/fixtures/hashcat_st_hashes.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            mode, _, hash_ = line.split("\t", 2)
            rows.append((f"hc:{mode}", hash_))
    text = (ROOT / "tests/hashcat.rs").read_text()
    for block in text.split("fn test_hashcat_")[1:]:
        mode = re.search(r'hashcat\\": (\d+)', block)
        call = block.find("api_return_hashes_as_json(")
        hash_ = re.search(STRING, block[call:]) if call >= 0 else None
        if mode and hash_:
            rows.append((f"hc:{mode.group(1)}", unescape(hash_.group(1))))
    text = (ROOT / "tests/added_hashes.rs").read_text()
    examples, _, samples = text.partition("const SAMPLES")
    for a, b in re.findall(r"\(\s*" + STRING + r",\s*" + STRING + r",?\s*\)", examples):
        rows.append((f"name:{unescape(b)}", unescape(a)))
    for a, b in re.findall(r"\(\s*" + STRING + r",\s*" + STRING + r",?\s*\)", samples):
        rows.append((f"name:{unescape(a)}", unescape(b)))
    if john:
        for line in Path(john).read_text(errors="replace").splitlines():
            fields = line.split("\t")
            if len(fields) >= 3:
                rows.append((f"john:{fields[0]}", fields[2]))
    for label, hash_ in rows:
        if "\n" in hash_ or "\t" in hash_ or not hash_.strip():
            continue
        print(f"{label}\t{hash_}")


def read(path):
    rows = []
    for line in Path(path).read_text().split("\n"):
        if not line:
            continue
        label, hash_, cands = line.split("\t", 2)
        cands = [tuple(c.split("\x1f")) for c in cands.split("\x1e")] if cands else []
        rows.append((label, hash_, cands))
    return rows


def expected(label, cand):
    kind, _, value = label.partition(":")
    name, mode, john = cand
    if kind == "hc":
        return mode == value
    if kind == "john":
        return john.lower() == value.lower()
    return name == value


def compare(before_path, after_path):
    before, after = read(before_path), read(after_path)
    assert len(before) == len(after), "the two runs have different inputs"
    removed = Counter()
    added = Counter()
    lost = []
    found = Counter()
    for (label, hash_, b), (label2, hash2, a) in zip(before, after):
        assert (label, hash_) == (label2, hash2)
        for cand in b:
            if cand not in a:
                if expected(label, cand):
                    lost.append((label, cand[0], hash_[:120]))
                else:
                    removed[cand[0]] += 1
        for cand in a:
            if cand not in b:
                added[cand[0]] += 1
        found["before"] += any(expected(label, c) for c in b)
        found["after"] += any(expected(label, c) for c in a)
    total_b = sum(len(r[2]) for r in before)
    total_a = sum(len(r[2]) for r in after)
    print(f"vectors: {len(before)}")
    print(f"identified as their label: {found['before']} -> {found['after']}")
    print(f"candidates: {total_b} -> {total_a} ({total_b - total_a} removed)")
    print(f"lost (removed but expected): {len(lost)}")
    for row in lost:
        print("  LOST", *row, sep="\t")
    if added:
        print("added:")
        for name, n in added.most_common():
            print(f"  {n}\t{name}")
    print("removed wrong candidates by hash type:")
    for name, n in removed.most_common():
        print(f"  {n}\t{name}")
    return 1 if lost else 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "vectors":
        john = sys.argv[3] if len(sys.argv) == 4 and sys.argv[2] == "--john" else None
        vectors(john)
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        return compare(sys.argv[2], sys.argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
