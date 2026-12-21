#!/usr/bin/env python3
"""Run `hashcat --identify` on every hash of tests/fixtures/hashcat_st_hashes.tsv.

Writes tests/fixtures/hashcat_identify.tsv: mode, then the hashcat modes that
hashcat's own --identify accepts for that hash (comma-separated, empty if none).

Usage: python3 scripts/hashcat_identify.py /path/to/hashcat.bin [--jobs N]
"""

import argparse
import multiprocessing
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "hashcat_st_hashes.tsv")
OUTPUT = os.path.join(ROOT, "tests", "fixtures", "hashcat_identify.tsv")

HASHCAT_BIN = None
HASHCAT_DIR = None


def identify(args):
    mode, hash_ = args
    with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
        f.write(hash_ + "\n")
        path = f.name
    try:
        # hashcat refuses to run two instances of the same binary at once (pidfile in the
        # session directory); a unique session name gives each run its own pidfile.
        session = f"identify-{os.getpid()}-{time.time_ns()}"
        r = subprocess.run(
            [HASHCAT_BIN, "--identify", "--session", session, path],
            capture_output=True,
            text=True,
            cwd=HASHCAT_DIR,
        )
    finally:
        os.unlink(path)
    modes = re.findall(r"^\s*(\d+)\s*\|", r.stdout, re.M)
    if r.returncode not in (0, 255):
        print(f"warning: mode {mode}: hashcat exited {r.returncode}", file=sys.stderr)
    return mode, [int(m) for m in modes]


def main():
    global HASHCAT_BIN, HASHCAT_DIR
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hashcat", help="path to the hashcat binary (hashcat.bin)")
    parser.add_argument("--fixture", default=FIXTURE)
    parser.add_argument("--out", default=OUTPUT)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = parser.parse_args()

    HASHCAT_BIN = os.path.abspath(args.hashcat)
    HASHCAT_DIR = os.path.dirname(HASHCAT_BIN)
    version = subprocess.run(
        [HASHCAT_BIN, "--version"], capture_output=True, text=True, cwd=HASHCAT_DIR
    ).stdout.strip()

    rows = []
    with open(args.fixture, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            mode, _name, hash_ = line.rstrip("\n").split("\t")
            rows.append((int(mode), hash_))

    with multiprocessing.Pool(args.jobs) as pool:
        results = []
        for i, result in enumerate(pool.imap_unordered(identify, rows), 1):
            results.append(result)
            if i % 50 == 0:
                print(f"{i}/{len(rows)}", file=sys.stderr, flush=True)

    results.sort()
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(f"# hashcat {version}\n")
        f.write("# mode\taccepted modes\n")
        for mode, modes in results:
            f.write(f"{mode}\t{','.join(str(m) for m in modes)}\n")
    print(f"{len(results)} rows -> {args.out}")


if __name__ == "__main__":
    main()
