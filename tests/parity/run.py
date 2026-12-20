#!/usr/bin/env python3
"""Golden parity test: every hash of the Python test suite, through Python and the Rust API.

The hashes are tests/parity/hashes.txt: every hash of tests/test_hashcat.py, tests/test_main.py,
tests/test_click.py and tests/mocks/hashes.txt (the Python tests this port replaced).

The Python reference is name-that-hash 1.11.0 from PyPI (in its own venv) with the
`name_that_hash/*.py` files of the repo's `main` branch dropped in: main has data fixes newer
than 1.11.0, and the Rust port is the port of main. Pass --no-overlay to compare against the
unmodified 1.11.0 instead.

Both sides write `hash\\0json\\0` per hash (`runner.api_return_hashes_as_json([hash])` and the
Rust `api_return_hashes_as_json([hash], Args::default())`); the files must be byte-identical.

Usage: python tests/parity/run.py [--no-overlay] [--venv DIR] [--keep-venv]
"""

import argparse
import difflib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HASHES = Path(__file__).resolve().parent / "hashes.txt"
PACKAGE = "name-that-hash==1.11.0"

PYTHON_SIDE = r"""
import sys
from name_that_hash import runner

hashes = open(sys.argv[1], encoding="utf8").read().splitlines()
with open(sys.argv[2], "wb") as out:
    for h in hashes:
        out.write(h.encode("utf8") + b"\0")
        out.write(runner.api_return_hashes_as_json([h]).encode("utf8") + b"\0")
"""


def git(*args):
    return subprocess.run(
        ["git", "-C", str(REPO), *args], check=True, capture_output=True
    ).stdout


def main_ref():
    for ref in ("origin/main", "main"):
        try:
            git("rev-parse", "--verify", "--quiet", ref)
            return ref
        except subprocess.CalledProcessError:
            pass
    raise SystemExit("no main branch to take the Python reference from (use --no-overlay)")


def overlay_main(venv_python):
    """Drops main's name_that_hash/*.py into the installed 1.11.0 package."""
    ref = main_ref()
    site = subprocess.run(
        [venv_python, "-c", "import site; print(site.getsitepackages()[0])"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    package = Path(site) / "name_that_hash"
    files = git("ls-tree", "--name-only", ref, "name_that_hash/").decode().split()
    for name in files:
        if not name.endswith(".py"):
            continue
        (package / Path(name).name).write_bytes(git("show", f"{ref}:{name}"))
    return ref, [Path(n).name for n in files if n.endswith(".py")]


def records(data):
    parts = data.split(b"\0")
    return [(parts[i].decode(), parts[i + 1].decode()) for i in range(0, len(parts) - 1, 2)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-overlay", action="store_true", help="use unmodified 1.11.0")
    parser.add_argument("--venv", help="venv directory to use (created if missing)")
    parser.add_argument("--keep-venv", action="store_true", help="keep the temporary venv")
    args = parser.parse_args()

    hashes = HASHES.read_text(encoding="utf8").splitlines()
    venv = Path(args.venv) if args.venv else Path(tempfile.mkdtemp(prefix="nth-parity-")) / "venv"
    try:
        if not (venv / "bin" / "python").exists():
            subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        venv_python = str(venv / "bin" / "python")
        subprocess.run(
            [venv_python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", PACKAGE],
            check=True,
        )
        if args.no_overlay:
            print(f"Python reference: {PACKAGE}")
        else:
            ref, files = overlay_main(venv_python)
            print(f"Python reference: {PACKAGE} + {ref}'s name_that_hash/*.py ({len(files)} files)")

        py_out = venv / "python.out"
        # cwd=venv: the repo's name_that_hash/ would shadow the installed 1.11.0 package
        subprocess.run(
            [venv_python, "-c", PYTHON_SIDE, str(HASHES), str(py_out)], cwd=venv, check=True
        )

        rust_out = venv / "rust.out"
        subprocess.run(
            ["cargo", "run", "--quiet", "--release", "--example", "parity", "--", str(HASHES), str(rust_out)],
            cwd=REPO,
            check=True,
        )

        py_data = py_out.read_bytes()
        rust_data = rust_out.read_bytes()
        if py_data == rust_data:
            print(f"identical: {len(hashes)} hashes, Python and the Rust API")
            return 0

        py_records = records(py_data)
        rust_records = records(rust_data)
        bad = 0
        for (h, py_json), (h2, rust_json) in zip(py_records, rust_records):
            assert h == h2
            if py_json != rust_json:
                bad += 1
                if bad <= 5:
                    print(f"--- differs: {h}")
                    for line in difflib.unified_diff(
                        py_json.splitlines(), rust_json.splitlines(), "python", "rust", lineterm="", n=1
                    ):
                        print(line)
        print(f"DIFFERENT: {bad} of {len(py_records)} hashes")
        return 1
    finally:
        if not args.venv and not args.keep_venv:
            shutil.rmtree(venv.parent, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
