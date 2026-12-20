"""The Python binding (`name_that_hash._nth`): the API, and the CLI entry points.

The identification itself is tested in Rust (tests/api.rs, tests/hashcat.rs, tests/cli.rs);
this is the thin Python layer on top of it.
"""

import importlib.metadata
import json
import shutil
import subprocess
import sys
from pathlib import Path

import name_that_hash
from name_that_hash import runner

MD5 = "5d41402abc4b2a76b9719d911017c592"
MD5_PASSWORD = "5f4dcc3b5aa765d61d8327deb882cf99"
SHA512 = "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86"
SCRYPT = "SCRYPT:1024:1:1:MDIwMzMwNTQwNDQyNQ==:5FW+zWivLxgCWj7qLiQbeC8zaNQ+qdO0NUinvqyFcfo="


def test_version():
    assert name_that_hash.__version__ == importlib.metadata.version("name-that-hash")


def test_api_return_hashes_as_json():
    x = runner.api_return_hashes_as_json([MD5])
    assert "NTLM" in x
    assert json.loads(x)[MD5][0]["name"] == "MD5"


def test_api_return_hashes_as_json_popular_only():
    x = runner.api_return_hashes_as_json([MD5_PASSWORD], {"popular_only": True})
    assert "MD5" in x
    assert "ZipMonster" not in x


def test_api_return_hashes_as_json_base64():
    x = runner.api_return_hashes_as_json(
        ["NWY0ZGNjM2I1YWE3NjVkNjFkODMyN2RlYjg4MmNmOTk="], {"base64": True}
    )
    assert "MD5" in x


def test_api_return_hashes_as_json_no_hashes():
    assert "[]" in runner.api_return_hashes_as_json(["not a hash"])


def test_api_return_hashes_as_dict():
    x = runner.api_return_hashes_as_dict([SCRYPT])
    assert list(x) == [SCRYPT]
    assert x[SCRYPT][0]["name"] == "scrypt"
    assert x[SCRYPT][0]["hashcat"] == 8900


def script(name):
    # the console script of the environment pytest runs in
    return shutil.which(name, path=str(Path(sys.executable).parent)) or shutil.which(name)


def run(*args):
    return subprocess.run(args, capture_output=True, text=True)


def test_cli_nth():
    result = run(script("nth"), "-t", SHA512)
    assert result.returncode == 0
    assert "SHA-512" in result.stdout


def test_cli_name_that_hash():
    result = run(script("name-that-hash"), "-t", SHA512)
    assert result.returncode == 0
    assert "SHA-512" in result.stdout


def test_cli_python_m():
    result = run(sys.executable, "-m", "name_that_hash", "-t", SHA512)
    assert result.returncode == 0
    assert "SHA-512" in result.stdout


def test_cli_greppable():
    result = run(script("nth"), "-t", MD5, "-g")
    assert result.returncode == 0
    assert json.loads(result.stdout)[MD5][0]["name"] == "MD5"
