"""
Name That Hash's Python API, on the name-that-hash crate (py/src/). The module
name_that_hash.runner re-exports it.
"""
from typing import Any, Dict, Iterable, List, Mapping, Optional, TypedDict, Union

__version__: str

class HashInfo(TypedDict):
    """One hash type, as the API's dicts give it (Python's `HashInfo.__dict__`)."""

    name: str
    hashcat: Optional[Union[int, str]]
    john: Optional[str]
    extended: bool
    description: Optional[str]

def api_return_hashes_as_json(
    chash: Iterable[str], args: Optional[Mapping[str, Any]] = None
) -> str: ...
def api_return_hashes_as_dict(
    chash: Iterable[str], args: Optional[Mapping[str, Any]] = None
) -> Dict[str, List[HashInfo]]: ...
def main(args: Optional[List[str]] = None, prog_name: Optional[str] = None) -> int: ...
