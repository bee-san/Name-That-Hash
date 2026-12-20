"""
Name That Hash as an API, and the `nth` command: the name-that-hash crate's (Rust), in
the extension module name_that_hash._nth, which this module re-exports.
"""
from name_that_hash._nth import (
    api_return_hashes_as_dict,
    api_return_hashes_as_json,
    main,
)

__all__ = ["api_return_hashes_as_dict", "api_return_hashes_as_json", "main"]
