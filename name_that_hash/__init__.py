"""
Name That Hash: the modern hash identification system.

The identification is the name-that-hash crate's (Rust), in the extension module
name_that_hash._nth, which this package re-exports.
"""
from name_that_hash._nth import __version__  # noqa: F401 (the version of the crate)
from name_that_hash import runner  # noqa: F401 (name_that_hash.runner, as in 1.x)
