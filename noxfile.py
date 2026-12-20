"""Nox sessions."""
import nox
from nox.sessions import Session

nox.options.sessions = ["tests"]


@nox.session
def tests(session: Session) -> None:
    """Run the tests of the Python API (the Rust crate has its own: cargo test)."""
    session.install("pytest")
    # Builds the extension module name_that_hash._nth with maturin, which needs a Rust
    # toolchain (cargo). pytest imports name_that_hash from the checkout, which comes first on
    # sys.path, so the install is editable: maturin puts the extension into name_that_hash/.
    session.install("-e", ".")
    session.run("pytest")
