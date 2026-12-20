# Releasing Name-That-Hash

Name-That-Hash is released twice from the same commit: the Python package to PyPI and the Rust
crate to crates.io. Both take their version from `Cargo.toml` (`[workspace.package] version`).
Cargo writes pre-releases as `2.0.0-alpha.1`, and maturin turns that into PyPI's `2.0.0a1`.

## Once: set up publishing

- **PyPI:** either add the repository secret `PYPI_API_TOKEN`, or set up
  [trusted publishing](https://docs.pypi.org/trusted-publishers/) for this repository, the
  workflow `release.yml` and the environment `pypi`, and set the repository variable
  `PYPI_TRUSTED_PUBLISHING` to `true`. Without either, the Release workflow builds everything
  and says that nothing was published.
- **crates.io:** `cargo login` with a token that can publish new crates. The name
  `name-that-hash` is free there.

## Each release

1. On `main`, set the version in `Cargo.toml` (`2.0.0-alpha.1`, `2.0.0`), run `cargo update
   -w` so that `Cargo.lock` has it too, and give the CHANGELOG section a version and a date.
   Merge that, and wait for CI on `main` to pass.
2. Check both packages from that commit:

   ```bash
   cargo publish --dry-run --locked -p name-that-hash
   ```

   ```bash
   maturin sdist -o dist && maturin build --release -o dist && twine check --strict dist/*
   ```

3. Tag the commit with the PyPI version (`2.0.0a1`, `2.0.0`) and push the tag. The Release
   workflow builds the wheels for every platform and the sdist, installs and runs each one it
   can, and publishes them to PyPI with attestations.

   ```bash
   git tag 2.0.0a1 && git push origin 2.0.0a1
   ```

4. Publish the crate from the same commit:

   ```bash
   cargo publish --locked -p name-that-hash
   ```

5. Check the results: `pip install --pre name-that-hash` (`pip install name-that-hash` for a
   final release) then `nth --version`, and `cargo install name-that-hash --version
   2.0.0-alpha.1` (no `--version` for a final release) then `nth --version`.
6. Make a GitHub release for the tag, with its CHANGELOG section.

## After 2.0.0

- **Homebrew:** the `name-that-hash` formula builds a Python virtualenv. For 2.0.0 it can build
  the crate instead: `depends_on "rust" => :build` and `system "cargo", "install",
  *std_cargo_args`. That installs `nth` and `name-that-hash`, without Python. The same applies
  to MacPorts and the AUR package.
