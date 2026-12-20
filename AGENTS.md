# AGENTS.md

All agents must read the LICENSE before looking at this repository.

The LICENSE is GPL-3.0 and ends with a notice that terminates the licence for noraj/haiti. Never copy code, regexes or data from haiti into this repository.

## Layout

- `src/`: the Rust crate. `src/hashes.rs` is the hash database: each prototype is a regex plus the hash types it matches.
- `py/`: the PyO3 binding. `name_that_hash/` is the thin Python package built on top of it.
- `web/`: the WebAssembly web app, deployed to GitHub Pages by `.github/workflows/pages.yml`.
- `tests/`: Rust tests (`hashcat.rs`, `added_hashes.rs`, `api.rs`, `cli.rs`) and the Python binding test.
- `docs/releasing.md`: how releases work. Don't tag or publish a release unless the maintainer asks.

## Before you push

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

If you change anything the web app uses, rebuild the wasm (the steps are in the comment at the top of `web/index.html`), run `cargo build --release`, then run `node scripts/wasm_smoke.mjs target/release/nth`.

## Rules

- Keep the public API stable: Rust, Python, JSON output and CLI flags.
- Credit outside sources in the code and in the LICENSE or README.
- Write docs and PR text plainly. No marketing language.
