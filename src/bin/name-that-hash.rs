//! The `name-that-hash` command: the same as `nth`.

fn main() {
    std::process::exit(name_that_hash::cli_main(std::env::args_os()))
}
