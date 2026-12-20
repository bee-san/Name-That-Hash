//! The `nth` command: name the type of a hash (see `nth --help`).

fn main() {
    std::process::exit(name_that_hash::cli_main(std::env::args_os()))
}
