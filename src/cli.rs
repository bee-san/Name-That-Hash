//! The port of `name_that_hash/runner.py`'s `main` and `prettifier.py`'s pretty printing:
//! the `nth` and `name-that-hash` commands.

use std::ffi::OsString;
use std::io::IsTerminal;

use clap::{ArgAction, CommandFactory, Parser};

use crate::check_hashes::HashChecker;
use crate::hash_namer::NameThatHash;
use crate::hash_type_obj::HashType;
use crate::hashes::{HashInfo, Hashcat};
use crate::prettifier;

/// Name That Hash - Instantly name the type of any hash!
#[derive(Parser, Debug, Default)]
#[command(
    name = "nth",
    version,
    after_help = "Github:\n  https://github.com/hashpals/name-that-hash\n\n\
From the creator of RustScan and Ciphey. Follow me on Twitter!\n  https://twitter.com/bee_sec_san\n\n\
Example usage:\n  nth --text '5f4dcc3b5aa765d61d8327deb882cf99'\n  nth --file hash\n  \
nth --text '5f4dcc3b5aa765d61d8327deb882cf99' --greppable\n  \
Note: Use single quotes ' as inverted commas \" do not work well on Linux."
)]
pub struct Cli {
    /// Check one hash, use single quotes ' as inverted commas " messes up on Linux.
    #[arg(short, long)]
    pub text: Option<String>,
    /// Checks every hash in a newline separated file.
    #[arg(short, long)]
    pub file: Option<std::path::PathBuf>,
    /// Are you going to grep this output? Prints in JSON format.
    #[arg(short, long)]
    pub greppable: bool,
    /// Decodes hashes in Base64 before identification. For files with mixed Base64 & non-encoded it attempts base64 first and then falls back to normal hash identification per hash. (also -b64)
    #[arg(long)]
    pub base64: bool,
    /// Turn on accessible mode, does not print ASCII art. Also does not print very large blocks of text, as this can cause some pain with screenreaders. This reduces the information you get. If you want the least likely feature but no banner, use --no-banner.
    #[arg(short, long)]
    pub accessible: bool,
    /// Searches for hashes within a string. This mode will get 5d41402abc4b2a76b9719d911017c592 from ####5d41402abc4b2a76b9719d911017c592###
    #[arg(short, long)]
    pub extreme: bool,
    /// Removes banner from startup.
    #[arg(long)]
    pub no_banner: bool,
    /// Don't print John The Ripper Information.
    #[arg(long)]
    pub no_john: bool,
    /// Don't print Hashcat Information.
    #[arg(long)]
    pub no_hashcat: bool,
    /// Turn on debugging logs. -vvv for maximum logs.
    #[arg(short, long, action = ArgAction::Count)]
    pub verbose: u8,
}

const BANNER: &str = r"
  _   _                           _____ _           _          _   _           _     
 | \ | |                         |_   _| |         | |        | | | |         | |    
 |  \| | __ _ _ __ ___   ___ ______| | | |__   __ _| |_ ______| |_| | __ _ ___| |__  
 | . ` |/ _` | '_ ` _ \ / _ \______| | | '_ \ / _` | __|______|  _  |/ _` / __| '_ \ 
 | |\  | (_| | | | | | |  __/      | | | | | | (_| | |_       | | | | (_| \__ \ | | |
 \_| \_/\__,_|_| |_| |_|\___|      \_/ |_| |_|\__,_|\__|      \_| |_/\__,_|___/_| |_|

https://twitter.com/bee_sec_san
https://github.com/HashPals/Name-That-Hash 
    ";

/// Runs the command with `argv` (the program name, then the arguments) and returns its
/// exit code.
pub fn cli_main<I, T>(argv: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    // click's `-b64` is one short option with three letters; clap only has `--base64`
    let argv: Vec<OsString> = argv
        .into_iter()
        .map(Into::into)
        .map(|a| if a == "-b64" { "--base64".into() } else { a })
        .collect();
    let cli = match Cli::try_parse_from(&argv) {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return e.exit_code();
        }
    };
    run(cli)
}

fn run(cli: Cli) -> i32 {
    let no_args = cli.text.is_none()
        && cli.file.is_none()
        && !cli.greppable
        && !cli.base64
        && !cli.accessible
        && !cli.extreme
        && !cli.no_banner
        && !cli.no_john
        && !cli.no_hashcat
        && cli.verbose == 0;
    if no_args {
        let _ = Cli::command().print_help();
        return 0;
    }

    set_logging(cli.verbose);
    log::debug!("{cli:?}");
    let colour = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();

    if !cli.accessible && !cli.no_banner && !cli.greppable {
        log::info!("Running the banner.");
        println!("{}", paint(BANNER, "1;34", colour));
    }

    let mut hash_checker = HashChecker::new(cli.base64, cli.extreme, NameThatHash::default());
    if let Some(text) = &cli.text {
        hash_checker.single_hash(text);
    } else if let Some(path) = &cli.file {
        match std::fs::read_to_string(path) {
            Ok(text) => hash_checker.file_input(&text),
            Err(e) => {
                eprintln!(
                    "Error: Invalid value for '-f' / '--file': '{}': {e}",
                    path.display()
                );
                return 2;
            }
        }
    } else if cli.extreme {
        // Python 1.11.0 crashes here (it calls a method that doesn't exist)
        eprintln!("Error: --extreme needs a hash: use it with --text or --file.");
        return 1;
    }

    if cli.greppable {
        // rich's print, which Python printed the JSON with, shows `[link=..]` markup as its text
        let json = prettifier::greppable_output(&hash_checker.output, false);
        println!("{}", strip_links(&json));
    } else {
        for obj in &hash_checker.output {
            println!("{}", pretty_print_one(obj, &cli, colour));
        }
    }
    0
}

/// One hash: the hash, then the 4 most likely hash types one per line, then the rest on one
/// line (as `Prettifier.pretty_print_one`).
pub fn pretty_print_one(obj: &HashType, cli: &Cli, colour: bool) -> String {
    let mut out = format!("\n{}\n", paint(&obj.chash, "1;35", colour));
    if obj.prototypes.is_empty() {
        out += &paint("No hashes found.", "1;38;2;255;0;0", colour);
        return out;
    }
    out += "\n";
    out += &paint("Most Likely", "1;4;38;2;95;95;255", colour);
    out += " \n";
    for i in obj.prototypes.iter().take(4) {
        out += &pretty_hash_info(i, cli, colour);
        out += "\n";
    }
    // It has hashes, but not many, so don't print least likely
    if obj.prototypes.len() <= 5 {
        return out;
    }
    if !cli.accessible {
        out += "\n";
        out += &paint("Least Likely", "1;4;38;2;95;95;255", colour);
        out += "\n";
        for i in &obj.prototypes[4..] {
            out += &pretty_hash_info(i, cli, colour);
            out += " ";
        }
    }
    out
}

/// One hash type: `name, HC: mode JtR: format Summary: description`.
fn pretty_hash_info(nt: &HashInfo, cli: &Cli, colour: bool) -> String {
    let mut out = paint(nt.name, "1;38;2;255;95;0", colour) + ", ";
    if !cli.no_hashcat {
        match nt.hashcat {
            Some(Hashcat::Mode(m)) => out += &format!("HC: {m} "),
            Some(Hashcat::Text(t)) => out += &format!("HC: {t} "),
            None => {}
        }
    }
    if !cli.no_john {
        if let Some(john) = nt.john {
            match nt.description {
                Some(d) if !d.is_empty() => out += &format!("JtR: {john} "),
                _ => out += &format!("JtR: {john}"),
            }
        }
    }
    if let Some(des) = nt.description.filter(|d| !d.is_empty()) {
        out += &paint(
            &format!("Summary: {}", strip_links(des)),
            "38;2;135;135;215",
            colour,
        );
    }
    out
}

/// rich shows `[link=url]See more[/link]` as `See more`.
fn strip_links(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("[link") {
        out += &rest[..start];
        match rest[start..].find(']') {
            Some(end) => rest = &rest[start + end + 1..],
            None => {
                rest = &rest[start..];
                break;
            }
        }
    }
    out += rest;
    out.replace("[/link]", "")
}

fn paint(s: &str, sgr: &str, colour: bool) -> String {
    match colour {
        true => format!("\x1b[{sgr}m{s}\x1b[0m"),
        false => s.to_string(),
    }
}

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        eprintln!("{}", record.args());
    }
    fn flush(&self) {}
}

fn set_logging(verbose: u8) {
    if verbose > 0 && log::set_logger(&StderrLogger).is_ok() {
        log::set_max_level(log::LevelFilter::Debug);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli() -> Cli {
        Cli::default()
    }

    #[test]
    fn strips_rich_links() {
        assert_eq!(
            strip_links("Used.[link = https://x.y/z?a=1]See more[/link]"),
            "Used.See more"
        );
        assert_eq!(strip_links("plain"), "plain");
    }

    #[test]
    fn pretty_md5() {
        let h = HashType::new(
            "5f4dcc3b5aa765d61d8327deb882cf99",
            &NameThatHash::default(),
            false,
        );
        let out = pretty_print_one(&h, &cli(), false);
        assert!(out.starts_with(
            "\n5f4dcc3b5aa765d61d8327deb882cf99\n\nMost Likely \nMD5, HC: 0 JtR: raw-md5"
        ));
        assert!(out.contains("\nLeast Likely\n"));
        let a11y = Cli {
            accessible: true,
            ..cli()
        };
        assert!(!pretty_print_one(&h, &a11y, false).contains("Least Likely"));
    }

    #[test]
    fn no_hashes() {
        let h = HashType::new("not a hash", &NameThatHash::default(), false);
        assert_eq!(
            pretty_print_one(&h, &cli(), false),
            "\nnot a hash\nNo hashes found."
        );
    }

    #[test]
    fn flags_parse() {
        let c = Cli::try_parse_from(["nth", "-t", "x", "-g", "-a", "-e", "-vvv"]).unwrap();
        assert!(c.greppable && c.accessible && c.extreme && c.verbose == 3);
        assert_eq!(c.text.as_deref(), Some("x"));
    }
}
