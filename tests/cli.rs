//! The port of tests/test_click.py: the `nth` command's flags and output.

use std::process::{Command, Output};

fn nth(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nth"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

const SHA512: &str = "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86";

#[test]
fn test_it_runs() {
    let result = nth(&["-t", SHA512]);
    assert!(result.status.success());
    assert!(stdout(&result).contains("SHA-512"));
}

#[test]
fn test_greppable() {
    let result = nth(&["-t", SHA512, "-g"]);
    assert!(result.status.success());
    assert!(!stdout(&result).contains("Twitter"));
}

#[test]
fn test_greppable_no_text() {
    let result = nth(&["-t", "", "-g"]);
    assert!(!stdout(&result).contains("Usage"));
}

#[test]
fn test_greppable_b64() {
    let result = nth(&[
        "-t",
        "NWY0ZGNjM2I1YWE3NjVkNjFkODMyN2RlYjg4MmNmOTk=",
        "--base64",
        "-g",
    ]);
    assert!(stdout(&result).contains("MD5"));
}

#[allow(non_snake_case)] // the name in tests/test_click.py
#[test]
fn test__b64() {
    let result = nth(&["-t", "NWY0ZGNjM2I1YWE3NjVkNjFkODMyN2RlYjg4MmNmOTk=", "-b64"]);
    assert!(stdout(&result).contains("MD5"));
}

#[test]
fn test_file_input() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/mocks/hashes.txt");
    let result = nth(&["-f", file, "-b64", "-g"]);
    let out = stdout(&result);
    assert!(out.contains("SHA-1"));
    assert!(out.contains("SHA-512"));
}

#[test]
fn test_kerberos_works() {
    let result = nth(&[
        "-t",
        "$krb5tgs$23$*user$realm$test/spn*$63386d22d359fe42230300d56852c9eb$891ad31d09ab89c6b3b8c5e5de6c06a7f49fd559d7a9a3c32576c8fedf705376cea582ab5938f7fc8bc741acf05c5990741b36ef4311fe3562a41b70a4ec6ecba849905f2385bb3799d92499909658c7287c49160276bca0006c350b0db4fd387adc27c01e9e9ad0c20ed53a7e6356dee2452e35eca2a6a1d1432796fc5c19d068978df74d3d0baf35c77de12456bf1144b6a750d11f55805f5a16ece2975246e2d026dce997fba34ac8757312e9e4e6272de35e20d52fb668c5ed",
    ]);
    assert!(stdout(&result).contains("Kerberos"));
}
