//! The module `name_that_hash._nth`: Name That Hash's Python API, on the name-that-hash
//! crate. The Python package `name_that_hash` re-exports it.

use pyo3::prelude::*;
use std::ffi::OsString;

/// The version of the package for Python (PEP 440): the version of the crate, with
/// `2.0.0-alpha.1` written `2.0.0a1`, as maturin writes it.
fn python_version(version: &str) -> String {
    let Some((release, pre)) = version.split_once('-') else {
        return version.to_string();
    };
    let (kind, number) = pre.split_once('.').unwrap_or((pre, "0"));
    let kind = match kind {
        "alpha" => "a",
        "beta" => "b",
        other => other,
    };
    format!("{release}{kind}{number}")
}

/// The `nth` and `name-that-hash` commands: runs the command with `args` (`sys.argv[1:]` by
/// default) and returns its exit code. `prog_name` is the name in the help, `sys.argv[0]` by
/// default.
#[pyfunction]
#[pyo3(signature = (args = None, prog_name = None))]
fn main(py: Python<'_>, args: Option<Vec<OsString>>, prog_name: Option<OsString>) -> PyResult<i32> {
    let sys_argv: Vec<OsString> = py.import("sys")?.getattr("argv")?.extract()?;
    let args = args.unwrap_or_else(|| sys_argv.iter().skip(1).cloned().collect());
    let program = prog_name
        .or_else(|| sys_argv.first().cloned())
        .unwrap_or_else(|| "nth".into());
    let argv: Vec<OsString> = std::iter::once(program).chain(args).collect();
    Ok(py.detach(|| name_that_hash::cli_main(argv)))
}

#[pymodule]
fn _nth(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", python_version(env!("CARGO_PKG_VERSION")))?;
    module.add_function(wrap_pyfunction!(main, module)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::python_version;

    #[test]
    fn pep440_versions() {
        assert_eq!(python_version("2.0.0-alpha.1"), "2.0.0a1");
        assert_eq!(python_version("2.0.0-beta.2"), "2.0.0b2");
        assert_eq!(python_version("2.0.0-rc.1"), "2.0.0rc1");
        assert_eq!(python_version("2.0.0"), "2.0.0");
    }
}
