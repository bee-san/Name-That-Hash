//! The module `name_that_hash._nth`: Name That Hash's Python API, on the name-that-hash
//! crate. The Python package `name_that_hash` re-exports it.

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::ffi::OsString;

use name_that_hash::hashes::{HashInfo, Hashcat};
use name_that_hash::Args;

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

/// The hashes of `chash`: Python iterates over it (`for i in chash`).
fn hashes(chash: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut hashes = Vec::new();
    for hash in chash.try_iter()? {
        hashes.push(hash?.extract()?);
    }
    Ok(hashes)
}

/// The options of the API: the `args` dict, where a missing key is false (Python:
/// `kwargs.get("base64", False)` and `if self.args["popular_only"]:`).
fn parse_args(args: Option<&Bound<'_, PyDict>>) -> PyResult<Args> {
    let Some(args) = args else {
        return Ok(Args::default());
    };
    // Python's Prettifier sets args["popular_only"] = False when it is missing
    if !args.contains("popular_only")? {
        args.set_item("popular_only", false)?;
    }
    let flag = |key: &str| -> PyResult<bool> {
        match args.get_item(key)? {
            Some(value) => value.is_truthy(),
            None => Ok(false),
        }
    };
    Ok(Args {
        popular_only: flag("popular_only")?,
        base64: flag("base64")?,
        extreme: flag("extreme")?,
    })
}

/// The JSON of every hash and its hash types, in the same order as the input (Python:
/// `runner.api_return_hashes_as_json`).
#[pyfunction]
#[pyo3(signature = (chash, args = None))]
fn api_return_hashes_as_json(
    chash: &Bound<'_, PyAny>,
    args: Option<&Bound<'_, PyDict>>,
) -> PyResult<String> {
    Ok(name_that_hash::api_return_hashes_as_json(
        hashes(chash)?,
        parse_args(args)?,
    ))
}

/// One hash type as Python's `HashInfo.__dict__`: its keys in the order of the dataclass.
fn hash_info_dict<'py>(py: Python<'py>, info: &HashInfo) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("name", info.name)?;
    match info.hashcat {
        None => dict.set_item("hashcat", py.None())?,
        Some(Hashcat::Mode(mode)) => dict.set_item("hashcat", mode)?,
        Some(Hashcat::Text(text)) => dict.set_item("hashcat", text)?,
    }
    dict.set_item("john", info.john)?;
    dict.set_item("extended", info.extended)?;
    dict.set_item("description", info.description)?;
    Ok(dict)
}

/// Every hash and its hash types as a dict of hash to a list of dicts, in the same order as
/// the input (Python: `runner.api_return_hashes_as_dict`).
#[pyfunction]
#[pyo3(signature = (chash, args = None))]
fn api_return_hashes_as_dict<'py>(
    py: Python<'py>,
    chash: &Bound<'py, PyAny>,
    args: Option<&Bound<'py, PyDict>>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = name_that_hash::api_return_hashes_as_dict(hashes(chash)?, parse_args(args)?);
    let out = PyDict::new(py);
    for (hash, types) in &dict {
        let list = PyList::empty(py);
        for info in types {
            list.append(hash_info_dict(py, info)?)?;
        }
        out.set_item(hash, list)?;
    }
    Ok(out)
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
    module.add_function(wrap_pyfunction!(api_return_hashes_as_dict, module)?)?;
    module.add_function(wrap_pyfunction!(api_return_hashes_as_json, module)?)?;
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
