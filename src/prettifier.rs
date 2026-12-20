//! The port of `name_that_hash/prettifier.py`'s dictionary and JSON (`--greppable`) output.

use indexmap::IndexMap;

use crate::hash_info::is_popular;
use crate::hash_type_obj::HashType;
use crate::hashes::{HashInfo, Hashcat};

/// Every hash and its hash types, in input order (Python: a dict of hash to a list of the
/// hash types' dicts). A hash given twice keeps its first place, as in a Python dict.
pub type HashesDict = IndexMap<String, Vec<HashInfo>>;

/// The hashes of `objs` and their hash types; only the popular hash types with
/// `popular_only`.
pub fn turn_hash_objs_into_dict(objs: &[HashType], popular_only: bool) -> HashesDict {
    let mut outputs_as_dict = HashesDict::new();
    for y in objs {
        outputs_as_dict.insert(y.chash.clone(), y.prototypes.clone());
    }
    if popular_only {
        return get_popular_only(outputs_as_dict);
    }
    outputs_as_dict
}

/// Keeps only the popular hash types of every hash.
pub fn get_popular_only(outputs_as_dict: HashesDict) -> HashesDict {
    outputs_as_dict
        .into_iter()
        .map(|(hash, types)| {
            let popular = types.into_iter().filter(|t| is_popular(t.name)).collect();
            (hash, popular)
        })
        .collect()
}

/// The JSON of [`turn_hash_objs_into_dict`], as Python's `json.dumps(..., indent=2)` writes it.
pub fn greppable_output(objs: &[HashType], popular_only: bool) -> String {
    log::debug!("Greppable output");
    to_json(&turn_hash_objs_into_dict(objs, popular_only))
}

/// `json.dumps(dict, indent=2)` of a [`HashesDict`]: the keys of every hash type are
/// `name`, `hashcat`, `john`, `extended`, `description` (Python's `HashInfo.__dict__`).
pub fn to_json(dict: &HashesDict) -> String {
    if dict.is_empty() {
        return "{}".to_string();
    }
    let mut out = String::from("{");
    for (i, (hash, types)) in dict.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n  ");
        json_str(&mut out, hash);
        out.push_str(": ");
        if types.is_empty() {
            out.push_str("[]");
            continue;
        }
        out.push('[');
        for (j, t) in types.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str("\n    {\n      \"name\": ");
            json_str(&mut out, t.name);
            out.push_str(",\n      \"hashcat\": ");
            match t.hashcat {
                None => out.push_str("null"),
                Some(Hashcat::Mode(mode)) => out.push_str(&mode.to_string()),
                Some(Hashcat::Text(text)) => json_str(&mut out, text),
            }
            out.push_str(",\n      \"john\": ");
            json_opt_str(&mut out, t.john);
            out.push_str(",\n      \"extended\": ");
            out.push_str(if t.extended { "true" } else { "false" });
            out.push_str(",\n      \"description\": ");
            json_opt_str(&mut out, t.description);
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str("\n}");
    out
}

fn json_opt_str(out: &mut String, s: Option<&str>) {
    match s {
        Some(s) => json_str(out, s),
        None => out.push_str("null"),
    }
}

/// A JSON string as Python's `json.dumps` writes it (`ensure_ascii`): everything outside
/// ASCII ` `..`~` escaped, as `\uXXXX` (UTF-16, lower-case hex) unless it has a short escape.
fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_namer::NameThatHash;

    #[test]
    fn json_strings_like_python() {
        let mut out = String::new();
        json_str(&mut out, "a\"\\\n\r\t\x08\x0c\x00\x1f\x7f é👍~");
        assert_eq!(
            out,
            r#""a\"\\\n\r\t\b\f\u0000\u001f\u007f \u00e9\ud83d\udc4d~""#
        );
    }

    #[test]
    fn empty_json() {
        assert_eq!(greppable_output(&[], false), "{}");
        let nth = NameThatHash::default();
        let objs = [HashType::new("not a hash", &nth, false)];
        assert_eq!(greppable_output(&objs, false), "{\n  \"not a hash\": []\n}");
    }

    #[test]
    fn repeated_hash_keeps_its_first_place() {
        let nth = NameThatHash::default();
        let objs = [
            HashType::new("abc", &nth, false),
            HashType::new("abcd", &nth, false),
            HashType::new("abc", &nth, false),
        ];
        let dict = turn_hash_objs_into_dict(&objs, true);
        assert_eq!(dict.keys().collect::<Vec<_>>(), ["abc", "abcd"]);
    }
}
