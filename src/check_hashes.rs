//! The port of `name_that_hash/check_hashes.py`: identifies the hashes of an input.

use crate::hash_namer::NameThatHash;
use crate::hash_type_obj::HashType;

/// Call this with an input to identify hashes (Python: `HashChecker`). `base64` and
/// `extreme` are Python's `kwargs["base64"]` and `kwargs["extreme"]`.
#[derive(Debug, Clone)]
pub struct HashChecker {
    pub base64: bool,
    pub extreme: bool,
    pub nth: NameThatHash,
    pub output: Vec<HashType>,
}

impl HashChecker {
    pub fn new(base64: bool, extreme: bool, nth: NameThatHash) -> Self {
        HashChecker {
            base64,
            extreme,
            nth,
            output: Vec::new(),
        }
    }

    /// Identifies every line of a file's text, stripped, skipping empty lines. Lines end as
    /// in a Python file read in text mode: at `\n`, `\r\n` or `\r`.
    pub fn file_input(&mut self, text: &str) {
        for (i, line) in python_lines(text).enumerate() {
            let line = crate::hash_namer::strip(line);
            if line.is_empty() {
                log::debug!("Skipped empty line {}", i + 1);
                continue;
            }
            self.single_hash(line);
        }
    }

    /// Identifies one hash. With `base64`, the hash is base64-decoded first; if it isn't
    /// base64 (or the bytes aren't UTF-8) it is identified as it is.
    pub fn single_hash(&mut self, chash: &str) {
        let mut chash = chash.to_string();
        if self.base64 {
            log::debug!("decoding as base64");
            match b64decode(&chash).and_then(|b| String::from_utf8(b).ok()) {
                Some(decoded) => chash = decoded,
                None => log::debug!("Failed to base64 decode"),
            }
        }
        self.output
            .push(HashType::new(&chash, &self.nth, self.extreme));
    }
}

/// The lines of `text` as Python's text-mode file iteration gives them (universal newlines).
fn python_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let s = rest?;
        if s.is_empty() {
            return None;
        }
        match s.find(['\r', '\n']) {
            Some(i) => {
                let len = if s[i..].starts_with("\r\n") { 2 } else { 1 };
                rest = Some(&s[i + len..]);
                Some(&s[..i])
            }
            None => {
                rest = None;
                Some(s)
            }
        }
    })
}

/// Python's `base64.b64decode(s)` (not `validate`), as current CPython (3.13 and 3.14,
/// `binascii.a2b_base64`) decodes: characters outside the base64 alphabet and `=` are
/// skipped, the text must end in a complete group of four (the padding counting), and
/// `None` is the error Python raises (non-ASCII text, a bad length, incorrect padding).
/// Older CPythons stopped at the first complete padding (`aGk=junk` was `hi`, now an error).
pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut quad_pos = 0;
    let mut leftchar: u8 = 0;
    let mut pads = 0;
    for c in s.bytes() {
        if c == b'=' {
            pads += 1;
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = v;
            }
            1 => {
                quad_pos = 2;
                out.push((leftchar << 2) | (v >> 4));
                leftchar = v & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((leftchar << 4) | (v >> 2));
                leftchar = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((leftchar << 6) | v);
                leftchar = 0;
            }
        }
    }
    (quad_pos == 0 || (quad_pos > 1 && quad_pos + pads >= 4)).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<&str> {
        python_lines(text).collect()
    }

    #[test]
    fn splits_lines_like_python() {
        assert_eq!(lines(""), Vec::<&str>::new());
        assert_eq!(lines("a"), ["a"]);
        assert_eq!(lines("a\n"), ["a"]);
        assert_eq!(lines("a\r\nb\rc\n\nd"), ["a", "b", "c", "", "d"]);
        assert_eq!(lines("a\x0bb\x0cc"), ["a\x0bb\x0cc"]);
    }

    #[test]
    fn decodes_base64_like_python() {
        let d = |s| b64decode(s).map(|v| String::from_utf8(v).unwrap());
        assert_eq!(d("aGVsbG8=").as_deref(), Some("hello"));
        assert_eq!(d("aGVsbG8").as_deref(), None); // Incorrect padding
        assert_eq!(d("aGVsbG8=junk").as_deref(), None);
        assert_eq!(d("aGVsbG8===").as_deref(), Some("hello"));
        assert_eq!(d("aGV s#bG8=").as_deref(), Some("hello"));
        assert_eq!(d("a").as_deref(), None);
        assert_eq!(d("").as_deref(), Some(""));
        assert_eq!(d("=a=GVsbG8=").as_deref(), Some("hello"));
        assert_eq!(d("aGVsbA=x=").map(|s| s.len()), Some(5));
        assert_eq!(d("aGVsbG8é=").as_deref(), None);
    }

    #[test]
    fn file_input_skips_empty_lines() {
        let mut checker = HashChecker::new(false, false, NameThatHash::default());
        checker.file_input("\n  abc \r\n\r\n\x1c\n5f4dcc3b5aa765d61d8327deb882cf99");
        let hashes: Vec<_> = checker.output.iter().map(|h| h.chash.as_str()).collect();
        assert_eq!(hashes, ["abc", "5f4dcc3b5aa765d61d8327deb882cf99"]);
    }

    #[test]
    fn base64_falls_back_to_the_text() {
        let mut checker = HashChecker::new(true, false, NameThatHash::default());
        checker.single_hash("NWY0ZGNjM2I1YWE3NjVkNjFkODMyN2RlYjg4MmNmOTk=");
        checker.single_hash("5f4dcc3b5aa765d61d8327deb882cf99");
        checker.single_hash("/w==");
        let hashes: Vec<_> = checker.output.iter().map(|h| h.chash.as_str()).collect();
        assert_eq!(
            hashes,
            [
                "5f4dcc3b5aa765d61d8327deb882cf99",
                // 32 base64 characters decode to 24 bytes, which are not UTF-8
                "5f4dcc3b5aa765d61d8327deb882cf99",
                "/w==",
            ]
        );
    }
}
