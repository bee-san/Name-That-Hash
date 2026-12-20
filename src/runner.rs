//! The API of `name_that_hash/runner.py`: using name-that-hash as an API? Call these.

use crate::check_hashes::HashChecker;
use crate::hash_namer::NameThatHash;
use crate::hash_type_obj::HashType;
use crate::prettifier::{self, HashesDict};

/// The options of the API (Python: the `args` dict; a missing key is `false`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Args {
    /// Only the popular hash types.
    pub popular_only: bool,
    /// Base64-decode every hash first (the hash itself if it isn't base64).
    pub base64: bool,
    /// Search for hashes within every string (`--extreme`).
    pub extreme: bool,
}

/// The JSON of every hash and its hash types, in the same order as the input (the output
/// of `--greppable`).
pub fn api_return_hashes_as_json<I, S>(chash: I, args: Args) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    prettifier::greppable_output(&compute_hashes_for_api(chash, args), args.popular_only)
}

/// Every hash and its hash types, in the same order as the input.
pub fn api_return_hashes_as_dict<I, S>(chash: I, args: Args) -> HashesDict
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    prettifier::turn_hash_objs_into_dict(&compute_hashes_for_api(chash, args), args.popular_only)
}

/// Identifies every hash of `chash`.
pub fn compute_hashes_for_api<I, S>(chash: I, args: Args) -> Vec<HashType>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hash_checker = HashChecker::new(args.base64, args.extreme, NameThatHash::default());
    for i in chash {
        hash_checker.single_hash(i.as_ref());
    }
    hash_checker.output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_keeps_input_order() {
        let dict = api_return_hashes_as_dict(["b", "a", "c"], Args::default());
        assert_eq!(dict.keys().collect::<Vec<_>>(), ["b", "a", "c"]);
    }
}
