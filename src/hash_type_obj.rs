//! The port of `name_that_hash/HashTypeObj.py`: one hash and the hash types it can be.

use crate::hash_info::is_popular;
use crate::hash_namer::NameThatHash;
use crate::hashes::HashInfo;

/// Every hash given to the program is associated with one of these: the hash (`chash`) and
/// its possible hash types, popular ones first (Python: `HashType`; its `hash_obj` is
/// `{chash: prototypes}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashType {
    pub chash: String,
    pub prototypes: Vec<HashInfo>,
}

impl HashType {
    /// Identifies `chash` (anywhere in it with `extreme`, Python's `kwargs["extreme"]`).
    pub fn new(chash: &str, nth: &NameThatHash, extreme: bool) -> Self {
        let prototypes = match extreme {
            true => nth.identify_all(chash),
            false => nth.identify(chash),
        };
        HashType {
            chash: chash.to_string(),
            prototypes: sort_by_popular(prototypes),
        }
    }

    pub fn get_prototypes(&self) -> &[HashInfo] {
        &self.prototypes
    }
}

/// The popular hash types, then everything else, each in their original order.
pub fn sort_by_popular(prototypes: Vec<HashInfo>) -> Vec<HashInfo> {
    let (populars, to_ret): (Vec<HashInfo>, Vec<HashInfo>) =
        prototypes.into_iter().partition(|i| is_popular(i.name));
    populars.into_iter().chain(to_ret).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popular_first_in_order() {
        let h = HashType::new(
            "5f4dcc3b5aa765d61d8327deb882cf99",
            &NameThatHash::default(),
            false,
        );
        let names: Vec<_> = h.get_prototypes().iter().map(|i| i.name).collect();
        // What name-that-hash 1.11.0 gives
        assert_eq!(
            names[..5],
            [
                "MD5",
                "MD4",
                "NTLM",
                "Domain Cached Credentials",
                "Domain Cached Credentials 2"
            ]
        );
        assert_eq!(names[5], "Double MD5");
    }
}
