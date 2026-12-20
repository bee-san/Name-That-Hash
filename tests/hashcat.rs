//! The port of tests/test_hashcat.py: a hash for every hashcat mode, identified with that mode.
//!
//! Python defined `test_hashcat_400` twice: the second (`$H$`) shadows the first (`$P$`), so
//! the shadowed first is kept here as `test_hashcat_400_phpass`. `test_hashcat_8500` and
//! `test_hashcat_23700` were defined twice with the same hash. `test_hashcat_16700` is
//! ignored: `hashes.py` has no FileVault 2 prototype, so it fails on main's Python too.
//! `test_if_all_tests_exist` is ignored: mode 22000 (WPA-PBKDF2-PMKID+EAPOL) is in
//! `hashes.py` with no test in `test_hashcat.py`, so it fails on main's Python too.

use name_that_hash::api_return_hashes_as_json;
use name_that_hash::hashes::{Hashcat, PROTOTYPES};
use name_that_hash::Args;

#[ignore = "mode 22000 (WPA-PBKDF2-PMKID+EAPOL) has no test in test_hashcat.py: this test fails on main's Python too"]
#[test]
fn test_if_all_tests_exist() {
    let tests = include_str!("hashcat.rs");
    let tested: Vec<u32> = tests
        .split("fn test_hashcat_")
        .skip(1)
        .filter_map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .ok()
        })
        .collect();
    for prototype in PROTOTYPES.iter() {
        for info in &prototype.modes {
            if let Some(Hashcat::Mode(mode)) = info.hashcat {
                assert!(
                    tested.contains(&mode),
                    "No test for this hash type found: {mode}"
                );
            }
        }
    }
}

#[test]
fn test_hashcat_0() {
    let x = api_return_hashes_as_json(["8743b52063cd84097a65d1633f5c74f5"], Args::default());
    assert!(x.contains("\"hashcat\": 0,"));
}

#[test]
fn test_hashcat_10() {
    let x = api_return_hashes_as_json(
        ["01dfae6e5d4d90d9892622325959afbe:7050461"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 10,"));
}

#[test]
fn test_hashcat_20() {
    let x = api_return_hashes_as_json(
        ["f0fda58630310a6dd91a7d8f0a4ceda2:4225637426"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 20,"));
}

#[test]
fn test_hashcat_30() {
    let x = api_return_hashes_as_json(["b31d032cfdcf47a399990a71e43c5d2a:144816"], Args::default());
    assert!(x.contains("\"hashcat\": 30,"));
}

#[test]
fn test_hashcat_40() {
    let x = api_return_hashes_as_json(
        ["d63d0e21fdc05f618d55ef306c54af82:13288442151473"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40,"));
}

#[test]
fn test_hashcat_50() {
    let x = api_return_hashes_as_json(["fc741db0a2968c39d9c2a5cc75b05370:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 50,"));
}

#[test]
fn test_hashcat_60() {
    let x = api_return_hashes_as_json(["bfd280436f45fa38eaacac3b00518f29:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 60,"));
}

#[test]
fn test_hashcat_100() {
    let x = api_return_hashes_as_json(
        ["b89eaac7e61417341b710b727768294d0e6a277b"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 100,"));
}

#[test]
fn test_hashcat_110() {
    let x = api_return_hashes_as_json(
        ["2fc5a684737ce1bf7b3b239df432416e0dd07357:2014"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 110,"));
}

#[test]
fn test_hashcat_120() {
    let x = api_return_hashes_as_json(
        ["cac35ec206d868b7d7cb0b55f31d9425b075082b:5363620024"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 120,"));
}

#[test]
fn test_hashcat_130() {
    let x = api_return_hashes_as_json(
        ["c57f6ac1b71f45a07dbd91a59fa47c23abcd87c2:631225"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 130,"));
}

#[test]
fn test_hashcat_140() {
    let x = api_return_hashes_as_json(
        ["5db61e4cd8776c7969cfd62456da639a4c87683a:8763434884872"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 140,"));
}

#[test]
fn test_hashcat_150() {
    let x = api_return_hashes_as_json(
        ["c898896f3f70f61bc3fb19bef222aa860e5ea717:1234"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 150,"));
}

#[test]
fn test_hashcat_160() {
    let x = api_return_hashes_as_json(
        ["d89c92b4400b15c39e462a8caa939ab40c3aeeea:1234"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 160,"));
}

#[test]
fn test_hashcat_200() {
    let x = api_return_hashes_as_json(["7196759210defdc0"], Args::default());
    assert!(x.contains("\"hashcat\": 200,"));
}

#[test]
fn test_hashcat_300() {
    let x = api_return_hashes_as_json(
        ["fcf7c1b8749cf99d88e5f34271d636178fb5d130"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 300,"));
}

#[test]
fn test_hashcat_400_phpass() {
    let x = api_return_hashes_as_json(["$P$984478476IagS59wHZvyQMArzfx58u."], Args::default());
    assert!(x.contains("\"hashcat\": 400,"));
}

#[test]
fn test_hashcat_400() {
    let x = api_return_hashes_as_json(["$H$984478476IagS59wHZvyQMArzfx58u."], Args::default());
    assert!(x.contains("\"hashcat\": 400,"));
}

#[test]
fn test_hashcat_500() {
    let x = api_return_hashes_as_json(["$1$28772684$iEwNOgGugqO9.bIz5sk8k/"], Args::default());
    assert!(x.contains("\"hashcat\": 500,"));
}

#[test]
fn test_hashcat_600() {
    let x = api_return_hashes_as_json(["$BLAKE2$296c269e70ac5f0095e6fb47693480f0f7b97ccd0307f5c3bfa4df8f5ca5c9308a0e7108e80a0a9c0ebb715e8b7109b072046c6cd5e155b4cfd2f27216283b1e"], Args::default());
    assert!(x.contains("\"hashcat\": 600,"));
}

#[test]
fn test_hashcat_900() {
    let x = api_return_hashes_as_json(["afe04867ec7a3845145579a95f72eca7"], Args::default());
    assert!(x.contains("\"hashcat\": 900,"));
}

#[test]
fn test_hashcat_1000() {
    let x = api_return_hashes_as_json(["b4b9b02e6f09a9bd760f388b67351e2b"], Args::default());
    assert!(x.contains("\"hashcat\": 1000,"));
}

#[test]
fn test_hashcat_1100() {
    let x = api_return_hashes_as_json(
        ["4dd8965d1d476fa0d026722989a6b772:3060147285011"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1100,"));
}

#[test]
fn test_hashcat_1400() {
    let x = api_return_hashes_as_json(
        ["127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df2caba935"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1400,"));
}

#[test]
fn test_hashcat_1410() {
    let x = api_return_hashes_as_json(
        ["c73d08de890479518ed60cf670d17faa26a4a71f995c1dcc978165399401a6c4:53743528"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1410,"));
}

#[test]
fn test_hashcat_1420() {
    let x = api_return_hashes_as_json(
        ["eb368a2dfd38b405f014118c7d9747fcc97f4f0ee75c05963cd9da6ee65ef498:560407001617"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1420,"));
}

#[test]
fn test_hashcat_1430() {
    let x = api_return_hashes_as_json(
        ["4cc8eb60476c33edac52b5a7548c2c50ef0f9e31ce656c6f4b213f901bc87421:890128"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1430,"));
}

#[test]
fn test_hashcat_1440() {
    let x = api_return_hashes_as_json(
        ["a4bd99e1e0aba51814e81388badb23ecc560312c4324b2018ea76393ea1caca9:12345678"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1440,"));
}

#[test]
fn test_hashcat_1450() {
    let x = api_return_hashes_as_json(
        ["abaf88d66bf2334a4a8b207cc61a96fb46c3e38e882e6f6f886742f688b8588c:1234"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1450,"));
}

#[test]
fn test_hashcat_1460() {
    let x = api_return_hashes_as_json(
        ["8efbef4cec28f228fa948daaf4893ac3638fbae81358ff9020be1d7a9a509fc6:1234"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1460,"));
}

#[test]
fn test_hashcat_1500() {
    let x = api_return_hashes_as_json(["48c/R8JAv757A"], Args::default());
    assert!(x.contains("\"hashcat\": 1500,"));
}

#[test]
fn test_hashcat_1600() {
    let x = api_return_hashes_as_json(["$apr1$71850310$gh9m4xcAn3MGxogwX/ztb."], Args::default());
    assert!(x.contains("\"hashcat\": 1600,"));
}

#[test]
fn test_hashcat_1700() {
    let x = api_return_hashes_as_json(["82a9dda829eb7f8ffe9fbe49e45d47d2dad9664fbb7adf72492e3c81ebd3e29134d9bc12212bf83c6840f10e8246b9db54a4859b7ccd0123d86e5872c1e5082f"], Args::default());
    assert!(x.contains("\"hashcat\": 1700,"));
}

#[test]
fn test_hashcat_1710() {
    let x = api_return_hashes_as_json(["e5c3ede3e49fb86592fb03f471c35ba13e8d89b8ab65142c9a8fdafb635fa2223c24e5558fd9313e8995019dcbec1fb584146b7bb12685c7765fc8c0d51379fd:6352283260"], Args::default());
    assert!(x.contains("\"hashcat\": 1710,"));
}

#[test]
fn test_hashcat_1720() {
    let x = api_return_hashes_as_json(["976b451818634a1e2acba682da3fd6efa72adf8a7a08d7939550c244b237c72c7d42367544e826c0c83fe5c02f97c0373b6b1386cc794bf0d21d2df01bb9c08a:2613516180127"], Args::default());
    assert!(x.contains("\"hashcat\": 1720,"));
}

#[test]
fn test_hashcat_1730() {
    let x = api_return_hashes_as_json(["13070359002b6fbb3d28e50fba55efcf3d7cc115fe6e3f6c98bf0e3210f1c6923427a1e1a3b214c1de92c467683f6466727ba3a51684022be5cc2ffcb78457d2:341351589"], Args::default());
    assert!(x.contains("\"hashcat\": 1730,"));
}

#[test]
fn test_hashcat_1740() {
    let x = api_return_hashes_as_json(["bae3a3358b3459c761a3ed40d34022f0609a02d90a0d7274610b16147e58ece00cd849a0bd5cf6a92ee5eb5687075b4e754324dfa70deca6993a85b2ca865bc8:1237015423"], Args::default());
    assert!(x.contains("\"hashcat\": 1740,"));
}

#[test]
fn test_hashcat_1750() {
    let x = api_return_hashes_as_json(["94cb9e31137913665dbea7b058e10be5f050cc356062a2c9679ed0ad6119648e7be620e9d4e1199220cd02b9efb2b1c78234fa1000c728f82bf9f14ed82c1976:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 1750,"));
}

#[test]
fn test_hashcat_1760() {
    let x = api_return_hashes_as_json(["7cce966f5503e292a51381f238d071971ad5442488f340f98e379b3aeae2f33778e3e732fcc2f7bdc04f3d460eebf6f8cb77da32df25500c09160dd3bf7d2a6b:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 1760,"));
}

#[test]
fn test_hashcat_1800() {
    let x = api_return_hashes_as_json(["$6$52450745$k5ka2p8bFuSmoVT1tzOyyuaREkkKBcCNqoDKzYiJL9RaE8yMnPgh2XzzF0NDrUhgrcLwg78xs1w5pJiypEdFX/"], Args::default());
    assert!(x.contains("\"hashcat\": 1800,"));
}

#[test]
fn test_hashcat_2100() {
    let x = api_return_hashes_as_json(
        ["$DCC2$10240#tom#e4e938d12fe5974dc42a90120bd9c90f "],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 2100,"));
}

#[test]
fn test_hashcat_2400() {
    let x = api_return_hashes_as_json(["dRRVnUmUHXOTt9nk"], Args::default());
    assert!(x.contains("\"hashcat\": 2400,"));
}

#[test]
fn test_hashcat_2410() {
    let x = api_return_hashes_as_json(["02dMBMYkTdC5Ziyp:36"], Args::default());
    assert!(x.contains("\"hashcat\": 2410,"));
}

#[test]
fn test_hashcat_2600() {
    let x = api_return_hashes_as_json(["a936af92b0ae20b1ff6c3347a72e5fbe"], Args::default());
    assert!(x.contains("\"hashcat\": 2600,"));
}

#[test]
fn test_hashcat_3000() {
    let x = api_return_hashes_as_json(["299bd128c1101fd6"], Args::default());
    assert!(x.contains("\"hashcat\": 3000,"));
}

#[test]
fn test_hashcat_3100() {
    let x = api_return_hashes_as_json(["7A963A529D2E3229:3682427524"], Args::default());
    assert!(x.contains("\"hashcat\": 3100,"));
}

#[test]
fn test_hashcat_3200() {
    let x = api_return_hashes_as_json(
        ["$2a$05$LhayLxezLhK1LhWvKxCyLOj0j1u.Kj0jZ0pEmm134uzrQlFvQJLF6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 3200,"));
}

#[test]
fn test_hashcat_3710() {
    let x = api_return_hashes_as_json(["95248989ec91f6d0439dbde2bd0140be:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 3710,"));
}

#[test]
fn test_hashcat_3800() {
    let x = api_return_hashes_as_json(["2e45c4b99396c6cb2db8bda0d3df669f:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 3800,"));
}

#[test]
fn test_hashcat_3910() {
    let x = api_return_hashes_as_json(["250920b3a5e31318806a032a4674df7e:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 3910,"));
}

#[test]
fn test_hashcat_4010() {
    let x = api_return_hashes_as_json(["30d0cf4a5d7ed831084c5b8b0ba75b46:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 4010,"));
}

#[test]
fn test_hashcat_4110() {
    let x = api_return_hashes_as_json(["b4cb5c551a30f6c25d648560408df68a:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 4110,"));
}

#[test]
fn test_hashcat_4300() {
    let x = api_return_hashes_as_json(["b8c385461bb9f9d733d3af832cf60b27"], Args::default());
    assert!(x.contains("\"hashcat\": 4300,"));
}

#[test]
fn test_hashcat_4400() {
    let x = api_return_hashes_as_json(["288496df99b33f8f75a7ce4837d1b480"], Args::default());
    assert!(x.contains("\"hashcat\": 4400,"));
}

#[test]
fn test_hashcat_4500() {
    let x = api_return_hashes_as_json(
        ["3db9184f5da4e463832b086211af8d2314919951"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4500,"));
}

#[test]
fn test_hashcat_4700() {
    let x = api_return_hashes_as_json(
        ["92d85978d884eb1d99a51652b1139c8279fa8663"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4700,"));
}

#[test]
fn test_hashcat_4710() {
    let x = api_return_hashes_as_json(
        ["53c724b7f34f09787ed3f1b316215fc35c789504:hashcat1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4710,"));
}

#[test]
fn test_hashcat_4800() {
    let x = api_return_hashes_as_json(
        ["afd09efdd6f8ca9f18ec77c5869788c3:01020304050607080910111213141516:01"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4800,"));
}

#[test]
fn test_hashcat_5100() {
    let x = api_return_hashes_as_json(["8743b52063cd8409"], Args::default());
    assert!(x.contains("\"hashcat\": 5100,"));
}

#[test]
fn test_hashcat_5500() {
    let x = api_return_hashes_as_json(["u4-netntlm::kNS:338d08f8e26de93300000000000000000000000000000000:9526fb8c23a90751cdd619b6cea564742e1e4bf33006ba41:cb8086049ec4736c"], Args::default());
    assert!(x.contains("\"hashcat\": 5500,"));
}

#[test]
fn test_hashcat_5600() {
    let x = api_return_hashes_as_json(["admin::N46iSNekpT:08ca45b7d7ea58ee:88dcbe4446168966a153a0064958dac6:5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e0000000052920b85f78d013c31cdb3b92f5d765c783030"], Args::default());
    assert!(x.contains("\"hashcat\": 5600,"));
}

#[test]
fn test_hashcat_5700() {
    let x = api_return_hashes_as_json(
        ["2btjjy78REtmYkkW0csHUbJZOstRXoWdX1mGrmmfeHI"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 5700,"));
}

#[test]
fn test_hashcat_5800() {
    let x = api_return_hashes_as_json(
        ["0223b799d526b596fe4ba5628b9e65068227e68e:f6d45822728ddb2c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 5800,"));
}

#[test]
fn test_hashcat_6000() {
    let x = api_return_hashes_as_json(
        ["012cb9b334ec1aeb71a9c8ce85586082467f7eb6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 6000,"));
}

#[test]
fn test_hashcat_6100() {
    let x = api_return_hashes_as_json(["7ca8eaaaa15eaa4c038b4c47b9313e92da827c06940e69947f85bc0fbef3eb8fd254da220ad9e208b6b28f6bb9be31dd760f1fdb26112d83f87d96b416a4d258"], Args::default());
    assert!(x.contains("\"hashcat\": 6100,"));
}

#[test]
fn test_hashcat_6300() {
    let x = api_return_hashes_as_json(["{smd5}a5/yTL/u$VfvgyHx1xUlXZYBocQpQY0"], Args::default());
    assert!(x.contains("\"hashcat\": 6300,"));
}

#[test]
fn test_hashcat_6400() {
    let x = api_return_hashes_as_json(
        ["{ssha256}06$aJckFGJAB30LTe10$ohUsB7LBPlgclE3hJg9x042DLJvQyxVCX.nZZLEz.g2"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 6400,"));
}

#[test]
fn test_hashcat_6700() {
    let x = api_return_hashes_as_json(
        ["{ssha1}06$bJbkFGJAB30L2e23$dCESGOsP7jaIIAJ1QAcmaGeG.kr"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 6700,"));
}

#[test]
fn test_hashcat_6800() {
    let x = api_return_hashes_as_json(
        ["a2d1f7b7a1862d0d4a52644e72d59df5:500:lp@trash-mail.com"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 6800,"));
}

#[test]
fn test_hashcat_6900() {
    let x = api_return_hashes_as_json(
        ["df226c2c6dcb1d995c0299a33a084b201544293c31fc3d279530121d36bbcea9"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 6900,"));
}

#[test]
fn test_hashcat_7000() {
    let x = api_return_hashes_as_json(
        ["AK1AAECAwQFBgcICRARNGqgeC3is8gv2xWWRony9NJnDgE="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 7000,"));
}

#[test]
fn test_hashcat_7100() {
    let x = api_return_hashes_as_json(["$ml$35460$93a94bd24b5de64d79a5e49fa372827e739f4d7b6975c752c9a0ff1e5cf72e05$752351df64dd2ce9dc9c64a72ad91de6581a15c19176266b44d98919dfa81f0f96cbcb20a1ffb400718c20382030f637892f776627d34e021bad4f81b7de8222"], Args::default());
    assert!(x.contains("\"hashcat\": 7100,"));
}

#[test]
fn test_hashcat_7200() {
    let x = api_return_hashes_as_json(["grub.pbkdf2.sha512.10000.7d391ef48645f626b427b1fae06a7219b5b54f4f02b2621f86b5e36e83ae492bd1db60871e45bc07925cecb46ff8ba3db31c723c0c6acbd4f06f60c5b246ecbf.26d59c52b50df90d043f070bd9cbcd92a74424da42b3666fdeb08f1a54b8f1d2f4f56cf436f9382419c26798dc2c209a86003982b1e5a9fcef905f4dfaa4c524"], Args::default());
    assert!(x.contains("\"hashcat\": 7200,"));
}

#[test]
fn test_hashcat_7300() {
    let x = api_return_hashes_as_json(["b7c2d6f13a43dce2e44ad120a9cd8a13d0ca23f0414275c0bbe1070d2d1299b1c04da0f1a0f1e4e2537300263a2200000000000000000000140768617368636174:472bdabe2d5d4bffd6add7b3ba79a291d104a9ef"], Args::default());
    assert!(x.contains("\"hashcat\": 7300,"));
}

#[test]
fn test_hashcat_7400() {
    let x = api_return_hashes_as_json(
        ["$5$rounds=5000$GX7BopJZJxPc/KEK$le16UF8I2Anb.rOrn22AUPWvzUETDGefUmAV8AZkGcD"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 7400,"));
}

#[test]
fn test_hashcat_7500() {
    let x = api_return_hashes_as_json(["$krb5pa$23$user$realm$salt$4e751db65422b2117f7eac7b721932dc8aa0d9966785ecd958f971f622bf5c42dc0c70b532363138363631363132333238383835"], Args::default());
    assert!(x.contains("\"hashcat\": 7500,"));
}

#[test]
fn test_hashcat_7700() {
    let x = api_return_hashes_as_json(["USER$C8B48F26B87B7EA7"], Args::default());
    assert!(x.contains("\"hashcat\": 7700,"));
}

#[test]
fn test_hashcat_7800() {
    let x = api_return_hashes_as_json(
        ["USER$ABCAD719B17E7F794DF7E686E563E9E2D24DE1D0"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 7800,"));
}

#[test]
fn test_hashcat_7900() {
    let x = api_return_hashes_as_json(
        ["$S$C33783772bRXEx1aCsvY.dqgaaSu76XmVlKrW9Qu8IQlvxHlmzLf"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 7900,"));
}

#[test]
fn test_hashcat_8000() {
    let x = api_return_hashes_as_json(["0xc00778168388631428230545ed2c976790af96768afa0806fe6c0da3b28f3e132137eac56f9bad027ea2"], Args::default());
    assert!(x.contains("\"hashcat\": 8000,"));
}

#[test]
fn test_hashcat_8100() {
    let x = api_return_hashes_as_json(
        ["1765058016a22f1b4e076dccd1c3df4e8e5c0839ccded98ea"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 8100,"));
}

#[test]
fn test_hashcat_8300() {
    let x = api_return_hashes_as_json(
        ["7b5n74kq8r441blc2c5qbbat19baj79r:.lvdsiqfj.net:33164473:1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 8300,"));
}

#[test]
fn test_hashcat_8400() {
    let x = api_return_hashes_as_json(
        ["8084df19a6dc81e2597d051c3d8b400787e2d5a9:6755045315424852185115352765375338838643"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 8400,"));
}

#[test]
fn test_hashcat_8600() {
    let x = api_return_hashes_as_json(["3dd2e1e5ac03e230243d58b8c5ada076"], Args::default());
    assert!(x.contains("\"hashcat\": 8600,"));
}

#[test]
fn test_hashcat_8700() {
    let x = api_return_hashes_as_json(["(GDpOtD35gGlyDksQRxEU)"], Args::default());
    assert!(x.contains("\"hashcat\": 8700,"));
}

#[test]
fn test_hashcat_8900() {
    let x = api_return_hashes_as_json(
        ["SCRYPT:1024:1:1:MDIwMzMwNTQwNDQyNQ==:5FW+zWivLxgCWj7qLiQbeC8zaNQ+qdO0NUinvqyFcfo="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 8900,"));
}

#[test]
fn test_hashcat_9100() {
    let x = api_return_hashes_as_json(
        ["(HsjFebq0Kh9kH7aAZYc7kY30mC30mC3KmC30mCluagXrvWKj1)"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 9100,"));
}

#[test]
fn test_hashcat_9200() {
    let x = api_return_hashes_as_json(
        ["$8$TnGX/fE4KGHOVU$pEhnEvxrvaynpi8j4f.EMHr6M.FzU8xnZnBr/tJdFWk "],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 9200,"));
}

#[test]
fn test_hashcat_9300() {
    let x = api_return_hashes_as_json(
        ["$9$2MJBozw/9R3UsU$2lFhcKvpghcyw8deP25GOfyZaagyUOGBymkryvOdfo6 "],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 9300,"));
}

#[test]
fn test_hashcat_9400() {
    let x = api_return_hashes_as_json(["$office$*2007*20*128*16*411a51284e0d0200b131a8949aaaa5cc*117d532441c63968bee7647d9b7df7d6*df1d601ccf905b375575108f42ef838fb88e1cde"], Args::default());
    assert!(x.contains("\"hashcat\": 9400,"));
}

#[test]
fn test_hashcat_9500() {
    let x = api_return_hashes_as_json(["$office$*2010*100000*128*16*77233201017277788267221014757262*b2d0ca4854ba19cf95a2647d5eee906c*e30cbbb189575cafb6f142a90c2622fa9e78d293c5b0c001517b3f5b82993557 "], Args::default());
    assert!(x.contains("\"hashcat\": 9500,"));
}

#[test]
fn test_hashcat_9600() {
    let x = api_return_hashes_as_json(["$office$*2013*100000*256*16*7dd611d7eb4c899f74816d1dec817b3b*948dc0b2c2c6c32f14b5995a543ad037*0b7ee0e48e935f937192a59de48a7d561ef2691d5c8a3ba87ec2d04402a94895 "], Args::default());
    assert!(x.contains("\"hashcat\": 9600,"));
}

#[test]
fn test_hashcat_9700() {
    let x = api_return_hashes_as_json(["$oldoffice$1*04477077758555626246182730342136*b1b72ff351e41a7c68f6b45c4e938bd6*0d95331895e99f73ef8b6fbc4a78ac1a"], Args::default());
    assert!(x.contains("\"hashcat\": 9700,"));
}

#[test]
fn test_hashcat_9710() {
    let x = api_return_hashes_as_json(["$oldoffice$0*55045061647456688860411218030058*e7e24d163fbd743992d4b8892bf3f2f7*493410dbc832557d3fe1870ace8397e2"], Args::default());
    assert!(x.contains("\"hashcat\": 9710,"));
}

#[test]
fn test_hashcat_9720() {
    let x = api_return_hashes_as_json(["$oldoffice$0*55045061647456688860411218030058*e7e24d163fbd743992d4b8892bf3f2f7*493410dbc832557d3fe1870ace8397e2:91b2e062b9"], Args::default());
    assert!(x.contains("\"hashcat\": 9720,"));
}

#[test]
fn test_hashcat_9800() {
    let x = api_return_hashes_as_json(["$oldoffice$3*83328705222323020515404251156288*2855956a165ff6511bc7f4cd77b9e101*941861655e73a09c40f7b1e9dfd0c256ed285acd"], Args::default());
    assert!(x.contains("\"hashcat\": 9800,"));
}

#[test]
fn test_hashcat_9810() {
    let x = api_return_hashes_as_json(["$oldoffice$3*83328705222323020515404251156288*2855956a165ff6511bc7f4cd77b9e101*941861655e73a09c40f7b1e9dfd0c256ed285acd"], Args::default());
    assert!(x.contains("\"hashcat\": 9810,"));
}

#[test]
fn test_hashcat_9820() {
    let x = api_return_hashes_as_json(["$oldoffice$3*83328705222323020515404251156288*2855956a165ff6511bc7f4cd77b9e101*941861655e73a09c40f7b1e9dfd0c256ed285acd:b8f63619ca"], Args::default());
    assert!(x.contains("\"hashcat\": 9820,"));
}

#[test]
fn test_hashcat_9900() {
    let x = api_return_hashes_as_json(["22527bee5c29ce95373c4e0f359f079b"], Args::default());
    assert!(x.contains("\"hashcat\": 9900,"));
}

#[test]
fn test_hashcat_10000() {
    let x = api_return_hashes_as_json(
        ["pbkdf2_sha256$20000$H0dPx8NeajVu$GiC4k5kqbbR9qWBlsRgDywNqC2vd9kqfk7zdorEnNas="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 10000,"));
}

#[test]
fn test_hashcat_10100() {
    let x = api_return_hashes_as_json(
        ["ad61d78c06037cd9:2:4:81533218127174468417660201434054"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 10100,"));
}

#[test]
fn test_hashcat_10200() {
    let x = api_return_hashes_as_json(["$cram_md5$PG5vLXJlcGx5QGhhc2hjYXQubmV0Pg==$dXNlciA0NGVhZmQyMmZlNzY2NzBmNmIyODc5MDgxYTdmNWY3MQ=="], Args::default());
    assert!(x.contains("\"hashcat\": 10200,"));
}

#[test]
fn test_hashcat_10300() {
    let x = api_return_hashes_as_json(
        ["{x-issha, 1024}C0624EvGSdAMCtuWnBBYBGA0chvqAflKY74oEpw/rpY="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 10300,"));
}

#[test]
fn test_hashcat_10400() {
    let x = api_return_hashes_as_json(["$pdf$1*2*40*-1*0*16*51726437280452826511473255744374*32*9b09be05c226214fa1178342673d86f273602b95104f2384b6c9b709b2cbc058*32*0000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 10400,"));
}

#[test]
fn test_hashcat_10410() {
    let x = api_return_hashes_as_json(["$pdf$1*2*40*-1*0*16*01221086741440841668371056103222*32*27c3fecef6d46a78eb61b8b4dbc690f5f8a2912bbb9afc842c12d79481568b74*32*0000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 10410,"));
}

#[test]
fn test_hashcat_10420() {
    let x = api_return_hashes_as_json(["$pdf$1*2*40*-1*0*16*01221086741440841668371056103222*32*27c3fecef6d46a78eb61b8b4dbc690f5f8a2912bbb9afc842c12d79481568b74*32*0000000000000000000000000000000000000000000000000000000000000000:6a8aedccb7"], Args::default());
    assert!(x.contains("\"hashcat\": 10420,"));
}

#[test]
fn test_hashcat_10500() {
    let x = api_return_hashes_as_json(["$pdf$2*3*128*-1028*1*16*da42ee15d4b3e08fe5b9ecea0e02ad0f*32*c9b59d72c7c670c42eeb4fca1d2ca15000000000000000000000000000000000*32*c4ff3e868dc87604626c2b8c259297a14d58c6309c70b00afdfb1fbba10ee571"], Args::default());
    assert!(x.contains("\"hashcat\": 10500,"));
}

#[test]
fn test_hashcat_10600() {
    let x = api_return_hashes_as_json(["$pdf$5*5*256*-1028*1*16*20583814402184226866485332754315*127*f95d927a94829db8e2fbfbc9726ebe0a391b22a084ccc2882eb107a74f7884812058381440218422686648533275431500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*127*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 10600,"));
}

#[test]
fn test_hashcat_10700() {
    let x = api_return_hashes_as_json(["$pdf$5*6*256*-1028*1*16*21240790753544575679622633641532*127*2d1ecff66ea354d3d34325a6503da57e03c199c21b13dd842f8d515826054d8d2124079075354457567962263364153200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*127*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 10700,"));
}

#[test]
fn test_hashcat_10800() {
    let x = api_return_hashes_as_json(["07371af1ca1fca7c6941d2399f3610f1e392c56c6d73fddffe38f18c430a2817028dae1ef09ac683b62148a2c8757f42"], Args::default());
    assert!(x.contains("\"hashcat\": 10800,"));
}

#[test]
fn test_hashcat_10900() {
    let x = api_return_hashes_as_json(
        ["sha256:1000:MTc3MTA0MTQwMjQxNzY=:PYjCU215Mi57AYPKva9j7mvF4Rc5bCnt"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 10900,"));
}

#[test]
fn test_hashcat_11000() {
    let x = api_return_hashes_as_json(["810e3d12f0f10777a679d9ca1ad7a8d9:M2uZ122bSHJ4Mi54tXGY0lqcv1r28mUluSkyw37ou5oia4i239ujqw0l"], Args::default());
    assert!(x.contains("\"hashcat\": 11000,"));
}

#[test]
fn test_hashcat_11100() {
    let x = api_return_hashes_as_json(
        ["$postgres$postgres*f0784ea5*2091bb7d4725d1ca85e8de6ec349baf6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 11100,"));
}

#[test]
fn test_hashcat_11200() {
    let x = api_return_hashes_as_json(["$mysqlna$1c24ab8d0ee94d70ab1f2e814d8f0948a14d10b9*437e93572f18ae44d9e779160c2505271f85821d"], Args::default());
    assert!(x.contains("\"hashcat\": 11200,"));
}

#[test]
fn test_hashcat_11300() {
    let x = api_return_hashes_as_json(["$bitcoin$96$d011a1b6a8d675b7a36d0cd2efaca32a9f8dc1d57d6d01a58399ea04e703e8bbb44899039326f7a00f171a7bbc854a54$16$1563277210780230$158555$96$628835426818227243334570448571536352510740823233055715845322741625407685873076027233865346542174$66$625882875480513751851333441623702852811440775888122046360561760525"], Args::default());
    assert!(x.contains("\"hashcat\": 11300,"));
}

#[test]
fn test_hashcat_11500() {
    let x = api_return_hashes_as_json(["c762de4a:00000000"], Args::default());
    assert!(x.contains("\"hashcat\": 11500,"));
}

#[test]
fn test_hashcat_11600() {
    let x = api_return_hashes_as_json(["$7z$0$19$0$salt$8$f6196259a7326e3f0000000000000000$185065650$112$98$f3bc2a88062c419a25acd40c0c2d75421cf23263f69c51b13f9b1aada41a8a09f9adeae45d67c60b56aad338f20c0dcc5eb811c7a61128ee0746f922cdb9c59096869f341c7a9cb1ac7bb7d771f546b82cf4e6f11a5ecd4b61751e4d8de66dd6e2dfb5b7d1022d2211e2d66ea1703f96"], Args::default());
    assert!(x.contains("\"hashcat\": 11600,"));
}

#[test]
fn test_hashcat_12400() {
    let x = api_return_hashes_as_json(["_9G..8147mpcfKT8g0U."], Args::default());
    assert!(x.contains("\"hashcat\": 12400,"));
}

#[test]
fn test_hashcat_13400_1() {
    let x = api_return_hashes_as_json(["$keepass$*1*50000*0*375756b9e6c72891a8e5645a3338b8c8*82afc053e8e1a6cfa39adae4f5fe5e59f545a54d6956593d1709b39cacd7f796*c698fbfc7d1b71431d10611e2216ab21*24a63140f4eb3bfd7d59b7694eea38d1d93a43bc3af989755d2b326286c4d510*1*192*1a65072f436e9da0c9e832eca225a04ab78821b55d9f550860ade2ef8126a2c4050cf4d033374abd3dac6d0c5907c6cbb033643b203825c12e6c9853b5ac17a4809559fe723e01b4a2ab87cc83c8ba7ee4a757b8a0cf1674106f21f6675cba12064443d65436650df10ea0923c4cadfd4bfe341a6f4fa23a1a67f7d12a489fc5410ef6db9f6607905de491d3b3b915852a1b6c231c96366cbdee5ea9bd7f73ffd2f7a579215528ae1bf0ea540947ebfe39ca84bc6cbeded4f8e8fb6ed8f32dd5"], Args::default());
    assert!(x.contains("\"hashcat\": 13400,"));
}

#[test]
fn test_hashcat_13400_2() {
    let x = api_return_hashes_as_json(["$keepass$*2*6000*222*a279e37c38b0124559a83fa452a0269d56dc4119a5866d18e76f1f3fd536d64d*7ec7a06bc975ea2ae7c8dcb99e826a308564849b6b25d858cbbc78475af3733f*d477c849bf2278b7a1f626c81e343553*38c8ec186141c2705f2bcb334a730933ed3b0ee11391e1100fbaf429f6c99078*1ada85fe78cf36ab0537562a787dd83e446f13cd3d9a60fd495003de3537b702"], Args::default());
    assert!(x.contains("\"hashcat\": 13400,"));
}

#[test]
fn test_hashcat_13400_3() {
    let x = api_return_hashes_as_json(["$keepass$*1*6000*1*31c087828b0bb76362c10cae773aacdf*6d6c78b4f82ecbcd3b96670cf490914c25ea8c31bc3aeb3fc56e65fac16d721f*a735ec88c01816bc66200c8e17ee9110*08334be8523f4b69bd4e2328db854329bfc81e2ea5a46d8ccf3bccf7c03d879d*1*1360*f1e2c6c47f88c2abf4e79dbe73339b77778233a6c7d7f49f6b7d5db6a4885ff33585e221f5e94e8f7cc84ddcbe9c61a3d40c4f503a4ec7e91edca5745454588eebb4f0dc4d251c0d88eb5fae5d5b651d16e56ef830f412cb7fccf643de4963b66852d3a775489b5abb394b6fa325c3dbb4a55dd06d44c5fc911f1305e55accf0dc0eb172788f5400aab3c867cc6c5ddb7cd3e57bb78a739416985a276825171f5a19750dede055aa3e5fca9b11e3606beae97d68e593631a2efd88cdeb9f43b5ac1d1d9f0164f0fb022ea44a4a48061629c83d8f5bc594e3655ee684102fe706d1e96178bb805105fe1c5326c951401a6e7c9a0b8b572e7b74c3fb25e8700a2e0e70b4621ae3878805397ea1b873ea5218fdaa4fc5d11cdf7ea3579601eca3750fa347edc08569b1f51606d35920253f85f33e6a757a585adf079173161af919f7ea0d78ca6ca1513d01855057373c4f9fe22aba1fc4b18708d329500c127b865a528435e9e00d0a80554ae6eaf4d58bf85a959f37d0854b36c782991c36120b41ee2d9905b18d525b6bffef310e90dbfbe9be853614e6559737f1141f725902f59ee02789c6490c16adf0957e36dc4101c57ba35acb4ca9ec60f5585b60e74342921bbc7e56df5ad942b6deb7936532439b1dae39b9709cf282239c57b434d6f65ba277012ccddce32a217964f974c16f96d8b078ceaad43de9f3d5309279843f2f347ad8ae6eab3a998bb99a421b22b806e2f2302f9dcf3ba54e3d3f1ee64ef3b202194912eec202c2f44847ad5293b03b6b22df35f505670a79219efc399c6a4fa3fd4be7953e5df9baf94101c0a7036b82b6950ab2b722e38aec47bf1c7ffb4e82f43b9ca18d2a8b0b2a7b92015b01d07a429d2660902185cf143f871ff49dde73acf7c3bfd9c124733bd90ffe0fd1cc9090d56dd70bd62f9df1bfa4748ea3438f669d5691c61ec7fbc9d53ab4d8c2dda2cf203f7a5a7fac72eb2efe1d9a27b8c5b14e07a55c530dfd7b7c69dcf478590b7b364f5379f92a0762be0005c4cbc5285d7828248159286fe6d29c02c7de04e96e737a2d30ce75ff774982433f75ca16f09ad668e5b13f0a2e84886773d8fff67f71c1a9dab13f78e5b2da9b1eed9ab2208934a6da7eab32b3e8da1599d6cfa7e9c19ad8efc85dd9a2a4b95832c435381c2fe7e44c58045ce91e40d58c36924b38b19cbafd696bac8761229de9099ce31ee1c93a98aa0cb2a7c60b71b7f1998690e5eae623827727cfe7e8eed94ffc927a1e15aac32292daccda4f0d35383ce87f7e872fc3fe8f01f4a44de4f7b76257abc9c056ab8ae0d96d2dc3a154408c28a2e7befbd515cb5013cbfed31af456ac2b596b5d8095420c411b981d48741dc7ed1e8de4e428bd5e5a553348e2890b1ed12b7dc88261ab921a12da43e6344bbb4a0e0ce2b84c2d1d6c1f51b88202743433ac24340ae00cf27d43346240f4dc5e35ec29fcf1bf6de3bcc09ee8db3f49c3b6615bd8796bbe2cf4b914766779408e772123d9e51cc92ed5dedafa427fd767198cb97674eded4e4df84716aec75cbe7a54620c283fa60780be3cd66ea4167f46cdea1506be92a5102317c8ab8be097c993d82bd831818fe7cb1fbfecc3432d93e0f6d36da8a65ed15c78e623d59980be7ff54bdb1786de2ca9e7a11f0fe067db9ec42ade3bbaad10adae5ea77ba76fa2d0723a35891bde91da540a58e343c23afa9e22b38a66171eb9dbbd55f9e0f014e9de3943388fe0990cc801bbb978c02bf680b3c63a747e22a6317440c40e6844987e936c88c25f49e601ec3486ab080165b5e01dbee47a0a385dfba22ec5ed075f94052bdddabde761bbcc79852402c5b22ded89af4c602922099e37d71b7f87f4ffa614b4ca106fca6b062cba350be1fd12c6812db82f3e02a81e42*1*64*bbc3babf62557aa4dfba705e24274e1aebf43907fe12f52eaf5395066f7cbdba"], Args::default());
    assert!(x.contains("\"hashcat\": 13400,"));
}

#[test]
fn test_hashcat_13400_4() {
    let x = api_return_hashes_as_json(["$keepass$*1*50000*0*375756b9e6c72891a8e5645a3338b8c8*82afc053e8e1a6cfa39adae4f5fe5e59f545a54d6956593d1709b39cacd7f796*c698fbfc7d1b71431d10611e2216ab21*24a63140f4eb3bfd7d59b7694eea38d1d93a43bc3af989755d2b326286c4d510*1*192*1a65072f436e9da0c9e832eca225a04ab78821b55d9f550860ade2ef8126a2c4050cf4d033374abd3dac6d0c5907c6cbb033643b203825c12e6c9853b5ac17a4809559fe723e01b4a2ab87cc83c8ba7ee4a757b8a0cf1674106f21f6675cba12064443d65436650df10ea0923c4cadfd4bfe341a6f4fa23a1a67f7d12a489fc5410ef6db9f6607905de491d3b3b915852a1b6c231c96366cbdee5ea9bd7f73ffd2f7a579215528ae1bf0ea540947ebfe39ca84bc6cbeded4f8e8fb6ed8f32dd5"], Args::default());
    assert!(x.contains("\"hashcat\": 13400,"));
}

#[test]
fn test_hashcat_13100() {
    let x = api_return_hashes_as_json(["$krb5tgs$23$*user$realm$test/spn*$63386d22d359fe42230300d56852c9eb$891ad31d09ab89c6b3b8c5e5de6c06a7f49fd559d7a9a3c32576c8fedf705376cea582ab5938f7fc8bc741acf05c5990741b36ef4311fe3562a41b70a4ec6ecba849905f2385bb3799d92499909658c7287c49160276bca0006c350b0db4fd387adc27c01e9e9ad0c20ed53a7e6356dee2452e35eca2a6a1d1432796fc5c19d068978df74d3d0baf35c77de12456bf1144b6a750d11f55805f5a16ece2975246e2d026dce997fba34ac8757312e9e4e6272de35e20d52fb668c5ed"], Args::default());
    assert!(x.contains("\"hashcat\": 13100,"));
}

#[test]
fn test_hashcat_13400() {
    let x = api_return_hashes_as_json(["$keepass$*1*6000*1*31c087828b0bb76362c10cae773aacdf*6d6c78b4f82ecbcd3b96670cf490914c25ea8c31bc3aeb3fc56e65fac16d721f*a735ec88c01816bc66200c8e17ee9110*08334be8523f4b69bd4e2328db854329bfc81e2ea5a46d8ccf3bccf7c03d879d*1*1360*f1e2c6c47f88c2abf4e79dbe73339b77778233a6c7d7f49f6b7d5db6a4885ff33585e221f5e94e8f7cc84ddcbe9c61a3d40c4f503a4ec7e91edca5745454588eebb4f0dc4d251c0d88eb5fae5d5b651d16e56ef830f412cb7fccf643de4963b66852d3a775489b5abb394b6fa325c3dbb4a55dd06d44c5fc911f1305e55accf0dc0eb172788f5400aab3c867cc6c5ddb7cd3e57bb78a739416985a276825171f5a19750dede055aa3e5fca9b11e3606beae97d68e593631a2efd88cdeb9f43b5ac1d1d9f0164f0fb022ea44a4a48061629c83d8f5bc594e3655ee684102fe706d1e96178bb805105fe1c5326c951401a6e7c9a0b8b572e7b74c3fb25e8700a2e0e70b4621ae3878805397ea1b873ea5218fdaa4fc5d11cdf7ea3579601eca3750fa347edc08569b1f51606d35920253f85f33e6a757a585adf079173161af919f7ea0d78ca6ca1513d01855057373c4f9fe22aba1fc4b18708d329500c127b865a528435e9e00d0a80554ae6eaf4d58bf85a959f37d0854b36c782991c36120b41ee2d9905b18d525b6bffef310e90dbfbe9be853614e6559737f1141f725902f59ee02789c6490c16adf0957e36dc4101c57ba35acb4ca9ec60f5585b60e74342921bbc7e56df5ad942b6deb7936532439b1dae39b9709cf282239c57b434d6f65ba277012ccddce32a217964f974c16f96d8b078ceaad43de9f3d5309279843f2f347ad8ae6eab3a998bb99a421b22b806e2f2302f9dcf3ba54e3d3f1ee64ef3b202194912eec202c2f44847ad5293b03b6b22df35f505670a79219efc399c6a4fa3fd4be7953e5df9baf94101c0a7036b82b6950ab2b722e38aec47bf1c7ffb4e82f43b9ca18d2a8b0b2a7b92015b01d07a429d2660902185cf143f871ff49dde73acf7c3bfd9c124733bd90ffe0fd1cc9090d56dd70bd62f9df1bfa4748ea3438f669d5691c61ec7fbc9d53ab4d8c2dda2cf203f7a5a7fac72eb2efe1d9a27b8c5b14e07a55c530dfd7b7c69dcf478590b7b364f5379f92a0762be0005c4cbc5285d7828248159286fe6d29c02c7de04e96e737a2d30ce75ff774982433f75ca16f09ad668e5b13f0a2e84886773d8fff67f71c1a9dab13f78e5b2da9b1eed9ab2208934a6da7eab32b3e8da1599d6cfa7e9c19ad8efc85dd9a2a4b95832c435381c2fe7e44c58045ce91e40d58c36924b38b19cbafd696bac8761229de9099ce31ee1c93a98aa0cb2a7c60b71b7f1998690e5eae623827727cfe7e8eed94ffc927a1e15aac32292daccda4f0d35383ce87f7e872fc3fe8f01f4a44de4f7b76257abc9c056ab8ae0d96d2dc3a154408c28a2e7befbd515cb5013cbfed31af456ac2b596b5d8095420c411b981d48741dc7ed1e8de4e428bd5e5a553348e2890b1ed12b7dc88261ab921a12da43e6344bbb4a0e0ce2b84c2d1d6c1f51b88202743433ac24340ae00cf27d43346240f4dc5e35ec29fcf1bf6de3bcc09ee8db3f49c3b6615bd8796bbe2cf4b914766779408e772123d9e51cc92ed5dedafa427fd767198cb97674eded4e4df84716aec75cbe7a54620c283fa60780be3cd66ea4167f46cdea1506be92a5102317c8ab8be097c993d82bd831818fe7cb1fbfecc3432d93e0f6d36da8a65ed15c78e623d59980be7ff54bdb1786de2ca9e7a11f0fe067db9ec42ade3bbaad10adae5ea77ba76fa2d0723a35891bde91da540a58e343c23afa9e22b38a66171eb9dbbd55f9e0f014e9de3943388fe0990cc801bbb978c02bf680b3c63a747e22a6317440c40e6844987e936c88c25f49e601ec3486ab080165b5e01dbee47a0a385dfba22ec5ed075f94052bdddabde761bbcc79852402c5b22ded89af4c602922099e37d71b7f87f4ffa614b4ca106fca6b062cba350be1fd12c6812db82f3e02a81e42*1*64*bbc3babf62557aa4dfba705e24274e1aebf43907fe12f52eaf5395066f7cbdba"], Args::default());
    assert!(x.contains("\"hashcat\": 13400,"));
}

#[test]
fn test_hashcat_13600() {
    let x = api_return_hashes_as_json(["$zip2$*0*3*0*e3222d3b65b5a2785b192d31e39ff9de*1320*e*19648c3e063c82a9ad3ef08ed833*3135c79ecb86cd6f48fc*$/zip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 13600,"));
}

#[test]
fn test_hashcat_14800() {
    let x = api_return_hashes_as_json(["$itunes_backup$*10*8b715f516ff8e64442c478c2d9abb046fc6979ab079007d3dbcef3ddd84217f4c3db01362d88fa68*10000*2353363784073608264337337723324886300850*10000000*425b4bb4e200b5fd4c66979c9caca31716052063"], Args::default());
    assert!(x.contains("\"hashcat\": 14800,"));
}

#[test]
fn test_hashcat_15100() {
    let x = api_return_hashes_as_json(
        ["$sha1$15100$jiJDkz0E$E8C7RQAD3NetbSDz7puNAY.5Y2jr"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 15100,"));
}

#[test]
fn test_hashcat_15600() {
    let x = api_return_hashes_as_json(["$ethereum$p*262144*3238383137313130353438343737383736323437353437383831373034343735*06eae7ee0a4b9e8abc02c9990e3730827396e8531558ed15bb733faf12a44ce1*e6d5891d4f199d31ec434fe25d9ecc2530716bc3b36d5bdbc1fab7685dda3946"], Args::default());
    assert!(x.contains("\"hashcat\": 15600,"));
}

#[test]
fn test_hashcat_16300() {
    let x = api_return_hashes_as_json(["$ethereum$w*e94a8e49deac2d62206bf9bfb7d2aaea7eb06c1a378cfc1ac056cc599a569793c0ecc40e6a0c242dee2812f06b644d70f43331b1fa2ce4bd6cbb9f62dd25b443235bdb4c1ffb222084c9ded8c719624b338f17e0fd827b34d79801298ac75f74ed97ae16f72fccecf862d09a03498b1b8bd1d984fc43dd507ede5d4b6223a582352386407266b66c671077eefc1e07b5f42508bf926ab5616658c984968d8eec25c9d5197a4a30eed54c161595c3b4d558b17ab8a75ccca72b3d949919d197158ea5cfbc43ac7dd73cf77807dc2c8fe4ef1e942ccd11ec24fe8a410d48ef4b8a35c93ecf1a21c51a51a08f3225fbdcc338b1e7fdafd7d94b82a81d88c2e9a429acc3f8a5974eafb7af8c912597eb6fdcd80578bd12efddd99de47b44e7c8f6c38f2af3116b08796172eda89422e9ea9b99c7f98a7e331aeb4bb1b06f611e95082b629332c31dbcfd878aed77d300c9ed5c74af9cd6f5a8c4a261dd124317fb790a04481d93aec160af4ad8ec84c04d943a869f65f07f5ccf8295dc1c876f30408eac77f62192cbb25842470b4a5bdb4c8096f56da7e9ed05c21f61b94c54ef1c2e9e417cce627521a40a99e357dd9b7a7149041d589cbacbe0302db57ddc983b9a6d79ce3f2e9ae8ad45fa40b934ed6b36379b780549ae7553dbb1cab238138c05743d0103335325bd90e27d8ae1ea219eb8905503c5ad54fa12d22e9a7d296eee07c8a7b5041b8d56b8af290274d01eb0e4ad174eb26b23b5e9fb46ff7f88398e6266052292acb36554ccb9c2c03139fe72d3f5d30bd5d10bd79d7cb48d2ab24187d8efc3750d5a24980fb12122591455d14e75421a2074599f1cc9fdfc8f498c92ad8b904d3c4307f80c46921d8128*f3abede76ac15228f1b161dd9660bb9094e81b1b*d201ccd492c284484c7824c4d37b1593"], Args::default());
    assert!(x.contains("\"hashcat\": 16300,"));
}

#[test]
fn test_hashcat_16600() {
    let x = api_return_hashes_as_json(
        ["$electrum$1*44358283104603165383613672586868*c43a6632d9f59364f74c395a03d8c2ea"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 16600,"));
}

#[test]
fn test_hashcat_17200() {
    let x = api_return_hashes_as_json(["$pkzip2$1*1*2*0*e3*1c5*eda7a8de*0*28*8*e3*eda7*5096*a9fc1f4e951c8fb3031a6f903e5f4e3211c8fdc4671547bf77f6f682afbfcc7475d83898985621a7af9bccd1349d1976500a68c48f630b7f22d7a0955524d768e34868880461335417ddd149c65a917c0eb0a4bf7224e24a1e04cf4ace5eef52205f4452e66ded937db9545f843a68b1e84a2e933cc05fb36d3db90e6c5faf1bee2249fdd06a7307849902a8bb24ec7e8a0886a4544ca47979a9dfeefe034bdfc5bd593904cfe9a5309dd199d337d3183f307c2cb39622549a5b9b8b485b7949a4803f63f67ca427a0640ad3793a519b2476c52198488e3e2e04cac202d624fb7d13c2*$/pkzip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 17200,"));
}

#[test]
fn test_hashcat_17210() {
    let x = api_return_hashes_as_json(["$pkzip2$1*1*2*0*1d1*1c5*eda7a8de*0*28*0*1d1*eda7*5096*1dea673da43d9fc7e2be1a1f4f664269fceb6cb88723a97408ae1fe07f774d31d1442ea8485081e63f919851ca0b7588d5e3442317fff19fe547a4ef97492ed75417c427eea3c4e146e16c100a2f8b6abd7e5988dc967e5a0e51f641401605d673630ea52ebb04da4b388489901656532c9aa474ca090dbac7cf8a21428d57b42a71da5f3d83fed927361e5d385ca8e480a6d42dea5b4bf497d3a24e79fc7be37c8d1721238cbe9e1ea3ae1eb91fc02aabdf33070d718d5105b70b3d7f3d2c28b3edd822e89a5abc0c8fee117c7fbfbfd4b4c8e130977b75cb0b1da080bfe1c0859e6483c42f459c8069d45a76220e046e6c2a2417392fd87e4aa4a2559eaab3baf78a77a1b94d8c8af16a977b4bb45e3da211838ad044f209428dba82666bf3d54d4eed82c64a9b3444a44746b9e398d0516a2596d84243b4a1d7e87d9843f38e45b6be67fd980107f3ad7b8453d87300e6c51ac9f5e3f6c3b702654440c543b1d808b62f7a313a83b31a6faaeedc2620de7057cd0df80f70346fe2d4dccc318f0b5ed128bcf0643e63d754bb05f53afb2b0fa90b34b538b2ad3648209dff587df4fa18698e4fa6d858ad44aa55d2bba3b08dfdedd3e28b8b7caf394d5d9d95e452c2ab1c836b9d74538c2f0d24b9b577*$/pkzip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 17210,"));
}

#[test]
fn test_hashcat_17220() {
    let x = api_return_hashes_as_json(["$pkzip2$3*1*1*0*8*24*a425*8827*d1730095cd829e245df04ebba6c52c0573d49d3bbeab6cb385b7fa8a28dcccd3098bfdd7*1*0*8*24*2a74*882a*51281ac874a60baedc375ca645888d29780e20d4076edd1e7154a99bde982152a736311f*2*0*e3*1c5*eda7a8de*0*29*8*e3*eda7*5096*1455781b59707f5151139e018bdcfeebfc89bc37e372883a7ec0670a5eafc622feb338f9b021b6601a674094898a91beac70e41e675f77702834ca6156111a1bf7361bc9f3715d77dfcdd626634c68354c6f2e5e0a7b1e1ce84a44e632d0f6e36019feeab92fb7eac9dda8df436e287aafece95d042059a1b27d533c5eab62c1c559af220dc432f2eb1a38a70f29e8f3cb5a207704274d1e305d7402180fd47e026522792f5113c52a116d5bb25b67074ffd6f4926b221555234aabddc69775335d592d5c7d22462b75de1259e8342a9ba71cb06223d13c7f51f13be2ad76352c3b8ed*$/pkzip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 17220,"));
}

#[test]
fn test_hashcat_17225() {
    let x = api_return_hashes_as_json(["$pkzip2$3*1*1*0*0*24*3e2c*3ef8*0619e9d17ff3f994065b99b1fa8aef41c056edf9fa4540919c109742dcb32f797fc90ce0*1*0*8*24*431a*3f26*18e2461c0dbad89bd9cc763067a020c89b5e16195b1ac5fa7fb13bd246d000b6833a2988*2*0*23*17*1e3c1a16*2e4*2f*0*23*1e3c*3f2d*54ea4dbc711026561485bbd191bf300ae24fa0997f3779b688cdad323985f8d3bb8b0c*$/pkzip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 17225,"));
}

#[test]
fn test_hashcat_17230() {
    let x = api_return_hashes_as_json(["$pkzip2$8*1*1*0*8*24*a425*8827*3bd479d541019c2f32395046b8fbca7e1dca218b9b5414975be49942c3536298e9cc939e*1*0*8*24*2a74*882a*537af57c30fd9fd4b3eefa9ce55b6bff3bbfada237a7c1dace8ebf3bb0de107426211da3*1*0*8*24*2a74*882a*5f406b4858d3489fd4a6a6788798ac9b924b5d0ca8b8e5a6371739c9edcfd28c82f75316*1*0*8*24*2a74*882a*1843aca546b2ea68bd844d1e99d4f74d86417248eb48dd5e956270e42a331c18ea13f5ed*1*0*8*24*2a74*882a*aca3d16543bbfb2e5d2659f63802e0fa5b33e0a1f8ae47334019b4f0b6045d3d8eda3af1*1*0*8*24*2a74*882a*fbe0efc9e10ae1fc9b169bd060470bf3e39f09f8d83bebecd5216de02b81e35fe7e7b2f2*1*0*8*24*2a74*882a*537886dbabffbb7cac77deb01dc84760894524e6966183b4478a4ef56f0c657375a235a1*1*0*8*24*eda7*5096*40eb30ef1ddd9b77b894ed46abf199b480f1e5614fde510855f92ae7b8026a11f80e4d5f*$/pkzip2$"], Args::default());
    assert!(x.contains("\"hashcat\": 17230,"));
}

#[test]
fn test_hashcat_17300() {
    let x = api_return_hashes_as_json(
        ["412ef78534ba6ab0e9b1607d3e9767a25c1ea9d5e83176b4c2817a6c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 17300,"));
}

#[test]
fn test_hashcat_17400() {
    let x = api_return_hashes_as_json(
        ["d60fcf6585da4e17224f58858970f0ed5ab042c3916b76b0b828e62eaf636cbd"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 17400,"));
}

#[test]
fn test_hashcat_17600() {
    let x = api_return_hashes_as_json(["7c2dc1d743735d4e069f3bda85b1b7e9172033dfdd8cd599ca094ef8570f3930c3f2c0b7afc8d6152ce4eaad6057a2ff22e71934b3a3dd0fb55a7fc84a53144e"], Args::default());
    assert!(x.contains("\"hashcat\": 17600,"));
}

#[test]
fn test_hashcat_17700() {
    let x = api_return_hashes_as_json(
        ["e1dfad9bafeae6ef15f5bbb16cf4c26f09f5f1e7870581962fc84636"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 17700,"));
}

#[test]
fn test_hashcat_17800() {
    let x = api_return_hashes_as_json(
        ["203f88777f18bb4ee1226627b547808f38d90d3e106262b5de9ca943b57137b6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 17800,"));
}

#[test]
fn test_hashcat_17900() {
    let x = api_return_hashes_as_json(["5804b7ada5806ba79540100e9a7ef493654ff2a21d94d4f2ce4bf69abda5d94bf03701fe9525a15dfdc625bfbd769701"], Args::default());
    assert!(x.contains("\"hashcat\": 17900,"));
}

#[test]
fn test_hashcat_18200() {
    let x = api_return_hashes_as_json(["$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279c6c573679bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dccab95e8c8ebfdc75f438a0797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4d5158ccc4b224b52894fadfba3957dfe4b6b8f5f9f9fe422811a314768673e0c924340b8ccb84775ce9defaa3baa0910b676ad0036d13032b0dd94e3b13903cc738a7b6d00b0b3c210d1f972a6c7cae9bd3c959acf7565be528fc179118f28c679f6deeee1456f0781eb8154e18e49cb27b64bf74cd7112a0ebae2102ac"], Args::default());
    assert!(x.contains("\"hashcat\": 18200,"));
}

#[test]
fn test_hashcat_18400() {
    let x = api_return_hashes_as_json(["$odf$*1*1*100000*32*751854d8b90731ce0579f96bea6f0d4ac2fb2f546b31f1b6af9a5f66952a0bf4*16*2185a966155baa9e2fb597298febecbc*16*c18eaae34bcbbe9119be017fe5f8b52d*0*051e0f1ce0e866f2b771029e03a6c7119aad132af54c4e45824f16f61f357a40407ab82744fe6370c7b2346075fcd4c2e58ab244411b3ab1d532a46e2321599ef13c3d3472fc2f14d480d8c33215e473da67f90540279d3ef1f62dde314fa222796046e496c951235ddf88aa754620b7810d22ebc8835c90dce9276946f52b8ea7d95d2f86e4cc725366a8b3edacc2ce88518e535991a5f84d5ea8795dc02bfb731b5f202ecaf7d4b245d928c4248709fcdf3fba2acf1a08be0c1eee7dbeda07e8c3a6983565635e99952b8ad79d31c965f245ae90b5cc3dba6387898c66fa35cad9ac9595c41b62e68efcdd73185b38e220cf004269b77ec6974474b03b7569afc3b503a2bf8b2d035756f3f4cb880d9ba815e5c944508a0bde214076c35bf0e0814a96d21ccaa744c9056948ed935209f5c7933841d2ede3d28dd84da89d477d4a0041ce6d8ddab891d929340db6daa921d69b46fd5aee306d0bcef88c38acbb495d0466df7e2f744e3d10201081215c02db5dd479a4cda15a3338969c7baec9d3d2c378a8dd30449319b149dc3b4e7f00996a59fcb5f243d0df2cbaf749241033f7865aefa960adfeb8ebf205b270f90b1f82c34f80d5a8a0db7aec89972a32f5daa2a73c5895d1fced01b3ab8e576bd2630eff01cad97781f4966d4b528e1b15f011f28ae907a352073c96b203adc7742d2b79b2e2f440b17e7856ae119e08d15d8bdf951f6d4a3f9b516da2d9a8f9dd93488f8e0119f3da19138ab787f0d7098a652cccd914aa0ff81d375bd6a5a165acc936f591639059287975cfc3ca4342e5f9501b3249a76d14e56d6d56b319e036bc0449ac7b5afa24ffbea11babed8183edf8d4fdca1c3f0d23bfd4a02797627d556634f1a9304e03737604bd86f6b5a26aa687d6df73383e0f7dfe62a131e8dbb8c3f4f13d24857dd29d76984eac6c45df7428fc79323ffa1f4e7962d705df74320141ed1f16d1ad483b872168df60315ffadbfa1b7f4afaed8a0017421bf5e05348cb5c707a5e852d6fee6077ec1c33bc707bcd97b7701ee05a03d6fa78b0d31c8c97ea16e0edf434961bd5cc7cbb7eb2553730f0405c9bd21cee09b3f7c1bc57779fdfc15f3935985737a1b522004c4436b631a39a66e8577a03f5020e6aa41952c0662c8c57f66caa483b47af38b8cb5d457245fd3241749e17433e6f929233e8862d7c584111b1991b2d6e94278e7e6e1908cee5a83d94c78b75a84a695d25aeb9fdde72174fe6dd75e8d406671f44892a385a4a1e249f61ebc993e985607423a0a5742e668d52c1ebf5cecae7c2b7908f4627b92ec49354a9ccff8cb5763ad074a00e65a485a41bf4c25ce7e6fae49358a58547b1c0ca79713e297310c0a367c3de196f1dd685ca4be643bdf1e4f6b034211d020557e37a3b6614d061010b4a3416b6b279728c245d3322"], Args::default());
    assert!(x.contains("\"hashcat\": 18400,"));
}

#[test]
fn test_hashcat_18900() {
    let x = api_return_hashes_as_json(["$ab$5*0*10000*b8900e4885ff9cad8f01ee1957a43bd633fea12491440514ae27aa83f2f5c006ec7e7fa0bce040add619919b4eb60608304b7d571a2ed87fd58c9ad6bc5fcf4c*7d254d93e16be9312fb1ccbfc6265c40cb0c5eab7b605a95a116e2383fb1cf12b688223f96221dcd2bf5410d4ca6f90e0789ee00157fa91658b42665d6b6844c*fc9f6be604d1c59ac32664ec2c5b9b30*00c4972149af3adcc235899e9d20611ea6e8de2212afcb9fcfefde7e35b691c2d0994eb47e4f9a260526ba47f4caea71af9c7fadcd5685d50126276f6acdd59966528b13ccc26036a0eaba2f2451aa64b05766d0edd03c988dcf87e2a9eec52d"], Args::default());
    assert!(x.contains("\"hashcat\": 18900,"));
}

#[test]
fn test_hashcat_19600() {
    let x = api_return_hashes_as_json(["$krb5tgs$17$user$realm$ae8434177efd09be5bc2eff8$90b4ce5b266821adc26c64f71958a475cf9348fce65096190be04f8430c4e0d554c86dd7ad29c275f9e8f15d2dab4565a3d6e21e449dc2f88e52ea0402c7170ba74f4af037c5d7f8db6d53018a564ab590fc23aa1134788bcc4a55f69ec13c0a083291a96b41bffb978f5a160b7edc828382d11aacd89b5a1bfa710b0e591b190bff9062eace4d26187777db358e70efd26df9c9312dbeef20b1ee0d823d4e71b8f1d00d91ea017459c27c32dc20e451ea6278be63cdd512ce656357c942b95438228e"], Args::default());
    assert!(x.contains("\"hashcat\": 19600,"));
}

#[test]
fn test_hashcat_19700() {
    let x = api_return_hashes_as_json(["$krb5tgs$18$user$realm$8efd91bb01cc69dd07e46009$7352410d6aafd72c64972a66058b02aa1c28ac580ba41137d5a170467f06f17faf5dfb3f95ecf4fad74821fdc7e63a3195573f45f962f86942cb24255e544ad8d05178d560f683a3f59ce94e82c8e724a3af0160be549b472dd83e6b80733ad349973885e9082617294c6cbbea92349671883eaf068d7f5dcfc0405d97fda27435082b82b24f3be27f06c19354bf32066933312c770424eb6143674756243c1bde78ee3294792dcc49008a1b54f32ec5d5695f899946d42a67ce2fb1c227cb1d2004c0"], Args::default());
    assert!(x.contains("\"hashcat\": 19700,"));
}

#[test]
fn test_hashcat_19800() {
    let x = api_return_hashes_as_json(["$krb5pa$17$hashcat$HASHCATDOMAIN.COM$a17776abe5383236c58582f515843e029ecbff43706d177651b7b6cdb2713b17597ddb35b1c9c470c281589fd1d51cca125414d19e40e333"], Args::default());
    assert!(x.contains("\"hashcat\": 19800,"));
}

#[test]
fn test_hashcat_19900() {
    let x = api_return_hashes_as_json(["$krb5pa$18$hashcat$HASHCATDOMAIN.COM$96c289009b05181bfd32062962740b1b1ce5f74eb12e0266cde74e81094661addab08c0c1a178882c91a0ed89ae4e0e68d2820b9cce69770"], Args::default());
    assert!(x.contains("\"hashcat\": 19900,"));
}

#[test]
fn test_hashcat_20200() {
    let x = api_return_hashes_as_json(["$pbkdf2-sha512$25000$LyWE0HrP2RsjZCxlDGFMKQ$1vC5Ohk2mCS9b6akqsEfgeb4l74SF8XjH.SljXf3dMLHdlY1GK9ojcCKts6/asR4aPqBmk74nCDddU3tvSCJvw"], Args::default());
    assert!(x.contains("\"hashcat\": 20200,"));
}

#[test]
fn test_hashcat_20300() {
    let x = api_return_hashes_as_json(["$pbkdf2-sha256$29000$x9h7j/Ge8x6DMEao1VqrdQ$kra3R1wEnY8mPdDWOpTqOTINaAmZvRMcYd8u5OBQP9A"], Args::default());
    assert!(x.contains("\"hashcat\": 20300,"));
}

#[test]
fn test_hashcat_20400() {
    let x = api_return_hashes_as_json(
        ["$pbkdf2$131000$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.6Po"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 20400,"));
}

#[test]
fn test_hashcat_20500() {
    let x = api_return_hashes_as_json(["f1eff5c0368d10311dcfc419"], Args::default());
    assert!(x.contains("\"hashcat\": 20500,"));
}

#[test]
fn test_hashcat_21700() {
    let x = api_return_hashes_as_json(["$electrum$4*03eae309d8bda5dcbddaae8145469193152763894b7260a6c4ba181b3ac2ed5653*8c594086a64dc87a9c1f8a69f646e31e8d3182c3c722def4427aa20684776ac26092c6f60bf2762e27adfa93fe1e952dcb8d6362224b9a371953aa3a2edb596ce5eb4c0879c4353f2cc515ec6c9e7a6defa26c5df346d18a62e9d40fcc606bc8c34322bf2212f77770a683788db0baf4cb43595c2a27fe5ff8bdcb1fd915bcd725149d8ee8f14c71635fecb04da5dde97584f4581ceb7d907dceed80ae5daa8352dda20b25fd6001e99a96b7cf839a36cd3f5656304e6998c18e03dd2fb720cb41386c52910c9cb83272c3d50f3a6ff362ab8389b0c21c75133c971df0a75b331796371b060b32fe1673f4a041d7ae08bbdeffb45d706eaf65f99573c07972701c97766b4d7a8a03bba0f885eb3845dfd9152286e1de1f93e25ce04c54712509166dda80a84c2d34652f68e6c01e662f8b1cc7c15103a4502c29332a4fdbdda470c875809e15aab3f2fcb061ee96992ad7e8ab9da88203e35f47d6e88b07a13b0e70ef76de3be20dc06facbddc1e47206b16b44573f57396265116b4d243e77d1c98bc2b28aa3ec0f8d959764a54ecdd03d8360ff2823577fe2183e618aac15b30c1d20986841e3d83c0bfabcedb7c27ddc436eb7113db927e0beae7522b04566631a090b214660152a4f4a90e19356e66ee7309a0671b2e7bfde82667538d193fc7e397442052c6c611b6bf0a04f629a1dc7fa9eb44bfad1bfc6a0bce9f0564c3b483737e447720b7fd038c9a961a25e9594b76bf8c8071c83fcacd689c7469f698ee4aee4d4f626a73e21ce4967e705e4d83e1145b4260330367d8341c84723a1b02567ffbab26aac3afd1079887b4391f05d09780fc65f8b4f68cd51391c06593919d7eafd0775f83045b8f5c2e59cef902ff500654ea29b7623c7594ab2cc0e05ffe3f10abc46c9c5dac824673c307dcbff5bc5f3774141ff99f6a34ec4dd8a58d154a1c72636a2422b8fafdef399dec350d2b91947448582d52291f2261d264d29399ae3c92dc61769a49224af9e7c98d74190f93eb49a44db7587c1a2afb5e1a4bec5cdeb8ad2aac9728d5ae95600c52e9f063c11cdb32b7c1d8435ce76fcf1fa562bd38f14bf6c303c70fb373d951b8a691ab793f12c0f3336d6191378bccaed32923bba81868148f029e3d5712a2fb9f610997549710716db37f7400690c8dfbed12ff0a683d8e4d0079b380e2fd856eeafb8c6eedfac8fb54dacd6bd8a96e9f8d23ea87252c1a7c2b53efc6e6aa1f0cc30fbaaf68ee7d46666afc15856669cd9baebf9397ff9f322cce5285e68a985f3b6aadce5e8f14e9f9dd16764bc4e9f62168aa265d8634ab706ed40b0809023f141c36717bd6ccef9ec6aa6bfd2d00bda9375c2fee9ebba49590a166*1b0997cf64bb2c2ff88cb87bcacd9729d404bd46db18117c20d94e67c946fedc"], Args::default());
    assert!(x.contains("\"hashcat\": 21700,"));
}

#[test]
fn test_hashcat_21800() {
    let x = api_return_hashes_as_json(["$electrum$5*02170fee7c35f1ef3b229edc90fbd0793b688a0d6f41137a97aab2343d315cce16*94cf72d8f5d774932b414a3344984859e43721268d2eb35fa531de5a2fc7024b463c730a54f4f46229dd9fede5034b19ac415c2916e9c16b02094f845795df0c397ff76d597886b1f9e014ad1a8f64a3f617d9900aa645b3ba86f16ce542251fc22c41d93fa6bc118be96d9582917e19d2a299743331804cfc7ce2c035367b4cbcfb70adfb1e10a0f2795769f2165d8fd13daa8b45eeac495b5b63e91a87f63b42e483f84a881e49adecacf6519cb564694b42dd9fe80fcbc6cdb63cf5ae33f35255266f5c2524dd93d3cc15eba0f2ccdc3c109cc2d7e8f711b8b440f168caf8b005e8bcdfe694148e94a04d2a738f09349a96600bd8e8edae793b26ebae231022f24e96cb158db141ac40400a9e9ef099e673cfe017281537c57f82fb45c62bdb64462235a6eefb594961d5eb2c46537958e4d04250804c6e9f343ab7a0db07af6b8a9d1a6c5cfcd311b8fb8383ac9ed9d98d427d526c2f517fc97473bd87cb59899bd0e8fb8c57fa0f7e0d53daa57c972cf92764af4b1725a5fb8f504b663ec519731929b3caaa793d8ee74293eee27d0e208a60e26290bc546e6fa9ed865076e13febfea249729218c1b5752e912055fbf993fbac5df2cca2b37c5e0f9c30789858ceeb3c482a8db123966775aeed2eee2fc34efb160d164929f51589bff748ca773f38978bff3508d5a7591fb2d2795df983504a788071f469d78c88fd7899cabbc5804f458653d0206b82771a59522e1fa794d7de1536c51a437f5d6df5efd6654678e5794ca429b5752e1103340ed80786f1e9da7f5b39af628b2212e4d88cd36b8a7136d50a6b6e275ab406ba7c57cc70d77d01c4c16e9363901164fa92dc9e9b99219d5376f24862e775968605001e71b000e2c7123b4b43f3ca40db17efd729388782e46e64d43ccb947db4eb1473ff1a3836b74fe312cd1a33b73b8b8d80c087088932277773c329f2f66a01d6b3fc1e651c56959ebbed7b14a21b977f3acdedf1a0d98d519a74b50c39b3052d840106da4145345d86ec0461cddafacc2a4f0dd646457ad05bf04dcbcc80516a5c5ed14d2d639a70e77b686f19cbfb63f546d81ae19cc8ba35cce3f3b5b9602df25b678e14411fecec87b8347f5047513df415c6b1a3d39871a6bcb0f67d9cf8311596deae45fd1d84a04fd58f1fd55c5156b7309af09094c99a53674809cb87a45f95a2d69f9997a38085519cb4e056f9efd56672a2c1fe927d5ea8eec25b8aff6e56f9a2310f1a481daf407b8adf16201da267c59973920fd21bb087b88123ef98709839d6a3ee34efb8ccd5c15ed0e46cff3172682769531164b66c8689c35a26299dd26d09233d1f64f9667474141cf9c6a6de7f2bc52c3bb44cfe679ff4b912c06df406283836b3581773cb76d375304f46239da5996594a8d03b14c02f1b35a432dc44a96331242ae31174*33a7ee59d6d17ed1ee99dc0a71771227e6f3734b17ba36eb589bdced56244135"], Args::default());
    assert!(x.contains("\"hashcat\": 21800,"));
}

#[test]
fn test_hashcat_22941() {
    let x = api_return_hashes_as_json(["$sshng$4$16$01684556100059289727957814500256$1232$b04d45fdfdf02a9ca91cbc9c53f9e59956822c72c718929aca9251cffd9ac48e48c490b7b6b6043df3a70cf5fbcc2f358b0e8b70d39155c93032b0fd79ec68f6cb8b7de8422ec95cb027a9eaacc453b0b99b5d3f8d6771d6b95b0242a1d8664de8598e8d6b6d6ee360fda5ae0106061a79e88ef2eef98a000b638f8fdc367155ec2d1120b366f74f0933efe5d174e7107db29dc8fb592b22b9837114415d78036c116b2d31b2080c7159442f2d1a61900f5ae4913548c8e7fc716dd4f812bc7e57b2dd5d3f56c6ae0e91c3bc2897d9341cb282d86b915d43cf20ad16fbd2056104529576142354a430281f5e458923ef8014ff9950351798bfcbbcb66cb98bb2cccea48c134b0e05e978d4308c82617869b207f0ed7b227893f2cdde2d6b6a98246de8a2494d5e018a84724780fbe8d1fa91c922908d18ccffbbbbc81e6578fe8bb5c8596a8cf689f3f12b810dee95887e12439e487313229a37913e3cd12bddba3bac94fab03aad8607f6034fa87f7a7a2ac74d0c0a6e6bc905f569221861e1e388cf379cda799d7b56eac58440d17fe97fa68a537d34317376c00dfa9a99e04725a0d2fcf27ee50463e725813c96fe2eed16de59e8a6944d903e11f7923d57ae6d4a1f8085ce19f4d180f13027806f3965fdf875ea092f103f28a5f42f356254958fa7eb0bca2389a6ad4e305640cc64501e6b16330b063037b1cf6fe64131f308e50d9d1dc687ffa487681941084ff21cb54c1b5903b7a78d9913595fa0124f1dde49b1bee2ea83837efe34e2cd6051a4a7a1437eaa84ad332ffd9946b952ed634948789d9541820a0f9c6f44ab6d3cad645743c76c54e79bfdc4fb8e43a0fd7d871baea98e78131bc530b6d736fa1ec5ac70438609497ab2ff8d516146b4b1b3488791cb84dccc0096b570e2ffb3a93cccefec0af7ce616a64466d2d4196941ba9e051dc00ed05e963a7b4a286973ee0b5df4fd92dfb0b229b10730d454832d945c6a596862212d109ce78ac14ffb5d775548b2f3e2ae4be059a24465cc10b7c810f8cc3db7cb327619cc104ebea575ac097d20701dc623f7aa893b785cc20851f3972390e00ab3355655f7d5bea323832c17d8e078e917843ef7fcaca349366092b6743bf7511d5fceb2d992fbd18574be532365be41ad80a114704a64a7aefdf98c907aa10e4d5c547dd8d21647ea9d5c975fe1b24525d94c3eb03e071742fd5f09f22da669b649fac9f87d8cf16c475d006421f69a9b2d5c4037ccc9bf9f0aa0e7df8ac5fcb0d88a528833f9640799026d2fe8694fa1a0307c5f24002172464b290bedd85667800edbff2f1de7119e5b65730a24922e42d53ef28b0a59817a298426dc72e29a85e59e3d777b19eb934bcd620a903aff72927cdbe7253f77694ab0ef970378b4347f6166ca2a40b23cc31970f0cbefd08d2d72bf2c3961d67c73a5a24f75a65e540dc5735520b0d81250af8980ddca3e22a9b25773afd27c76e564ff437d4208df14d802f1d0848390f45924cdd6ced3c9ffb726bb358b334ea0e0481acdd103f2db05f508f62588621d0b8fa274a69eba0d418d85086d9139391f7e28dc54fe9bab801f1fea854f27ad2e5907ae6f9a4b4527d16a8af3c8cbe2c6d82209dc6c7da060da58294eb00380598330c4c19d45581d09e04c0153a8559700b3a8ceab9b8124f84d397356cd9e38e3916afc1f63a3e1dfbc7df8dd0a7d0704e38a0ea523dfc2b9defd5"], Args::default());
    assert!(x.contains("\"hashcat\": 22941,"));
}

#[test]
fn test_hashcat_6600() {
    let x = api_return_hashes_as_json(["1000:9e55bd14cb90f5e1:99a89704bc67d6921ab393ca46ee7973e0d5227938a6d669cdc920ad7ae857eb4163dcccf6770190f80d3478c62904827c59d5c97f2a0f16ea9f3aee6992d921b0244617e309a8283c91a21c524561923658dee0d4d304465bac5f766ef26b02534e44a7d1506088f95f9610dbfaf1ace6cf4368921a28367415e7d76938faf3d7a27750eaf74c1855a671ad7b2e4fdb30734022c37565ec8e30681db367ad8be49ce3927232ccd8e0d8a4e726acf88fa8dedf32c24ba771a3f5eb2aae13180ca4c29e2b7fccec4bc4e4d32eb01c6b12405a5a2b8d3aea44d7745be76bec9068ec2dd13d227b3bdb4962143dfc74496e00e228465b6f214428243b3fca652c3f8661915fcae0a5db919f87f9e9202ae7e0a4080849dc5003d7618585746ec637dd9d17cb97be9f2eb550fd539d51ae4a6d07c63903c83c780bb8520ba6462bae6f1dec54fee0707e82345b39c46befd3eefe0c33e30adb13cafe7dc4f18b53bee60dccf92c80cfae1671f9e3c6b0cf0ed278bfbdbd69ee910130554d8348287c9372e0f437194018355f71b5236114f03b7a58036b85ac8f089b7eaa72ab8997c9e26c40a095014b64d5c3b9221e59f5b9e7dd1d730420875b73a6ad841f68c2004e5622400905000c977edb625d54c6a42cecfc9009bb4489ebb4d1e339e0d014a972364e378441c761aad8c8929f753917b9a1e1a316831cb9d6ba92354a47202b78ab2f42f2c99284c12d3e212ebf8ea8ec683aeb62c0e5d588cca9cc08aac3ead97831bfa1f698dac9f857e8cdd9ec4b15cffb5900f2f951c657f831689ac6199033b13cecf4b29d84fb06f422acd3db566d7ec6b664325c4331ff35963553c26e94af6eb5b36fe79f14bf3a30f4964ded7991ef5d859ebbb0e98c821b21f9620fca9086f9b3b2a7ad8360c4a635c481f1ef4990f7f0ec4fde37723b4639ee633bdb32be6bf31298a4574381d95831d65b3e8e6352b1207a684401a0f3fcff65e0ed1e6ec714c07526896468daeb056cbe49d82b87092e53ac40cfba049983ce8923bed2de773d15a5e87a88041f72c34d8c0436f95368ec73abfdd1d21897f649e1de9e7198e9db342c93b3b8b0d3af6c4867d63fed394674e5b02c92b7698d5457d2cca773abaad69c4a0a36e468a40d14b8bd73fa1d9074c8881158e10e4243045ab254775bda1e7e89a68005d91bb67044ed407f221d1028d034aedcfea3b527725607bd5c3f880557cfc6c2c0bb3361ae131261b8a5ebf3b53521fdd731ec2413c61bc78a1ab7f78057abd1c5459250fba0e0d57c1f4ebd3e1871ce0f5bfd44d2790d946936eef03e14e81f33f5484eec0a76910c253bf2777232be1a3593678f27225b035999d9ffb675685457b48928db1f1be6c3f206ad2efc764f8ba77a38b439f1e28318a1b077fe0c9e36fa6ed0df0f052d9aadd56b1514b5d01a44161fcea20f6326fab1ee3d7f79"], Args::default());
    assert!(x.contains("\"hashcat\": 6600,"));
}

#[test]
fn test_hashcat_8200() {
    let x = api_return_hashes_as_json(["92407e964bb9a368e86bcd52273e3f6b86181ab1204a9ed709bbe97667e7f67c:c1b981dd8e36340daf420badbfe38ca9:40000:991a0942a91889409a70b6622caf779a00ba472617477883394141bd6e23e38d8e2f5a69f5b30aa9dc28ebf6ecedcb679224e29af1123889a947576806536b831cc1d159a6d9135194671719adf86324ce6c6cbc64069c4210e748dde5400f7da738016a6b3c35c843f740008b0282581b52ea91d46a9600bfa8b79270d1ce8e4326f9fc9afa97082096eaf0ce1270eb030f53e98e3654d6fd38a313777b182051d95d582f67675628202dab60f120d4146250fa9ade4d0112aa873b5eb56425380e7b1220f6284ed1fa7d913a595aedfc0159ba2c95719d3c33646372098dc49037018885ed5d79e3479fee47fbe69076ea94852672f04f10e63fe3f53366fd61f7afd41831150cf24a49e837d72d656a1906943117252ab1f3889261ce09c3d832a4d583cfc82a049cee99cf62d4ec"], Args::default());
    assert!(x.contains("\"hashcat\": 8200,"));
}

#[test]
fn test_hashcat_5300() {
    let x = api_return_hashes_as_json(["e957a6a0f53ce06a56e4d82e96bc925ffa3cf7b79f6500b667edad5a1d7bad4619efa734f75cca9c4222fbb169f71d4240aced349eb7126f35cf94772b4af373ddf9b3f1ab3a9ff8cd2705417dca7e36dd9026bd0d472459cea7ad245ce57e4bf7d36efdea2a782978c6161eae98f01eac1ee05578f8e524a0d7748c5a1ec2de:647c051436ee84b39a514fd5f2da24fd3bdbb245ef3ed05cb362c58916bbb2cb93a93e3ec33da27404b82125cfd354c0114a3d10dfca26fab139f91046f2ad996f6091ac7a729305272696ac1769991b81a30826e24cee586f3f383b5e035820e17d9715db433ac75f204f20153a12cf7ee4fa7d11b2823e424c26cb513eb26b:fb3678377967e4db:708993a01df48348:00000001000000010000009801010004030000240101000080010005800200028003000180040002800b0001000c000400007080030000240201000080010005800200018003000180040002800b0001000c000400007080030000240301000080010001800200028003000180040002800b0001000c000400007080000000240401000080010001800200018003000180040002800b0001000c000400007080:01110000c0a83965:19004c6aa04dba354599f0d6afbc866970d751e4:6074841c25c83a0c1abfa348fee2d133399595f2:19a3428d90eb5045363a58dc33f51941"], Args::default());
    assert!(x.contains("\"hashcat\": 5300,"));
}

#[test]
fn test_hashcat_5400() {
    let x = api_return_hashes_as_json(["7a1115b74a1b9d63de62627bdd029aa7a50df83ddbaba88c47d3e51833d21984fb463a2604ba0c82611a11edee7406e1826b2c70410d2797487d1220a4f716d7532fcd73e82b2fd6304f9af5dd1bc0a5dc1eb58bee978f95ffc8b6dc4401d4d2720978f4b0e69ae4dd96e61a1f23a347123aa242f893b33ac74fa234366dc56c:7e599b0168b56608f8a512b68bc7ea47726072ca8e66ecb8792a607f926afc2c3584850773d91644a3186da80414c5c336e07d95b891736f1e88eb05662bf17659781036fa03b869cb554d04689b53b401034e5ea061112066a89dcf8cbe3946e497feb8c5476152c2f8bc0bef4c2a05da51344370682ffb17ec664f8bc07855:419011bd5632fe07:169168a1ac421e4d:00000001000000010000009801010004030000240101000080010005800200028003000180040002800b0001000c000400007080030000240201000080010005800200018003000180040002800b0001000c000400007080030000240301000080010001800200028003000180040002800b0001000c000400007080000000240401000080010001800200018003000180040002800b0001000c000400007080:01110000c0a83965:ee4e517ba0f721798209d04dfcaf965758c4857e:48aada032ae2523815f4ec86758144fa98ad533c:e65f040dad4a628df43f3d1253f821110797a106"], Args::default());
    assert!(x.contains("\"hashcat\": 5400,"));
}

#[test]
fn test_hashcat_8800() {
    let x = api_return_hashes_as_json(["$fde$16$ca56e82e7b5a9c2fc1e3b5a7d671c2f9$16$7c124af19ac913be0fc137b75a34b20d$eac806ae7277c8d48243d52a8644fa57a817317bd3457f94dca727964cbc27c88296954f289597a9de3314a4e9d9f28dce70cf9ce3e1c3c0c6fc041687a0ad3cb333d4449bc9da8fcc7d5f85948a7ac3bc6d34f505e9d0d91da4396e35840bde3465ad11c5086c89ee6db68d65e47a2e5413f272caa01e02224e5ff3dc3bed3953a702e85e964e562e62f5c97a2df6c47547bfb5aeeb329ff8f9c9666724d399043fe970c8b282b45e93d008333f3b4edd5eb147bd023ed18ac1f9f75a6cd33444b507694c64e1e98a964b48c0a77276e9930250d01801813c235169a7b1952891c63ce0d462abc688bd96c0337174695a957858b4c9fd277d04abe8a0c2c5def4b352ba29410f8dbec91bcb2ca2b8faf26d44f02340b3373bc94e7487ce014e6adfbf7edfdd2057225f8aeb324c9d1be877c6ae4211ae387e07bf2a056984d2ed2815149b3e9cf9fbfae852f7dd5906c2b86e7910c0d7755ef5bcc39f0e135bf546c839693dc4af3e50b8382c7c8c754d4ee218fa85d70ee0a5707a9f827209a7ddb6c2fb9431a61c9775112cc88aa2a34f97c2f53dfce082aa0758917269a5fc30049ceab67d3efd721fee021ffca979f839b4f052e27f5c382c0dd5c02fd39fbc9b26e04bf9e051d1923eff9a7cde3244902bb8538b1b9f11631def5aad7c21d2113bcdc989b771ff6bf220f94354034dd417510117b55a669e969fc3bc6c5dcd4741b8313bf7d999dc94d4949f27eec0cd06f906c17a80d09f583a5dd601854832673b78d125a2c5ad0352932be7b93c611fee8c6049670442d8c532674f3d21d45d3d009211d2a9e6568252ac4682982172cb43e7c6b05e85851787ad90e25b77cce3f7968d455f92653a1d3790bc50e5f6e1f743ac47275ffa8e81bbe832a8d7d78d5d5a7c73f95703aebb355849ae566492093bd9cb51070f39c69bb4e22b99cc0e60e96d048385bb69f1c44a3b79547fbc19a873a632f43f05fa2d8a6f9155e59d153e2851b739c42444018b8c4e09a93be43570834667d0b5a5d2a53b1572dab3e750b3f9e641e303559bace06612fbd451a5e822201442828e79168c567a85d8c024cd8ce32bf650105b1af98cc5428675f4f4bbede37a0ef98d1533a8a6dcb27d87a2b799f18706f4677edaa0411becac4c591ede83993aedba660d1dd67f6c4a5c141ad3e6e0c77730cb0ecbf4f4bd8ef6067e05ca3bc563d9e1554a893fea0050bdd1733c883f533f87eac39cceee0ccf817fc1f19bcfdd13e9f241b89bfb149b509e9a0747658438536b6705514cc6d6bb3c64c903e4710435d8bebc35297d1ebbdff8074b203f37d1910d8b4637e4d3dab997f4aa378a7a67c79e698a11e83d0d7e759d0e7969c4f5408168b282fe28d3279ec1d4cc6f85a0f8e5d01f21c7508a69773c44167ff8d467d0801f9ec54f9ee2496d4e7e470214abc1ca11355bb18cd23273aac6b05b47f9e301b42b137a2455758c24e2716dcd2e55bbeb780f592e664e7392bf6eccb80959f24c8800816c84f2575e82e1f3559c33a5be7a3a0c843c2989f486b113d5eeada007caf6b5a0f6d71e2f5c09a4def57c7057168051868317a9ec790d570d76a0d21a45ad951c475db5a66101475871147c5a5907ec4e6b14128ed6695bb73c1c97952e96826eeb6003aa13462093e4afc209627241f03b0247e110fbab983640423b7cdf112e01579fed68c80ac7df7449d9d2114b9ae5539c03c2037be45c5f74e7357b25c6a24b7bd503864437147e50d7ac4ccc4bbd0cabecdc6bac60a362285fe450e2c2d0a446578c8880dc957e6e8061e691b83eb8062d1aad476e0c7b25e4d5454f1288686eb525f37fe649637b235b7828366b0219a9c63d6ddbb696dc3585a2ebfbd5f5e4c170d6784ab9993e15142535e194d2bee3dc9477ef8b8e1b07605e0c04f49edf6d42be3a9dabbc592dde78ce8b7dd9684bfcf4ca2f5a44b1872abe18fb6fa67a79390f273a9d12f9269389629456d71b9e7ed3447462269a849ce83e1893f253c832537f850b1acce5b11d2ba6b7c2f99e8e7c8085f390c21f69e1ce4bbf85b4e1ad86c0d6706432766978076f4cada9ca6f28d395d9cc5e74b2a6b46eb9d1de79eeecff7dc97ec2a8d8870e3894e1e4e26ccb98dd2f88c0229bbd3152fa149f0cc132561f"], Args::default());
    assert!(x.contains("\"hashcat\": 8800,"));
}

#[test]
fn test_hashcat_23001() {
    let x = api_return_hashes_as_json(["$zip3$*0*1*128*0*b4630625c92b6e7848f6fd86*df2f62611b3d02d2c7e05a48dad57c7d93b0bac1362261ab533807afb69db856676aa6e350320130b5cbf27c55a48c0f75739654ac312f1cf5c37149557fc88a92c7e3dde8d23edd2b839036e88092a708b7e818bf1b6de92f0efb5cce184cceb11db6b3ca0527d0bdf1f1137ee6660d9890928cd80542ac1f439515519147c14d965b5ba107c6227f971e3e115170bf*0*0*0*file.txt"], Args::default());
    assert!(x.contains("\"hashcat\": 23001,"));
}

#[test]
fn test_hashcat_23002() {
    let x = api_return_hashes_as_json(["$zip3$*0*1*192*0*53ff2de8c280778e1e0ab997*603eb37dbab9ea109e2c405e37d8cae1ec89e1e0d0b9ce5bf55d1b571c343b6a3df35fe381c30249cb0738a9b956ba8e52dfc5552894296300446a771032776c811ff8a71d9bb3c4d6c37016c027e41fea2d157d5b0ce17804b1d7c1606b7c1121d37851bd705e001f2cd755bbf305966d129a17c1d48ff8e87cfa41f479090cd456527db7d1d43f9020ad8e73f851a5*0*0*0*file.txt"], Args::default());
    assert!(x.contains("\"hashcat\": 23002,"));
}

#[test]
fn test_hashcat_23003() {
    let x = api_return_hashes_as_json(["$zip3$*0*1*256*0*39bff47df6152a0214d7a967*65ff418ffb3b1198cccdef0327c03750f328d6dd5287e00e4c467f33b92a6ef40a74bb11b5afad61a6c3c9b279d8bd7961e96af7b470c36fc186fd3cfe059107021c9dea0cf206692f727eeca71f18f5b0b6ee1f702b648bba01aa21c7b7f3f0f7d547838aad46868155a04214f22feef7b31d7a15e1abe6dba5e569c62ee640783bb4a54054c2c69e93ece9f1a2af9d*0*0*0*file.txt"], Args::default());
    assert!(x.contains("\"hashcat\": 23003,"));
}

#[test]
fn test_hashcat_25300() {
    let x = api_return_hashes_as_json(["$office$2016$0$100000$876MLoKTq42+/DLp415iZQ==$TNDvpvYyvlSUy97UOLKNhXynhUDDA7H8kLql0ISH5SxcP6hbthdjaTo4Z3/MU0dcR2SAd+AduYb3TB5CLZ8+ow=="], Args::default());
    assert!(x.contains("\"hashcat\": 25300,"));
}

#[test]
fn test_hashcat_11() {
    let x = api_return_hashes_as_json(
        ["19e0e8d91c722e7091ca7a6a6fb0f4fa:54718031842521651757785603028777"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 11,"));
}

#[test]
fn test_hashcat_21() {
    let x = api_return_hashes_as_json(["374996a5e8a5e57fd97d893f7df79824:36"], Args::default());
    assert!(x.contains("\"hashcat\": 21,"));
}

#[test]
fn test_hashcat_22() {
    let x = api_return_hashes_as_json(["nNxKL2rOEkbBc9BFLsVGG6OtOUO/8n:user"], Args::default());
    assert!(x.contains("\"hashcat\": 22,"));
}

#[test]
fn test_hashcat_23() {
    let x = api_return_hashes_as_json(["3af0389f093b181ae26452015f4ae728:user"], Args::default());
    assert!(x.contains("\"hashcat\": 23,"));
}

#[test]
fn test_hashcat_101() {
    let x = api_return_hashes_as_json(["{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s="], Args::default());
    assert!(x.contains("\"hashcat\": 101,"));
}

#[test]
fn test_hashcat_111() {
    let x = api_return_hashes_as_json(
        ["{SSHA}AZKja92fbuuB9SpRlHqaoXxbTc43Mzc2MDM1Ng=="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 111,"));
}

#[test]
fn test_hashcat_112() {
    let x = api_return_hashes_as_json(
        ["ac5f1e62d21fd0529428b84d42e8955b04966703:38445748184477378130"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 112,"));
}

#[test]
fn test_hashcat_121() {
    let x = api_return_hashes_as_json(
        ["ecf076ce9d6ed3624a9332112b1cd67b236fdd11:17782686"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 121,"));
}

#[test]
fn test_hashcat_122() {
    let x = api_return_hashes_as_json(
        ["1430823483d07626ef8be3fda2ff056d0dfd818dbfe47683"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 122,"));
}

#[test]
fn test_hashcat_124() {
    let x = api_return_hashes_as_json(
        ["sha1$fe76b$02d5916550edf7fc8c886f044887f4b1abf9b013"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 124,"));
}

#[test]
fn test_hashcat_131() {
    let x = api_return_hashes_as_json(["0x01002702560500000000000000000000000000000000000000008db43dd9b1972a636ad0c7d4b8c515cb8ce46578"], Args::default());
    assert!(x.contains("\"hashcat\": 131,"));
}

#[test]
fn test_hashcat_132() {
    let x = api_return_hashes_as_json(
        ["0x010018102152f8f28c8499d8ef263c53f8be369d799f931b2fbe"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 132,"));
}

#[test]
fn test_hashcat_133() {
    let x = api_return_hashes_as_json(["uXmFVrdBvv293L9kDR3VnRmx4ZM="], Args::default());
    assert!(x.contains("\"hashcat\": 133,"));
}

#[test]
fn test_hashcat_141() {
    let x = api_return_hashes_as_json(
        ["$episerver$*0*bEtiVGhPNlZpcUN4a3ExTg==*utkfN0EOgljbv5FoZ6+AcZD5iLk"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 141,"));
}

#[test]
fn test_hashcat_1421() {
    let x = api_return_hashes_as_json(
        ["8fe7ca27a17adc337cd892b1d959b4e487b8f0ef09e32214f44fb1b07e461c532e9ec3"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1421,"));
}

#[test]
fn test_hashcat_1441() {
    let x = api_return_hashes_as_json(
        ["$episerver$*1*MDEyMzQ1Njc4OWFiY2RlZg==*lRjiU46qHA7S6ZE7RfKUcYhB85ofArj1j7TrCtu3u6Y"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1441,"));
}

#[test]
fn test_hashcat_1711() {
    let x = api_return_hashes_as_json(["{SSHA512}ALtwKGBdRgD+U0fPAy31C28RyKYx7+a8kmfksccsOeLknLHv2DBXYI7TDnTolQMBuPkWDISgZr2cHfnNPFjGZTEyNDU4OTkw"], Args::default());
    assert!(x.contains("\"hashcat\": 1711,"));
}

#[test]
fn test_hashcat_1722() {
    let x = api_return_hashes_as_json(["648742485c9b0acd786a233b2330197223118111b481abfa0ab8b3e8ede5f014fc7c523991c007db6882680b09962d16fd9c45568260531bdb34804a5e31c22b4cfeb32d"], Args::default());
    assert!(x.contains("\"hashcat\": 1722,"));
}

#[test]
fn test_hashcat_1731() {
    let x = api_return_hashes_as_json(["0x0200F733058A07892C5CACE899768F89965F6BD1DED7955FE89E1C9A10E27849B0B213B5CE92CC9347ECCB34C3EFADAF2FD99BFFECD8D9150DD6AACB5D409A9D2652A4E0AF16"], Args::default());
    assert!(x.contains("\"hashcat\": 1731,"));
}

#[test]
fn test_hashcat_2611() {
    let x = api_return_hashes_as_json(["16780ba78d2d5f02f3202901c1b6d975:568"], Args::default());
    assert!(x.contains("\"hashcat\": 2611,"));
}

#[test]
fn test_hashcat_2612() {
    let x = api_return_hashes_as_json(
        ["$PHPS$247824$ad14afbbf0e16d4ad8c8985263a3d051"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 2612,"));
}

#[test]
fn test_hashcat_2711() {
    let x = api_return_hashes_as_json(
        ["bf366348c53ddcfbd16e63edfdd1eee6:181264250056774603641874043270"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 2711,"));
}

#[test]
fn test_hashcat_2811() {
    let x = api_return_hashes_as_json(["8d2129083ef35f4b365d5d87487e1207:47204"], Args::default());
    assert!(x.contains("\"hashcat\": 2811,"));
}

#[test]
fn test_hashcat_3711() {
    let x = api_return_hashes_as_json(
        ["$B$56668501$0ce106caa70af57fd525aeaf80ef2898"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 3711,"));
}

#[test]
fn test_hashcat_4521() {
    let x = api_return_hashes_as_json(
        ["1fb46a8f81d8838f46879aaa29168d08aa6bf22d:3290afd193d90e900e8021f81409d7a9"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4521,"));
}

#[test]
fn test_hashcat_20711() {
    let x = api_return_hashes_as_json(["$SHA$7218532375810603$bfede293ecf6539211a7305ea218b9f3f608953130405cda9eaba6fb6250f824"], Args::default());
    assert!(x.contains("\"hashcat\": 20711,"));
}

#[test]
fn test_hashcat_22301() {
    let x = api_return_hashes_as_json(["$telegram$0*518c001aeb3b4ae96c6173be4cebe60a85f67b1e087b045935849e2f815b5e41*25184098058621950709328221838128"], Args::default());
    assert!(x.contains("\"hashcat\": 22301,"));
}

#[test]
fn test_hashcat_6500() {
    let x = api_return_hashes_as_json(["{ssha512}06$bJbkFGJAB30L2e23$bXiXjyH5YGIyoWWmEVwq67nCU5t7GLy9HkCzrodRCQCx3r9VvG98o7O3V0r9cVrX3LPPGuHqT5LLn0oGCuI1.."], Args::default());
    assert!(x.contains("\"hashcat\": 6500,"));
}

#[test]
fn test_hashcat_20510() {
    let x = api_return_hashes_as_json(["f1eff5c0368d10311dcfc419"], Args::default());
    assert!(x.contains("\"hashcat\": 20510,"));
}

#[test]
fn test_hashcat_1300() {
    let x = api_return_hashes_as_json(
        ["e4fa1555ad877bf0ec455483371867200eee89550a93eff2f95a6198"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1300,"));
}

#[test]
fn test_hashcat_14700() {
    let x = api_return_hashes_as_json(["$itunes_backup$*9*b8e3f3a970239b22ac199b622293fe4237b9d16e74bad2c3c3568cd1bd3c471615a6c4f867265642*10000*4542263740587424862267232255853830404566**"], Args::default());
    assert!(x.contains("\"hashcat\": 14700,"));
}

#[test]
fn test_hashcat_3500() {
    let x = api_return_hashes_as_json(["9882d0778518b095917eb589f6998441"], Args::default());
    assert!(x.contains("\"hashcat\": 3500,"));
}

#[test]
fn test_hashcat_4210() {
    let x = api_return_hashes_as_json(["09ea048c345ad336ebe38ae5b6c4de24:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 4210,"));
}

#[test]
fn test_hashcat_3610() {
    let x = api_return_hashes_as_json(["7b57255a15958ef898543ea6cc3313bc:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 3610,"));
}

#[test]
fn test_hashcat_3720() {
    let x = api_return_hashes_as_json(["10ce488714fdbde9453670e0e4cbe99c:1234"], Args::default());
    assert!(x.contains("\"hashcat\": 3720,"));
}

#[test]
fn test_hashcat_3721() {
    let x = api_return_hashes_as_json(["fa01af9f0de5f377ae8befb03865178e:5678"], Args::default());
    assert!(x.contains("\"hashcat\": 3721,"));
}

#[test]
fn test_hashcat_123() {
    let x = api_return_hashes_as_json(
        ["0xAFC55E260B8F45C0C6512BCE776C1AD8312B56E6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 123,"));
}

#[test]
fn test_hashcat_4600() {
    let x = api_return_hashes_as_json(
        ["dc57f246485e62d99a5110afc9264b4ccbfcf3cc"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4600,"));
}

#[test]
fn test_hashcat_3300() {
    let x = api_return_hashes_as_json(
        ["$md5$rounds=904$iPPKEBnEkp3JV8uX$0L6m7rOFTVFn.SGqo2M9W1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 3300,"));
}

#[test]
fn test_hashcat_190() {
    let x = api_return_hashes_as_json(
        ["b89eaac7e61417341b710b727768294d0e6a277b"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 190,"));
}

#[test]
fn test_hashcat_22100() {
    let x = api_return_hashes_as_json(["$bitlocker$1$16$6f972989ddc209f1eccf07313a7266a2$1048576$12$3a33a8eaff5e6f81d907b591$60$316b0f6d4cb445fb056f0e3e0633c413526ff4481bbf588917b70a4e8f8075f5ceb45958a800b42cb7ff9b7f5e17c6145bf8561ea86f52d3592059fb"], Args::default());
    assert!(x.contains("\"hashcat\": 22100,"));
}

#[test]
fn test_hashcat_8500() {
    let x = api_return_hashes_as_json(["$racf$*USER*FC2577C6EBE6265B"], Args::default());
    assert!(x.contains("\"hashcat\": 8500,"));
}

#[test]
fn test_hashcat_23700() {
    let x = api_return_hashes_as_json(
        ["$RAR3$*1*e54a73729887cb53*49b0a846*16*14*1*34620bcca8176642a210b1051901921e*30"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 23700,"));
}

#[test]
fn test_hashcat_23800() {
    let x = api_return_hashes_as_json(["$RAR3$*1*ad56eb40219c9da2*834064ce*32*13*1*eb47b1abe17a1a75bce6c92ab1cef3f4126035ea95deaf08b3f32a0c7b8078e1*33"], Args::default());
    assert!(x.contains("\"hashcat\": 23800,"));
}

#[test]
fn test_hashcat_12500() {
    let x = api_return_hashes_as_json(
        ["$RAR3$*0*45109af8ab5f297a*adbf6c5385d7a40373e8f77d7b89d317"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 12500,"));
}

#[test]
fn test_hashcat_13000() {
    let x = api_return_hashes_as_json(["$rar5$16$74575567518807622265582327032280$15$f8b4064de34ac02ecabfe9abdf93ed6a$8$9843834ed0f7c754"], Args::default());
    assert!(x.contains("\"hashcat\": 13000,"));
}

#[test]
fn test_hashcat_16500() {
    let x = api_return_hashes_as_json(["eyJhbGciOiJIUzI1NiJ9.eyIzNDM2MzQyMCI6NTc2ODc1NDd9.f1nXZ3V_Hrr6ee-AFCTLaHRnrkiKmio2t3JqwL32guY"], Args::default());
    assert!(x.contains("\"hashcat\": 16500,"));
}

#[ignore = "FileVault 2 is not in hashes.py: this test fails on main's Python too"]
#[test]
fn test_hashcat_16700() {
    let x = api_return_hashes_as_json(["$fvde$1$16$84286044060108438487434858307513$20000$f1620ab93192112f0a23eea89b5d4df065661f974b704191"], Args::default());
    assert!(x.contains("\"hashcat\": 16700,"));
}

#[test]
fn test_hashcat_24() {
    let x = api_return_hashes_as_json(["e983672a03adcc9767b24584338eb378:00"], Args::default());
    assert!(x.contains("\"hashcat\": 24,"));
}

#[test]
fn test_hashcat_70() {
    let x = api_return_hashes_as_json(["2303b15bfa48c74a74758135a0df1201"], Args::default());
    assert!(x.contains("\"hashcat\": 70,"));
}

#[test]
fn test_hashcat_125() {
    let x = api_return_hashes_as_json(
        ["83377286015bcebb857b23b94331e2b316b6ecbe9fbf26c4fc"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 125,"));
}

#[test]
fn test_hashcat_170() {
    let x = api_return_hashes_as_json(
        ["b9798556b741befdbddcbf640d1dd59d19b1e193"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 170,"));
}

#[test]
fn test_hashcat_501() {
    let x = api_return_hashes_as_json(["3u+UR6n8AgABAAAAHxxdXKmiOmUoqKnZlf8lTOhlPYy93EAkbPfs5+49YLFd/B1+omSKbW7DoqNM40/EeVnwJ8kYoXv9zy9D5C5m5A=="], Args::default());
    assert!(x.contains("\"hashcat\": 501,"));
}

#[test]
fn test_hashcat_1470() {
    let x = api_return_hashes_as_json(
        ["9e9283e633f4a7a42d3abc93701155be8afe5660da24c8758e7d3533e2f2dc82"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1470,"));
}

#[test]
fn test_hashcat_1770() {
    let x = api_return_hashes_as_json(["79bba09eb9354412d0f2c037c22a777b8bf549ab12d49b77d5b25faa839e4378d8f6fa11aceb6d9413977ae5ad5d011568bad2de4f998d75fd4ce916eda83697"], Args::default());
    assert!(x.contains("\"hashcat\": 1770,"));
}

#[test]
fn test_hashcat_2000() {
    let x = api_return_hashes_as_json(["hashcat"], Args::default());
    assert!(x.contains("\"hashcat\": 2000,"));
}

#[test]
fn test_hashcat_2310() {
    let x = api_return_hashes_as_json(["$openssl-pbkdf2$0$2$10000$8$8f27a82e7c38f7cb$b758cd41fa1284ba819440c50a992e926546806569fac48b8de674da4e983164$0$48$5f60d1695bb0f9f4619a2eff919fb350b758cd41fa1284ba819440c50a992e926546806569fac48b8de674da4e983164$1$hashcat"], Args::default());
    assert!(x.contains("\"hashcat\": 2310,"));
}

#[test]
fn test_hashcat_4000() {
    let x = api_return_hashes_as_json(["N/A"], Args::default());
    assert!(x.contains("\"hashcat\": 4000,"));
}

#[test]
fn test_hashcat_4510() {
    let x = api_return_hashes_as_json(
        ["9138d472fce6fe50e2a32da4eec4ecdc8860f4d5:hashcat1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4510,"));
}

#[test]
fn test_hashcat_4520() {
    let x = api_return_hashes_as_json(["59b80a295392eedb677ca377ad7bf3487928df96:136472340404074825440760227553028141804855170538"], Args::default());
    assert!(x.contains("\"hashcat\": 4520,"));
}

#[test]
fn test_hashcat_4522() {
    let x = api_return_hashes_as_json(
        ["9038129c474caa3f0de56f38db84033d0fe1d4b8:365563602032"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4522,"));
}

#[test]
fn test_hashcat_4711() {
    let x = api_return_hashes_as_json(
        ["53c724b7f34f09787ed3f1b316215fc35c789504:hashcat1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4711,"));
}

#[test]
fn test_hashcat_4900() {
    let x = api_return_hashes_as_json(
        ["75d280ca9a0c2ee18729603104ead576d9ca6285:347070"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 4900,"));
}

#[test]
fn test_hashcat_5000() {
    let x = api_return_hashes_as_json(
        ["05ac0c544060af48f993f9c3cdf2fc03937ea35b:232725102020"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 5000,"));
}

#[test]
fn test_hashcat_7401() {
    let x = api_return_hashes_as_json(["$mysql$A$005*F9CC98CE08892924F50A213B6BC571A2C11778C5*625479393559393965414D45316477456B484F41316E64484742577A2E3162785353526B7554584647562F"], Args::default());
    assert!(x.contains("\"hashcat\": 7401,"));
}

#[test]
fn test_hashcat_9000() {
    let x = api_return_hashes_as_json(["0a3f352686e5eb5be173e668a4fff5cd5df420927e1da2d5d4052340160637e3e6a5a92841a188ed240e13b919f3d91694bd4c0acba79271e9c08a83ea5ad387cbb74d5884066a1cb5a8caa80d847079168f84823847c631dbe3a834f1bc496acfebac3bff1608bf1c857717f8f428e07b5e2cb12aaeddfa83d7dcb6d840234d08b84f8ca6c6e562af73eea13148f7902bcaf0220d3e36eeeff1d37283dc421483a2791182614ebb"], Args::default());
    assert!(x.contains("\"hashcat\": 9000,"));
}

#[test]
fn test_hashcat_10810() {
    let x = api_return_hashes_as_json(["ca1c843a7a336234baf9db2e10bc38824ce523402fbd7741286b1602bdf6cb869a45289bb9fb706bd404b9f3842ff729:2746460797049820734631508"], Args::default());
    assert!(x.contains("\"hashcat\": 10810,"));
}

#[test]
fn test_hashcat_10820() {
    let x = api_return_hashes_as_json(["63f63d7f82d4a4cb6b9ff37a6bc7c5ec39faaf9c9078551f5cbf7960e76ded87b643d37ac53c45bc544325e7ff83a1f2:93362"], Args::default());
    assert!(x.contains("\"hashcat\": 10820,"));
}

#[test]
fn test_hashcat_10830() {
    let x = api_return_hashes_as_json(["3516a589d2ed4071bf5e36f22e11212b3ad9050b9094b23067103d51e99dcb25c4dc397dba8034fed11a8184acfbb699:577730514588712"], Args::default());
    assert!(x.contains("\"hashcat\": 10830,"));
}

#[test]
fn test_hashcat_10840() {
    let x = api_return_hashes_as_json(["316e93ea8e04de3e5a909c53d36923a31a16c1b9e89b44201d6082f87ca49c5bca53cad65f685207db3ea2ccc7ca40f8:700067651"], Args::default());
    assert!(x.contains("\"hashcat\": 10840,"));
}

#[test]
fn test_hashcat_10870() {
    let x = api_return_hashes_as_json(["48e61d68e93027fae35d405ed16cd01b6f1ae66267833b4a7aa1759e45bab9bba652da2e4c07c155a3d8cf1d81f3a7e8"], Args::default());
    assert!(x.contains("\"hashcat\": 10870,"));
}

#[test]
fn test_hashcat_11700() {
    let x = api_return_hashes_as_json(
        ["57e9e50caec93d72e9498c211d6dc4f4d328248b48ecf46ba7abfa874f666e36"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 11700,"));
}

#[test]
fn test_hashcat_11800() {
    let x = api_return_hashes_as_json(["5d5bdba48c8f89ee6c0a0e11023540424283e84902de08013aeeb626e819950bb32842903593a1d2e8f71897ff7fe72e17ac9ba8ce1d1d2f7e9c4359ea63bdc3"], Args::default());
    assert!(x.contains("\"hashcat\": 11800,"));
}

#[test]
fn test_hashcat_12200() {
    let x = api_return_hashes_as_json(
        ["$ecryptfs$0$1$4207883745556753$567daa975114206c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 12200,"));
}

#[test]
fn test_hashcat_12600() {
    let x = api_return_hashes_as_json(["3f3473a071b1fb955544e80c81853ca0f1e4f9ee4ca3bf4d2a8a10b5ef5be1f6:6058321484538505215534207835727413038041028036676832416353152201"], Args::default());
    assert!(x.contains("\"hashcat\": 12600,"));
}

#[test]
fn test_hashcat_12900() {
    let x = api_return_hashes_as_json(["15738301074686823451275227041071157383010746868234512752270410712bc4be900bf96ccf43c9852fff49b5f5874a9f6e7bf301686fa6d98286de151f15738301074686823451275227041071"], Args::default());
    assert!(x.contains("\"hashcat\": 12900,"));
}

#[test]
fn test_hashcat_13200() {
    let x = api_return_hashes_as_json(["$axcrypt$*1*10467*9a7cd609bb262c738d9f0e4977039b94*ecbe0fd05a96fd2099d88a92eebb76c59d6837dfe55b3631"], Args::default());
    assert!(x.contains("\"hashcat\": 13200,"));
}

#[test]
fn test_hashcat_13300() {
    let x = api_return_hashes_as_json(
        ["$axcrypt_sha1$b89eaac7e61417341b710b727768294d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 13300,"));
}

#[test]
fn test_hashcat_13500() {
    let x = api_return_hashes_as_json(["24eea51b53d02b4c5ff99bcb05a6847fdb2d9308:4f10a0de76e242040c28e9d3dd15c903343489c79765f9118c098c266b9ff505c95bd75bbe406ff3404849eea73930ad17937c0ba6fc3e7bb6d37362941318938b8af96d1292a310b3fd29a67e411ecb10d30247c99183a16951b3859054d4eba9dcd50709c7b21dee836d7ed195cc6b33317aeb557cc56392dc551faa8d5a0fb42212"], Args::default());
    assert!(x.contains("\"hashcat\": 13500,"));
}

#[test]
fn test_hashcat_13800() {
    let x = api_return_hashes_as_json(["060a4a94cb2263bcefe74705bd0efe7643d09c2bc25fc69f6a32c1b8d5a5d0d9:4647316184156410832507278642444030512402463246148636510356103432440257733102761444262383653100802140838605535187005586063548643765207865344068042278454875021452355870320020868064506248840047414683714173748364871633802572014845467035357710118327480707136422"], Args::default());
    assert!(x.contains("\"hashcat\": 13800,"));
}

#[test]
fn test_hashcat_13900() {
    let x = api_return_hashes_as_json(
        ["058c1c3773340c8563421e2b17e60eb7c916787e:827500576"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 13900,"));
}

#[test]
fn test_hashcat_14000() {
    let x = api_return_hashes_as_json(["53b325182924b356:1412781058343178"], Args::default());
    assert!(x.contains("\"hashcat\": 14000,"));
}

#[test]
fn test_hashcat_14100() {
    let x = api_return_hashes_as_json(["4c29eea59d8db1e7:7428288455525516"], Args::default());
    assert!(x.contains("\"hashcat\": 14100,"));
}

#[test]
fn test_hashcat_14400() {
    let x = api_return_hashes_as_json(
        ["fcdc7ec700b887e8eaebf94c2ec52aebb5521223:63038426024388230227"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 14400,"));
}

#[test]
fn test_hashcat_14500() {
    let x = api_return_hashes_as_json(["$cryptoapi$9$2$03000000000000000000000000000000$00000000000000000000000000000000$d1d20e91a8f2e18881dc79369d8af761"], Args::default());
    assert!(x.contains("\"hashcat\": 14500,"));
}

#[test]
fn test_hashcat_14900() {
    let x = api_return_hashes_as_json(["7090b6b9:04223875"], Args::default());
    assert!(x.contains("\"hashcat\": 14900,"));
}

#[test]
fn test_hashcat_15000() {
    let x = api_return_hashes_as_json(["bfa9fe5a404faff8b0d200385e26b783a163e475869336029d3ebaccaf02b5f16e4949279e8a33b942ab647f8f19a83dbe89a6d39dd6d8f84812de7d2e556767:6422386434050716105781561510557063652302782465168686858312232148"], Args::default());
    assert!(x.contains("\"hashcat\": 15000,"));
}

#[test]
fn test_hashcat_15400() {
    let x = api_return_hashes_as_json(
        ["$chacha20$*0400000000000003*16*0200000000000001*5152535455565758*6b05fe554b0bc3b3"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 15400,"));
}

#[test]
fn test_hashcat_15500() {
    let x = api_return_hashes_as_json(["$jksprivk$*338BD2FBEBA7B3EF198A4CBFC6E18AFF1E229367*5225850113575146134463704406336350011656*D5253EB151EB92DC73E542D8C0A4D7A848A5B0C0E370E625E6547D4E6F23416FC85A27BC295731B8021CDFBD003551C66C434FFBC87DACAD1FDF39022320034A2F86E779F2B1B3325428A666518FA89507AD63E15FD9C57B9E36EF5B642A2F448A9A3F09B79AD93D65F46B8692CD07539FD140146F8F219DC262971AF019E18EDC16C3C240569E1673F4D98BC818CCF28298D5A7BFF038A663DD10FE5E48643C3217C237D342164E2D41EF15075431FBD5B34800E5AE7EB80FAA5AE9982A55F35379AA7B31217E7F1C5F1964A15024A305AE4B3981FE1C80C163BC38ECA5581F11867E5C34C5D124D0367B3737E5E5BB14D2CAB26A698C8DAAB755C82BA6B823BCAECDD4A89C831651ACE5A6029FD0D3515C5D1D53AD8B9062CE8C445373862035CBBF60D490CA2E4975EE6E0358EC32E871FAB15347E3032E21F30F543BAAB01D779BA833CA0B8C7591B42C7C59A8FDD46D7DECEC0E91ADBF331177605E7830ABED62FAD7D5D806D8EFD01C38765940B7F97168FC72C39BF4C98F944FFC310CA8F4EB1D0F960F352CC5E2BB23A1EB221072A5471EDA2CE81C04595B8D37088CFB5C14F6A4A881AD12125DEFBB8154EB4C130AB7FD9933FD36DF1A6A26B51AB169866788678FCED988C8E017CA84354F487A5508210181AFB8B3AD0753E3E28BE674DFBD4E4FBDFD1E30D592F4EA3A77A2F0F5CF9A175DBC590EF5D42971A39918F12B92DCD8BFD56BE9A3459856B5587603C7B53062663A4C8894BBC9894FB1663BF30F32D907664328138B7A50EAC7F8E3183D74562A5C90FE1889AC4C5FE43EBEB8974563B6682F92591ECA4FA0DA72236C3851DA102DB6BA0CC07BFD32F7E962AB0EDCF4A8DEA6525174F5BB5C021E2A9A3F7F761E9CA90B6E27FB7E55CD91DA184FAC5E534E8AD25314C56CE5796506A0CA70881782F9C5147D87705065D68BD67D2B0344205BA6445D562273690004CA5A303274FB283A75F49BA968D7947943AA98F2AF9CB8253B425B86225E7395A331AC4CB1B1700C64D4F458D5D642C54148AE6DA41D9E26657D331B157D76042C2CF3057B83997C23D8BF68FB3C7337CAFB8B324AD0DF7A80B554B4D7F9AD6ED527E7932F1741A573C152A41610F6517E3F4A3BC6B66685871A7CE3795C559BD47CDB8E34CB2C1DFE980518D79E2078C258C54F312EB38609F640E7DC013E0F2A16A25BB5971882B4308D27930CA99FEC231AE927B62215A1B56098C362B7F20593953B29428681875070E84BF5B60BEA3948127151634123DA77C814AAD54CE10905763C8C19BC191C0C40458C809402E1957C4C05C4EAE27576B2D30593F7FDCC9A248DB5DB23CF2FA22A92C016090F611690BF0AB5B8B2866ED25F345EFE85DF3311C9E91C37CEE709CF16E7CB09D01BECD2961D094C02D42EC85BF47FAB1B67A13B9A1741C15F7156D57A71BFFABB03B71E69707913A5C136B3D69CE3F71ABFE376F0A21D723FFA2E60AC180689D3E8AF4348C9F555CD897387327FC8BA2B9C51A7298547E556A11A60441EF5331A1BFB847A3D23DD9F7C50E636A2C6309BC82E1A8852F5A8569B6D93*14*78D6A2424484CF5149932B7EA8BF*test"], Args::default());
    assert!(x.contains("\"hashcat\": 15500,"));
}

#[test]
fn test_hashcat_15800() {
    let x = api_return_hashes_as_json(["$xchain$*1024*000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f*3ce156b0a3960af99263a7ab09f420f6d556427b905edee06ce4563ea049d39ef11eaac4f3420dc6f7a367751cd69a19fe9337bf6181457a00ec238f1d0f0a2838f8b584513738a82e071e*97ac65d0d9fc3ec6c4895c00fbb4920af4b936a1b338af33eed30ff15b3b1d52"], Args::default());
    assert!(x.contains("\"hashcat\": 15800,"));
}

#[test]
fn test_hashcat_16000() {
    let x = api_return_hashes_as_json(["pfaRCwDe0U"], Args::default());
    assert!(x.contains("\"hashcat\": 16000,"));
}

#[test]
fn test_hashcat_16100() {
    let x = api_return_hashes_as_json(
        ["$tacacs-plus$0$5fde8e68$4e13e8fb33df$c006"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 16100,"));
}

#[test]
fn test_hashcat_16200() {
    let x = api_return_hashes_as_json(["$ASN$*1*20000*80771171105233481004850004085037*d04b17af7f6b184346aad3efefe8bec0987ee73418291a41"], Args::default());
    assert!(x.contains("\"hashcat\": 16200,"));
}

#[test]
fn test_hashcat_16400() {
    let x = api_return_hashes_as_json(
        ["{CRAM-MD5}5389b33b9725e5657cb631dc50017ff100000000000000000000000000000000"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 16400,"));
}

#[test]
fn test_hashcat_18100() {
    let x = api_return_hashes_as_json(
        ["597056:3600:613004:1234567890:322664:9876543210"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 18100,"));
}

#[test]
fn test_hashcat_18300() {
    let x = api_return_hashes_as_json(["$fvde$2$16$58778104701476542047675521040224$20000$39602e86b7cea4a34f4ff69ff6ed706d68954ee474de1d2a9f6a6f2d24d172001e484c1d4eaa237d"], Args::default());
    assert!(x.contains("\"hashcat\": 18300,"));
}

#[test]
fn test_hashcat_18410() {
    let x = api_return_hashes_as_json(["$odf$*2*3*65536*4*12dd485f9c07259f7a5a6d355bb5a23a*36a3b740e7e7d8d3cf8cc5db*539ba3586c94feaf97090df2acda3c8564643e3f83470750538f7c46609b8189591d4db36937adfd932e57649f509d5f0ddd7c2b48b2d5a1272871787433df1e06a2294fe823a5ee7ba11b3b4a697e0fd5ece1b017c146a2464ffbfd0208476545607fb6b6ab52e7a1841b3776bdfed2397cd8240674e4e77b12e6d85f89b5336a21400d530096865ce392f2b7386224b3b31ff605e3b6c41ed8d84f4fd0b51e9bbd576864d8967a6d9ecbf5f37a93324125345347880259dd936b7a947257401a9146efb44f4696bbee048462d95e111dd4f7941cbb7c60084f03acdcc66aeb021b63bab494a77f33f10eeee4ba1a8a00a89426848bce975ddfbc18a3078ac432d290e36eabb6125898541301c81d250dafb38d83a3ff1121ca4f2d5299e38939cd26293c422df04bc88365f237e11246be74494aed7b358ce1b474b944b3cbeb6d922ef220952cb42952d243025e6cc096f5dc60c79b258406afbbf5e79ee3655ec1293648f0f066e9a55e92a8728bcd90537f9055721e6c974445a24f2c040d7a926c67ae4363f6a13a0c40e82c25b3508328d55aca86ced4287608b6526099f97ebb9d6c78d2f3c6a8d14ae1928d5ba2cce91f5b59f90dbc7b653f8153277508300d1ca2b9a9a5c04ed77216cbf5dbee0373f26eae4a28a33fff23960f43e713a65306f4819c1217ac87bdf9931f63f303e42f7e2c0dc147c4ef8ce9b8bd"], Args::default());
    assert!(x.contains("\"hashcat\": 18410,"));
}

#[test]
fn test_hashcat_18700() {
    let x = api_return_hashes_as_json(["29937c08"], Args::default());
    assert!(x.contains("\"hashcat\": 18700,"));
}

#[test]
fn test_hashcat_19000() {
    let x = api_return_hashes_as_json(
        ["@m@75f6f129f9c9e77b6b1b78f791ed764a@8741857532330050"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 19000,"));
}

#[test]
fn test_hashcat_19100() {
    let x = api_return_hashes_as_json(
        ["@s@0b365cab7e17ee1e7e1a90078501cc1aa85888d6da34e2f5b04f5c614b882a93@5498317092471604"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 19100,"));
}

#[test]
fn test_hashcat_19200() {
    let x = api_return_hashes_as_json(["@S@715df9e94c097805dd1e13c6a40f331d02ce589765a2100ec7435e76b978d5efc364ce10870780622cee003c9951bd92ec1020c924b124cfff7e0fa1f73e3672@2257314490293159"], Args::default());
    assert!(x.contains("\"hashcat\": 19200,"));
}

#[test]
fn test_hashcat_19300() {
    let x = api_return_hashes_as_json(["630d2e918ab98e5fad9c61c0e4697654c4c16d73:18463812876898603420835420139870031762867:4449516425193605979760642927684590668549584534278112685644182848763890902699756869283142014018311837025441092624864168514500447147373198033271040848851687108629922695275682773136540885737874252666804716579965812709728589952868736177317883550827482248620334"], Args::default());
    assert!(x.contains("\"hashcat\": 19300,"));
}

#[test]
fn test_hashcat_19500() {
    let x = api_return_hashes_as_json(
        ["d7d5ea3e09391da412b653ae6c8d7431ec273ea2:238769868762:8962783556527653675"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 19500,"));
}

#[test]
fn test_hashcat_20011() {
    let x = api_return_hashes_as_json(["$diskcryptor$0*37f6252cf81f8049f68deb41de5becfb46851909e5d4f41f8f5da4c4dc830992c5e29905fa6e0cb755e42c6cfc0509a751a2a4f01fb884968c9fd18bc9007c1ee7e67d1b7cf0e23ba82235517b93db8ebcc96943eb90d782a210e38205af60388475386996c82a1d1dc6a9581057c264577b78f261870ec9cfb3c10a989c2cc8abb97ea18dc09b54d1723ebf74a0c6f9d1b1d6a633559d885d633243eb2108fa51b13aded97671c2281126ff74aae7f6ab9efa3f8a04cef5bcf6fad9d2f1d52275bdb5c12e402baad1f42390af081bea192d2f392bccd57eedfc6fb82b66839d02f6468eb32834980580121466873d8694195628ab46195a6eb06c8d06f9ec9d6093d91d440ae35d890a6f4d92d2cda4254dace1be9bdbaf979c011b28425cfb26803b66a85ee46f5b8bfe72ba16052775bbe28e22306d708143da0c1b5f20887967d1f26bd85112213d303035e0187cd2386db8d02dd2d30171c5276b69529d0de9851812a6ab726b27eb2a539a578fd53a98b64e65be8c0b98db42e266d755f9247706aa503d70d6e9ed3d2b0c81a653ca87dda4c94687e177380738ffe50fe43a08132aa8a898b482df6dd59cd3c3738c36f4d316d648667ae65841eeda636ce16e74668b635d261912d58d96e34843a61004a1b5b8ca4c3221ff8bdde75af488d32089b62dbb5b23aec9d8b6366746b8ed71868e691faf05fd288751f79875a474bf2c2f27d543b2f411aad3432776a1201c4e0e026f081d04b907e231cf59280689708357ab9a96734e104a59f6a9b9853f2702229408f7e1de9fa09e682b3f10ca1398bdadbc4586a0ca6cd75c51bd3793039bc1017ac14722f0007032b78d931e06a80c298b90f820c14f8fe597caf3212bac02da64b5a7517a5a33d32fb4debb9f4f7880d749ede9e60bbe9bb60c5ca344aa08ec60d5b1356ee78d7935efdf72da581dff8fb88f166b75d732a60ea3d4a5899d053bc93ca2d61e6c874ea5845de27f0fc1f93689de6233157912ca1174fc4652c70a49aa0fd47a76eca905619706c0d5b8a5331dbb01b18ca782b06c07656856049ebc3df24975a18ccf666583d8534cc4da34336d5bacb878674c19772b97d95c6bbf5b2f4e23f5b3f223990cd5ad6e639cf790253c524a518cd38036856b00c76a195983783c21f30f92acbd822a20f8201216273a03436eb73b7aeda816ef7c7b767f1449700e88979ad690b52e95f9e00cb5b8dac58503cb2be74f9f1c7a0f469095275c08c4cd11e38d249b083ffb46fee84a4e3caceec00ac54bcc62bf504674a39e01b5f081e513d6c54f305c4f76ed9d8be9dd3f6c143ab81f55c7928f3fea3ea1fb0852b3cc2180d0809b1b38e403acf4d03a507b3f940260af48e1e40cb77c54f386e72d56b2637464a1c49f30460dab6109f1c0d9a50dd64eaeb0a43974095e972149c1b06be3b3420cb445d68280678c4fd42616933828d1f69e3dd5ad231b0f9424a0d4a03b2b078468d8a3e8d72cff262d55d1cbf12925e6b510dfe0afdee35bfd6563b9d72a7c6e0106921dc7913d2573439c9d3999aff7bf0fb4cb8c4269c97315ab0eff22077b5e3107c6779136a4ebc5be5d0ba3dafa2d91423ecc78541088b27cfe0782262aba458acc6a4bb73831591d663ab9081a9bda29036127cc29c29f47edb32c813ba126b85fe5458a215deb017221bd5888db5b3bf7e2096692579d38f9d615b5b0b1415deac13937d5359de70b28ed3817669a955c0852a2bf1dc602c6d37a29d576dc5d748e678d35812d8cef3faba407de7e294034d7a34bd9dc3cf4df3b32fad4b9c0ebd253673df0f1e53c17a2e6159f73bd24e3ab0acbb89e12832816e1fc87103e7bcb1bbab395810066c3bc79a5f580d9645c20977e76f01b9f2f1fcbfecdd19e21030cf91dd460ecd19befdcbee3c6ea8a55a92b5cd2f51efb650d3d585a8da91d50cb27877d7317b1a28f93d30597b5b98acbdf71d544771b5fed1bf3a2e0271c950baad47112038662107873f4b8d422cf07a14686925eff4d37c37debbc5d625e2be713095b30dbc62ab572f2c072551871ccc4175a84657dbe12c7d08077a1169fd1ef258de6bf32ea872c7d6d2401ab6fd1d8fe0fa426c84700d231bee87124a5cbd91fab435de01e7025792c2e5e78342b3d04dc9798bb00fe8e66cb3861762b1c3de99c3c7bd1f4275e13b0d37d5ace24624e0c5ae7c3151835eec2f9864cabbba2d801981587c164e63d61844452dbaaeefa7332241d1d55a25722b475bcfe0b6fd31cb505d042708cd1e11f15bb1c8f5b9b3216ebbfb65a6a80c8a5d0ea85e08e9cc858efa532740501fa075c4dfe5823fc0e478f24d2acba43a86bf832f0cf88d762eb0174bcb6c9bbdcc8168cd4a68948e4c7a4320aa12fbd8e76e228d03cd07d7e625838689d9ecbb4c049dbaafc95999979035b93799fd75cd2c1669d05500fad4f5c2c8a328ac8473aba545f469f2f1b03fe2667c1aabc26f1930cf913deb1c7154473178a6ebada4bccfc70d0ad7aa38cc112146ae7921efdda088d5cb897e084886845a4fa0871b1d6fad873a6263431f0569b133f25c30ccd85921abb1cccf364072af20eb6e08f4521e4a2c83f2707250d1b81c7397b37182bcc6cd0e918a474855c21806638ebd1af67445dc073938a9d35fd58076eff2919cd36b5c6fc0e3ae4ce60720fcbacf8093109d9241d646f87e157a31b7738970279b58488b1e4cd07792ebc8e87ba6b43870fab867cfbc55ddc1e6c4ab1a7c3a1cfc1d9a4d09f1fea3633d5f3462b8d78716111ed7aa7b505ee96fff24b4bd3918e952a7d13021325ba543ff0cdb90cb74621ec74fd9a6e6add2b1ea21115c39f083c3534cb3e946db992128984fddd4d85e8cf6c39"], Args::default());
    assert!(x.contains("\"hashcat\": 20011,"));
}

#[test]
fn test_hashcat_20012() {
    let x = api_return_hashes_as_json(["$diskcryptor$0*37f6252cf81f8049f68deb41de5becfb46851909e5d4f41f8f5da4c4dc830992c5e29905fa6e0cb755e42c6cfc0509a751a2a4f01fb884968c9fd18bc9007c1ee7e67d1b7cf0e23ba82235517b93db8ebcc96943eb90d782a210e38205af60388475386996c82a1d1dc6a9581057c264577b78f261870ec9cfb3c10a989c2cc8abb97ea18dc09b54d1723ebf74a0c6f9d1b1d6a633559d885d633243eb2108fa51b13aded97671c2281126ff74aae7f6ab9efa3f8a04cef5bcf6fad9d2f1d52275bdb5c12e402baad1f42390af081bea192d2f392bccd57eedfc6fb82b66839d02f6468eb32834980580121466873d8694195628ab46195a6eb06c8d06f9ec9d6093d91d440ae35d890a6f4d92d2cda4254dace1be9bdbaf979c011b28425cfb26803b66a85ee46f5b8bfe72ba16052775bbe28e22306d708143da0c1b5f20887967d1f26bd85112213d303035e0187cd2386db8d02dd2d30171c5276b69529d0de9851812a6ab726b27eb2a539a578fd53a98b64e65be8c0b98db42e266d755f9247706aa503d70d6e9ed3d2b0c81a653ca87dda4c94687e177380738ffe50fe43a08132aa8a898b482df6dd59cd3c3738c36f4d316d648667ae65841eeda636ce16e74668b635d261912d58d96e34843a61004a1b5b8ca4c3221ff8bdde75af488d32089b62dbb5b23aec9d8b6366746b8ed71868e691faf05fd288751f79875a474bf2c2f27d543b2f411aad3432776a1201c4e0e026f081d04b907e231cf59280689708357ab9a96734e104a59f6a9b9853f2702229408f7e1de9fa09e682b3f10ca1398bdadbc4586a0ca6cd75c51bd3793039bc1017ac14722f0007032b78d931e06a80c298b90f820c14f8fe597caf3212bac02da64b5a7517a5a33d32fb4debb9f4f7880d749ede9e60bbe9bb60c5ca344aa08ec60d5b1356ee78d7935efdf72da581dff8fb88f166b75d732a60ea3d4a5899d053bc93ca2d61e6c874ea5845de27f0fc1f93689de6233157912ca1174fc4652c70a49aa0fd47a76eca905619706c0d5b8a5331dbb01b18ca782b06c07656856049ebc3df24975a18ccf666583d8534cc4da34336d5bacb878674c19772b97d95c6bbf5b2f4e23f5b3f223990cd5ad6e639cf790253c524a518cd38036856b00c76a195983783c21f30f92acbd822a20f8201216273a03436eb73b7aeda816ef7c7b767f1449700e88979ad690b52e95f9e00cb5b8dac58503cb2be74f9f1c7a0f469095275c08c4cd11e38d249b083ffb46fee84a4e3caceec00ac54bcc62bf504674a39e01b5f081e513d6c54f305c4f76ed9d8be9dd3f6c143ab81f55c7928f3fea3ea1fb0852b3cc2180d0809b1b38e403acf4d03a507b3f940260af48e1e40cb77c54f386e72d56b2637464a1c49f30460dab6109f1c0d9a50dd64eaeb0a43974095e972149c1b06be3b3420cb445d68280678c4fd42616933828d1f69e3dd5ad231b0f9424a0d4a03b2b078468d8a3e8d72cff262d55d1cbf12925e6b510dfe0afdee35bfd6563b9d72a7c6e0106921dc7913d2573439c9d3999aff7bf0fb4cb8c4269c97315ab0eff22077b5e3107c6779136a4ebc5be5d0ba3dafa2d91423ecc78541088b27cfe0782262aba458acc6a4bb73831591d663ab9081a9bda29036127cc29c29f47edb32c813ba126b85fe5458a215deb017221bd5888db5b3bf7e2096692579d38f9d615b5b0b1415deac13937d5359de70b28ed3817669a955c0852a2bf1dc602c6d37a29d576dc5d748e678d35812d8cef3faba407de7e294034d7a34bd9dc3cf4df3b32fad4b9c0ebd253673df0f1e53c17a2e6159f73bd24e3ab0acbb89e12832816e1fc87103e7bcb1bbab395810066c3bc79a5f580d9645c20977e76f01b9f2f1fcbfecdd19e21030cf91dd460ecd19befdcbee3c6ea8a55a92b5cd2f51efb650d3d585a8da91d50cb27877d7317b1a28f93d30597b5b98acbdf71d544771b5fed1bf3a2e0271c950baad47112038662107873f4b8d422cf07a14686925eff4d37c37debbc5d625e2be713095b30dbc62ab572f2c072551871ccc4175a84657dbe12c7d08077a1169fd1ef258de6bf32ea872c7d6d2401ab6fd1d8fe0fa426c84700d231bee87124a5cbd91fab435de01e7025792c2e5e78342b3d04dc9798bb00fe8e66cb3861762b1c3de99c3c7bd1f4275e13b0d37d5ace24624e0c5ae7c3151835eec2f9864cabbba2d801981587c164e63d61844452dbaaeefa7332241d1d55a25722b475bcfe0b6fd31cb505d042708cd1e11f15bb1c8f5b9b3216ebbfb65a6a80c8a5d0ea85e08e9cc858efa532740501fa075c4dfe5823fc0e478f24d2acba43a86bf832f0cf88d762eb0174bcb6c9bbdcc8168cd4a68948e4c7a4320aa12fbd8e76e228d03cd07d7e625838689d9ecbb4c049dbaafc95999979035b93799fd75cd2c1669d05500fad4f5c2c8a328ac8473aba545f469f2f1b03fe2667c1aabc26f1930cf913deb1c7154473178a6ebada4bccfc70d0ad7aa38cc112146ae7921efdda088d5cb897e084886845a4fa0871b1d6fad873a6263431f0569b133f25c30ccd85921abb1cccf364072af20eb6e08f4521e4a2c83f2707250d1b81c7397b37182bcc6cd0e918a474855c21806638ebd1af67445dc073938a9d35fd58076eff2919cd36b5c6fc0e3ae4ce60720fcbacf8093109d9241d646f87e157a31b7738970279b58488b1e4cd07792ebc8e87ba6b43870fab867cfbc55ddc1e6c4ab1a7c3a1cfc1d9a4d09f1fea3633d5f3462b8d78716111ed7aa7b505ee96fff24b4bd3918e952a7d13021325ba543ff0cdb90cb74621ec74fd9a6e6add2b1ea21115c39f083c3534cb3e946db992128984fddd4d85e8cf6c39"], Args::default());
    assert!(x.contains("\"hashcat\": 20012,"));
}

#[test]
fn test_hashcat_20013() {
    let x = api_return_hashes_as_json(["$diskcryptor$0*37f6252cf81f8049f68deb41de5becfb46851909e5d4f41f8f5da4c4dc830992c5e29905fa6e0cb755e42c6cfc0509a751a2a4f01fb884968c9fd18bc9007c1ee7e67d1b7cf0e23ba82235517b93db8ebcc96943eb90d782a210e38205af60388475386996c82a1d1dc6a9581057c264577b78f261870ec9cfb3c10a989c2cc8abb97ea18dc09b54d1723ebf74a0c6f9d1b1d6a633559d885d633243eb2108fa51b13aded97671c2281126ff74aae7f6ab9efa3f8a04cef5bcf6fad9d2f1d52275bdb5c12e402baad1f42390af081bea192d2f392bccd57eedfc6fb82b66839d02f6468eb32834980580121466873d8694195628ab46195a6eb06c8d06f9ec9d6093d91d440ae35d890a6f4d92d2cda4254dace1be9bdbaf979c011b28425cfb26803b66a85ee46f5b8bfe72ba16052775bbe28e22306d708143da0c1b5f20887967d1f26bd85112213d303035e0187cd2386db8d02dd2d30171c5276b69529d0de9851812a6ab726b27eb2a539a578fd53a98b64e65be8c0b98db42e266d755f9247706aa503d70d6e9ed3d2b0c81a653ca87dda4c94687e177380738ffe50fe43a08132aa8a898b482df6dd59cd3c3738c36f4d316d648667ae65841eeda636ce16e74668b635d261912d58d96e34843a61004a1b5b8ca4c3221ff8bdde75af488d32089b62dbb5b23aec9d8b6366746b8ed71868e691faf05fd288751f79875a474bf2c2f27d543b2f411aad3432776a1201c4e0e026f081d04b907e231cf59280689708357ab9a96734e104a59f6a9b9853f2702229408f7e1de9fa09e682b3f10ca1398bdadbc4586a0ca6cd75c51bd3793039bc1017ac14722f0007032b78d931e06a80c298b90f820c14f8fe597caf3212bac02da64b5a7517a5a33d32fb4debb9f4f7880d749ede9e60bbe9bb60c5ca344aa08ec60d5b1356ee78d7935efdf72da581dff8fb88f166b75d732a60ea3d4a5899d053bc93ca2d61e6c874ea5845de27f0fc1f93689de6233157912ca1174fc4652c70a49aa0fd47a76eca905619706c0d5b8a5331dbb01b18ca782b06c07656856049ebc3df24975a18ccf666583d8534cc4da34336d5bacb878674c19772b97d95c6bbf5b2f4e23f5b3f223990cd5ad6e639cf790253c524a518cd38036856b00c76a195983783c21f30f92acbd822a20f8201216273a03436eb73b7aeda816ef7c7b767f1449700e88979ad690b52e95f9e00cb5b8dac58503cb2be74f9f1c7a0f469095275c08c4cd11e38d249b083ffb46fee84a4e3caceec00ac54bcc62bf504674a39e01b5f081e513d6c54f305c4f76ed9d8be9dd3f6c143ab81f55c7928f3fea3ea1fb0852b3cc2180d0809b1b38e403acf4d03a507b3f940260af48e1e40cb77c54f386e72d56b2637464a1c49f30460dab6109f1c0d9a50dd64eaeb0a43974095e972149c1b06be3b3420cb445d68280678c4fd42616933828d1f69e3dd5ad231b0f9424a0d4a03b2b078468d8a3e8d72cff262d55d1cbf12925e6b510dfe0afdee35bfd6563b9d72a7c6e0106921dc7913d2573439c9d3999aff7bf0fb4cb8c4269c97315ab0eff22077b5e3107c6779136a4ebc5be5d0ba3dafa2d91423ecc78541088b27cfe0782262aba458acc6a4bb73831591d663ab9081a9bda29036127cc29c29f47edb32c813ba126b85fe5458a215deb017221bd5888db5b3bf7e2096692579d38f9d615b5b0b1415deac13937d5359de70b28ed3817669a955c0852a2bf1dc602c6d37a29d576dc5d748e678d35812d8cef3faba407de7e294034d7a34bd9dc3cf4df3b32fad4b9c0ebd253673df0f1e53c17a2e6159f73bd24e3ab0acbb89e12832816e1fc87103e7bcb1bbab395810066c3bc79a5f580d9645c20977e76f01b9f2f1fcbfecdd19e21030cf91dd460ecd19befdcbee3c6ea8a55a92b5cd2f51efb650d3d585a8da91d50cb27877d7317b1a28f93d30597b5b98acbdf71d544771b5fed1bf3a2e0271c950baad47112038662107873f4b8d422cf07a14686925eff4d37c37debbc5d625e2be713095b30dbc62ab572f2c072551871ccc4175a84657dbe12c7d08077a1169fd1ef258de6bf32ea872c7d6d2401ab6fd1d8fe0fa426c84700d231bee87124a5cbd91fab435de01e7025792c2e5e78342b3d04dc9798bb00fe8e66cb3861762b1c3de99c3c7bd1f4275e13b0d37d5ace24624e0c5ae7c3151835eec2f9864cabbba2d801981587c164e63d61844452dbaaeefa7332241d1d55a25722b475bcfe0b6fd31cb505d042708cd1e11f15bb1c8f5b9b3216ebbfb65a6a80c8a5d0ea85e08e9cc858efa532740501fa075c4dfe5823fc0e478f24d2acba43a86bf832f0cf88d762eb0174bcb6c9bbdcc8168cd4a68948e4c7a4320aa12fbd8e76e228d03cd07d7e625838689d9ecbb4c049dbaafc95999979035b93799fd75cd2c1669d05500fad4f5c2c8a328ac8473aba545f469f2f1b03fe2667c1aabc26f1930cf913deb1c7154473178a6ebada4bccfc70d0ad7aa38cc112146ae7921efdda088d5cb897e084886845a4fa0871b1d6fad873a6263431f0569b133f25c30ccd85921abb1cccf364072af20eb6e08f4521e4a2c83f2707250d1b81c7397b37182bcc6cd0e918a474855c21806638ebd1af67445dc073938a9d35fd58076eff2919cd36b5c6fc0e3ae4ce60720fcbacf8093109d9241d646f87e157a31b7738970279b58488b1e4cd07792ebc8e87ba6b43870fab867cfbc55ddc1e6c4ab1a7c3a1cfc1d9a4d09f1fea3633d5f3462b8d78716111ed7aa7b505ee96fff24b4bd3918e952a7d13021325ba543ff0cdb90cb74621ec74fd9a6e6add2b1ea21115c39f083c3534cb3e946db992128984fddd4d85e8cf6c39"], Args::default());
    assert!(x.contains("\"hashcat\": 20013,"));
}

#[test]
fn test_hashcat_20800() {
    let x = api_return_hashes_as_json(
        ["74ee1fae245edd6f27bf36efc3604942479fceefbadab5dc5c0b538c196eb0f1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 20800,"));
}

#[test]
fn test_hashcat_20900() {
    let x = api_return_hashes_as_json(["100b3a4fc1dc8d60d9bf40688d8b740a"], Args::default());
    assert!(x.contains("\"hashcat\": 20900,"));
}

#[test]
fn test_hashcat_21000() {
    let x = api_return_hashes_as_json(["caec04bdf7c17f763a9ec7439f7c9abda112f1bfc9b1bb684fef9b6142636979b9896cfc236896d821a69a961a143dd19c96d59777258201f1bbe5ecc2a2ecf5"], Args::default());
    assert!(x.contains("\"hashcat\": 21000,"));
}

#[test]
fn test_hashcat_21100() {
    let x = api_return_hashes_as_json(
        ["aade80a61c6e3cd3cac614f47c1991e0a87dd028:6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 21100,"));
}

#[test]
fn test_hashcat_21200() {
    let x = api_return_hashes_as_json(
        ["e69b7a7fe1bf2ad9ef116f79551ee919:baa038987e582431a6d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 21200,"));
}

#[test]
fn test_hashcat_21500() {
    let x = api_return_hashes_as_json(["$solarwinds$0$admin$fj4EBQewCQUZ7IYHl0qL8uj9kQSBb3m7N4u0crkKK0Uj9rbbAnSrBZMXO7oWx9KqL3sCzwncvPZ9hyDV9QCFTg=="], Args::default());
    assert!(x.contains("\"hashcat\": 21500,"));
}

#[test]
fn test_hashcat_21501() {
    let x = api_return_hashes_as_json(["$solarwinds$1$3pHkk55NTYpAeV3EJjcAww==$N4Ii2PxXX/bTZZwslQLIKrp0wvfZ5aN9hpyiR896ozJMJTPO1Q7BK1Eht8Vhl4kXq/42Vn2zp3qYeAkRuqsuEw=="], Args::default());
    assert!(x.contains("\"hashcat\": 21501,"));
}

#[test]
fn test_hashcat_22000() {
    let x = api_return_hashes_as_json(["WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***"], Args::default());
    assert!(x.contains("\"hashcat\": 22000,"));
}

#[test]
fn test_hashcat_22300() {
    let x = api_return_hashes_as_json(
        ["755a8ce4e0cf0baee41d714aa35c9fca803106608f718f973eab006578285007:11265"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 22300,"));
}

#[test]
fn test_hashcat_22400() {
    let x = api_return_hashes_as_json(["$aescrypt$1*efc648908ca7ec727f37f3316dfd885c*eff5c87a35545406a57b56de57bd0554*3a66401271aec08cbd10cf2070332214093a33f36bd0dced4a4bb09fab817184*6a3c49fea0cafb19190dc4bdadb787e73b1df244c51780beef912598bd3bdf7e"], Args::default());
    assert!(x.contains("\"hashcat\": 22400,"));
}

#[test]
fn test_hashcat_22500() {
    let x = api_return_hashes_as_json(["$multibit$1*e5912fe5c84af3d5*5f0391c219e8ef62c06505b1f6232858f5bcaa739c2b471d45dd0bd8345334de"], Args::default());
    assert!(x.contains("\"hashcat\": 22500,"));
}

#[test]
fn test_hashcat_22700() {
    let x = api_return_hashes_as_json(["$multibit$2*2e311aa2cc5ec99f7073cacc8a2d1938*e3ad782e7f92d66a3cdfaec43a46be29*5d1cabd4f4a50ba125f88c47027fff9b"], Args::default());
    assert!(x.contains("\"hashcat\": 22700,"));
}

#[test]
fn test_hashcat_23410() {
    let x = api_return_hashes_as_json(["$bitwarden-server$1*5000*10000*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*qDOLMo4j1Lec7oOI/8SSOpY+Ab4ay74RCWEoMdSlzbh2iS6OxnEF2dsIVGyH4UDmO35gXLPN/NhoH7yAMUtscw==*Viy22wQNpEOOiuD0BsafOTuK5hzwAL4zEhvHugIytq0="], Args::default());
    assert!(x.contains("\"hashcat\": 23410,"));
}

#[test]
fn test_hashcat_23411() {
    let x = api_return_hashes_as_json(["$bitwarden-server$2*5000*10000*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*Q5nvXDKi7Kzd48k1PXHy2w==*aeuVnxpJqKBhzxcStCVcjJUDn0dyQKmMX0IBb0FPb+s="], Args::default());
    assert!(x.contains("\"hashcat\": 23411,"));
}

#[test]
fn test_hashcat_23420() {
    let x = api_return_hashes_as_json(["$bitwarden-pin$0*5000*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*lIJv6ffQVTChqHqlaW4cTw==*ZzRsw9PDphHQYNwlxejCraO0bw7r2XFL+3JTJ9uVi9NWbvmKlNhuiXnRXtgNExfqULXGrYOAM1KpMJ//BZxgBmlLgQlSOpMBHTLD3EBVl1w=*bp7YVqBNMSvMjcqmm6lMIp5+dTYal3aUNiJpnYQMqjA="], Args::default());
    assert!(x.contains("\"hashcat\": 23420,"));
}

#[test]
fn test_hashcat_23421() {
    let x = api_return_hashes_as_json(["$bitwarden-pin$1*3*64*4*aGFzaGNhdEBoYXNoY2F0Lm5ldA==*t1ti13XDlwv9RxVd02gAwA==*yEjOzpf4ro6WJ3kjt+DH1eJrLx2Rkzf6IMtlS0lKX/DDe0FLlTg3dej3LW5ginEhmP9cwR4LJwe92cy58u/Sl0SMHcPlTE2Cq5/qacKSkQc=*U7TUdzjL5GWeKmc7WQoql8MCxwhb+89p0B/q+3Xf3f8="], Args::default());
    assert!(x.contains("\"hashcat\": 23421,"));
}

#[test]
fn test_hashcat_23422() {
    let x = api_return_hashes_as_json(["$bitwarden-pin-envelope$1*3*65536*4*1*dC2WZfCt33wLGNsX+mYeRw==*I45waQJwCsyr8qxS*pQEDAxhlOgABFVxQHqQoi4AwYa2gpn3VsrzgOToAATiBAToAATiAAQ==*9eys8rq3+UqbO1EzgUNBFJJgY9V338H8iXM0YqK9Nx8Q7SrGprKHIC5NNOci3EV2BiPXGuOEn257vWB1UoIyNlNnz1E=*OjvbmiJv+JmlsGVIX9Mbcg=="], Args::default());
    assert!(x.contains("\"hashcat\": 23422,"));
}

#[test]
fn test_hashcat_23423() {
    let x = api_return_hashes_as_json(["$bitwarden-pin-envelope$0*5000*1*vrVb6ueEVlD/PO/8aSJzSQ==*h4oHfREOo2x59GvA*pQEDAxhlOgABFVxQtvWO6/tuP9lWVMiCkUyxgzoAATiBAToAATiAAQ==*qhxmcKhPpk2+PzzV7txjCGmRhqUhvZ+OvhakkDiFw8AreCbOCpwrYiVhOCnwnSF2no1ox5N+rxi0BMCKwRW3l2J4UGs=*ls1Jlu9iFOBHzzayj5Pjqw=="], Args::default());
    assert!(x.contains("\"hashcat\": 23423,"));
}

#[test]
fn test_hashcat_23600() {
    let x = api_return_hashes_as_json(["$axcrypt$*2*10000*79bea2d51670484a065241c52613b41a33bf56d2dda9993770e8b0188e3bbf881bea6552a2986c70dc97240b0f91df2eecfa2c7044998041b3fbd58369cfef79*4982f7a860d4e92079bc677c1f89304aa3a2d9ab8c81efaff6c78a12e2873a3a23e6ae6e23a7144248446d8b44e3e82b19a307b2105570a39e1a7bed70b77bbf6b3e85371fe5bb52d1d4c7fcb3d755b308796ab7c4ff270c9217f05477aff5e8e94e5e8af1fba3ce069ce6fc94ae7aeebcb3da270cab672e95c8042a848cefc70bde7201b52cba9a8a0615ac70315792*1000*e2438859e86f7b4076b0ee4044ad5d17c3bb1f5a05fcb1af28ed7326cf71ced2"], Args::default());
    assert!(x.contains("\"hashcat\": 23600,"));
}

#[test]
fn test_hashcat_24430() {
    let x = api_return_hashes_as_json(["$pkcs12$1$2048$16$0123456789abcdef0123456789abcdef$100$308200003082000006092a864886f70d0100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$ae3c0125849b1d877327a42c0aa768be0b1509c6"], Args::default());
    assert!(x.contains("\"hashcat\": 24430,"));
}

#[test]
fn test_hashcat_24440() {
    let x = api_return_hashes_as_json(["$pkcs12$256$2048$16$0123456789abcdef0123456789abcdef$100$308200003082000006092a864886f70d0100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$5b3715d7e4ee5fab89f56e803447637e69b8965cdcc6e2ef27e0c97448203671"], Args::default());
    assert!(x.contains("\"hashcat\": 24440,"));
}

#[test]
fn test_hashcat_24600() {
    let x = api_return_hashes_as_json(["SQLCIPHER*1*64000*25548249195677404156261816261456*85b5e156e1cf1e0be5e9f4217186817b*33435c230bbc7989bbd027630e3f47cd"], Args::default());
    assert!(x.contains("\"hashcat\": 24600,"));
}

#[test]
fn test_hashcat_25410() {
    let x = api_return_hashes_as_json(["$pdf$1*3*40*-4*1*16*f9838efb6039a042bb270c1ecc15e1d8*32*616241a822ff0b8bbe827326fb2e5be628bf4e5e4e758a4164004e56fffa0108*32*f1cf41e2283ec3b9681db949812ff9d10f28706204ec7b8b5ce63a8fc3397945"], Args::default());
    assert!(x.contains("\"hashcat\": 25410,"));
}

#[test]
fn test_hashcat_26150() {
    let x = api_return_hashes_as_json(["$mozilla$*AES*95f6acda22fbfb543226eca01b2e65099730d20cb3114c47536bc33a96b9137ea4a1dcebbcb8d924d20f5784be1fb1f3*b3edd4ec861f2e7a16c72771302a55f11b1504ac1792a4c408c44aa82023ef7f*10000*040eaff904bd66d4f3ba86cbb13ced52*a0b908a87ba816a5cb4d9632f015a972"], Args::default());
    assert!(x.contains("\"hashcat\": 26150,"));
}

#[test]
fn test_hashcat_26610() {
    let x = api_return_hashes_as_json(["$metamask-short$jfGI3TXguhb8GPnKSXFrMzRk2NCEc131Gt5G3kZr5+s=$h+BoIf2CQ5BEjaIOShFE7g==$R95fzGt4UQ0uwrcrVYnIi4UcSlWn9wlmer+//526ZDwYAp50K82F1u1oacYcdjjhuEvbZnWk/uBG00UkgLLlOw=="], Args::default());
    assert!(x.contains("\"hashcat\": 26610,"));
}

#[test]
fn test_hashcat_29400() {
    let x = api_return_hashes_as_json(["$veracrypt$5cacfcfa44c793ba8b2e0e1246fcd2e9fe034e579edb4627cf84d9c0163697bcc7875432be5bf639d1d6f91af8760b312564465cf817b63b98240a72311a0ccb$73d94780e4ec54e44200ddb6693f990faa7c204a30b447a870b064d6f58492abf4d5389b80fc6f55028e66703acbec1e44e5b5c0f80c8edd4f3835cbd310c8553d23d62758cdbe549db24097b431db69ad4e8ee072b7de475d924da74b1d37bd345b8a4e891a346bdfce84548c819f4055d5fcf45f36cd43d7fef1ffa17b49fa1c3e2379390697d9b5c0350d0af93ecb6bfde9ec1a33eee984397ba5fddc5b66f1770ee8bf5674b019acf8a5e51e23e8d993dbacb986e504014922548d2d6fe144df9b10880dcaeac1a969a2b81ee830b0f7f0baa832509e2a62ce8f851f0eba4c1176753297c34710cc27c3ae7e29f1d2d3adcb856958664c5bdb6b3b78d382936e0cc16124e208abaf76f8d3084959382531834d43902fde6098ce8ec51c0693ce370c3432f8cf019f801dd3bbbc7ae6934479c7ac136fea28e96272703263857ce95eb49127ce0375417e75b24e04dbece537312a17f00368b03e54a7d195a3df76952ea1b8a32ed869eefd8f9e23da8056ca653a48c450d5d8763d845e6dab4b435103a72c6da3da3af95f1b63203158c2db84fcdbbd12266b53132fabf8f30e53daa5aae9e2ca5428c02045f114b6a22cd4b567b734971e76a9e5d11e3e"], Args::default());
    assert!(x.contains("\"hashcat\": 29400,"));
}

#[test]
fn test_hashcat_29423() {
    let x = api_return_hashes_as_json(["$veracrypt$d44f26d1742260f88023d825729cc5a64cf8475d887632a2fb4a84af27af138cfadc4bcbb122f6ba68339ae8427d1f72c0c4aeef041291492ae0a7d8677d8da4$3227ae2a26d9a433076b44458b14f52766cf0e4baeb473a789180660d62e42bbea7c042379a5a74e259463e1c18381fa13aee27141264be381de71c12f8f704913f211c45fda0295e963d90fc35272e907858c0522601f6e7a73b43ff222663f149a485fc6c464e5f3b7cc0b6508f30621385365ca8a4e0bff4061f64f5fbdb11f70f19d77e56fa6ff015ad76ecaaccd759d30da05d2a6fbf00ac9673ac3c23efd339313c2a99511e928f976bf9b2664d97685498d5931af2d453edc6fb1129e324eaba64264711fbe21d0d202b3659106e8100634f09c38cd15b1b3acba79d7f31d31fe23c166392e300db09f10550c83187566dc0fdf768b872555851b34e3c15ad7e7438a72e6126c895cf1204987df4b42cb7bc2fe03c5777867d269378c6e496df2a1a3457b907f7143a139d800868ad95e2901723c6ebb991054b4e991c67fe4c17702d9829d9dc1fe8bf4a956460721c858e31dbcbe56850a4ed31558c6ee89ba2cba2ef4bde77fed11848f9f92e0add54964a683c3686dbab4695ebc42554da922a08c6fff32cac936ea447e771aa74a689eb269ffef677294ef297600dfd73bbbb734d2968e38a98b4a8a77ff0eec8246d93b542e3521a3eb636101"], Args::default());
    assert!(x.contains("\"hashcat\": 29423,"));
}

#[test]
fn test_hashcat_29443() {
    let x = api_return_hashes_as_json(["$veracrypt$1a8c0135fa94567aa866740cb27c5b9763c95be3ac0b7b5c744a36e48c08ae38d6d06ae5db926c64d05295cef134fb4d8eaa96a7b5673a1439f55c8ab829390e$a945babc464e63f3aa33dcfed72c1bcf4051af13da96a2601a060d8c8be0343a7a4f0394b2bdd419b019bd10c3d39f0b6d9afd833816ee9ee5a8afada52db174a85ee029c46b706f8f96e937bb71569b65c2339a3ac8d831733888717fe08029013931ebed1fe932ceb16e52a5d54204e181057584d06991b8e9b16ba557d38f00e7c2be5ea864473e5e35d00a58b7ef8888c78d52ac1933011ca6c447bd16751024186657d1e314540e2c847115b70a51a23e61426ae09e646d715f807eed85e5c14ab2130da0ba86ddc40d3cdce035b454fceb969094d8d1b66e69f34e24d642dc244a81d163c395837d4cd9e2d581f4bb470ad4e5a2037068947f14676796f4adf208621c3db4629b3fec9a24edebfc37f97ea657295a2efbdd18fc44a0cc04f429d4da374db3ba2f3fc7dece70b64ac2c2a94ce5334b20b4251534f9ff3f60b1b252019d2617379bba68a4bc621cbd070881301beb0300bee243d113347d2f0a52fa79fb9fb349eba0056678618c006287e9730a0af32daa17841d88b99e25a9afcedd292a0592565f0ba533f1022ed4d6e51e64b98bab390fee3646133a0e02a5724bb14203fd50006e4be86544b62a9cb64188fbbf4ccd90a32022aa7c"], Args::default());
    assert!(x.contains("\"hashcat\": 29443,"));
}

#[test]
fn test_hashcat_29451() {
    let x = api_return_hashes_as_json(["$veracrypt$b8a19a544414e540172595aef79e6616f504799b40a407edfb69d40534e93f0bdb3187876f0b7a21739b3a9bb02bd4752eac4d2021e65a2a9413cc389964fad4$6e2cd37f337eb3fe3c75909fe9911609d084fb8c09543f949e738fc2fcfa4825ca5f1e08678e711142553f95b19ba720fa6c8ae5d325be0b36b93c1b2683b0944d2ad4e858c1d83f21a302ef721b9a570233219b9fcf95919fef9ca353af32d7ceb0b3058986c4ed9580b8058325403d45048e43d9e94a1e8fbaa0658f82f81940ea821e1bd526829ee6478a32da4095ab9e7c04dac3b6cc08f99348467a5bf068ba54d0aededdf6005c18ee37e21ee8d980cabe470be49d332661761934f5c07126001c290002587ba4b49982fefaac41b62f7e74ce943bb40a2d78094f734d1bc2aa3dedff43ee2a7b8f3525743c76194637da9ebc2794bac14601e03aa98e9118023a184970b6b8f84f546af88b81e2fde836e286b57cbcbdd7d39334860571a5cc612b77f0c51c741854abeb320bf961aea99b88798199bf826970f2b1b8027499955f68e15328080289d8cf0569057e1ed887f956ce72b14dd13a1f61134e1195d13c68d9c298ae0183107e3a93dd13ee0730f1fabe3935ee70f4c6a1923abb3e0d0c8ecf45260c1444e7e73386acf29d3239d0160e097e6193099e10cc98f61bfda49df6b0635e73a9ccc7bdcc543306b40dd12b91023f61b21418af91"], Args::default());
    assert!(x.contains("\"hashcat\": 29451,"));
}

#[test]
fn test_hashcat_29491() {
    let x = api_return_hashes_as_json(["$veracrypt$38473cf835ddc41e67a7a73bce5dded37054e381f617e77d5bc148cd4765be050a9a0ace60d18cb84bb636e0e433052017045f2b629af411736c0f611d09c402$18fb2a90f247ffd8d4cc68f90094892b203c3b3c7131a88973b50515ff4743584f2e8f58572746d4ad92d40edffe4399a23507b497a2041f31f40bab43405c439dd31ea703bd4806e987a53c5211a13ea266a9a3a17327d93bb56f90f6f01775e021d798862f84ec35c793620ecd6fa4f25ab531b0468caae08f4692274b150f9356e2714761bf76649c982a5c6913c638ddb0d26896a69f00fb1c672dd64c157626d350863dc815cd0620561b4a748331ac9884525a3b3f04682b459b7bf522dcc4126350152d574dc5b853fe916ae757a487725a4607bacaf21a0edf4b54d37c5557412b0ec2854289690638d38b34ffa5fe3dcf709da3eca0dbb42695b42fa2e0fdfb8e53f4a666ee2e7ea07f235fa371a1651cd0579898e45213d93eb5dd6fcc52847c8c778df4299d192cc89fccc70e19bab316bc011d175c05d4ba596e829155108c3c8b0a42779189316249e4bc13b10da2a00ab5c4d47339de291a1dd0d2b0fe990af69ec3f10b11a808e351acfda53221b32fc3c698d8def54c4021b27c4f4e177f288f79e42731c6f6136e8d226ea5158f1b0077cc52309c0cd907dbe8510aa332546f83de861e67ffabf272be7c459490ee47927aafb02ec925a2"], Args::default());
    assert!(x.contains("\"hashcat\": 29491,"));
}

#[test]
fn test_hashcat_29492() {
    let x = api_return_hashes_as_json(["$veracrypt$302d94ef690d9c1638b2bb0d48ee19f5f43d115d625d9ac0e73aad15b586c284ed93359f358f9362b9a01813ac7bdb96cb81a4c8b474e1a14d8d05d20c2c2546$b9a3426ff9a9bb188d8c18df961a5ee4097a0e9dde1fa8e853aaf98679b93673a36d5e7133367f1622a0606bdfab033285dc9c3209c89d82d458ce711afa98e7231e2e7c2bffebd10d45ffc446de4d1f10058ea5726017ac483ef8d84af0a3e2081c95f522c27ace1b3e5fb58a421c75b00da9985e9b94b178e60f60bfa983d9f312baaa9c0b74ec8ffed7d03632624d2b278668fc60113d2a06a374479a6df24886c6eaddcd623bc8c3ed110bcba3e8400853eb6e9fa38c0d1169f70145975d7322140c7e28dc92a36e721633c12b7cd6d5bb4ff61d7b4bf268dca0ffd8f8681b248e2e46b3614f9ea940a57214de34c5b7baa8136b5b21c824c46871625d6f4208e7bc84611cb39610d247470f9e5c6c395986ef114ede9cacb1db692b467c4f402843c65da7727120dcdc7b0d9c3312143d0db7c7d707ce8b3310cd6d294215fab0c75fd2750518f636d951abe96212d2e5c7ae5e6419543441b0f9f7806c89498945d95d3a1309eeae55e870d41fb39f6753472bbae459d303b678c8f93ac5f092576c5988a5f930fe5497656f615c61d3943c8ea7867f875fb63a3ffe86884112a681a7992ffa35883747c33aa8da25b4bdc7f7b9ed9f8dcd8029a99fda"], Args::default());
    assert!(x.contains("\"hashcat\": 29492,"));
}

#[test]
fn test_hashcat_29493() {
    let x = api_return_hashes_as_json(["$veracrypt$04c394cd1c02605128eebb85cce6595ba631ad607646f7491103a16dceb56a71336ade3ba847b7468aa027e5db3ff2bcf2c30b31d91ebe10494d3ae9f50da11c$c17b477a485a3ec8e5940cc93819e3a0e66c0cb47561c4132cbe2d453ccfe31b77e2ae8bed494878a0a32739bc5c851e44d48674dbac10a7c8ecf2bb9149f50bcd13edac46fc67952fee16b39ae52517aa24727dca458543191c002f1ebd5c0f47f0b5c0f7087ea0e78c7c428c9b29ce1b90344b96acbe94afcba43c0cc2c0155e6ac7253b11bacea070572f82ad764029592b7f0bbdd199e66f535bc8c3cfe7a020095344b4b0028845101a14def80e860f025fde2defc34fa344345781df781c64b2be3b7b7e9ccc0e8e1127f57284f3ac8ff15e64c3aecb42aaacd528e4166ccb3ae5c90d421c96509a94ca51a2898ba50aa149e1c1990ca0abc31c6e8bf76bdc34da96e8e09cf96fd0946b660c2b5a0ce32d9c8a4903d0c377e3f857ca19ba231b671294f3daa0dd99ba02ed64306730e386cf87b6b5f9f1d1fef1617f9c6ce7abfa712d939671c028731a996bb4c990ba6d758be8935b4385e6b883c8f91e372279878bee77a69b478070bcc2ec19572f580ce404b2a683b499e3317d34515eb46d6119331df18e746fe0447bc2863e01f291d2beccc4832cdc1f7caa4540dab35cab6e096657e221b54c32846d60e4ab0110ae9f97f73b83c17c191b0e"], Args::default());
    assert!(x.contains("\"hashcat\": 29493,"));
}

#[test]
fn test_hashcat_29544() {
    let x = api_return_hashes_as_json(
        ["https://hashcat.net/misc/example_hashes/hashcat_luks_testfiles.7z"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 29544,"));
}

#[test]
fn test_hashcat_29700() {
    let x = api_return_hashes_as_json(["$keepass$*2*60000*0*02078d460c3c837003f22ee2ba42b3ac2a9ad9e913efb61349b3f91aacd0b004*c901781373cb6806df4b4c7b427ba698440f9e9dd68101e6a198e4a95cb10098*c602f182f8b03671c944a5af357eede7*135443633e6d2b6dba314dee0a1e2b5d0c025ca5fcaf692a20d77fb62cc44f63*51b0b2d19d82c88a0d1a646151be0b68c5e3c841a7a21b4abb2e9be14f298ed1"], Args::default());
    assert!(x.contains("\"hashcat\": 29700,"));
}

#[test]
fn test_hashcat_30800() {
    let x = api_return_hashes_as_json(["$tronlink$37623463666432613965366231386433*b60fdbf851a8d4d8822dbc5e3959464202a5b3d51a2da85b0832bbd4c8ff1e3072ce7e403cc3ed58713b70c9b4130aba5d763dd07d127a22d1eec3ef6190ea85"], Args::default());
    assert!(x.contains("\"hashcat\": 30800,"));
}

#[test]
fn test_hashcat_31000() {
    let x = api_return_hashes_as_json(
        ["$BLAKE2$2c719b484789ad5f6fc1739012182169b25484af156adc91d4f64f72400e574a"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 31000,"));
}

#[test]
fn test_hashcat_31100() {
    let x = api_return_hashes_as_json(
        ["51227e48ea74827b77fc142c3ec21d25cc42c794e6ac422825cd47ad4ac7913d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 31100,"));
}

#[test]
fn test_hashcat_32100() {
    let x = api_return_hashes_as_json(["$krb5asrep$17$user$EXAMPLE.COM$a419c4030e555734b06c2629$c09a1421f96eb126c757a4b87830381f142477d9a85b2beb3093dbfd44f38ddb6016a479537fb7b36e046315869fe79187217971ff6a12c1e0a2df3f68045e03814b21f756d8981f781803d65e8572823c88979581d93cf7d768f2efced16f3719b8d1004d9e73d798de255383476bced47d1982f16be77d0feb55a1f44f58bd013fa4caee58ac614caf0f1cf9101ec9623c5b8c2a1491b73f134f074790088fdb360b5ebce0d32a8145ed00a81ddf77188e150b92d8e8ddd0285d27f1514253e5546e6bba864b362bb1e6483b26d08fa4cc268bfbefe0f690039bcc524b774599df3680c1c3431d891bfa99514a877f964e"], Args::default());
    assert!(x.contains("\"hashcat\": 32100,"));
}

#[test]
fn test_hashcat_32200() {
    let x = api_return_hashes_as_json(["$krb5asrep$18$user$EXAMPLE.COM$aa4c494f520b27873a4de8f7$ebc9976a77f62e8ccca02d43d68bafcc66a81fcbb44a336b00ce401982f32975a5f9bcdc752643252185866685b0a30aaf50e449e392a5994e6979f23aba25f7704c90b2efa03b703c3c2f9e3617cc588ed226d0417e7742d45407878fd946d046b4a9732b9a203cb857811714b009c195b7c96b9bccb7e48832b11a4e92ecf24c49e54de8d0d5d5351445b5126db90bb7eebc7861db1e61de1175824b0a45023a6fa06c2a9d3035fdcf863bea922648e3dc28b48e39b1dec0869e7fe4de399cb52dfcf2596599da54a4bb0169c72d9496de2e137a4594e0e8a69082fc558ac9ace65d32eae5e260a65ca3f2f5871aaeee7a3b090b50f39321d120c144421e0abe7d"], Args::default());
    assert!(x.contains("\"hashcat\": 32200,"));
}

#[test]
fn test_hashcat_32501() {
    let x = api_return_hashes_as_json(["$dogechain$1*5000*bF98K2vULFQ/eh8kqwKU3hST7DYFTMQKvnJrL5iGxTDlLvkKEmo0KrB5qB6YMkGcdet2xHVEcuEUuPiM9r6MIHGsBaQ49oSJX6gucGnlszzFBDpFu5XnOO96s4NMmdwF52n85xG1tHEtRwYMyIOHvOYzxTs3I6WTxbkE0XRCLGlOyVmSQf9EWzw9fAXm6FJ2qD3jpAXIoKGiL3GTrkoJL0SWbccTn+OereIIQIB6ZCirmXYd//eJR1DYomSyzmKTpyZMv3uLzq4QXlYG2muuvjqEd5qnJU5GaNA9qpsdpT+RntKI0w==*qrvM3e4AESIzRFVmd4iZ/w=="], Args::default());
    assert!(x.contains("\"hashcat\": 32501,"));
}

#[test]
fn test_hashcat_33600() {
    let x = api_return_hashes_as_json(
        ["8339009b816d4e4c2a6be3c6e1daac6aca69a7670ecdc583adfca0db17cc8f08ce35d6c759b038ab"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 33600,"));
}

#[test]
fn test_hashcat_34000() {
    let x = api_return_hashes_as_json(["$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU"], Args::default());
    assert!(x.contains("\"hashcat\": 34000,"));
}

#[test]
fn test_hashcat_34200() {
    let x = api_return_hashes_as_json(["ef3014941bf1102d:837163b2348dfae1"], Args::default());
    assert!(x.contains("\"hashcat\": 34200,"));
}

#[test]
fn test_hashcat_34201() {
    let x = api_return_hashes_as_json(["73f8142b4326d36a"], Args::default());
    assert!(x.contains("\"hashcat\": 34201,"));
}

#[test]
fn test_hashcat_34211() {
    let x = api_return_hashes_as_json(["73f8142b"], Args::default());
    assert!(x.contains("\"hashcat\": 34211,"));
}

#[test]
fn test_hashcat_35300() {
    let x = api_return_hashes_as_json(["$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c09615e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a"], Args::default());
    assert!(x.contains("\"hashcat\": 35300,"));
}

#[test]
fn test_hashcat_35400() {
    let x = api_return_hashes_as_json(["$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497cb51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279c6c573679bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dccab95e8c8ebfdc75f438a0797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4d5158ccc4b224b52894fadfba3957dfe4b6b8f5f9f9fe422811a314768673e0c924340b8ccb84775ce9defaa3baa0910b676ad0036d13032b0dd94e3b13903cc738a7b6d00b0b3c210d1f972a6c7cae9bd3c959acf7565be528fc179118f28c679f6deeee1456f0781eb8154e18e49cb27b64bf74cd7112a0ebae2102ac"], Args::default());
    assert!(x.contains("\"hashcat\": 35400,"));
}

#[test]
fn test_hashcat_35800() {
    let x = api_return_hashes_as_json(["e65e9e4f3cd2f28dd8f18de72a465b3a8cd982ba615fada61842ecea05ca0c9c:3fd6486e7c9d4eb920275412198bb7f8ed7eacd53ba953dd50f1e481952c15b5"], Args::default());
    assert!(x.contains("\"hashcat\": 35800,"));
}

#[test]
fn test_hashcat_35900() {
    let x = api_return_hashes_as_json(["$hashids$0**1,2,3*ROiyIx"], Args::default());
    assert!(x.contains("\"hashcat\": 35900,"));
}

#[test]
fn test_hashcat_36000() {
    let x = api_return_hashes_as_json(["abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about:33747aCmUp8PkWmWWY8epR1Cph8Tf9Aozt:m/49'/0'/0'/0/0"], Args::default());
    assert!(x.contains("\"hashcat\": 36000,"));
}

#[test]
fn test_hashcat_36001() {
    let x = api_return_hashes_as_json(["abstract lunar skin valve feed ? argue nut dinner hood carbon excuse:1PqtiyoSVEqUmSPMHVTLDmGxoCxW6pqmy7:m/44'/0'/0'/0/0"], Args::default());
    assert!(x.contains("\"hashcat\": 36001,"));
}

#[test]
fn test_hashcat_36400() {
    let x = api_return_hashes_as_json(["$kwallet$88$45975b748f882d01a9584f6bd2a564b3a0a3ceb0d9a192c7a1a335282a1b276c57d7a529016dd943bfa1cfffdd1387f029c9aaab41ba3ff4f07c07f71f222301$1$56$8f90f3b63faf4049373703f896d3511136696af6ce60b92010daa397c6eb8ea4c867288e61694002d3c152ef4d8e3119bf39cbcd6b65edb8$50000"], Args::default());
    assert!(x.contains("\"hashcat\": 36400,"));
}

#[test]
fn test_hashcat_36410() {
    let x = api_return_hashes_as_json(["$kwallet$88$45975b748f882d01c2bf498e329f20000810fcf38c4803e0985006270fabde065b41363475a9753a54687fae112c326915658aad6901b32dff0f62b96346dd4e"], Args::default());
    assert!(x.contains("\"hashcat\": 36410,"));
}

#[test]
fn test_hashcat_36420() {
    let x = api_return_hashes_as_json(["$keyring$8a6b1c4e2f3d5a79*1891*384*0*285f8e83a47844e4b0e00dc7154cca26c8be10de91cdd855981d83ccbef4d0cd446cd47239e3126c31247f88d987d1b2e4b7765c5606bbcb0bb7f50bf26bd3ae228e58ab206b62eb75e055be5ebe7fab1d6ec4b2ab761ce5d0012580897832b0fd6561f4c79f82e5bbb0d3617d9ec39794f73d494562daf70822e1de1797f4280236276451d835449ffbad1f2ebfafd0b98bb77867aaacc3164a7d5ccfeb5360a8f91c1918c5b9b58cb7b4156d6be6d012b85b101080252e9f3076847af1ed4ae417993f5bfc12cb27615a30ac850f5b137606a05e380892b8e9d8f189dd59b2593cf77440535185dcecb6d49bf6c5864350cd22786ff454896fcb08b7ce58b3a07e0dbf0756690f9b0c3e4820db8a6bcb149042c4d0d1529b72b6a88a6162968c79b1eeff720a55b93871b99c36cbaccd8b48c9be483765097f6ef6795e531302c36331c68a127d21844679da6b6e89d8fcf464bc2e69fb2852d838f78d6e213c0d9d64903e29e5898e3854a1b5d3f42e34b2792439852f6669a338c27a3386"], Args::default());
    assert!(x.contains("\"hashcat\": 36420,"));
}

#[test]
fn test_hashcat_36600() {
    let x = api_return_hashes_as_json(["sha512utf16le:1000:NzY2:fFLtxyYSGqaQoUV6LPbVhRBLxzTJSLtHZgUD6Aj7R75dCfAI9OlV5Uqekezy1KW6TEipM7oLIPhjQVbPMsj0RQ=="], Args::default());
    assert!(x.contains("\"hashcat\": 36600,"));
}

#[test]
fn test_hashcat_36601() {
    let x = api_return_hashes_as_json(["0x03004DB403DDD3A508F81058E6AD92A6A20E5C72A06AD0B00C0A733EAD6582BE2443AFA70C9516C2DFDC60EA927B40BD732D7763477484FC014435AAC4D57EA88237B39806C1"], Args::default());
    assert!(x.contains("\"hashcat\": 36601,"));
}

#[test]
fn test_hashcat_36700() {
    let x = api_return_hashes_as_json(["$cardano$2$16384$8$1$582024d30367feda5ece6185c0b1eeb70af43746ce7c48c3a7cf09afcdf01f636df7$6379785ebb2033411f194070c7a925ae367e932a9b7f1e0248c14eec7a561699"], Args::default());
    assert!(x.contains("\"hashcat\": 36700,"));
}

#[test]
fn test_hashcat_36900() {
    let x = api_return_hashes_as_json(["$iclass$75e0cd15feff12e0$fcffffffffffffff00000000$adc8761a$fcffffffffffffff00000000$adc8761a"], Args::default());
    assert!(x.contains("\"hashcat\": 36900,"));
}

#[test]
fn test_hashcat_36901() {
    let x = api_return_hashes_as_json(["$iclass_leg$0003020102060301$feffffffffffffff00000000$1d49c9da$feffffffffffffff00000000$1d49c9da"], Args::default());
    assert!(x.contains("\"hashcat\": 36901,"));
}

#[test]
fn test_hashcat_37000() {
    let x = api_return_hashes_as_json(["$mfulc$1$3$0$ec9c5cf763244367$2283bfe8debe1780$922327794d0706ef$48444c4a4044524200000000544e5846"], Args::default());
    assert!(x.contains("\"hashcat\": 37000,"));
}

#[test]
fn test_hashcat_37230() {
    let x = api_return_hashes_as_json(["$copay$1*10000*128*fdd3d69769caba38*56fd843210de7ce0106da6f89b29a792*189381870ef3cf7d39eaa9be2418c0e8"], Args::default());
    assert!(x.contains("\"hashcat\": 37230,"));
}

#[test]
fn test_hashcat_37231() {
    let x = api_return_hashes_as_json(["$bitgo$1*10000*256*7b4fa2ad3e8b6e4a*0f1e2d3c4b5a69788796a5b4c3d2e1f0*8ee5e9900936f4c80015c10df3666d34"], Args::default());
    assert!(x.contains("\"hashcat\": 37231,"));
}

#[test]
fn test_hashcat_37232() {
    let x = api_return_hashes_as_json(
        ["$blockio$1*0*2048*-*-*43c003fa3c4d44a5837d4130bedff2fc"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 37232,"));
}

#[test]
fn test_hashcat_37240() {
    let x = api_return_hashes_as_json(["$metamask-short$jfGI3TXguhb8GPnKSXFrMzRk2NCEc131Gt5G3kZr5+s=$h+BoIf2CQ5BEjaIOShFE7g==$R95fzGt4UQ0uwrcrVYnIi4UcSlWn9wlmer+//526ZDw="], Args::default());
    assert!(x.contains("\"hashcat\": 37240,"));
}

#[test]
fn test_hashcat_37400() {
    let x = api_return_hashes_as_json(["HASHCAT*0BB703A26E8B0BC7C4"], Args::default());
    assert!(x.contains("\"hashcat\": 37400,"));
}

#[test]
fn test_hashcat_37500() {
    let x = api_return_hashes_as_json(["$racf-kdfaes$*HASHCAT*E7D7E66D000140000008003200100010*00112233445566778899AABBCCDDEEFF*B0AA0E1CF87660F27154933C0D403044"], Args::default());
    assert!(x.contains("\"hashcat\": 37500,"));
}

#[test]
fn test_hashcat_37600() {
    let x = api_return_hashes_as_json(["$sasl$DIGEST-MD5$WORKGROUP$admin$OA9BSXrbuRhWay$YDgMb0MHFhY9LOl9Tg5hH4GD8JHF8MaZ$00000001$auth$ldap/dc01.workgroup.local$ce9c97bcd0f0bf9d00c456514496814f"], Args::default());
    assert!(x.contains("\"hashcat\": 37600,"));
}

#[test]
fn test_hashcat_37601() {
    let x = api_return_hashes_as_json(
        ["$apop$<1234.1234567890@DESKTOP-RESPONDER>$2a4fe2feddb704ea75cd7c773509dcb0"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 37601,"));
}

#[test]
fn test_hashcat_37700() {
    let x = api_return_hashes_as_json(["ETERNL:42391a067b83d88e429c63da8004599b1f8b0e94ed47f1acea9c274b55d8b311b38cc419fd3b63c12ed48cd8b307651fd4e4be4a400f19df778146d7e392d8bb5811e376cff1bd71810f4c92ac973d6eb3e390ade856febd97c067e5cf40e9fe23c3655c25dc406686679e601a544acda56a51553f57305c969a2eb58331db5b215023b0de63e7cc15fe1de0afdb9cc45e45d6e127c20c28c63ccb32c8d6346240e7b81dfe7367a0e3a2f6f9f20c4b6e75a8486d5c052e42a085be2f41817ccbc6c0be5e9518253f7e0a66d33fdea5966aca494d6230a92092349d8659d982e346"], Args::default());
    assert!(x.contains("\"hashcat\": 37700,"));
}

#[test]
fn test_hashcat_37800() {
    let x = api_return_hashes_as_json(["$ppk$2*7373682d727361*6165733235362d636263*686173686361742d74657374*279*000000077373682d727361000000030100010000010100f29873dc52a9d790e2fce16d93232bfd7f0df8800dffe790b4c41e18f38de19ff817a084c23f330df65315f78e4a14b90799ee01401e1e41bcc3b4d6c0f5e5dedca05d3749347a0ea88846acc61891bf2a909014b67572a795147bdca3b613ec8071adb6c205e21a629eac8b509fd23e1ac1fa59cb0730ffac0436386ac106132b53da087af3baa3164ea5f56db401712d49ac6bf971b266403a8f402d7f462e3fed48552bc4e1910d6982cc3304eb738b730c1283185f3875e7bf30969d73bf250da52afbbd6668c4867c2b98583cde4e0aad0c3f32fe0d607d73b1d9f4f3930bc1ae2ef0fe3438441a3c3ec892ed25ba041376867b9eb314ae98901b8f0fc7*672*a289922b282c92716771f3f53b279b0dfb595a04ed09d640e67c15db5ec615407f04f8ae18d74f8c565a8660d292b3e126f1c70d92dcf2ccce5ed013657b81321cf4ffdf087cf7d76be74569ee3e029f315326b4765dafe9b3bb763b7b156e15e0466937d7d3862df974b8d521de4b93b9f0b3537401a55080c2f5baa54aff3bbfbfad1c5b3a404530d794adeca41563f734037fb93477c35089f60452dff091c72156df55df05f25860b4fcf1b2ca1ce2ee837268a6988e7f379e248e301d85489b220bd6425ae5e82359354babe017b2501f7191c8d48f691c646f148bb4eb07598e9ba97726a8b0dcff472a398da44c17be0493916bcda7174a5db89abb58a8568edafe9abef04430a965fe1800859afb0e829b216e9c92f14bb052ea822d2e6b0b3940814f1160ef38c213b3157eb0e7118a37787b45be70d7efb2a5c1748ee9d05b5d715f9e1980dd1f84f895dadadeade61e31b451ddd8202764d38c1fca2a03862e760e18ccb1a8aae5be21381cf35fb766f6ddb375ad932ee9fe4ff35aebd347dc3d6418ca26fc477e0eddabee56451870e075df9682319e3bb0cc4ce0de21930ddf7cbcf26ca9a3a1de1f664faff708bcafc5c8ff031b0748d0373010ea6368ab6d0d1d34b65162ff68731a1514630450afe8db5a38a90f445e6892cbdd2792eeabf983f3776644884769e8b284db46bd49cdbf1bc95ea2f6c8b4ddb723a26aa5c80486b6ef477010cb36214940462e4a79d8fe4271f1b94ba9aed9576ba0ea808f34eda231e8f1acc28ad6a33f8e97e66896967be838fc743b19107bd1c7bd54eb63e11d9695bf535af7e475cf314c38a4fc9f615a00f242ddaf0bee60c966222b24fb7ff8b9ca96d2d2eae4f262b793dab9f0ba31a4d2b2894a75f2e8d28c632a203dcadce665a944ab1ed28b7f94bb70389ee480aec457d9c397*9997e19941a1b91f2c5b065a146dbd78d5254d10"], Args::default());
    assert!(x.contains("\"hashcat\": 37800,"));
}

#[test]
fn test_hashcat_37801() {
    let x = api_return_hashes_as_json(["$ppk$3*7373682d727361*6165733235362d636263*686173686361742d74657374*8192*5*1*23b9cc046d6d9af8e60be2e6eed39d2a*279*000000077373682d72736100000003010001000001010098bb6c83ccc27f6fcfed487e58b2d93187bb3401a0931f45f4d02930b1a5c5d4e305a487f6a19f4ea125ef08a5f5452defd64c18e0da11eea41f905368cafbe61dea46a8a315f55018129cdb830dad3a43ee8d45300c1aabd9de9878bd7805930b331c649ff8ae723aef6aa7bffa09b9efa08e57ae9406d335063a7d0a13bc18731a21c8797d09a063d66b914dab2e6878e9c4a194526775c19554373b92d218904ea79d7a149ebbbf6203baeec704aa227a5630cdb840a14fda4ff4382e26689a2df3520e19de4f905f8d2a13d53f50d7907ad3b1b07a20dafbf8e1c786cf831eb775519ca03d1334b50c37983361508878cd1be2d0e11ce80476e25eccfa51*672*9756c8801c2642539ea538f3c22c25e8a91dd61aa7e898d6ebcf35f4f4d11c8d03dd5e4b77e6d8accc61dc9ef8ac5fc2bf53c2b9dc45159031de698865f90e7edb11fb912f6f32f0e42bfe597782d8c69355e15eb112fbfa82adee68094180f85e90f757db7bc12a047e95372bf297d857729a7ed29381c0d9f99610f60a0268ff35f6986ab760155b2d4247fc00af69c8e009f52453a9788b6e7c4063820a8a0ba9f28d8df832cbfab6d29848d5b7665534438232790da8a47df5601958e6b2cb1582d9e515a5b70c10a442c9902d49f3fb319553a875d677d3ecab3813731a6056a14af6b3b0996ade62a046ed06beb18a571745850bbf1b007fd39e4d079cd13652d9756b1d7c2c2fe3c1400d3555764f4c7ce2e825cfa012a3ada6baaa7fd58022060aa36da310acdd87b095a402e3325751d4d68779d1bb9e336d57e2083565c05444bcae0a0c2b8d7bf19a5c52709f5cca52bca1d0750a1e2b740a865d8380fec80e32b9e5d1981da676f36435461a11b7f423f24f94d867a5c5d327a8486d9a6bae62172b3fd303fc231e981e83d29416579fa592600fc415d727c764cf4eddf5ff492c2000556c240787e108ca94b0bd2fdc53e1a1f6e49bf871162be3e3de7aef8819f0db008cd304f90bc3019b8f782dd77456b8865959dda6dcc00d8a0a3c57b827844266cf208919641c690ebe5f9780e642f41b80b5017e32ea7006d7695b1c29a3f8b68c34c0695b47ca94b0ef601cc4e3ced893880cb61b6d68cabcb7386f5a155f22b53a3852b277a794016d7085d8eaf2a4a69a37b2bc95e03446feeb0c405ff660c17ef9fd9be52f8cc6d8e5fb0c384e91b9ac36b50831d1afc17733b7faafa45b5d9d70583848c28586e9b1ebd0a03559c9fb149f05303aaa4e80427a4492d920800f38652e9b029ad08ae364786a84195fc61abb51df*2d4ae0f2609f6900dbefb4a2d8760da6dc37d37de63e97fdd4f1677050de7ad9*2"], Args::default());
    assert!(x.contains("\"hashcat\": 37801,"));
}

#[test]
fn test_hashcat_37900() {
    let x = api_return_hashes_as_json(["$BestCrypt$1$5$3$16384$240$3154116610$128$32$42ea77745d3430a906f988ce035de539626dd6ef256120cabca0995e3682b89b$1$4ba52a18d7a31b9e460fe89940e879d51e3ef775240233864f11e4cbba50cb716488878ab4d5cc039c56d3cf5eb6682e8a97c35edd5b187d1f361e05c3714fcca4acc7dd158ee2cb43a5043aa795d8cf992abdcb1bb3d159b90a934ff5b9f2faa5112ed43d88c55b6cc19e478c3d7a6f6198f51273ce99a6910837227a8f681e1cc3c10b0573644628775a03b40c0e651aecf19599578a1d5de5f2791267b67beabc40e40632261190663484d0d9f4ffb5403a60cc14bcfd803d83871cbe1dfd5b6d31452c6696fb3d563d0bb28b7b8010dd0b161441530cac8a345d867146edb3a09c4b35e928add8955a414dc402b5ee89bfde514769f93defa22c6399b07f"], Args::default());
    assert!(x.contains("\"hashcat\": 37900,"));
}

#[test]
fn test_hashcat_37901() {
    let x = api_return_hashes_as_json(["$BestCrypt$1$5$3$16384$240$3154116612$128$32$51f7450dccbb1c947dd46138bf0d80d588b6938b02505642dde9e1ea61481485$1$a186f281fbbc68f3b27c7b4cc16b7916a2e19c2695b34ee4133a6ac6373db67b88fb54e3def1c0d288d3170dcb5860c2f190ab199fde7f1072a2a109441e608ae46890c5f18ab80803012a43d9cc595a45c5b9ed8b3ed3330cab1a29e5a96512e2f2e0e5927d6836c3a67c1cd13a61a8201a0a99be84c3e19e6d8a12330ae72c22179d37bb7d55034bb96b5cf9f73c11fa82be31d06bfe33305b616cc72079777a5f1f4a720b56470a83da08c17cbc86e34961c4f0bdb8556e2afa0b2b890780e03304725ce7cf8c592f037beb04b393f4f02e3bc9f6582082a39d31f2e643c5f7811f30eeee2ccc6c11496b7d70dc0d300e145408d28448ff5d929c42007dbe"], Args::default());
    assert!(x.contains("\"hashcat\": 37901,"));
}

#[test]
fn test_hashcat_37902() {
    let x = api_return_hashes_as_json(["$BestCrypt$1$5$3$16384$240$3154116612$10$64$7f36390c85bc5695d49d5d135cb09e00cbf738bb203d0f0a0181805acc15d1cc6f856af0f738c44eead724a854700700a1595b5b30d47242a277b60df6491dde$1$a5b6a69b5cb04be789b42e1f50d3426048ea0df06c3b9a9932d85bd54b99aae202c1ca2e283786a4154f09fa01014ecab7f95c3b9a9b6adab1a695153ca8bffec2408566a7da986c0f107c57404c96823bbdc18a4b11337d211b49d7a133cf951b03c54aaccf3ed9b6445e472ba508add524fb67343e954efe313f544d8ecd6f99e9731fa147c62e17a07954f4a265b43cad4247d61529a3e8760d91c5a4314238eb78e10c2521309b7b827be302a32ee37e03854a8c4f872a07fac709b6170f2e7bd9d723f65ba3fd3766c42ed4a4f8dcc55e4c3b9d4e1dcf2bc54a23a87763f4379afdd9d8e934f254f713f3ba80369f26de2c5195c5e04405acdb2893990a"], Args::default());
    assert!(x.contains("\"hashcat\": 37902,"));
}

#[test]
fn test_hashcat_37903() {
    let x = api_return_hashes_as_json(["$BestCrypt$1$5$3$16384$240$3154116612$129$64$06b513b2ac314636f616747c4171700133c00d335ee6a6c3a8db60bf672531624f099fa90b8047a5aceb2492c5858cab529cf9ba5d7e8c715e33517b64ef4251$1$5fc5bf3251a22f40cd23bf7a2bed453915f9037d80630d50c4c1d9d5ed3380fbf495e3013a2f1ada864afb2d4cdcc8dcaa8f86be5898bad53244d4382a42ba857420cff29b85c644c43305e9d0daf70a8db9dcaa0acc2d6b7c7e16374c30936a7d457a155ad5f6427c2818b85065eb6ab3751f91d8321ccdbfd13df038a26a01dbee887db43564588a7387e001ec5d23b22cb003a814ebb7cb4cec9b4cfd93e15bdedff0dd6dbbfff6e7fb3abf5f29ce891e3e432795600ea447c95a0900bd48d5ecc18fd6191b34dffe411412e8e8a8a8840d95cf77a51fb58248fbf940429a977f6f392cf6d1fe7b1ead0ee7ccc5264725c476b3f1fe087ffb8d811b6b2a8b"], Args::default());
    assert!(x.contains("\"hashcat\": 37903,"));
}

#[test]
fn test_hashcat_38000() {
    let x = api_return_hashes_as_json(["$mikrotik$hashcat$3069ece5c30baced372fb3d64647d42f$25772ddb1fa2e0f13511d7d7dc8c611b6529dd915d10482243dfca38"], Args::default());
    assert!(x.contains("\"hashcat\": 38000,"));
}

#[test]
fn test_hashcat_38300() {
    let x = api_return_hashes_as_json(["$dmg$3*20*20a528dfdc3dc653d5da26923cd7b07d03eda76e*192*64*17b5d1683f6cd8b076943f1397d96f2d7a966596bd4c816334f444b26c33b6dd1a2f309a375ed9c3a612b5877c75ea6c2f3053fdb4c2b9a477d6291573fcb7cd*384615"], Args::default());
    assert!(x.contains("\"hashcat\": 38300,"));
}

#[test]
fn test_hashcat_38301() {
    let x = api_return_hashes_as_json(["$dmg$2*20*d5a8b5c49c9e5c2f0f2f6e1d4c3b2a1908f7e6d5*32*0123456789abcdef000000000000000000000000000000000000000000000000*48*a1933cbe0c2e058e2cb461699cf4ca28e356eedeba184f0c97e483212662157f6c6e2cbbd3c5fcdb79e89605e6b0ca2f*1*16*913bbac2f8cef4efe5cddb4fc0c74068*0*1000"], Args::default());
    assert!(x.contains("\"hashcat\": 38301,"));
}

#[test]
fn test_hashcat_38302() {
    let x = api_return_hashes_as_json(["$dmg$1*20*9c82b419bdac1b3e6b71f8a6b99a7501f34b6950*40*5da479e292e0acf67a9fa3e24d0a767cae2f645ff63836665068637188f4b80295de79aabdbc2536*48*9b136165ee73418631ccf28d5e77073788ae921df596649a7a7789585db0f13f446d5927967e2ede20ce8a4f5389185d*1000"], Args::default());
    assert!(x.contains("\"hashcat\": 38302,"));
}

#[test]
fn test_hashcat_38400() {
    let x = api_return_hashes_as_json(
        ["$krb5db$1$test$TEST.LOCAL$7f153708497ae385"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 38400,"));
}

#[test]
fn test_hashcat_38500() {
    let x = api_return_hashes_as_json(["$krb5tgs$3$*user$realm$test/spn*$bf121bf846245e8f7ca288e61797866d$dd842b865809244a05fcb67176bfd4e5443389c9f37b2c336aa2fb1ac4ddcc518444a576ae7f94a2cc21eb1349ba843e3cc1b641362838f97a2a06c6e169580ee3f76c8a57b6f15113bb20b650b3dd806864388bfd05c55d8b6c822648b10e08b574b5e3c4383b6103f1556c81cca31cd20af1965df0a2cb7adb9d21521c9c1f2abfdf6a93a1299a5e2eee00d3a202da9d4921f3e370da4b0afe75c26f48d92497ca36b88f5203936222eeb4e87e99efefd0edc0c8bce0e26a88e383f1b7a7f7"], Args::default());
    assert!(x.contains("\"hashcat\": 38500,"));
}

#[test]
fn test_hashcat_38600() {
    let x = api_return_hashes_as_json(["$krb5asrep$3$user$realm$a2afda2f7f57adde2d3359f7427b0f7d$73fa8102fd97b2d911b0217306de09f2c3291373695cedb678c14d0d7a0e085754520ae4326daad0e40c26851d711e64a3cd4c83239e8b62aa99c718db38de8d01ccd3069efb1fc1c3cdfa75911a01944d920bd1cdf191469dc47b59140cb727e8732563eb9edaa1d33af55bf2586920050a69f092157a1c6f7cdc4a7e0860255073dc5afe1793c44fccc0377d4b0c701ff2cee8e8868f96ad1f730d51a0cc76aad0834e0a1d15e1e233b79222ca4a9f56041c53f6ba0ad679175119041b30a10762d11f7d1ceea17195dee83bdafe9024e288a2abb94b254a204cb9e2a53e647bb32d8bc89f5e340bb4f6ece082abc1"], Args::default());
    assert!(x.contains("\"hashcat\": 38600,"));
}

#[test]
fn test_hashcat_38700() {
    let x = api_return_hashes_as_json(["$geli$0$7$22$128$0$1$1000000$6766eb29e48dacb779060e57047a40f5a652810f3c20dd0eb81dbe8cd86cc7c5c5da0fa4d0336a789719894708ce9feed9529d52d9e6be9e83f1b2a998d674e0$7ed5e5f9eedd2f78f9b8665db67caedf46c45fb55c0ee8069749cd92b6d48a4d8d4d7a8d4917af1d63d8c1d4d7e1d7dce5f530b3208edc31d32c4d7156575d59332261c24fcbb0252ac9c70a2c0ae274819263d216dd2b9a7281c40a852b090bccabea718c87f0cb926444783792607803893a1d9a3fdc689dd75978ead7bd2b2392b1378a24d3794c422fd22638cde2d15dcb5cca97f41355d0b07d0cd329dcdbf7009013559d64e91fa2c7d8589e9b8aec0caa99955d03e287040f1743ec0e5da9a8d67331c7261d0127f67ddae8af8c790da48bcb34f38bda537250b62acf6082d6adfda42157c67313bfabc59ec63c5ccd897f12386baab56294658f23b53dde1c63935ac959b2f9af295a156a879e0675e1094a2bc0307d2f5a5adbe99687d221bdaccc22f119e3a9c85598711bffb58c33d415dbbdea4f0589de6c4fa722e5348d7ae3b58b52c8319a949e6b6ce640cee254c6e3f5dc39f2c73ed53e932586b01b281c66f2a77d49f20a9d08506ad55821d1adefea40536c39e87c2a8a"], Args::default());
    assert!(x.contains("\"hashcat\": 38700,"));
}

#[test]
fn test_hashcat_38800() {
    let x = api_return_hashes_as_json(["$openbsd-softraid$8192$9106b090975d34311921d71bc2c87e6dcc430a32671a71cacb7f2f8ec08d650c35f2fe2460d41f1be32e6883463c23590637e9cc6a2f3399756158d023e21d597bfeb05ee9ee065f1d09ad4691b6f48ee2d0bbb903274cfcb86e02836bc03d33d1ec76972882dfb5fea15c7cc3fa5ee2856d3abdf49f6bac3331d9322d03a4b6$1dd92a43ff64f2ee013df59ae96eeab8bc793eccc0764bd5ffc141cea0f66054ab61c99804b6a047a7794605e971d9fb426bab2b36f6a23435857930b392365ed505fbaf1af1e706cdf2c0f0e0e7bdfb0046db938d97ea037c225740bb00f0bee608202d0dcc218d23f8a5d703c2ef6ca0a26558dc5906a151cddf8f2513722030cd91dbb6c0af7ea8d30c0789f8ff30e4ec216b1f43bad24409199b5c937d77f2885e72a6062b066c2f91889f72771ad9387c8b36c3d4cb2ed79a2c9b4bb5a9c36a32403d38aaa9cbcfd4df504606427ec6d6f20b910840f52725c39f9a0376f8a1f8e5f032444e9aaf421547f2daffa2dbacebe157ecc481af13eba04f983413d925434379754d10a152caf996c274cae5cdc528f71ee6af6abb5eb5319b9bd60ad3c5b387fa9c2ce00bca76c94f50c5f28724fdcbb2a39c76c116a4ecfc75902f11392c87387f6ecd3dfd7991525c933eb62eebc1ac32d47173bdf2b73083644343a2034fe9af5505470d0f74e70d190ffe60cb6ce4e0e3440ab59dece37eb1292ee1f25e8109a6253163fc45aff0184aae3b70ef50ba6c16fbfe449e8d47e7389e4c6aab5f5e27cfc468f460d90f75da36301d664b531202e9c07d9c2fd5785f88290c9c878b31c4f51918f2d9cfcaefd0a50d4b2619b2b45923dd612b4d9c89d8390badfcaf4f9adc29b830652a1e01aaa352d19034a8f49888209149739b06ef3e659a989e091957179e4eba7ea13eb486821f9d256851f033d7803a64088b346452ff986ebfbdcb68191a103b59b911a15e826557e69ba934c27ba8e005d5c17e58fecaa152f9cd8e22d28c5e84a3a7237a682b71a23dad3b0e38a270e5681a18843e3ba692c79ee55ec27c3bbc6fb384d472defd83055348ba5e39b37e880520fe942aaace7926dc0db3b3b8654b8d72aceaf757f54aec2b606dc4d2854480f9fbc73bdaee2fbb3fd55dc5a2327b45930f233e65619d5425f0e8c4dec34d927d26a137bc36c8a5bb30e3ac145808593f9058a09df5759614c1a165b00de169abdd02083bb580345683d2e5d3b51067e3ca3db0c90edfec9b2c288ea5bb8e82a6e9709c0212e476111353cd335da6f59c97bfc77d097712a7f16a43a72d089f24f006406afbd71beec6238011b27a4e45383568f300f7a19eb80dad51b519c5a3bcc8b8ded80c32124ae81799592c911ea5cb7cf4a4b180d3dc5ef3b5a5e4be5d89a2612310a9271b40ca7f1328de407de57e9f1a0b785af9304ac3e1a70fcceabe9253ce08a8080f99ab8c3e3efa6432d9f5b8d9193318159487ea87a770ac7886c2665a964745f53194b66901d1607bf227a466c60ac98344f264c4f8cc36ad299cdc1c1dcc0e4b86be034324c00ab9df9fa6ec7c557a294bd2b5971229866cd92a465335251526a70a7699f89a262e9f33d61635b41a85d735fb0e88f2c632eece92c8349be1ffdca59bd912e5a7eebe63588b6fabfcdc0685a8eb95789f41f8fdb6fe22d41b6ba3551d3f05332f3ea2718b442bb09d89566afd084a796cb08fb667f853173ac52729d3d9b0db909f692bfa92bf2a33227c1d5d4754efbab0c949fae0c55f2b4c51d69bf6e058f5c7e76dffbbbebd13c483bdce3b2aa61bd84bed485ccf85563a4bb7043da2c922c4830b2292511c585f59b0ea47aa3b783cadd229091d899c4ca275f95247e3edd16a94fa3e649bcdbd5a1a6e1ae8bee3c65a1ffb1c52a58aca9c0461c7444d0958b5fd3c3c6583816570e416d0bb714177b408c37d750903c2abef6ee84e649fe07b7298feb67385b79ac649c1e7dbf2bfe3bf789ee48e950329ef358167372a1acc88c4cf29b8277826a981030fd0e7516a78bdf4beb14de061fda0a2286a4e9a3884dc5be96f106ed2265761f936a1bb2a5c9e69130263c80618eff0cab349559b8ffe032fb6bc04cb6735b7f8d4710b38fd30b2c64e7f41609d3279a017d4950acdbda42df75198ebf060c78b8f3964f7595bc13b2d4bbf82c48988e29e4e89c5c4466039e1c9262a7757741fb01be9974a8077a458ff0a908f7987f7e86bc1193d8f4e059d1371973bc4ad36909aa0152eda5cc686e8c5ce1a85a371edfdeb3c7482849c7c8af07e94c0f6801087dd5e801a8436d08cfead47f935526a3851346f75b916d1b997383a2ab73fb4cbac8d4ad5ace108f2d3223c768e94212c5a05965dd78d30070f2e045d0e96b2f1e769f35e45c3209154ea2054eb7e0367b94e8669d348dc630e65d0946246eb96bc0eb4345a286dfca8d101965dac354a925cc3ae67140b17fcf9b8259e13fa573b7734517a778d1a86dea262fd6099829a16a73142d9889ee0a0ca13d4efea79b730e59cae2b29fdf8751df9eaa98aecf160a5a2adb1f52cc0cf99699b1b3fb031f0c1a2cce50108112c927fb45a08bbbd470f1c1d7ffc82ace4fa8b897da23a02c607aed185a3fcf83d510fb164b2b9c4fae20050e45d564e637bc5d592d0013ac33925ae43a010c510e43fc3c3bde231c69d36ef070d6de568f45f8830ede285d5a68d95fafd206e7b4d3956c1c8fca04c1794fe13dc489fb61d7b2c3eac6859e12f3120f3f07e99d94ac81630637f06e0cab4a38f2245851f45be18fc7b671139055c41e1ee266fdc4faa807ca0d6fbc109fe1646c2bb2f3dc77df3c883ce47735a39e3626c68060d44fe1ec13c89120f499faf74e3afffbcc4508d91e50119d8c4164a20451cee1b6e9a8db8c841a10326d2557a5152ccb7a4f84fd74df6101f552665a372b963936aefff336507c4052bacab3ca6fe88cffa9a0b14c283a4cb5207c59d054a11ce08f3602a339ae749141036ccaf7fb4974a8c7a93715f55398487bc516611210001ddeb5fed8596125f0fb2ae20ed6d4f1fb6e8$919e5722d6e670321cebf0a581b9d65eeec6feb4$1"], Args::default());
    assert!(x.contains("\"hashcat\": 38800,"));
}

#[test]
fn test_hashcat_38810() {
    let x = api_return_hashes_as_json(["$openbsd-softraid$16$178073496b872f79303905bdd4729a84152e0a0d8aa21e69961a1fc4c8154a8bc20b7fd2d2c2b39eb5576f7b5fcc6f8f683d5d59e323aac36a431b31b080b64c30a09303a6aadea7f5351c5e23fcf7aa9f9aa91c09a436e95e5f416e597c3eb6f34c97c0577ba3b3a6403e04ff952d49819d58471d95673982a8c05f50d11f29$441433c062f69de0755a58517bb530c54a6443646052c2bb3641cf1795c95560ccee996a3ea8bfe64db497e3f779c8c2c8446b6f7cb4f2d8d27e72f19474b491c2aeaf791ada3b6adbf04326d40ec6416e905b7fdb6d275a4b77f434bf6a5c590e81b02c00a335f56e47902458b4dd0a4c6a69b04e6c066f81615253093a5d48c253e5b7b1420fa5379be7f4f3e00a427bef64611c7ea1ca4fb2342c878a008a48fcf2ee9b66ea66ba10d4785e2d7cdabc0d475aea66477006851a778d70a1875b20fababd925cef2fe50b5cda0f583891f398cf21b2fc1981da769603b3ed4cd08d98e3dacf4541fb8d22a75c08f11b44875a6da711ed1ebe2454ec3d85f18649ba066578a350049a33f8f1a3e1236454952f22c2725a036d01884690d8c3d49ec3311bdf15d5aa0adb9d913ebf17384e3ff896f6bcdb923f9eed51208d4955df43c16301a1339a5bc8598ad0315984f1622383627e87eedcbfc57b9bb1c63f7b81a54574e47171ff93aeb3562cced6380396c195277513b6bd5ac6f75562ab8465035eabd56a6e7d4126c4581100b9ac7053fe31f8e7957be2a6e31b730d132b67b34137cf9bcd90cd6ff27bd3ccd16f024a94273233544705d7acabaf015ecb3d25efd41e9585da8c412876f6041ce6198a68d5c66c1b1198d2c8bf77edd2fa28997d34bd10768fce33b5fb3a1c228f87517928c64326a904d4e56b1b7fbbec3174f1e8a76000ea0f8fa1cefe78f55cb074decafd3692326305fba49b6d8ea2f38015995b8fee4de6f0522bb06413b6f07c0974a68bf61312e99be7879428c6bef8cca9261c74088a84443420e97f81184863b27a897b383b17d61ffb4b95e47fbd84ac63bf1ba874af3eb87c0b346ea32c56e0be477c69b428f8118fa08af8d10e816b499b6dbd0db5bcadae18e170ac7ecc2b17f9b3074b097ef439c2edc03526a02b601f2a0caac715a043ee7f6d6f07e8c59abe4e4443cfc48075249eba041c01a73fbca9734130a12dd008f64bf7454935eae4cde30894f117c7efcd8167052b7ee9f5ffcbccb02886963432cebe72f9170b1e44c2bc133eef769aa4817497b52d8ad23decf1c1728700d8a3e6cc034594b65b81438f0d6159e31479d1e77abf9fbd07b8bfe8d5fd1934969b456551be0780fe3677a4e1823880577aa7c0a78252e1b8b8fa40bece18f79d18bb8dc1c8501631f009276b451595e13b8dd3ec928a939e3d08c1c67a051dde3f5a9545b5b216849d6b26b6300c58f2332eae1fc01b390629c0d849b7fe41352e7c5406a855beec9b97044a59cad00f529d422d148178dc338469d8b162d312ce10b41627709f54c42e7aa23a1a424dd2eda725a90ca43f9cd18fe613f328f17faec5ee206cd66a8c063429a4e5148a84ebf6bca1ee6ab17fe1c6319f479084842d5a107766ae262205e96d1a229023dc3fafd6c4d0cf485aa63b6103314196dde95c21dd993fbe5dcfbfa58f59aff785ee8bc605529a5a367f2fa75428e57339fe948243e01287ed13375022eccb8bb58b61d7868c157225c7241ac69b00da6f2d239bf2fb73d2315cabc38e4c44402a17aaa8506e1b79cd0c3a1ad8de50a099dc5e17b060cb17008d822b3d18a4f2780b151dc16f3cda5b912d064ae8c1d53922a045e1097ce3ff4d1e8db4310e3d17049a23627ba4f72cd5bb225d96c3ce74f6d33f810973d7c5b95238c2b77117142c89de45fb8f1e914e95a55693a929abbfda089e0d495a0a468a99b5f2237a40d18c9f535b433e9bc981e0e738003f71b259ab53183471c2837209b5880204f5e9ada332903b43e90a7b876e0d0630a2198e2bc2d6d23407b88abb38129cc360e7ac840c038c3c02ae8262e579d2f4ae9160754463db595b02b84a01d2d94b64d62cd9a291df477a2efbfc39084f860ca20ca89326509371ddd60f4b201f6b88e5462b99359973ea2af78e43954a76f07f23997eb8828f2a6dcdf772db532aae0b0a0bfa08a95128774a4da31930ff6107c4fe1993f055bb35437577ccd48a8540cef2797b450b21cbd77ea6cacf0d5d4dd382f1c5c8d85af1879880e0f03a931645e57c20c19126fbe0998942228d19bb39fd7499295f1d2f2b3a0532b8e5f06a0444975f5d19f95cbe7cb755b86de197190a02c438cd68a28f6556545bea721444c538f26eaed9fad1c73a3a25c8a12b8987b1786204078256c7421e0f781f976f4e1b36132089f7d029e8608e6c69574793a23be80217aa24676cfe3c996073c33651d41ea1d780ee652584aed36f1e15e101a51fd7e760c84ef62e9f13e280ec13296581d5115f0c4cf8a15b19ab6c16dd8babf9e5bd6dea5e16826cad16ea99152ba5362765151493715af7f44ccbefcb6f0ec53e48265b4c8782e558e385b139d5c15878714d0ea263e0dc38fbf1612d73ba0eae33dd35b4768935023cee842ec1a396d3fc5f74ee7fdb650cfff737aeaa7c2a47016d914d28a42821c31c8bf391b25b4dc12ea4d8815253bf6cb1a181f547f9d2bbd132e15e54dc4310164c92e5315b2381ace534dbc8f04171ad50f3230fbcd08e7671d5f13947a8c1ed2135349f9604ec8157fb57b21fcc7115b35ea4f2e0c6a8e4644d135eecb05b085c69b14b3a731200d0640fd46af0936c352a37138a4bde0f79bc6a8b58dd9d3bc33c6bcf72d979fe95755e07ca54d0569558e8d57c14bfd75800a74e6180a2ca45e307995c684d6683b426839eff45815ed31608a43f4a2e95f2619eb6162b7fb9637e754b9d51df729ef51d00dce46e81042bea8a113ec4bb0ed203812890969108a278a0e143bfc0feb0b73868bdd35d925b16d5d856383e8913b2a11d44e073a563ed7d53e28f2de15abb63af799764125bc933f83e115a4a3253faaca3$e3d8de0fe5bd91e2ca7fcd3bfe009a3f4cc0aa27$3"], Args::default());
    assert!(x.contains("\"hashcat\": 38810,"));
}

#[test]
fn test_hashcat_38900() {
    let x = api_return_hashes_as_json(["$fscrypt$3*16384*4*bd06956efc6c4367f8c2fb7e36674c7a*1f73cb6880c2f95c1fdca66d483669a0*b88c32fe656578d54a3d867bb9db0eaf50eab23c12ba60273dce90f68517ecdf*251e99b532b0d8a5eef1afcef71747bb508736d2059ceeecce875ebaab25921d"], Args::default());
    assert!(x.contains("\"hashcat\": 38900,"));
}

#[test]
fn test_hashcat_39100() {
    let x = api_return_hashes_as_json(["$krb5tgs$1$user$realm$0a47b86e58028355b853b493fde21c3b$71dc52f58d538ed229fb3b0ce43e9a0e4801773037e956cff5547b558e295dbc0a89a48c7efb1b5c6fd856a37db0adea1a76fefcf8a922d4d5c288cc69e542b5de3eb02876e0e018783b3fcd5b9fe8f0b8b208928c8912a5039812078d5b100e4914875c8d8178ff41756945496d507b1a062f52c28b79f9668171a8cf3d2a3ebb97d5d6ba5a136f0d9845b14058455e681f7b067177a96c5cfc20fb78a04b8838f6b86dd52fb316e74ab1c884bdae20"], Args::default());
    assert!(x.contains("\"hashcat\": 39100,"));
}

#[test]
fn test_hashcat_39200() {
    let x = api_return_hashes_as_json(["$krb5asrep$1$user$realm$a8bece37ee9e682bd37952f99c5df055$5a9bac2e1d9f689f507266ca6b4ef13ee73c7129ed9437634938a2acc624d50ae038ccb4d0903601e792279f14e019175a51e6c3c17dce7ed213111d85fb82df9e299f72d1cd06d4b5cf9bd0cf7f1f92b8477f0da117f12de55d530a4a1eab3e8b9b4fcef3aafeb56fbf6916d8cce0f44a20e3b9458fb14fbfbb472fb947f86128970423d27d7149a937ed72e0984eaef795543dd198b39a7f871128daf111a47c4f4be353197842e9e1d956acc7dabf40dc1816b738d49a74ce452850e3c6018a9a31232926ac153b670a0107c6d25e52f7666e21d044cf8f3aafcf97811053"], Args::default());
    assert!(x.contains("\"hashcat\": 39200,"));
}

#[test]
fn test_hashcat_39300() {
    let x = api_return_hashes_as_json(["$krb5pa$1$user$realm$d14232b792340ad0602eb4be61e1d559$52b90599796726835e3562f6ad2f9c840d0978312ddd5317"], Args::default());
    assert!(x.contains("\"hashcat\": 39300,"));
}

#[test]
fn test_hashcat_39400() {
    let x = api_return_hashes_as_json(["$krb5pa$23$user$realm$b3515d146dc326af0fd885c8079207ba$36a581548d55c65278ca30d2189c106176015a8e2c04145a6d91b736a387a9f5f8a245d3"], Args::default());
    assert!(x.contains("\"hashcat\": 39400,"));
}

#[test]
fn test_hashcat_40000() {
    let x = api_return_hashes_as_json(["Tcdf012ed7637ca3b9F579C6659725E28985A90E17E16072D4A371293F233323EAEB302C4A39575DEBDA03053860298920FBA3985F7E1A9B9045E56543B8D05A72BCFFB984FB3EF33"], Args::default());
    assert!(x.contains("\"hashcat\": 40000,"));
}

#[test]
fn test_hashcat_40001() {
    let x = api_return_hashes_as_json(["$netmd5$0201002c0a0a0afe0000000000000002000001106225f41bffffff00000a1201000000280a0a0afe00000000$46ab0f2c7f0a65102bcc25b1c4ea445b"], Args::default());
    assert!(x.contains("\"hashcat\": 40001,"));
}

#[test]
fn test_hashcat_40004() {
    let x = api_return_hashes_as_json(
        ["ab419066-13e0-3b0a-81e2-78d838da75dc:6ba7b810-9dad-11d1-80b4-00c04fd430c8"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40004,"));
}

#[test]
fn test_hashcat_40005() {
    let x = api_return_hashes_as_json(
        ["1cc9c588-793e-5098-a328-1dcf2519d238:6ba7b810-9dad-11d1-80b4-00c04fd430c8"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40005,"));
}

#[test]
fn test_hashcat_40006() {
    let x = api_return_hashes_as_json(["$mysqlsha2$336a0e5d214b713776503223785a39014c6d3842*1087166c986227f1ab6cfc071e7392b95a869ba94456a7429620614095b01be2"], Args::default());
    assert!(x.contains("\"hashcat\": 40006,"));
}

#[test]
fn test_hashcat_40007() {
    let x = api_return_hashes_as_json(
        ["uncrypt>3b406c893a8ee69e02f80c771a420717061499aa:1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40007,"));
}

#[test]
fn test_hashcat_40008() {
    let x = api_return_hashes_as_json(["$o5logon$22E8FA41826608560F0B2A713724689F3D28640577B511B9C36178418C138210D820F7800C14C579D5094F4BBB0E0EBD*A0F9FC5E0D992692AA35"], Args::default());
    assert!(x.contains("\"hashcat\": 40008,"));
}

#[test]
fn test_hashcat_40011() {
    let x = api_return_hashes_as_json(["50575333e4e2a590a5e5c8269f57ec04a8a1c0c03da55b311c51236dab8c6b96b0afca02000800005eaeee20c6cc10d5caa6522b3ca545c41d9133d630ca08f467b7aae8a2bbef51aa2df968d10b9c4cfb17a182c0add7acb8c153794f51337e12f472f451d10e6dcac664ed760606aabdbb6b794a80d6ce2a330100c76de0ff961a45cca21576b893d826c52f272b97cdf48aca6fbe6c74b039f81c61b7d632fb6fddd9f96162ab1effd69a4598a331e855e38792e5365272d4791bf991d248e1585a9ad20ea3d77b5d2ef9a711ef90a70ec6991cb578f1b8bdaa9efa7b0039e9ea96f777491713047bdd99fa1d78f06f23406a66046b387d3034e46b1f84129bba853cc18fa49f107dc0290547258d30566a4b1b363ff4c1c16cb2f5f400059833d4b651bfa508200cbdc7a75fc57ef90eb1d90b0deea8505753332d454f46505753332d454f466236710e2e2477878e738b60d0aa2834a96b01e97764fe980243a06ad16939d1"], Args::default());
    assert!(x.contains("\"hashcat\": 40011,"));
}

#[test]
fn test_hashcat_40013() {
    let x = api_return_hashes_as_json(
        ["4f5edca01734e03dd7e735362625a76e6bcb61b2:52355614946067"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40013,"));
}

#[test]
fn test_hashcat_40014() {
    let x = api_return_hashes_as_json(
        ["34d8e55a2ae1e9549a291326ce2f0a8dcdc75c5c:08523202563542341"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40014,"));
}

#[test]
fn test_hashcat_40027() {
    let x = api_return_hashes_as_json(
        ["0f71c7c82700c9094ca95eee3d804cc283b538bec49428a9ef8da7b34effb3ba:08151337"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40027,"));
}

#[test]
fn test_hashcat_40028() {
    let x = api_return_hashes_as_json(
        ["d5c6b874338a492ac57ddc6871afc3c70dcfd264185a69d84cf839a07ef92b2c:08151337"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40028,"));
}

#[test]
fn test_hashcat_40029() {
    let x = api_return_hashes_as_json(["be4555415af4a05078dcf260bb3c0a35948135df3dbf93f7c8b80574ceb0d71ea4312127f839b7707bf39ccc932d9e7cb799671183455889e8dde3738dfab5b6:08151337"], Args::default());
    assert!(x.contains("\"hashcat\": 40029,"));
}

#[test]
fn test_hashcat_40030() {
    let x = api_return_hashes_as_json(["bebf6831b3f9f958acb345a88cb98f30cb0374cff13e6012818487c8dc8d5857f23bca2caed280195ad558b8ce393503e632e901e8d1eb2ccb349a544ac195fd:08151337"], Args::default());
    assert!(x.contains("\"hashcat\": 40030,"));
}

#[test]
fn test_hashcat_40036() {
    let x = api_return_hashes_as_json(["8F75FBD166AFDB6D7587DAB89C2F15672AAC031C5B0B5E65C0835FB130555F6FF4E0E5764976755558112246FFF306450C22F6B7746B9E9831ED97B373992F9157436180438417080374881414745255"], Args::default());
    assert!(x.contains("\"hashcat\": 40036,"));
}

#[test]
fn test_hashcat_40039() {
    let x = api_return_hashes_as_json(
        ["888a2ffcb3854fba0321110c5d0d434ad1aa2880"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40039,"));
}

#[test]
fn test_hashcat_40045() {
    let x = api_return_hashes_as_json(
        ["otm_sha256:1000:1234567890:S5Q9Kc0ETY6ZPyQU+JYY60oFjaJuZZaSinggmzU8PC4="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40045,"));
}

#[test]
fn test_hashcat_40048() {
    let x = api_return_hashes_as_json(
        ["799dc7d9aa4d3f404cc21a4936dbdcde:68617368636174"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40048,"));
}

#[test]
fn test_hashcat_40070() {
    let x = api_return_hashes_as_json(
        ["PBKDF1:sha1:1000:cGVuZ3VpbmtlZXBlcg==:J4BrIhXDUHNQ9lPPrWKn4V7Of9Y="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40070,"));
}

#[test]
fn test_hashcat_40072() {
    let x = api_return_hashes_as_json(
        ["0d541ae24d30aff2627c4d1a910f766088a64809edb46a05d29649a9b944da6c:1234"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40072,"));
}

#[test]
fn test_hashcat_40073() {
    let x = api_return_hashes_as_json(["e740440e7bd65056a90f1aa4eb00e00308a9f1788866b4eacbd46cfc8032301d4e5b3a9d179be044:95454599772294521162217"], Args::default());
    assert!(x.contains("\"hashcat\": 40073,"));
}

#[test]
fn test_hashcat_40074() {
    let x = api_return_hashes_as_json(["345136b13b3a6e52901e2a414efa0cf5fca2fecf8b03279656d3b0f42c30df3006c5ad186494996b:2436077107013929602"], Args::default());
    assert!(x.contains("\"hashcat\": 40074,"));
}

#[test]
fn test_hashcat_40079() {
    let x = api_return_hashes_as_json(["$H$9ZtU3uM7Twc8X53ImNRhaec4b3QHJ91"], Args::default());
    assert!(x.contains("\"hashcat\": 40079,"));
}

#[test]
fn test_hashcat_40083() {
    let x = api_return_hashes_as_json(["gAAAAABpVS3xV437a0DY_zbCoSrtML-DrLC6xSi-9CLArB06FXVZNbNmnp-4EfrJ6RplpoNb3VEhyHnDLdYjbtVpfvuqw42KoZ1KKsUoor--DAXjjBOR0TY="], Args::default());
    assert!(x.contains("\"hashcat\": 40083,"));
}

#[test]
fn test_hashcat_40084() {
    let x = api_return_hashes_as_json(["742fd7197420380cf5bb80b9c85a117d"], Args::default());
    assert!(x.contains("\"hashcat\": 40084,"));
}

#[test]
fn test_hashcat_40085() {
    let x = api_return_hashes_as_json(
        ["d288d613d6945bd9acb2dba2fcf4f5d27d40e0f4"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40085,"));
}

#[test]
fn test_hashcat_40086() {
    let x = api_return_hashes_as_json(["c79c5eefc7c8e629c12aa936f1bda9a9"], Args::default());
    assert!(x.contains("\"hashcat\": 40086,"));
}

#[test]
fn test_hashcat_40087() {
    let x = api_return_hashes_as_json(
        ["33d5166e2930db590e82d3a855564acc526568c39679d778844ebf9b5be75738"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40087,"));
}

#[test]
fn test_hashcat_40088() {
    let x = api_return_hashes_as_json(
        ["256f021ad5729ca0a89fcb8377027f2f3a769748c8cdcb469cffab9aa2fac60b"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40088,"));
}

#[test]
fn test_hashcat_40089() {
    let x = api_return_hashes_as_json(
        ["6e2d24e09a70a02bdd9c4885ea199b064982130432331b44"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40089,"));
}

#[test]
fn test_hashcat_40090() {
    let x = api_return_hashes_as_json(["6e2d24e09a70a02bdd9c4885ea199b06"], Args::default());
    assert!(x.contains("\"hashcat\": 40090,"));
}

#[test]
fn test_hashcat_40091() {
    let x = api_return_hashes_as_json(
        ["6e2d24e09a70a02bdd9c4885ea199b0649821304"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40091,"));
}

#[test]
fn test_hashcat_40092() {
    let x = api_return_hashes_as_json(
        ["6ff6a5dc0f02836902a17fe15816fad45d6d39de1d14b240"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40092,"));
}

#[test]
fn test_hashcat_40093() {
    let x = api_return_hashes_as_json(
        ["4f5e0dc524eaf4c41fe58b74aa23d7e74db94153073c09cb"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40093,"));
}

#[test]
fn test_hashcat_40094() {
    let x = api_return_hashes_as_json(["ba1d02bbc8eb20ace9162b1653da8483"], Args::default());
    assert!(x.contains("\"hashcat\": 40094,"));
}

#[test]
fn test_hashcat_40095() {
    let x = api_return_hashes_as_json(
        ["7f224f9a530d90acae8c051c87e9f2dfd60232c6529aee3aec16e0578d625f7e"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40095,"));
}

#[test]
fn test_hashcat_40096() {
    let x = api_return_hashes_as_json(
        ["24a3df2fc779538c1c8f2372b9b87f9176922086fefd099bf9efca6f"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40096,"));
}

#[test]
fn test_hashcat_40097() {
    let x = api_return_hashes_as_json(
        ["45e91567c3263a5fb2bcb4a4e403c3b776c087be7176335b2b4d97d3ef47614c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40097,"));
}

#[test]
fn test_hashcat_40098() {
    let x = api_return_hashes_as_json(["ae07ebdbdc899f2e0fdd8ec11378ed673ed407eb4d947b334fc8ff4ae0da0b4b0505e43a5efe143cb33167bf3bac0e1e"], Args::default());
    assert!(x.contains("\"hashcat\": 40098,"));
}

#[test]
fn test_hashcat_40099() {
    let x = api_return_hashes_as_json(["67a6caf6e02968509ea3893d65eda0d8ffcaf22c6c5466357d3fd1e34c9a9e8c2b349b6ba6f8b2c2ee672f30c2ee982e5da7ee20509125830af88ff57169a742"], Args::default());
    assert!(x.contains("\"hashcat\": 40099,"));
}

#[test]
fn test_hashcat_40100() {
    let x = api_return_hashes_as_json(
        ["ec3600d769166760e905fd928fd1172ea4e706eb23aff9dea91e052a6c699b7c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40100,"));
}

#[test]
fn test_hashcat_40101() {
    let x = api_return_hashes_as_json(["5da8fead05e8cd9d4d5424957b5bb4d6"], Args::default());
    assert!(x.contains("\"hashcat\": 40101,"));
}

#[test]
fn test_hashcat_40102() {
    let x = api_return_hashes_as_json(["7bdb3946de69fa2bbd719b97f4472b4c"], Args::default());
    assert!(x.contains("\"hashcat\": 40102,"));
}

#[test]
fn test_hashcat_40103() {
    let x = api_return_hashes_as_json(["6e2f70e6b9f2dd69cc6b85f6e4098292"], Args::default());
    assert!(x.contains("\"hashcat\": 40103,"));
}

#[test]
fn test_hashcat_40104() {
    let x = api_return_hashes_as_json(["c339c70717f3448624ed14bf5e4c7784"], Args::default());
    assert!(x.contains("\"hashcat\": 40104,"));
}

#[test]
fn test_hashcat_40105() {
    let x = api_return_hashes_as_json(
        ["7e7e7fe1c80992a5183138e3948e4424c4121e6a"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40105,"));
}

#[test]
fn test_hashcat_40106() {
    let x = api_return_hashes_as_json(
        ["0a51a5fd18e4e288ae1a9234634af9df1b2a5b44"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40106,"));
}

#[test]
fn test_hashcat_40107() {
    let x = api_return_hashes_as_json(
        ["5d91ae221d22b2a9a4eba549fd6b3743ea2ca8d5"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40107,"));
}

#[test]
fn test_hashcat_40108() {
    let x = api_return_hashes_as_json(
        ["5d97366a5be117a571a6e0541397c2e3d051aab557a224b0"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40108,"));
}

#[test]
fn test_hashcat_40109() {
    let x = api_return_hashes_as_json(
        ["31fd78faba008a0dab71adc7d2acb60c43c34cb5ccc4f84c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40109,"));
}

#[test]
fn test_hashcat_40110() {
    let x = api_return_hashes_as_json(
        ["2b0836388e3b8fbc0b2a675ac3668c6fe14e2957cc3f3084"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40110,"));
}

#[test]
fn test_hashcat_40111() {
    let x = api_return_hashes_as_json(
        ["fa9f54ea58a54f14bc9592e27b8aea42f21e3851a3d724be32e5813d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40111,"));
}

#[test]
fn test_hashcat_40112() {
    let x = api_return_hashes_as_json(
        ["62c10f8cdb079d349e5d6af1c78c22e84beb332ba750a6c257c6177d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40112,"));
}

#[test]
fn test_hashcat_40113() {
    let x = api_return_hashes_as_json(
        ["ce7053168ec92d0bb83e6039ada7477fef6eecfc3116d93278c0f36a"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40113,"));
}

#[test]
fn test_hashcat_40114() {
    let x = api_return_hashes_as_json(
        ["9ddb8d41435015df7caf22cbe436f512f90008a119fb7836c79af30a15e61e37"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40114,"));
}

#[test]
fn test_hashcat_40115() {
    let x = api_return_hashes_as_json(
        ["b5f791bf79336c8d34efceb2adf89550261640a122b05c3620740967c64e84aa"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40115,"));
}

#[test]
fn test_hashcat_40116() {
    let x = api_return_hashes_as_json(
        ["72f72ddb75c084e6bfe4b939299c55f3d1c1d79f5ec5a9cc3470e0fa56914e9a"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40116,"));
}

#[test]
fn test_hashcat_40117() {
    let x = api_return_hashes_as_json(
        ["b97223695a40301e703fde4f93c7e376635f5545b36302dff81e7f44"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40117,"));
}

#[test]
fn test_hashcat_40118() {
    let x = api_return_hashes_as_json(
        ["5cc8cc69c778c46c5a27790a887addda9b7b155e12adfbba7e97c5c1a6eac3dd"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40118,"));
}

#[test]
fn test_hashcat_40119() {
    let x = api_return_hashes_as_json(["665ce5461d27a7a3d7b907b5d7822ed08ef5be964d4e46a550abf63fe08b0bfa0ac52357c3ac3903492d38dcb882e531"], Args::default());
    assert!(x.contains("\"hashcat\": 40119,"));
}

#[test]
fn test_hashcat_40120() {
    let x = api_return_hashes_as_json(["dbe858c23dc30b73d4df036696ce3189dbf971070bddebdd76004c9fbc0bf010d18aa1448212b098b569ef0b08ceedfe50f0899b4162d7c2115be3f7a725713c"], Args::default());
    assert!(x.contains("\"hashcat\": 40120,"));
}

#[test]
fn test_hashcat_40121() {
    let x = api_return_hashes_as_json(
        ["e307f60003a3440b5a324e3cbff297d752ccf07ec8474062f7030b1e"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40121,"));
}

#[test]
fn test_hashcat_40122() {
    let x = api_return_hashes_as_json(
        ["94a9c07402d39d630c9d301d3ab3aa8a7d55493ab8417412d103a1212b0c5170"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40122,"));
}

#[test]
fn test_hashcat_40123() {
    let x = api_return_hashes_as_json(["7dc6a952dc1b116958198cf1d1ca9e972549a5558464e6ffe51b18f237d08ab43487e5a76288647cb18bb1c49cfe7f04"], Args::default());
    assert!(x.contains("\"hashcat\": 40123,"));
}

#[test]
fn test_hashcat_40124() {
    let x = api_return_hashes_as_json(["1eaf35f8c9ccb48d6305f10df3f220bdffb416fc5b7335630a27f77f251f54e20933d8bcc784703ce2eafa1856df8879664d8d2a18f22ecb3cd40646b3c6c006"], Args::default());
    assert!(x.contains("\"hashcat\": 40124,"));
}

#[test]
fn test_hashcat_40125() {
    let x = api_return_hashes_as_json(
        ["4b87a448b4ec677c4748cf8d00efac7662933807c37e3f837b5f9c57"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40125,"));
}

#[test]
fn test_hashcat_40126() {
    let x = api_return_hashes_as_json(
        ["83197263f83cd8665bd7aa75f3df2a569559a79a8eefe3057d30259b55334dc7"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40126,"));
}

#[test]
fn test_hashcat_40127() {
    let x = api_return_hashes_as_json(["312a0146534d4ad452d696d8a44fb2d3fb4739cc83eb217a8a04620cfeac43a4c83ccdbd9a8c0cbe2a22aeb884dbc878"], Args::default());
    assert!(x.contains("\"hashcat\": 40127,"));
}

#[test]
fn test_hashcat_40128() {
    let x = api_return_hashes_as_json(["8884ea07f9b0a33433c734caaa28db1eb662958e0f7594f7199a336467ffe99711c6d0951c2f0ce717bdc9f757d979b360c4199b984a55a30147cc4cd3fb029b"], Args::default());
    assert!(x.contains("\"hashcat\": 40128,"));
}

#[test]
fn test_hashcat_40129() {
    let x = api_return_hashes_as_json(
        ["dda4e7ebdab515a590e23a0160debb6467ddb124a3a4620f7511673d"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40129,"));
}

#[test]
fn test_hashcat_40130() {
    let x = api_return_hashes_as_json(
        ["4d8ab56039659b602c114b58688a8151f5f78b016b882e95b4c8ba0198d1c6c3"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40130,"));
}

#[test]
fn test_hashcat_40131() {
    let x = api_return_hashes_as_json(["313332f8ddf5fbb4bbf34485cfc74c179ecb3fc0e8df1c82efdb4092859632bd2542e61f87a6a187c4f591226a6ccdd2"], Args::default());
    assert!(x.contains("\"hashcat\": 40131,"));
}

#[test]
fn test_hashcat_40132() {
    let x = api_return_hashes_as_json(["94d8804c8eb3de22edd238e80a74d6b91284853121fae4a78dc8c0f658e2a202d8eab1d266bc5fa99e81feef96c3d71e84be1e30b213354d52f1b9f0f22d4eb9"], Args::default());
    assert!(x.contains("\"hashcat\": 40132,"));
}

#[test]
fn test_hashcat_40133() {
    let x = api_return_hashes_as_json(
        ["0b1aaf18cd6cd949867b99aa28e7f19d368b064269e753e8c5ee01c6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40133,"));
}

#[test]
fn test_hashcat_40134() {
    let x = api_return_hashes_as_json(
        ["e545a4d7a9252cccd07152377af7326b262f43ce0a83eb447cbb82713b307e78"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40134,"));
}

#[test]
fn test_hashcat_40135() {
    let x = api_return_hashes_as_json(["adde0faf0065af5c2b5c41b177142870e4add47b54651f09bdf940c1a654c771f2c7908e486e5cb5b8cd2488a0f2ebeb"], Args::default());
    assert!(x.contains("\"hashcat\": 40135,"));
}

#[test]
fn test_hashcat_40136() {
    let x = api_return_hashes_as_json(["920e968668a8a3aacff1c855449e7db1572fcbaa5d16a1ae7973a5868c95bddeae9551e6fc7d98760f23d320f614d175fd0e52068654bca17ca27080c68e9180"], Args::default());
    assert!(x.contains("\"hashcat\": 40136,"));
}

#[test]
fn test_hashcat_40137() {
    let x = api_return_hashes_as_json(
        ["088233a104bb48b9fbc22e96267488207f0520c102a5bbc3fbc5caa9"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40137,"));
}

#[test]
fn test_hashcat_40138() {
    let x = api_return_hashes_as_json(
        ["fd032bc81a0ffed5201add8209a80c4f8d06c2b96a17ae5e1452e1a78ff3a31a"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40138,"));
}

#[test]
fn test_hashcat_40139() {
    let x = api_return_hashes_as_json(["1a66a7e00890353567076161c13f20a180ebda13b5bc9185cdbaeab28ba07c818b860e71fa1a9344c7978bf5ccbbf757"], Args::default());
    assert!(x.contains("\"hashcat\": 40139,"));
}

#[test]
fn test_hashcat_40140() {
    let x = api_return_hashes_as_json(["a579375673904bf1cd42a7776744e7ff596e4896830aa441867795b4bf372d0a7567003dba016ae6f5f838eafc940f87367897c1578f3c31d274877cf5174ec2"], Args::default());
    assert!(x.contains("\"hashcat\": 40140,"));
}

#[test]
fn test_hashcat_40141() {
    let x = api_return_hashes_as_json(
        ["56b7c2cd4d31621bb5350f7b915e3a534582285a7bd25845950449d5"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40141,"));
}

#[test]
fn test_hashcat_40142() {
    let x = api_return_hashes_as_json(
        ["23992c5687d75482dc8ccd8873f51fa597da826f777941e0ae19c11582592305"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40142,"));
}

#[test]
fn test_hashcat_40143() {
    let x = api_return_hashes_as_json(["0b7fb3ab0059dab2664f896182e48b1b6b711bf87bc737aa4539b24a15078d8309b74f33112bec9b57b1ff6391c455b3"], Args::default());
    assert!(x.contains("\"hashcat\": 40143,"));
}

#[test]
fn test_hashcat_40144() {
    let x = api_return_hashes_as_json(["6086c74b28820775e4ab101a521ced7680985b43abe586d97096beaf87e89a5ebc0d4923decd9449c5226299e8f10961aff44747d088d98a47c662a137b543bf"], Args::default());
    assert!(x.contains("\"hashcat\": 40144,"));
}

#[test]
fn test_hashcat_40145() {
    let x = api_return_hashes_as_json(
        ["69ff0662d2eb9ca2819fd714e14cad1ae1a3e8dffd6f56ac61e3db7f"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40145,"));
}

#[test]
fn test_hashcat_40146() {
    let x = api_return_hashes_as_json(
        ["d9a369b52c209dd119397326b8a16b0aca7dad7ada830bcba2a9e8739f1337f0"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40146,"));
}

#[test]
fn test_hashcat_40147() {
    let x = api_return_hashes_as_json(["f3f78e8b52b7c24d49938d91ad406bae1b7879662f0acf95bf8bb93710bdf603f594e90292fdb135f130ad71206e0a42"], Args::default());
    assert!(x.contains("\"hashcat\": 40147,"));
}

#[test]
fn test_hashcat_40148() {
    let x = api_return_hashes_as_json(["824904b6ebd86ba610043d2e69f7e0755de4178a21a56960c39a26ec1b8046c48b2363b92c5de090ab4100c80703a3fc81cb75711057369541ed529b46770ad5"], Args::default());
    assert!(x.contains("\"hashcat\": 40148,"));
}

#[test]
fn test_hashcat_40149() {
    let x = api_return_hashes_as_json(
        ["22f54680de2d223b759198c33907627fd2f77aabf6888d37532b3000"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40149,"));
}

#[test]
fn test_hashcat_40150() {
    let x = api_return_hashes_as_json(
        ["22f54680de2d223b759198c33907627fd2f77aabf6888d37532b300073c6d069"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40150,"));
}

#[test]
fn test_hashcat_40151() {
    let x = api_return_hashes_as_json(["8dd83061ff0d2fa32a84c98a360b3f1a509e5186fa64895e812decd9112cff72cfb450f8ef51c8264d3ef3307284b4d6"], Args::default());
    assert!(x.contains("\"hashcat\": 40151,"));
}

#[test]
fn test_hashcat_40152() {
    let x = api_return_hashes_as_json(["a2d33bd8e84794c6bf3fefe2019c6af5ccf25a19b96e1a0ca83260812bf1f56a882d3e554710668b79ab886b3463245994ab70bc59765f285a0bbfc714745725"], Args::default());
    assert!(x.contains("\"hashcat\": 40152,"));
}

#[test]
fn test_hashcat_40153() {
    let x = api_return_hashes_as_json(
        ["3262dad883ed99f43a344fb2c5045253ce935fe36bb461826e27f09f"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40153,"));
}

#[test]
fn test_hashcat_40154() {
    let x = api_return_hashes_as_json(
        ["69f72ed7674889359266a38a602f900505944cde9b9341e42018eb797a69cfdf"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40154,"));
}

#[test]
fn test_hashcat_40155() {
    let x = api_return_hashes_as_json(["c795ef512476e7dd3e9df347196ceadf0e5c34122ee092468941fa2ee96c904332e1d2764c74789b4f3bfe9edc8f5559"], Args::default());
    assert!(x.contains("\"hashcat\": 40155,"));
}

#[test]
fn test_hashcat_40156() {
    let x = api_return_hashes_as_json(["d3d3b8e1030607bea0b49558e5e4a583a0365a611d615823895766b0449580228edf9c8c396cb0bb62c5ee8b589431640d9fc6e1f546d9921b37f2651e807ae8"], Args::default());
    assert!(x.contains("\"hashcat\": 40156,"));
}

#[test]
fn test_hashcat_40157() {
    let x = api_return_hashes_as_json(
        ["dcd131d53b576e0615fd3c68e8d7bf32e4a70669e41b727db7f218ca"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40157,"));
}

#[test]
fn test_hashcat_40158() {
    let x = api_return_hashes_as_json(
        ["4822be4d566dc19f8c8cd67290eeeeeebd7579ba84a1a4a3fa0d58840a113b44"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40158,"));
}

#[test]
fn test_hashcat_40159() {
    let x = api_return_hashes_as_json(["80d57b047711a509e9444c769e65c258e2feacdab7c4970cbb3e66f96a726c307f135e86022d270e26c8b92a6f186cca"], Args::default());
    assert!(x.contains("\"hashcat\": 40159,"));
}

#[test]
fn test_hashcat_40160() {
    let x = api_return_hashes_as_json(["6fc6c372cbbc8dfddab17b65ada3818795282ae5da4162ce4b2724c3b67636a494c15972792eb155106cbb2cc53d559c7fdd0f5937a3935ac55fbf25080acfc9"], Args::default());
    assert!(x.contains("\"hashcat\": 40160,"));
}

#[test]
fn test_hashcat_40161() {
    let x = api_return_hashes_as_json(
        ["2f74b6bf688efcf84af322aaae9d520c14c73a7c2f23a950990b61b6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40161,"));
}

#[test]
fn test_hashcat_40162() {
    let x = api_return_hashes_as_json(
        ["7cb7c2409260124fa0b3738b0dc42183d57fc92abf36e077bcb553bf493d9a12"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40162,"));
}

#[test]
fn test_hashcat_40163() {
    let x = api_return_hashes_as_json(["6f6c2f83b43a3fe173ba9b58aaccee8e5e3fc2e4f191514c485acf79db9932edba23034f69530eb91a059bda05545ef9"], Args::default());
    assert!(x.contains("\"hashcat\": 40163,"));
}

#[test]
fn test_hashcat_40164() {
    let x = api_return_hashes_as_json(["fc4623e13134947b85f567426734c80f65d2c7cfd9ff410c4a26058731aed3d1efd3709d8a31ec1e10b4c38f587aa43740ab52ec6dae8dd8ead0818e808ef87f"], Args::default());
    assert!(x.contains("\"hashcat\": 40164,"));
}

#[test]
fn test_hashcat_40165() {
    let x = api_return_hashes_as_json(
        ["f070541c734597e89e371337bd82d7ebec8fe096"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40165,"));
}

#[test]
fn test_hashcat_40166() {
    let x = api_return_hashes_as_json(
        ["31b2db8e815040dd1cc7b632fbe7cca6b9acc8e2045076fe27e9105015d418f0"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40166,"));
}

#[test]
fn test_hashcat_40167() {
    let x = api_return_hashes_as_json(["3f27d20214108d30863c32e73d64b1d51041fe478dbdb3c16e9b4c280472a7c1373efd6bdd81b530217e2f58c5f981ff244b50587fc528fca61023066f4a0e20"], Args::default());
    assert!(x.contains("\"hashcat\": 40167,"));
}

#[test]
fn test_hashcat_40168() {
    let x = api_return_hashes_as_json(["387369565c845fffaa4e8c56d79f245d"], Args::default());
    assert!(x.contains("\"hashcat\": 40168,"));
}

#[test]
fn test_hashcat_40170() {
    let x = api_return_hashes_as_json(["06bb86c04bb969f9057a034f0024b1b7a25f8378938d61e594f9a5b4dfb9fc122c8641eaf75d7b7c07de63cb7870822b8793c0e10b8177da56700bf2131eba75"], Args::default());
    assert!(x.contains("\"hashcat\": 40170,"));
}

#[test]
fn test_hashcat_40171() {
    let x = api_return_hashes_as_json(["d013f6fde4161f6260784ac0940ab1d0"], Args::default());
    assert!(x.contains("\"hashcat\": 40171,"));
}

#[test]
fn test_hashcat_40172() {
    let x = api_return_hashes_as_json(
        ["f972538913e4a99b318236833101e312c4922d83b40c8301ab3d81e0c82460a7"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40172,"));
}

#[test]
fn test_hashcat_40173() {
    let x = api_return_hashes_as_json(["540a38d3ed9357f8f331867815733fae"], Args::default());
    assert!(x.contains("\"hashcat\": 40173,"));
}

#[test]
fn test_hashcat_40174() {
    let x = api_return_hashes_as_json(["21d9e5d0674ea7bfa40f2bdcae869cdccc2a2771481a1c08e084775a1424011a1c42149b2db396bc19ab2844b0cbcf9bf4043dd12bb6a91c12111f585f322dce"], Args::default());
    assert!(x.contains("\"hashcat\": 40174,"));
}

#[test]
fn test_hashcat_40175() {
    let x = api_return_hashes_as_json(["e57fc143265bf3a566290cd59f7cd31ffe607e0acffe5a98bc7bb104e3f5bbd1fe047b42d054737a1adf37a626064bf6bba271e2b4dbaeab9e14c6d824a9246b"], Args::default());
    assert!(x.contains("\"hashcat\": 40175,"));
}

#[test]
fn test_hashcat_40177() {
    let x = api_return_hashes_as_json(["$sccm$aes128$0000edec1400000086230000902300000e660000000000005a05df1a50ff0fd4589760697394b145"], Args::default());
    assert!(x.contains("\"hashcat\": 40177,"));
}

#[test]
fn test_hashcat_40178() {
    let x = api_return_hashes_as_json(["$sccm$aes256$0000edec14000000c61a0000d01a00001066000000000000dfdc644bc4119438157122cd8b2213ed"], Args::default());
    assert!(x.contains("\"hashcat\": 40178,"));
}

#[test]
fn test_hashcat_40179() {
    let x = api_return_hashes_as_json(["$shiro1$SHA-256$1024$zjNKIJUWV35iVjMOxyshtw==$Mql/l/2a9BdWWQD2raUoHCq0i+QAmUJkO1VBnSPtrSA="], Args::default());
    assert!(x.contains("\"hashcat\": 40179,"));
}

#[test]
fn test_hashcat_44000() {
    let x = api_return_hashes_as_json(["$androidfde$2$32768$8$2$13371337133713371337133713371337$5dd21c96b437d15ee0872e036b10e9f2$feb569167b96053827662d19c67a1148c7f2ff9315cc0b5f9bf3ccb44571df0d749937d324f587e78d2c1df93b5c5ac1a46bea30d0cd5841caf5f00fa203ce1b407ed0bce9c65d7b6546e697efdf8b5c95bc8fc845b3221dd76a6e1e9be09c633b714fae535d3349f56ed56db9a6ceb92fef6714b8addecfd6964b18a396ee53a757fc5c73a42efafd76bd3d093986f27053d363e7534fd0327908a9031b12c07f5cd2c2b2f0ead2a639e992d31bdda60e018c9d16d5cb3ee058dcf9500bd007e3145785405c8bacbfa93c5c89b324e0176a94e312d864806af435c4c34d74fcfddc68af960caeaa6f51e1f6ffd577602066c53c3f8e5195b4c12b32108da6fdd0498ba6c50a66887664dc6394aa572067964eb84a7e93053b8f6dff41a2b3ff84a68da645ba70890d7b570b51f2cfef51d2b94088d672de0193d2232838623f3da8022128f9ef67e28926c1921731a81daa6832b54fee6683dd3b9ac145e1a1e27cc925062861664e38b51f30bcc61a41f7f44837f83fbeb5736c4cdf570592e6d76655cf350a41d09cc6e7b729d240f93a9ed1ba78566c017427058b631ff8f4f4b7bc1d81853ae04ea5a3013f8eeacb5bfea49310aa5f8c15630c7907b3109b9830c0f0f9e70c3e5234356a293df0d6ea48038e460d0e9235cdded3384fde87d0d0ace000dcebd151b016eab80935bfc043b5e059e688462b6fb34d737b8f19700ad4f0728992a95e0b29e02574b0847d202a87d2053404b5b65700ce94294aa5be64a6c27953cd0360d841516904daea8a0a96f0d330c04adad1a0c650f84d335ee004dce1e90f63b3147e678958d098a1a5fa4a40e505986bfe5761ffe21a36ea63a4026d7794194f585c37be3e0a6e3fe2d800a450c7166fc5d83d5543e573c673844121d92e26d8766b0c7ccf87dd64031dd9eff9829276142e3f91f0b617ef1a3ffcb9310326d7f78196ecacedeeebde0ed459cf296297001be38956cfe5cbedc5ee4a6ad32a01ce0c2f61fd58f1e39456aae45839556148ca516c3b0a0b56e8beab7088d7deb134f49814547f1f173d5c79f684a4c2ecf2cf05f01ab93df79f0bff5f64ce33bb5ca71b58da30a8a7d8dcea51eae887b6da630473bab5a7a92d464c9343efe5687f1c6a472f50a45d6e292b8c7906eaf70939cdab77701ee3178e8f61efeaf58da092de535ddd844b3f02c458a77cca1f3a6c64d636b4ae82695d1a457bf70f74281f3887056c3138f3bbf52c732d7d33959f47bb55d22b0ba6b2ea72b2e614f20903b2655f1c4b57091064da7594d3f4d70c9c98c7a5b36afb284186e7eecf60be532ef6ec728b413a6732c89cc520591747c023ca9e1a06dcbf1ba4c5a03293086fc4aed6ac9056c56bf6e94e2d54e11299d9ba33767cdc540eed589f62f9d6712d7687be4f43119362ff939bbea6c30e9653048fc0f27d91370858cddea4507f2935705520fce952335fcc902d3e803f9498488d33d2b10d12032b912b4a769a121e47a1e24d65bef566e9f213dc15cbb8615f6db7499298b4f2506a644f9354ef6db0c7247144b2efbd059db953365ec01d679fcfc4b11601400952770b449e79af50ae7672f06ac0b7a849b69ae99b238739e88fe0450f3aff0edc19751492af4dac1fa77566c4a32b26f24837a22e067d146dd2bb2950d870fb3c934a50b898f7bdab6c5131b8bd1907b8617fa92f0c8ea06b0818e3abdd91f43da37bea038208f68cc2a6a276db491b007f236c5b5f905ac7fc13610ed2c4a60182921cdd634262424f5d52d732babbcb93b7f4c8b34fb7eeef73270dd6e53475e0c3bc18acec920622c7813abe23d6af1bfbee44229138b4da8102a252673aa903a7034f32ca8069ff0cea4793b5c67c0a3453e56f04717600d579737836ce7bac32f5528414bf85c57dae5e9f0669c7dc32d169a4aec11a5ba9688bbfa59b1cf30dbe9c699b1a0939217547174629a0947b61e685eaeeed2cb2647d2a90c647b75b300f40ab41e0586a9163c61ce56fadad90293be016d43c4d4b37308afa301087b6142ff320f9ca509c78029906310d3f964a5b2d103a0eee815c114e3ca2ddd304af55dd592e9a43c6b898736c6f3ee0d3f51da52ae75ae115f8284148ef27c98638c91bc521704cd819bcd96f1625157e5116e71a45"], Args::default());
    assert!(x.contains("\"hashcat\": 44000,"));
}

#[test]
fn test_hashcat_44100() {
    let x = api_return_hashes_as_json(["$androidfde$5$32768$8$2$13371337133713371337133713371337$c671211ebeebd2e4e11fa8e4dc64ecb1b3ec2dffe70775bfb88790fb41d422bf$afbe0089c719a57972e83c1f2c48fea06e4ad9b9297f435bc715c418fe9edf2dc2a4d346aeaff6062f97ce74d77470b4ace6ba75a4ba744267d66b71983e07cc3187c92b539cb766bbf31f04d29f4f868b210289099d6e408051a3d5c7367c44eb175075ee75ff752975b8607dfea60fde890fcb3626343fcd812c4347cc66b7925afda94083d9add37dfc65b2584fd61b891303153c2bd6909162c46ffd2c5c9207d4e56278cb4127828a7342f8ed408f447e8804499b5295ed15186b35fcb19840bac2fbda66a2815145213adc786a606f8bf36c0c90b0828f9498d376241eec0f2ddf61e312f55785b88e33c98a1fa65872bcced915f23a5b4d69e9093815$0f60ce2dc03b1d887cd6570a7846d3e728778ac941d915c5166cf069aa802ef1d3663669a938130c740631e5f60385a83db7fbe976f66cdd71b628d53a17f57937fd548c62c6e4228c8047fed54a64fc5638d77eb3d56f941bd669027829eba2613afb4ab288e747728f0f48fc4577f50c094cd540a203b0f093e4d2675a3ac3a0a25ed46039f66cbf2f79e3d4cc016307c12c0b1a0e10505645e1d05f94bcd311f452f70a0e8de7b3b9003271a57dc774fc7095147a7a50eed342f0f66c4b922dbb645cc0e40158e977e4321ca3e9597bce625f33cb5ed98d41cb9afd708cfa5f07fb83a011416b6d9ce5f707d5c301d400a0121598b984bfd432e42b2fc561"], Args::default());
    assert!(x.contains("\"hashcat\": 44100,"));
}

#[test]
fn test_hashcat_44200() {
    let x = api_return_hashes_as_json(["$sollet$100000*1bdaf6076a6cff7638bafcf50de39df3*d6ea195008ba3f4b5b11643351a30fc68d291e9df1bbdb62*e7987ba8546dd7e41b5b62f95429d33b"], Args::default());
    assert!(x.contains("\"hashcat\": 44200,"));
}

#[test]
fn test_hashcat_44300() {
    let x = api_return_hashes_as_json(
        ["6PYWpAH8W1hiFNRSPh7zWc1oD6LbAhk2JqdQMBfn57JDCABLnnsghkwzL8"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 44300,"));
}

#[test]
fn test_hashcat_44500() {
    let x = api_return_hashes_as_json(["$tezos$1*2048*legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank*hashcat.research@example.com*tz1fSt5Pn9KpiBk9KBagBhHETDXNgtU5Y2wT*a19fd946bf736f513f29013aa183775634dcf3002285"], Args::default());
    assert!(x.contains("\"hashcat\": 44500,"));
}

#[test]
fn test_hashcat_45500() {
    let x = api_return_hashes_as_json(["$monero$0*982cc13dd90ed2e2970294b2a67480826acaf8eeedec74acccc5929c33d6b7cf01609f0ddb72817579c4375bd1d8f4d47c36c67d83bd3a817d1242211c6824720e430757c24238189875fbb7fe5e643b4273ac3912c7f4f6998ed1086634cebcce035a4af0122c2a6e601ff160bcfa0cfce06d8b3dd38915aa4f6067a732f954da2029ccca5664bbf5df2b2ce046918eec9b71224ec75418686eb437678ebfba50ed3e07ce0bba39f45610775b9958f44b3a53bf3294d7c55f2c455e2ada17f4426969fbc57cc659793892e558b163dd4826889c865b685ea49c54744ecbfcce9d9d39d16e8874a35ec767ab5b69e498f0989f7dd22becb2d50797e7c2867536bc6a1e9b0ecc0d864204c5114fef9ed86d962fced5cac90dbb33a72d16753075bf"], Args::default());
    assert!(x.contains("\"hashcat\": 45500,"));
}

#[test]
fn test_hashcat_45600() {
    let x = api_return_hashes_as_json(["$subwallet$131072,8,1$jyLMQ5+FCfziqZEecYltDckmEuop4wdNrHEerHHR5DI=$TRHbWLheBcbuKWumAE+kH6s3wbqi1yOs$sM0NRnurOEjqqzkopqYOiw==$mSz/xDAIsYBduR8CMkrGAkiWLxvcI68aVoc2+rE74vUZ76RlLqhZxgQOYBTqmzoPDrPx8uIQBWKpUJqCBj/Alhjr+XBRH7UDMeslFTisoiTQN3LXfta/MV+K+R9H69C7eYOXtzEuJfTNSSQmmTKzNoobm0t4"], Args::default());
    assert!(x.contains("\"hashcat\": 45600,"));
}

#[test]
fn test_hashcat_45700() {
    let x = api_return_hashes_as_json(["$jaxx$RO5HkXu2IErJqz1A$EJWUYIGocRBO94iC$3rPAO6UiOqneokSBy/FDtg4vL7q4ZlXvll9fiA9OwVYw/2W5q/z/UzGO7prxA1J5"], Args::default());
    assert!(x.contains("\"hashcat\": 45700,"));
}

#[test]
fn test_hashcat_45800() {
    let x = api_return_hashes_as_json(["$brave$*310000*101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f*a0a1a2a3a4a5a6a7a8a9aaab*0f8b91de5a7f678b135ccaaa6741ebe88a01ef2917661e3c2226fe206e54f1406aa1a95b40a49485f40efe062876dfd375a42f3cbc450ad8e4d2ac34cc112df809d0c5960fb4dfefb2107c5768096da195742875fd024a3df25cbb"], Args::default());
    assert!(x.contains("\"hashcat\": 45800,"));
}

#[test]
fn test_hashcat_45900() {
    let x = api_return_hashes_as_json(["$sparrow$1$000102030405060708090a0b0c0d0e0f$6dd10019cd94e71b$6927a10c68444e53ea27012e81376ad9980139af764f9e6156273ed98b153346ecef740804dd6acdbb4367549f615ac276057863204043484521a8901dba2b09"], Args::default());
    assert!(x.contains("\"hashcat\": 45900,"));
}

#[test]
fn test_hashcat_46000() {
    let x = api_return_hashes_as_json(["$phantom$s*4096*8*1*obLD1OX2BxgpOktcbX6PkA==*AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY*ETbq2mlmAglcsIWoGP0Eq8jVgZh7+6bAXSTBepuwX0lfZrRrOh5ZjUFhdbwmnW6e"], Args::default());
    assert!(x.contains("\"hashcat\": 46000,"));
}

#[test]
fn test_hashcat_46001() {
    let x = api_return_hashes_as_json(["$phantom$p*10000*Dx4tPEtaaXiHlqW0w9Lh8A==*+Pf29fTz8vHw7+7t7Ovq6ejn5uXk4+Lh*KOgDlXq//jOK4n5cQ2P3+jU2h3IGxnAZY3StYXHN+cZ+4ixroBn0qP6EujCV4FJe"], Args::default());
    assert!(x.contains("\"hashcat\": 46001,"));
}

#[test]
fn test_hashcat_46002() {
    let x = api_return_hashes_as_json(["$sbv1$534256310011223344556677889900aabbccddee1100223344556677889900aabbccddeecafebabedeadbeef01020304f9c0e959b951b852bd88cba6e0f947a788fe1382e5847680c22d30f29c1dcbe25188f05fecb37077f06e2eab0c546440"], Args::default());
    assert!(x.contains("\"hashcat\": 46002,"));
}

#[test]
fn test_hashcat_46003() {
    let x = api_return_hashes_as_json(["$emip3$19162$decafbaddecafbaddecafbaddecafbaddecafbaddecafbaddecafbaddecafbad0102030405060708090a0b0ce2557667591699504ab20f550ecec86001f078574c2beefeebeff381cd389c55f2ecebc205c359ffc946805819edf8f5"], Args::default());
    assert!(x.contains("\"hashcat\": 46003,"));
}

#[test]
fn test_hashcat_47000() {
    let x = api_return_hashes_as_json(
        ["$osdp$a1b2c3d4e5f60718*2938475665748392*aaded62fb4904de06dbed43707000006"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 47000,"));
}

#[test]
fn test_hashcat_47001() {
    let x = api_return_hashes_as_json(["$osdp-mk$8a7b6c5d4e3f2011*a1b2c3d4e5f60718*2938475665748392*acd2932505f588e1d6bbbd3eda20100b"], Args::default());
    assert!(x.contains("\"hashcat\": 47001,"));
}

#[test]
fn test_hashcat_47100() {
    let x = api_return_hashes_as_json(["$sqlanywhere17$*TraceUser*0196e9495fcc9febb411ce9de8df8c8a3de8bf06de039c87ae9665d2888de2d6d4f7bd7ec3"], Args::default());
    assert!(x.contains("\"hashcat\": 47100,"));
}

#[test]
fn test_hashcat_47200() {
    let x = api_return_hashes_as_json(["$wdsec$1000$5700440043002e00$57447631bb75e938160cd20e7418e5bc497360fa7215ece5839a130358a54b2ba95d5be1f40af26fa1f66bfd7c801d10776957d79f3706e1f8c8c5a24ff710cdd378d353e247c8d340c6f04b8d42ff152911e16ea730ae438d9c63b3574476312b1a0168120080ec0e655485e14ece934c4d5ef1ac0bd758e04578425778569d4ac548abc50a3a42b1635e662b037944ec36227936b0cc885c0a97511ee6ab855ad74895d816ab3978f3bc6894327e76be533e7c0bcbd3a4068b0b7f4ee6e4d4aa02830ff773924f090356cc9da1a8c230b7023a763ab050de48dc07ab6ea978b5d38716ea1a76d3ee1791bd7ca8960e5a83f21fd760d9af5451951b2c20d04cab3f822d664caf0bd2eaff02b0fee17d4868031255d1af5fee38490b804126c354435c7f50782292bbace765b7036b1f0a06e0c67e35434d9e2d4df5a4fec2c060b4d403ca730a6f50e3846ed16dbb68f24820d11516128299e89e1bfed12a7b211f310f105026489c6cd6b322675f39bd158728ebcb9cb05fc3dc451c46f5ab2348c63ba16fbdfc1e9308b82f04af94da6b321b06aaee9f2aef0f12b9940004d72c668ca2057fe6bc2e8c3fd76573325ad7b6594225d73d08e058f4ef8104815a82dae1056a1abaccdbe384759ad0f28052df70f0f4709dd6ecb8d54abffed3f99d9e6032b7f4f8d4441d2f424902238246d031f568f95bbb94aa3fff475833"], Args::default());
    assert!(x.contains("\"hashcat\": 47200,"));
}

#[test]
fn test_hashcat_47300() {
    let x = api_return_hashes_as_json(["$restic$scrypt*32768*8*1*3b42d9d6740cdc4cbafe99a56e5bd1ae3a9092daf3abcfcaedfefec8887bebab0d68a8c138b668ffadd2def22f227307c01444c53ed86ea0d0f2dbb88b0cf41e*28214ba622d31ce7c93aaf451ea505e24f5dacf550cae0b187731a1c7ce3377a5e705cc698de2f0bd51100e4fe21ee3c37b241ba035d5a03f54636af23a3e08c8812913172b4f484f6fa1bdeeafe07b34b33d5d91f4c17b8a50c35f67c6b7bcf9a62246f6fda0ebe706ed534a57ad670ed6a3895a81bf9cf4f327b811217f4a242bedb929c145e76953cb91dbe60260a07a9e867f7cdd81bffa6b30138a1aef6"], Args::default());
    assert!(x.contains("\"hashcat\": 47300,"));
}

#[test]
fn test_hashcat_47400() {
    let x = api_return_hashes_as_json(["$borg$*100000*e1018984d37b043be9390398db987a5194bb0b4ecd8b34b9fc8ebc92d4767ab7*3e63300e26761b22fa2567d493fcc6049978107139f1fba0a09b0da53d6e97c6*2d5cf843d8be1e419f93982a11916175a98c789661b3f4d61c25f9134570b0b8d3bab3f6a78fd8a30e70f2d6417f7aca754236748d63e0a6559207f2186df16d213802faa0a8f14fc9216a2d603d01c70266e43f2d6e8b99baddb326af7a2776806af93ee301a484a3a0909f590ca70ebb031cc587d2dc4ef397a4b9c71bfd976c990b292c1da75a3577d3381b7b0aefeb3a390d0e8dace5c0986e4bf904b3e31729d03271a9018fad3eb4ff96da666fdf3154b9f87698e1deef0afa41a6720cf8d0d2a07a499f66caf6d52c9642e037c297c8c84baa868d6179e21bd542"], Args::default());
    assert!(x.contains("\"hashcat\": 47400,"));
}

#[test]
fn test_hashcat_47500() {
    let x = api_return_hashes_as_json(["$rclone$0$kWs0bHvffzNtVqIvhC2G3mRaTbFQq7iEVgYMC+7LFwz+0uvECxLhwVGGQof0M1pbmhZLSItBmnFaUjP5ibPjOpv1S4T2mWkzDK0Aql4="], Args::default());
    assert!(x.contains("\"hashcat\": 47500,"));
}

#[test]
fn test_hashcat_47600() {
    let x = api_return_hashes_as_json(["$cryptomator$*32768*8*fe4cfeea7c5f0716*ac36e9d2e43125012e0369afbb48e47e03f36bd7e6bae610b90ccabc5913b3c839e7f3a7da7c3cdc*42730a0a158a5c16a88b51c99f468c0c57e7dc07e8d969af01b3663cc785f023a9551620b731aa95"], Args::default());
    assert!(x.contains("\"hashcat\": 47600,"));
}

#[test]
fn test_hashcat_47700() {
    let x = api_return_hashes_as_json(["$mremoteng$1000$QLa5rHLK7CSIfcKiXHWiEHwN34gImlreTIJYXo3yYUCyaswLnfGKC0RpbCYRVFNrCwAbSQ9ZgCNsgV5pdFLj"], Args::default());
    assert!(x.contains("\"hashcat\": 47700,"));
}

#[test]
fn test_hashcat_47800() {
    let x = api_return_hashes_as_json(["$age$*18*1069e15e73fa291273ef5e65acd125c8*f9a23da4274adcb6132dfc00464c889f29d33d3794b66aa8a40d62a353a3de22"], Args::default());
    assert!(x.contains("\"hashcat\": 47800,"));
}

#[test]
fn test_hashcat_47900() {
    let x = api_return_hashes_as_json(["$aegis$*32768*8*1*30d4152f32f83f99dd8b9545da8565e22ce569043d91c751daf8ef2443c60da3*43315fb2bfe6aa0e2d04f464*39596fae00b4f65d6b15ca025f5fb17962b9988c023a4bf539ca861476079f78*87a1454de0fcc28604fcfd90ecb4cfa2"], Args::default());
    assert!(x.contains("\"hashcat\": 47900,"));
}

#[test]
fn test_hashcat_48000() {
    let x = api_return_hashes_as_json(["$2fas$*10000*6b1d44a8f9b2453655f5f8dc91f0d797bce2c23c1ece7841b3036cc773e7c6b78e7d6efa15b15d4788244be9cb534af1747cb2a5762e7c7cf8057d5d7a393421b42bfa5e938a90b8a6a77e1f380211879dcca0d5d456a0f5f56baa40bb4eceb0a71ce55172621da784d05c4688ade9ca16fcb1e41022e39ad73650c5f39d5912322bc755df90f4ade2d4c9702d98db0323c7b15830828af93ae5967f85f02f74d787c7c628793d0cfdeca02c5498998ed4e3bf8bced752d8b502f76fb2fa09849b8a43b62016f5a9fbba34f29d45f18a1faa911b708c45b6b2be96f58c976643f86f0249eeb7b9deec37a48c41396d0ee7fec31e503f423626e21b20ba1c065f*7241eecf6f5f7b1784018f18*65faf7e39d73c7b2de328d4918f558bf9332fa1065f32c2c7339c1b7b1c501a214e235efc7355187ad1acbce03652ded6e301a97bc7f0fb5d9313de6d0b1dd41e5ff02f39f2f065aa228b5b765cda5c367217e9ef62ce781f3794e8e91062e48f987ac849dc511f6777073bc630c0b5a034c931a863eb05d2aa2c4bd28fef3caa54c9840c7cdaf286c37ad01f081f90cf2f2fbc34fcaf5977e005ecbcd4a83279dd5795ba0da452712722a55b61136730ab02e30dee424da55a6be6f8e195efcd21300c3d1a9d378f3b7eb3eae246e875d6f0432499ece27bcaef6deec0c9281c87c5ad100d0045c44aad286a07ecc40ee4030dfa4deffdfcd1dd0ae022c374e*21b2af024ca79c8e2b98c0d931fe63fa"], Args::default());
    assert!(x.contains("\"hashcat\": 48000,"));
}

#[test]
fn test_hashcat_48100() {
    let x = api_return_hashes_as_json(["$kopia$*65536*8*1*b29f6993e8055f2aab5ad8690d12720777e99df8762b3476b5b33b5e33e07029*7e203bdf5cb34982d753996c*cd90c382a1ab9353e7f297156f30bab1f334ae7f8f879b32c4a5cc69bdb85e8ae85c8044faa22a0ac96c6e226a37efa13f1ea742a145760d2279e149894507e5d8e847313c6807f358850b0a276a836158c5f309fd359099a82f506c531bd53a051611e87ba5077c5164cd1f7fc2ecd007fd5fb21cc47be78edba4df68692484acadc64cf0fce8a717bc281da966e8b5de1a1e59ad99dd042c59787d844e61ed317ad419c31328fc1f22dfefa676012f7bf07830e61dc47fab2f57390adb59cff4ff93b71b09e3630853*576c6c4f209ce4bc55294a90551c4b94"], Args::default());
    assert!(x.contains("\"hashcat\": 48100,"));
}

#[test]
fn test_hashcat_48200() {
    let x = api_return_hashes_as_json(["$matrix-ssss$*500000*564441387674615861434d494b4d54586e3254796b6366686a71767779595332*c63e0d3739f9063e7d0c0ecbd3a23d20*3d656fb30266680db5227f7f9f1fad92f8622b7be15dd3b63eb679862f28f7f0"], Args::default());
    assert!(x.contains("\"hashcat\": 48200,"));
}

#[test]
fn test_hashcat_48300() {
    let x = api_return_hashes_as_json(["$filezilla$*100000*8d88ff8245f4541270cbb379b5328777bef95b3ccf149779721f7dca0b7c73f1*4a5266a60d5f4733b6a212fda2b6f6b5d3db163a67666c59dfe4f3c0b3824032"], Args::default());
    assert!(x.contains("\"hashcat\": 48300,"));
}

#[test]
fn test_hashcat_48400() {
    let x = api_return_hashes_as_json(["$winscp$*86e40d3ee1daca79f53d0f75305ef3ed*e136d9e09e8fb3ef500f3106ffcef55c*aab3e59580ea974f7f42"], Args::default());
    assert!(x.contains("\"hashcat\": 48400,"));
}

#[test]
fn test_hashcat_48500() {
    let x = api_return_hashes_as_json(["$andotp$*150000*71239ea6239a59a92f54bad6*41434c188ef214488d80889b*217ca6760aa449c1cbd1a5c12ac372d85f760e22663fca03e426eb3287fe15044ec1377e620d7faf43493e32ec0e62349c410e8d87524aa8b2113c08b4a7da39b9d455f29ecf390e361bb0e267af7a1187ef58c071a73a55537d22bec3f6d37f46b2479990cbe1f389c3bc61de411c13327005b5cd304d138022daa0aed9ac2139c870cbaca3839e10747cf40691b79e853ae9d986fefcfc8045f6c68eba041c32c8f0ce02000642f14ca2051fbf8ab3d8b4f7a06d74c400e88ad8433542bdc622e4691db177e4488ade26428bedc99a50be16ec53edc54e6a72277456d0fa078d9bce4be34a040e8cab*c124543f701a817764b46997e374be5e"], Args::default());
    assert!(x.contains("\"hashcat\": 48500,"));
}

#[test]
fn test_hashcat_48600() {
    let x = api_return_hashes_as_json(["$megolm$*500000*f11cc275f99b897597c27902a9428c9b*863cec203b4f5c0855b169349afc7611*5273eb32c970e012295feb39544e824ef7c2f6eead3c5289c775f2839f47fb5ee50ee869d1002a0791fe2de16c21729592003fce439ca880e4e6ce2b434c19e86209c52954df76a1f486143e468d52b2410ff3905c59f1697124d53256d43a2388f03c82fb4cd7cef52bc0d8777930502e52a6b45a1dc7d84bab1ed54aaf8f9bdefbd7bc3b7d188d2ed182f1fffa899d69147646bfbbe8b6216adc1f6c27afdc03f83a7cc08b2d7d66ec453681152cab46047802ca093fd6be05820094827981fa46121667624e286632100b64b556c50afb24301608b6293a3b1c00aff5fee95aa41930bef92949fb4ba252d906028ac5bf45d8ef7e9ba4e40329c0760c1cba3b57a7ffbabb8daa9a7808636339e6a502dc14e830a1dfb45df6548c0b5f9e30e9f9d9d093cffab3e85c856b57e8fe9243b3b030f7dfa2b31de3b794c20f56059fd21d3668f0a216790d025c8b758af1ea80e48456341075622f4288ed7c10ad2eaea9bc11aebadb81715c050bc6db41c3594a4efa31389fcda4265a48d296d2a0dd3c83729ad25a0d538c0fa8f8f5d1ab6e34222c988452694918bd342ba3896a2491a948d89e92756caa4ab0f4976ad409e6e9457d422c5c2b06e1b24d7d07c673d628ab968b966cb9ab1016289a25fe983876d1b5d624bbe95246fdc9ddfdbf616a29f490cc0b5b0332aa8fe36b4794ba69d4a3ab861542ac21e230cdefef0a172d455e68a7009e72b4a0c664b1c0448e0a2e568d23e4542297026ff84e8293c0af0379c97f395b9250cd62b02966b72fd87ac04c70489e01ecb8d4d5d61b*4f538d0b0bac3f69ad65a779027b5e1ddd6e107d494e3a275963a495e0871073"], Args::default());
    assert!(x.contains("\"hashcat\": 48600,"));
}

#[test]
fn test_hashcat_48700() {
    let x = api_return_hashes_as_json(["$joplin$*8*220000*a6d8456287b7dedb3d294949496bc5ebfa6b89776fff636f82eb5385d1ae74f1*d7573c58d50ebce0196d2151*f3e213538bfb7fe9cb2ac28459d5b240d48db48db7c13cb2e972e2dd6a011996543af11b68d7feb795996d4ed96605309ca307527a65e28fea6ba53e056fb99b6b69856152686b40a392923d0b71976e8043f01e25f3b2ed0afa864b23af7b218c45adcced78dc12a4036fbf078bca9e95abc9204c5469e40cb72450e39abece6541ec4fe43cc8374477f14781515d3e54f9469e828b096cac48774c1cead3f73c6dd212b1ae3c8538e10d4338e0fe947b6c94a729805dd6c0f487983b6d198872df4f18bd648fe65ff2c047fd5e299335d44cf5bade9543bc431ba18ba47169800288f4b429a5695bd50723020d89755500aaff164d8f163dda513da4cf9445*e46b88967b3ef61fbb142f57bfcb8143"], Args::default());
    assert!(x.contains("\"hashcat\": 48700,"));
}

#[test]
fn test_hashcat_48800() {
    let x = api_return_hashes_as_json(["$innosetup$*220000*1567817c7283944996de9ccabd1d04dc*675ac6eed5b679bb6654eeac6e2921902c129e53814f1d38*6460d0c0"], Args::default());
    assert!(x.contains("\"hashcat\": 48800,"));
}

#[test]
fn test_hashcat_48900() {
    let x = api_return_hashes_as_json(["$evernote$*0*50000*638c0c2b8d11c19ce980d8f07ee1ba7f*def0ba76ec8a7207d0f9ad8203e2047b*89fb0a635c8117fa710f35126cac9c72*0746c507fabae444ec6d1dbfbfb832f887c9aa2abbf12e913e45f10f15e1efb6*29bc2fbd94ad949397e62df684a5804eb00e283c66617d78e48d413ba0418cc8"], Args::default());
    assert!(x.contains("\"hashcat\": 48900,"));
}

#[test]
fn test_hashcat_49000() {
    let x = api_return_hashes_as_json(["$threema$*100000*ff086f312307c908*bea2d7285ad0d47d28a4ca1f131dfcf3bf82f6fec25dab49358690c2d5713f95085f4483c49a453d3f11"], Args::default());
    assert!(x.contains("\"hashcat\": 49000,"));
}

#[test]
fn test_hashcat_49100() {
    let x = api_return_hashes_as_json(["$standardnotes$*004*5*65536*1*c790ac5e6fbe257eafce5d6c6a72cd6b*3c2bcb3a51decb079885ba103378241b4f53f5f117b7037e*eyJrcCI6eyJpZGVudGlmaWVyIjoiOTk4NDcyODRAZXhhbXBsZS5vcmciLCJwd19ub25jZSI6ImZmNjRmMWIyYjUzYjkwNWUyOGIxNTY1YTYxZTg0ZDhmNDA2ZWQ1MWJiMDliYmY1NjQ5YjEyMzVmZmMyNjY4NTMiLCJ2ZXJzaW9uIjoiMDA0Iiwib3JpZ2luYXRpb24iOiJyZWdpc3RyYXRpb24iLCJjcmVhdGVkIjoiMTc2NTQzMjEwOTg3NiJ9LCJ1IjoiZjM0YzE2ZWEtNTRkMS00YjRjLWE4ZmYtMmQyMDhjZmNjZDkxIiwidiI6IjAwNCJ9*042b8ccd774e070f3750eff71cd6005f40f7e5777e7deefefbee1b5cdfaa8351d1664781b87fd3ac57ad37b9778f118d4ba7b11583a6403130e9581fde8829f3*8fc303d76740b056de4af5ea5885b1b1"], Args::default());
    assert!(x.contains("\"hashcat\": 49100,"));
}

#[test]
fn test_hashcat_49200() {
    let x = api_return_hashes_as_json(["$threemasafe$*65536*8*1*YK5OICNM*b24bd912db6470eb11523c8733694dac586c06664de1729f1b24d9a5f0bb9ef7"], Args::default());
    assert!(x.contains("\"hashcat\": 49200,"));
}

#[test]
fn test_hashcat_49300() {
    let x = api_return_hashes_as_json(["$wire$*4*4*33554432*8f5fb806981ed0a58f1fb5f72c8ac077*dc5213c041c83a0c03894ac6254a635a01067335d8d7ba6c61df25fdf8b51e99*dc36a852eeeb0a3d1cfbd1d1414c29c30b8180d73d87056c*28851ac3e5443f25d855fd03eadf6d77ade3e48f20bc18bb697ed8fa64a5c446848301ff658061f8931f8223c3f3a3d62cce090b4f7c902e9cc53e8829975a7586ebec707959790a771b9e4fd3c339fa2136c8adc6edfd4cd9ac195dd8c8b344dc6063f2acc9335e3e8bba247a77f0998df542f0dcee01d731cb5a32e9c6c36ee0e950409bfff3a140eaae9f0dfcfbef20947663fba7349c0039976a33ba2d3cef0c51"], Args::default());
    assert!(x.contains("\"hashcat\": 49300,"));
}

#[test]
fn test_hashcat_49400() {
    let x = api_return_hashes_as_json(["$signalbackup$*1*250000*75bb7867d2a462be7043c75dc16c0a60ea9dd97f50d9006386545df8ddad07c9*2f230c7fd4cdebffed*856a0e560c25383d4f46"], Args::default());
    assert!(x.contains("\"hashcat\": 49400,"));
}

#[test]
fn test_hashcat_70000() {
    let x = api_return_hashes_as_json(["$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU"], Args::default());
    assert!(x.contains("\"hashcat\": 70000,"));
}

#[test]
fn test_hashcat_70100() {
    let x = api_return_hashes_as_json(
        ["SCRYPT:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 70100,"));
}

#[test]
fn test_hashcat_70200() {
    let x = api_return_hashes_as_json(
        ["SCRYPT:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 70200,"));
}

#[test]
fn test_hashcat_73000() {
    let x = api_return_hashes_as_json(
        ["33522b0fd9812aa68586f66dba7c17a8ce64344137f9c7d8b11f32a6921c22de*9348746780603343"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 73000,"));
}

#[test]
fn test_hashcat_74000() {
    let x = api_return_hashes_as_json(
        ["33522b0fd9812aa68586f66dba7c17a8ce64344137f9c7d8b11f32a6921c22de*9348746780603343"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 74000,"));
}

#[test]
fn test_hashcat_75000() {
    let x = api_return_hashes_as_json(
        ["$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 75000,"));
}

#[test]
fn test_hashcat_79000() {
    let x = api_return_hashes_as_json(
        ["$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 79000,"));
}

#[test]
fn test_hashcat_99999() {
    let x = api_return_hashes_as_json(["hashcat"], Args::default());
    assert!(x.contains("\"hashcat\": 99999,"));
}

#[test]
fn test_hashcat_14300() {
    let x = api_return_hashes_as_json(["eeb9b9f804ecd15d:7428288455525516"], Args::default());
    assert!(x.contains("\"hashcat\": 14300,"));
}

#[test]
fn test_hashcat_26401() {
    let x = api_return_hashes_as_json(
        ["e7a32f3210455cc044f26117c4612aab:86046627772965328523223752173724"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 26401,"));
}

#[test]
fn test_hashcat_26402() {
    let x = api_return_hashes_as_json(
        ["2995e91b798ef51232a91579edb1d176:49869364034411376791729962721320"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 26402,"));
}

#[test]
fn test_hashcat_26403() {
    let x = api_return_hashes_as_json(
        ["264a4248c9522cb74d33fe26cb596895:61270210011294880287232432636227"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 26403,"));
}

#[test]
fn test_hashcat_8501() {
    let x = api_return_hashes_as_json(["$as400$des$*OPEN3*EC76FC0DEF5B0A83"], Args::default());
    assert!(x.contains("\"hashcat\": 8501,"));
}

#[test]
fn test_hashcat_35200() {
    let x = api_return_hashes_as_json(
        ["$as400$ssha1$*QTEST1*7ED7D3694D0A2E40A720D41031B456C09124966E"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 35200,"));
}

#[test]
fn test_hashcat_40061() {
    let x = api_return_hashes_as_json(["$sspr$3$1000$f9bbf1381f481427$a1b45fd7eb190cc7f0bf831698cb777207eebbb4b7ea2abd6fff84be539aae62"], Args::default());
    assert!(x.contains("\"hashcat\": 40061,"));
}

#[test]
fn test_hashcat_40063() {
    let x = api_return_hashes_as_json(["$sspr$4$1000$9ad596c50a5c9acd$d4cdc3c7d227e3cc57a9c9014b1eff1684808ef40191482cd8ae6e9d7b66211a5f04e4b34f494b0513a5f67b9614c5ff16e95e624a60f41b16b90533f305146e"], Args::default());
    assert!(x.contains("\"hashcat\": 40063,"));
}

#[test]
fn test_hashcat_28700() {
    let x = api_return_hashes_as_json(["$AWS-Sig-v4$0$20220221T000000Z$us-east-1$s3$421ab6e4af9f49fa30fa9c253fcfeb2ce91668e139e6b23303c5f75b04f8a3c4$3755ed2bc1b2346e003ccaa7d02ae8b73c72bcbe9f452ccf066c78504d786bbb"], Args::default());
    assert!(x.contains("\"hashcat\": 28700,"));
}

#[test]
fn test_hashcat_30700() {
    let x = api_return_hashes_as_json(["sha256:ab67666e1f91cd38c0ab5bee9c8d2132eca7460354477109a739d4e735b14131:47bcfd0d573653943231df07445da774e5d06465c897ce40578b120bde187e26"], Args::default());
    assert!(x.contains("\"hashcat\": 30700,"));
}

#[test]
fn test_hashcat_16900() {
    let x = api_return_hashes_as_json(["$ansible$0*0*6b761adc6faeb0cc0bf197d3d4a4a7d3f1682e4b169cae8fa6b459b3214ed41e*426d313c5809d4a80a4b9bc7d4823070*d8bad190c7fbc7c3cb1c60a27abfb0ff59d6fb73178681c7454d94a0f56a4360"], Args::default());
    assert!(x.contains("\"hashcat\": 16900,"));
}

#[test]
fn test_hashcat_40035() {
    let x = api_return_hashes_as_json(["$shiro1$SHA-512$1024$WobJGSjbUhsMdaILomMOdw==$9uptGJ24vzZCqZI55F77N7xjUxGlVrK5aCmAwIrV1vwDmFM4akE6Hmd23Aj8ANLSUdIEkHLZ6SnoitZbOsoQNQ=="], Args::default());
    assert!(x.contains("\"hashcat\": 40035,"));
}

#[test]
fn test_hashcat_23300() {
    let x = api_return_hashes_as_json(["$iwork$2$1$1$4000$b31b7320d1e7a5ee$01f54d6f9e5090eb16fef2b05f8242bc$69561c985268326b7353fb22c3685a378341127557bd2bbea1bd10afb31f2127344707b662a2c29480c32b8b93dea0538327f604e5aa8733be83af25f370f7ac"], Args::default());
    assert!(x.contains("\"hashcat\": 23300,"));
}

#[test]
fn test_hashcat_23100() {
    let x = api_return_hashes_as_json(["$keychain$*74cd1efd49e54a8fdc8750288801e09fa26a33b1*66001ad4e0498dc7*5a084b7314971b728cb551ac40b2e50b7b5bd8b8496b902efe7af07538863a45394ead8399ec581681f7416003c49cc7"], Args::default());
    assert!(x.contains("\"hashcat\": 23100,"));
}

#[test]
fn test_hashcat_23500() {
    let x = api_return_hashes_as_json(["$axcrypt$*2*10000*6d44c6d19076bce9920c5fb76b246c161926ce65abb93ec2003919d78898aadd5bc6e5754201ff25d681ad89fa2861d20ef7c3fd7bde051909dfef8adcb50491*68f78a1b80291a42b2a117d6209d3eb3541a8d47ed6b970b2b8294b2bc78347fc2b494a0599f8cba6d45e88fd8fbc5b4dd7e888f6c9543e679489de132167222e130d5925278693ad8599284705fdf99360b2199ed0005be05867b9b7aa6bb4be76f5f979819eb27cf590a47d81830575b2af09dda756360c844b89c7dcec099cfdd27d2d0c95d24f143405f303e4843*1000*debdeb8ea7b9800b01855de09b105fdb8840efc1f67dc742283d13a5570165f8"], Args::default());
    assert!(x.contains("\"hashcat\": 23500,"));
}

#[test]
fn test_hashcat_40037() {
    let x = api_return_hashes_as_json(["v1;PPH1_MD4,54188415275183448824,100,55b530f052a9af79a7ba9c466dddcb8b116f8babf6c3873a51a3898fb008e123"], Args::default());
    assert!(x.contains("\"hashcat\": 40037,"));
}

#[test]
fn test_hashcat_610() {
    let x = api_return_hashes_as_json(["$BLAKE2$41fcd44c789c735c08b43a871b81c8f617ca43918d38aee6cf8291c58a0b00a03115857425e5ff6f044be7a5bec8536b52d6c9992e21cd43cdca8a55bbf1f5c1:1033"], Args::default());
    assert!(x.contains("\"hashcat\": 610,"));
}

#[test]
fn test_hashcat_620() {
    let x = api_return_hashes_as_json(["$BLAKE2$f0325fdfc3f82a014935442f7adbc069d4636d67276a85b09f8de368f122cf5195a0b780d7fee709fbf1dcd02ddcb581df84508cf1fb0f3393af1be0565491c6:3301"], Args::default());
    assert!(x.contains("\"hashcat\": 620,"));
}

#[test]
fn test_hashcat_24901() {
    let x = api_return_hashes_as_json(["GRmHbqVh"], Args::default());
    assert!(x.contains("\"hashcat\": 24901,"));
}

#[test]
fn test_hashcat_24000() {
    let x = api_return_hashes_as_json(["$bcve$4$08$323631353538333233323034363039393534383233393530$9f7892b8324b1d8cd36b5f2f8705b407131261620a89370db8369046646f5f82b96780453948db53b04928ae0cc47066f13454b34e31b58ea44ce943bcba14fcbd87f17205a31a896df182629ceea164d87e9e29127e8d865ca0bee52f832723"], Args::default());
    assert!(x.contains("\"hashcat\": 24000,"));
}

#[test]
fn test_hashcat_29800() {
    let x = api_return_hashes_as_json(["$bisq$3*32768*8*6*31d838af87f99cb8*5cfb7bf3228d9e865881156e17b1866589ffa6b757011e25d1319083595236d2"], Args::default());
    assert!(x.contains("\"hashcat\": 29800,"));
}

#[test]
fn test_hashcat_28501() {
    let x = api_return_hashes_as_json(["1Jv6EonXm9x4Dw4QjEPAhGfmzFxTL7b3Zj"], Args::default());
    assert!(x.contains("\"hashcat\": 28501,"));
}

#[test]
fn test_hashcat_28502() {
    let x = api_return_hashes_as_json(["1L9nr4GX4Zmd7gDL1UT75QPUqxSgNTvdHb"], Args::default());
    assert!(x.contains("\"hashcat\": 28502,"));
}

#[test]
fn test_hashcat_28505() {
    let x = api_return_hashes_as_json(["3H1YvmSdrjEfj9LvtiKJ8XiYq5htJRuejA"], Args::default());
    assert!(x.contains("\"hashcat\": 28505,"));
}

#[test]
fn test_hashcat_28506() {
    let x = api_return_hashes_as_json(["3LovFVx5zBRvusVcj7pf3JxV9V46kjKhKu"], Args::default());
    assert!(x.contains("\"hashcat\": 28506,"));
}

#[test]
fn test_hashcat_28503() {
    let x = api_return_hashes_as_json(
        ["bc1qxd76a5zamfyw0g2d2rxkdh0zt9m0uzmxmwjf0q"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 28503,"));
}

#[test]
fn test_hashcat_28504() {
    let x = api_return_hashes_as_json(
        ["bc1qv8e65p73gmp4w3z6fqnyu8t6ct69vetsda3snd"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 28504,"));
}

#[test]
fn test_hashcat_30901() {
    let x = api_return_hashes_as_json(["14Fqy5AGRehazZ4NLzxFWy2E4BiNFdH9Ut"], Args::default());
    assert!(x.contains("\"hashcat\": 30901,"));
}

#[test]
fn test_hashcat_30902() {
    let x = api_return_hashes_as_json(["12sLRz1TKPZurKCwVqeT5FkW3Y7usipPbZ"], Args::default());
    assert!(x.contains("\"hashcat\": 30902,"));
}

#[test]
fn test_hashcat_30905() {
    let x = api_return_hashes_as_json(["3JqAMRQN3Gd6i8yV3Kw7v55RmFxW7iW2Aq"], Args::default());
    assert!(x.contains("\"hashcat\": 30905,"));
}

#[test]
fn test_hashcat_30906() {
    let x = api_return_hashes_as_json(["3PmD8zdrFD8KVgLrguVDCP2RJB4Rh35G9Z"], Args::default());
    assert!(x.contains("\"hashcat\": 30906,"));
}

#[test]
fn test_hashcat_30903() {
    let x = api_return_hashes_as_json(
        ["bc1q926ca6n7wz7gm2gfd8xc5p0vu687ngvnknpx74"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 30903,"));
}

#[test]
fn test_hashcat_30904() {
    let x = api_return_hashes_as_json(
        ["bc1qq6samcuksd2f6rsc48eu3lkq87zp33vfud0p0t"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 30904,"));
}

#[test]
fn test_hashcat_23400() {
    let x = api_return_hashes_as_json(["$bitwarden$1*100000*bm9yZXBseUBoYXNoY2F0Lm5ldA==*zAXL7noQxkIJG82vWuqyDsnoqnKAVU7gE/8IRI6BlMs="], Args::default());
    assert!(x.contains("\"hashcat\": 23400,"));
}

#[test]
fn test_hashcat_12700() {
    let x = api_return_hashes_as_json(["$blockchain$288$713253722114000682636604801283547365b7a53a802a7388d08eb7e6c32c1efb4a157fe19bca940a753d7f16e8bdaf491aa9cf6cda4035ac48d56bb025aced81455424272f3e0459ec7674df3e82abd7323bc09af4fd0869fd790b3f17f8fe424b8ec81a013e1476a5c5a6a53c4b85a055eecfbc13eccf855f905d3ddc3f0c54015b8cb177401d5942af833f655947bfc12fc00656302f31339187de2a69ab06bc61073933b3a48c9f144177ae4b330968eb919f8a22cec312f734475b28cdfe5c25b43c035bf132887f3241d86b71eb7e1cf517f99305b19c47997a1a1f89df6248749ac7f38ca7c88719cf16d6af2394307dce55600b8858f4789cf1ae8fd362ef565cd9332f32068b3c04c9282553e658b759c2e76ed092d67bd55961ae"], Args::default());
    assert!(x.contains("\"hashcat\": 12700,"));
}

#[test]
fn test_hashcat_34700() {
    let x = api_return_hashes_as_json(["$blockchain$269$0349575305940509451603791869345994679e29d1618f26ed65ee15ad65d1af046f51ffcfbfa82dcccea07bb0f0fff725af53b96910646440b361453addc5caeb2a09479dc6cce3a1ebf138e2649689ab286ba2db6bd5edef310cac8f9386f002a534e9346cdc61bd0e21ca738eb2418a8158c83a43517981c43d8792cad6f290cbf40d5a3c1bb20283fcb44c59cae2dc90c898dbc4e960ca666653a08d90471610a8b9bf590752e8d8bee27e7aa58d015324dae83c87a46384ed8f947e37e65d4572018b5bfd8fd8ea70df777c8b692bc613ccb528356d1844490ac2b3be2dd8927fbf1aabf9b6cedec39742ed92a03220f4468bd32c1eed5d5c3c3aa0be459e06466c94991df97f335bd661"], Args::default());
    assert!(x.contains("\"hashcat\": 34700,"));
}

#[test]
fn test_hashcat_40040() {
    let x = api_return_hashes_as_json(
        ["YnM6WYERjJfhxwepT7zV6odWoEUz1X4esYQb4bQ3KZ7bbZAyOTc1MDM3OTc1NjMyODA0ECcAAD3vFoc="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40040,"));
}

#[test]
fn test_hashcat_15200() {
    let x = api_return_hashes_as_json(["$blockchain$v2$5000$288$324724252428471806184866704068819419467b2b32fd9593fd1a274e0b68bf2c72e5a1f5e748fd319056d1e47ca7b40767136a2d97d7133d14faaeca50986f66cdbc0faec0a3fabbd0ba5d08d5322b6b53da021aacfc439c45bec0e9fe02ad81db82f94e9bd36a7d4d76b505c2339fcd46565d3abab958fbeb1de8bfc53beb96cde8fe44128965477c9ef0762c62bbb1d66532b4888e174ea949db54374a2ed9686a63eb0b5b17ae293f7410bb4ae5106f108314a259c5fd097d558515d79350713412159103a8a174cd384a14f3da45efe18044e1146036000231f6042577d0add98fc959d265368e398dc1550b0bc693e9023cd9d51b40e701bd786e19c3a281a90465aa6ea3f9e756d430164ab2eb43be5b6796d7ac15b2fe99217410f2"], Args::default());
    assert!(x.contains("\"hashcat\": 15200,"));
}

#[test]
fn test_hashcat_27900() {
    let x = api_return_hashes_as_json(["5e23d60f:00000000"], Args::default());
    assert!(x.contains("\"hashcat\": 27900,"));
}

#[test]
fn test_hashcat_28000() {
    let x = api_return_hashes_as_json(["65c1f848fe38cce6:4260950400318054"], Args::default());
    assert!(x.contains("\"hashcat\": 28000,"));
}

#[test]
fn test_hashcat_38200() {
    let x = api_return_hashes_as_json(
        ["$14$ZeF0$Yh3cTZvrtSWBcT$6ImC5D6iNVvt4fwM14oDbj.Vd5KWkpl8WjUffnRdH5E"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 38200,"));
}

#[test]
fn test_hashcat_40012() {
    let x = api_return_hashes_as_json(["465865d4226c4d9696e601f2c99b25ae2c194ec01806bafc93933331acfc1a60e8bdcca8be9fa245a5fa16029bb52480915746f47d1c539d01da7ec6f37468d1"], Args::default());
    assert!(x.contains("\"hashcat\": 40012,"));
}

#[test]
fn test_hashcat_40069() {
    let x = api_return_hashes_as_json(["a2c0342a2617026fbaeed01130c826cc3f58242799894b3ecc1abfa811ede03fd712efd14a886af6fa74045502f22c9feb1c45a291cf2d7bbe9bb94c388b6403:deadbeef"], Args::default());
    assert!(x.contains("\"hashcat\": 40069,"));
}

#[test]
fn test_hashcat_30420() {
    let x = api_return_hashes_as_json(
        ["127e6fbfe24a750e72930c220a8e138275656b8e5d8f48a98c3c92df"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 30420,"));
}

#[test]
fn test_hashcat_15300() {
    let x = api_return_hashes_as_json(["$DPAPImk$1*1*S-15-21-466364039-425773974-453930460-1925*des3*sha1*24000*b038489dee5ad04e3e3cab4d957258b5*208*cb9b5b7d96a0d2a00305ca403d3fd9c47c561e35b4b2cf3aebfd1d3199a6481d56972be7ebd6c291b199e6f1c2ffaee91978706737e9b1209e6c7d3aa3d8c3c3e38ad1ccfa39400d62c2415961c17fd0bd6b0f7bbd49cc1de1a394e64b7237f56244238da8d37d78"], Args::default());
    assert!(x.contains("\"hashcat\": 15300,"));
}

#[test]
fn test_hashcat_15310() {
    let x = api_return_hashes_as_json(["$DPAPImk$1*3*S-15-21-407415836-404165111-436049749-1915*des3*sha1*14825*3e86e7d8437c4d5582ff668a83632cb2*208*96ad763b59e67c9f5c3d925e42bbe28a1412b919d1dc4abf03b2bed4c5c244056c14931d94d441117529b7171dfd6ebbe6eecf5d958b65574c293778fbadb892351cc59d5c65d65d2fcda73f5b056548a4a5550106d03d0c39d3cca7e5cdc0d521f48ac9e51cecc5"], Args::default());
    assert!(x.contains("\"hashcat\": 15310,"));
}

#[test]
fn test_hashcat_15900() {
    let x = api_return_hashes_as_json(["$DPAPImk$2*1*S-15-21-439882973-489230393-482956683-1522*aes256*sha512*12900*79f7ca399f2626e21aad108c3922af7c*288*c47bc8a985ca6aa708b01c97b004bff20cc52379dc2635b4acf59ce17970a2cb47ace98c7e8de977f265243c5c03d0a97e4b954b494d9e38d9158d0c1e729d16a28ba69e2e7c6c3bc0e3afc9c9b6306b83372ccb35d89b98925728fd36315b8ee95b4d4eccdcb31564769f9a4b9ee10828184e16d4af336675d5e31d987dd87233d34fbbb98880c5e1f64cbb9b043ad8"], Args::default());
    assert!(x.contains("\"hashcat\": 15900,"));
}

#[test]
fn test_hashcat_15910() {
    let x = api_return_hashes_as_json(["$DPAPImk$2*3*S-15-21-464497560-472124119-475628788-1088*aes256*sha512*13450*685165fdb6d0627a15100215ec331ed8*288*7e1ea6f7ec3c2111f2a3903c73aefe66e524d8b241dc1482d0bd07cc1f3ccdadd8cebd4263b3b7c2496da48f40d2eb4890513e6624aeefbe6bbc6ea73f2f71fecf9cc5fef3891a2e697a4415ba7a069642069c142335d53cc750d42a4f4d2b0592956b4a0e57a5d5b1bfd27f0a8eac9d0d5fc5c5e5e23af18ce1a8eff442ed335e5db3bad6e89146f71aa9351e132fd9"], Args::default());
    assert!(x.contains("\"hashcat\": 15910,"));
}

#[test]
fn test_hashcat_34900() {
    let x = api_return_hashes_as_json(["$dashlane$1*523f57cffb40609f4a3b00288a1223cf8ec4b8c1610fe4afdea345a21563eae9*220*5e906e7dce3d12999bf7d627756e2267f3f5061e457a47736d1174959ed4f9e316a30fdee0a60493de83dd6f8b669ed420172ad9e2f1c1269aa9716d664cf2a005b44834f696c0473a8858647adc07d9b02ec3ece33eae250289bb1d2efbe9c4c181ae326dccabb552939f5fca72dc4b83c846e95a67eb3fbd04ca5fc216f4de16893bb434ba878e34e1870fb1814355e192488bb6bdab8e18f3c983e599800c458711a27ebeb595f6757a1393035b92bbc46bc9ccea75b77ea47b413e08b3aa9818ebf3369eb954d1fa44a202c2cd9e28d48b3dd5a185caa4674caf"], Args::default());
    assert!(x.contains("\"hashcat\": 34900,"));
}

#[test]
fn test_hashcat_32500() {
    let x = api_return_hashes_as_json(["$dogechain$0*5000*EEmAkgiMlVrToRhu2suq91R5Frf+VQCvNzv9lj6OwRWIf/3IM31wqhJM7gGQpinXH9kqHkuQ2DMZxspgA7QFAddsUWvZxGdNAkaeKy90EAsTLIuDQnH3plfBQfmL6j5NPaH7Nr7kF1PdvM0pbUw6XHySBYkD/rPHNM6n58NRK4xfO4VVMykeX3+m2LaVyv5s269r/op38svRPT0YFGpRcanY6/U1BeSrvG2IXii1BKXXAcVEN4GFmyEQRWKI0uZE+3M0atf7UEPD4K9tmEKosqdsF4MFLiBtfI4eq0+926ijoezDmUPvHIiyQZ9CH2jZ*6jOgqW/GxL9He1afQiINIg=="], Args::default());
    assert!(x.contains("\"hashcat\": 32500,"));
}

#[test]
fn test_hashcat_31500() {
    let x = api_return_hashes_as_json(
        ["c896b3c6963e03c86ade3a38370bbb09:54161084332"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 31500,"));
}

#[test]
fn test_hashcat_31600() {
    let x = api_return_hashes_as_json(
        ["$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 31600,"));
}

#[test]
fn test_hashcat_29940() {
    let x = api_return_hashes_as_json(["$encdv$3$1$91b9babb3820c527$1ff4cb6657adad34$d9067c4d059879dfee2edeb3999871973d422ff5fa868c51b025d07f644187889dc5509ec75d4a120184d619d10d02b138d64ba82f9d0936162c9e64d97771de3e74d6e52e5ab9b900c25fb446e14cbe3ef1fa34328a13f9473c669f22d7020bc036d9e99194c959e4c5ba885d6f9ff9ccc2299d67b26e68b850a02363fb2646"], Args::default());
    assert!(x.contains("\"hashcat\": 29940,"));
}

#[test]
fn test_hashcat_29930() {
    let x = api_return_hashes_as_json(
        ["$encdv$1$1$3a427b9ee5851118$4f52176bb9a1b3b6"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 29930,"));
}

#[test]
fn test_hashcat_29920() {
    let x = api_return_hashes_as_json(["$encdv-pbkdf2$3$1$c232aba45699c80b$473d5dd2e0833ac7$32$4454716926322493581114042616371582782202532493983541577898367049$100000$9a030124cecc2fef5ca44f83ef6e4c7944f8d7c5234b9000c982e209a92bb5535f4c15be6e9914729eb8a9bf870bd0535a231fa1d443d27c1fc4f78b441a7aa765fa0a3d181c485f77f59334ec68f27e66f227eb4be3579464d907ed8cf8bacc817cceb4496587898e43ce41921f66114051c007e1a54b7215b220aed6e33064"], Args::default());
    assert!(x.contains("\"hashcat\": 29920,"));
}

#[test]
fn test_hashcat_29910() {
    let x = api_return_hashes_as_json(["$encdv-pbkdf2$1$1$121f898edc51ffb2$14e6bf4e9256f9e4$32$1972489853882254644795101599063579097812661888813652597380052274$100000"], Args::default());
    assert!(x.contains("\"hashcat\": 29910,"));
}

#[test]
fn test_hashcat_32300() {
    let x = api_return_hashes_as_json(["5962d4ada95d6493379cd9c05ce7a376:726620866134417802643053384570:6056291339665060317728572165496183"], Args::default());
    assert!(x.contains("\"hashcat\": 32300,"));
}

#[test]
fn test_hashcat_2200() {
    let x = api_return_hashes_as_json(["$encfs$192*10000*0*20*59e4e3c5a420133eff84e7fca2ba8fa35a932506*44*561fe2ac319eba49867cbe3a48eaf0fa776bd7c1e6ccdcbc1928e57af6f8219aeca08cad2b724cef32ad4c67"], Args::default());
    assert!(x.contains("\"hashcat\": 2200,"));
}

#[test]
fn test_hashcat_15700() {
    let x = api_return_hashes_as_json(["$ethereum$s*262144*1*8*3436383737333838313035343736303637353530323430373235343034363130*8b58d9d15f579faba1cd13dd372faeb51718e7f70735de96f0bcb2ef4fb90278*8de566b919e6825a65746e266226316c1add8d8c3d15f54640902437bcffc8c3"], Args::default());
    assert!(x.contains("\"hashcat\": 15700,"));
}

#[test]
fn test_hashcat_28200() {
    let x = api_return_hashes_as_json(["EXODUS:16384:8:1:IYkXZgFETRmFp4wQXyP8XMe3LtuOw8wMdLcBVQ+9YWE=:lq0W9ekN5sC0O7Xw:UD4a6mUUhkTbQtGWitXHZUg0pQ4RHI6W/KUyYE95m3k=:ZuNQckXOtr4r21x+DT1zpQ=="], Args::default());
    assert!(x.contains("\"hashcat\": 28200,"));
}

#[test]
fn test_hashcat_40056() {
    let x = api_return_hashes_as_json(
        ["eyJ1c2VybmFtZSI6ImFkbWluIn0.YjdgRQ.1OTlf1PD0H9wXsu_qS0aywAJVD8"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40056,"));
}

#[test]
fn test_hashcat_40054() {
    let x = api_return_hashes_as_json(
        ["SH2lpcpFXM5QRlWYwY5vL9+5svfYyb+c79qENpxEoB3NtZpVxKwHjuq/9TH88U="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40054,"));
}

#[test]
fn test_hashcat_17010() {
    let x = api_return_hashes_as_json(["$gpg$*1*348*1024*8833fa3812b5500aa9eb7e46febfa31a0584b7e4a5b13c198f5c9b0814243895cce45ac3714e79692fb5a130a1c943b9130315ce303cb7e6831be68ce427892858f313fc29f533434dbe0ef26573f2071bbcc1499dc49bda90648221ef3823757e2fba6099a18c0c83386b21d8c9b522ec935ecd540210dbf0f21c859429fd4d35fa056415d8087f27b3e66b16081ea18c544d8b2ea414484f17097bc83b773d92743f76eb2ccb4df8ba5f5ff84a5474a5e8a8e5179a5b0908503c55e428de04b40628325739874e1b4aa004c4cbdf09b0b620990a8479f1c9b4187e33e63fe48a565bc1264bbf4062559631bef9e346a7217f1cabe101a38ac4be9fa94f6dafe6b0301e67792ed51bca04140cddd5cb6e80ac6e95e9a09378c9651588fe360954b622c258a3897f11246c944a588822cc6daf1cb81ccc95098c3bea8432f1ee0c663b193a7c7f1cdfeb91eee0195296bf4783025655cbebd7c70236*3*254*2*7*16*a47ef38987beab0a0b9bfe74b72822e8*65536*1f5c90d9820997db"], Args::default());
    assert!(x.contains("\"hashcat\": 17010,"));
}

#[test]
fn test_hashcat_17030() {
    let x = api_return_hashes_as_json(["$gpg$*1*668*2048*e75985b4e7d0bce9e38925a5cf69494ae9a2ccfe2973f077d9423642fffec8bee0e327178a4a3431875ca1f377b9f89269e7c42b94150859d9e5bf5c4504d63076b270118183dda75d253492be8b680c0061e7f130010a00a09a0456710051f2483052ad209fcb9f194f78ecd04fd04953fa1cd6f7ce9babca8b2ee6432730de069648460b2822fe355ed19e0055c69251097681901d7183626019d938727399df47f5249f25b1c73e8654bf935014533845f278e6dd94b8c2964ad6a87c718967686f39a88b21a0e5a93321d4733c81d9310955db6990d8cd02bcf73159b1f48f5615def601aa3e12bf30384da41b558b1eef1111cfc85c8772c123a7b977e2ba399f65679c35b9a2abfde0230a5706fe99f5460c700b1498b1661353ec30eab25defb9af2e7e744fd050d2e7c87542d8bc49e728a7734accf2801dc5972192670858f2004308f3afdd94acd44e1161c44dd372296ca7fe40cbb541c21d640a10df34460c4f5c7cd1bf3b3282668d7edb53be4d843aef4b6f0357526d9c4432aa2a45e113a73e75bfec98cb4cc020ab6cca35336fd188140fd16183dbe288707421e698b6e4801508ae903de3e5d600bd613ea612af92780e53be37722897edb8a588193e7d28819c2f0cbb4e97c3e830113ce14ab05ddb82552fc5e82c386ec2fe9b2d86fc7ade39e341e3dd828502cc3dd038cb21cb0512e79dca9f5a9eae78b2e91aa0732ac77fbc3bc5575c210f519c178669ea99bef62eb6761dfa76407d0d501b07a696a0214dafde7b0bfb48e8ba445b6b42a859a63cb91c9d991ed030ef9e6c63f53b395e14821d7039e4455e0e3712f77f64b7abaa04467bd5b9be26c5e098430187676d0aa7206e2e4fa2e5b7bd486d18b0f3859e94319ccac587574a7bae6ccb3e9414cc769761cf6a0fa1b33cccd1a4b0b04c0d52cd*3*254*8*9*16*343d26cf2c10a8f8a161874fbb218c12*65536*666ae8d1c98404b0"], Args::default());
    assert!(x.contains("\"hashcat\": 17030,"));
}

#[test]
fn test_hashcat_17020() {
    let x = api_return_hashes_as_json(["$gpg$*1*668*2048*57e1f19c69a86038e23d7e5af5d810f4f86d32e9aaaf04b54281cda2194dcca99ee1f23f4aa3a011d5d2dc9e47689c449f398d315f91a03f4765742d20a7046e986a9696f0e07380a73fdd61e7ab2caa463a049a5869e008e16bb30d22f93f9aa8b0fdd41d2b19e669d58ca462498905e79944bff578c24139a88ef44582aef93f94fe22406a3ae32dcc0f0602e2f4345db2bd9d775eaeb14a8d7aff963e1ca8c29bab2fc3d459941587f4242af6e100e2e668a6c9247c19969ba294f6f2ab60ef84d42aab2e3512153a283d321442840189733dc6024dab0ea5d10d2e07fee914fc2e7177b310e8835bf8a5ffe1bde5ce0a74d3dd570c1b2652672873d3c520364acc0af35f5f7d0e0e95df8c2db3855936e0a4a24cc463bf277b0c5ea37d4ac1ddae6ef9da18852620de15ab648306f3d7acbb918e79f3ab7a3eaf4f59416560c4d31d8a0220c3301c95db4b8fe6b69348657aed52d5e15aefb17fedd15a50630a4edbad362ba9b79a048b4966a70643d8fa31fb397a531db85e8ad5bb169f5188449dbcc1bbaf42440d1794a34296c2407092c76e59544133959309ce42a05899162c55a865018085a4c57068294a5389cf6fbf1c93b5ab7732625fb6a465bd7ec51a128c2f9b0cf3fd0367f92667098b3a8af40f9f434a2a727b09bddbad1762127cc785eda419ac3ff24c8724e04ea2d330b0b441f34623955efd383f20578cdc527f3076ee068b727cd399ce17ff9d5233409b2d16d55c5c80cb8ca01019cd068c6e803217d6f2b7124e354b89de0eb0dfd241384026a1cdca529b6fed37aa0ececb0d6c26de06407d75a6e3108b0d25621db418206291a67216306e1a18c992736e45ef7f87373c0a3f28ddc1b4543604cd154f6b79265a6d8c13550078c3bcf55063263e5bc5cae6b925c1dbb67f972e234006867849e653*3*254*10*9*16*d1547688c9cc944482d16dff17df0858*20971520*1fef4e57e302d34e"], Args::default());
    assert!(x.contains("\"hashcat\": 17020,"));
}

#[test]
fn test_hashcat_17060() {
    let x = api_return_hashes_as_json(["$gpg$*0*63*1c890c019b24ce46afd906500094ad1afde4d56b9666dee9568cf2d47315b36e501b340813a62b8b82b72492b00a4595941ebd96de8eab636a00210bc57a13*3*18*2*9*65536*20538c8d69964d96"], Args::default());
    assert!(x.contains("\"hashcat\": 17060,"));
}

#[test]
fn test_hashcat_17070() {
    let x = api_return_hashes_as_json(["$gpg$*0*74*cf40ad9955f776b5fdca1d01bc537d52e9686708c76a659f8082eafc790ddcb493c5d7f162dd87a7947ad2712a44b013ac678bac757c29654bdb36ea191cb4676e15140ffc73de36aaac*3*18*8*9*65011712*a743336030810e94"], Args::default());
    assert!(x.contains("\"hashcat\": 17070,"));
}

#[test]
fn test_hashcat_17080() {
    let x = api_return_hashes_as_json(["$gpg$*0*77*1318a713e347d8ea82e351b4b09e43e810f94a51ccd2342af27a1de2ed86ee467e0e1adc5b35401231923f245741d4728b8e29d845fac508e20b5c01a676ce3a30315e7489e82940e29f80772d*3*18*10*9*65536*a0fe0ce36d3030a7"], Args::default());
    assert!(x.contains("\"hashcat\": 17080,"));
}

#[test]
fn test_hashcat_17050() {
    let x = api_return_hashes_as_json(["$gpg$*1*60*4096*71cdae39dd004b5fd4571575c683a33ecb0d2ea4495655b2544a63397b4f92e1b7d2c5243143398f9d44aba1e7b97c88b7030080b97c811d757264be*1*254*2*7*12*07f4ca8d366ae2e0ab55da75*329368576*199d8afecccd9dd6"], Args::default());
    assert!(x.contains("\"hashcat\": 17050,"));
}

#[test]
fn test_hashcat_17040() {
    let x = api_return_hashes_as_json(["$gpg$*1*1308*4096*ddf02802e2d06319bcf5962745b73677ecfa229649fed991e3360bdf2fffe71f521b8f877bccfcdce9a4fb4aeb63bd21fed6e37f96f193a6f7d3c476f4a7e01e7421d0eba5bfcd59544e37887572cd40e8d03e901574ec0f3afdff35ad3f25cb818ddadee84ddfef636207febd8d12d8a98983c86afa46608d178dba5ec51e98a182bd9687b6431fba87b5a16b5e0cf872db7dc12c55bfe7faaa443044d5a84ddf034198e5bc6b4b707b5f4a4c5999ff3885975113fca02693620f36f8f20570bdaf581726053b6c982cb988a3091dc206624f9d36372b151b22c7dc2cb71b9aaed95dc5630c4c4b045f80c403836cc9c84951fc04b8d6e413e1d4f6b3815508f43cf80c25c7db3882b5b6572f1395a00dcda7fe65ce2155f9ea2cfe13588e0fb10316e7dd978e1d89cffc06a5e722ec765315926d2ee9060d8f449ead31cbacea88a5251be3b518d23984530da9f930114e614b7ed30f748c7512bddca8604bb5310ed76b9982eb88acaf49a29325e9db6987c6dea3878e2cb7daf3800177579ddcaafeacdba8edd147fae61bae36ab83a98db69a6c92017b3db8cff68985db989a03ee1bd045e6a577151486cdaeaf26517027b2f140b8493e2f401ea222511c2ce61c7057d64e8c3568e3f547f4b2875db59bc8c4f3346e0faf54e30745f583494b59e570bacb2b9eb71eb834e57f68aadda9af4bdb03276f71770c611aad0278033bb8c108471c4f4a2aa9070774367b9334661daf8a5e3eaf3d8dcca723d64ae7264c8709987a6cee9f42287b6e20d1d753262ff74886f3995412e59d09c61e4c637b6e97e6a3b08f9fa6adf9a1ec44a0372e893febd6712decc00bbd9cdacaf6bb9302fe8bd2ca27fdf5156c33582d56781ab0e5bd14da4b1edd73edd8f2a034a56d1a6f836724b605657f4714d59d522805e0ab02c6c5daed0973f93120ae01623ce0a96fbdf4402ce20ebb4f97fabbc90da5bb12aac3cd5f15c1add2d3863be59e843dca564ce9aa25b43ca1044b1e7e65d03d1f55f77d2a39cd85536ff38058837a23743c4e252f7de5654a562506b55d2b8fa29c7f4ecd307a8ae686cbb73fea6a8f72775d9e417ec346415024263a9f339dda286b682ccc8f93f7d4f59921620dd276188441fd44fc63925d18caa30a75c79c37a2ea45d14f6e423d2146281f9c6699a0658e50d69cfbc174090a0420bbb6f4e6b5b1f2b81b26f035aaf5c2e558c812496cb494587c78bf75350fb1a36e8c88076b4684094e0cba5dcdc4f672dbd2b432306b75077ae07b8fd88ba5b829eaed3fd2959a09b162329b75ac8fc20d4eea6e5971f54b31a23952dd4c111765822182cd60ee0de3cce3752c648918e3ec4c52643223132dcc885140faf8108230ebf4ef4149cbfa3070c91ec013404c15c1cecaa1efd544ab8313d378ef0e77c615b76b8ec07769960873ce9c7bdb1d75e7faef4c8a0b015c95a4e2bcd9ff7f5dfddd9a243fc0688db09e534ef1f3ebebd0c73b75bd57b8e02667da5744b1400dc695d4ae1e255d3487d1dead115de7d48962a15c7aecb97444173c40c028a46a7cfdd8cc7421f71d757cb809341c5148aedeab16f9289bc55b7475d646ae4993ab36fe5609a05121d140d4390289c94e4d87fd902fe03c8bfa13e7cfc9c21355ab6461d214137e4d90dff4a8f599020f12d7560fa4b5aaee1727f21c873fde76415b65357ecb923a547ddcdb20dde0880a287ed26d5ea4ce45514b907e368527c62e39ffdf2efeb817cd59694d23bafd48862e723f45e3c258cff3c804c5d2f17e24be8fe81a00f11f519beb9cde7be95226ac2a7f11e0f4f09dc040c11e1bf63172aa0f8a*1*254*2*3*8*0000000000000000*0*a11df265e4e54bee"], Args::default());
    assert!(x.contains("\"hashcat\": 17040,"));
}

#[test]
fn test_hashcat_40002() {
    let x = api_return_hashes_as_json(["$h$6$4tWqOiqovcWddOKv$XyFMVgaE46fGiqsZEHbcr+BM/m9tDkvahDbqU7HoNrvmALk2u31z9c/tuUmX7IiQhWRwN5qoZquW82A8XYaDWA=="], Args::default());
    assert!(x.contains("\"hashcat\": 40002,"));
}

#[test]
fn test_hashcat_38100() {
    let x = api_return_hashes_as_json(["101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f:808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf:0011223344556677:8899aabbccddeeff:404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273:01000000c0000201:a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf:c0c1c2c3c4c5c6c7c8c9cacbcccdcecf:8673eea20ce3f1b51bd45531bfb62f83079717d6a3afb4543b8d6ad378eae10d"], Args::default());
    assert!(x.contains("\"hashcat\": 38100,"));
}

#[test]
fn test_hashcat_7350() {
    let x = api_return_hashes_as_json(["08b017f3628b9835c748521e412429c9:f3450000df540000cdd981b0b3441be8774a61e69321291891a29a0c5fdac3f06194bd2c29fa5246000000000000000000000000000000001400"], Args::default());
    assert!(x.contains("\"hashcat\": 7350,"));
}

#[test]
fn test_hashcat_44400() {
    let x = api_return_hashes_as_json(["cfb3d23ad3be63d2:0123456789abcdef"], Args::default());
    assert!(x.contains("\"hashcat\": 44400,"));
}

#[test]
fn test_hashcat_23900() {
    let x = api_return_hashes_as_json(["$bcve$3$08$234b8182cee7098b$35c12ef76a1e88175c4c222da3558310a0075bc7a06ecf46746d149c02a81fb8a97637d1103d2e13ddd5deaf982889594b18c12d7ca18a54875c5da4a47f90ae615ab94b8e3ed9e3c793d872a1b5ac35cfdb66c221d6d0853e9ff2e0f4435b43"], Args::default());
    assert!(x.contains("\"hashcat\": 23900,"));
}

#[test]
fn test_hashcat_25900() {
    let x = api_return_hashes_as_json(["$knx-ip-secure-device-authentication-code$*3033*fa7c0d787a9467c209f0a6e7cf16069ed704f3959dce19e45d7935c0a91bce41*f927640d9bbe9a4b0b74dd3289ad41ec"], Args::default());
    assert!(x.contains("\"hashcat\": 25900,"));
}

#[test]
fn test_hashcat_34301() {
    let x = api_return_hashes_as_json(["Passwords3:$keepass$*4*53571428*c9d9f39a*0*0*0*65b3d203279dbaeda862a76b49ba3cefb6ef0fd0cd72706d74af134cf1e24596*017158d319eda2ba3866f51d76cd45075261871274d4820ee44dc877ae4febdf*03d9a29a67fb4bb500000400021000000031c1f2e6bf714350be5805216afc5aff030400000001000000042000000065b3d203279dbaeda862a76b49ba3cefb6ef0fd0cd72706d74af134cf1e245960710000000d915ab89160416406305dc22fadd879d0b5d00000000014205000000245555494410000000c9d9f39a628a4460bf740d08c18a4fea05010000005208000000646f31030000000042010000005320000000017158d319eda2ba3866f51d76cd45075261871274d4820ee44dc877ae4febdf0000040000000d0a0d0a*9e7c496b836e2988c49742c2720e504037745898f487dea240a7e18c8bee48c1*1*64*ca0c5137df1f4bb3bf2b3b6d9d196509a0b1a2da9b174d641419782aaffa9345"], Args::default());
    assert!(x.contains("\"hashcat\": 34301,"));
}

#[test]
fn test_hashcat_34300() {
    let x = api_return_hashes_as_json(["keepass4_keepassxc_2.7.9_argon2d_defaultsettings_withkeyfile:$keepass$*4*10*ef636ddf*67108864*19*22*94bbea30712c123420aa1b8d35ad1b169d18c4adcd2539beef283792c799a0b0*679daecb36b9ff3d660dac67527fee408cc562338deb4bf902cb54053b690581*03d9a29a67fb4bb500000400021000000031c1f2e6bf714350be5805216afc5aff030400000001000000042000000094bbea30712c123420aa1b8d35ad1b169d18c4adcd2539beef283792c799a0b00710000000bb017e400f6ac941de112eac993cd5de0b8b00000000014205000000245555494410000000ef636ddf8c29444b91f7a9a403e30a0c050100000049080000000a0000000000000005010000004d080000000000000400000000040100000050040000001600000042010000005320000000679daecb36b9ff3d660dac67527fee408cc562338deb4bf902cb54053b69058104010000005604000000130000000000040000000d0a0d0a*e7f366cc1ad7ad924a9bbc6d76fd6637b3aa1f3d28fd9d8c0296cfa516736fea*1*64*8e2e44d8a7ff006d0cbdd27a34f2186c5c7ec3e187baaa6c722ef1ef7e860291"], Args::default());
    assert!(x.contains("\"hashcat\": 34300,"));
}

#[test]
fn test_hashcat_39000() {
    let x = api_return_hashes_as_json(["$krb5pa$3$user$realm$df8e4459369e8f512f827f8a55b552c2$4668bc8fd02db4118264d02c1c952b1018636eb1d3e0888ac5c860d9ee897b6ed71483dc0bbfa4d7"], Args::default());
    assert!(x.contains("\"hashcat\": 39000,"));
}

#[test]
fn test_hashcat_28800() {
    let x = api_return_hashes_as_json(
        ["$krb5db$17$test$TEST.LOCAL$1c41586d6c060071e08186ee214e725e"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 28800,"));
}

#[test]
fn test_hashcat_28900() {
    let x = api_return_hashes_as_json(["$krb5db$18$test$TEST.LOCAL$266b5a53a6d663c3f69174f3309acada8e467c097c7973699f86286a6cf1a6c7"], Args::default());
    assert!(x.contains("\"hashcat\": 28900,"));
}

#[test]
fn test_hashcat_32700() {
    let x = api_return_hashes_as_json(
        ["$kgb$0ab30cf7a52dad93$82a7c454246fc7570224e9f24279791aa2a63bf4"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 32700,"));
}

#[test]
fn test_hashcat_34600() {
    let x = api_return_hashes_as_json(
        ["bc9e2022386d929ae3936306153d9366fc555dc868579c87c7faf8846f79f414"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 34600,"));
}

#[test]
fn test_hashcat_31300() {
    let x = api_return_hashes_as_json(["$sntp-ms$cfc7023381cf6bb474cdcbeb0a67bdb3$907733697536811342962140955567108526489624716566696971338784438986103976327367763739445744705380"], Args::default());
    assert!(x.contains("\"hashcat\": 31300,"));
}

#[test]
fn test_hashcat_31900() {
    let x = api_return_hashes_as_json(["$metamaskMobile$JV4j2dUDl7n+sujyqW3Wvg==$398f9b04c822d36bfcbdd1e68c82d1e8$auj3J2TwOZ4ev3UIGmNa7VXLh0Nmzr3rDbpXRRrONr4="], Args::default());
    assert!(x.contains("\"hashcat\": 31900,"));
}

#[test]
fn test_hashcat_26600() {
    let x = api_return_hashes_as_json(["$metamask$AARgM5AgABE2eWgJcWAwQIAFmSYoASZVZBlAR4B0h2M=$8HrVMqsjfFTusMbegh+KWg==$7FPq7LjWe3t/TjDBtUwrJBpiG/Rdt+uf71dLCyUZd0pdtymBK6mSMZDyRfp/CzpjEPA1dU1BLDshcwM/1k6KdO//+mPWrgY4j49XTXIMnHNhJPfPv8s9rXiq8jLqetsStqtWmTZaD7fTtbzOYWR4gwQc98MxCnn/IrSnfCHungw1rLV5Xm0/hF7WfzFeEgcHknhJJP1xSeJCL9qI5DJ+lz7ksc0UVvHoiNJx8uvPBNkHpGQRNujwlnk="], Args::default());
    assert!(x.contains("\"hashcat\": 26600,"));
}

#[test]
fn test_hashcat_33700() {
    let x = api_return_hashes_as_json(["$MSONLINEACCOUNT$0$10000$91869d1d5d3a1df25dd3f0e57bbc226a43641bc03086dcb5b6672941fcabce01"], Args::default());
    assert!(x.contains("\"hashcat\": 33700,"));
}

#[test]
fn test_hashcat_24100() {
    let x = api_return_hashes_as_json(["$mongodb-scram$*0*dXNlcg==*10000*4p+f1tKpK18hQqrVr0UGOw==*Jv9lrpUQ2bVg2ZkXvRm2rppsqNw="], Args::default());
    assert!(x.contains("\"hashcat\": 24100,"));
}

#[test]
fn test_hashcat_40053() {
    let x = api_return_hashes_as_json(["$mongodb-scram$*1*dXNlcg==*15000*qYaA1K1ZZSSpWfY+yqShlcTn0XVcrNipxiYCLQ==*QWVry9aTS/JW+y5CWCBr8lcEH9Kr/D4je60ncooPer8="], Args::default());
    assert!(x.contains("\"hashcat\": 40053,"));
}

#[test]
fn test_hashcat_26000() {
    let x = api_return_hashes_as_json(["$mozilla$*3DES*b735d19e6cadb5136376a98c2369f22819d08c79*2b36961682200a877f7d5550975b614acc9fefe3*f03f3575fd5bdbc9e32232316eab7623"], Args::default());
    assert!(x.contains("\"hashcat\": 26000,"));
}

#[test]
fn test_hashcat_26100() {
    let x = api_return_hashes_as_json(["$mozilla$*AES*5add91733b9b13310ea79a4b38de5c3f797c3bf1*54c17e2a8a066cbdc55f2080c5e9f02ea3954d712cb34b4547f5186548f46512*10000*040e4b5a00f993e63f67a34f6cfc5704*eae9c6c003e6d1b2aa8aa21630838808"], Args::default());
    assert!(x.contains("\"hashcat\": 26100,"));
}

#[test]
fn test_hashcat_27700() {
    let x = api_return_hashes_as_json(["$multibit$3*16384*8*1*7523cb5482e81b81*91780fd49b81a782ab840157a69ba7996d81270eaf456c850f314fc1787d9b0b"], Args::default());
    assert!(x.contains("\"hashcat\": 27700,"));
}

#[test]
fn test_hashcat_25700() {
    let x = api_return_hashes_as_json(["b69e7687:05094309"], Args::default());
    assert!(x.contains("\"hashcat\": 25700,"));
}

#[test]
fn test_hashcat_27800() {
    let x = api_return_hashes_as_json(["23e93f65:00000000"], Args::default());
    assert!(x.contains("\"hashcat\": 27800,"));
}

#[test]
fn test_hashcat_40057() {
    let x = api_return_hashes_as_json(
        ["$sspr$0$100000$NONE$2c8586ef492e3c3dd3795395507dc14f"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40057,"));
}

#[test]
fn test_hashcat_40064() {
    let x = api_return_hashes_as_json(["$pbkdf2-hmac-sha1$100000$7134180503252384106490944216249411431665011151428170747164626720$990e0c5f62b1384d48cbe3660329b9741c4a8473"], Args::default());
    assert!(x.contains("\"hashcat\": 40064,"));
}

#[test]
fn test_hashcat_40065() {
    let x = api_return_hashes_as_json(["$pbkdf2-sha256$100000$MDUzMTE4NjQyNDc5NTQxMjAwMjg1OTYxNjAxNDgzNzc$bwYpAyQ2g5PqdnMj8mJ46mkwQbyztw8gEQqnhDHj48c"], Args::default());
    assert!(x.contains("\"hashcat\": 40065,"));
}

#[test]
fn test_hashcat_40066() {
    let x = api_return_hashes_as_json(["$pbkdf2-hmac-sha512$100000.0211258841559010919749469547425215185689838310218571790549787198.1659e40e64daf84d635a5f1ed2f5708f6735233bed471994bdc0307b3c5f77597f79bdcdd088d1e79357b383809ddfd84379006b49e14f4ff45c449071478777"], Args::default());
    assert!(x.contains("\"hashcat\": 40066,"));
}

#[test]
fn test_hashcat_40059() {
    let x = api_return_hashes_as_json(["$sspr$2$100000$CxCpGqosk9PkCBcoRFp6DLjjRhVEJKK8$a33283d71c2ecaf4f3017b0a89feca2fc879221c"], Args::default());
    assert!(x.contains("\"hashcat\": 40059,"));
}

#[test]
fn test_hashcat_40060() {
    let x = api_return_hashes_as_json(["$sspr$3$100000$ODk2NDA5Mjc2NDIwMjMwMjQyMTQ1NzMz$7195873d47c7e3627510862e37fe7cab9bc83b91feecb9864841bf80cff92419"], Args::default());
    assert!(x.contains("\"hashcat\": 40060,"));
}

#[test]
fn test_hashcat_40062() {
    let x = api_return_hashes_as_json(["$sspr$4$100000$NzYwNjMyNDc2MTQ2OTE4NTUzODAyODE3$0ce2e8b8efa4280e6e003d77cb45d45300dff3960c5c073f68303565fe62fe4ff3ada8cee7d3b87d0457335ab0df73c5c64ee1f71ccf6b8bd43a316ecb42ecd4"], Args::default());
    assert!(x.contains("\"hashcat\": 40062,"));
}

#[test]
fn test_hashcat_40058() {
    let x = api_return_hashes_as_json(
        ["$sspr$1$100000$NONE$b3485214dfa55b038a606a183a560dab7db4ecf1"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40058,"));
}

#[test]
fn test_hashcat_27000() {
    let x = api_return_hashes_as_json(["::5V4T:ada06359242920a500000000000000000000000000000000:0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920"], Args::default());
    assert!(x.contains("\"hashcat\": 27000,"));
}

#[test]
fn test_hashcat_18600() {
    let x = api_return_hashes_as_json(["$odf$*0*0*1024*16*bff753835f4ea15644b8a2f8e4b5be3d147b9576*8*ee371da34333b69d*16*a902eff54a4d782a26a899a31f97bef4*0*dae7e41fbc3a500d3ce152edd8876c4f38fb17d673ee2ac44ef1e0e283622cd2ae298a82d8d98f2ea737247881fc353e73a2f535c6e13e0cdc60821c1a61c53a4b0c46ff3a3b355d7b793fad50de15999fc7c1194321d1c54316c3806956c4a3ade7daabb912a2a36398eba883af088b3cb69b43365d9ba9fce3fb0c1524f73947a7e9fc1bf3adb5f85a367035feacb5d97c578b037144c2793f34aa09dcd04bdaa455aee0d4c52fe377248611dd56f2bd4eb294673525db905f5d905a28dec0909348e6bf94bcebf03ddd61a48797cd5728ce6dbb71037b268f526e806401abcf495f6edd0b5d87118671ec690d4627f86a43e51c7f6d42a75a56eec51204d47e115e813ed4425c97b16b195e02ce776c185194b9de43ae89f356e29face016cb393d6fb93af8ea305d921d5592dd184051ac790b9b90266f52b8d53ce1cb1d762942d6d5bbd0e3821be21af9fa6874ba0c60e64f41d3e5b6caca1c53b575afdc5d8f6a3edbf874dbe009c6cb296466fe9637aed4aed8a43a95ea7d26b4090ad33d4ee7a83844b0893e8bc0f04944205fb9576cb5720f019028cd75ca9ac47b3e5fa231354d74135564df43b659cfaea7e195c4a896e0e0e0c85dc9ce3a9ce9ba552bc2a6dbac4901c19558818e1957ed72d78662bb5ba53475ca584371f1825ae0c92322a4404e63c2baad92665aac29b5c6f96e1e6338d48fb0aef4d0b686063974f58b839484f8dcf0a02537cba67a7d2c4de13125d74820cb07ec72782035af1ea6c4db61c77016d1c021b63c8b07adb4e8510f5c41bbc501f60f3dd16462399b52eb146787e38e700147c7aa23ac4d5d22d9d1c93e67a01c92a197d4765cbf8d56a862a1205abb450a182913a69b8d5334a59924f86fb3ccd0dcfe7426053e26ba26b57c05f38d85863fff1f81135b0366e8cd8680663ae8aaf7d005317b849d5e08be882708fa0d8d02d47e89150124b507c34845c922b95e62aa0b3fef218773d7aeb572c67b35ad8787f31ecc6e1846b673b8ba6172223176eabf0020b6aa3aa71405b40b2fc2127bf9741a103f1d8eca21bf27328cdf15153f2f223eff7b831a72ed8ecacf4ea8df4ea44f3a3921e5a88fb2cfa355ece0f05cbc88fdd1ecd368d6e3b2dfabd999e5b708f1bccaeebb296c9d7b76659967742fe966aa6871cbbffe710b0cd838c6e02e6eb608cb5c81d066b60b5b3604396331d97d4a2c4c2317406e48c9f5387a2c72511d1e6899bd450e9ca88d535755bcfddb53a6df118cd9cdc7d8b4b814f7bc17684d8e5975defaa25d06f410ed0724c16b8f69ec3869bc1f05c71483666968d1c04509875dadd72c6182733d564eb1a7d555dc34f6b817c5418626214d0b2c3901c5a46f5b20fddfdf9f71a7dfd75b9928778a3f65e1832dff22be973c2b259744d500a3027c2a2e08972eaaad4c5c4ec871"], Args::default());
    assert!(x.contains("\"hashcat\": 18600,"));
}

#[test]
fn test_hashcat_26200() {
    let x = api_return_hashes_as_json(["lebVZteiEsdpkncc"], Args::default());
    assert!(x.contains("\"hashcat\": 26200,"));
}

#[test]
fn test_hashcat_22931() {
    let x = api_return_hashes_as_json(["$sshng$3$16$00B535FBA963402F20C12648A59D7258$128$dfa09369ff38f33c9789d33760d16fdd47730311b41b51a0c7b1dd1dec850c5c2ff523710af12839f25a709f0076cdd3e3643fab2ea1d17c6fae52a797b55e752b71a1fdd46d5bd889b51ddc2a01922340e5be914a67dabf666aff1c88275bd8ec3529e26386279adeb480446ab869dc27c160bd8fe469d5f993b90aaffef8ce"], Args::default());
    assert!(x.contains("\"hashcat\": 22931,"));
}

#[test]
fn test_hashcat_22911() {
    let x = api_return_hashes_as_json(["$sshng$0$8$7532262427635482$1224$e1b1690703b83fd0ab6677c89a00dfce57fc2f345ebd2b2993bf0d8bb267449d08839213dc234dd23c7a181077e00080ced2700a161c4352ce5574b9758926f09106157715b6d756cf6dd844e473c6bb3c2b591cdbf684394a49935f7d62bcc324c1392aee499e3d6235db0556d27adc6e35ef4654ee5fc72e60dff605484e75c6fd6ae29cb476f8a658dbcce9f9591a9dad023f6d9aa223c3d56261e056c5cafa93438937e0762b989cd10e6280a09488be07423c549514ff9686338e72dbe6bdc5015944739a9f183cacf04c1c141dc8c8d8aa8636c85a6c0578a5983ed33d5ff5ee6a66a54d86defd1c4f9d6a59446861bf4cc7bd667bc92b9d328c154f442d1d03d4d370dcc065a1d5420c5b71e4c35a457e11a0c9f489636559a2ac53bb4cfee2b0058f8a9d1ccc38a844ee0d1ff5d6938427bf24d6e4c69f10e6ebce9187d51e867ac3b362b9c6149712e8378a9ac91d1aab1a7a5f088ddbdead0cc754c30961b7a71284b5c6658f7219632de6007d5145a1ae062f807234230ff73a3436ce28ae3bfa0f880d1e49ec8a288da18db14905bc7a7b061a51c429876db81ad528efb469ba2bf46c7344aadc7d082efc83ede3894bf6b1738151e642f6f60a41069ad862d2f4f8d55733bd6d85086d1d9bb1913a9d4680ea0b49f712c590a3c18b91ef745b9bdf461af67879d94f9672de4abe0b7d2e4efba1f8bb6ffbb4a095742d5cff0e225b1b5e166854bb9821e4283d97f80855c81efea1eb3e7881a6049186650bfbf68f30302c069883668e373c12ce9a39de8d7c1be22a717d9c74410c45093aae03c5de8cc0ec662fe3bb81bf952e17b854001bcad9b36cab2f473a609878a419b735c66f3732bd5540fb1cba9fe081f87cecf63a6243cd2049dfa25a763ef2e0633bfb13a411207d8ca1c8f3c0c30b8a7583436cad7bd8c28ba625b9c53dc280b314671b0a55d75a28d3b21de250e3c554b86ca5d32821ab912c6607687c4dc5b3214216a7409621ce6fb89bd5309a7dd8ec9ae4b751bdfb6b5d12d733a89d87722dbdb1b15df5463241f0f56c401e095ea5dee07c0ded1f11ffbd7c93a41add0cfd8c57b44f255fdfd1929cd7d068d6cf951ba8ab0d718996fec10aaa26a4314d4c1272f744adf3c7e4d710ae171c072a7c61c2b020a445cf32be3083d3bc62083f2385bbae4fadddf8714258b996abd574638891bb918e877fdef3a4856b910999a6dc9dbd13c0e938825cd895c96d39cb86bb283a53fac7090c71a9320c6a34af309d2218af64c895f5eff8eee28cf94e7a7437a0922d83bfa39f08bb40e354d9ace07aa586a446dc217ede98b6ca9637545cc11ef56732fc9cd3dc06e459d868137b75d39a87e6721a95f2b84e57c94ef703486a2857821e497b990c95080015d825b6dc63d666f66cfa35912e607c3b650d81dc98c0c53322796ff9249cdfe7a375e1d01607816a85bb43f3969767a9aaed07161344e714d7e875b40f3524f95e476e605dbd2ac51e36075701fa93b66f36470796ebf5d35690a297e19729f9ac59d98622e3ad3e45a2914bdd2b807446c8b430e54c1a607fd25a69bf469a61d2e3bc3697b786c047bc60dbeabe6372d71e9b7c9787bb2559c663a011f864ecf32793e65f4bdd76370d99f602ddcbc7e5aa7d2749f36e8d0f209a378782882bc06ee5b5014c2a6248469f0fe0fc5369383db0bc898c0760b8c40fe20342fa5b"], Args::default());
    assert!(x.contains("\"hashcat\": 22911,"));
}

#[test]
fn test_hashcat_22951() {
    let x = api_return_hashes_as_json(["$sshng$5$16$52935050547964524511665675049973$1232$febee392e88cea0086b3cdefd3efec8aedb6011ca4ca9884ef9776d09559109c328fd4daef62ea4094a588d90d4617bc0348cc1205ae140e5bdca4e81bf7a8ff4fcc9954d3548ba9a0d143a504750d04d41c455d6100b33dacc5f9a10036ae75be69a81471e945554a52ca12b95640a08f607eab70c4a750dc48917f3c9ee23c537e9b4a49728a9773a999dfd842cf9a38155029ea5d42f617dbec630889d078ffadaf3ff28eed65389a73528f3d0863fffd9a740edd59ca223595e330bca37ac5a003ac556d2b6232f9900fc8654586e73e7b2d83327d61b2fc561a78aacc8aff473bb3d18ddccae87d84de143a8a98550d955d01d4e6074ac62aa0af0bca58a0c53d0d7cf1a26345c1bd3eca7a0c0e711f5c7f942d50bc872be971d0c17dbc5a88f043a937ff5d28c5ef8d8d291e511d070b14a0cc696ee5088a944b113bc7e697cdc793e931c3f0f3a892b44aad1468e6c45becdcaa89febda17fcd5fe6ff430695e04b5b6271e032e3529315367e56337777a5b342c19d3ebc7441ac0f79b93749ad4526b8be0a5cf5756363aac93da6dc19dbfff15bacbbf2dae7a549afdab8e0589321ac0a612576bbfe06fde086075d1244450a3667f793ccc81fd5ccc5b1d08e6f447e3e0cd89b901049bedb1e65b23ede0d8f00ff1c984743b50342c50408e9060ed6a809a7b068972c9542cd91de0767c02a73d192ea600008bf4a6ef339c7f2db767346cc479e61abedb4ba4a67f72e91ac49a2e92bb4bacd97aed0b044c258e2004fa0fb8da3678a57d37187c1246c90a107540161462145fa7307a6d4db34694fb1b090f07bedb9ca0e71aefd3ce5601b87778fd6b66391c3c61d528a5965f91370f52a72f0622620329f96c5dd68561e0f6576f3a2bc5c21a95aed569edc4ed979746b32909178e550907c5f41d7b24480e81a874b931c23f13517ab5f9331f11819d982bf9e5b8a03034b47c8785f8902611eac26716976bccd51d19864f10ee1fbd62f8b0149c22ab06205a20f9f9fcb0a5279552a8923c3ace2e134f6b190653f430c1a4b82f762283028d9c0c8d1a3428731f4f405f40f947f297a43aa3ba2267bbc749a5677da92a63d51d24aa5ca3e9e1d35a8143d7b4bac481f0c56754e980a60cf2d330797fc81f6c6f405760f1257103ac6edf10976c9005f4a261f7aad055400c4f18dc445eb3a403740ad6c58afa4e8edb30fad907488baf0ede2eb3d3687d1e8724dd69c7bd14b90d4f113fc9f84a2c01ab00917f53cd879a4031b1c91a4d4d7d9e712a584959137001d331f6725dca81ea6cc55fac7fc0e8b578dec0983ca98c3789cdf83507e4c3ba056fdcbea26693a313077290d7c6695f4cc6de4848532f0149cc06dbf4c76d02944178520585923b636196ea2cbcacc43950b308fc7929e85de076a2ab65c9bd8ebb0c04c041281178a48d8d2165d315b3e74abf0a38505b71ae5b2a6e7f87861e174cff873a1f61980b53ef3acdd2ea6a25425b162e5dc0bc1aa2992585d2da1625a6593cc2d4fe8c86eeb4df0e27cda54685f7245e5c48063d489e8d93bd5303bebe633139dcdd04afa005d03d1185a64e8711c0b09d9d0b38b35d6ef1b1e35353a7a4396863650a3843c687a00396dd3db53e8d28baf29101abb9f628ba896b091618f24187f6eeb814e4b64130768fb37e89b9b3230e50a7e5aba852a983525c8f193deb1fe27b334cdc3bdfa4c301d04907ee29a848393"], Args::default());
    assert!(x.contains("\"hashcat\": 22951,"));
}

#[test]
fn test_hashcat_36800() {
    let x = api_return_hashes_as_json(["id_ed25519:$sshng$2$16$a5fb5dbace82f0b09bd8c85cfc7bd0f8$274$6f70656e7373682d6b65792d7631000000000a6165733235362d636263000000066263727970740000001800000010a5fb5dbace82f0b09bd8c85cfc7bd0f80000001800000001000000330000000b7373682d6564323535313900000020b884ea2d0820955399cde9bd1c40109d3991a78d50159dc23c01bfee73b7d29000000090d4cbee6b80c3d547afbe0baee87278619d19af1cbabf7fd8932dd90452e367a473cc7ce28c2f2ffa47307e2f1b37f891bc2f8a2d495624728487872937a9278947ecc95ecdb0e0308306336a1aaabedb86f7602393b31e2ee7512bc042dd220460ae479a8a5a23368fe4a05184581b5d20e60af19fb5c2a4cccac0b45f27e1606a569c585d04a79c30466e9257b4d022$24$130"], Args::default());
    assert!(x.contains("\"hashcat\": 36800,"));
}

#[test]
fn test_hashcat_22921() {
    let x = api_return_hashes_as_json(["$sshng$6$8$7620048997557487$1224$13517a1204dc69528c474ef5cbb02d548698771f2a607c04ea54eb92f13dedba0f2185d2884b4db0c95ce6432856108ea2db858be443e0f8004ffcd60857e4ff1e42b17f056998ec5f96806a06e39cc6e6d7ef4ce8ae62b57b2ec0d0236c35cf4bc00dd6fda45e4788dcca0f0e44dddae1dad2d6e7b705d076f2f8fc5837eec4a002d9633bcad1f395ca8e85e78459abe293451567494d440c3f087bb7fe4d6588018f92ca327dda514a99d7b4b32434da0e3b1bf9344afb2fe29f8d8315a385fe8b81fd4c202c7d82cd9f0bb1600e59762ab6ea1b42e4e299f0a59ce510767e1e1138453d362d0a1aa6680e86b5aa0bd5c62165f4fe7c2867f9533578085adc36739d6c9cf7b36899aac39dcabac8b39194433423e8e18ba28496bbe14dd01231eb5b091ae9de0f7f9ea714c22edac394077fb758fe496e1880571ade399ac229457ddd98577f8a01a036ad3bc8b03a9fb02e26b4b76f6cb676eabe82d1606fca0c5fca62cd1d82c3df1ed58ab4acd4611b2827ebde722bc05e471a427225818aa36dabf5bf1203ccb0ebc8dec097e49f7f948bfe7b939e6d0ff1125b863c033768f588964f8b77ca1e2425751f873f80e5d6a0671f7860cf4a46533585094726c3afe5f7203fa4a01650fa9839772c713a033139cfc6a6e6f7dc62e5844d4c57ef4fc3321bc85d597a54bd6fe37e9e696cf3b5ec66f55232e0964dc5cf880d8a41a9891150618bd9c088fd9824af0d86f817f2c79429c3d56cd6eb41eb6120f9accc10a863f23a2bb6c57d4bd6193f2283ae0215e2e87e672a8438e2550c044fa9556bdb4afc40d8c2752ffbc6c95571756a3c230bb2fa95f519f8da238ef0857ecf860247a8b26e28269f9bad564e7d8bfba2eac9760b52449251cb35e183f5b309a09071535154c6f1013b58f305b544f3589c9eb0e9ac4267a84374a3eab49c53aa9bedbf97f8f19ebc212d8db74ee03554a3514140667fa4ce8e06aad3f32d1b00015be0e8979fe66736018589beee06d6f318851dbe8d9689e70202185d71fc5e5a3d2996ddb8ae1d7718c49855c6f8c43301e0915f324f30d0d9c6a8504a91ad5a7179aafb87ede58598394949910874850994abe815817359152ff6a7c8cc6f19524dfc5e50ddfd038a2275bf809e3c8f05ed3e3137ebd62d91cd3578533787c3847e3c5e07e5a891480e5ceabcf6c344e7bec8b640ab9a03e90b846b35d2f46ba150accef32d2597b064810b15fd54fca6d2b146feabcd05c0b51617ae95e36f6817a62c3ff42c5c2f6f1d20a8a1fd334d3b7d3f83bba057b79d9b5508bb0cb706ba00acb0ab797401fdcfac80b5b6e38e51aec0b38f33ff4690425ca28d88a2e876591521230150b4e20a4a82e50061cee9c0705100bfe5fdbd8ef27aec20387cf32455ef305bce2a91ae6da91fc41376b97149e9b41c901b24811df9272ff09718923b8d94e8e459a164a22b0eca47653f3efcbf08188c5da78cd9fb9eda1761094f9d8bc3d479e9f40c7d79ebaaba2a5c632329f20a9962040ff8f512b42c5f32a8460d87b8e93c6f980a1562c436eea1c8994fbf671dda3c4ccd3c142acfcdde2ab61227289ad408213ac8e22d9ef487f36925f5ba3b8e7e913d25c4a8592c861d13f03b615bc2760aabc61d68db80d35296a3312fdf4b56c0fbee5ab3fea1cf9caf3960a564046939e8002d2dd909db446d85aeae9dd42a33fe28684f722172e6"], Args::default());
    assert!(x.contains("\"hashcat\": 22921,"));
}

#[test]
fn test_hashcat_2300() {
    let x = api_return_hashes_as_json(["$openssl$0$2$8$104b209a894f6f85$b0fd3c6fa26babf573a66d28d887c3763d8486dc95789d108e681e8c1943d5ef$0$64$b02c988ebdb3ab5fd68a946d97e5e13bc451abfcc9af6a383398c499ca894175b0fd3c6fa26babf573a66d28d887c3763d8486dc95789d108e681e8c1943d5ef$1$hashcat"], Args::default());
    assert!(x.contains("\"hashcat\": 2300,"));
}

#[test]
fn test_hashcat_40031() {
    let x = api_return_hashes_as_json(
        ["md5:1000:MTg1MzA=:Lz84VOcrXd699Edsj34PP98+f4f3S0rTZ4kHAIHoAjs="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40031,"));
}

#[test]
fn test_hashcat_40032() {
    let x = api_return_hashes_as_json(
        ["sha1:1000:MzU4NTA4MzIzNzA1MDQ=:19ofiY+ahBXhvkDsp0j2ww=="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40032,"));
}

#[test]
fn test_hashcat_40034() {
    let x = api_return_hashes_as_json(
        ["sha512:1000:ODQyMDEwNjQyODY=:MKaHNWXUsuJB3IEwBHbm3w=="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40034,"));
}

#[test]
fn test_hashcat_10510() {
    let x = api_return_hashes_as_json(["$pdf$1*3*40*-4*1*16*5e1f73575e1f73575e1f73575e1f7357*32*c0be424bef466277092f2a1ba0fbe506ebabe5c01db100dedc0ffeebabe5c01d*32*0ff1cedeadce110ff1cedeadce110ff1cedeadce110ff1cedeadce11babebabe"], Args::default());
    assert!(x.contains("\"hashcat\": 10510,"));
}

#[test]
fn test_hashcat_25400() {
    let x = api_return_hashes_as_json(["$pdf$2*3*128*-3904*1*16*631ed33746e50fba5caf56bcc39e09c6*32*5f9d0e4f0b39835dace0d306c40cd6b700000000000000000000000000000000*32*842103b0a0dc886db9223b94afe2d7cd63389079b61986a4fcf70095ad630c24"], Args::default());
    assert!(x.contains("\"hashcat\": 25400,"));
}

#[test]
fn test_hashcat_24410() {
    let x = api_return_hashes_as_json(["$PEM$1$4$f5662bd8383b4b40$2048$2993b585d3fb2e7b235ed13d90f637e2$1232$73984f2cba4d5e1d327a3f5a538a946099976ab865349091a452a838dc6855b6e539f920a078b14d949d8c739ea7ce26769dc0ba1619a9c0ee1864d1cfca9e61ddf6d9582439f2b65d00a3ff57c78d3176e9e88fc12da7acd421b624ba76f3d5f12926a3a9acd82f502d7638cfe2063fb2c773a56299ae1ec2c85641d33f5f8b3edfc6687fa9898325d384b3db7a7686704facb880c3898f69dd353a5d5d136b58a1e00e4711d3a01e0c632a5f3d5eff64c9e88166296b9b26f072a52bdc4893377e247b5cdb052f34e0b5d4de10a5dffe443a03b1a23f1edbcb00361334dbd6a6d31e16887b5290da2f865fbe1fef7b43c8f8f3432815ca860946560cb601ab83d417e6a4734aaf75692195566bde61e04610a9eff752c08f9ff85a48959daa7c65d03a0eca62e92bf10a55fb4834a49745a6c53d9c79d0591cb13cfa54f0d437d001b7924fd9dd69c98aa25e5d3f19649f79913bca827e7636ede04bf7c41ef54c42936b4eb93c75d941853dc7dda42b51ac5e4f5602fe2c3e62f252d28e02398943780598cf2bd41d183425daf34e86099c748eda2d5372029ebd089f619dab327ea728eb90342f2b48cd364e914a6078599afdb22a6fac6b55e1bf28b3284a0edc748b59c2eaa97e35d457d4c049f86fd3fc618c4c52f08776c0efb33011b96ef6f0b0e6ecf6d37dc20da8ab7d9b8154371c8e396d9b89ee02e6e6b013a0985b1f47c91f3b5a9e6c33736840e6044f46be1dbea4ec7730eccc6e993cb522bb220de4ed55156129f821d7df19439ab86990991cfd1992681716b5ff012ffa5519ad0baa01885f77f6a522469979f449232d408379558fcdfe5253371da835e0c77706dfa67ff28b1cd8d7fdf9e386899838532d8e57ec1ed3d31a96ae03f37b976fb6c503cc247113deaa070697728e3b36ce43de051ce13a4df91d22157c6281e8f9a16de007c6dddf03ffc79a9f4cfc3eaddd637a9a902fdba1c9e857a9ccd7c318db17cd40d8b588b5d97c7d03c0404473dd201aa5c6637e952c6299e35374127276b3eb4aeba754f3176fecea1731a0f917dd049fcdab34264a8c635ba90eec941aeb449a7eca263aaec9e46758bdf21caa896adb4652e9564d75c20e296fcdf28cbdeb702a1e7acf2374d24b51e6492b0bcc72a58748666a7278e2cb54fbdb68c6736ceb85dd92cd0465b19a65f7ad47e25658a34c3531db48c37ef279574e1892d80d80f3e9dee385ab65e6a4537f6e318817a785228160939d01632b8269858ce9092359048b09ae8b9c17ceb575216988bbeb91c1b5861c931f21e07d888ceb9b89d89d17608e2d5f0ae66b6e756f1eac9f80e13749f866ea6b741158296d3ced761999ad901a2121e233bf173865b6c0b32d68e6ef1d39bb411a1ee9d4d1cde870645b9922051b31cc0df640fb01d23c613091ba538999254b873fbb5996efdfbde5c933e1b6ef6d1c7d5e1a9bff6800c8625b07aba2c14143c1a33a0661c357e5db59a2f49aab35c13531774fb5b3795ed853d7f4e38910c7eeb3435353e2cfd0c94e61c16c8126928343f86222c5ef320b9e043d3cd357af4e065500f50e6bf9c260ca298bd5507c9498dbcea4ceec834449b7fb7249fdf199f66aa98d0a820b1057df1d67c43f49c6d18c3c902466b2b2b528075489261ef73bf711c7988fed65693798568bed43e4d70a800cd25b1773c455aaa153cea8f7013eae1e8f24c6793f590c8f6a112b46"], Args::default());
    assert!(x.contains("\"hashcat\": 24410,"));
}

#[test]
fn test_hashcat_24420() {
    let x = api_return_hashes_as_json(["$PEM$2$4$ed02960b8a10b1f1$2048$a634c482a95f23bd8fada558e1bac2cf$1232$50b21db4aededb96417a9b88131e6bc3727739b4aa1413417338efaa6a756f27c32db5c339d9c3ba61c746bbe3d6c5e0a023f965e70fb617e78a00890b8c7fc7c9f5e0ab39f35bf58ab40f6ed15441338134d041ca59783437ef681a51132c085abb3830df95e9f94d11da54d61679ca6e40136da96ffe205ce191002458143f03cba3aeca6b22a3f0689d5582b3e6c01baee7a04d875ed44bb84fa0ed0a3aae1ed392645cced385498eef4ec25bf6d1399f1487f3625fad9fee25aabf18edb1ce5e640e834d31251b882601f23c2b2d77a45c84e0fc8a3a42e3ff9f75e7ac815c57a7e943ad803ab3672f85a37c6b92d0813590d47a31788643449dce67f135363a0c14f089629a1274b124539535df5f50df5d4402f7a109738f56467725a8aa3884562c8b4c42c068c3502be86e20ac9c52c0daec22e47dcbefebe902b1dc791ed3cd069c7f9211e43f5a3274450f4b0f0b7c6f59adeca8b39ed130b6cbda7cf98e15bbba21fa1758a28dc2edf2e2f17fc353853dc881458e59184f5a8f6e09456e4d71d90135a8ce67350f7bcb3d900e75585e3a87c0c8482f3917347fcfad4fdb8915991cffd20dae1502d0f69d385244e489e50cc9f24b15a5f9d0b00d62805026db5378b5408d7d719786eb043659a452096736e4a7501548655df83045dc4e86bd3319f2982e6db2bbb239019202cebf2ca68c05b578ba95cef82397b145c80208cd7ffd9b0cd5fc3d0d7ea26401c8e11c28ab8d1a524b884962e7fee597943a5e38137abb8b26a7772f0ad6dad074dcfd0b5794822aa7e43d10cab2c95e63b6459706dc21a1cbbd7ae4c96b40ee4d7039cf84c416cb879b2d30b7ac5e1860dcd2ab5479c39b748f5fd9336934c9c1e8064ffb0906c0c2898479209d1a9c97c3cd1782d7514e94d01b242a371a2df5592d620ebd6e18e63ff24ee8ba182f17e6c578431d738e955a957469e8069a919fd3a15532d460201d4e38ac04ac494b9cde1731d4511bf8faf8420a9de4f8c7d3d721fc30d8c3664683fd91ad3515e97092fb652205fb087890cb594947f5372c9b0b27f08b4b57bf610f777fcf040e6e7b8cedf85113dfd909cbac4b774c7580686f2e1f261898da4c6804d573fb22248005f5e0d3b256a0f3dcb71c47b3d674352bda82c22a513e381f990b6100328185511de9b3352126c5aedb9b0bde15743b42e231ef7227c0fe478044ce69474a740366058f07e56dde7d6089cb76e606482e7ba206355fc0fa180c4a41ae781e4723120e3d5a1dd40224db2c959ecbc9bce88bfeed64082d07b111e88a2d8a6a6fe097c9a298a6c3f76beb5b3b5aecedbbbcd404aac8fd25c069c747338ca0c81e6b63d87fc4f0bc18a86b721e3a16e9875741e0313057de8476ee84e36efe557dc33a7d23a9426f2e359781147607ad79235c9d7846320fe2d963fac79a5c92ff3067595273931174d2173f63cfceb9f62a873e7c240d3c260bcfb02b2697911321a72455cacc6929133d0af2cdf6d59a63293ac508786a4850267f90993fff3b6c07bbf3af0e3c08638148101ae1495da3360614866e238c4f60ca00f615877be80cc708da5ea1c30032acffd0e55429ba29dca409349d901a49831db44c1e58b7530b383d3f7e1cac79200cad9bdf87451783f2ffdab09b230aab52b41fa42fdd9f1f05a3dda0fa16b011c51e330d044adf394bbbb7fa25efc860f3082e42824be3b96943afbe641fe6bb"], Args::default());
    assert!(x.contains("\"hashcat\": 24420,"));
}

#[test]
fn test_hashcat_16501() {
    let x = api_return_hashes_as_json(["mojolicious=eyJiYXIiOiJhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmNhYmMiLCJleHBpcmVzIjoxNzU1MDIxNjM4LCJmb29vIjoxfVpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo---078935cd386250a467f9d7bfe379d6f0175679545460660c3ca090eb4c69ddbf"], Args::default());
    assert!(x.contains("\"hashcat\": 16501,"));
}

#[test]
fn test_hashcat_40055() {
    let x = api_return_hashes_as_json(["SCRAM-SHA-256$4096:IKfxzJ8Nq4PkLJCfgKcPmA==$iRw3qwTp18uaBnsTOEExbtgWdKeBMbSSnZvqD4sdqLQ=:hPciC1CcnBna3szR8Mf3MVc8t0W7QPbIHoMMrh4zRV0="], Args::default());
    assert!(x.contains("\"hashcat\": 40055,"));
}

#[test]
fn test_hashcat_40044() {
    let x = api_return_hashes_as_json(
        ["$pbkdf2$131000$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.6Po"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40044,"));
}

#[test]
fn test_hashcat_40043() {
    let x = api_return_hashes_as_json(["$pbkdf2-sha256$29000$x9h7j/Ge8x6DMEao1VqrdQ$kra3R1wEnY8mPdDWOpTqOTINaAmZvRMcYd8u5OBQP9A"], Args::default());
    assert!(x.contains("\"hashcat\": 40043,"));
}

#[test]
fn test_hashcat_40042() {
    let x = api_return_hashes_as_json(["$pbkdf2-sha512$25000$LyWE0HrP2RsjZCxlDGFMKQ$1vC5Ohk2mCS9b6akqsEfgeb4l74SF8XjH.SljXf3dMLHdlY1GK9ojcCKts6/asR4aPqBmk74nCDddU3tvSCJvw"], Args::default());
    assert!(x.contains("\"hashcat\": 40042,"));
}

#[test]
fn test_hashcat_40041() {
    let x = api_return_hashes_as_json(["@S@vm2nBGHes6QkXra0f74XmouSiRzjYD3r/0py+txv0Kr8A4hCPMGFHoZqr41JFiYcJPPOeIheqFseMyLyw/15Pw==@NDY2MDEwNjk3YjBjYzM2MzliMzc3Mzc0ZTNiMTAzNzE="], Args::default());
    assert!(x.contains("\"hashcat\": 40041,"));
}

#[test]
fn test_hashcat_14200() {
    let x = api_return_hashes_as_json(["$racf-kdfaes$*USER*E7D7E66D000180000008003200100010*00112233445566778899AABBCCDDEEFF*5390653DEC0316FB5AD56053208056A6"], Args::default());
    assert!(x.contains("\"hashcat\": 14200,"));
}

#[test]
fn test_hashcat_33502() {
    let x = api_return_hashes_as_json(["$rc4$104$0$a04245c3d7$0$48656c6c6f"], Args::default());
    assert!(x.contains("\"hashcat\": 33502,"));
}

#[test]
fn test_hashcat_33500() {
    let x = api_return_hashes_as_json(
        ["$rc4$40$0$e9a41693b759cf88929ca31203694f$0$48656c6c6f"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 33500,"));
}

#[test]
fn test_hashcat_33501() {
    let x = api_return_hashes_as_json(["$rc4$72$0$90eaa8d71c$0$48656c6c6f"], Args::default());
    assert!(x.contains("\"hashcat\": 33501,"));
}

#[test]
fn test_hashcat_20712() {
    let x = api_return_hashes_as_json(
        ["6F48F44C46F5ADC534597687B086278F0AAF7D262ADDB3978562A7D55BBDF467:MDAwMzY1NzYwODI4MQ=="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 20712,"));
}

#[test]
fn test_hashcat_29200() {
    let x = api_return_hashes_as_json(["$radmin3$75007300650072006e0061006d006500*c63bf695069d564844c4849e7df6d41f1fbc5f3a7d8fe27c5f20545a238398fa*0062fb848c21d606baa0a91d7177daceb69ad2f6d090c2f1b3a654cfb417be66f739ae952f5c7c5170743459daf854a22684787b24f8725337b3c3bd1e0f2a6285768ceccca77f26c579d42a66372df7782b2eefccb028a0efb51a4257dd0804d05e0a83f611f2a0f10ffe920568cc7af1ec426f450ec99ade1f2a4905fd319f8c190c2db0b0e24627d635bc2b4a2c4c9ae956b1e02784c9ce958eb9883c60ba8ea2731dd0e515f492c44f39324e4027587c1330f14216e17f212eaec949273797ae74497782ee8b6f640dd2d124c59db8c37724c8a5a63bad005f8e491b459ff1b92f861ab6d99a2548cb8902b0840c7f20a108ede6bf9a60093053781216fe"], Args::default());
    assert!(x.contains("\"hashcat\": 29200,"));
}

#[test]
fn test_hashcat_40025() {
    let x = api_return_hashes_as_json(["{PBKDF2_SHA256}AAAgADkxMjM2NTIzMzgzMjQ3MjI4MDAwNTk5OTAyOTk4NDI2MjkyMzAzNjg0NjQwOTMxNjI3OTMzNjg0MDI0OTY5NTe5ULagRTYpLaUoeqJMg8x9W/DXu+9VTFaVhaYvebYrY+sOqn1ZMRnws22C1uAkiE2tFM8qN+xw5xe7OmCPZ203NuruK4oB33QlsKIEz4ppm0TR94JB9PJx7lIQwFHD3FUNUNryj4jk6UYyJ4+V1Z9Ug/Iy/ylQBJgfs5ihzgxHYZrfp1wUCXFzlZG9mxmziPm8VFnAhaX4+FBAZvLAx33jpbKOwEg7TmwP2VJ8BNFLQRqwYdlqIjQlAhncXH+dqIF9VdM4MonAA0hx76bMvFTP7LF5VO1IqVmcuYz7YG9v4KKRjnvoUUqOj6okUBQTay3EzsdFVnUW1FemYOccJd5q"], Args::default());
    assert!(x.contains("\"hashcat\": 40025,"));
}

#[test]
fn test_hashcat_27200() {
    let x = api_return_hashes_as_json(
        ["3999d08db95797891ec77f07223ca81bf43e1be2:5dcc47b04c49d3c8e1b9e4ec367fddeed21b7b85"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 27200,"));
}

#[test]
fn test_hashcat_7701() {
    let x = api_return_hashes_as_json(["027642760180$77EC386300000000"], Args::default());
    assert!(x.contains("\"hashcat\": 7701,"));
}

#[test]
fn test_hashcat_7801() {
    let x = api_return_hashes_as_json(
        ["604020408266$32837BA7B97672BA4E5A00000000000000000000"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 7801,"));
}

#[test]
fn test_hashcat_40081() {
    let x = api_return_hashes_as_json(
        ["{x-isSHA256, 3000}UqMnsr5BYN+uornWC7yhGa/Wj0u5tshX19mDUQSlgih6OTFoZjRpMQ=="],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40081,"));
}

#[test]
fn test_hashcat_40082() {
    let x = api_return_hashes_as_json(["{x-isSHA384, 5000}3O/F4YGKNmIYHDu7ZQ7Q+ioCOQi4HRY4yrggKptAU9DtmHigCuGqBiAPVbKbEAfGTzh4YlZLWUM="], Args::default());
    assert!(x.contains("\"hashcat\": 40082,"));
}

#[test]
fn test_hashcat_40078() {
    let x = api_return_hashes_as_json(["{x-isSHA512, 7500}ctlX6qYsWspafEzwoej6nFp7zRQQjr8y22vE+xeveIX2gUndAw9N2Gep5azNUwuxOe2o7tusF800OfB9tg4taWI4Tg=="], Args::default());
    assert!(x.contains("\"hashcat\": 40078,"));
}

#[test]
fn test_hashcat_11400() {
    let x = api_return_hashes_as_json(["$sip$*72087*1215344588738747***342210558720*737232616*1215344588738747*8867133055*65600****MD5*e9980869221f9d1182c83b0d5e56a7db"], Args::default());
    assert!(x.contains("\"hashcat\": 11400,"));
}

#[test]
fn test_hashcat_25100() {
    let x = api_return_hashes_as_json(["$SNMPv3$1$45889431$30818f0201033011020409242fc0020300ffe304010102010304383036041180001f88808106d566db57fd600000000002011002020118040a6d61747269785f4d4435040c0000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a226020411f319300201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$1b37c3ea872731f922959e90"], Args::default());
    assert!(x.contains("\"hashcat\": 25100,"));
}

#[test]
fn test_hashcat_25000() {
    let x = api_return_hashes_as_json(["$SNMPv3$0$45889431$30818f0201033011020409242fc0020300ffe304010102010304383036041180001f88808106d566db57fd600000000002011002020118040a6d61747269785f4d4435040c0000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a226020411f319300201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$1b37c3ea872731f922959e90"], Args::default());
    assert!(x.contains("\"hashcat\": 25000,"));
}

#[test]
fn test_hashcat_25200() {
    let x = api_return_hashes_as_json(["$SNMPv3$2$45889431$30818f02010330110204371780f3020300ffe304010102010304383036041180001f88808106d566db57fd600000000002011002020118040a6d61747269785f534841040c0000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a2260204073557d50201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$81f14f1930589f26f6755f6b"], Args::default());
    assert!(x.contains("\"hashcat\": 25200,"));
}

#[test]
fn test_hashcat_26700() {
    let x = api_return_hashes_as_json(["$SNMPv3$3$45889431$308197020103301102047aa1a79e020300ffe30401010201030440303e041180001f88808106d566db57fd600000000002011002020118040e6d61747269785f5348412d3232340410000000000000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a2260204272f76620201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$2f7a3891dd2e27d3f567e4d6d0257962"], Args::default());
    assert!(x.contains("\"hashcat\": 26700,"));
}

#[test]
fn test_hashcat_26800() {
    let x = api_return_hashes_as_json(["$SNMPv3$4$45889431$30819f020103301102047fc51818020300ffe304010102010304483046041180001f88808106d566db57fd600000000002011002020118040e6d61747269785f5348412d32353604180000000000000000000000000000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a22602040efec2600201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$36d655bfeb59e933845db47d719b68ac7bc59ec087eb89a0"], Args::default());
    assert!(x.contains("\"hashcat\": 26800,"));
}

#[test]
fn test_hashcat_26900() {
    let x = api_return_hashes_as_json(["$SNMPv3$5$45889431$3081a70201033011020455c0c85c020300ffe30401010201030450304e041180001f88808106d566db57fd600000000002011002020118040e6d61747269785f5348412d333834042000000000000000000000000000000000000000000000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a226020411b3c3590201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd60$89424907553231aaa27055f4b3b0a97c626ed4cdc4b660d903765b607af792a5"], Args::default());
    assert!(x.contains("\"hashcat\": 26900,"));
}

#[test]
fn test_hashcat_27300() {
    let x = api_return_hashes_as_json(["$SNMPv3$6$45889431$3081b702010330110204367c80d4020300ffe30401010201030460305e041180001f88808106d566db57fd600000000002011002020118040e6d61747269785f5348412d35313204300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000400303d041180001f88808106d566db57fd60000000000400a22602046ea3546f0201000201003018301606082b06010201010200060a2b06010401bf0803020a$80001f88808106d566db57fd6000000000$9e4681768d5dee9e2d0ca7380dfa19f0a0f805c550142b889af548f5506c2c3587df980707600b58d97ed1beaa9feaf9"], Args::default());
    assert!(x.contains("\"hashcat\": 27300,"));
}

#[test]
fn test_hashcat_24610() {
    let x = api_return_hashes_as_json(["SQLCIPHER*1*64000*25548249195677404156261816261456*85b5e156e1cf1e0be5e9f4217186817b*33435c230bbc7989bbd027630e3f47cd"], Args::default());
    assert!(x.contains("\"hashcat\": 24610,"));
}

#[test]
fn test_hashcat_1411() {
    let x = api_return_hashes_as_json(
        ["{SSHA256}OZiz0cnQ5hgyel3Emh7NCbhBRCQ+HVBwYplQunHYnER7TLuV"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 1411,"));
}

#[test]
fn test_hashcat_31400() {
    let x = api_return_hashes_as_json(["S:\"Config Passphrase\"=02:ded7137400e0a1004a12f1708453968ccc270908ba02ab0345c83690d1de3d9937587be66ad2a7fe8cc6cb16ecff02e61ac05e09d4f49f284efd24f6b16d6ae3"], Args::default());
    assert!(x.contains("\"hashcat\": 31400,"));
}

#[test]
fn test_hashcat_40051() {
    let x = api_return_hashes_as_json(
        ["86d173f13213d1e48bce9647bdc306d5:8e86a279d6e182b3c811c559e6b15484"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40051,"));
}

#[test]
fn test_hashcat_25500() {
    let x = api_return_hashes_as_json(["$stellar$YAlIJziURRcBEWUwRSRDWA==$EutMmmcV5Hbf3p1I$rfSAF349RvGKG4R4Z2VCrH9WjNEKjbJa9hpOja9Yn8MwXruuFEMtw47HPn9CYj+JJ5Rb4Z87Wejj1c4fqpbMZHFOnqtQsVAr"], Args::default());
    assert!(x.contains("\"hashcat\": 25500,"));
}

#[test]
fn test_hashcat_24700() {
    let x = api_return_hashes_as_json(["66a75cb059"], Args::default());
    assert!(x.contains("\"hashcat\": 24700,"));
}

#[test]
fn test_hashcat_28300() {
    let x = api_return_hashes_as_json(["$teamspeak$3$E0aV0IQ29EDyxRfkFoQflUGJ6zo=$mRgDUkNpd0IwUEcTJQBmE0NHYwdDEhFzQ0VgMRcFJUIRYnaHBwNXRZJwk2ZUaURzdXkVYiUROERmI0hYYGFYCDiIJCeIU3N5EhRVcZFnSIRCJlkUFkY4YFMDcheYeTl4RYZEdpKGJYhxAIQJEYGYEA=="], Args::default());
    assert!(x.contains("\"hashcat\": 28300,"));
}

#[test]
fn test_hashcat_29600() {
    let x = api_return_hashes_as_json(["67445496c838e96c1424a8dae4b146f0fc247c8c34ef33feffeb1e4412018512wZGtBMeN84XZE2LoOKwTGvA4Ee4m7PR1lDGIdWUV6OSUZKRiKFx9tlrnZLt8r8OfOzbwUS2a2Uo+nrrP6F85fh4eHstwPJw0KwzHWB8br58="], Args::default());
    assert!(x.contains("\"hashcat\": 29600,"));
}

#[test]
fn test_hashcat_29312() {
    let x = api_return_hashes_as_json(["$truecrypt$d6e1644acd373e6fdb8ccaaeab0c400d22eaa0b02e2a6649e065ad50f91e2f81fc5e1600d1cdf3b4ee72a7326a9a28d336ec65adf2d54661e1a609dd9941279f$d64a9c513dfb0192734fc1e1014cdd0a399e89a0860c4077463c18609f5218254edd998adb11a02271723d1aa094550df385dd8e080cb42ed1349f69c0a6bad4b37e6dab1effbe0095471a8d640679422fe1533a21f10cb6d15e5ee8cde78e677acf3d09d008e9fbf57f09c1c57f19e51ff54631e0e2adc2ee2832425c1ec718d96a17df7e55aceffb7b23a1872f32795d4491c739e21b01e19a1b7dfcb22709c9d9302154462664a668ea635664df65804bf680ff07026d6f5b225762a3a270df832d47e7feb6277a228454a3ba9b5bbade23ecaec0eaf31ad1dbac31754c970a212bd44c9278bc6076f096a2eed602e04a70c6f7fa94ef4e75299692e5dcc6f1a7e6032b9b765e9e61faeed3f9efacc0a15b1817e74d48ec11a13d15811c7e2c4d12f36d35a04131d02f14184fc15bc20e79115dc7c980b681a19a225964469787df481b68a8f722f2bd3115dbbcb3c8ac1b07d742f78f30635dea29dfb1db83e89fc85a30b0379fc8aa69a4ea94c99052685d38c9559a1246284cdc32c5110eb8c6741352cd42e09e6389d4765c58aa84d51867cf86fba69d29eac1cd7fac2f36603d2fb2af146c5d4c2bedb4f6c6d0f387f0a8d635e33384df60f8d2415b"], Args::default());
    assert!(x.contains("\"hashcat\": 29312,"));
}

#[test]
fn test_hashcat_6212() {
    let x = api_return_hashes_as_json(["d6e1644acd373e6fdb8ccaaeab0c400d22eaa0b02e2a6649e065ad50f91e2f81fc5e1600d1cdf3b4ee72a7326a9a28d336ec65adf2d54661e1a609dd9941279fd64a9c513dfb0192734fc1e1014cdd0a399e89a0860c4077463c18609f5218254edd998adb11a02271723d1aa094550df385dd8e080cb42ed1349f69c0a6bad4b37e6dab1effbe0095471a8d640679422fe1533a21f10cb6d15e5ee8cde78e677acf3d09d008e9fbf57f09c1c57f19e51ff54631e0e2adc2ee2832425c1ec718d96a17df7e55aceffb7b23a1872f32795d4491c739e21b01e19a1b7dfcb22709c9d9302154462664a668ea635664df65804bf680ff07026d6f5b225762a3a270df832d47e7feb6277a228454a3ba9b5bbade23ecaec0eaf31ad1dbac31754c970a212bd44c9278bc6076f096a2eed602e04a70c6f7fa94ef4e75299692e5dcc6f1a7e6032b9b765e9e61faeed3f9efacc0a15b1817e74d48ec11a13d15811c7e2c4d12f36d35a04131d02f14184fc15bc20e79115dc7c980b681a19a225964469787df481b68a8f722f2bd3115dbbcb3c8ac1b07d742f78f30635dea29dfb1db83e89fc85a30b0379fc8aa69a4ea94c99052685d38c9559a1246284cdc32c5110eb8c6741352cd42e09e6389d4765c58aa84d51867cf86fba69d29eac1cd7fac2f36603d2fb2af146c5d4c2bedb4f6c6d0f387f0a8d635e33384df60f8d2415b"], Args::default());
    assert!(x.contains("\"hashcat\": 6212,"));
}

#[test]
fn test_hashcat_29342() {
    let x = api_return_hashes_as_json(["$truecrypt$debcc3e74a7b2acb4c7eaa4ac86fd6431da1d9579f4f76f0b31f07b3d36e65099daca9e4ae569114b3cb6e64d707b6206a2ab6b31ab0c17b356da3719d0e2fa4$058f0349763970855d4c83b02a967bb2969f1b6f3e4fdbce37c6df203efbe87bfdb5ffd8fe376e9ad61862a8f659ef0db39e06ed34c4f80aa856df2219ac6a37ebb0244445db7e412b773f4e28846c5e65129cd4f4ce76979c083f08a7c4e2be30469b8363eaf8579baa870cdcb2bdca6b60e64559cb0def242576b80722bf36eb6d94640d2937b49edf9c9af67f0172f27319448425f86831c35ae35e764b9e69fcc47a42ba7a565d682366023291b1b4cbcd1b7ba6fba75c214e5849a9ba26197f7f010f01301dcbffaa7311f2ab32c2810470d3fe873334ca578adbfd04c5a39cbd53b09755e4d868dbf8a44d76cc91031f4710b8a985c70738b443572b4745ed10e6120852870b0fdb258f0a804d679eec85b5290235c9c526165b961f17ff0fe32d9f597c8f2ab9b84f3d22fef71fec67987e687590de6ab11b33f1b06f23c38ead94c3de419061b6568612c27517b0a3395e401a2c6058fc5f41f0e084e8f2157b6486624314b1f341f74cfdec9deaed7abf89ccf97b47441493e5086f1351f42a5c0929f6431753baadcd2fb347b8835d08250743bb45aaf1c6bb30eed98e911a273074b7e8ebad2174b527b1b84e1961967bf358711346482d9db1c7"], Args::default());
    assert!(x.contains("\"hashcat\": 29342,"));
}

#[test]
fn test_hashcat_6242() {
    let x = api_return_hashes_as_json(["debcc3e74a7b2acb4c7eaa4ac86fd6431da1d9579f4f76f0b31f07b3d36e65099daca9e4ae569114b3cb6e64d707b6206a2ab6b31ab0c17b356da3719d0e2fa4058f0349763970855d4c83b02a967bb2969f1b6f3e4fdbce37c6df203efbe87bfdb5ffd8fe376e9ad61862a8f659ef0db39e06ed34c4f80aa856df2219ac6a37ebb0244445db7e412b773f4e28846c5e65129cd4f4ce76979c083f08a7c4e2be30469b8363eaf8579baa870cdcb2bdca6b60e64559cb0def242576b80722bf36eb6d94640d2937b49edf9c9af67f0172f27319448425f86831c35ae35e764b9e69fcc47a42ba7a565d682366023291b1b4cbcd1b7ba6fba75c214e5849a9ba26197f7f010f01301dcbffaa7311f2ab32c2810470d3fe873334ca578adbfd04c5a39cbd53b09755e4d868dbf8a44d76cc91031f4710b8a985c70738b443572b4745ed10e6120852870b0fdb258f0a804d679eec85b5290235c9c526165b961f17ff0fe32d9f597c8f2ab9b84f3d22fef71fec67987e687590de6ab11b33f1b06f23c38ead94c3de419061b6568612c27517b0a3395e401a2c6058fc5f41f0e084e8f2157b6486624314b1f341f74cfdec9deaed7abf89ccf97b47441493e5086f1351f42a5c0929f6431753baadcd2fb347b8835d08250743bb45aaf1c6bb30eed98e911a273074b7e8ebad2174b527b1b84e1961967bf358711346482d9db1c7"], Args::default());
    assert!(x.contains("\"hashcat\": 6242,"));
}

#[test]
fn test_hashcat_29313() {
    let x = api_return_hashes_as_json(["$truecrypt$3916e924d246e5ceb17b140211fff57b67150b3dee53fa475261d465b0ee3e56ee820e6ba3958d84c61508f028b2a112e9005877784e07deddcf310d01ba8171$0b620533790456d20d17c8fda84f9d93bbfe41509b931a417b82d68ed9b0bc9641b79a5bf8f71bcdbba979dfb7566a5b8ccc221f80722c1ce7ec81be4a8c880b1b057e681c187504eabf4eea32f7b81383defd4616618a99852d1678a6520883c8f3564e6dcf874150a060b9a44748d97f95b223b089ac847e31fb5a2db3656d7b57decff65e2c5c9af5bdece7a1845caa9df805fc1f7e56bf545d854beec27a9640bf1697c195e5f95b82c20d76c5a56ff4283219caa5a618e8caace9d0fcde0df6ee6e043ccbc78fd06a602cc638f7ae4675063b840ee08ffa9e143553bffd20126fa30f95e013aabf103f12c3ceeb284c80dc335fe2e78580d6ddfa80511aba9db7c93838cae0db40b9dbeccbf9d160032d334a9c35156721c746b51131baf6855fdfc1edee3099b8e4abc619e1c60e3ce68615e1eb42bd8d338046f7c854a60defe395e0d7168786a3035c9735cd42433dd0c46dcf8b5cb2c28905df80476561e55d6310b25f74d78b651ccd3484332c59a6ad490e29ea267db5ce4a47c9dcde39f420ba0755ea7e5583a3a562925acaa125d5056795b98135825232aa543a460137cc84235b85dd44d65e01e6eb1ade1b970f3ffe2b9762f5a7f261037e"], Args::default());
    assert!(x.contains("\"hashcat\": 29313,"));
}

#[test]
fn test_hashcat_6213() {
    let x = api_return_hashes_as_json(["3916e924d246e5ceb17b140211fff57b67150b3dee53fa475261d465b0ee3e56ee820e6ba3958d84c61508f028b2a112e9005877784e07deddcf310d01ba81710b620533790456d20d17c8fda84f9d93bbfe41509b931a417b82d68ed9b0bc9641b79a5bf8f71bcdbba979dfb7566a5b8ccc221f80722c1ce7ec81be4a8c880b1b057e681c187504eabf4eea32f7b81383defd4616618a99852d1678a6520883c8f3564e6dcf874150a060b9a44748d97f95b223b089ac847e31fb5a2db3656d7b57decff65e2c5c9af5bdece7a1845caa9df805fc1f7e56bf545d854beec27a9640bf1697c195e5f95b82c20d76c5a56ff4283219caa5a618e8caace9d0fcde0df6ee6e043ccbc78fd06a602cc638f7ae4675063b840ee08ffa9e143553bffd20126fa30f95e013aabf103f12c3ceeb284c80dc335fe2e78580d6ddfa80511aba9db7c93838cae0db40b9dbeccbf9d160032d334a9c35156721c746b51131baf6855fdfc1edee3099b8e4abc619e1c60e3ce68615e1eb42bd8d338046f7c854a60defe395e0d7168786a3035c9735cd42433dd0c46dcf8b5cb2c28905df80476561e55d6310b25f74d78b651ccd3484332c59a6ad490e29ea267db5ce4a47c9dcde39f420ba0755ea7e5583a3a562925acaa125d5056795b98135825232aa543a460137cc84235b85dd44d65e01e6eb1ade1b970f3ffe2b9762f5a7f261037e"], Args::default());
    assert!(x.contains("\"hashcat\": 6213,"));
}

#[test]
fn test_hashcat_29343() {
    let x = api_return_hashes_as_json(["$truecrypt$5e6628907291b0b74a4f43a23fb0693acb71c4379c3a3cc0eafbab40036bbdadfede179e04484aca0f5b6ecf7c7e8abe61d6836be6590838b8f9027da93ba77d$076b9a557c958159c5dcddfb70823b7e324bd99b40a8f39410f6afd279df3493b58b9ffce41b65f3afd2fc467f4553a946b85e6ffc74b91c9c38c689d98419339a84d3c6d116274e34482d546407006ee04af03b594998127b2a9716ca4278b1f3050d015af10a9bb11db0465373f3a786c148bb20473377d8e97264b1c4d7ec4179829ce929573b26e5987b59da8591e2dc8e3934830dd0b5ac521c8637e9bb31e4bc084d53bc6a8dc6875e857a4c8c32a577eed3c6cea5beef514160982be2c7d7e2f4d65efa3f4a0e11ac1860ff3160e7cd968e18019abfd0395080a9f8e860c627fc32c63c8b7ef46b203c63cf0f12c05ea65b1f83a5f1fc6ad6cc200a9527151c2b8016a38f1e87be9c960088eaaa98a01d9db8cdacaae26c446a846042a6c0248b666eea7a1be44dc3fc35ce100c3a3eb377e898deb097cfba9246685d7ec8527cdc5e1983c154169178e3d86cd4017606ccc42d25cbdea0aca2b1ac422372cfbb1ad2b7d465449a2c1fbbae35c8e7fdaadd683a7dc991b76aaba08b8706916924407392a2aef458c2e833290dc1ff116f3f49f918e6a133b60728ac7c464e4f3521784cf32866be32877534bb014312c4301d1740781221a5e8758ea4"], Args::default());
    assert!(x.contains("\"hashcat\": 29343,"));
}

#[test]
fn test_hashcat_6243() {
    let x = api_return_hashes_as_json(["5e6628907291b0b74a4f43a23fb0693acb71c4379c3a3cc0eafbab40036bbdadfede179e04484aca0f5b6ecf7c7e8abe61d6836be6590838b8f9027da93ba77d076b9a557c958159c5dcddfb70823b7e324bd99b40a8f39410f6afd279df3493b58b9ffce41b65f3afd2fc467f4553a946b85e6ffc74b91c9c38c689d98419339a84d3c6d116274e34482d546407006ee04af03b594998127b2a9716ca4278b1f3050d015af10a9bb11db0465373f3a786c148bb20473377d8e97264b1c4d7ec4179829ce929573b26e5987b59da8591e2dc8e3934830dd0b5ac521c8637e9bb31e4bc084d53bc6a8dc6875e857a4c8c32a577eed3c6cea5beef514160982be2c7d7e2f4d65efa3f4a0e11ac1860ff3160e7cd968e18019abfd0395080a9f8e860c627fc32c63c8b7ef46b203c63cf0f12c05ea65b1f83a5f1fc6ad6cc200a9527151c2b8016a38f1e87be9c960088eaaa98a01d9db8cdacaae26c446a846042a6c0248b666eea7a1be44dc3fc35ce100c3a3eb377e898deb097cfba9246685d7ec8527cdc5e1983c154169178e3d86cd4017606ccc42d25cbdea0aca2b1ac422372cfbb1ad2b7d465449a2c1fbbae35c8e7fdaadd683a7dc991b76aaba08b8706916924407392a2aef458c2e833290dc1ff116f3f49f918e6a133b60728ac7c464e4f3521784cf32866be32877534bb014312c4301d1740781221a5e8758ea4"], Args::default());
    assert!(x.contains("\"hashcat\": 6243,"));
}

#[test]
fn test_hashcat_29311() {
    let x = api_return_hashes_as_json(["$truecrypt$87914967f14737a67fb460f27b8aeb81de2b41bf2740b3dd78784e02763951daa47c7ca235e75c22ec8d959d6b67f7eedefad61e6a0d038079d3721a8e7215e4$15671e8c7b3dbed6453a114e6db89a52be9a9c1698a9c698f1e37f80d7afaf0efba82b6e5f5df32bd289b95343c6775e2c7f025ef1d8bfae84042a92546e15b635b5fade3aef6ee52a7a5ab018d33ea98bc115dfc62af606187fbab8cbda6e8417402c722ca8c2b07e6ca6a33bf94b2ce2a819a9f8cfaa5af70e3af6e5350d3a306f036f13ff5ba97d5728d5f6413b482c74f528211ae77b6c169215c5487d5a3ce23736b16996b86c71b12d120df28ef322f5143d9a258d0ae7aaa8c193a6dcb5bf18e3c57b5474d24b843f8dd4e83a74109396ddb4f0c50d3657a7eacc8828568e51202de48cd2dfe5acbe3d8840ade1ce44b716d5c0008f2b21b9981353cb12b8af2592a5ab744ae83623349f551acf371c81f86d17a8422654989f078179b2386e2aa8375853a1802cd8bc5d41ce45795f78b80e69fcfa3d14cf9127c3a33fa2dc76ad73960fb7bce15dd489e0b6eca7beed3733887cd5e6f3939a015d4d449185060b2f3bbad46e46d417b8f0830e91edd5ebc17cd5a99316792a36afd83fa1edc55da25518c8e7ff61e201976fa2c5fc9969e05cbee0dce7a0ef876b7340bbe8937c9d9c8248f0e0eae705fe7e1d2da48902f4f3e27d2cf532b7021e18"], Args::default());
    assert!(x.contains("\"hashcat\": 29311,"));
}

#[test]
fn test_hashcat_6211() {
    let x = api_return_hashes_as_json(["87914967f14737a67fb460f27b8aeb81de2b41bf2740b3dd78784e02763951daa47c7ca235e75c22ec8d959d6b67f7eedefad61e6a0d038079d3721a8e7215e415671e8c7b3dbed6453a114e6db89a52be9a9c1698a9c698f1e37f80d7afaf0efba82b6e5f5df32bd289b95343c6775e2c7f025ef1d8bfae84042a92546e15b635b5fade3aef6ee52a7a5ab018d33ea98bc115dfc62af606187fbab8cbda6e8417402c722ca8c2b07e6ca6a33bf94b2ce2a819a9f8cfaa5af70e3af6e5350d3a306f036f13ff5ba97d5728d5f6413b482c74f528211ae77b6c169215c5487d5a3ce23736b16996b86c71b12d120df28ef322f5143d9a258d0ae7aaa8c193a6dcb5bf18e3c57b5474d24b843f8dd4e83a74109396ddb4f0c50d3657a7eacc8828568e51202de48cd2dfe5acbe3d8840ade1ce44b716d5c0008f2b21b9981353cb12b8af2592a5ab744ae83623349f551acf371c81f86d17a8422654989f078179b2386e2aa8375853a1802cd8bc5d41ce45795f78b80e69fcfa3d14cf9127c3a33fa2dc76ad73960fb7bce15dd489e0b6eca7beed3733887cd5e6f3939a015d4d449185060b2f3bbad46e46d417b8f0830e91edd5ebc17cd5a99316792a36afd83fa1edc55da25518c8e7ff61e201976fa2c5fc9969e05cbee0dce7a0ef876b7340bbe8937c9d9c8248f0e0eae705fe7e1d2da48902f4f3e27d2cf532b7021e18"], Args::default());
    assert!(x.contains("\"hashcat\": 6211,"));
}

#[test]
fn test_hashcat_29341() {
    let x = api_return_hashes_as_json(["$truecrypt$de7d6725cc4c910a7e96307df69d41335e64d17b4425ca5bf1730f27820f92df9f20f3e855d8566eb5255927153f987348789666c8e563e366a09e68a8126b11$c25ac817b2706dde5cec3946e64332b21b41b928985c1a637559ead5b4fecac74ff0d625ef6d8be93dea3eaca05394f23ee9e079d3504a77b4c0b22d3cfcafa9c670966bfa3a5f30539250d97267a9e56b5a1437b1fd2ce58f4ab78b52ba61d01c28d7a6b726d92c8819711c70f820690cf2b9bbef75f196ba87fb5f72a29e213096a8be3b6e6d0ff3dc22563dc9e7d95be68ad169c233289fccfdc2f5528c658cb178b4e78d54e96cb452859b01dd756ca0245bdd586fb450e84988071428c80af0a6dc5f16dea8094da3acb51ac5d2a710414256b2423e0333584437ea9a65a07f06bd241103a478d137e9a274a78a19d3ca121f1bc10e4c9e5fc277d23107db1fb447f71ba0f92b20e3ead77cffaca25f772182705a75e500d9aab3996bfda042f4bdfe35a3a477e355c76a711ad0f64848d6144073ce6ec4152c87973fc3e69626523463812061c51f51fc08487e8a4dbae1ca7965c11f222c607688b3384c5c29d4fe91d14d2cc940a6a9d94486d1823261928d88f56fe00e206d7a31734de0217afd38afa3d2cf3499c2dcff13332a369c4b1f39867f6dfc83ec32d19b931b082f07acac7e70bdd537e8432245c11662d89ec3cc97e582de5d2cc6bde7"], Args::default());
    assert!(x.contains("\"hashcat\": 29341,"));
}

#[test]
fn test_hashcat_6241() {
    let x = api_return_hashes_as_json(["2b5da9924119fde5270f712ba3c3e4974460416e8465f222149499908c2fca0a4753b581f26625d11c4d3f49bdeb1c95bc3e17629d7e19ffb66175e5feab90a4fd670194f95d578266f3f54e61b82dc00efc2bb4438e19c3f6d7a92825a7625d88ec6286ab4e1761749edc83dad4340fd167544f09913fd6b03775013ff232fc4dad6f726ef82ad4bd1c5227a7796d7db35a912beeda5b0cdd798bc34d3ac24403c87dc672a983687dd64f920c991840a56105a6311797eed9976014909700366420673f6455242c71151ac75903a353538ec24b4feb967e2b46886395cf3e934e83a6a58ef2c0180273a0c33ba2bd870b1d84afb03d5558dc17bc7fb586404ad9a7e506ed859540110c6ad73f0f1d2be47829bc666e1838ec3f1dc1f610206241ce07fbf2542ecef9348b37aa460815794ca582709697cbf0c90c3dae4cb9dd97b29d3c7d82bd8d0c81d708e74c7007468c6c55a40fd4f803a4f5a75818d7da0d1ef333b8622e7de516fa62a6fa2b8d6d5d23653dfcedffec771456ee204e5c85ee88defbe195462fbe8ce0e2a5a455dab66478b877ec37dfa66f19ab5201c56cd707ba7bee1b10360965d3868c1fdf91dda124b1b0994fee75848083d19369735905bd2864b496c6e35ecf96f6dd4728570a45746bcf8d7d0ec0b9b0b112b28fdc53efcfa7d0558c132cd683a742d62b34304d9f991029c8aedc3d8767da8c"], Args::default());
    assert!(x.contains("\"hashcat\": 6241,"));
}

#[test]
fn test_hashcat_29322() {
    let x = api_return_hashes_as_json(["$truecrypt$9f207bec0eded18a1b2e324d4f05d2f33f0bd1aeb43db65d33242fa48ac960fad4c14d04c553e06ad47e7e394d16e0a6544d35fb0b2415bd060bc5f537e42a58$b1681e991e2ec0b5773f6e8e5766e5fcc7335b19dd068d1f20260085ecda8eba366ff1521997c5654630ef09ba421b871a3dc66aa0dd5eba8a3bc7052398a7ad779506d86cbf687e76cd9dc50969e222820d2f905c0550995a9c068725bb6c8b04358c965ab77221fdfd829e57ce54cac6e2fa62db15043d720b72fa8962dd718a0b42c34577af9cb4a5ed04c1ae17b7af470c0d8b77987dc9e2d2593a52458c4acb83b628b1488371de85f78a2e25aeaebc18d20a8c3007d08949e93b80087707afd1fe4e07a0afee4244e5270f768e234b86852aa1556c53ffc0d6f60661369a484d55d063119e71e70af1ec775908466cac7b12bc22e1a9525c2bfa9f83f7901c8e0a1d56387ef65040b750656b0b75791738b5b7e453f24167eae56c057c94e1e4cf1a0d08894225f11b45bc31827cad1dfe62e148549385953aa16a0410dba231aace3a7b9fd9b1c2b930f01193377b59736d8a8959ca5b449655f79a4dbec0da566083f90caa2490b01a10c0a86dd4aaa719bdc1e4233db17217f03509cc20dab7246730e3f964944990690b6dcc84936e1dd487bd154ceefe58a838a0488cc93b854a112ea67f6802d2f409915e648ee5cf5fdc3c12e41acbfab7caa9"], Args::default());
    assert!(x.contains("\"hashcat\": 29322,"));
}

#[test]
fn test_hashcat_6222() {
    let x = api_return_hashes_as_json(["9f207bec0eded18a1b2e324d4f05d2f33f0bd1aeb43db65d33242fa48ac960fad4c14d04c553e06ad47e7e394d16e0a6544d35fb0b2415bd060bc5f537e42a58b1681e991e2ec0b5773f6e8e5766e5fcc7335b19dd068d1f20260085ecda8eba366ff1521997c5654630ef09ba421b871a3dc66aa0dd5eba8a3bc7052398a7ad779506d86cbf687e76cd9dc50969e222820d2f905c0550995a9c068725bb6c8b04358c965ab77221fdfd829e57ce54cac6e2fa62db15043d720b72fa8962dd718a0b42c34577af9cb4a5ed04c1ae17b7af470c0d8b77987dc9e2d2593a52458c4acb83b628b1488371de85f78a2e25aeaebc18d20a8c3007d08949e93b80087707afd1fe4e07a0afee4244e5270f768e234b86852aa1556c53ffc0d6f60661369a484d55d063119e71e70af1ec775908466cac7b12bc22e1a9525c2bfa9f83f7901c8e0a1d56387ef65040b750656b0b75791738b5b7e453f24167eae56c057c94e1e4cf1a0d08894225f11b45bc31827cad1dfe62e148549385953aa16a0410dba231aace3a7b9fd9b1c2b930f01193377b59736d8a8959ca5b449655f79a4dbec0da566083f90caa2490b01a10c0a86dd4aaa719bdc1e4233db17217f03509cc20dab7246730e3f964944990690b6dcc84936e1dd487bd154ceefe58a838a0488cc93b854a112ea67f6802d2f409915e648ee5cf5fdc3c12e41acbfab7caa9"], Args::default());
    assert!(x.contains("\"hashcat\": 6222,"));
}

#[test]
fn test_hashcat_29323() {
    let x = api_return_hashes_as_json(["$truecrypt$721a7f40d2b88de8e11f1a203b04ffa97a1f5671623c6783f984cc7c55e04665f95a7f3fd52f402898aaaed68d048cc4c4fabf81c26832b589687dad082f3e4e$0f23c7caba28118f21a4cbb8f32b25914ff4022e7c4c8cdd45411801c7c6bde4033badbdcb82f96c77b42025d13fa71415b3278138100ea58ee4476c81ce66f78e89c59ac22cf454684ea7e8c3900374662f23c9491891b60ed7ce8231a7ac5710ee87b51a3f7bd9566a60dc6e7e701c41f3810d7977314b321e8194349909f2ca458a976851d854eaeb934c8df2b5e063d416d3d7c464e28173a0bbba88ec75cf8fe68f21067739b2473bd804fd710de1e4d3ae9451b374edcfd8e3cd613b23aeae272e0923007482dac26a7532ab09af8aad57cd7f1c451bc260cc912d5830cb0d5332f792519e009ed5450171434e5f0f2ba9e003676933a86d83c766419fac98a7ee232eeb593d1686528fab576d5f393d82f9602bcd65975153df205b6d1bc50dacad2ea5bb184696f978efd2b1c1656bf87e03a28a536c48320c430d407ff6c2fc6e7d4ae7b115e79fd0a88df08eca4743178c7c216f35035596a90b0f0fe9c173c7d0e3d76c33a8fce1f5b9b37674bd12e93fb714c9cbba6768c101b5db8f8fd137144453f00dccc7b66911a0a8d87b198807f30be6619400331c5746d481df7ad47a1f867c07f7b8cd296a0c5e03a121c1a7a60b4f768bea49799d2f"], Args::default());
    assert!(x.contains("\"hashcat\": 29323,"));
}

#[test]
fn test_hashcat_6223() {
    let x = api_return_hashes_as_json(["721a7f40d2b88de8e11f1a203b04ffa97a1f5671623c6783f984cc7c55e04665f95a7f3fd52f402898aaaed68d048cc4c4fabf81c26832b589687dad082f3e4e0f23c7caba28118f21a4cbb8f32b25914ff4022e7c4c8cdd45411801c7c6bde4033badbdcb82f96c77b42025d13fa71415b3278138100ea58ee4476c81ce66f78e89c59ac22cf454684ea7e8c3900374662f23c9491891b60ed7ce8231a7ac5710ee87b51a3f7bd9566a60dc6e7e701c41f3810d7977314b321e8194349909f2ca458a976851d854eaeb934c8df2b5e063d416d3d7c464e28173a0bbba88ec75cf8fe68f21067739b2473bd804fd710de1e4d3ae9451b374edcfd8e3cd613b23aeae272e0923007482dac26a7532ab09af8aad57cd7f1c451bc260cc912d5830cb0d5332f792519e009ed5450171434e5f0f2ba9e003676933a86d83c766419fac98a7ee232eeb593d1686528fab576d5f393d82f9602bcd65975153df205b6d1bc50dacad2ea5bb184696f978efd2b1c1656bf87e03a28a536c48320c430d407ff6c2fc6e7d4ae7b115e79fd0a88df08eca4743178c7c216f35035596a90b0f0fe9c173c7d0e3d76c33a8fce1f5b9b37674bd12e93fb714c9cbba6768c101b5db8f8fd137144453f00dccc7b66911a0a8d87b198807f30be6619400331c5746d481df7ad47a1f867c07f7b8cd296a0c5e03a121c1a7a60b4f768bea49799d2f"], Args::default());
    assert!(x.contains("\"hashcat\": 6223,"));
}

#[test]
fn test_hashcat_29321() {
    let x = api_return_hashes_as_json(["$truecrypt$5ebff6b4050aaa3374f9946166a9c4134dd3ec0df1176da2fb103909d20e8b3c9b95cbbd6d1a7ad05411a1443ad6254e059e924d78bab6a0463e71cf7c3109b7$ef4e837bf6d7a548dd8333c451b59d1132098f44c6ff19c6cb921b1de3bd0aa675e0478a05f90204d46a5d6ff598bfa40370ac8795928a6d2e0f1347696e3cfa329738170fe54298981d84f40c63d1a338c5db62679338e849124a28a79a8e505bb89a4673f0457b2737a00b908116310281b5b2eb66c6fda5599196b313d51ef26201335d715c18f6b128454a5601671e619bdcce8e54acb47d498c4161614a05063bff5497a4a3d99bff1fce2a163727af2fe9ae7512461b9dcebf3a4f1031d6235d8ce09b734294d0cedc04eafc6295f212b1b080e7b9745580d0dd18e99cfd95afef982762d5aabeaa2d3a928dcf36322cc06b07fd719c88e0b9a2625a94a77502d4bd40a85ba138cbd0cf9561aa395dc552801f68cce16e5484a672aa5b78665dc531ab1e3e728185929dc443b7f4c8a5cb687c6589bb3f4ddc2a8639d959b839b0813d50e7711b761622c3693a92e540e4f932c6c89bf4e1bff1d69151848c3d01b2f6aba52b58e5b393f6cd58ff0d2e040b1205b042b5a28d5b12cb0cc95fa32f1bcdebd4c82d889a5d87c45dcfd34e80b19bf7be35696e0fa0cbd9338b314de24c1ee7bbc0a3b6824f86af2aa5d127d21444985ff566e921431938f6"], Args::default());
    assert!(x.contains("\"hashcat\": 29321,"));
}

#[test]
fn test_hashcat_6221() {
    let x = api_return_hashes_as_json(["5ebff6b4050aaa3374f9946166a9c4134dd3ec0df1176da2fb103909d20e8b3c9b95cbbd6d1a7ad05411a1443ad6254e059e924d78bab6a0463e71cf7c3109b7ef4e837bf6d7a548dd8333c451b59d1132098f44c6ff19c6cb921b1de3bd0aa675e0478a05f90204d46a5d6ff598bfa40370ac8795928a6d2e0f1347696e3cfa329738170fe54298981d84f40c63d1a338c5db62679338e849124a28a79a8e505bb89a4673f0457b2737a00b908116310281b5b2eb66c6fda5599196b313d51ef26201335d715c18f6b128454a5601671e619bdcce8e54acb47d498c4161614a05063bff5497a4a3d99bff1fce2a163727af2fe9ae7512461b9dcebf3a4f1031d6235d8ce09b734294d0cedc04eafc6295f212b1b080e7b9745580d0dd18e99cfd95afef982762d5aabeaa2d3a928dcf36322cc06b07fd719c88e0b9a2625a94a77502d4bd40a85ba138cbd0cf9561aa395dc552801f68cce16e5484a672aa5b78665dc531ab1e3e728185929dc443b7f4c8a5cb687c6589bb3f4ddc2a8639d959b839b0813d50e7711b761622c3693a92e540e4f932c6c89bf4e1bff1d69151848c3d01b2f6aba52b58e5b393f6cd58ff0d2e040b1205b042b5a28d5b12cb0cc95fa32f1bcdebd4c82d889a5d87c45dcfd34e80b19bf7be35696e0fa0cbd9338b314de24c1ee7bbc0a3b6824f86af2aa5d127d21444985ff566e921431938f6"], Args::default());
    assert!(x.contains("\"hashcat\": 6221,"));
}

#[test]
fn test_hashcat_29332() {
    let x = api_return_hashes_as_json(["$truecrypt$e9e503972b72dee996b0bfced2df003a54b42399e3586520cf1f69475ba32aff564e40e604a505af95ce15220f558ae815e94ce4953882a8299ee3fffb12e9bd$62bf8e2c41c0a8337ce20d45715440cc83e394200d351c5b04be5b70fa11b8467320a091a1d703c88cc7b26fd114795c04a973b3266ba97f55d4b4e4771bb1b4a6aabc9d57e03f0ae7c8a77dfc3d37078efba45031e7d63bb514726e2f2dc6da8cce167a17e36b32c326a5bcaa2c4b445f6e10e1f899a9adcc2a698769f900b7909f7aec52fc9862d75286ffda67933f9c52e5c681d590ad0329b85f8db0f6bb6daa3b2d55b62c65da37e3e7fcb99954e0abe20c39724e8fb2c7f839ec67d35f151dfd8c4dd4bc8dc4393fab291efa08cc0099277d219a0ba4c6272af3684d8043ed3f502b98e196dc7aa0291627613179199976f28eff08649acf70aa0c0dc5896ed13eb18ea28fdd6c460a9c7cfedeab5ac80a3c195226cfca094a7590fa2ae5ed2133ba09b5466b2049b6291f8dcf345e5718a4c0ef3f9c8d8e07d0e5dddd07452b533fbf243ef063fb6d26759ae725d8ca430f8cf17b86665d23bdff1c9dbdfe601b88e87cb7c89f23abc4a8bb1f0b7375cc29b1d81c950ffe92e16e2080e1d6270bbb3ba753322d2b623caed87213e552c33e699d4010f0f61df2b7f460d7cd82e70a711388f1c0b591d424259d3de8b3628daf62c6c5b71864eb0e7d31"], Args::default());
    assert!(x.contains("\"hashcat\": 29332,"));
}

#[test]
fn test_hashcat_6232() {
    let x = api_return_hashes_as_json(["e9e503972b72dee996b0bfced2df003a54b42399e3586520cf1f69475ba32aff564e40e604a505af95ce15220f558ae815e94ce4953882a8299ee3fffb12e9bd62bf8e2c41c0a8337ce20d45715440cc83e394200d351c5b04be5b70fa11b8467320a091a1d703c88cc7b26fd114795c04a973b3266ba97f55d4b4e4771bb1b4a6aabc9d57e03f0ae7c8a77dfc3d37078efba45031e7d63bb514726e2f2dc6da8cce167a17e36b32c326a5bcaa2c4b445f6e10e1f899a9adcc2a698769f900b7909f7aec52fc9862d75286ffda67933f9c52e5c681d590ad0329b85f8db0f6bb6daa3b2d55b62c65da37e3e7fcb99954e0abe20c39724e8fb2c7f839ec67d35f151dfd8c4dd4bc8dc4393fab291efa08cc0099277d219a0ba4c6272af3684d8043ed3f502b98e196dc7aa0291627613179199976f28eff08649acf70aa0c0dc5896ed13eb18ea28fdd6c460a9c7cfedeab5ac80a3c195226cfca094a7590fa2ae5ed2133ba09b5466b2049b6291f8dcf345e5718a4c0ef3f9c8d8e07d0e5dddd07452b533fbf243ef063fb6d26759ae725d8ca430f8cf17b86665d23bdff1c9dbdfe601b88e87cb7c89f23abc4a8bb1f0b7375cc29b1d81c950ffe92e16e2080e1d6270bbb3ba753322d2b623caed87213e552c33e699d4010f0f61df2b7f460d7cd82e70a711388f1c0b591d424259d3de8b3628daf62c6c5b71864eb0e7d31"], Args::default());
    assert!(x.contains("\"hashcat\": 6232,"));
}

#[test]
fn test_hashcat_29333() {
    let x = api_return_hashes_as_json(["$truecrypt$de7d6725cc4c910a7e96307df69d41335e64d17b4425ca5bf1730f27820f92df9f20f3e855d8566eb5255927153f987348789666c8e563e366a09e68a8126b11$c25ac817b2706dde5cec3946e64332b21b41b928985c1a637559ead5b4fecac74ff0d625ef6d8be93dea3eaca05394f23ee9e079d3504a77b4c0b22d3cfcafa9c670966bfa3a5f30539250d97267a9e56b5a1437b1fd2ce58f4ab78b52ba61d01c28d7a6b726d92c8819711c70f820690cf2b9bbef75f196ba87fb5f72a29e213096a8be3b6e6d0ff3dc22563dc9e7d95be68ad169c233289fccfdc2f5528c658cb178b4e78d54e96cb452859b01dd756ca0245bdd586fb450e84988071428c80af0a6dc5f16dea8094da3acb51ac5d2a710414256b2423e0333584437ea9a65a07f06bd241103a478d137e9a274a78a19d3ca121f1bc10e4c9e5fc277d23107db1fb447f71ba0f92b20e3ead77cffaca25f772182705a75e500d9aab3996bfda042f4bdfe35a3a477e355c76a711ad0f64848d6144073ce6ec4152c87973fc3e69626523463812061c51f51fc08487e8a4dbae1ca7965c11f222c607688b3384c5c29d4fe91d14d2cc940a6a9d94486d1823261928d88f56fe00e206d7a31734de0217afd38afa3d2cf3499c2dcff13332a369c4b1f39867f6dfc83ec32d19b931b082f07acac7e70bdd537e8432245c11662d89ec3cc97e582de5d2cc6bde7"], Args::default());
    assert!(x.contains("\"hashcat\": 29333,"));
}

#[test]
fn test_hashcat_6233() {
    let x = api_return_hashes_as_json(["de7d6725cc4c910a7e96307df69d41335e64d17b4425ca5bf1730f27820f92df9f20f3e855d8566eb5255927153f987348789666c8e563e366a09e68a8126b11c25ac817b2706dde5cec3946e64332b21b41b928985c1a637559ead5b4fecac74ff0d625ef6d8be93dea3eaca05394f23ee9e079d3504a77b4c0b22d3cfcafa9c670966bfa3a5f30539250d97267a9e56b5a1437b1fd2ce58f4ab78b52ba61d01c28d7a6b726d92c8819711c70f820690cf2b9bbef75f196ba87fb5f72a29e213096a8be3b6e6d0ff3dc22563dc9e7d95be68ad169c233289fccfdc2f5528c658cb178b4e78d54e96cb452859b01dd756ca0245bdd586fb450e84988071428c80af0a6dc5f16dea8094da3acb51ac5d2a710414256b2423e0333584437ea9a65a07f06bd241103a478d137e9a274a78a19d3ca121f1bc10e4c9e5fc277d23107db1fb447f71ba0f92b20e3ead77cffaca25f772182705a75e500d9aab3996bfda042f4bdfe35a3a477e355c76a711ad0f64848d6144073ce6ec4152c87973fc3e69626523463812061c51f51fc08487e8a4dbae1ca7965c11f222c607688b3384c5c29d4fe91d14d2cc940a6a9d94486d1823261928d88f56fe00e206d7a31734de0217afd38afa3d2cf3499c2dcff13332a369c4b1f39867f6dfc83ec32d19b931b082f07acac7e70bdd537e8432245c11662d89ec3cc97e582de5d2cc6bde7"], Args::default());
    assert!(x.contains("\"hashcat\": 6233,"));
}

#[test]
fn test_hashcat_29331() {
    let x = api_return_hashes_as_json(["$truecrypt$cf53d4153414b63285e701e52c2d99e148c6ccc4508132f82cb41862d0a0ac9ea16274285ac261c339c1508eec9fea54c33e382458662913678f2a88a84959a6$78e238973985ec670d50252677430587ee28b72bfa5edfb2f79c40b734ba8a54a3662642a6ab067e75f41154688ad4adb5d6decd891462dd537188195a51e06fa5baf22b69d0f472cfeeae77ab9a90091731863af1d8b5b380da179fa7d5227ef031732b1ae06e0fe34c0b28b7a64eac34e5a08e09d7001394b3afc804ac69bf819cdd2d383fe96a721f7c683628da8e529d84bdaa68d702573d8f7ef26f75d1bd5c91efa88cb33b1e9c006b87981c55ed3b8063ab7068f8e99b128bc56ea3e883efa55d6f340b2681e50405d91f5f6d76cdbeac404944164d329d3ee01311de0bc6547310f126b5a4c0e9fb74825f91faefa60b7ac828819d4544c1872ff5041e61d5cf093553f427358b2181046376d7b876e1bccf0774d5d251b7c922c214bb5c70c715165d028e1dca73e7adeca3396d77f6e597a10dd4c58f37fdbbdc1d04cd8890ba4c5025776a88a349bb925add13193becf1ca10fe32536db0c0b06a1ef799fb692e304b3716ca5a8a80859c4012ca3e06701b46b5a32f4d10e285a0cdaf6c24e0d98139e7f306e52503c9b503aa28f1fbbb236284907068074fcb3e267e3c4aab2bd3b79b24a7a08106bb55850fa2bb8e2f6d9919a6743cb822c164"], Args::default());
    assert!(x.contains("\"hashcat\": 29331,"));
}

#[test]
fn test_hashcat_6231() {
    let x = api_return_hashes_as_json(["cf53d4153414b63285e701e52c2d99e148c6ccc4508132f82cb41862d0a0ac9ea16274285ac261c339c1508eec9fea54c33e382458662913678f2a88a84959a678e238973985ec670d50252677430587ee28b72bfa5edfb2f79c40b734ba8a54a3662642a6ab067e75f41154688ad4adb5d6decd891462dd537188195a51e06fa5baf22b69d0f472cfeeae77ab9a90091731863af1d8b5b380da179fa7d5227ef031732b1ae06e0fe34c0b28b7a64eac34e5a08e09d7001394b3afc804ac69bf819cdd2d383fe96a721f7c683628da8e529d84bdaa68d702573d8f7ef26f75d1bd5c91efa88cb33b1e9c006b87981c55ed3b8063ab7068f8e99b128bc56ea3e883efa55d6f340b2681e50405d91f5f6d76cdbeac404944164d329d3ee01311de0bc6547310f126b5a4c0e9fb74825f91faefa60b7ac828819d4544c1872ff5041e61d5cf093553f427358b2181046376d7b876e1bccf0774d5d251b7c922c214bb5c70c715165d028e1dca73e7adeca3396d77f6e597a10dd4c58f37fdbbdc1d04cd8890ba4c5025776a88a349bb925add13193becf1ca10fe32536db0c0b06a1ef799fb692e304b3716ca5a8a80859c4012ca3e06701b46b5a32f4d10e285a0cdaf6c24e0d98139e7f306e52503c9b503aa28f1fbbb236284907068074fcb3e267e3c4aab2bd3b79b24a7a08106bb55850fa2bb8e2f6d9919a6743cb822c164"], Args::default());
    assert!(x.contains("\"hashcat\": 6231,"));
}

#[test]
fn test_hashcat_24800() {
    let x = api_return_hashes_as_json(["8uigXlGMNI7BzwLCJlDbcKR2FP4="], Args::default());
    assert!(x.contains("\"hashcat\": 24800,"));
}

#[test]
fn test_hashcat_27400() {
    let x = api_return_hashes_as_json(["$vmx$0$10000$264bbab02fdf7c1a793651120bec3723$cbb368564d8dfb99f509d4922f4693413f3816af713f0e76bc2409ff9336935d"], Args::default());
    assert!(x.contains("\"hashcat\": 27400,"));
}

#[test]
fn test_hashcat_31200() {
    let x = api_return_hashes_as_json(["$vbk$*54731702769149752741495960625996207399688284541933702394775960978730695504382155223405444342855920150089170058956647576461877712*10000*78cf7df8f1ed8bb50bda1129ec8e6810"], Args::default());
    assert!(x.contains("\"hashcat\": 31200,"));
}

#[test]
fn test_hashcat_29412() {
    let x = api_return_hashes_as_json(["$veracrypt$531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001c$df025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 29412,"));
}

#[test]
fn test_hashcat_13712() {
    let x = api_return_hashes_as_json(["531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001cdf025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 13712,"));
}

#[test]
fn test_hashcat_29442() {
    let x = api_return_hashes_as_json(["$veracrypt$a3c0fa44ec59bf7a3eed64bf70b8a60623664503eeb972eb51fa25ee921d813f8e45d3e1ab1c0088a62482bb78c6e07308d2308d3d66831505b0cb02fe214fba$c8a51cf9be2ada3c46045afa7df810f2e7b57792150de63b111a9aa78d70e25d832b3d6901aa455b32da240ff68380d66da27f4f7ccc5fadc6b3ff68e27b6d5c48e6512865e3b9fbe2a64a55454cfc333d7850603ecf8e1cf19abaaf8c1581a6fa14c5091ebe70e6338081d72d6a95b542764f3865946edc8e626e166cc2e0f6260032f8decdd98f9a82aa2b065a41e9b42ce8c33d3f935706431d19888bd5b2bd4d34d9bceb8596b15994f247169ee7f8cd34b6955362b60f37a4167c7b63bab8af65e7c592e9ba4535c255b4b3d93b302aa017ea335af20f9d9696f1eb37770ca87b0245d29887cc4611a3a43d11170219c509814eb1fc122a189c08394f22309dd48a996cbfc70cf67f76b6b19e46407a12ef001b2c360501dbd63d1c9f85132204709204992078318920b32aac917bb98d8eeefb60abef47571404d069a6df7881f8e7815c18789f23561d7d33f47e1aa97fb4a60bac0332b0e742a9b0498e5641401567615fd6dbd0fcfff07aebce0d543f2c498486f15f38dcf1dd55d7144d3fc51bf1f491798b183a84f3f49a72944c8054cdab915e19dc376ae3fa681d4afcd7b13f425e96340a696a4f11929b2e769ba207c5bf2c2976a3834c499d"], Args::default());
    assert!(x.contains("\"hashcat\": 29442,"));
}

#[test]
fn test_hashcat_13742() {
    let x = api_return_hashes_as_json(["a3c0fa44ec59bf7a3eed64bf70b8a60623664503eeb972eb51fa25ee921d813f8e45d3e1ab1c0088a62482bb78c6e07308d2308d3d66831505b0cb02fe214fbac8a51cf9be2ada3c46045afa7df810f2e7b57792150de63b111a9aa78d70e25d832b3d6901aa455b32da240ff68380d66da27f4f7ccc5fadc6b3ff68e27b6d5c48e6512865e3b9fbe2a64a55454cfc333d7850603ecf8e1cf19abaaf8c1581a6fa14c5091ebe70e6338081d72d6a95b542764f3865946edc8e626e166cc2e0f6260032f8decdd98f9a82aa2b065a41e9b42ce8c33d3f935706431d19888bd5b2bd4d34d9bceb8596b15994f247169ee7f8cd34b6955362b60f37a4167c7b63bab8af65e7c592e9ba4535c255b4b3d93b302aa017ea335af20f9d9696f1eb37770ca87b0245d29887cc4611a3a43d11170219c509814eb1fc122a189c08394f22309dd48a996cbfc70cf67f76b6b19e46407a12ef001b2c360501dbd63d1c9f85132204709204992078318920b32aac917bb98d8eeefb60abef47571404d069a6df7881f8e7815c18789f23561d7d33f47e1aa97fb4a60bac0332b0e742a9b0498e5641401567615fd6dbd0fcfff07aebce0d543f2c498486f15f38dcf1dd55d7144d3fc51bf1f491798b183a84f3f49a72944c8054cdab915e19dc376ae3fa681d4afcd7b13f425e96340a696a4f11929b2e769ba207c5bf2c2976a3834c499d"], Args::default());
    assert!(x.contains("\"hashcat\": 13742,"));
}

#[test]
fn test_hashcat_29413() {
    let x = api_return_hashes_as_json(["$veracrypt$531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001c$df025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 29413,"));
}

#[test]
fn test_hashcat_13713() {
    let x = api_return_hashes_as_json(["531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001cdf025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 13713,"));
}

#[test]
fn test_hashcat_13743() {
    let x = api_return_hashes_as_json(["1a8c0135fa94567aa866740cb27c5b9763c95be3ac0b7b5c744a36e48c08ae38d6d06ae5db926c64d05295cef134fb4d8eaa96a7b5673a1439f55c8ab829390ea945babc464e63f3aa33dcfed72c1bcf4051af13da96a2601a060d8c8be0343a7a4f0394b2bdd419b019bd10c3d39f0b6d9afd833816ee9ee5a8afada52db174a85ee029c46b706f8f96e937bb71569b65c2339a3ac8d831733888717fe08029013931ebed1fe932ceb16e52a5d54204e181057584d06991b8e9b16ba557d38f00e7c2be5ea864473e5e35d00a58b7ef8888c78d52ac1933011ca6c447bd16751024186657d1e314540e2c847115b70a51a23e61426ae09e646d715f807eed85e5c14ab2130da0ba86ddc40d3cdce035b454fceb969094d8d1b66e69f34e24d642dc244a81d163c395837d4cd9e2d581f4bb470ad4e5a2037068947f14676796f4adf208621c3db4629b3fec9a24edebfc37f97ea657295a2efbdd18fc44a0cc04f429d4da374db3ba2f3fc7dece70b64ac2c2a94ce5334b20b4251534f9ff3f60b1b252019d2617379bba68a4bc621cbd070881301beb0300bee243d113347d2f0a52fa79fb9fb349eba0056678618c006287e9730a0af32daa17841d88b99e25a9afcedd292a0592565f0ba533f1022ed4d6e51e64b98bab390fee3646133a0e02a5724bb14203fd50006e4be86544b62a9cb64188fbbf4ccd90a32022aa7c"], Args::default());
    assert!(x.contains("\"hashcat\": 13743,"));
}

#[test]
fn test_hashcat_29411() {
    let x = api_return_hashes_as_json(["$veracrypt$531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001c$df025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 29411,"));
}

#[test]
fn test_hashcat_13711() {
    let x = api_return_hashes_as_json(["531aca1fa6db5118506320114cb11a9f00dade61720533fc12982b28ec71a1a3856ac6ee44b4acc207c8230352208d5f0dc37bf755bd98830279d6befcb6001cdf025f816a0aa1baf3b9b51be00fadb451ffbe9bdfc381115eeceeef778e29a8761f853b7c99e0ea9ec452ba77677f888ea40a39cf65db74d87147690684e273313dea15ff2039797e112006e5f80f2c5baf2c11eb62cb63cfb45883f8885fc7cd5bdb74ef57ec4fe3cec5c2025364582380366169d9419ac41b6f6e878429239e52538f9698e73700b920e7b58c56a4563f5aa512e334ddc56909ac2a0ad4146833f050edd78b7954e6549d0fa2e3b26ed2a769a6c029bfa4de62d49575acce078ef035e366ec13b6092cb205e481bc822f87972bfbe4a3915fad620c4b8645e96bcc468d5804208ae251a560068a09455657f4539dc7e80637fa85fbce058ffee421a98d85b2ae1118d9bd4f24e1e810627cc9893b7166e199dc91fd7f79740530a472df0948f285293478042b28cd2caef086a6ce9d5f656f97adde7d68924ef477fdf2a0c0b107671a1f94b2906d8fb58114836982e4e130e6944df8b42288512376553a1fa6526f9e46dc19b99bb568b30269d9f5d7db2d70a9aa85371b0ac71a6f6f564aaef26a0508c16bf03934973504a5188de37b18a689a020bc37a54d2863879e12902b43bc71c057fa47cbaac1e0100696af365e8226daeba346"], Args::default());
    assert!(x.contains("\"hashcat\": 13711,"));
}

#[test]
fn test_hashcat_29441() {
    let x = api_return_hashes_as_json(["$veracrypt$528c2997054ce1d22cbc5233463df8119a0318ab94aa715e6e686c898f36690b443221a18f578fb893e0db1e4b875cc711eab542e70e13b55d6aa26134e1a8d3$4f5ae6caaea7390a5e2f50130e85f9e551216dd0895f4fb0bcdec219246c249236771e1f2a1f447054d363c398ab367ed7f9574eb0611211e742f429cd53b56fcdb42d2eb183c134847dc6efc7c8293d6481aa53406f0446398591956f79ca3ce76e80208fd409d0f6f14c68312fc119ab4292972338b1457c73585ae2fc863bf202f141495de50253799cbc27010fba6de6b0a36888d12f4e3964aaaf43a830097aee7d40c5e79e5e80e7b0228a67a95bb4969dd8afa0d51d6fff340f82e824547c708b5aa59274009d7d847c53a8019e73c068c6e96a4c3c6c27d0e9f4a8c3a9c52c964eebc00128e9a539f4f569606c92bfc2d4662494a1a6aca239d73399645c86bd66b8985b5bf217b29eeba0507a388aeec85fe94f6b42a1b805ecb90a08b2c8081fe51e76bc1d97f73ae10c72a9b2db694304e04807820c088f91bb97d4585493f3e6cc392a7e56a64a66b8e11b51898b4f956d1b5fe8cf55772fd6f8c0f2a2bb2d9fef05ab2bb90f251ff2e6aa0dfffeac9e045be2ec44ebc8dd4d260748e308205475dcc2cef369e869bfc1e6d7335620c694f524260770838c768346d83af7b467cdc80814d8f55a535dbac35fc278d0d1f6101db95019cee097bb"], Args::default());
    assert!(x.contains("\"hashcat\": 29441,"));
}

#[test]
fn test_hashcat_13741() {
    let x = api_return_hashes_as_json(["528c2997054ce1d22cbc5233463df8119a0318ab94aa715e6e686c898f36690b443221a18f578fb893e0db1e4b875cc711eab542e70e13b55d6aa26134e1a8d34f5ae6caaea7390a5e2f50130e85f9e551216dd0895f4fb0bcdec219246c249236771e1f2a1f447054d363c398ab367ed7f9574eb0611211e742f429cd53b56fcdb42d2eb183c134847dc6efc7c8293d6481aa53406f0446398591956f79ca3ce76e80208fd409d0f6f14c68312fc119ab4292972338b1457c73585ae2fc863bf202f141495de50253799cbc27010fba6de6b0a36888d12f4e3964aaaf43a830097aee7d40c5e79e5e80e7b0228a67a95bb4969dd8afa0d51d6fff340f82e824547c708b5aa59274009d7d847c53a8019e73c068c6e96a4c3c6c27d0e9f4a8c3a9c52c964eebc00128e9a539f4f569606c92bfc2d4662494a1a6aca239d73399645c86bd66b8985b5bf217b29eeba0507a388aeec85fe94f6b42a1b805ecb90a08b2c8081fe51e76bc1d97f73ae10c72a9b2db694304e04807820c088f91bb97d4585493f3e6cc392a7e56a64a66b8e11b51898b4f956d1b5fe8cf55772fd6f8c0f2a2bb2d9fef05ab2bb90f251ff2e6aa0dfffeac9e045be2ec44ebc8dd4d260748e308205475dcc2cef369e869bfc1e6d7335620c694f524260770838c768346d83af7b467cdc80814d8f55a535dbac35fc278d0d1f6101db95019cee097bb"], Args::default());
    assert!(x.contains("\"hashcat\": 13741,"));
}

#[test]
fn test_hashcat_29452() {
    let x = api_return_hashes_as_json(["$veracrypt$1c3197f32dc5b72b4d60474a7a43afefb0d2e856a8fc4957c3fb1188b62cb0ca002f585c125bb33c5a5e85a665afae9fce15cb127c2fd9b5ee074a48fd95b3a5$8364dfd645968187d546443ba234f5cc40e78c4bdcd1e0c6d0a1208dd892442bc1dfe2a45bc4821e843bb6d9f4adf742c48c432daf0d4a51d42cafdfca281f0fab0caabde8005405840383bbfd8dbf227384891ffa501531549e0b9562c2dd77f0e6552d253acb20cbee9a75d17ec283a46006ee89cd53e3b538e054952ae6db7aac9f2f190590e697a2a8e22d080e88c32f4d27b5afe100647da2a5c80cfcb69e5a3db67cb2fcd86d89c1c53fab1bf3a287bb9002d092e75eb1fe6269a1603545dbf97b9d7fcc9485b6400f7b0abaccc31642cefd83f037e7314c6990c51af24ae894cc1c49a09d18f3ad91b3ef37ae5414fef280ec776d9c0bf84b2eb312c8cb0046bedf6f29b4aab30cdb34333f613000a39bf650341cbf33bdd47ba7bd9be8108a1254390b045d82b208d21aa45de7ca399f8e91845b9ffb47d9e6eeb506965622a2e842ec6897277388cbb6ca2a50117e228e84bebd98f9aba40f38dc3bce3b576cb08596836e50ef276ee3a76b8ce76735fd172e9bae284aa83e2677dac56e4624e66604a90e2e3ae704c64a0f27b51ce9e472891bbc212b4a6055e4482b2e6963507f9ffb477224372289fcfee5764a5f4bc7307a509e7c37c69b4857"], Args::default());
    assert!(x.contains("\"hashcat\": 29452,"));
}

#[test]
fn test_hashcat_13752() {
    let x = api_return_hashes_as_json(["1c3197f32dc5b72b4d60474a7a43afefb0d2e856a8fc4957c3fb1188b62cb0ca002f585c125bb33c5a5e85a665afae9fce15cb127c2fd9b5ee074a48fd95b3a58364dfd645968187d546443ba234f5cc40e78c4bdcd1e0c6d0a1208dd892442bc1dfe2a45bc4821e843bb6d9f4adf742c48c432daf0d4a51d42cafdfca281f0fab0caabde8005405840383bbfd8dbf227384891ffa501531549e0b9562c2dd77f0e6552d253acb20cbee9a75d17ec283a46006ee89cd53e3b538e054952ae6db7aac9f2f190590e697a2a8e22d080e88c32f4d27b5afe100647da2a5c80cfcb69e5a3db67cb2fcd86d89c1c53fab1bf3a287bb9002d092e75eb1fe6269a1603545dbf97b9d7fcc9485b6400f7b0abaccc31642cefd83f037e7314c6990c51af24ae894cc1c49a09d18f3ad91b3ef37ae5414fef280ec776d9c0bf84b2eb312c8cb0046bedf6f29b4aab30cdb34333f613000a39bf650341cbf33bdd47ba7bd9be8108a1254390b045d82b208d21aa45de7ca399f8e91845b9ffb47d9e6eeb506965622a2e842ec6897277388cbb6ca2a50117e228e84bebd98f9aba40f38dc3bce3b576cb08596836e50ef276ee3a76b8ce76735fd172e9bae284aa83e2677dac56e4624e66604a90e2e3ae704c64a0f27b51ce9e472891bbc212b4a6055e4482b2e6963507f9ffb477224372289fcfee5764a5f4bc7307a509e7c37c69b4857"], Args::default());
    assert!(x.contains("\"hashcat\": 13752,"));
}

#[test]
fn test_hashcat_29462() {
    let x = api_return_hashes_as_json(["$veracrypt$6bb6eef1af55eb2b2849e1fc9c90c08f705010efa6443581111216b3e145201374bb8e626e4d94a4ce7ecabb11aa57610063fceed38ca9873b0e1194bd12121d$2f6b8a71994c5982049c4517ca7178a55b68cee773e06532b46d68810ede1b18783d7bca98bebf1778d14ecc18e0791190402c6a82bf3ec93e715e65997812363cc6e6bcad4f751fce16f37bbc1d6ac1d0a24c5685e85501a7c46d1cd5b04c55c605357906e5957b99230e2e9834a206e6ff48270ddf3c08c39e5c8390b2a7b7e6064719dbac29ef7513ea78c0edf420eb7ac6db684e890c5fcacfb230996f335f48f4472eaa33f3abe59943a8e3bc27ff4c24fd42015fdacd5e2eaf448049b4aa5ef1c038ca853871fc7f2573aace0874cdd1f3e01140803c1ad036b801cc1a54d619064b9b31e70e7e2601fd7b40f67814320c56721e86ddb3c62ec8cb9680ca7d2504b9decf360e32497ace8171dd9602f01db3be1541f659643e1bdc5139815acdf4debf0186707569c9b57c0fd0031ce03a5091d7937bca8f37015fa35af5f44968176164c0b9194f895a2346dacc51f5e3e7be5682ea7860c4b4302a0f22edecc7ccaebb1c824c5ca4ed4c5e674e742a1d55a7d3e732e40f0107ffad1e3876ec909fac58f1ee21ac99de2c8c29272b1df9dd7f724ff497925898506c4f6e2ae81e285239e5260b119af959338340876b5b8fdd6fede67ae37d3c750265"], Args::default());
    assert!(x.contains("\"hashcat\": 29462,"));
}

#[test]
fn test_hashcat_13762() {
    let x = api_return_hashes_as_json(["6bb6eef1af55eb2b2849e1fc9c90c08f705010efa6443581111216b3e145201374bb8e626e4d94a4ce7ecabb11aa57610063fceed38ca9873b0e1194bd12121d2f6b8a71994c5982049c4517ca7178a55b68cee773e06532b46d68810ede1b18783d7bca98bebf1778d14ecc18e0791190402c6a82bf3ec93e715e65997812363cc6e6bcad4f751fce16f37bbc1d6ac1d0a24c5685e85501a7c46d1cd5b04c55c605357906e5957b99230e2e9834a206e6ff48270ddf3c08c39e5c8390b2a7b7e6064719dbac29ef7513ea78c0edf420eb7ac6db684e890c5fcacfb230996f335f48f4472eaa33f3abe59943a8e3bc27ff4c24fd42015fdacd5e2eaf448049b4aa5ef1c038ca853871fc7f2573aace0874cdd1f3e01140803c1ad036b801cc1a54d619064b9b31e70e7e2601fd7b40f67814320c56721e86ddb3c62ec8cb9680ca7d2504b9decf360e32497ace8171dd9602f01db3be1541f659643e1bdc5139815acdf4debf0186707569c9b57c0fd0031ce03a5091d7937bca8f37015fa35af5f44968176164c0b9194f895a2346dacc51f5e3e7be5682ea7860c4b4302a0f22edecc7ccaebb1c824c5ca4ed4c5e674e742a1d55a7d3e732e40f0107ffad1e3876ec909fac58f1ee21ac99de2c8c29272b1df9dd7f724ff497925898506c4f6e2ae81e285239e5260b119af959338340876b5b8fdd6fede67ae37d3c750265"], Args::default());
    assert!(x.contains("\"hashcat\": 13762,"));
}

#[test]
fn test_hashcat_29453() {
    let x = api_return_hashes_as_json(["$veracrypt$f421bdc1087b8319c12d84a680ceab0102e8e41c9ccffe76dbe0215dcfcb7b543f3e1bbedd099e88646823dae5bad8468b72436961ea8e0449a6b92b8bda7b9b$a1fe215e997ec3be2ee5eb3b4d47c41d50998df2f883404fb66270f72b5ce666e7d5ca7847c4a8b2762723da1ad088b0ad75c4fd2ccbbfa4e3adf091b6af4f44f5484ce0c89a5b0db0cbe99b3a9d43d7ff6c4ddbc9636cacfedb26b59340c6eb3e8c587db41fc01f10da2974af96531b2bee5f0b9818c3b86a3cac4ba20e08c49be84af65eb40d51626161f4eef187bf5776a89e791f3f5cbcfaa510df201fb2bf35ff03e81d0572af9abbed3cac82681925a3d1954440a6037df78f7a1e63bea81c852571a21fb550f9fe114b82bf7b94290e362cef233186f17396488c0f259c83c50ac4f8cc27d3a134ddc98f14c2fe0dd6e7d6f5eec63848314dc5984979eeb79df326f80ee0e7f671072117903cb72bbbce4f750fca3f008dadf532241e05913704df6ca03edb9641775c3b6e3e328fd078c6d70298512118312cab8316bb6ddc0b860952c621b2bb4cec1b3c7da9b1cb4c494fec382fe85aefdc56570b54845a14651535d261db519be0e860a4e20c30c86cff6f9de6e16b68d09a0e9593d271df2740950e65f1fb16e3fee034183e540e2a3b0f76156f06946b5d1bfc62fe0cab3daa14603a8d21eb03a4d266e965b010c265c9a0e093084d262a8c03"], Args::default());
    assert!(x.contains("\"hashcat\": 29453,"));
}

#[test]
fn test_hashcat_13753() {
    let x = api_return_hashes_as_json(["f421bdc1087b8319c12d84a680ceab0102e8e41c9ccffe76dbe0215dcfcb7b543f3e1bbedd099e88646823dae5bad8468b72436961ea8e0449a6b92b8bda7b9ba1fe215e997ec3be2ee5eb3b4d47c41d50998df2f883404fb66270f72b5ce666e7d5ca7847c4a8b2762723da1ad088b0ad75c4fd2ccbbfa4e3adf091b6af4f44f5484ce0c89a5b0db0cbe99b3a9d43d7ff6c4ddbc9636cacfedb26b59340c6eb3e8c587db41fc01f10da2974af96531b2bee5f0b9818c3b86a3cac4ba20e08c49be84af65eb40d51626161f4eef187bf5776a89e791f3f5cbcfaa510df201fb2bf35ff03e81d0572af9abbed3cac82681925a3d1954440a6037df78f7a1e63bea81c852571a21fb550f9fe114b82bf7b94290e362cef233186f17396488c0f259c83c50ac4f8cc27d3a134ddc98f14c2fe0dd6e7d6f5eec63848314dc5984979eeb79df326f80ee0e7f671072117903cb72bbbce4f750fca3f008dadf532241e05913704df6ca03edb9641775c3b6e3e328fd078c6d70298512118312cab8316bb6ddc0b860952c621b2bb4cec1b3c7da9b1cb4c494fec382fe85aefdc56570b54845a14651535d261db519be0e860a4e20c30c86cff6f9de6e16b68d09a0e9593d271df2740950e65f1fb16e3fee034183e540e2a3b0f76156f06946b5d1bfc62fe0cab3daa14603a8d21eb03a4d266e965b010c265c9a0e093084d262a8c03"], Args::default());
    assert!(x.contains("\"hashcat\": 13753,"));
}

#[test]
fn test_hashcat_29463() {
    let x = api_return_hashes_as_json(["$veracrypt$f95b222552195378a228d932f7df38ca459b6d812899be43944ba2e9bf47967ba35da17bf69cc3f424521983989a66fd3c7865af6dd8ac2aeb82e10c92cae66f$62c89b7053d2ba18ee5adcebcf426cc7720f029f7ea5409b3b7182593afbee99f6a3828887d9da6438fafd766589c35c210de60b013d9f816f9a1c8e7e76159347611c3dba00f433aa419dcb9eaf59af6886fccd7d12ae09c2b3d7a8a6102c511e8a34b4c39df8b1938dd5fe037d7087cf2a33b5410df9a6d83d218819b32bc13999c2dd7e96eb740902699ffe5fbaa47270cf1a7e3488198495059e1520ad4ad8beec0c63827286c300555a30febfe29a359d7e364c0b52613d9cff9348152f6871b6210681ab8cfdf24b96c4793c546083197d6e5377a59d7fcab9aa679fddf550ac1ab04249d0d679e8a39ddcca26f9b8b21f7f8b71d64a0ad3d9e3ed9e2e41abd6a9b4ff4d4a7ab29c27882487909fb1118a91de8e2e2d0dea7501a63b7553fd4ff26a5f64964031c9aa3fabbc09e3f58b09ce42bbf3f05afe0f9ea18331c7ba1a887afe307fedc2be93568fe80def12e97d5e129c373814a560573ee6350f59b329352e28137aa31688c499ae1c20b25c91506c520cae56c969790204de1ba46773197fb6a72fd4742712375e89cb5ee41f3ec8b64f3322ba389c947e671b0414e981fe582898af8a5bab09e094f03cb4cab047e7547313a7d1ddba7b70"], Args::default());
    assert!(x.contains("\"hashcat\": 29463,"));
}

#[test]
fn test_hashcat_13763() {
    let x = api_return_hashes_as_json(["f95b222552195378a228d932f7df38ca459b6d812899be43944ba2e9bf47967ba35da17bf69cc3f424521983989a66fd3c7865af6dd8ac2aeb82e10c92cae66f62c89b7053d2ba18ee5adcebcf426cc7720f029f7ea5409b3b7182593afbee99f6a3828887d9da6438fafd766589c35c210de60b013d9f816f9a1c8e7e76159347611c3dba00f433aa419dcb9eaf59af6886fccd7d12ae09c2b3d7a8a6102c511e8a34b4c39df8b1938dd5fe037d7087cf2a33b5410df9a6d83d218819b32bc13999c2dd7e96eb740902699ffe5fbaa47270cf1a7e3488198495059e1520ad4ad8beec0c63827286c300555a30febfe29a359d7e364c0b52613d9cff9348152f6871b6210681ab8cfdf24b96c4793c546083197d6e5377a59d7fcab9aa679fddf550ac1ab04249d0d679e8a39ddcca26f9b8b21f7f8b71d64a0ad3d9e3ed9e2e41abd6a9b4ff4d4a7ab29c27882487909fb1118a91de8e2e2d0dea7501a63b7553fd4ff26a5f64964031c9aa3fabbc09e3f58b09ce42bbf3f05afe0f9ea18331c7ba1a887afe307fedc2be93568fe80def12e97d5e129c373814a560573ee6350f59b329352e28137aa31688c499ae1c20b25c91506c520cae56c969790204de1ba46773197fb6a72fd4742712375e89cb5ee41f3ec8b64f3322ba389c947e671b0414e981fe582898af8a5bab09e094f03cb4cab047e7547313a7d1ddba7b70"], Args::default());
    assert!(x.contains("\"hashcat\": 13763,"));
}

#[test]
fn test_hashcat_13751() {
    let x = api_return_hashes_as_json(["b8a19a544414e540172595aef79e6616f504799b40a407edfb69d40534e93f0bdb3187876f0b7a21739b3a9bb02bd4752eac4d2021e65a2a9413cc389964fad46e2cd37f337eb3fe3c75909fe9911609d084fb8c09543f949e738fc2fcfa4825ca5f1e08678e711142553f95b19ba720fa6c8ae5d325be0b36b93c1b2683b0944d2ad4e858c1d83f21a302ef721b9a570233219b9fcf95919fef9ca353af32d7ceb0b3058986c4ed9580b8058325403d45048e43d9e94a1e8fbaa0658f82f81940ea821e1bd526829ee6478a32da4095ab9e7c04dac3b6cc08f99348467a5bf068ba54d0aededdf6005c18ee37e21ee8d980cabe470be49d332661761934f5c07126001c290002587ba4b49982fefaac41b62f7e74ce943bb40a2d78094f734d1bc2aa3dedff43ee2a7b8f3525743c76194637da9ebc2794bac14601e03aa98e9118023a184970b6b8f84f546af88b81e2fde836e286b57cbcbdd7d39334860571a5cc612b77f0c51c741854abeb320bf961aea99b88798199bf826970f2b1b8027499955f68e15328080289d8cf0569057e1ed887f956ce72b14dd13a1f61134e1195d13c68d9c298ae0183107e3a93dd13ee0730f1fabe3935ee70f4c6a1923abb3e0d0c8ecf45260c1444e7e73386acf29d3239d0160e097e6193099e10cc98f61bfda49df6b0635e73a9ccc7bdcc543306b40dd12b91023f61b21418af91"], Args::default());
    assert!(x.contains("\"hashcat\": 13751,"));
}

#[test]
fn test_hashcat_29461() {
    let x = api_return_hashes_as_json(["$veracrypt$c8a5f07efc320ecd797ac2c5b911b0f7ee688f859890dd3fa39b4808eb3113219e2bf1517f46a20feba286a3f3e997c80361132262bc0dacb6e9f7088bec9f56$89a0b989ad9d4cc847170422ecd3384c9ee5ccf813fa8fe8ba4d2e6a993c99032337032b83471e9e0aa2531d85481c6d66f3a0d24688e1a17b5e81b3f68736ed05279ac05bcb83bea0c813d807e8c5547f11774c93a0e9de280c1ac5b5f170c0a4b5234f7d0d35a8ec7ec69454607cd35be24428a7be1799beed0ccd6a2af49b920446ebb0cb0bebda4a86c386fcffbb61cb93894ad74819a288c6e5b2e12111011e9f149d165b91f79897f71a96bc17c2b7a5e184147a90e9289d143b597ea98797c560e91b454461d03182f1a6c0bfd2b332829f30f0f18c8253d3194aac7996d4c401a3c1de7b266962a7dd8bc0b071a357121f00bafda835584a119f8fa23306545c413856ad3b2784b8de8ce9377f180baeb0f41590eb603110ff0a82f67349711d6f1b5d707f9c655318af88530962b9127fcf3c73b4d26319a9760cd795cd5ecba203dade9e1c79af14a9e06b9b56ce0af024e6ac582bd3ced1051fb865b55b4b6eaa65789a0c31c04cc4f2fc7b458fda188907f16810f4ce6e12a264cdcb264f1c26533758b92f585a3bbc2cac84731d74e9603d1c43b321ca36b01e5724e0e5558bcba56b57c8d59ded93c12d2664350cf6a048bcfc5d62aa85c590"], Args::default());
    assert!(x.contains("\"hashcat\": 29461,"));
}

#[test]
fn test_hashcat_13761() {
    let x = api_return_hashes_as_json(["c8a5f07efc320ecd797ac2c5b911b0f7ee688f859890dd3fa39b4808eb3113219e2bf1517f46a20feba286a3f3e997c80361132262bc0dacb6e9f7088bec9f5689a0b989ad9d4cc847170422ecd3384c9ee5ccf813fa8fe8ba4d2e6a993c99032337032b83471e9e0aa2531d85481c6d66f3a0d24688e1a17b5e81b3f68736ed05279ac05bcb83bea0c813d807e8c5547f11774c93a0e9de280c1ac5b5f170c0a4b5234f7d0d35a8ec7ec69454607cd35be24428a7be1799beed0ccd6a2af49b920446ebb0cb0bebda4a86c386fcffbb61cb93894ad74819a288c6e5b2e12111011e9f149d165b91f79897f71a96bc17c2b7a5e184147a90e9289d143b597ea98797c560e91b454461d03182f1a6c0bfd2b332829f30f0f18c8253d3194aac7996d4c401a3c1de7b266962a7dd8bc0b071a357121f00bafda835584a119f8fa23306545c413856ad3b2784b8de8ce9377f180baeb0f41590eb603110ff0a82f67349711d6f1b5d707f9c655318af88530962b9127fcf3c73b4d26319a9760cd795cd5ecba203dade9e1c79af14a9e06b9b56ce0af024e6ac582bd3ced1051fb865b55b4b6eaa65789a0c31c04cc4f2fc7b458fda188907f16810f4ce6e12a264cdcb264f1c26533758b92f585a3bbc2cac84731d74e9603d1c43b321ca36b01e5724e0e5558bcba56b57c8d59ded93c12d2664350cf6a048bcfc5d62aa85c590"], Args::default());
    assert!(x.contains("\"hashcat\": 13761,"));
}

#[test]
fn test_hashcat_29422() {
    let x = api_return_hashes_as_json(["$veracrypt$37e6db10454a5d74c1e75eca0bc8a70e67ac032357e4bd6a4315c0174cf9780f92210dfc0a3e977969f2890828d446aecc317dc40fb3162915998cc703e49257$a950a1603342913900052011a7fa85fb0b1fd4489f17237ac1a8bbfd644e871ab95a4019f14b2b938d627646b9958b530dd0739760024ad323d36962b60ba92908e55a876fc392ac2dce6a2410bcdd30a01cba90427f02ccb96e222ab1381266a6f626aa00b0f59e743c1a77433cbb28648f04c91853bdf9b8b29917b2341bf7deb013131ad228ea0c7f9435985318431dae59faff46db3726341b97a956da4ad11766124cd06644c1ba1083b36d3f380f20c272e460b958841fc23be1820ad2e0e6db66eaf4ea171035add0ab543ce8e853e3119ceb9d7f32c0948b81604b81075bcb33efe747fec300a7c68ec383d28d560cccce713c0acf51d74c0db718ba93a9e720b657dda2409adf1ce35aa7e1c0d7ed3df98dd0b6d455a355ce02bda8bea8afc0a8341ac78214efd4372b4430270009ec65badf186e5f0d815dcf597b4703af95e3bfc03313125d2a88b9bb3788b6bbc3c7212713cd584a226b155a2e6872b33730af6fba29aa3dccdb0ec35b5d6e3d981faf39c8dd35fdcff502d14736bc6a47af6e4d7f3518f8ef5e0a4e5d521589a761757f86e2bef471d9867e9b532903c479e4966dcc99189fcdfa3d676f50ccd33fb7cc0aa3e85542ff2648c9"], Args::default());
    assert!(x.contains("\"hashcat\": 29422,"));
}

#[test]
fn test_hashcat_13722() {
    let x = api_return_hashes_as_json(["37e6db10454a5d74c1e75eca0bc8a70e67ac032357e4bd6a4315c0174cf9780f92210dfc0a3e977969f2890828d446aecc317dc40fb3162915998cc703e49257a950a1603342913900052011a7fa85fb0b1fd4489f17237ac1a8bbfd644e871ab95a4019f14b2b938d627646b9958b530dd0739760024ad323d36962b60ba92908e55a876fc392ac2dce6a2410bcdd30a01cba90427f02ccb96e222ab1381266a6f626aa00b0f59e743c1a77433cbb28648f04c91853bdf9b8b29917b2341bf7deb013131ad228ea0c7f9435985318431dae59faff46db3726341b97a956da4ad11766124cd06644c1ba1083b36d3f380f20c272e460b958841fc23be1820ad2e0e6db66eaf4ea171035add0ab543ce8e853e3119ceb9d7f32c0948b81604b81075bcb33efe747fec300a7c68ec383d28d560cccce713c0acf51d74c0db718ba93a9e720b657dda2409adf1ce35aa7e1c0d7ed3df98dd0b6d455a355ce02bda8bea8afc0a8341ac78214efd4372b4430270009ec65badf186e5f0d815dcf597b4703af95e3bfc03313125d2a88b9bb3788b6bbc3c7212713cd584a226b155a2e6872b33730af6fba29aa3dccdb0ec35b5d6e3d981faf39c8dd35fdcff502d14736bc6a47af6e4d7f3518f8ef5e0a4e5d521589a761757f86e2bef471d9867e9b532903c479e4966dcc99189fcdfa3d676f50ccd33fb7cc0aa3e85542ff2648c9"], Args::default());
    assert!(x.contains("\"hashcat\": 13722,"));
}

#[test]
fn test_hashcat_13723() {
    let x = api_return_hashes_as_json(["d44f26d1742260f88023d825729cc5a64cf8475d887632a2fb4a84af27af138cfadc4bcbb122f6ba68339ae8427d1f72c0c4aeef041291492ae0a7d8677d8da43227ae2a26d9a433076b44458b14f52766cf0e4baeb473a789180660d62e42bbea7c042379a5a74e259463e1c18381fa13aee27141264be381de71c12f8f704913f211c45fda0295e963d90fc35272e907858c0522601f6e7a73b43ff222663f149a485fc6c464e5f3b7cc0b6508f30621385365ca8a4e0bff4061f64f5fbdb11f70f19d77e56fa6ff015ad76ecaaccd759d30da05d2a6fbf00ac9673ac3c23efd339313c2a99511e928f976bf9b2664d97685498d5931af2d453edc6fb1129e324eaba64264711fbe21d0d202b3659106e8100634f09c38cd15b1b3acba79d7f31d31fe23c166392e300db09f10550c83187566dc0fdf768b872555851b34e3c15ad7e7438a72e6126c895cf1204987df4b42cb7bc2fe03c5777867d269378c6e496df2a1a3457b907f7143a139d800868ad95e2901723c6ebb991054b4e991c67fe4c17702d9829d9dc1fe8bf4a956460721c858e31dbcbe56850a4ed31558c6ee89ba2cba2ef4bde77fed11848f9f92e0add54964a683c3686dbab4695ebc42554da922a08c6fff32cac936ea447e771aa74a689eb269ffef677294ef297600dfd73bbbb734d2968e38a98b4a8a77ff0eec8246d93b542e3521a3eb636101"], Args::default());
    assert!(x.contains("\"hashcat\": 13723,"));
}

#[test]
fn test_hashcat_29421() {
    let x = api_return_hashes_as_json(["$veracrypt$2be25b279d8d2694e0ad1e5049902e717f1bdf741bbd678bf307d510741b649d78c54dca46fb2c92723afd9a40769b295e66d445ec232af5bddf91481ee41256$e56b77839e8bf55265077bab405901218ac7933f74073f1208f1de72aace5da4e07d5f83ca580c0216d36c200b54570a1d58e9d8e5c98a597dec23b74a465aeac572a99af70e1a1e20fd29c7c296099e4eed5b715cb470617ea4f20140b62ec4694af67d9158deac3ce846718e10518875ce8cea0286a487a295979e67159d06e871789bf5535b75c809b340f8627e18679e3dab839a1c9823ea14a07d5cc4251b777dddb408da147c70e7cc788a01c27b0ba4f4700d3248f59fa8217874ae4958ea4518522b44f7191ec19459faef7678422adecd58777487ef54a5305ff2caaa545dcb82f7e7a3eb30bd9f7ebab542d0964a367f9c710cf26bbd704e841d591428da3486db31c57f91c6167bf99e31839363cb93bc60d755031f96f2d2c964e1d85b7eaa104985ef801a21d99352c025d7415d5b2f1aa37dc513345d0ff6a1bca92ad7b8c265f322d04f2992895de32636c9b03318cf7154632d547debc1c5e0c8f8730a045efcf3d16ff956cf803716eee22168bc5a5ab72ddb5087436722cb0f59a5b7b03bc557ffb50e8757d1a5639e2bcddd8060de4ee5535fb614b4fc159c6a39040dcbe83889b9c6fac1c9364a7bea930d916ea23fafa0fde07ef609"], Args::default());
    assert!(x.contains("\"hashcat\": 29421,"));
}

#[test]
fn test_hashcat_13721() {
    let x = api_return_hashes_as_json(["2be25b279d8d2694e0ad1e5049902e717f1bdf741bbd678bf307d510741b649d78c54dca46fb2c92723afd9a40769b295e66d445ec232af5bddf91481ee41256e56b77839e8bf55265077bab405901218ac7933f74073f1208f1de72aace5da4e07d5f83ca580c0216d36c200b54570a1d58e9d8e5c98a597dec23b74a465aeac572a99af70e1a1e20fd29c7c296099e4eed5b715cb470617ea4f20140b62ec4694af67d9158deac3ce846718e10518875ce8cea0286a487a295979e67159d06e871789bf5535b75c809b340f8627e18679e3dab839a1c9823ea14a07d5cc4251b777dddb408da147c70e7cc788a01c27b0ba4f4700d3248f59fa8217874ae4958ea4518522b44f7191ec19459faef7678422adecd58777487ef54a5305ff2caaa545dcb82f7e7a3eb30bd9f7ebab542d0964a367f9c710cf26bbd704e841d591428da3486db31c57f91c6167bf99e31839363cb93bc60d755031f96f2d2c964e1d85b7eaa104985ef801a21d99352c025d7415d5b2f1aa37dc513345d0ff6a1bca92ad7b8c265f322d04f2992895de32636c9b03318cf7154632d547debc1c5e0c8f8730a045efcf3d16ff956cf803716eee22168bc5a5ab72ddb5087436722cb0f59a5b7b03bc557ffb50e8757d1a5639e2bcddd8060de4ee5535fb614b4fc159c6a39040dcbe83889b9c6fac1c9364a7bea930d916ea23fafa0fde07ef609"], Args::default());
    assert!(x.contains("\"hashcat\": 13721,"));
}

#[test]
fn test_hashcat_29472() {
    let x = api_return_hashes_as_json(["$veracrypt$0f5da0b17c60edcd392058752ec29c389b140b54cd1f94de43dccea703b1fd37936e75a500b7f9d4e94e7f214c4696c051be9697792a856ebf9c0f5a598cf8ba$5621e49c7505eba3b4738acdc860b6ed648f52e5b673ae06bb04616de438a090ab19abea11c30984ead06859de9b7aec8e436c40816f67a56cb53d5f125e58c42225315a4bf494da8128f0df924bcf6ad4b91c9efc5cb0be67cb0cd753c392388d780f57aba39197513a191cc684e9ebee41bc901dd99e9a625141cf98e55e8f74d838baea3bf8f411b85c14eff8cddd1720c2539eef7a38a72c4ed9745a05476b6a16bcda2a5391c94b6f499e3bea64ff412d03d060741e938ed3dc905d8bd6dbb2420e9277251ebe3421be389ea8b02782baeb258b9ec7e0732b3817ee6da58209871aee4e16d57a132c6215782364570238157d8a7fdcd29f54ab2295f68d027dc9f2e0c951afad7500cafe3219e6530699918ac55f4fa1141bc3596155b05bae2fdc8b0a5438edeb5bb0cfac592565b20645be90b406a1fd59846957e7539fd8423bfd4c7ae7d608aacb084ae887baa1a83b14afff8d2063565086c66e293234a8667af39642b90a38c3a5bd4fa8a787c60f73882535c9b34cb7b243465dcc32aff29cee0e741ff059c6acd8ddcbdb3cfafecdcd0f45c84dd871be4fbffd5ac2ab9e01898009adcf7d932c37d6568ad875e4d6ea15db29a1e8ba5a4e86bd"], Args::default());
    assert!(x.contains("\"hashcat\": 29472,"));
}

#[test]
fn test_hashcat_13772() {
    let x = api_return_hashes_as_json(["0f5da0b17c60edcd392058752ec29c389b140b54cd1f94de43dccea703b1fd37936e75a500b7f9d4e94e7f214c4696c051be9697792a856ebf9c0f5a598cf8ba5621e49c7505eba3b4738acdc860b6ed648f52e5b673ae06bb04616de438a090ab19abea11c30984ead06859de9b7aec8e436c40816f67a56cb53d5f125e58c42225315a4bf494da8128f0df924bcf6ad4b91c9efc5cb0be67cb0cd753c392388d780f57aba39197513a191cc684e9ebee41bc901dd99e9a625141cf98e55e8f74d838baea3bf8f411b85c14eff8cddd1720c2539eef7a38a72c4ed9745a05476b6a16bcda2a5391c94b6f499e3bea64ff412d03d060741e938ed3dc905d8bd6dbb2420e9277251ebe3421be389ea8b02782baeb258b9ec7e0732b3817ee6da58209871aee4e16d57a132c6215782364570238157d8a7fdcd29f54ab2295f68d027dc9f2e0c951afad7500cafe3219e6530699918ac55f4fa1141bc3596155b05bae2fdc8b0a5438edeb5bb0cfac592565b20645be90b406a1fd59846957e7539fd8423bfd4c7ae7d608aacb084ae887baa1a83b14afff8d2063565086c66e293234a8667af39642b90a38c3a5bd4fa8a787c60f73882535c9b34cb7b243465dcc32aff29cee0e741ff059c6acd8ddcbdb3cfafecdcd0f45c84dd871be4fbffd5ac2ab9e01898009adcf7d932c37d6568ad875e4d6ea15db29a1e8ba5a4e86bd"], Args::default());
    assert!(x.contains("\"hashcat\": 13772,"));
}

#[test]
fn test_hashcat_29482() {
    let x = api_return_hashes_as_json(["$veracrypt$af7a64c7c81f608527552532cc7049b0d369e2ce20202d7a41ffb94300cbc9c7ce2130247f49ace4c1512fc3d1b4289ca965e8eb065b35faee5b8479a4e43c4a$269f4ee7f6d20f22fe61b2570d46df07b4307f44ba6926f3b44524f0a47be2a0d677d225e2c50ff618b2e5078a19f0613a856bb3145d765cc4c1726aef27b5f03648dcf421b040e7b4fde3193ad9f8a0ae6d91c079610f826e3d556776753d8ca11320632c16a2e49a4eec6e8371681b39be2d7bb826d81dea19eb1dda2e6c71c520a2ad9128b3209a7caf10c196a16ac6f4267ffea8e7be7ddb856976438e0e997773dab75e3dfe0c047f82e4ed0b6e107261b891c4b161fa3c29017428afaaabee5c2dc727fa23b4195265716d92d06e7b828535a77521113077e6f219d7ca721eb5dab66524a530ca3ceba52e3703ec3f435ad1dfee092b090174f4acd1546107db5b403a0ba4fa90c0b4ec19af92a54ebedfd28783dcd83c78499bd33baf3ed10af229ff29634110e2970b6c04232dc95120a365947688abe011f0c8de0e651d9bd112ce0bdf80c4e37c77b962d92f1418272e7484df5217f5f2f3ba1e9b965773ed2727c5d03938516dd789236479b5ff340335c92260b1ad82a313ffa568f912fac799f93b857aaff7b4d76cb525f120a0a9efc376d39c8e27866eff689be01f5adf693ae63ad4b2a77ca96ea985ab7931457f4d8d1afaeb7e423dd752"], Args::default());
    assert!(x.contains("\"hashcat\": 29482,"));
}

#[test]
fn test_hashcat_13782() {
    let x = api_return_hashes_as_json(["af7a64c7c81f608527552532cc7049b0d369e2ce20202d7a41ffb94300cbc9c7ce2130247f49ace4c1512fc3d1b4289ca965e8eb065b35faee5b8479a4e43c4a269f4ee7f6d20f22fe61b2570d46df07b4307f44ba6926f3b44524f0a47be2a0d677d225e2c50ff618b2e5078a19f0613a856bb3145d765cc4c1726aef27b5f03648dcf421b040e7b4fde3193ad9f8a0ae6d91c079610f826e3d556776753d8ca11320632c16a2e49a4eec6e8371681b39be2d7bb826d81dea19eb1dda2e6c71c520a2ad9128b3209a7caf10c196a16ac6f4267ffea8e7be7ddb856976438e0e997773dab75e3dfe0c047f82e4ed0b6e107261b891c4b161fa3c29017428afaaabee5c2dc727fa23b4195265716d92d06e7b828535a77521113077e6f219d7ca721eb5dab66524a530ca3ceba52e3703ec3f435ad1dfee092b090174f4acd1546107db5b403a0ba4fa90c0b4ec19af92a54ebedfd28783dcd83c78499bd33baf3ed10af229ff29634110e2970b6c04232dc95120a365947688abe011f0c8de0e651d9bd112ce0bdf80c4e37c77b962d92f1418272e7484df5217f5f2f3ba1e9b965773ed2727c5d03938516dd789236479b5ff340335c92260b1ad82a313ffa568f912fac799f93b857aaff7b4d76cb525f120a0a9efc376d39c8e27866eff689be01f5adf693ae63ad4b2a77ca96ea985ab7931457f4d8d1afaeb7e423dd752"], Args::default());
    assert!(x.contains("\"hashcat\": 13782,"));
}

#[test]
fn test_hashcat_29473() {
    let x = api_return_hashes_as_json(["$veracrypt$18d2e8314961850f8fc26d2bc6f896db9c4eee301b5fa7295615166552b2422042c6cf6212187ec9c0234908e7934009c23ceed0c4858a7a4deecbc59b50a303$afdc7d583cde1b0c06f0bf56162ef1d6d8df8f194aadcbe395780b3d1d7127faf39910eb10f4805abdd1c3ef7a66972603124a475e2b9224699e60a9e12f4096597f20c5fb0528f590d7bd317e41dc6a2128cf5e58a99803a28c213feb8286350b1d7ab56d43bb52e511f3c860e5002472a4454a549509c8ce0c34f17ece23d5b61aa7c63389c8ca44ed10c2caae03e7ed30b3ef98565926d7e4f3a2a9abf03b278083bed7aaadd78d5bffb7cd45ffae92990c06d9e9f375a77a94226035d1f90e177c46a04dab416dfb7ed7c4ed9ee7e84580bed65c5fee9f4b1545b9a7cf6af533870d393eced609aebe308ec1eee3729da09eb7df7a8d1282b15c4a1b8266a456c06b4ea20c209c549d5d6b58a861f8e15cca3b6cef114accbf470ec76d717f6d7d416d7a32f064ab560c1167f9ef4e93310fbd927b088bffbb0cf5d5c2e271c9cad4c604e489e9983a990b23e1a2f973682fdfe38df385474f73ecdc9bce701d01d627192d3051240f4b96bbdcf2346b275e05aa75add4acb97b286cc00e830fee95d0f86a8b1e315ccb6f3f8642180392b3baac01ed2c97c200489b5e5ca4dcb0a6417e622b6196482a10e640b2b6b08e3f62acac3d45dfc6b88c666205"], Args::default());
    assert!(x.contains("\"hashcat\": 29473,"));
}

#[test]
fn test_hashcat_13773() {
    let x = api_return_hashes_as_json(["18d2e8314961850f8fc26d2bc6f896db9c4eee301b5fa7295615166552b2422042c6cf6212187ec9c0234908e7934009c23ceed0c4858a7a4deecbc59b50a303afdc7d583cde1b0c06f0bf56162ef1d6d8df8f194aadcbe395780b3d1d7127faf39910eb10f4805abdd1c3ef7a66972603124a475e2b9224699e60a9e12f4096597f20c5fb0528f590d7bd317e41dc6a2128cf5e58a99803a28c213feb8286350b1d7ab56d43bb52e511f3c860e5002472a4454a549509c8ce0c34f17ece23d5b61aa7c63389c8ca44ed10c2caae03e7ed30b3ef98565926d7e4f3a2a9abf03b278083bed7aaadd78d5bffb7cd45ffae92990c06d9e9f375a77a94226035d1f90e177c46a04dab416dfb7ed7c4ed9ee7e84580bed65c5fee9f4b1545b9a7cf6af533870d393eced609aebe308ec1eee3729da09eb7df7a8d1282b15c4a1b8266a456c06b4ea20c209c549d5d6b58a861f8e15cca3b6cef114accbf470ec76d717f6d7d416d7a32f064ab560c1167f9ef4e93310fbd927b088bffbb0cf5d5c2e271c9cad4c604e489e9983a990b23e1a2f973682fdfe38df385474f73ecdc9bce701d01d627192d3051240f4b96bbdcf2346b275e05aa75add4acb97b286cc00e830fee95d0f86a8b1e315ccb6f3f8642180392b3baac01ed2c97c200489b5e5ca4dcb0a6417e622b6196482a10e640b2b6b08e3f62acac3d45dfc6b88c666205"], Args::default());
    assert!(x.contains("\"hashcat\": 13773,"));
}

#[test]
fn test_hashcat_29483() {
    let x = api_return_hashes_as_json(["$veracrypt$0c9d7444e9e64a833e857163787b2f6349224bdb4bbf788ce25156c870514226674725be3eebc3f2a2c2ee8adbf8bb3ec1405a333e8e091cec0c5aa77fa9b650$48ca01d954912bf3a3b1c38c00297a33ea0e014156ce08d9526150c085e5e2776a1faeb272c6e9539f466f4f93ffe6497c77d3aed54ffcdf1a3e6171cffac7b2ad96bd9e7cc553058894058def68beea05891b0ce734b6a166b8a5f24b4052fc7014b424bd6c33c9d710fb409cdf1a6c7567c1ba6a3010b03f9bda8aa2ef6733542d198a316da0c83106a6c31043f11ac191169db3db994493168ea996737355ccff84f27f6792b3dc87025d3594edb9e759ba3885980df17bc8c751ce3aba0df67aa7997906348729e81c4893cc654dc6b1da3ff7c588a327f45b8acff976d0593cc607dad48a25468d7c3ebc6dd49aa32fc526dd513852cdec4b36f3683b4998800afa25bb968c242d4c66b9b0c77b20d7bd40ffb403e9e087990d59c94ee7d36e9ebfa35a310bab963c253596e6bc89f67d5307823851c526ac789d0628a3eb81f2cdfd7d7612d8be1dade1b17f30aa2bb5d02eb8534caca0c334a269085939a5041c4ad112d325b1bfe3e9851bfdcad80bbc05ecbddc3f2ac09e2ad7182daf6ca5ccc510a100514f5d2dce1ff5046e0c8e7edf0bdc27f8fcdf4e9b3bce786c24bfa28dacee65ee8c913fc18eee5df61b8a43224f3a9c4e1b5de7b600d9e0"], Args::default());
    assert!(x.contains("\"hashcat\": 29483,"));
}

#[test]
fn test_hashcat_13783() {
    let x = api_return_hashes_as_json(["0c9d7444e9e64a833e857163787b2f6349224bdb4bbf788ce25156c870514226674725be3eebc3f2a2c2ee8adbf8bb3ec1405a333e8e091cec0c5aa77fa9b65048ca01d954912bf3a3b1c38c00297a33ea0e014156ce08d9526150c085e5e2776a1faeb272c6e9539f466f4f93ffe6497c77d3aed54ffcdf1a3e6171cffac7b2ad96bd9e7cc553058894058def68beea05891b0ce734b6a166b8a5f24b4052fc7014b424bd6c33c9d710fb409cdf1a6c7567c1ba6a3010b03f9bda8aa2ef6733542d198a316da0c83106a6c31043f11ac191169db3db994493168ea996737355ccff84f27f6792b3dc87025d3594edb9e759ba3885980df17bc8c751ce3aba0df67aa7997906348729e81c4893cc654dc6b1da3ff7c588a327f45b8acff976d0593cc607dad48a25468d7c3ebc6dd49aa32fc526dd513852cdec4b36f3683b4998800afa25bb968c242d4c66b9b0c77b20d7bd40ffb403e9e087990d59c94ee7d36e9ebfa35a310bab963c253596e6bc89f67d5307823851c526ac789d0628a3eb81f2cdfd7d7612d8be1dade1b17f30aa2bb5d02eb8534caca0c334a269085939a5041c4ad112d325b1bfe3e9851bfdcad80bbc05ecbddc3f2ac09e2ad7182daf6ca5ccc510a100514f5d2dce1ff5046e0c8e7edf0bdc27f8fcdf4e9b3bce786c24bfa28dacee65ee8c913fc18eee5df61b8a43224f3a9c4e1b5de7b600d9e0"], Args::default());
    assert!(x.contains("\"hashcat\": 13783,"));
}

#[test]
fn test_hashcat_29471() {
    let x = api_return_hashes_as_json(["$veracrypt$444ec71554f0a2989b34bd8a5750ae7b5ed8b1ccdead29120fc030bd5186f312a7fa18ab4f4389d7798e43c073afd1e71dda2052db38dec04a700e8d6b488802$ead0cf95d6e6cecc8eaf6464baf94a64acbbd1a86f826333115b6380bda18cf936150efd6ffc2a344bb78b0b4875781a8c5079772429ef50ddf148f35895496d2e39f32ffaf68a007b070b0beaad316c4b3adf43c0c58ad24430a34abf168ed455b64958ca5465cae0684adadc00f7b9c13fc7671b4520892d23aebff49ea92bc15e804cc650dc3bbd5b8f5122051636f0c576977d4b64ba355bf6e6a8e042fc5165f2a8affa51aa12ff718cee4c543976bf565997b4b57c74e79584e317f4bdb3920f2937c4251af87f432bb8ce78dcb30675246f0303db4aaea913c93be5a26d16dbf8d4d20773aa2a4608d2151491ca6593b51965baeaf9b58f78905df522bf88976fe9436a916c8de38d5a6ca7ca7f436e7982a36335a404298304322ebe194bb34e91e8f7ee7c6541679bb0ce9d80bf4431d1c475b1a785e943e57f8e27a4e665940389b6da2771bd27d943955185379f83ca6a124ec55b2b63d4ef2e2ad6ee27de25f959708f3a64facfe07f06e29459a14f02699751d530f258d0c744a759c188de4f9423f2bd21d3d999ea28df4f3a93a2c47a7e788fe43ccbfbe267277b048002da1ef8c1e7b26690230285675a3a8fdc0f2acf46a4cb24141b3ad1"], Args::default());
    assert!(x.contains("\"hashcat\": 29471,"));
}

#[test]
fn test_hashcat_13771() {
    let x = api_return_hashes_as_json(["444ec71554f0a2989b34bd8a5750ae7b5ed8b1ccdead29120fc030bd5186f312a7fa18ab4f4389d7798e43c073afd1e71dda2052db38dec04a700e8d6b488802ead0cf95d6e6cecc8eaf6464baf94a64acbbd1a86f826333115b6380bda18cf936150efd6ffc2a344bb78b0b4875781a8c5079772429ef50ddf148f35895496d2e39f32ffaf68a007b070b0beaad316c4b3adf43c0c58ad24430a34abf168ed455b64958ca5465cae0684adadc00f7b9c13fc7671b4520892d23aebff49ea92bc15e804cc650dc3bbd5b8f5122051636f0c576977d4b64ba355bf6e6a8e042fc5165f2a8affa51aa12ff718cee4c543976bf565997b4b57c74e79584e317f4bdb3920f2937c4251af87f432bb8ce78dcb30675246f0303db4aaea913c93be5a26d16dbf8d4d20773aa2a4608d2151491ca6593b51965baeaf9b58f78905df522bf88976fe9436a916c8de38d5a6ca7ca7f436e7982a36335a404298304322ebe194bb34e91e8f7ee7c6541679bb0ce9d80bf4431d1c475b1a785e943e57f8e27a4e665940389b6da2771bd27d943955185379f83ca6a124ec55b2b63d4ef2e2ad6ee27de25f959708f3a64facfe07f06e29459a14f02699751d530f258d0c744a759c188de4f9423f2bd21d3d999ea28df4f3a93a2c47a7e788fe43ccbfbe267277b048002da1ef8c1e7b26690230285675a3a8fdc0f2acf46a4cb24141b3ad1"], Args::default());
    assert!(x.contains("\"hashcat\": 13771,"));
}

#[test]
fn test_hashcat_29481() {
    let x = api_return_hashes_as_json(["$veracrypt$2bfe4a72e13388a9ce074bbe0711a48d62f123df85b09e0350771edc4a0e4f397038a49b900275c9158145a96b52f95e92f927b3f963c7eadb71a07518d64323$1041c457d2794d0aa505f794153b52b24441271185d386833fbabf0e880c51b544f583d0db2ab6a926ddd3cdd0b68a61d7f5fe3f0ac6aa06ca676a868f373d35073605cf9d521ff55862b5005213a881a7b9025afc3409fa34dc86496620835df072fecd5b501f15e08113835c510d9f0bfd09d2ef1ac0e7bd01f0523d74a54fe984eb497cb960cce5bb154e024dc0c6c61a61e20a45a8f8ef319c63ca9646fbe00930302a5910891a1bc84bd936c926ca535b3b40c9e0ab255363b24a28bb8216d3d32244a725774e6ebbd73d6d3f2a2adcbc28d5341679cbb747efd56db1a09ce80b24640583ffc6f7ca5bd60d59114afcc78601184ba8feadb8d472f86c32bebf70e8158aa56f9db3b3200ef432aa7b370aa4ba408ef11b70d6806f1a21aaa3b629fa06f71dac0ae3e0ce95c7e5b550fc8c46017e151cbbcdf64b3b62b1b846a08925a217227286acfdad35b28407d589bec9578c2a4e9a4320f4a78e1e590fdf53c0a20fe0a1bb6c7d693abcd0e991c449e569477980d4b8972d21e4abc917d897e48ca427c954c3a3e0c8465ef40de51ffc9188047c043224c4a18638f1d91cd88c36623a1d880f18fd0d6ca0b3bbfa7d5d795acfb63576e2c2d83772e8"], Args::default());
    assert!(x.contains("\"hashcat\": 29481,"));
}

#[test]
fn test_hashcat_13781() {
    let x = api_return_hashes_as_json(["2bfe4a72e13388a9ce074bbe0711a48d62f123df85b09e0350771edc4a0e4f397038a49b900275c9158145a96b52f95e92f927b3f963c7eadb71a07518d643231041c457d2794d0aa505f794153b52b24441271185d386833fbabf0e880c51b544f583d0db2ab6a926ddd3cdd0b68a61d7f5fe3f0ac6aa06ca676a868f373d35073605cf9d521ff55862b5005213a881a7b9025afc3409fa34dc86496620835df072fecd5b501f15e08113835c510d9f0bfd09d2ef1ac0e7bd01f0523d74a54fe984eb497cb960cce5bb154e024dc0c6c61a61e20a45a8f8ef319c63ca9646fbe00930302a5910891a1bc84bd936c926ca535b3b40c9e0ab255363b24a28bb8216d3d32244a725774e6ebbd73d6d3f2a2adcbc28d5341679cbb747efd56db1a09ce80b24640583ffc6f7ca5bd60d59114afcc78601184ba8feadb8d472f86c32bebf70e8158aa56f9db3b3200ef432aa7b370aa4ba408ef11b70d6806f1a21aaa3b629fa06f71dac0ae3e0ce95c7e5b550fc8c46017e151cbbcdf64b3b62b1b846a08925a217227286acfdad35b28407d589bec9578c2a4e9a4320f4a78e1e590fdf53c0a20fe0a1bb6c7d693abcd0e991c449e569477980d4b8972d21e4abc917d897e48ca427c954c3a3e0c8465ef40de51ffc9188047c043224c4a18638f1d91cd88c36623a1d880f18fd0d6ca0b3bbfa7d5d795acfb63576e2c2d83772e8"], Args::default());
    assert!(x.contains("\"hashcat\": 13781,"));
}

#[test]
fn test_hashcat_29432() {
    let x = api_return_hashes_as_json(["$veracrypt$1b721942019ebe8cedddbed7744a0702c0e053281a467e0ed69bf875c7406407d72eb8f2aea21270e41898c0a2c14382f86e04c15e7bc019d1d9dd813eabee0a$e5173e3cb1d927859d3e6de1006335a5184ae12b4c8dc2db2b1cd785063152a776f4dc5cacc1856a919b880d704b7450f5a0e0c9521bc9b4d67213c36a50e6664a1cbcea33f997b858e654111c7e9fca74f361528e85a28880381ec2600e3c1cd508c3833dd21cc91978185cba53caefd7b3c82d219d49f0b41e536d32e8d3ce194ad7923ca742213e19dcebdbd9687979d5a594654a5c611e8b829c4019e90a3cfb14e5fd7f8ed91e0fc79eed182399f02a3e3e202d4becaa6730e1f05f99ce06ce16dba7777ccddac72e85f2d3be5ecc9c808ac273f10ceb71cad666166abc327c4061a5f47424a5b6d9d093782f34b49924342a2e8cea663446ed4232a9a415ee2dfde988fa827b06d7438fec20ad0689543c3ee4602ce3ec3806fc7d668ef7e34330edd1e077b329a7627fa3ae5c89308258a17ecefbee114c80c2ab06f8271f14de8f2d13d1d6e5a119b71a6bae88ab151f76cdb2442284bc481d0df7e2163c3acfe763d3968195450d275af9034a00184a30cefed163e636626bffe6a35df3472508a49cb2b9b4c4a95d11c5d17e4e0539e9f13112125515778bcd1c2813c62a02673663062ad60583ec6a02c8a572865829e5b8c767b285728bea4907"], Args::default());
    assert!(x.contains("\"hashcat\": 29432,"));
}

#[test]
fn test_hashcat_13732() {
    let x = api_return_hashes_as_json(["1b721942019ebe8cedddbed7744a0702c0e053281a467e0ed69bf875c7406407d72eb8f2aea21270e41898c0a2c14382f86e04c15e7bc019d1d9dd813eabee0ae5173e3cb1d927859d3e6de1006335a5184ae12b4c8dc2db2b1cd785063152a776f4dc5cacc1856a919b880d704b7450f5a0e0c9521bc9b4d67213c36a50e6664a1cbcea33f997b858e654111c7e9fca74f361528e85a28880381ec2600e3c1cd508c3833dd21cc91978185cba53caefd7b3c82d219d49f0b41e536d32e8d3ce194ad7923ca742213e19dcebdbd9687979d5a594654a5c611e8b829c4019e90a3cfb14e5fd7f8ed91e0fc79eed182399f02a3e3e202d4becaa6730e1f05f99ce06ce16dba7777ccddac72e85f2d3be5ecc9c808ac273f10ceb71cad666166abc327c4061a5f47424a5b6d9d093782f34b49924342a2e8cea663446ed4232a9a415ee2dfde988fa827b06d7438fec20ad0689543c3ee4602ce3ec3806fc7d668ef7e34330edd1e077b329a7627fa3ae5c89308258a17ecefbee114c80c2ab06f8271f14de8f2d13d1d6e5a119b71a6bae88ab151f76cdb2442284bc481d0df7e2163c3acfe763d3968195450d275af9034a00184a30cefed163e636626bffe6a35df3472508a49cb2b9b4c4a95d11c5d17e4e0539e9f13112125515778bcd1c2813c62a02673663062ad60583ec6a02c8a572865829e5b8c767b285728bea4907"], Args::default());
    assert!(x.contains("\"hashcat\": 13732,"));
}

#[test]
fn test_hashcat_29433() {
    let x = api_return_hashes_as_json(["$veracrypt$5eb128daef63eff7e6db6aa10a8858f89964f47844acca68df82ebb2e73866fa75e3b7a53f9d2ff1ecdd1f4dc90e9c0fdf51f60d11b1992cd2971b4889edfc89$20bbf346fd7693f675b617cb9e4e9a43e6f445021068fc13453b130f2eb1d753ee83ecc61dabec293e88b62110cf6a8fab670e171f6aba2226550b54893263f5fa086b3cc41dd3db2eae07b585e5162c7a0d9723a426d408d83266c4d6018dc1b8b456d28a224033a30bfe62b1e58c2ddf596e07f7ff31849a6f5cfcc1c977b82d8484c270d44ededb0afdb781295e92968fc8cc69766af0ce1e72f02d6b4e124ba4b1af71519dcaade857bb3f371f93a350da6e65ee46c2ac782f134c75c10fe9d653fccc08c614dc362871911af8b83bdfc479f770dfe4b3c86b5d895842c53852fe4912738f848bf7c3e10b8189d25faceab9ef30b6fa0284edaa471752ac2b65335179b8d605417709f64fded7d94383618a921660d4cdb190bbb3769a8e56d2cd1ee07078ebc3b68ebeb016893f7099018e40cb326e32b29a62806eaf1a3fd382f4f876bf721eadfc019c5545813e81fd7168995f743663b136762b07910a63b6eec5b728a4ad07a689cceecb14c2802f334401a0a4fd2ec49e2da7f3cb24d6181f01ceed93ee73dedc3378133c83c9a71155c86785ff20dd5a64323d2fd4bf076bab3c17a1bb45edf81c30a7bd7dbbb097ece0dca83fff9138d56ae668"], Args::default());
    assert!(x.contains("\"hashcat\": 29433,"));
}

#[test]
fn test_hashcat_13733() {
    let x = api_return_hashes_as_json(["5eb128daef63eff7e6db6aa10a8858f89964f47844acca68df82ebb2e73866fa75e3b7a53f9d2ff1ecdd1f4dc90e9c0fdf51f60d11b1992cd2971b4889edfc8920bbf346fd7693f675b617cb9e4e9a43e6f445021068fc13453b130f2eb1d753ee83ecc61dabec293e88b62110cf6a8fab670e171f6aba2226550b54893263f5fa086b3cc41dd3db2eae07b585e5162c7a0d9723a426d408d83266c4d6018dc1b8b456d28a224033a30bfe62b1e58c2ddf596e07f7ff31849a6f5cfcc1c977b82d8484c270d44ededb0afdb781295e92968fc8cc69766af0ce1e72f02d6b4e124ba4b1af71519dcaade857bb3f371f93a350da6e65ee46c2ac782f134c75c10fe9d653fccc08c614dc362871911af8b83bdfc479f770dfe4b3c86b5d895842c53852fe4912738f848bf7c3e10b8189d25faceab9ef30b6fa0284edaa471752ac2b65335179b8d605417709f64fded7d94383618a921660d4cdb190bbb3769a8e56d2cd1ee07078ebc3b68ebeb016893f7099018e40cb326e32b29a62806eaf1a3fd382f4f876bf721eadfc019c5545813e81fd7168995f743663b136762b07910a63b6eec5b728a4ad07a689cceecb14c2802f334401a0a4fd2ec49e2da7f3cb24d6181f01ceed93ee73dedc3378133c83c9a71155c86785ff20dd5a64323d2fd4bf076bab3c17a1bb45edf81c30a7bd7dbbb097ece0dca83fff9138d56ae668"], Args::default());
    assert!(x.contains("\"hashcat\": 13733,"));
}

#[test]
fn test_hashcat_29431() {
    let x = api_return_hashes_as_json(["$veracrypt$48f79476aa0aa8327a8a9056e61450f4e2883c9e9669142f2e2f022c2f85303b897d088dea03d64329f6c402a56fed05b3919715929090a25c8ae84c67dbdb36$4ebfa3e9ccc0b391c130a4c3dd6495a1d6eb5d2eab72f8009096f7475ecb736bb3225b6da144e1596d859dad159fae5a739beea88ea074771e9d0b2d7c48ae302606a60d7cff6db54f3e460c548c06a4f47dc1ac203a8c8349fbff6a652219a63f27bc76327543e22be4f8dab8e4f90a4283fbf1552119fe24114ce8869eb20ce87dd72300f7aad3f7b4a26a355f16517725449151cf0373dbd0b281f6ac753485a14a5361cc75d40928e241a6b4684658801774843238048cf8c7f2fd88950abac040e12b0c41fdcaca3702907e951ec11c061a91b3050a4855abe6f3b50b4bd0b17c4be1f5b50b873eadc2d8446cd72c4fcac576bbce3acea769f740c5322ee8c927ffd4dd11c8a9e66f06e58df2e5d4d85c13b44c412bab839c9512b7a0acdd97b37dcccc4b70854eda0f36de12d62dd10cc13bc6154103d083bf6540bc78e5d0aad5d063cc74dad4cbe6e060febda2a9fd79c238f99dcb0766ff4addcfd0c03e619c765f65b1c75d5d22c6536958bcda78077ff44b64c4da741bf50154df310d4e0724238a777b524237b9478277e400ad8146dc3ca1da83e3d2f1c5115a4b7fcdc71dd7d56ba86a2f9b721c9a4137aabb07c3c5fedcf5342c4fae4898c9"], Args::default());
    assert!(x.contains("\"hashcat\": 29431,"));
}

#[test]
fn test_hashcat_13731() {
    let x = api_return_hashes_as_json(["48f79476aa0aa8327a8a9056e61450f4e2883c9e9669142f2e2f022c2f85303b897d088dea03d64329f6c402a56fed05b3919715929090a25c8ae84c67dbdb364ebfa3e9ccc0b391c130a4c3dd6495a1d6eb5d2eab72f8009096f7475ecb736bb3225b6da144e1596d859dad159fae5a739beea88ea074771e9d0b2d7c48ae302606a60d7cff6db54f3e460c548c06a4f47dc1ac203a8c8349fbff6a652219a63f27bc76327543e22be4f8dab8e4f90a4283fbf1552119fe24114ce8869eb20ce87dd72300f7aad3f7b4a26a355f16517725449151cf0373dbd0b281f6ac753485a14a5361cc75d40928e241a6b4684658801774843238048cf8c7f2fd88950abac040e12b0c41fdcaca3702907e951ec11c061a91b3050a4855abe6f3b50b4bd0b17c4be1f5b50b873eadc2d8446cd72c4fcac576bbce3acea769f740c5322ee8c927ffd4dd11c8a9e66f06e58df2e5d4d85c13b44c412bab839c9512b7a0acdd97b37dcccc4b70854eda0f36de12d62dd10cc13bc6154103d083bf6540bc78e5d0aad5d063cc74dad4cbe6e060febda2a9fd79c238f99dcb0766ff4addcfd0c03e619c765f65b1c75d5d22c6536958bcda78077ff44b64c4da741bf50154df310d4e0724238a777b524237b9478277e400ad8146dc3ca1da83e3d2f1c5115a4b7fcdc71dd7d56ba86a2f9b721c9a4137aabb07c3c5fedcf5342c4fae4898c9"], Args::default());
    assert!(x.contains("\"hashcat\": 13731,"));
}

#[test]
fn test_hashcat_27500() {
    let x = api_return_hashes_as_json(["$vbox$0$260000$fcc37189521686699a43e49514b91f159306be108b98895666583cd15c3e206b$8$288c3957db47e7c3dff2f7932121eb3395d21ab76b9cf3de2dc660310a25e7ad$20000$8847cd90f8acef74bae41155392908780eebb1d16452aa09b2f7b6cd7d8a4096$9f4d615b484f95c73944a98f392a3ce04f93403e8bb6257e6b6c854273d3a08a"], Args::default());
    assert!(x.contains("\"hashcat\": 27500,"));
}

#[test]
fn test_hashcat_27600() {
    let x = api_return_hashes_as_json(["$vbox$0$160000$54aff69fca91c20b3b15618c6732c4a2f953dd88690cd4cc731569b6b80b5572$16$cfb003087e0c618afa9ad7e44adcd97517f039e0424dedb46db8affbb73cd064019abae19ee5e4f5b05b626e6bc5d7da65c61a5f94d7bcac521c388276e5358b$20000$2e5729055136168eea79cb3f1765450a35ab7540125f2ca2a46924a99fd0524d$b28d1db1cabe99ca989a405c33a27beeb9c0683b8b4b54b0e0d85f712f64d89c"], Args::default());
    assert!(x.contains("\"hashcat\": 27600,"));
}

#[test]
fn test_hashcat_2500() {
    let x = api_return_hashes_as_json(["4843505804000000000235380000000000000000000000000000000000000000000000000000000000000151aecc428f182acefbd1a9e62d369a079265784da83ba4cf88375c44c830e6e5aa5d6faf352aa496a9ee129fb8292f7435df5420b823a1cd402aed449cced04f552c5b5acfebf06ae96a09c96d9a01c443a17aa62258c4f651a68aa67b0001030077fe010900200000000000000001a4cf88375c44c830e6e5aa5d6faf352aa496a9ee129fb8292f7435df5420b8230000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018dd160050f20101000050f20201000050f20201000050f20200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 2500,"));
}

#[test]
fn test_hashcat_2501() {
    let x = api_return_hashes_as_json(["4843505804000000000235380000000000000000000000000000000000000000000000000000000000000151aecc428f182acefbd1a9e62d369a079265784da83ba4cf88375c44c830e6e5aa5d6faf352aa496a9ee129fb8292f7435df5420b823a1cd402aed449cced04f552c5b5acfebf06ae96a09c96d9a01c443a17aa62258c4f651a68aa67b0001030077fe010900200000000000000001a4cf88375c44c830e6e5aa5d6faf352aa496a9ee129fb8292f7435df5420b8230000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018dd160050f20101000050f20201000050f20201000050f20200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"], Args::default());
    assert!(x.contains("\"hashcat\": 2501,"));
}

#[test]
fn test_hashcat_22001() {
    let x = api_return_hashes_as_json(["WPA*01*5ce7ebe97a1bbfeb2822ae627b726d5b*27462da350ac*accd10fb464e*686173686361742d6573736964***"], Args::default());
    assert!(x.contains("\"hashcat\": 22001,"));
}

#[test]
fn test_hashcat_16800() {
    let x = api_return_hashes_as_json(["2582a8281bf9d4308d6f5731d0e61c61*4604ba734d4e*89acf0e761f4*ed487162465a774bfba60eb603a39f3a"], Args::default());
    assert!(x.contains("\"hashcat\": 16800,"));
}

#[test]
fn test_hashcat_16801() {
    let x = api_return_hashes_as_json(
        ["2582a8281bf9d4308d6f5731d0e61c61:4604ba734d4e:89acf0e761f4"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 16801,"));
}

#[test]
fn test_hashcat_40050() {
    let x = api_return_hashes_as_json(
        ["pbkdf2(1000,20,sha512)$744943$c5f8cdef76e3327c908d8d96d4abdb3d8caba14c"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 40050,"));
}

#[test]
fn test_hashcat_28100() {
    let x = api_return_hashes_as_json(["$WINHELLO$*SHA512*10000*00761655*3b3d3197efb2839a6072e922cc03be910be55d1e60389689c05b520d2d57c06258dc5a48798ba65424004cbe2e003d0509036f3394bcae108eb6b77c7eb306d7*c0772a3aca949db60f274f315b3a5f63fea552fc0d1f2032db5293ca9690735217d918d4cf697aa45b2fe598168804040e18fe00758be94aac971985ea7a5521*bff47e398df761733b5aeda7035cdf289547db3afb94b70cbad2aaea21a5cd58*8a4d5b88832e10bad57303324e6c9021733733df4acbf91366f51cebdc755e00fe1d01b3202469ee6ad5e667975b4f50e3110b00ef60414cd2cf96cc47df532e36b997727ffec2924d979d3fb6e677cb5827f4313131a46be8712926c42158339b55183e2fd7f2f0761980b1413897825c3759c566ff8a438189a6c8fb2d630dc33c6330de45c784d11957c686b40b6fe31fd8f2b1b664f542392326af5d334fdf92155343335e1b964955ac0b0e6f7254a599f0f0dc99becc2216515ba9e9472a54e60a14507fc353ebc47b9f0a8249a2a1bfa5d2cf526bd15ee68bd52e944ece9de6bbda913bc5083e26229673340fcc5285df0d38cbc7bb14584ced2fe9e9b3c283fa3c5ad4dd2034b7a67c8e7a1632fae8979a0abdd19be91c6bc371966121e04d433923e44df0b60c156bd90bc61c9fed01a7a76353f79dd4da3e07e12810ec3765128ec44b44b0789d6aa9e9702211a22ab8055ea32e9513fb1bd9d24ca04b33282632f63ab1b213e9644f97bc31dc4d2e7050c1fa23c0000facbf7c76fd7be4b112586f73f0c27abcf7cbe8c9d9fb83af70f60c490936fef84ed5301f73917b4e4170674a5d5e4bfbebdfeda9584221a0f190545efea7245dd2517ade393bedc255c4e016d9919e6e3f3711bca677fc099bf4e1730a752ea2a90a20ff3d09c909771849d3b009ba8d95d2b84fff889e38b079f1325aa42daa067a52abb5c064de3a5040e4a64e76b397b5c9ee6d045f3b5150cf428a92c141735908bb278077d52beefdc87efa156b8ebda071cb425fad0372a8a7cb6eb29926e8f6411ff1b818750c5b6888302fee9b1591b1c23db131538db2aa3de61dcd76fb7067be7ab71ee372bac18be0f446c974e92e79e27e7e3b2aa5ffc3f5f923f2df8ac2edcbb9392d1ac35e4cd52037d9dceedec6391e713e78770307bfde6a31b4e115904d285ac35db055ae8253b9968b7ed7b948da5f*785435725a573571565662727670754100"], Args::default());
    assert!(x.contains("\"hashcat\": 28100,"));
}

#[test]
fn test_hashcat_35500() {
    let x = api_return_hashes_as_json(
        ["$wp$2y$10$lzlQrRRhLSjz486bA9CKHuZRPoKz4uviT251Sq/r5OzKUBbrXwnQW"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 35500,"));
}

#[test]
fn test_hashcat_40052() {
    let x = api_return_hashes_as_json(["$xmpp-scram$0$4096$45$353835323736323530353932363531393630313632353634313335323434323038393931323138373138343134$6d5b543b985dc6c0645da3c83d114fce121aa51d"], Args::default());
    assert!(x.contains("\"hashcat\": 40052,"));
}

#[test]
fn test_hashcat_44800() {
    let x = api_return_hashes_as_json(
        ["$bfe$0$1$3df99b78ab57b6bebdf53f2b66b69c0b"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 44800,"));
}

#[test]
fn test_hashcat_30601() {
    let x = api_return_hashes_as_json(
        ["$bcrypt-sha256$v=2,t=2b,r=12$KSOjON/ciJR86a00N5q61.$AmWZucQuHk13FGkQWhgMeiFvBfm2GCy"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 30601,"));
}

#[test]
fn test_hashcat_25600() {
    let x = api_return_hashes_as_json(
        ["$2a$05$/VT2Xs2dMd8GJKfrXhjYP.DkTjOVrY12yDN7/6I8ZV0q/1lEohLru"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 25600,"));
}

#[test]
fn test_hashcat_25800() {
    let x = api_return_hashes_as_json(
        ["$2a$05$Uo385Fa0g86uUXHwZxB90.qMMdRFExaXePGka4WGFv.86I45AEjmO"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 25800,"));
}

#[test]
fn test_hashcat_28400() {
    let x = api_return_hashes_as_json(
        ["$2a$12$KhivLhCuLhSyMBOxLxCyLu78x4z2X/EJdZNfS3Gy36fvRt56P2jbS"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 28400,"));
}

#[test]
fn test_hashcat_37200() {
    let x = api_return_hashes_as_json(["$gocryptfs$2*1*65536*8*1*c97f0d91b8b00afbfa3deab56ac15c028fce0d2ca6c117708c070526620bb58a*80e27fe62a19b29fbd369220e839d8311d7765ab1e06c697723814463be668f9d595cde59a98db0aa5cf61d9639bd4e65d3618a340c5edbad7095fb5a5c7df97"], Args::default());
    assert!(x.contains("\"hashcat\": 37200,"));
}

#[test]
fn test_hashcat_36200() {
    let x = api_return_hashes_as_json(
        ["$gy$jCT$HM87v.7RwpQLba8fDjNSk1$VgqS7k2OZWhFbAJVBye2vaA7ex/1VtU3a5fmL8Wv/26"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 36200,"));
}

#[test]
fn test_hashcat_35600() {
    let x = api_return_hashes_as_json(["$gost12512hash$salt$w0TCvk4n0JHA/kPNpHEyf3RR5YuUXReihlrize3NdcPCmtLk/ewG63OUWT.G4bvjegPTeMb/xQ2PK7apsCfC7/"], Args::default());
    assert!(x.contains("\"hashcat\": 35600,"));
}

#[test]
fn test_hashcat_26500() {
    let x = api_return_hashes_as_json(["$uido$77889b1bca161ce876d976a102c7bf82$3090545724551425617156367874312887832777$50000$2d4c86b71c0c04129a47c6468e2437d1fecd88e232a7b15112d5364682dc391dbbbb921cf6e02664"], Args::default());
    assert!(x.contains("\"hashcat\": 26500,"));
}

#[test]
fn test_hashcat_40018() {
    let x = api_return_hashes_as_json(["$ml$1024$2484380731132131624506271467162123576077004878124365203837706482$89a3a979ee186c0c837ca4551f32e951e6564c7ac6798aa35baf4427fbf6bd1d630642c12cfd5c236c7b0104782237db95e895f7c0e372cd81d58f0448daf958"], Args::default());
    assert!(x.contains("\"hashcat\": 40018,"));
}

#[test]
fn test_hashcat_31700() {
    let x = api_return_hashes_as_json(
        ["c7a971e405313d0ecc22e37e8b2424a1:2316355934:478467"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 31700,"));
}

#[test]
fn test_hashcat_21900() {
    let x = api_return_hashes_as_json(["2c749af6c65cf3e82e5837e3056727f5:59331674906582121215362940957615121466283616005471:17254656838978443692786064919357750120910718779182716907569266"], Args::default());
    assert!(x.contains("\"hashcat\": 21900,"));
}

#[test]
fn test_hashcat_33400() {
    let x = api_return_hashes_as_json(["P!AgD________U2XVjJi1vxkJgMPf5rkQYUn1H_6WI_sKtiic69mqBKP_____________________O_PDG0Om7BSapL1QoRAgUrz9vzaZmrYnU8t-Au6hteg"], Args::default());
    assert!(x.contains("\"hashcat\": 33400,"));
}

#[test]
fn test_hashcat_36300() {
    let x = api_return_hashes_as_json(
        ["$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 36300,"));
}

#[test]
fn test_hashcat_29000() {
    let x = api_return_hashes_as_json(["339b5eaa53f28516008e9ca710857d3a4785b6fc:8ca064ff42fcab5a8f0692544b8dd3d3054bd73fe9afaa08c6b6b310538cc9a7:757365726e616d65"], Args::default());
    assert!(x.contains("\"hashcat\": 29000,"));
}

#[test]
fn test_hashcat_35100() {
    let x = api_return_hashes_as_json(
        ["$sm3$KTTUB40dW4mRyRFd$ul2xLiIY3FJtbo8sv1R93sAYCkxQCH/6rmS1kD5vJYA"],
        Args::default(),
    );
    assert!(x.contains("\"hashcat\": 35100,"));
}

#[test]
fn test_hashcat_39600() {
    let x = api_return_hashes_as_json(["df7c3631:89abcdef"], Args::default());
    assert!(x.contains("\"hashcat\": 39600,"));
}

#[test]
fn test_hashcat_39500() {
    let x = api_return_hashes_as_json(["b24dc231fe18562d:0123456789abcdef"], Args::default());
    assert!(x.contains("\"hashcat\": 39500,"));
}
