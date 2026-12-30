//! Files written by released versions: they must open in every later one, and a save must keep their
//! format, because the other computer may still run the older program. The files hold the document
//! `DOC`; the password is `PASS`, and the key "cred-a" answers with the secret `SECRET`.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use vault::{Opened, RecoveryCode, Vault};

const PASS: &str = "main-pass";
const TEXT: &str = "from an earlier version";
const CREDENTIAL: &[u8] = b"cred-a";
const SECRET: [u8; 32] = [7; 32];
const CODE: &str = "60RK-4CSM-6MV3-EE1S-C5H6-6S35-CSE2";

/// Version 0.1.0, format 1.
const PASSWORD_ONLY: &str = "\
    4d524d56010800000001000000010000000b300d247b80fd54e75c8f51d99c75bf90c219d6085198a64beee3dc\
    ec1b00fe866eb2d16f2123698a5784e9214044edb18521a7507fd04edc57ca320ea6e8a62426023eda5c4d402f\
    57cea5fc42b789e0575ad238339477e320";

/// Version 0.1.1, format 2 without flags: a document that requires one-time codes.
const WITH_CODES: &str = "\
    4d524d560208000000010000000100000096590dc9f7ffe4579f9cf7abb3ec2f8e347c8312c46a40bf3d48da11\
    6d56e4143e4158fae462c643000000f1ef3372b954adde3985d8b5e04bdbe4d02d30bb6dd56f94bf93a8819467\
    8e812e253b2579257580fbe0206554dee2836f61";

/// Version 0.1.1, format 2 with a security key.
const WITH_KEY: &str = "\
    4d524d5602080000000100000001000000bab42ab07a9079694f57ba159a7ccf42083f38b2adfa5eaffbe7359a\
    e1dcffcf393f52224c7112b0017600dd637ff7192163055523c24c9b19a07256f59776e6357663ae18c576b33d\
    1e2b010600637265642d61a40d6e08cd7bb455c8eb05c872c61fa8cd0263be028f4d4be5c016361ddcb1781727\
    d0123adf792f39df3e5b682679b316f10a549b81c7e39a02107362f75bcc2fb48d8d1f956f3904426c7565d697\
    ef64cb5d57533769ccd87e6a6aa458145e7548a46cc376193203f14d8e4f36323d9fe55f7a28de1bb1a78b5a42\
    27fb83";

/// Version 0.2.2-rc16, format 2 with a security key and a recovery code.
const WITH_RECOVERY: &str = "\
    4d524d5602080000000100000001000000ea8e0316535d4b70ce6cb8eb0b5ecdf419de088b6c5b4e882caab437\
    c35999f2d9ded7ba85abdd5f03be00594a16dd8e865685584384fdbb2df4b2bc8243a5dbb78f1e24b2c8c5ecf1\
    0f82010600637265642d61dc29f3b17f06c3881a94572d76c27d88c659322beddf3b518660262fdb8b8a74d3ec\
    81e191cb708d8cf1fd5241d52695463c40c36990834db332dcc04851f8084a7c788e89af17f004426c75658c6c\
    d876e3f935ebdd19062aeeb379e0a42bde535107e908afe671affda99ba623d73e347ae201b6c26ae911c8b1e3\
    734202c55905e0a0c43db5dce06b561f72ef4593c2bd0f49c9078a94c83174c0a6c360463a44ef0604b4d3579a\
    49b83924482f75ba30475e9890b444a70ead12a1ccbef5abccb9d8a526cd";

/// Where the nonce is in the header: the only part of it that a save changes.
const NONCE: std::ops::Range<usize> = 33..57;
/// End of the fixed header of format 1; format 2 has the flags and the extension length next.
const FIXED: usize = 57;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The header without the nonce.
fn header(file: &[u8]) -> Vec<u8> {
    let len = match file[4] {
        1 => FIXED,
        _ => FIXED + 3 + usize::from(u16::from_le_bytes([file[FIXED + 1], file[FIXED + 2]])),
    };
    [&file[..NONCE.start], &file[NONCE.end..len]].concat()
}

/// Writes the released file `hex` to the disk, opens it with `open`, saves another document and
/// opens it again. Returns the path.
fn round_trip(name: &str, hex: &str, open: impl Fn(&PathBuf) -> (Vault, Value)) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keja-released-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hosts.mrm");
    let released = unhex(hex);
    fs::write(&path, &released).unwrap();
    let (vault, doc) = open(&path);
    assert_eq!(doc, json!({ "text": TEXT }), "{name}");
    vault.save(&json!({ "text": "saved again" })).unwrap();
    assert!(
        header(&fs::read(&path).unwrap()) == header(&released),
        "{name}: a save changed the header"
    );
    assert_eq!(open(&path).1, json!({ "text": "saved again" }), "{name}");
    path
}

fn with_password(path: &PathBuf) -> (Vault, Value) {
    match Vault::open_step(path, PASS).unwrap() {
        Opened::Ready(vault, doc) => (vault, doc),
        Opened::NeedsKey(_) => panic!("the password should be enough"),
    }
}

fn challenge(path: &PathBuf) -> vault::KeyChallenge {
    match Vault::open_step::<Value>(path, PASS).unwrap() {
        Opened::Ready(..) => panic!("the file should need a key"),
        Opened::NeedsKey(challenge) => challenge,
    }
}

fn with_key(path: &PathBuf) -> (Vault, Value) {
    challenge(path).finish(CREDENTIAL, &SECRET).unwrap()
}

fn with_recovery(path: &PathBuf) -> (Vault, Value) {
    let code = RecoveryCode::parse(CODE).unwrap();
    challenge(path).finish_recovery(&code).unwrap()
}

#[test]
fn files_of_released_versions_open_and_keep_their_format() {
    round_trip("password", PASSWORD_ONLY, with_password);
    round_trip("codes", WITH_CODES, with_password);
    let path = round_trip("key", WITH_KEY, with_key);
    assert!(!challenge(&path).has_recovery());
    let path = round_trip("recovery-key", WITH_RECOVERY, with_key);
    // The code still opens what was saved after opening with the key.
    assert_eq!(with_recovery(&path).1, json!({ "text": "saved again" }));
    let path = round_trip("recovery-code", WITH_RECOVERY, with_recovery);
    assert_eq!(with_key(&path).1, json!({ "text": "saved again" }));
    for name in ["password", "codes", "key", "recovery-key", "recovery-code"] {
        let dir = format!("keja-released-{name}-{}", std::process::id());
        fs::remove_dir_all(std::env::temp_dir().join(dir)).unwrap();
    }
}
