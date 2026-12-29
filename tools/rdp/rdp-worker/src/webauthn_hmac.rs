//! The hmac-secret extension of redirected operations with a security key (WebAuthn PRF): the salts
//! and the secrets of a sign-in, and the request to turn the extension on in a registration. The
//! `ironrdp-rdpewa` crates drop all of it, so a program on the remote desktop that needs the secret
//! (a hosts file of Keja opened with a security key, a password manager) would get a signature
//! without it, and a new credential could never give one.
//!
//! A registration asks for the extension with a bit of `flags` (2.2.1) or among the CTAP extensions,
//! and the answer of the key confirms it in the signed authenticator data, which go back unchanged.
//!
//! [MS-RDPEWA] keeps the salts and the secrets outside the CTAP messages and does not describe their inner layout, only
//! shows it in the examples (4.4.2.1 and 4.4.2.2). `hmacSecretSaltValues` of the request is a map
//! `{1: global salts, 2: [{1: credential, 2: salts}]}` and `credWithHmacSecretArray` of the answer
//! is `[{1: credential, 2: secrets}]`, both as CBOR in a byte string; salts and secrets are
//! `{"first": 32 bytes, "second": 32 bytes}`. The remote Windows sends the salts after the WebAuthn
//! PRF transformation, so they must go to the key unchanged.
//!
//! The secrets are as good as a password: they must not get into the log.

use std::collections::BTreeMap;

use ironrdp_core::EncodeResult;
use ironrdp_rdpewa::pdu::{CborKey, CborValue, decode_all, encode_to_vec};
use ironrdp_rdpewa::{DeviceInfo, RdpewaRequest, RpcCommand, WebAuthnSubcommand};

/// Length of a salt and of a secret.
pub(crate) const SECRET_LEN: usize = 32;

/// One or two salts, or the secrets for them. No `Debug` on purpose.
pub(crate) struct Pair {
    pub first: [u8; SECRET_LEN],
    pub second: Option<[u8; SECRET_LEN]>,
}

/// What the request says about hmac-secret.
pub(crate) enum Salts {
    None,
    Global(Pair),
    /// Salts for single credentials, or a layout this module does not know. Such a request goes on
    /// without the extension: a wrong salt would give a wrong secret.
    Unsupported,
}

/// A request for signing in with a key (GetAssertion).
pub(crate) struct SignIn {
    pub rp_id: String,
    /// The credentials the server accepts; empty when any of the key will do.
    pub credentials: Vec<Vec<u8>>,
    pub salts: Salts,
}

impl SignIn {
    /// `None` for another request and for one that cannot be read.
    pub(crate) fn parse(payload: &[u8]) -> Option<Self> {
        let request = RdpewaRequest::decode(payload).ok()?;
        if request.command != RpcCommand::WebAuthn {
            return None;
        }
        let body = request.webauthn_body().ok()?;
        if body.subcommand != WebAuthnSubcommand::GetAssertion {
            return None;
        }
        let ctap = decode_all(&body.ctap_cbor).ok()?.into_map().ok()?;
        let rp_id = match request.rp_id {
            Some(id) => id,
            None => ctap.get(&CborKey::Int(1))?.as_text().ok()?.to_owned(),
        };
        let credentials = match ctap.get(&CborKey::Int(3)) {
            Some(list) => list
                .as_array()
                .ok()?
                .iter()
                .map(|c| bytes(c, &CborKey::text("id")))
                .collect::<Option<_>>()?,
            None => Vec::new(),
        };
        let salts = match request.raw.get(&CborKey::text("hmacSecretSaltValues")) {
            None | Some(CborValue::Null) => Salts::None,
            Some(value) => value
                .as_bytes()
                .ok()
                .and_then(global_salts)
                .map_or(Salts::Unsupported, Salts::Global),
        };
        Some(Self {
            rp_id,
            credentials,
            salts,
        })
    }

    /// For the log: numbers only, never the site, the credentials or the salts.
    pub(crate) fn summary(&self) -> String {
        let salts = match self.salts {
            Salts::None => "",
            Salts::Global(_) => ", with hmac-secret",
            Salts::Unsupported => ", with hmac-secret in a form Keja does not support",
        };
        format!("credentials: {}{salts}", self.credentials.len())
    }
}

/// `CTAPCLT_HMAC_SECRET_EXTENSION_FLAG` ([MS-RDPEWA] 2.2.1).
const HMAC_SECRET_FLAG: u32 = 0x0400_0000;
/// The extension turned on, in the authenticator data: the CBOR text "hmac-secret" (11 bytes) and
/// the value `true`.
const HMAC_SECRET_ON: &[u8] = b"\x6bhmac-secret\xf5";

/// A request for registering a key (MakeCredential).
pub(crate) struct Registration {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// The signature algorithms the server accepts (COSE numbers).
    pub algorithms: Vec<i32>,
    /// A key with one of these credentials refuses.
    pub excluded: Vec<Vec<u8>>,
    pub resident_key: bool,
    pub hmac_secret: bool,
}

impl Registration {
    /// `None` for another request and for one that cannot be read.
    pub(crate) fn parse(payload: &[u8]) -> Option<Self> {
        let request = RdpewaRequest::decode(payload).ok()?;
        if request.command != RpcCommand::WebAuthn {
            return None;
        }
        let body = request.webauthn_body().ok()?;
        if body.subcommand != WebAuthnSubcommand::MakeCredential {
            return None;
        }
        let ctap = decode_all(&body.ctap_cbor).ok()?.into_map().ok()?;
        let rp = ctap.get(&CborKey::Int(2))?;
        let user = ctap.get(&CborKey::Int(3))?;
        let algorithms = ctap
            .get(&CborKey::Int(4))?
            .as_array()
            .ok()?
            .iter()
            .map(|p| {
                let alg = p.as_map().ok()?.get(&CborKey::text("alg"))?;
                i32::try_from(alg.as_i64().ok()?).ok()
            })
            .collect::<Option<_>>()?;
        let excluded = match ctap.get(&CborKey::Int(5)) {
            Some(list) => list
                .as_array()
                .ok()?
                .iter()
                .map(|c| bytes(c, &CborKey::text("id")))
                .collect::<Option<_>>()?,
            None => Vec::new(),
        };
        let on = |key: i64, name: &str| {
            ctap.get(&CborKey::Int(key))
                .and_then(|map| map.as_map().ok()?.get(&CborKey::text(name))?.as_bool().ok())
                .unwrap_or(false)
        };
        Some(Self {
            rp_id: match request.rp_id {
                Some(id) => id,
                None => text(rp, "id")?,
            },
            rp_name: text(rp, "name"),
            user_id: bytes(user, &CborKey::text("id"))?,
            user_name: text(user, "name").unwrap_or_default(),
            user_display_name: text(user, "displayName").unwrap_or_default(),
            algorithms,
            excluded,
            resident_key: on(7, "rk"),
            hmac_secret: request.flags & HMAC_SECRET_FLAG != 0 || on(6, "hmac-secret"),
        })
    }

    /// For the log: never the site, the user or the credentials.
    pub(crate) fn summary(&self) -> &'static str {
        if self.hmac_secret {
            "with hmac-secret"
        } else {
            "without hmac-secret"
        }
    }
}

fn text(map: &CborValue, key: &str) -> Option<String> {
    let value = map.as_map().ok()?.get(&CborKey::text(key))?;
    Some(value.as_text().ok()?.to_owned())
}

fn bytes(map: &CborValue, key: &CborKey) -> Option<Vec<u8>> {
    Some(map.as_map().ok()?.get(key)?.as_bytes().ok()?.to_vec())
}

/// The salts for all the credentials, when the request has no others.
fn global_salts(encoded: &[u8]) -> Option<Pair> {
    let values = decode_all(encoded).ok()?.into_map().ok()?;
    let per_credential = match values.get(&CborKey::Int(2)) {
        Some(list) => !list.as_array().ok()?.is_empty(),
        None => false,
    };
    if per_credential {
        return None;
    }
    let global = values.get(&CborKey::Int(1))?;
    let salt = |name| bytes(global, &CborKey::text(name));
    Some(Pair {
        first: salt("first")?.try_into().ok()?,
        second: match salt("second") {
            Some(second) => Some(second.try_into().ok()?),
            None => None,
        },
    })
}

/// The answer of the key to a sign-in.
pub(crate) struct Signed {
    pub credential: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Vec<u8>,
    /// `None` when the key returned no secret.
    pub secrets: Option<Pair>,
}

impl Signed {
    /// The content of a successful response (after the `HRESULT`).
    pub(crate) fn encode(&self, device: &DeviceInfo) -> EncodeResult<Vec<u8>> {
        let mut device = match device.encode() {
            CborValue::Map(map) => map,
            _ => BTreeMap::new(),
        };
        if let Some(secrets) = &self.secrets {
            let mut pair = BTreeMap::from([(
                CborKey::text("first"),
                CborValue::Bytes(secrets.first.to_vec()),
            )]);
            if let Some(second) = &secrets.second {
                pair.insert(CborKey::text("second"), CborValue::Bytes(second.to_vec()));
            }
            let entry = BTreeMap::from([
                (CborKey::Int(1), CborValue::Bytes(self.credential.clone())),
                (CborKey::Int(2), CborValue::Map(pair)),
            ]);
            let array = encode_to_vec(&CborValue::Array(vec![CborValue::Map(entry)]))?;
            device.insert(
                CborKey::text("credWithHmacSecretArray"),
                CborValue::Bytes(array),
            );
        }

        let credential = BTreeMap::from([
            (
                CborKey::text("id"),
                CborValue::Bytes(self.credential.clone()),
            ),
            (
                CborKey::text("type"),
                CborValue::Text("public-key".to_owned()),
            ),
        ]);
        let mut ctap = BTreeMap::from([
            (CborKey::Int(1), CborValue::Map(credential)),
            (CborKey::Int(2), CborValue::Bytes(self.auth_data.clone())),
            (CborKey::Int(3), CborValue::Bytes(self.signature.clone())),
        ]);
        if !self.user.is_empty() {
            let user = BTreeMap::from([(CborKey::text("id"), CborValue::Bytes(self.user.clone()))]);
            ctap.insert(CborKey::Int(4), CborValue::Map(user));
        }
        success(CborValue::Map(device), ctap)
    }
}

/// The answer of the key to a registration.
pub(crate) struct Registered {
    /// The attestation format.
    pub format: String,
    pub auth_data: Vec<u8>,
    /// The attestation statement, as CBOR.
    pub statement: Vec<u8>,
}

impl Registered {
    /// Whether the key turned hmac-secret on for the new credential.
    pub(crate) fn has_hmac_secret(&self) -> bool {
        self.auth_data
            .windows(HMAC_SECRET_ON.len())
            .any(|part| part == HMAC_SECRET_ON)
    }

    /// The content of a successful response (after the `HRESULT`).
    pub(crate) fn encode(&self, device: &DeviceInfo) -> EncodeResult<Vec<u8>> {
        // No statement is an empty map (the format "none").
        let statement =
            decode_all(&self.statement).unwrap_or_else(|_| CborValue::Map(BTreeMap::new()));
        success(
            device.encode(),
            BTreeMap::from([
                (CborKey::Int(1), CborValue::Text(self.format.clone())),
                (CborKey::Int(2), CborValue::Bytes(self.auth_data.clone())),
                (CborKey::Int(3), statement),
            ]),
        )
    }
}

/// The content of a successful response with the given answer of the key.
fn success(device: CborValue, ctap: BTreeMap<CborKey, CborValue>) -> EncodeResult<Vec<u8>> {
    // The CTAP status (success) stands before the map.
    let mut response = vec![0];
    response.extend(encode_to_vec(&CborValue::Map(ctap))?);

    encode_to_vec(&CborValue::Map(BTreeMap::from([
        (CborKey::text("deviceInfo"), device),
        (CborKey::text("status"), CborValue::Unsigned(0)),
        (CborKey::text("response"), CborValue::Bytes(response)),
    ])))
}

#[cfg(test)]
pub(crate) mod tests {
    use ironrdp_rdpewa::WebAuthnResponsePayload;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The credentials of the example in [MS-RDPEWA] 4.4.2.
    const FIRST_ID: &str = "1C1AEF38C820EE448C7BF0EE8512BF9A813A96B73019E028E14270EB5AD74D2383EE72AC40DDABF53D3222CEBEA861D4";
    /// `{"first": 32 zeros, "second": 32 zeros}`, as in both examples.
    const ZERO_PAIR: &str = "A265666972737458200000000000000000000000000000000000000000000000000000000000000000667365636F6E6458200000000000000000000000000000000000000000000000000000000000000000";

    /// A sign-in request with one credential and the given `hmacSecretSaltValues`.
    pub(crate) fn request(salts: Option<Vec<u8>>, cancellation_id: Option<Vec<u8>>) -> Vec<u8> {
        let credential = BTreeMap::from([
            (CborKey::text("id"), CborValue::Bytes(hex(FIRST_ID))),
            (
                CborKey::text("type"),
                CborValue::Text("public-key".to_owned()),
            ),
        ]);
        let ctap = CborValue::Map(BTreeMap::from([
            (CborKey::Int(1), CborValue::Text("mrmv:".to_owned())),
            (CborKey::Int(2), CborValue::Bytes(vec![7; 32])),
            (
                CborKey::Int(3),
                CborValue::Array(vec![CborValue::Map(credential)]),
            ),
        ]));
        let mut body = vec![0x02];
        body.extend(encode_to_vec(&ctap).expect("CTAP request"));
        let mut map = BTreeMap::from([
            (CborKey::text("command"), CborValue::Unsigned(5)),
            (CborKey::text("request"), CborValue::Bytes(body)),
        ]);
        if let Some(salts) = salts {
            map.insert(
                CborKey::text("hmacSecretSaltValues"),
                CborValue::Bytes(salts),
            );
        }
        if let Some(id) = cancellation_id {
            map.insert(
                CborKey::text("webAuthNPara"),
                CborValue::Map(BTreeMap::from([(
                    CborKey::text("cancellationId"),
                    CborValue::Bytes(id),
                )])),
            );
        }
        encode_to_vec(&CborValue::Map(map)).expect("request")
    }

    /// A registration request with the given `flags` and CTAP extensions.
    fn registration(flags: u32, extensions: Option<CborValue>) -> Vec<u8> {
        let text = |t: &str| CborValue::Text(t.to_owned());
        let map = |entries: Vec<(&str, CborValue)>| {
            CborValue::Map(
                entries
                    .into_iter()
                    .map(|(k, v)| (CborKey::text(k), v))
                    .collect(),
            )
        };
        let mut ctap = BTreeMap::from([
            (CborKey::Int(1), CborValue::Bytes(vec![7; 32])),
            (
                CborKey::Int(2),
                map(vec![("id", text("mrmv:")), ("name", text("Hosts file"))]),
            ),
            (
                CborKey::Int(3),
                map(vec![
                    ("id", CborValue::Bytes(vec![9; 16])),
                    ("name", text("user")),
                    ("displayName", text("User")),
                ]),
            ),
            (
                CborKey::Int(4),
                CborValue::Array(vec![map(vec![
                    ("alg", CborValue::Negative(-7)),
                    ("type", text("public-key")),
                ])]),
            ),
            (
                CborKey::Int(5),
                CborValue::Array(vec![map(vec![
                    ("id", CborValue::Bytes(hex(FIRST_ID))),
                    ("type", text("public-key")),
                ])]),
            ),
            (CborKey::Int(7), map(vec![("rk", CborValue::Bool(true))])),
        ]);
        if let Some(extensions) = extensions {
            ctap.insert(CborKey::Int(6), extensions);
        }
        let mut body = vec![0x01];
        body.extend(encode_to_vec(&CborValue::Map(ctap)).expect("CTAP request"));
        encode_to_vec(&map(vec![
            ("command", CborValue::Unsigned(5)),
            ("flags", CborValue::Unsigned(u64::from(flags))),
            ("request", CborValue::Bytes(body)),
        ]))
        .expect("request")
    }

    #[test]
    fn a_registration_is_read_with_its_wish_for_hmac_secret() {
        let plain = Registration::parse(&registration(0x0040_0000, None)).expect("registration");
        assert!(!plain.hmac_secret);
        assert_eq!(plain.summary(), "without hmac-secret");

        let flag = Registration::parse(&registration(0x0440_0000, None)).expect("registration");
        assert!(flag.hmac_secret);
        assert_eq!(flag.summary(), "with hmac-secret");
        assert_eq!(flag.rp_id, "mrmv:");
        assert_eq!(flag.rp_name.as_deref(), Some("Hosts file"));
        assert_eq!(flag.user_id, [9; 16]);
        assert_eq!(
            (flag.user_name.as_str(), flag.user_display_name.as_str()),
            ("user", "User")
        );
        assert_eq!(flag.algorithms, [-7]);
        assert_eq!(flag.excluded, [hex(FIRST_ID)]);
        assert!(flag.resident_key);

        let wish = |value| {
            CborValue::Map(BTreeMap::from([(
                CborKey::text("hmac-secret"),
                CborValue::Bool(value),
            )]))
        };
        let parse = |value| Registration::parse(&registration(0, Some(wish(value))));
        assert!(parse(true).expect("registration").hmac_secret);
        assert!(!parse(false).expect("registration").hmac_secret);

        // A sign-in is not a registration, and the other way round.
        assert!(Registration::parse(&request(None, None)).is_none());
        assert!(SignIn::parse(&registration(0, None)).is_none());
        assert!(Registration::parse(&[0xFF, 0x00]).is_none());
    }

    #[test]
    fn a_new_credential_is_encoded_like_in_the_specification() {
        // The end of the authenticator data in the example of [MS-RDPEWA] 4.4.1.2.
        let extensions =
            "A36863726564426C6F62F56B6372656450726F74656374036B686D61632D736563726574F5";
        let mut registered = Registered {
            format: "packed".to_owned(),
            auth_data: hex(extensions),
            statement: hex("A163616C6726"),
        };
        assert!(registered.has_hmac_secret());
        let encoded = registered.encode(&DeviceInfo::default()).expect("encoding");
        let payload = WebAuthnResponsePayload::decode(&encoded).expect("payload");
        assert_eq!((payload.status, payload.response[0]), (0, 0));
        let ctap = decode_all(&payload.response[1..]).expect("CTAP answer");
        let ctap = ctap.as_map().expect("map");
        assert_eq!(ctap[&CborKey::Int(1)], CborValue::Text("packed".to_owned()));
        assert_eq!(ctap[&CborKey::Int(2)], CborValue::Bytes(hex(extensions)));
        assert_eq!(
            ctap[&CborKey::Int(3)],
            CborValue::Map(BTreeMap::from([(
                CborKey::text("alg"),
                CborValue::Negative(-7)
            )]))
        );

        // Without a statement the map is empty, and a key without the extension is told apart.
        registered.statement.clear();
        registered.auth_data = vec![0; 37];
        assert!(!registered.has_hmac_secret());
        let encoded = registered.encode(&DeviceInfo::default()).expect("encoding");
        let payload = WebAuthnResponsePayload::decode(&encoded).expect("payload");
        let ctap = decode_all(&payload.response[1..]).expect("CTAP answer");
        assert_eq!(
            ctap.as_map().expect("map")[&CborKey::Int(3)],
            CborValue::Map(BTreeMap::new())
        );
    }

    pub(crate) fn global(first: u8, second: Option<u8>) -> Vec<u8> {
        let mut pair = BTreeMap::from([(
            CborKey::text("first"),
            CborValue::Bytes(vec![first; SECRET_LEN]),
        )]);
        if let Some(second) = second {
            pair.insert(
                CborKey::text("second"),
                CborValue::Bytes(vec![second; SECRET_LEN]),
            );
        }
        encode_to_vec(&CborValue::Map(BTreeMap::from([(
            CborKey::Int(1),
            CborValue::Map(pair),
        )])))
        .expect("salts")
    }

    #[test]
    fn global_salts_are_read_with_the_site_and_the_credentials() {
        let sign_in = SignIn::parse(&request(Some(global(1, None)), None)).expect("sign-in");
        assert_eq!(sign_in.rp_id, "mrmv:");
        assert_eq!(sign_in.credentials, [hex(FIRST_ID)]);
        assert!(matches!(
            sign_in.salts,
            Salts::Global(Pair { first, second: None }) if first == [1; 32]
        ));
        assert_eq!(sign_in.summary(), "credentials: 1, with hmac-secret");

        let two = SignIn::parse(&request(Some(global(1, Some(2))), None)).expect("sign-in");
        assert!(matches!(
            two.salts,
            Salts::Global(Pair { first, second: Some(second) })
                if first == [1; 32] && second == [2; 32]
        ));

        let none = SignIn::parse(&request(None, None)).expect("sign-in");
        assert!(matches!(none.salts, Salts::None));
        assert_eq!(none.summary(), "credentials: 1");
    }

    #[test]
    fn salts_that_would_give_a_wrong_secret_are_not_used() {
        // The example of the specification has salts for single credentials only.
        let example = hex(&format!("A10281A2015830{FIRST_ID}02{ZERO_PAIR}"));
        // A salt of a wrong length, a map without salts and bytes that are not CBOR.
        let short = hex("A101A1656669727374420102");
        for salts in [example, short, hex("A0"), hex("FF")] {
            let sign_in = SignIn::parse(&request(Some(salts), None)).expect("sign-in");
            assert!(matches!(sign_in.salts, Salts::Unsupported));
        }
        // Another request, and one without a readable body.
        assert!(SignIn::parse(&[0xFF, 0x00]).is_none());
    }

    #[test]
    fn secrets_are_encoded_like_in_the_specification() {
        let signed = Signed {
            credential: hex(FIRST_ID),
            auth_data: vec![1, 2],
            signature: vec![3],
            user: vec![4],
            secrets: Some(Pair {
                first: [0; 32],
                second: Some([0; 32]),
            }),
        };
        let encoded = signed.encode(&DeviceInfo::default()).expect("encoding");
        let map = decode_all(&encoded).expect("CBOR").into_map().expect("map");
        // [MS-RDPEWA] 4.4.2.2, `credWithHmacSecretArray`.
        assert_eq!(
            bytes(
                &map[&CborKey::text("deviceInfo")],
                &CborKey::text("credWithHmacSecretArray")
            ),
            Some(hex(&format!("81A2015830{FIRST_ID}02{ZERO_PAIR}")))
        );
        let payload = WebAuthnResponsePayload::decode(&encoded).expect("payload");
        assert_eq!(payload.status, 0);
        assert_eq!(payload.response[0], 0);
        let ctap = decode_all(&payload.response[1..]).expect("CTAP answer");
        let ctap = ctap.as_map().expect("map");
        assert_eq!(
            bytes(&ctap[&CborKey::Int(1)], &CborKey::text("id")),
            Some(hex(FIRST_ID))
        );
        assert_eq!(ctap[&CborKey::Int(2)], CborValue::Bytes(vec![1, 2]));
        assert_eq!(ctap[&CborKey::Int(3)], CborValue::Bytes(vec![3]));
        assert_eq!(
            bytes(&ctap[&CborKey::Int(4)], &CborKey::text("id")),
            Some(vec![4])
        );
    }

    #[test]
    fn an_answer_without_a_secret_does_not_pretend_to_have_one() {
        let signed = Signed {
            credential: vec![1],
            auth_data: Vec::new(),
            signature: Vec::new(),
            user: Vec::new(),
            secrets: None,
        };
        let encoded = signed.encode(&DeviceInfo::default()).expect("encoding");
        let map = decode_all(&encoded).expect("CBOR").into_map().expect("map");
        let device = map[&CborKey::text("deviceInfo")].as_map().expect("map");
        assert!(!device.contains_key(&CborKey::text("credWithHmacSecretArray")));
    }
}
