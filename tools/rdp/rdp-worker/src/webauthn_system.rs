//! Which key operations go whole to `webauthn.dll`, to its own handler of the redirected channel,
//! the way the Remote Desktop client of Windows sends them (`webauthn_win`).
//!
//! The public functions of that library take less than the protocol carries. The hash of the client
//! data is one example: a remote program that gives only the hash (no `clientDataJSON`) cannot be
//! served through them at all, and the extensions they do not take are lost. The handler of the
//! system reads the request itself, so nothing is lost on the way.
//!
//! That also means that Windows reads bytes of an untrusted server that this process only forwards.
//! What the user sees in the system window and what the key signs must be what was checked here, so
//! a request that could be read in two ways stays with the public functions, which get only single
//! values taken out of it.
//!
//! The way through the handler of the system and the check of the two readings follow the Mugs
//! program (https://github.com/MrBBKJ/mugs, MIT OR Apache-2.0).

use ironrdp_rdpewa::pdu::{CborKey, CborValue, decode_all, encoded_size};
use ironrdp_rdpewa::{RdpewaRequest, RpcCommand, WebAuthnSubcommand};

/// Far above a real request, which has at most a list of credentials in it.
const MAX_REQUEST: usize = 256 * 1024;

/// Whether the system may get the request as it came.
pub(crate) fn takes_whole(payload: &[u8]) -> bool {
    payload.len() <= MAX_REQUEST && check(payload).is_some()
}

fn check(payload: &[u8]) -> Option<()> {
    unambiguous(payload)?;
    let request = RdpewaRequest::decode(payload).ok()?;
    if request.command != RpcCommand::WebAuthn {
        return None;
    }
    let body = request.webauthn_body().ok()?;
    let ctap = unambiguous(&body.ctap_cbor)?.into_map().ok()?;
    let (site, options) = match body.subcommand {
        WebAuthnSubcommand::MakeCredential => {
            let rp = ctap.get(&CborKey::Int(2))?.as_map().ok()?;
            (rp.get(&CborKey::text("id"))?, ctap.get(&CborKey::Int(7)))
        }
        WebAuthnSubcommand::GetAssertion => {
            (ctap.get(&CborKey::Int(1))?, ctap.get(&CborKey::Int(5)))
        }
    };
    let site = site.as_text().ok()?;
    // The site stands in the request twice.
    if request.rp_id.as_ref().is_some_and(|id| id != site) {
        return None;
    }
    // A signature without a touch: Windows itself never asks for it.
    if let Some(options) = options
        && let Some(up) = options.as_map().ok()?.get(&CborKey::text("up"))
        && *up != CborValue::Bool(true)
    {
        return None;
    }
    // A name for the window, next to the site it is really for.
    if let Some(origin) = request.webauthn_para.and_then(|para| para.ui_origin)
        && !belongs(&origin, site)
    {
        return None;
    }
    Some(())
}

/// The value, when everyone reads it the same way: no key twice, nothing after the end, no number
/// written longer than needed. What the decoder dropped or shortened is missing from the size;
/// fractions are the only values that it can lengthen, and no request has them.
fn unambiguous(bytes: &[u8]) -> Option<CborValue> {
    let value = decode_all(bytes).ok()?;
    (!has_float(&value) && encoded_size(&value) == bytes.len()).then_some(value)
}

fn has_float(value: &CborValue) -> bool {
    match value {
        CborValue::Float(_) => true,
        CborValue::Array(items) => items.iter().any(has_float),
        CborValue::Map(map) => map.values().any(has_float),
        _ => false,
    }
}

/// Whether the origin (`https://login.example.com:8443`) is of the site or of a part of it.
fn belongs(origin: &str, site: &str) -> bool {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    if host.contains(['/', '\\', '@', '?', '#']) {
        return false;
    }
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    host == site
        || host
            .strip_suffix(site)
            .is_some_and(|sub| sub.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ironrdp_rdpewa::WebAuthnPara;
    use ironrdp_rdpewa::pdu::encode_to_vec;

    use super::*;

    fn map(entries: Vec<(CborKey, CborValue)>) -> CborValue {
        CborValue::Map(BTreeMap::from_iter(entries))
    }

    fn sign_in_with(more: Vec<(CborKey, CborValue)>) -> RdpewaRequest {
        let mut ctap = vec![
            (CborKey::Int(1), CborValue::Text("example.com".into())),
            (CborKey::Int(2), CborValue::Bytes(vec![7; 32])),
        ];
        ctap.extend(more);
        request(2, &encode_to_vec(&map(ctap)).expect("ctap"))
    }

    fn request(subcommand: u8, ctap: &[u8]) -> RdpewaRequest {
        RdpewaRequest {
            command: RpcCommand::WebAuthn,
            flags: 0,
            rp_id: Some("example.com".into()),
            timeout_ms: 60_000,
            transaction_id: vec![1; 16],
            client_data_json: None,
            webauthn_para: Some(WebAuthnPara::default()),
            request_body: [&[subcommand], ctap].concat(),
            raw: BTreeMap::default(),
        }
    }

    fn taken(request: &RdpewaRequest) -> bool {
        takes_whole(&request.encode().expect("request"))
    }

    fn up(value: bool) -> Vec<(CborKey, CborValue)> {
        vec![(
            CborKey::Int(5),
            map(vec![(CborKey::text("up"), CborValue::Bool(value))]),
        )]
    }

    #[test]
    fn a_plain_operation_goes_to_the_system() {
        assert!(
            taken(&sign_in_with(Vec::new())),
            "only the hash of the client data"
        );
        let mut with_client_data = sign_in_with(up(true));
        with_client_data.client_data_json = Some(b"{}".to_vec());
        with_client_data.rp_id = None;
        assert!(taken(&with_client_data));

        let site = |id: &str| map(vec![(CborKey::text("id"), CborValue::Text(id.into()))]);
        let register = |id| {
            let ctap = map(vec![
                (CborKey::Int(1), CborValue::Bytes(vec![7; 32])),
                (CborKey::Int(2), site(id)),
            ]);
            request(1, &encode_to_vec(&ctap).expect("ctap"))
        };
        assert!(taken(&register("example.com")));
        assert!(!taken(&register("other.example")));
    }

    #[test]
    fn a_request_with_two_readings_does_not() {
        let mut two_sites = sign_in_with(Vec::new());
        two_sites.rp_id = Some("other.example".into());
        assert!(!taken(&two_sites));

        let plain = sign_in_with(Vec::new()).encode().expect("request");
        // The timeout once more, at the end.
        let mut twice = [&plain[..], b"\x67timeout\x01"].concat();
        twice[0] += 1;
        assert!(RdpewaRequest::decode(&twice).is_ok());
        assert!(!takes_whole(&twice));
        assert!(
            !takes_whole(&[&plain[..], &[0]].concat()),
            "more after the end"
        );
        assert!(!takes_whole(&plain[1..]));

        // The site twice in what the key gets.
        let ctap = b"\xa3\x01\x61a\x01\x6bexample.com\x02\x41\x07";
        assert!(!taken(&request(2, ctap)));
        assert!(unambiguous(&[0x81, 0x18, 1]).is_none(), "1 in two bytes");
        assert!(unambiguous(&[0x81, 0xf9, 0, 0]).is_none(), "a fraction");
    }

    #[test]
    fn a_signature_without_a_touch_does_not() {
        assert!(!taken(&sign_in_with(up(false))));
        let number = vec![(
            CborKey::Int(5),
            map(vec![(CborKey::text("up"), CborValue::Unsigned(0))]),
        )];
        assert!(!taken(&sign_in_with(number)));
    }

    #[test]
    fn the_window_gets_no_name_of_another_site() {
        for (origin, fits) in [
            ("https://example.com", true),
            ("https://login.example.com:8443", true),
            ("https://badexample.com", false),
            ("https://example.com.evil.test", false),
            ("https://evil.test/example.com", false),
            ("https://evil.test?.example.com", false),
            ("", false),
        ] {
            let mut request = sign_in_with(Vec::new());
            request.webauthn_para = Some(WebAuthnPara {
                ui_origin: Some(origin.into()),
                ..WebAuthnPara::default()
            });
            assert_eq!(taken(&request), fits, "{origin}");
        }
    }

    #[test]
    fn other_requests_and_huge_ones_do_not() {
        let mut version = sign_in_with(Vec::new());
        version.command = RpcCommand::ApiVersion;
        assert!(!taken(&version));
        let mut huge = sign_in_with(Vec::new());
        huge.client_data_json = Some(vec![b' '; MAX_REQUEST]);
        assert!(!taken(&huge));
    }
}
