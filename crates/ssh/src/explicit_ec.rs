//! PKCS#8 ECDSA keys with explicit curve parameters. `ssh-keygen -m PKCS8` built with LibreSSL (the
//! one shipped with macOS) writes the whole curve (prime, coefficients, generator, order) instead of
//! the identifier of a named curve, and the decoders of russh accept only the identifier. When the
//! parameters are exactly those of P-256, P-384 or P-521, the key is rewritten into an unencrypted
//! PKCS#8 with the identifier of that curve; any other curve is left to the ordinary decoding (and
//! its error). The rewritten text holds the key material, so it lives only in `Zeroizing` buffers.

use zeroize::Zeroizing;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0]` in `ECPrivateKey`: parameters of the curve (explicit ones here, dropped when rewriting).
const TAG_EC_PARAMETERS: u8 = 0xa0;

/// `id-ecPublicKey` (1.2.840.10045.2.1), content of the OID.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime-field` (1.2.840.10045.1.1).
const OID_PRIME_FIELD: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01];

struct Curve {
    /// Content of the OID of the named curve.
    oid: &'static [u8],
    p: &'static str,
    a: &'static str,
    b: &'static str,
    /// Generator in the uncompressed form (`04 || x || y`).
    g: &'static str,
    n: &'static str,
}

/// Parameters from SEC 2 (the same as `openssl ecparam -param_enc explicit` writes).
const CURVES: &[Curve] = &[
    Curve {
        // prime256v1 (1.2.840.10045.3.1.7)
        oid: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        p: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        a: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
        b: "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
        g: "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
            4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
        n: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    },
    Curve {
        // secp384r1 (1.3.132.0.34)
        oid: &[0x2b, 0x81, 0x04, 0x00, 0x22],
        p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE\
            FFFFFFFF0000000000000000FFFFFFFF",
        a: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE\
            FFFFFFFF0000000000000000FFFFFFFC",
        b: "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A\
            C656398D8A2ED19D2A85C8EDD3EC2AEF",
        g: "04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A\
            385502F25DBF55296C3A545E3872760AB73617DE4A96262C6F5D9E98BF9292DC\
            29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
        n: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF\
            581A0DB248B0A77AECEC196ACCC52973",
    },
    Curve {
        // secp521r1 (1.3.132.0.35)
        oid: &[0x2b, 0x81, 0x04, 0x00, 0x23],
        p: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        a: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC",
        b: "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1\
            09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
        g: "0400C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B\
            4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2\
            E5BD66011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD\
            17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94\
            769FD16650",
        n: "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
            FFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E9138\
            6409",
    },
];

/// One DER element: the tag, the content and everything after the element.
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    /// The whole element (header and content), for copying it unchanged.
    raw: &'a [u8],
}

/// Reads one element from the start of `input`; returns it and the rest. Only the definite length
/// form of DER (at most 4 length bytes) and single-byte tags.
fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    // A multi-byte tag never appears in the structures read here.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, tail) = rest.split_at(count);
        rest = tail;
        bytes
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b))
    };
    if rest.len() < len {
        return None;
    }
    let header = input.len() - rest.len();
    let (value, tail) = rest.split_at(len);
    Some((
        Tlv {
            tag,
            value,
            raw: &input[..header + len],
        },
        tail,
    ))
}

/// Reads an element with the expected tag.
fn expect(input: &[u8], tag: u8) -> Option<(Tlv<'_>, &[u8])> {
    read(input).filter(|(t, _)| t.tag == tag)
}

/// Writes a DER element.
fn write(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
}

/// An integer and an octet string compared as unsigned numbers (leading zeros do not count).
fn same_number(der: &[u8], hex: &str) -> bool {
    let strip = |b: &[u8]| -> Vec<u8> { b.iter().copied().skip_while(|&x| x == 0).collect() };
    strip(der) == strip(&unhex(hex))
}

fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => c - b'A' + 10,
        })
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// The named curve whose explicit parameters (`SpecifiedECDomain`, the content of the SEQUENCE)
/// these are, or `None`.
fn named_curve(params: &[u8]) -> Option<&'static Curve> {
    let (version, rest) = expect(params, TAG_INTEGER)?;
    if version.value != [1] {
        return None;
    }
    let (field, rest) = expect(rest, TAG_SEQUENCE)?;
    let (field_type, field_rest) = expect(field.value, TAG_OID)?;
    if field_type.value != OID_PRIME_FIELD {
        return None;
    }
    let (p, _) = expect(field_rest, TAG_INTEGER)?;
    let (curve, rest) = expect(rest, TAG_SEQUENCE)?;
    let (a, curve_rest) = expect(curve.value, TAG_OCTET_STRING)?;
    let (b, curve_rest) = expect(curve_rest, TAG_OCTET_STRING)?;
    // The seed (BIT STRING) is optional and does not define the curve.
    if !curve_rest.is_empty() && expect(curve_rest, TAG_BIT_STRING).is_none() {
        return None;
    }
    let (g, rest) = expect(rest, TAG_OCTET_STRING)?;
    let (n, rest) = expect(rest, TAG_INTEGER)?;
    // The cofactor is optional; for these three curves it is 1.
    if let Some((h, _)) = read(rest)
        && (h.tag != TAG_INTEGER || h.value != [1])
    {
        return None;
    }
    CURVES.iter().find(|c| {
        same_number(p.value, c.p)
            && same_number(a.value, c.a)
            && same_number(b.value, c.b)
            // The generator only in the uncompressed form, compared byte by byte.
            && g.value == unhex(c.g).as_slice()
            && same_number(n.value, c.n)
    })
}

/// `PrivateKeyInfo` with explicit parameters of a known curve rewritten to the named curve, or
/// `None` when the structure is different (then nothing needs to change here).
fn rewrite(der: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (info, tail) = expect(der, TAG_SEQUENCE)?;
    if !tail.is_empty() {
        return None;
    }
    let (version, rest) = expect(info.value, TAG_INTEGER)?;
    let (algorithm, rest) = expect(rest, TAG_SEQUENCE)?;
    let (oid, params) = expect(algorithm.value, TAG_OID)?;
    if oid.value != OID_EC_PUBLIC_KEY {
        return None;
    }
    let (params, params_tail) = expect(params, TAG_SEQUENCE)?;
    if !params_tail.is_empty() {
        return None;
    }
    let curve = named_curve(params.value)?;
    let (key, attributes_and_public) = expect(rest, TAG_OCTET_STRING)?;

    // ECPrivateKey: version, the key, [0] parameters (optional, dropped: the curve is named in the
    // algorithm), [1] public key (optional, copied).
    let (ec_key, ec_tail) = expect(key.value, TAG_SEQUENCE)?;
    if !ec_tail.is_empty() {
        return None;
    }
    let (ec_version, ec_rest) = expect(ec_key.value, TAG_INTEGER)?;
    let (secret, mut ec_rest) = expect(ec_rest, TAG_OCTET_STRING)?;
    // The buffers holding the secret get their whole size up front: a growing vector leaves copies
    // of the old contents that `Zeroizing` does not clear. Every part is shorter than the input
    // (the explicit parameters are dropped), and the margin covers longer length headers.
    let cap = der.len() + 64;
    let mut ec_body = Zeroizing::new(Vec::with_capacity(cap));
    ec_body.extend_from_slice(ec_version.raw);
    ec_body.extend_from_slice(secret.raw);
    while !ec_rest.is_empty() {
        let (field, next) = read(ec_rest)?;
        if field.tag != TAG_EC_PARAMETERS {
            ec_body.extend_from_slice(field.raw);
        }
        ec_rest = next;
    }
    let mut ec_out = Zeroizing::new(Vec::with_capacity(cap));
    write(&mut ec_out, TAG_SEQUENCE, &ec_body);

    let mut alg = Vec::new();
    write(&mut alg, TAG_OID, OID_EC_PUBLIC_KEY);
    write(&mut alg, TAG_OID, curve.oid);

    let mut body = Zeroizing::new(Vec::with_capacity(cap));
    body.extend_from_slice(version.raw);
    write(&mut body, TAG_SEQUENCE, &alg);
    write(&mut body, TAG_OCTET_STRING, &ec_out);
    body.extend_from_slice(attributes_and_public);

    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    write(&mut out, TAG_SEQUENCE, &body);
    Some(out)
}

/// Unencrypted PKCS#8 text (`PRIVATE KEY`) to decode instead of `text`: for a key of
/// P-256/P-384/P-521 with explicit parameters the curve is named, and an encrypted PKCS#8 key of any
/// kind comes back decrypted with `passphrase`, so that the slow key derivation runs once, not again
/// in the ordinary decoding. `None` when nothing needs to change, and for a wrong passphrase: the
/// ordinary decoding then reports the error.
pub(crate) fn with_named_curve(text: &str, passphrase: Option<&str>) -> Option<Zeroizing<String>> {
    use pkcs8::der::Decode;

    let (label, der) = pkcs8::der::pem::decode_vec(text.trim().as_bytes()).ok()?;
    let der = Zeroizing::new(der);
    let plain = match label {
        "PRIVATE KEY" => rewrite(&der)?,
        "ENCRYPTED PRIVATE KEY" => {
            let info = pkcs8::EncryptedPrivateKeyInfoRef::from_der(&der).ok()?;
            let doc = info.decrypt(passphrase?).ok()?;
            rewrite(doc.as_bytes()).unwrap_or_else(|| Zeroizing::new(doc.as_bytes().to_vec()))
        }
        _ => return None,
    };
    pkcs8::der::pem::encode_string("PRIVATE KEY", pkcs8::LineEnding::LF, &plain)
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_well_formed() {
        for c in CURVES {
            let size = unhex(c.p).iter().skip_while(|&&b| b == 0).count();
            assert_eq!(unhex(c.g).len(), 1 + 2 * unhex(c.p).len(), "{:?}", c.oid);
            assert_eq!(unhex(c.g)[0], 4);
            assert!(size >= 32);
            assert_eq!(c.p.bytes().filter(u8::is_ascii_hexdigit).count() % 2, 0);
        }
    }

    #[test]
    fn length_encoding_round_trips() {
        for len in [0usize, 1, 127, 128, 255, 256, 70_000] {
            let mut out = Vec::new();
            write(&mut out, TAG_OCTET_STRING, &vec![7u8; len]);
            let (tlv, rest) = read(&out).unwrap();
            assert!(rest.is_empty());
            assert_eq!(tlv.tag, TAG_OCTET_STRING);
            assert_eq!(tlv.value.len(), len);
        }
    }

    #[test]
    fn truncated_and_foreign_input_is_left_alone() {
        assert!(read(&[0x30, 0x05, 0x01]).is_none());
        assert!(read(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(rewrite(&[0x30, 0x00]).is_none());
        assert!(with_named_curve("not a key", None).is_none());
    }
}
