//! The start of a connection: the protocol version, the security types and the login, up to the
//! size and the name of the desktop.
//!
//! Security types: none, VNC authentication (type 2, a challenge encrypted with DES) and Apple
//! Remote Desktop (type 30: Diffie-Hellman, then the account encrypted with AES).

use std::time::Duration;

use aes::Aes128;
use des::Des;
use des::cipher::{Array, BlockCipherEncrypt, KeyInit};
use md5::{Digest, Md5};
use num_bigint::BigUint;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{Credentials, Error, check_size, clean};

const NONE: u8 = 1;
const VNC_AUTH: u8 = 2;
const APPLE: u8 = 30;
/// Longest part of a reason of the server that is read.
const MAX_REASON: u32 = 4096;
/// Time for the reason of a rejected password; a server that gives none must not turn the rejection
/// into a handshake that takes too long.
const REASON_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest name of a desktop.
const MAX_NAME: u32 = 65_536;
/// Longest Diffie-Hellman number of Apple Remote Desktop, in bytes.
const MAX_KEY: usize = 1024;
/// Length of the user name and of the password in Apple Remote Desktop.
const APPLE_FIELD: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd)]
enum Version {
    V3,
    V7,
    V8,
}

/// What the server says about the desktop after the login.
pub(crate) struct Greeting {
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) name: String,
}

pub(crate) async fn log_in<S>(stream: &mut S, creds: Credentials) -> Result<Greeting, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Credentials { password, username } = creds;
    let username = username.filter(|u| !u.is_empty());
    let mut raw = [0; 12];
    stream.read_exact(&mut raw).await?;
    let version = match &raw {
        b"RFB 003.007\n" => Version::V7,
        b"RFB 003.008\n" => Version::V8,
        // macOS, which speaks 3.8. A client of 3.3 would not get the list of the security types,
        // and only the list tells a missing password or user name from a refusal.
        b"RFB 003.889\n" => Version::V8,
        // RFC 6143, 7.1.1: other numbers are to be read as 3.3.
        _ if raw.starts_with(b"RFB ") => Version::V3,
        _ => return Err(Error::NotVnc),
    };
    stream
        .write_all(match version {
            Version::V3 => b"RFB 003.003\n",
            Version::V7 => b"RFB 003.007\n",
            Version::V8 => b"RFB 003.008\n",
        })
        .await?;
    let offered = offered(stream, version).await?;
    let has = |kind| offered.contains(&kind);
    match (&username, &password) {
        (Some(user), Some(password)) if has(APPLE) => {
            stream.write_all(&[APPLE]).await?;
            apple(stream, user, password).await?;
        }
        _ if has(NONE) => {
            if version > Version::V3 {
                stream.write_all(&[NONE]).await?;
            }
            // Older versions go on without a result here.
            if version == Version::V8 && stream.read_u32().await? != 0 {
                return Err(Error::Refused(reason(stream).await?));
            }
        }
        _ if has(VNC_AUTH) => {
            if version > Version::V3 {
                stream.write_all(&[VNC_AUTH]).await?;
            }
            let Some(password) = &password else {
                return Err(Error::NeedsPassword);
            };
            let mut challenge = [0; 16];
            stream.read_exact(&mut challenge).await?;
            stream.write_all(&answer(challenge, password)).await?;
            if stream.read_u32().await? != 0 {
                // Only 3.8 says why; the server may also just close the connection.
                let why = match version {
                    Version::V8 => tokio::time::timeout(REASON_TIMEOUT, reason(stream))
                        .await
                        .ok()
                        .and_then(Result::ok),
                    _ => None,
                };
                return Err(Error::WrongPassword(why));
            }
        }
        // Login by an account needs both; the type is known, one of them is missing.
        (Some(_), _) if has(APPLE) => return Err(Error::NeedsPassword),
        (None, _) if has(APPLE) => return Err(Error::NeedsAccount),
        _ => return Err(Error::Unsupported),
    }
    // Other clients of the desktop stay connected.
    stream.write_all(&[1]).await?;
    let width = stream.read_u16().await?;
    let height = stream.read_u16().await?;
    check_size(width, height)?;
    // The pixel format of the server; the client sets its own.
    stream.read_exact(&mut [0; 16]).await?;
    let len = stream.read_u32().await?;
    if len > MAX_NAME {
        return Err(Error::Protocol("desktop name too long".into()));
    }
    let name = text(stream, len).await?;
    Ok(Greeting {
        width,
        height,
        name,
    })
}

/// The security types the server offers (in 3.3 the one it chose).
async fn offered<S>(stream: &mut S, version: Version) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + Unpin,
{
    let types = if version == Version::V3 {
        match stream.read_u32().await? {
            0 => Vec::new(),
            kind => vec![u8::try_from(kind).unwrap_or(u8::MAX)],
        }
    } else {
        let mut types = vec![0; usize::from(stream.read_u8().await?)];
        stream.read_exact(&mut types).await?;
        types
    };
    if types.is_empty() {
        return Err(Error::Refused(reason(stream).await?));
    }
    Ok(types)
}

/// The reason of a refusal, after which the server closes the connection.
async fn reason<S>(stream: &mut S) -> Result<String, Error>
where
    S: AsyncRead + Unpin,
{
    let len = stream.read_u32().await?;
    text(stream, len.min(MAX_REASON)).await
}

async fn text<S>(stream: &mut S, len: u32) -> Result<String, Error>
where
    S: AsyncRead + Unpin,
{
    let mut raw = vec![0; len as usize];
    stream.read_exact(&mut raw).await?;
    Ok(clean(&String::from_utf8_lossy(&raw)))
}

/// The challenge of VNC authentication encrypted with the first 8 bytes of the password, whose
/// bits go into the DES key in the reverse order.
fn answer(challenge: [u8; 16], password: &str) -> [u8; 16] {
    let mut key = Zeroizing::new([0u8; 8]);
    for (k, p) in key.iter_mut().zip(password.bytes()) {
        *k = p.reverse_bits();
    }
    let cipher = Des::new(&Array::from(*key));
    let mut out = challenge;
    for block in out.as_chunks_mut::<8>().0 {
        let mut b = Array::from(*block);
        cipher.encrypt_block(&mut b);
        *block = b.into();
    }
    out
}

/// Apple Remote Desktop: the key of AES is the MD5 of the shared Diffie-Hellman secret.
async fn apple<S>(stream: &mut S, username: &str, password: &str) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bad = || Error::Protocol("Diffie-Hellman parameters out of range".into());
    let generator = BigUint::from(stream.read_u16().await?);
    let len = usize::from(stream.read_u16().await?);
    if len == 0 || len > MAX_KEY {
        return Err(bad());
    }
    let mut numbers = vec![0; len * 2];
    stream.read_exact(&mut numbers).await?;
    let prime = BigUint::from_bytes_be(&numbers[..len]);
    let server = BigUint::from_bytes_be(&numbers[len..]);
    let one = BigUint::from(1u8);
    // Values that would make the secret known to anyone.
    let last = &prime - BigUint::from(u8::from(prime > one));
    if prime <= BigUint::from(4u8)
        || generator <= one
        || generator >= prime
        || server <= one
        || server >= last
    {
        return Err(bad());
    }
    let mut seed = Zeroizing::new(vec![0; len]);
    random(&mut seed)?;
    // From 2 to the prime less 2.
    let private =
        BigUint::from_bytes_be(&seed) % (&prime - BigUint::from(3u8)) + BigUint::from(2u8);
    let public = fixed(&generator.modpow(&private, &prime), len);
    let secret = Zeroizing::new(fixed(&server.modpow(&private, &prime), len));
    let account = account(username, password, &secret)?;
    stream.write_all(&account).await?;
    stream.write_all(&public).await?;
    match stream.read_u32().await? {
        0 => Ok(()),
        _ => Err(Error::WrongPassword(None)),
    }
}

/// A number below the prime in as many bytes as the prime has.
fn fixed(value: &BigUint, len: usize) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    let mut out = vec![0; len.saturating_sub(bytes.len())];
    out.extend(bytes);
    out
}

/// The user name and the password, each in 64 bytes ended with a zero and filled with random ones,
/// encrypted with AES-128 in the ECB mode.
fn account(username: &str, password: &str, secret: &[u8]) -> Result<Vec<u8>, Error> {
    let mut plain = Zeroizing::new([0u8; 2 * APPLE_FIELD]);
    random(&mut *plain)?;
    for (field, value) in plain
        .as_chunks_mut::<APPLE_FIELD>()
        .0
        .iter_mut()
        .zip([username, password])
    {
        // A cut password would only be rejected.
        if value.len() >= APPLE_FIELD {
            return Err(Error::AccountTooLong);
        }
        field[..value.len()].copy_from_slice(value.as_bytes());
        field[value.len()] = 0;
    }
    let cipher = Aes128::new(&Md5::digest(secret));
    let mut out = Vec::with_capacity(plain.len());
    for block in plain.as_chunks::<16>().0 {
        let mut b = Array::from(*block);
        cipher.encrypt_block(&mut b);
        out.extend_from_slice(&b);
    }
    Ok(out)
}

fn random(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).map_err(|e| Error::Protocol(format!("no random numbers: {e}")))
}

#[cfg(test)]
mod tests {
    use aes::cipher::BlockCipherDecrypt;
    use tokio::io::duplex;

    use super::*;

    #[test]
    fn the_password_is_the_reversed_key() {
        // DES of the zero block with the key of ones (a known weak key vector), which is its own
        // reverse; the password is longer than the 8 bytes that count.
        let ones = "\u{1}".repeat(8);
        let key: Vec<u8> = ones.bytes().map(u8::reverse_bits).collect();
        assert_eq!(key, [0x80; 8]);
        // NIST SP 800-17, table of the variable key: 80 01 01 01 01 01 01 01 gives 95A8D72813DAA94D.
        // Parity bits do not count, so the zeros stand for 01.
        assert_eq!(
            answer([0; 16], "\u{1}"),
            [
                0x95, 0xA8, 0xD7, 0x28, 0x13, 0xDA, 0xA9, 0x4D, 0x95, 0xA8, 0xD7, 0x28, 0x13, 0xDA,
                0xA9, 0x4D
            ]
        );
        let eight = "abcdefgh";
        assert_eq!(answer([7; 16], eight), answer([7; 16], "abcdefghij"));
    }

    /// The server of Apple Remote Desktop: returns the user name and the password it received.
    async fn apple_server<S>(server: &mut S, prime: BigUint) -> (String, String)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let len = prime.to_bytes_be().len();
        let two = BigUint::from(2u8);
        let private = BigUint::from(0x1234_5678_9abc_def0u64);
        server.write_u16(2).await.unwrap();
        server.write_u16(len as u16).await.unwrap();
        server.write_all(&fixed(&prime, len)).await.unwrap();
        server
            .write_all(&fixed(&two.modpow(&private, &prime), len))
            .await
            .unwrap();
        let mut sealed = [0; 128];
        server.read_exact(&mut sealed).await.unwrap();
        let mut public = vec![0; len];
        server.read_exact(&mut public).await.unwrap();
        let secret = fixed(
            &BigUint::from_bytes_be(&public).modpow(&private, &prime),
            len,
        );
        let cipher = Aes128::new(&Md5::digest(&secret));
        for block in sealed.as_chunks_mut::<16>().0 {
            let mut b = Array::from(*block);
            cipher.decrypt_block(&mut b);
            *block = b.into();
        }
        let field = |raw: &[u8]| {
            let end = raw.iter().position(|b| *b == 0).unwrap();
            String::from_utf8(raw[..end].to_vec()).unwrap()
        };
        (field(&sealed[..64]), field(&sealed[64..]))
    }

    #[tokio::test]
    async fn a_macos_account_reaches_the_server() {
        let (mut client, mut server) = duplex(4096);
        let served = tokio::spawn(async move {
            server.write_all(b"RFB 003.889\n").await.unwrap();
            let mut version = [0; 12];
            server.read_exact(&mut version).await.unwrap();
            assert_eq!(&version, b"RFB 003.008\n");
            server.write_all(&[2, 2, 30]).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 30);
            // The Mersenne prime 2^521 - 1.
            let prime = (BigUint::from(1u8) << 521u32) - BigUint::from(1u8);
            let got = apple_server(&mut server, prime).await;
            server.write_u32(0).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 1);
            server.write_all(&[0, 8, 0, 6]).await.unwrap();
            server.write_all(&[0; 16]).await.unwrap();
            server.write_all(&[0, 0, 0, 1, b'm']).await.unwrap();
            got
        });
        let word = format!("word-{}", 7);
        let greeting = log_in(
            &mut client,
            Credentials {
                password: Some(word.clone().into()),
                username: Some("jan".into()),
            },
        )
        .await
        .unwrap();
        assert_eq!((greeting.width, greeting.height), (8, 6));
        assert_eq!(greeting.name, "m");
        assert_eq!(served.await.unwrap(), ("jan".to_owned(), word));
    }

    #[tokio::test]
    async fn weak_numbers_of_the_server_are_refused() {
        for (generator, prime, key) in [(2u16, 23u8, 1u8), (2, 23, 22), (1, 23, 5), (2, 1, 0)] {
            let mut input = Vec::new();
            input.extend(generator.to_be_bytes());
            input.extend([0, 1, prime, key]);
            let mut stream = tokio::io::join(input.as_slice(), tokio::io::sink());
            let err = apple(&mut stream, "jan", "x").await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{err}");
        }
    }

    #[test]
    fn a_too_long_account_is_not_cut() {
        let long = "x".repeat(64);
        assert!(matches!(
            account("jan", &long, &[1; 16]),
            Err(Error::AccountTooLong)
        ));
        assert_eq!(account("jan", &long[1..], &[1; 16]).unwrap().len(), 128);
    }

    #[tokio::test]
    async fn version_3_3_takes_the_type_chosen_by_the_server() {
        let mut input = b"RFB 005.000\n".to_vec();
        input.extend([0, 0, 0, 1]);
        input.extend([0, 4, 0, 2]);
        input.extend([0; 16]);
        input.extend([0, 0, 0, 0]);
        let mut sent = Vec::new();
        let mut stream = tokio::io::join(input.as_slice(), &mut sent);
        let greeting = log_in(&mut stream, Credentials::default()).await.unwrap();
        assert_eq!((greeting.width, greeting.height), (4, 2));
        assert_eq!(sent, b"RFB 003.003\n\x01");
    }

    #[tokio::test]
    async fn another_service_on_the_port_is_named() {
        let mut stream = tokio::io::join(&b"SSH-2.0-OpenSSH_9.9\r\n"[..], tokio::io::sink());
        let err = log_in(&mut stream, Credentials::default()).await.err();
        assert!(matches!(err, Some(Error::NotVnc)));
    }
}
