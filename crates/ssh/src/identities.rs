//! The keys of the SSH agent. The program reads the list itself, because `russh` gives up the whole
//! list at the first key of a type it does not know (e.g. `ssh-ed448` in gpg-agent), and with it the
//! keys that would work.

use russh::keys::agent::client::AgentClient;
use russh::keys::key::parse_public_key;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Certificate, Error, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::DynAgent;

/// Message numbers of the agent protocol.
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
/// Longest answer, the same as in `russh` and OpenSSH.
const MAX_ANSWER: usize = 256 * 1024;

/// Identity from the agent: an ordinary key or an OpenSSH certificate.
pub(crate) enum AgentKey {
    Key(PublicKey),
    Cert(Box<Certificate>),
}

/// Keys of the agent (ordinary keys first, then certificates) and the number of the ones that the
/// program cannot read. The agent comes back for signing.
pub(crate) async fn list(agent: DynAgent) -> Result<(DynAgent, Vec<AgentKey>, usize), Error> {
    let mut stream = agent.into_inner();
    let answer = ask(&mut stream).await?;
    let (keys, unknown) = read(&answer).ok_or(Error::AgentProtocolError)?;
    Ok((AgentClient::connect(stream), keys, unknown))
}

async fn ask<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Result<Vec<u8>, Error> {
    s.write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES]).await?;
    s.flush().await?;
    let len = s.read_u32().await? as usize;
    if len > MAX_ANSWER {
        return Err(Error::AgentProtocolError);
    }
    let mut answer = vec![0; len];
    s.read_exact(&mut answer).await?;
    Ok(answer)
}

/// `None`: the answer is damaged. Any other answer than a list means no keys (a refusal).
fn read(answer: &[u8]) -> Option<(Vec<AgentKey>, usize)> {
    let Some((&IDENTITIES_ANSWER, rest)) = answer.split_first() else {
        return Some((Vec::new(), 0));
    };
    let (count, mut rest) = rest.split_first_chunk::<4>()?;
    let (mut keys, mut certs, mut unknown) = (Vec::new(), Vec::new(), 0);
    for _ in 0..u32::from_be_bytes(*count) {
        let key = parse_public_key(string(&mut rest)?);
        let _comment = string(&mut rest)?;
        match key {
            Ok(key) => match key.key_data() {
                KeyData::Certificate(c) => certs.push(AgentKey::Cert(c.clone())),
                _ => keys.push(AgentKey::Key(key)),
            },
            Err(_) => unknown += 1,
        }
    }
    keys.append(&mut certs);
    Some((keys, unknown))
}

/// Takes a string with its length in front off `rest`.
fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let (text, tail) = tail.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    *rest = tail;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(out: &mut Vec<u8>, text: &[u8]) {
        out.extend(u32::try_from(text.len()).unwrap().to_be_bytes());
        out.extend(text);
    }

    fn blob(kind: &str, key: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        put(&mut b, kind.as_bytes());
        put(&mut b, key);
        b
    }

    fn answer(blobs: &[Vec<u8>]) -> Vec<u8> {
        let mut a = vec![IDENTITIES_ANSWER];
        a.extend(u32::try_from(blobs.len()).unwrap().to_be_bytes());
        for b in blobs {
            put(&mut a, b);
            put(&mut a, b"comment");
        }
        a
    }

    #[test]
    fn a_key_of_an_unknown_type_does_not_hide_the_others() {
        let good = blob("ssh-ed25519", &[7; 32]);
        let list = answer(&[blob("ssh-ed448", &[1; 57]), good.clone(), good]);
        let (keys, unknown) = read(&list).unwrap();
        assert_eq!((keys.len(), unknown), (2, 1));
        // A refusal (SSH_AGENT_FAILURE) and an empty answer mean no keys.
        for refused in [&[5u8][..], &[]] {
            assert!(read(refused).is_some_and(|(k, n)| k.is_empty() && n == 0));
        }
        // An answer cut anywhere is damaged and does not panic.
        for end in 1..list.len() {
            assert!(read(&list[..end]).is_none(), "{end}");
        }
    }
}
