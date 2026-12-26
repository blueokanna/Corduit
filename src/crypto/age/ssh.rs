//! Bounded decoder for single-key, unencrypted openssh-key-v1 documents.
use super::{KeyPair, Secret, ct_eq, openssh};
use alloc::vec::Vec;

pub(super) const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
pub(super) const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const TYPE: &[u8] = b"ssh-ed25519";

fn decode(pem: &str) -> Option<Secret<Vec<u8>>> {
    if pem.len() > 16 * 1024 {
        return None;
    }
    let mut lines = pem.lines();
    if lines.next()? != BEGIN || lines.next_back()? != END {
        return None;
    }
    // Allocate once so that reallocations cannot leave copies of the seed.
    let mut out = Secret(Vec::with_capacity(pem.len() / 4 * 3));
    let (mut bits, mut count, mut padding) = (0u16, 0u8, 0u8);
    for line in lines {
        if line.is_empty() {
            return None;
        }
        for c in line.bytes() {
            let value = match c {
                b'=' if padding < 2 => {
                    padding += 1;
                    continue;
                }
                _ if padding != 0 => return None,
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            bits = (bits << 6) | u16::from(value);
            count += 6;
            if count >= 8 {
                count -= 8;
                out.0.push((bits >> count) as u8);
            }
        }
    }
    (count == 2 * padding && bits & ((1 << count) - 1) == 0).then_some(out)
}

fn word(input: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(input.split_off(..4)?.try_into().ok()?))
}

fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(word(input)?).ok()?;
    input.split_off(..len)
}

pub(super) fn parse(pem: &str) -> Option<KeyPair> {
    let bytes = decode(pem)?;
    parse_binary(&bytes.0)
}

fn parse_binary(bytes: &[u8]) -> Option<KeyPair> {
    let mut doc = bytes.strip_prefix(b"openssh-key-v1\0")?;
    if field(&mut doc)? != b"none"
        || field(&mut doc)? != b"none"
        || !field(&mut doc)?.is_empty()
        || word(&mut doc)? != 1
    {
        return None;
    }
    let mut public = field(&mut doc)?;
    let mut private = field(&mut doc)?;
    if !doc.is_empty() || !private.len().is_multiple_of(8) || field(&mut public)? != TYPE {
        return None;
    }
    let key = field(&mut public)?;
    if !public.is_empty()
        || key.len() != 32
        || word(&mut private)? != word(&mut private)?
        || field(&mut private)? != TYPE
        || field(&mut private)? != key
    {
        return None;
    }
    let secret = field(&mut private)?;
    let (seed, copy) = secret.split_first_chunk::<32>()?;
    let _comment = field(&mut private)?;
    if !ct_eq(copy, key)
        || private.len() >= 8
        || !private.iter().copied().eq(1..=private.len() as u8)
    {
        return None;
    }
    let derived = super::dh::ed25519_public(seed);
    ct_eq(&derived, key).then(|| openssh(seed, &derived))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::age::Algorithm;

    #[test]
    fn imports_crlf_and_rejects_corrupt_or_truncated_documents() {
        let pair = KeyPair::from_seed(Algorithm::Ed25519, &[19; 32]);
        let pem = pair.expose_identity();
        let imported = KeyPair::parse_identity(&pem.replace('\n', "\r\n")).unwrap();
        assert_eq!(imported.recipient(), pair.recipient());
        assert!(parse(&pem.repeat(2)).is_none());
        assert!(parse(&pem.replace(END, "=\n-----END OPENSSH PRIVATE KEY-----")).is_none());
        let mut raw = decode(pem).unwrap();
        for n in 0..raw.0.len() {
            assert!(parse_binary(&raw.0[..n]).is_none());
        }
        // Empty comment, so every single-byte change invalidates at least one check.
        for i in 0..raw.0.len() {
            raw.0[i] ^= 0x80;
            assert!(parse_binary(&raw.0).is_none(), "offset {i}");
            raw.0[i] ^= 0x80;
        }
    }
}
