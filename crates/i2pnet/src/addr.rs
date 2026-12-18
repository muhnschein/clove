use sha2::{Digest, Sha256};

use crate::DestHash;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const I2P_B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";

impl DestHash {
    #[must_use]
    pub fn to_b32(&self) -> String {
        let mut s = base32_encode(&self.0);
        s.push_str(".b32.i2p");
        s
    }

    #[must_use]
    pub fn from_b32(text: &str) -> Option<DestHash> {
        let label = text.trim().strip_suffix(".b32.i2p").unwrap_or(text.trim());
        let bytes = base32_decode(label)?;
        let hash: [u8; 32] = bytes.try_into().ok()?;
        Some(DestHash(hash))
    }

    #[must_use]
    pub fn from_b64_destination(dest: &str) -> Option<DestHash> {
        let bytes = destination_bytes(dest)?;
        Some(DestHash(Sha256::digest(&bytes).into()))
    }
}

const CERT_OFFSET: usize = 384;

const CERT_HEADER: usize = 3;

#[must_use]
pub fn destination_bytes(dest: &str) -> Option<Vec<u8>> {
    let body: String = dest
        .trim()
        .chars()
        .take_while(|&c| c == '=' || I2P_B64_ALPHABET.contains(&(c as u8)))
        .collect();
    let mut bytes = i2p_base64_decode(&body)?;
    let len = destination_len(&bytes)?;
    bytes.truncate(len);
    Some(bytes)
}

#[must_use]
pub fn destination_len(blob: &[u8]) -> Option<usize> {
    let header_end = CERT_OFFSET + CERT_HEADER;
    if blob.len() < header_end {
        return None;
    }
    let payload = usize::from(u16::from_be_bytes([
        blob[CERT_OFFSET + 1],
        blob[CERT_OFFSET + 2],
    ]));
    let total = header_end.checked_add(payload)?;
    (blob.len() >= total).then_some(total)
}

#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(char::from(B32_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(char::from(B32_ALPHABET[idx]));
    }
    out
}

#[must_use]
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let val = u32::try_from(B32_ALPHABET.iter().position(|&a| a == c)?).ok()?;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[must_use]
pub fn i2p_base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(I2P_B64_ALPHABET[(n >> 18) as usize & 0x3f]));
        out.push(char::from(I2P_B64_ALPHABET[(n >> 12) as usize & 0x3f]));
        if chunk.len() > 1 {
            out.push(char::from(I2P_B64_ALPHABET[(n >> 6) as usize & 0x3f]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(I2P_B64_ALPHABET[n as usize & 0x3f]));
        } else {
            out.push('=');
        }
    }
    out
}

#[must_use]
pub fn i2p_base64_decode(s: &str) -> Option<Vec<u8>> {
    let symbols: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    if symbols.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(symbols.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for c in symbols {
        let val = u32::try_from(I2P_B64_ALPHABET.iter().position(|&a| a == c)?).ok()?;
        buffer = (buffer << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn dest_blob(fill: u8, cert_payload: &[u8], extra: usize) -> Vec<u8> {
        let mut blob = vec![fill; CERT_OFFSET];
        blob.push(0x05);
        let len = u16::try_from(cert_payload.len()).expect("small cert");
        blob.extend_from_slice(&len.to_be_bytes());
        blob.extend_from_slice(cert_payload);
        blob.extend(std::iter::repeat_n(0xAA, extra));
        blob
    }

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "my");
        assert_eq!(base32_encode(b"fo"), "mzxq");
        assert_eq!(base32_encode(b"foo"), "mzxw6");
        assert_eq!(base32_encode(b"foob"), "mzxw6yq");
        assert_eq!(base32_encode(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn base32_round_trips() {
        for input in [&b""[..], b"f", b"foobar", &[0u8; 32], &[0xFF; 32]] {
            let encoded = base32_encode(input);
            assert_eq!(base32_decode(&encoded).unwrap(), input, "input {input:?}");
        }
        assert!(base32_decode("MZXW6").is_none(), "uppercase not accepted");
        assert!(base32_decode("0189").is_none(), "0/1/8/9 not in alphabet");
    }

    #[test]
    fn i2p_base64_known_vector() {
        assert_eq!(i2p_base64_decode("SGVsbG8=").unwrap(), b"Hello");
    }

    #[test]
    fn i2p_base64_round_trips_and_uses_i2p_alphabet() {
        let data = [0xFBu8, 0xFF, 0xBF, 0x00, 0x10, 0x83];
        let encoded = i2p_base64_encode(&data);
        assert!(
            encoded.contains('-') || encoded.contains('~'),
            "uses I2P alphabet"
        );
        assert!(!encoded.contains('+') && !encoded.contains('/'));
        assert_eq!(i2p_base64_decode(&encoded).unwrap(), data);
        assert!(i2p_base64_decode("ab+d").is_none());
    }

    #[test]
    fn i2p_base64_refuses_what_it_cannot_have_encoded() {
        assert!(i2p_base64_decode("A").is_none());
        assert!(i2p_base64_decode("A===").is_none());
        assert_eq!(i2p_base64_decode("").unwrap(), Vec::<u8>::new());

        let one = i2p_base64_encode(&[0xFF]);
        assert_eq!(i2p_base64_decode(&one).unwrap(), vec![0xFF]);
        let mut lax = one.clone().into_bytes();
        let last = lax
            .iter()
            .rposition(|&b| b != b'=')
            .expect("a symbol to bump");
        let idx = I2P_B64_ALPHABET
            .iter()
            .position(|&a| a == lax[last])
            .expect("in alphabet");
        lax[last] = I2P_B64_ALPHABET[idx + 1];
        let lax = String::from_utf8(lax).expect("ascii");
        assert_ne!(lax, one);
        assert!(
            i2p_base64_decode(&lax).is_none(),
            "{lax} decoded despite spare bits the encoder never sets"
        );

        for len in [1usize, 2, 3, 4, 5, 48, 387] {
            let data = vec![0x5A; len];
            let text = i2p_base64_encode(&data);
            assert_eq!(i2p_base64_decode(&text).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn dest_hash_to_b32() {
        let hash = DestHash([0x11; 32]);
        let addr = hash.to_b32();
        assert!(addr.ends_with(".b32.i2p"));
        let label = addr.strip_suffix(".b32.i2p").unwrap();
        assert_eq!(label.len(), 52);
        assert_eq!(base32_decode(label).unwrap(), hash.0);
    }

    #[test]
    fn dest_hash_b32_round_trips() {
        let hash = DestHash([0xA5; 32]);
        let addr = hash.to_b32();
        assert_eq!(DestHash::from_b32(&addr), Some(hash));
        let label = addr.strip_suffix(".b32.i2p").unwrap();
        assert_eq!(DestHash::from_b32(label), Some(hash));
        assert_eq!(DestHash::from_b32(&format!(" {addr}\n")), Some(hash));
        assert!(DestHash::from_b32("abc").is_none());
        assert!(DestHash::from_b32(&"A".repeat(52)).is_none());
    }

    #[test]
    fn a_sam_destination_field_is_a_private_key_blob_and_is_cut_to_its_destination() {
        let cert = [0x00, 0x07, 0x00, 0x00];
        let blob = dest_blob(0x42, &cert, 288);
        assert_eq!(blob.len(), 679, "the shape i2pd returned");

        let dest_len = destination_len(&blob).expect("a destination is in there");
        assert_eq!(
            dest_len, 391,
            "384 key bytes + 3 cert header + 4 cert payload"
        );

        let b64 = i2p_base64_encode(&blob);
        let cut = destination_bytes(&b64).expect("parses");
        assert_eq!(cut.len(), dest_len);
        assert_eq!(cut, blob[..dest_len], "the private half is dropped");

        assert_eq!(
            DestHash::from_b64_destination(&b64).unwrap(),
            DestHash(Sha256::digest(&blob[..dest_len]).into())
        );
        assert_ne!(
            DestHash::from_b64_destination(&b64).unwrap(),
            DestHash(Sha256::digest(&blob).into()),
            "hashing the private keys too is the bug this test exists for"
        );
    }

    #[test]
    fn destination_length_comes_from_the_certificate_not_a_constant() {
        assert_eq!(destination_len(&dest_blob(1, &[], 0)), Some(387));
        assert_eq!(destination_len(&dest_blob(1, &[0; 4], 0)), Some(391));
        assert_eq!(destination_len(&dest_blob(1, &[0; 64], 999)), Some(451));

        assert_eq!(destination_len(&[0u8; 386]), None);
        assert_eq!(destination_len(&[]), None);
        let mut truncated = dest_blob(1, &[0; 64], 0);
        truncated.truncate(400);
        assert_eq!(destination_len(&truncated), None);
        assert!(DestHash::from_b64_destination(&i2p_base64_encode(&[0x42; 48])).is_none());
    }

    #[test]
    fn dest_hash_from_b64_matches_sha256() {
        let dest_bytes = dest_blob(0x42, &[0x00, 0x07, 0x00, 0x00], 0);
        let b64 = i2p_base64_encode(&dest_bytes);
        let expected = DestHash(Sha256::digest(&dest_bytes).into());
        assert_eq!(DestHash::from_b64_destination(&b64).unwrap(), expected);

        let with_suffix = format!("{b64}\n");
        assert_eq!(
            DestHash::from_b64_destination(&with_suffix).unwrap(),
            expected
        );

        assert!(DestHash::from_b64_destination("").is_none());
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::tests::dest_blob;
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap_or(0)
        }
    }

    #[test]
    fn b32_labels_of_the_wrong_length_are_refused() {
        let valid = DestHash([0x42; 32]).to_b32();
        let label = valid.strip_suffix(".b32.i2p").expect("suffix");
        assert_eq!(label.len(), 52, "32 bytes is 52 base32 characters");
        assert!(DestHash::from_b32(&valid).is_some());
        assert!(DestHash::from_b32(label).is_some());

        assert!(DestHash::from_b32(&label[..51]).is_none());
        assert!(DestHash::from_b32(&format!("{label}a")).is_none());
        assert!(DestHash::from_b32("").is_none());
        assert!(DestHash::from_b32(".b32.i2p").is_none());
    }

    #[test]
    fn b32_rejects_everything_outside_its_alphabet() {
        let label: String = DestHash([7; 32])
            .to_b32()
            .strip_suffix(".b32.i2p")
            .expect("suffix")
            .to_owned();
        for bad in ['A', 'Z', '0', '1', '8', '9', '=', '.', '/', ' ', '\n'] {
            let mut mutated = label.clone();
            mutated.replace_range(10..11, &bad.to_string());
            assert!(
                DestHash::from_b32(&mutated).is_none(),
                "{bad:?} was accepted in a b32 label"
            );
        }
        assert!(DestHash::from_b32("é".repeat(52).as_str()).is_none());
    }

    #[test]
    fn the_b32_suffix_is_stripped_once_and_only_at_the_end() {
        let hash = DestHash([0x99; 32]);
        let label = hash.to_b32();
        assert_eq!(DestHash::from_b32(&label), Some(hash));
        assert_eq!(DestHash::from_b32(&format!("  {label}  ")), Some(hash));
        assert!(DestHash::from_b32(&format!("{label}.b32.i2p")).is_none());
    }

    #[test]
    fn base64_destinations_reject_the_standard_alphabet() {
        let dest = i2p_base64_encode(&dest_blob(0xFB, &[0x00, 0x07, 0x00, 0x00], 0));
        assert!(DestHash::from_b64_destination(&dest).is_some());
        assert!(i2p_base64_decode("+").is_none());
        assert!(i2p_base64_decode("/").is_none());
        assert!(i2p_base64_decode(&dest.replace('-', "+")).is_none() || !dest.contains('-'));
    }

    #[test]
    fn an_empty_or_unparseable_destination_is_none_not_a_hash_of_nothing() {
        assert!(DestHash::from_b64_destination("").is_none());
        assert!(DestHash::from_b64_destination("   ").is_none());
        assert!(DestHash::from_b64_destination("====").is_none());
        assert!(DestHash::from_b64_destination(".i2p").is_none());
        assert!(DestHash::from_b64_destination("\n\n").is_none());
    }

    #[test]
    fn destination_parsing_stops_at_the_first_foreign_character() {
        let dest = i2p_base64_encode(&dest_blob(0x11, &[0x00, 0x07, 0x00, 0x00], 0));
        let expected = DestHash::from_b64_destination(&dest).expect("plain destination");
        for suffix in [
            " FROM_PORT=0 TO_PORT=0",
            ".b32.i2p",
            "\r\n",
            " garbage",
            "\u{0}trailing",
        ] {
            assert_eq!(
                DestHash::from_b64_destination(&format!("{dest}{suffix}")),
                Some(expected),
                "suffix {suffix:?} changed the identity"
            );
        }
    }

    #[test]
    fn mutating_a_real_address_never_panics_and_never_lies() {
        let mut rng = Rng(0x5EED_1234_ABCD_0001);
        let hash = DestHash([0x5A; 32]);
        let b32 = hash.to_b32();
        let b64 = i2p_base64_encode(&[0x33; 387]);

        for round in 0..20_000u32 {
            let seed = &if round % 2 == 0 {
                b32.clone()
            } else {
                b64.clone()
            };
            let mut bytes = seed.clone().into_bytes();
            if bytes.is_empty() {
                continue;
            }
            match rng.below(3) {
                0 => {
                    let at = rng.below(bytes.len());
                    bytes[at] = u8::try_from(rng.below(256)).unwrap_or(0);
                }
                1 => {
                    let at = rng.below(bytes.len());
                    bytes.truncate(at);
                }
                _ => {
                    let at = rng.below(bytes.len());
                    bytes.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let from32 = DestHash::from_b32(text);
            let from64 = DestHash::from_b64_destination(text);
            if let Some(h) = from32 {
                let canonical = h.to_b32();
                let label = text.trim().strip_suffix(".b32.i2p").unwrap_or(text.trim());
                assert_eq!(
                    canonical.strip_suffix(".b32.i2p").expect("suffix"),
                    label,
                    "round {round}: {text:?} parsed but does not re-encode"
                );
            }
            if let Some(h) = from64 {
                assert_ne!(h.0, [0u8; 32], "round {round}: all-zero hash from {text:?}");
            }
        }
    }
}
