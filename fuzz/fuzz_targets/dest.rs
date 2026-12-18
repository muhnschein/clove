#![no_main]
use i2pnet::DestHash;
use i2pnet::addr::{
    base32_decode, base32_encode, destination_bytes, destination_len, i2p_base64_decode,
    i2p_base64_encode,
};
use libfuzzer_sys::fuzz_target;

const MIN_DESTINATION: usize = 384 + 3;

fuzz_target!(|data: &[u8]| {
    let b32 = base32_encode(data);
    assert_eq!(
        base32_decode(&b32).as_deref(),
        Some(data),
        "base32 round trip"
    );
    let b64 = i2p_base64_encode(data);
    assert_eq!(
        i2p_base64_decode(&b64).as_deref(),
        Some(data),
        "i2p base64 round trip"
    );

    if data.len() >= 32 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&data[..32]);
        let dest = DestHash(hash);
        assert_eq!(
            DestHash::from_b32(&dest.to_b32()),
            Some(dest),
            "b32 address round trip"
        );
    }

    let text = String::from_utf8_lossy(data);
    let _ = base32_decode(&text);
    let _ = i2p_base64_decode(&text);
    let _ = DestHash::from_b32(&text);

    if let Some(len) = destination_len(data) {
        assert!(len <= data.len(), "destination_len ran past the blob");
        assert!(len >= MIN_DESTINATION, "a destination cannot be that short");
    }

    if let Some(bytes) = destination_bytes(&text) {
        assert_eq!(
            destination_len(&bytes),
            Some(bytes.len()),
            "the truncated blob is not a destination"
        );
        assert!(bytes.len() >= MIN_DESTINATION);
        assert!(
            DestHash::from_b64_destination(&text).is_some(),
            "destination_bytes accepted what from_b64_destination refused"
        );
    } else {
        assert!(
            DestHash::from_b64_destination(&text).is_none(),
            "from_b64_destination accepted what destination_bytes refused"
        );
    }
});
