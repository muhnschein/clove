#![no_main]
use clove_core::{extension, metadata, pex};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = pex::PexMessage::parse(data) {
        assert!(message.added.len() + message.dropped.len() <= pex::MAX_PEX_PEERS);
    }
    let _ = metadata::MetadataMessage::parse(data);
    let _ = extension::Handshake::parse(data);
});
