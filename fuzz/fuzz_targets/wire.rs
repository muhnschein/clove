#![no_main]
use clove_core::wire::{self, BLOCK_LEN, HANDSHAKE_LEN, Handshake, Message};
use libfuzzer_sys::fuzz_target;

const MAX_FRAME: u32 = BLOCK_LEN + 256;

fuzz_target!(|data: &[u8]| {
    let mut buf = [0u8; HANDSHAKE_LEN];
    let take = data.len().min(HANDSHAKE_LEN);
    buf[..take].copy_from_slice(&data[..take]);
    let _ = Handshake::parse(&buf);

    let mut allocating = std::io::Cursor::new(data);
    let mut reusing = std::io::Cursor::new(data);
    let mut body = Vec::new();
    loop {
        let owned = wire::read_frame(&mut allocating, MAX_FRAME);
        let filled = wire::read_frame_into(&mut reusing, MAX_FRAME, &mut body);
        let Ok(owned) = owned else {
            assert!(
                filled.is_err(),
                "read_frame stopped where read_frame_into kept going"
            );
            break;
        };
        assert!(
            filled.is_ok(),
            "read_frame_into stopped where read_frame kept going"
        );
        assert_eq!(
            owned, body,
            "a reused frame buffer disagreed with a fresh one"
        );

        let Ok(message) = Message::parse(&body) else {
            continue;
        };

        let frame = message.encode();
        let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        assert_eq!(
            declared as usize,
            frame.len() - 4,
            "length prefix disagrees with the body it frames: {message:?}"
        );
        let reparsed = Message::parse(&frame[4..]).expect("our own frame must parse");
        assert_eq!(reparsed, message, "round trip changed the message");
    }
});
