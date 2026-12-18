#![no_main]
use libfuzzer_sys::fuzz_target;

fn steers_the_reader(c: char) -> bool {
    matches!(
        c,
        '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let out = clove_core::text::scrub(&text);

    assert_eq!(
        out.chars().count(),
        text.chars().count(),
        "scrub changed the length"
    );
    for c in out.chars() {
        assert!(!c.is_control(), "a control character survived: {c:?}");
        assert!(
            !steers_the_reader(c),
            "a reader-steering character survived: {c:?}"
        );
    }
    assert_eq!(
        clove_core::text::scrub(&out),
        out,
        "scrub is not idempotent"
    );

    let bounded = clove_core::text::scrub_bounded(&text, 16);
    assert!(
        bounded.chars().count() <= 17,
        "scrub_bounded exceeded its cap"
    );
    for c in bounded.chars() {
        assert!(!c.is_control() && !steers_the_reader(c), "{c:?} survived");
    }
});
