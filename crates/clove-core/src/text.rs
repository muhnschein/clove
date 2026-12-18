#[must_use]
pub fn scrub(text: &str) -> String {
    text.chars().map(scrub_char).collect()
}

#[must_use]
pub fn scrub_bounded(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).map(scrub_char).collect();
    if text.chars().nth(max_chars).is_some() {
        out.push('…');
    }
    out
}

fn scrub_char(c: char) -> char {
    match c {
        c if c.is_control() => '.',
        '\u{ad}'
        | '\u{61c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}' => '.',
        c => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_go() {
        assert_eq!(scrub("a\tb\nc\r\n"), "a.b.c..");
        assert_eq!(scrub("\u{1b}[2J"), ".[2J");
        assert_eq!(scrub("\u{1b}]0;title\u{7}"), ".]0;title.");
        for c in ['\u{0}', '\u{7f}', '\u{80}', '\u{9b}'] {
            assert_eq!(scrub(&c.to_string()), ".", "{c:?} survived");
        }
    }

    #[test]
    fn bidi_overrides_go() {
        assert_eq!(scrub("safe\u{202e}gnp.exe"), "safe.gnp.exe");
        for c in [
            '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            assert_eq!(scrub(&c.to_string()), ".", "{c:?} survived");
        }
    }

    #[test]
    fn format_characters_go() {
        assert_eq!(scrub("safe\u{200b}.exe"), "safe..exe");
        assert_eq!(scrub("\u{feff}name"), ".name");
        let ranges: [(u32, u32); 13] = [
            (0xad, 0xad),
            (0x61c, 0x61c),
            (0x180e, 0x180e),
            (0x200b, 0x200f),
            (0x2028, 0x2029),
            (0x202a, 0x202e),
            (0x2060, 0x2064),
            (0x2066, 0x206f),
            (0xfe00, 0xfe0f),
            (0xfeff, 0xfeff),
            (0xfff9, 0xfffb),
            (0xe0000, 0xe007f),
            (0x200e, 0x200f),
        ];
        for (lo, hi) in ranges {
            for code in lo..=hi {
                let c = char::from_u32(code).unwrap();
                assert_eq!(scrub(&c.to_string()), ".", "U+{code:04X} survived");
            }
        }
        for c in [
            '\u{ac}',
            '\u{ae}',
            '\u{61b}',
            '\u{61d}',
            '\u{180d}',
            '\u{180f}',
            '\u{200a}',
            '\u{2010}',
            '\u{2027}',
            '\u{202f}',
            '\u{205f}',
            '\u{2065}',
            '\u{2070}',
            '\u{fdff}',
            '\u{fe10}',
            '\u{fefe}',
            '\u{ff00}',
            '\u{fff8}',
            '\u{fffc}',
            '\u{e0080}',
        ] {
            assert_eq!(scrub(&c.to_string()), c.to_string(), "{c:?} was scrubbed");
        }
    }

    #[test]
    fn ordinary_text_is_untouched() {
        for ok in [
            "plain-name_1.0.iso",
            "café",
            "日本語のファイル",
            "Ünïcödé",
            "a b c",
            "",
        ] {
            assert_eq!(scrub(ok), ok, "{ok:?} was altered");
        }
    }

    #[test]
    fn bounded_truncates_and_says_so() {
        assert_eq!(scrub_bounded("short", 10), "short");
        assert_eq!(scrub_bounded("abcde", 5), "abcde");
        assert_eq!(scrub_bounded("abcdef", 5), "abcde…");
        let wide = "é".repeat(10);
        assert_eq!(scrub_bounded(&wide, 10), wide);
        assert_eq!(scrub_bounded(&wide, 4), "ééét…".replace('t', "é"));
        assert_eq!(scrub_bounded("a\u{1b}bcdef", 3), "a.b…");
        assert_eq!(scrub_bounded("abc", 0), "…");
        assert_eq!(scrub_bounded("", 0), "");
    }

    #[test]
    fn the_i2pnet_scrubber_agrees_on_every_character() {
        let disagree: Vec<char> = (0..=0x10_FFFF_u32)
            .filter_map(char::from_u32)
            .filter(|&c| super::scrub_char(c) != i2pnet::sam::scrub_char(c))
            .collect();
        assert!(
            disagree.is_empty(),
            "text::scrub and i2pnet::sam::scrub_char disagree on {} characters, first {:?}",
            disagree.len(),
            disagree.first()
        );
    }
}
