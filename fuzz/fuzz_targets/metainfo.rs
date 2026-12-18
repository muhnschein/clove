#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(meta) = clove_core::metainfo::MetaInfo::parse(data) {
        assert!(!meta.pieces.is_empty());
        assert!(meta.piece_length > 0);
        assert!(meta.files.len() <= clove_core::metainfo::MAX_FILES);
        assert!(meta.pieces.len() <= clove_core::metainfo::MAX_PIECES as usize);
        assert!(
            meta.trackers.iter().map(Vec::len).sum::<usize>() <= clove_core::metainfo::MAX_TRACKERS
        );
        let sum: u64 = meta.files.iter().map(|f| f.length).sum();
        assert_eq!(sum, meta.total_length);
        let mut paths: Vec<&[String]> = meta.files.iter().map(|f| f.path.as_slice()).collect();
        paths.sort_unstable();
        for pair in paths.windows(2) {
            assert_ne!(pair[0], pair[1], "two files share a path");
            assert!(!pair[1].starts_with(pair[0]), "a file path is a directory");
        }
        for file in &meta.files {
            assert!(!file.path.is_empty());
            for part in &file.path {
                assert!(part != "." && part != ".." && !part.contains('/'));
                assert!(!part.contains('\0'));
                assert!(part.len() <= clove_core::metainfo::MAX_COMPONENT_BYTES);
            }
        }
        for tier in &meta.trackers {
            for url in tier {
                assert!(url.to_ascii_lowercase().contains(".i2p"));
                let params = clove_core::tracker::AnnounceParams {
                    info_hash: meta.info_hash.0,
                    peer_id: *b"-CV0001-fuzzfuzzfuzz",
                    uploaded: 0,
                    downloaded: 0,
                    left: 0,
                    event: clove_core::tracker::Event::Started,
                    numwant: 30,
                    our_dest_b64: "DESTINATION",
                };
                let (host, request) = clove_core::tracker::build_announce(url, &params)
                    .expect("metainfo kept a URL that build_announce refuses");

                let text = String::from_utf8(request.clone()).expect("ascii request");
                let head = text.split("\r\n\r\n").next().unwrap_or(&text);
                assert_eq!(
                    head.split("\r\n").count(),
                    4,
                    "the request grew a line: {head:?}"
                );
                assert!(!host.contains(['\r', '\n', ' ']), "host {host:?}");

                let logged = clove_core::tracker::announced_url(&host, &request);
                assert!(logged.contains("ip=<redacted>"), "{logged}");
                assert!(!logged.contains('\r') && !logged.contains('\n'), "{logged}");
            }
        }
    }
    let _ = clove_core::metainfo::MetaInfo::from_info_dict(data);
});
