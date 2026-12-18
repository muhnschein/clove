#![no_main]
use clove_core::tracker::{
    AnnounceState, MAX_ANNOUNCE_INTERVAL, MIN_ANNOUNCE_INTERVAL, parse_response,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(response) = parse_response(data) {
        let mut state = AnnounceState::new();
        let now = 1_000_000u64;
        let sent = state.next_event(false);
        state.on_success(now, response.interval, sent);
        assert!(!state.due(now + MIN_ANNOUNCE_INTERVAL.as_secs() - 1));
        assert!(state.due(now + MAX_ANNOUNCE_INTERVAL.as_secs()));
        let mut with_min = AnnounceState::new();
        with_min.on_success_with_min(now, response.interval, response.min_interval, sent);
        assert!(!with_min.due(now + MIN_ANNOUNCE_INTERVAL.as_secs() - 1));
        assert!(with_min.due(now + MAX_ANNOUNCE_INTERVAL.as_secs()));
    }
});
