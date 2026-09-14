#!/bin/sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
# Which build to drive. The debug binaries by default, because that is what
# `cargo build --workspace` leaves and what every contributor has; CI's
# cross-libc job points this at a release directory to run the very binaries
# it is about to ship.
bindir="${CLOVE_BIN_DIR:-$root/target/debug}"
cloved="$bindir/cloved"
clove="$bindir/clove"
[ -x "$cloved" ] && [ -x "$clove" ] || {
    echo "chaos: no cloved/clove in $bindir (cargo build --workspace)" >&2
    exit 1
}

CYCLES=${CHAOS_CYCLES:-12}

work=$(mktemp -d)
XDG_DATA_HOME="$work/data"
XDG_RUNTIME_DIR="$work/run"
XDG_CONFIG_HOME="$work/config"
export XDG_DATA_HOME XDG_RUNTIME_DIR XDG_CONFIG_HOME
mkdir -p "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/clove"
printf 'sam_address 127.0.0.1:1\n' > "$XDG_CONFIG_HOME/clove/clove.conf"
state="$XDG_DATA_HOME/clove/state"
daemon_pid=""
churn_pid=""

cleanup() {
    [ -n "$churn_pid" ] && kill "$churn_pid" 2>/dev/null
    [ -n "$daemon_pid" ] && kill -9 "$daemon_pid" 2>/dev/null
    [ -d "$state" ] && chmod u+w "$state" 2>/dev/null
    rm -rf "$work"
}
trap cleanup EXIT

fail() {
    echo "chaos: FAIL: $*" >&2
    exit 1
}

run() {
    timeout 20 "$clove" "$@"
}

start_daemon() {
    "$cloved" >>"$work/daemon.log" 2>&1 &
    daemon_pid=$!
    i=0
    until timeout 5 "$clove" status >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -gt 200 ] && fail "daemon never answered (log: $(tail -5 "$work/daemon.log"))"
        kill -0 "$daemon_pid" 2>/dev/null || fail "daemon exited on start (log: $(tail -5 "$work/daemon.log"))"
        sleep 0.05
    done
}

python3 - "$work/chaos.torrent" <<'PY'
import hashlib, sys

content = b"clove chaos test content\n" * 3
name = b"chaos.txt"
piece_length = 16384
info = (
    b"d6:lengthi" + str(len(content)).encode() + b"e"
    b"4:name" + str(len(name)).encode() + b":" + name +
    b"12:piece lengthi" + str(piece_length).encode() + b"e"
    b"6:pieces20:" + hashlib.sha1(content).digest() + b"e"
)
with open(sys.argv[1], "wb") as handle:
    handle.write(b"d4:info" + info + b"e")
PY

echo "chaos: seeding a torrent"
start_daemon
added=$(run add "$work/chaos.torrent") || fail "add failed"
info_hash=$(printf '%s' "$added" | awk '{print $2}')
[ -n "$info_hash" ] || fail "add printed no info-hash"

echo "chaos: $CYCLES SIGKILL cycles during state writes"
cycle=1
while [ "$cycle" -le "$CYCLES" ]; do
    (
        while :; do
            timeout 5 "$clove" pause "$info_hash" >/dev/null 2>&1
            timeout 5 "$clove" resume "$info_hash" >/dev/null 2>&1
            timeout 5 "$clove" priorities "$info_hash" 1 >/dev/null 2>&1
        done
    ) &
    churn_pid=$!

    sleep "0.$((cycle % 5 + 1))"
    kill -9 "$daemon_pid" 2>/dev/null
    wait "$daemon_pid" 2>/dev/null || true
    kill -0 "$daemon_pid" 2>/dev/null && fail "the SIGKILL missed the daemon (pid $daemon_pid is still alive)"
    daemon_pid=""
    kill "$churn_pid" 2>/dev/null || true
    wait "$churn_pid" 2>/dev/null || true
    churn_pid=""

    start_daemon
    listing=$(run list) || fail "cycle $cycle: list failed after SIGKILL"
    case "$listing" in
    *"chaos.txt"*) ;;
    *) fail "cycle $cycle: torrent lost after SIGKILL: $listing" ;;
    esac
    case "$(tail -20 "$work/daemon.log")" in
    *"skipping"*) fail "cycle $cycle: daemon refused its own state file: $(grep skipping "$work/daemon.log" | tail -1)" ;;
    *) ;;
    esac
    cycle=$((cycle + 1))
done

echo "chaos: restart ignores leftover temporaries"
kill "$daemon_pid" 2>/dev/null
wait "$daemon_pid" 2>/dev/null || true
daemon_pid=""
printf 'this is not bencode' >"$state/$info_hash.resume.tmp"
printf 'neither is this' >"$state/$info_hash.torrent.tmp"
printf 'd' >"$state/0000000000000000000000000000000000000000.torrent"
start_daemon
listing=$(run list) || fail "list failed with leftover temporaries present"
case "$listing" in
*"chaos.txt"*) ;;
*) fail "torrent lost when temporaries were present: $listing" ;;
esac
grep -q "skipping" "$work/daemon.log" || fail "a corrupt state file was not reported"
rm -f "$state"/*.tmp "$state/0000000000000000000000000000000000000000.torrent"

if [ "$(id -u)" = "0" ]; then
    echo "chaos: SKIP unwritable-state test (running as root; permissions are not enforced)"
else
    echo "chaos: unwritable state directory"
    torrent_state() {
        run show "$info_hash" --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["state"])'
    }
    refused_while_unwritable() {
        command=$1
        cp "$state/$info_hash.resume" "$work/resume.before"
        chmod u-w "$state"
        set +e
        run "$command" "$info_hash" >/dev/null 2>"$work/refused.err"
        code=$?
        set -e
        chmod u+w "$state"
        refused=$(cat "$work/refused.err")
        [ "$code" -eq 1 ] || fail "$command exited $code, not 1, while the state directory was unwritable: $refused"
        grep -q '500.*Permission denied' "$work/refused.err" || fail "$command did not fail on the state write: $refused"
        kill -0 "$daemon_pid" 2>/dev/null || fail "daemon died when the state directory became unwritable"
        run status >/dev/null || fail "daemon stopped answering after a failed state write"
        cmp -s "$work/resume.before" "$state/$info_hash.resume" || fail "resume file changed while writes were failing"
    }

    run resume "$info_hash" >/dev/null || fail "resume failed with a writable state directory"
    running=$(torrent_state)
    [ "$running" != "paused" ] || fail "resume left the torrent paused"
    refused_while_unwritable pause
    [ "$(torrent_state)" = "$running" ] || fail "a failed pause changed the live state to $(torrent_state)"

    run pause "$info_hash" >/dev/null || fail "pause failed with a writable state directory"
    refused_while_unwritable resume
    [ "$(torrent_state)" = "paused" ] || fail "a failed resume left the torrent $(torrent_state)"

    kill "$daemon_pid" 2>/dev/null
    wait "$daemon_pid" 2>/dev/null || true
    daemon_pid=""
    start_daemon
    listing=$(run list) || fail "list failed after the unwritable-directory episode"
    case "$listing" in
    *"chaos.txt"*) ;;
    *) fail "torrent lost after failed writes: $listing" ;;
    esac
    [ "$(torrent_state)" = "paused" ] || fail "after a restart the torrent is $(torrent_state), not paused"
fi

echo "chaos: ok"
