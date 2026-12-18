#!/bin/sh
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
cloved="$root/target/debug/cloved"
clove="$root/target/debug/clove"
[ -x "$cloved" ] && [ -x "$clove" ] || {
    echo "router: build the binaries first (cargo build --workspace)" >&2
    exit 1
}

trace=no
[ "${1:-}" = "--trace" ] && trace=yes

command -v python3 >/dev/null 2>&1 || {
    echo "router: SKIP (python3 is not installed; it runs the fake bridge)"
    exit 0
}
if [ "$trace" = yes ] && ! command -v strace >/dev/null 2>&1; then
    echo "router: SKIP --trace (strace is not installed; apt install strace)"
    trace=no
fi

work=$(mktemp -d)
XDG_DATA_HOME="$work/data"
XDG_RUNTIME_DIR="$work/run"
XDG_CONFIG_HOME="$work/config"
export XDG_DATA_HOME XDG_RUNTIME_DIR XDG_CONFIG_HOME
mkdir -p "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/clove"

sam_pid=""
daemon_pid=""
cleanup() {
    [ -n "$daemon_pid" ] && kill "$daemon_pid" 2>/dev/null
    [ -n "$sam_pid" ] && kill "$sam_pid" 2>/dev/null
    rm -rf "$work"
}
trap cleanup EXIT

fail() {
    echo "router: FAIL: $*" >&2
    echo "--- daemon ---" >&2
    cat "$work/daemon.log" >&2 2>/dev/null
    echo "--- bridge ---" >&2
    cat "$work/sam.log" >&2 2>/dev/null
    exit 1
}

sam_port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')

info_hash=$(python3 - "$work/t.torrent" <<'PY'
import hashlib, sys
content = bytes(range(256)) * 64
pieces = hashlib.sha1(content).digest()
info = (b"d6:lengthi" + str(len(content)).encode() + b"e4:name9:trace.bin"
        + b"12:piece lengthi16384e6:pieces20:" + pieces + b"e")
open(sys.argv[1], "wb").write(
    b"d8:announce26:http://tracker.trace.i2p/a4:info" + info + b"e")
print(hashlib.sha1(info).hexdigest())
PY
)

printf 'sam_address 127.0.0.1:%s\n' "$sam_port" > "$XDG_CONFIG_HOME/clove/clove.conf"

python3 "$root/ci/fake-sam.py" "$sam_port" "$info_hash" "$work/announce.req" 2>"$work/sam.log" &
sam_pid=$!
sleep 0.5

if [ "$trace" = yes ]; then
    strace -D -f -qq -o "$work/trace.txt" -s 200 "$cloved" >"$work/daemon.log" 2>&1 &
else
    "$cloved" >"$work/daemon.log" 2>&1 &
fi
daemon_pid=$!

waited=0
while ! grep -q "router connected" "$work/daemon.log" 2>/dev/null; do
    waited=$((waited + 1))
    [ "$waited" -gt 200 ] && fail "the daemon never reported a connected router"
    sleep 0.1
done
echo "router: session up"

sed -n 's/^cloved: sandbox:/router: daemon sandbox:/p' "$work/daemon.log"

run() { timeout 20 "$clove" "$@" 2>/dev/null | tee -a "$work/cli.out"; }

run add "$work/t.torrent" >/dev/null || fail "could not add a torrent"

waited=0
while ! grep -q "serving a tracker announce" "$work/sam.log" 2>/dev/null; do
    waited=$((waited + 1))
    [ "$waited" -gt 300 ] && fail "no announce reached the tracker"
    sleep 0.1
done
echo "router: announce delivered"

status=$(run status) || fail "status failed"
case $status in
*connected*) ;;
*) fail "status does not report a connected router: $status" ;;
esac

for want in "SESSION CREATE" "STREAM FORWARD" "NAMING LOOKUP" "STREAM CONNECT"; do
    grep -q "$want" "$work/sam.log" || fail "the bridge never saw a $want"
done
echo "router: session, forward, lookup and connect all exercised"

waited=0
while ! grep -q "dialled the forward port" "$work/sam.log" 2>/dev/null; do
    waited=$((waited + 1))
    [ "$waited" -gt 300 ] && fail "the router's inbound forward was never accepted"
    sleep 0.1
done
echo "router: inbound forward accepted"

run list >/dev/null || fail "list failed"
run remove "$info_hash" --data >/dev/null || fail "could not remove the torrent"

marker=$(sed -n 's/^fake-sam: private marker: //p' "$work/sam.log" | head -n 1)
[ "${#marker}" -eq 48 ] || fail "the bridge did not print a private-key marker"
key_file=$(find "$XDG_DATA_HOME" -name destination.key | head -n 1)
[ -n "$key_file" ] || fail "the daemon did not persist its destination key"
grep -qF "$marker" "$key_file" || fail "destination.key does not carry the session's private key; the leak check is looking for nothing"
leaked=$(grep -rlF --exclude=destination.key "$marker" "$XDG_DATA_HOME" "$work/daemon.log" "$work/cli.out" "$work/announce.req" 2>/dev/null)
[ -z "$leaked" ] || fail "private key material found outside destination.key: $leaked"
echo "router: private key stayed in destination.key"

kill -TERM "$daemon_pid" 2>/dev/null
waited=0
while kill -0 "$daemon_pid" 2>/dev/null; do
    waited=$((waited + 1))
    if [ "$waited" -gt 100 ]; then
        kill -KILL "$daemon_pid" 2>/dev/null
        break
    fi
    sleep 0.1
done
daemon_pid=""
[ "$trace" = yes ] && sleep 1

if [ "$trace" = yes ]; then
    echo "router: --- post-init syscalls ---"
    python3 - "$work/trace.txt" <<'PY' || exit 1
"""Split the trace at the seccomp() that installs the filter and report the half
after it — which is exactly the set the allowlist must permit."""
import re, sys
from collections import Counter

lines = open(sys.argv[1], errors="replace").read().splitlines()
call = re.compile(r"^(?:\[pid\s+\d+\]\s*|\d+\s+)?([a-z0-9_]+)\(")

cut = next((i for i, l in enumerate(lines) if "seccomp(SECCOMP_SET_MODE_FILTER" in l), None)
if cut is None:
    print("router: FAIL: the filter was never installed in this trace", file=sys.stderr)
    sys.exit(1)

refused = re.compile(r"=\s*-1\s+(?:ENOSYS|EPERM)")

seen, denied = Counter(), Counter()
for line in lines[cut + 1:]:
    m = call.match(line)
    if not m:
        continue
    seen[m.group(1)] += 1
    if refused.search(line):
        denied[m.group(1)] += 1

for name, n in sorted(seen.items()):
    print(f"  {name:20} {n:7}")
print(f"  ({len(seen)} distinct, filter installed at trace line {cut})")

if denied:
    print(
        "router: FAIL: the filter refused calls the daemon actually makes: "
        + ", ".join(f"{n} x{c}" for n, c in sorted(denied.items())),
        file=sys.stderr,
    )
    print(
        "  Add them to ALLOWED in crates/cloved/src/sandbox.rs, with a reason, "
        "or widen the rule in argument_restricted() that refused the arguments, "
        "or stop making them.",
        file=sys.stderr,
    )
    sys.exit(1)
print("router: the filter permits every call the daemon made")
PY
fi

kill "$sam_pid" 2>/dev/null
wait "$sam_pid" 2>/dev/null
sam_pid=""
XDG_DATA_HOME="$work/offline"
mkdir -p "$XDG_DATA_HOME"
"$cloved" >>"$work/daemon.log" 2>&1 &
daemon_pid=$!
waited=0
until run status 2>/dev/null | grep -q "waiting-for-router"; do
    waited=$((waited + 1))
    [ "$waited" -gt 200 ] && fail "the daemon never reported waiting-for-router without a bridge"
    sleep 0.1
done
run add "magnet:?xt=urn:btih:$info_hash&tr=http%3A%2F%2Ftracker.trace.i2p%2Fa" >/dev/null || fail "could not add a magnet"
python3 "$root/ci/fake-sam.py" "$sam_port" "$info_hash" "$work/magnet.req" 2>>"$work/sam.log" &
sam_pid=$!
gets() { grep -c '^GET ' "$work/magnet.req" 2>/dev/null || echo 0; }
waited=0
until [ "$(gets)" -ge 1 ]; do
    waited=$((waited + 1))
    [ "$waited" -gt 1500 ] && fail "the magnet never announced once the bridge came up"
    sleep 0.1
done
grep -m 1 '^GET ' "$work/magnet.req" | grep -q '&event=started' ||
    fail "a magnet added while waiting for the router skipped event=started"
echo "router: magnet added offline announced started"
waited=0
until grep -q "magnet $info_hash round 2:" "$work/daemon.log"; do
    waited=$((waited + 1))
    [ "$waited" -gt 1500 ] && fail "the magnet fetch never ran a second round"
    sleep 0.1
done
[ "$(gets)" -eq 1 ] || fail "the magnet announced again before the tracker's interval"
echo "router: magnet honoured the tracker interval"

echo "router: ok"
