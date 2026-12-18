#!/bin/sh
set -u

root=$(cd "$(dirname "$0")/.." && pwd)

analyze_trace() {
    trace_file=$1
    python3 - "$trace_file" <<'PY'
import ctypes, errno, os, re, signal, sys
from collections import Counter


def unavailable_outside(number):
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        signal.alarm(5)
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.syscall(ctypes.c_long(number), *[ctypes.c_long(-1)] * 6)
        os.write(write, str(ctypes.get_errno() if result == -1 else 0).encode())
        os._exit(0)
    os.close(write)
    with os.fdopen(read) as pipe:
        reported = pipe.read()
    os.waitpid(pid, 0)
    return reported == str(errno.ENOSYS)


lines = open(sys.argv[1], errors="replace").read().splitlines()
call = re.compile(
    r"^(?:\[pid\s+\d+\]\s*|\d+\s+)?\[\s*(\d+)\]\s*(<\.\.\.\s+)?([a-z0-9_]+)(?:\(|\s+resumed>)"
)

installed = re.compile(r"seccomp\(SECCOMP_SET_MODE_FILTER\b.*\)\s*=\s*0$")
cut = next((i for i, l in enumerate(lines) if installed.search(l)), None)
if cut is None:
    print("router: FAIL: the filter was never installed in this trace", file=sys.stderr)
    sys.exit(1)

refused = re.compile(r"=\s*-1\s+(ENOSYS|EPERM)")

seen, denied, numbers = Counter(), Counter(), {}
for line in lines[cut + 1:]:
    m = call.match(line)
    if not m:
        continue
    name = m.group(3)
    if not m.group(2):
        seen[name] += 1
    result = refused.search(line)
    if result:
        denied[name, result.group(1)] += 1
        numbers[name] = int(m.group(1))

for name, n in sorted(seen.items()):
    print(f"  {name:20} {n:7}")
print(f"  ({len(seen)} distinct, filter installed at trace line {cut})")

for name, code in sorted(denied):
    if code == "ENOSYS" and unavailable_outside(numbers[name]):
        print(f"router: {name} gets ENOSYS outside the daemon too; this system lacks it, not counted")
        del denied[name, code]

if denied:
    print(
        "router: FAIL: the filter refused calls the daemon actually makes: "
        + ", ".join(f"{n} {e} x{c}" for (n, e), c in sorted(denied.items())),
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
}

self_test() {
    command -v python3 >/dev/null 2>&1 && command -v strace >/dev/null 2>&1 || {
        echo "router: SKIP --self-test (needs python3 and strace)"
        return 0
    }
    tmp=$(mktemp -d) || return 1
    trap 'rm -rf "$tmp"' EXIT
    strace -n -qq -e trace=getppid,close -o "$tmp/probe.txt" \
        python3 -c 'import os; os.getppid(); os.close(os.dup(0))'
    nr=$(sed -n 's/^\[ *\([0-9]*\)\] getppid(.*/\1/p' "$tmp/probe.txt")
    close_nr=$(sed -n 's/^\[ *\([0-9]*\)\] close(.*/\1/p' "$tmp/probe.txt" | head -n 1)
    [ -n "$nr" ] && [ -n "$close_nr" ] || {
        echo "router: self-test: strace did not number getppid and close: $(cat "$tmp/probe.txt")" >&2
        return 1
    }
    installed='1  [317] seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, {len=1}) = 0'
    printf '1  [%s] getppid() = 1\n' "$nr" >"$tmp/unfiltered.txt"
    printf '%s\n1  [%s] getppid() = 1\n' "${installed% = 0} = -1 EPERM (Operation not permitted)" "$nr" \
        >"$tmp/failed-install.txt"
    printf '%s\n1  [%s] getppid() = 1\n' "$installed" "$nr" >"$tmp/clean.txt"
    printf '%s\n1  [%s] getppid() = -1 EPERM (Operation not permitted)\n' "$installed" "$nr" >"$tmp/eperm.txt"
    printf '%s\n1  [%s] getppid() = -1 ENOSYS (Function not implemented)\n' "$installed" "$nr" >"$tmp/enosys.txt"
    printf '%s\n1  [%s] close(3) = -1 ENOSYS (Function not implemented)\n' "$installed" "$close_nr" >"$tmp/close.txt"
    printf '%s\n1  [%s] getppid( <unfinished ...>\n2  [%s] getppid() = 1\n1  [%s] <... getppid resumed>) = -1 EPERM (Operation not permitted)\n' \
        "$installed" "$nr" "$nr" "$nr" >"$tmp/resumed.txt"

    status=0
    expect() {
        want=$1
        what=$2
        says=$3
        shift 3
        "$@" >"$tmp/out" 2>&1
        got=$?
        if [ "$got" -ne "$want" ] || ! grep -q "$says" "$tmp/out"; then
            echo "router: self-test: $what: exit $got, expected $want and '$says': $(cat "$tmp/out")" >&2
            status=1
        fi
    }
    lacking() {
        lacking_trace=$1
        python3 - "$nr" "$root/ci/router.sh" --analyze "$lacking_trace" <<'PY'
import ctypes, os, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
program = b"".join([
    struct.pack("HBBI", 0x20, 0, 0, 0),
    struct.pack("HBBI", 0x15, 0, 1, int(sys.argv[1])),
    struct.pack("HBBI", 0x06, 0, 0, 0x00050000 | 38),
    struct.pack("HBBI", 0x06, 0, 0, 0x7FFF0000),
])
buffer = ctypes.create_string_buffer(program)


class Program(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


filter_program = Program(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p))
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(filter_program), 0, 0):
    sys.exit(f"cannot install the test filter: {os.strerror(ctypes.get_errno())}")
os.execvp("sh", ["sh", *sys.argv[2:]])
PY
    }

    expect 1 "a trace with no filter" "never installed" analyze_trace "$tmp/unfiltered.txt"
    expect 1 "a trace whose filter install failed" "never installed" analyze_trace "$tmp/failed-install.txt"
    expect 0 "a trace with no refusals" "permits every call" analyze_trace "$tmp/clean.txt"
    expect 1 "an EPERM refusal" "getppid EPERM x1" analyze_trace "$tmp/eperm.txt"
    expect 1 "an EPERM refusal on a line strace resumed" "getppid EPERM x1" analyze_trace "$tmp/resumed.txt"
    expect 1 "an ENOSYS refusal of a call this system has" "getppid ENOSYS x1" \
        analyze_trace "$tmp/enosys.txt"
    expect 1 "an ENOSYS refusal of a call that fails here for its arguments" "close ENOSYS x1" \
        analyze_trace "$tmp/close.txt"
    expect 0 "an ENOSYS refusal of a call this system lacks" "this system lacks it" \
        lacking "$tmp/enosys.txt"
    expect 1 "an EPERM refusal of a call this system lacks" "getppid EPERM x1" \
        lacking "$tmp/eperm.txt"
    [ "$status" -eq 0 ] && echo "router: self-test ok"
    return "$status"
}

case "${1:-}" in
--analyze)
    analyze_trace "$2"
    exit
    ;;
--self-test)
    self_test
    exit
    ;;
*) ;;
esac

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

stop_daemon() {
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
}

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
    strace -D -f -n -qq -o "$work/trace.txt" -s 200 "$cloved" >"$work/daemon.log" 2>&1 &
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

stop_daemon
[ "$trace" = yes ] && sleep 1

if [ "$trace" = yes ]; then
    echo "router: --- post-init syscalls ---"
    analyze_trace "$work/trace.txt" || exit 1
fi

creates_before=$(grep -c "command: SESSION CREATE" "$work/sam.log")
if [ "$trace" = yes ]; then
    strace -D -f -n -qq -o "$work/restart-trace.txt" -s 200 "$cloved" >"$work/restart.log" 2>&1 &
else
    "$cloved" >"$work/restart.log" 2>&1 &
fi
daemon_pid=$!
waited=0
while ! grep -q "router connected" "$work/restart.log" 2>/dev/null; do
    waited=$((waited + 1))
    [ "$waited" -gt 200 ] && { cat "$work/restart.log" >>"$work/daemon.log"; fail "the restarted daemon never reported a connected router"; }
    sleep 0.1
done
cat "$work/restart.log" >>"$work/daemon.log"
stop_daemon

if [ "$trace" = yes ]; then
    sleep 1
    echo "router: --- post-init syscalls after a restart with a saved key ---"
    analyze_trace "$work/restart-trace.txt" || exit 1
fi

create=$(grep "command: SESSION CREATE" "$work/sam.log" | sed -n "$((creates_before + 1))p")
case $create in
*DESTINATION=TRANSIENT*) fail "the restarted daemon asked for a new identity instead of its saved key" ;;
*DESTINATION=?*) ;;
*) fail "the restarted daemon sent no SESSION CREATE with a destination: $create" ;;
esac
grep -qF "$marker" "$key_file" || fail "the restart replaced destination.key"
echo "router: restart kept the saved identity"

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
