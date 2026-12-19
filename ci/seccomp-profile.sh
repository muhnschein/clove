#!/bin/sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
bindir="${CLOVE_BIN_DIR:-$root/target/debug}"
cloved="$bindir/cloved"
clove="$bindir/clove"
profile="$root/contrib/container/seccomp/cloved.json"

mode=""
case "${1:-}" in
--write) mode=write ;;
--check) mode=check ;;
*)
    echo "usage: ci/seccomp-profile.sh --write|--check" >&2
    exit 2
    ;;
esac

[ -x "$cloved" ] && [ -x "$clove" ] || {
    echo "seccomp-profile: no cloved/clove in $bindir (cargo build --workspace)" >&2
    exit 1
}

for tool in python3 strace; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "seccomp-profile: SKIP ($tool is not installed)"
        exit 0
    }
done

daemon_allowlist() {
    sed -n 's/.*libc::SYS_\([a-z0-9_]*\).*/\1/p' "$root/crates/cloved/src/sandbox.rs" \
        | sort -u
}

RESERVED='
arch_prctl
set_tid_address
prlimit64
access
faccessat
faccessat2
flock
chmod
fchmod
fchmodat
seccomp
landlock_create_ruleset
landlock_add_rule
landlock_restrict_self
execve
execveat
exit
exit_group
'

RUNTIME='
getppid
openat2
fstatfs
epoll_create1
epoll_ctl
epoll_pwait
epoll_pwait2
close_range
dup3
pipe2
readlinkat
membarrier
rt_sigtimedwait
sched_getaffinity
getrandom
uname
'

work=$(mktemp -d)
sam_pid=""
daemon_pid=""
cleanup() {
    [ -n "$daemon_pid" ] && kill "$daemon_pid" 2>/dev/null
    [ -n "$sam_pid" ] && kill "$sam_pid" 2>/dev/null
    rm -rf "$work"
}
trap cleanup EXIT

XDG_DATA_HOME="$work/data"
XDG_RUNTIME_DIR="$work/run"
XDG_CONFIG_HOME="$work/config"
export XDG_DATA_HOME XDG_RUNTIME_DIR XDG_CONFIG_HOME
mkdir -p "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/clove"

fail() {
    echo "seccomp-profile: FAIL: $*" >&2
    cat "$work/daemon.log" >&2 2>/dev/null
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

strace -D -f -qq -o "$work/trace-daemon.txt" "$cloved" >"$work/daemon.log" 2>&1 &
daemon_pid=$!

waited=0
while ! grep -q "router connected" "$work/daemon.log" 2>/dev/null; do
    waited=$((waited + 1))
    [ "$waited" -gt 200 ] && fail "the daemon never reported a connected router"
    sleep 0.1
done

n=0
cli() {
    n=$((n + 1))
    if ! timeout 20 strace -f -qq -o "$work/trace-cli-$n.txt" \
        "$clove" "$@" >"$work/cli-$n.out" 2>&1; then
        echo "seccomp-profile: FAIL: clove $*:" >&2
        cat "$work/cli-$n.out" >&2
        fail "a traced CLI call failed, so its trace is incomplete"
    fi
}
magnet_hash=$(printf 'ab%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20)
cli status
cli add "$work/t.torrent"
cli list
cli list --json
cli show 1
cli pause 1
cli verify 1
cli resume 1
cli sequential 1 on
cli priorities 1 1
cli seed-ratio 1 2.0
cli completions bash
cli add "magnet:?xt=urn:btih:$magnet_hash&tr=http%3A%2F%2Ftracker.trace.i2p%2Fa"
cli remove --all
cli status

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
sleep 1

observed=$(cat "$work"/trace-*.txt | python3 -c '
import re, sys
call = re.compile(r"^(?:\[pid\s+\d+\]\s*|\d+\s+)?([a-z0-9_]+)\(")
names = {m.group(1) for m in map(call.match, sys.stdin) if m}
names -= {"exited", "killed", "resumed", "detached", "unfinished"}
print("\n".join(sorted(names)))
')

allowed=$(printf '%s\n%s\n%s\n%s\n' \
    "$observed" "$(daemon_allowlist)" "$RESERVED" "$RUNTIME" \
    | grep -v '^$' | sort -u)

if [ "$mode" = write ]; then
    mkdir -p "$(dirname "$profile")"
    {
        cat <<'HEAD'
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "defaultErrnoRet": 1,
  "architectures": [
    "SCMP_ARCH_X86_64",
    "SCMP_ARCH_AARCH64"
  ],
  "syscalls": [
    {
      "action": "SCMP_ACT_ALLOW",
      "names": [
HEAD
        printf '%s\n' "$allowed" | awk '
            { names[NR] = $0 }
            END {
                for (i = 1; i <= NR; i++)
                    printf "        \"%s\"%s\n", names[i], (i < NR ? "," : "")
            }'
        cat <<'TAIL'
      ]
    }
  ]
}
TAIL
    } > "$profile"
    echo "seccomp-profile: wrote $profile ($(printf '%s\n' "$allowed" | wc -l) syscalls)"
    exit 0
fi

printf '%s\n' "$allowed" > "$work/wanted.txt"
missing=$(
    python3 - "$profile" "$work/wanted.txt" <<'PROF'
import json, sys
profile = json.load(open(sys.argv[1]))
allowed = set()
for rule in profile["syscalls"]:
    if rule["action"] == "SCMP_ACT_ALLOW":
        allowed.update(rule["names"])
wanted = set(open(sys.argv[2]).read().split())
print("\n".join(sorted(wanted - allowed)))
PROF
)

if [ -n "$missing" ]; then
    echo "seccomp-profile: FAIL: the profile would refuse calls the binaries make:" >&2
    printf '  %s\n' $missing >&2
    echo "  Regenerate it: CLOVE_BIN_DIR=$bindir ci/seccomp-profile.sh --write" >&2
    exit 1
fi
echo "seccomp-profile: the profile permits every call the binaries made"
