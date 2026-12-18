#!/bin/sh
set -eu

lock="${1:-Cargo.lock}"
[ -f "$lock" ] || { echo "check-net-deps: $lock not found (run cargo build first)" >&2; exit 1; }

ALLOW='rustix'

DENY='socket2 mio tokio tokio-util async-std smol async-io async-net polling
hyper hyper-util reqwest ureq curl curl-sys isahc attohttpc minreq
openssl openssl-sys native-tls rustls quinn h2 h3
trust-dns-resolver hickory-resolver hickory-proto dns-lookup
libp2p igd natpmp rustix'

status=0
for crate in $DENY; do
    if grep -q "^name = \"$crate\"$" "$lock"; then
        allowed=no
        for ok in $ALLOW; do
            [ "$crate" = "$ok" ] && allowed=yes
        done
        if [ "$allowed" = no ]; then
            echo "FAIL: socket-capable crate '$crate' is in $lock but not allowlisted (see ci/check-net-deps.sh, DEPENDENCIES.md)" >&2
            status=1
        fi
    fi
done

for manifest in Cargo.toml crates/*/Cargo.toml; do
    [ -f "$manifest" ] || continue
    if grep -n '^rustix' "$manifest" | grep -q '"net"'; then
        echo "FAIL: $manifest enables rustix's 'net' feature (see DEPENDENCIES.md)" >&2
        status=1
    fi
done

[ "$status" -eq 0 ] && echo "check-net-deps: ok"
exit "$status"
