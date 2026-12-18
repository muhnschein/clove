#!/bin/sh
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
    echo "install: FAIL: $*" >&2
    exit 1
}

stage_install() {
    destdir=$1
    prefix=$2
    sysconfdir=$3
    make -s -C "$root" install DESTDIR="$destdir" PREFIX="$prefix" SYSCONFDIR="$sysconfdir" \
        >"$work/make.log" 2>&1 || {
        cat "$work/make.log" >&2
        fail "make install DESTDIR=$destdir PREFIX=$prefix SYSCONFDIR=$sysconfdir"
    }
}

stage_install_fails() {
    destdir=$1
    if make -s -C "$root" install DESTDIR="$destdir" PREFIX=/usr/local SYSCONFDIR=/etc \
        >"$work/make.log" 2>&1; then
        cat "$work/make.log" >&2
        fail "make install DESTDIR=$destdir succeeded"
    fi
    if grep -F -e "installed $destdir/etc/clove/clove.conf" -e "systemctl" "$work/make.log" >&2; then
        fail "a failed make install printed a success or enable line"
    fi
}

unit_key() {
    unit_file=$1
    key=$2
    sed -n "s/^$key=//p" "$unit_file"
}

expect_line() {
    text=$1
    line=$2
    what=$3
    printf '%s\n' "$text" | grep -qxF "$line" || fail "$what: expected the line '$line' in: $text"
}

expect_order() {
    log=$1
    earlier=$2
    later=$3
    first=$(grep -nF "$earlier" "$log" | head -n 1 | cut -d: -f1)
    second=$(grep -nF "$later" "$log" | head -n 1 | cut -d: -f1)
    [ -n "$first" ] || fail "make install never printed '$earlier'"
    [ -n "$second" ] || fail "make install never printed '$later'"
    [ "$first" -lt "$second" ] || fail "make install printed '$later' before '$earlier'"
}

echo "install: clean system install"
stage="$work/clean"
stage_install "$stage" /usr/local /etc
unit="$stage/usr/local/lib/systemd/system/clove.service"
conf="$stage/etc/clove/clove.conf"
[ -f "$unit" ] || fail "no system unit at $unit"
[ "$(unit_key "$unit" ExecStart)" = "/usr/local/bin/cloved -c /etc/clove/clove.conf" ] \
    || fail "unexpected ExecStart: $(unit_key "$unit" ExecStart)"
[ "$(unit_key "$unit" ReadOnlyPaths)" = "/etc/clove" ] \
    || fail "unexpected ReadOnlyPaths: $(unit_key "$unit" ReadOnlyPaths)"
[ -f "$conf" ] || fail "no system config at $conf"
[ "$(stat -c '%a' "$conf")" = 644 ] || fail "system config mode is $(stat -c '%a' "$conf")"
expect_order "$work/make.log" "installed $conf" "systemctl daemon-reload && systemctl enable --now clove"

checked=$("$stage/usr/local/bin/cloved" -C -c "$conf") || fail "cloved -C rejected the shipped config"
expect_line "$checked" "  data_dir   /var/lib/$(unit_key "$unit" StateDirectory)" \
    "data_dir is the unit's StateDirectory"
expect_line "$checked" "  api_socket /run/$(unit_key "$unit" RuntimeDirectory)/clove.sock" \
    "api_socket is in the unit's RuntimeDirectory"

echo "install: reinstall keeps the administrator's config"
printf 'peer_limit 80\n' >>"$conf"
cp "$conf" "$work/edited.conf"
stage_install "$stage" /usr/local /etc
cmp -s "$conf" "$work/edited.conf" || fail "reinstall changed $conf"
expect_order "$work/make.log" "kept the existing $conf" "systemctl enable --now clove"

echo "install: a directory at the config path fails the install"
stage="$work/conf-dir"
mkdir -p "$stage/etc/clove/clove.conf"
stage_install_fails "$stage"
grep -qF "$stage/etc/clove/clove.conf is a directory" "$work/make.log" \
    || fail "the failure does not name the directory: $(cat "$work/make.log")"

echo "install: a blocked config directory fails the install"
stage="$work/blocked"
mkdir -p "$stage"
: >"$stage/etc"
stage_install_fails "$stage"

echo "install: SYSCONFDIR places the config where the unit reads it"
stage="$work/sysconfdir"
stage_install "$stage" /usr/local /opt/clove/etc
unit="$stage/usr/local/lib/systemd/system/clove.service"
[ "$(unit_key "$unit" ExecStart)" = "/usr/local/bin/cloved -c /opt/clove/etc/clove/clove.conf" ] \
    || fail "unexpected ExecStart: $(unit_key "$unit" ExecStart)"
cmp -s "$stage/opt/clove/etc/clove/clove.conf" "$root/contrib/systemd/system/clove.conf" \
    || fail "no shipped config under SYSCONFDIR"
[ ! -e "$stage/etc" ] || fail "a SYSCONFDIR install wrote to /etc"

echo "install: a user install writes no system config"
stage="$work/user"
stage_install "$stage" "$HOME/.local" /etc
[ -f "$stage$HOME/.local/share/systemd/user/clove.service" ] || fail "no user unit"
[ ! -e "$stage/etc" ] || fail "a user install wrote to /etc"

echo "install: ok"
