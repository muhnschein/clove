#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: ci/release-tarballs.sh <image@sha256:index-digest> <version> <outdir>" >&2
    exit 2
fi
ref=$1
version=$2
out=$3
root=$(cd "$(dirname "$0")/.." && pwd)
repo=${ref%@*}
[ "$repo" != "$ref" ] || {
    echo "release: $ref names no digest" >&2
    exit 1
}

mkdir -p "$out"
for file in "clove-$version-x86_64-linux-musl.tar.gz" "clove-$version-aarch64-linux-musl.tar.gz" SHA256SUMS; do
    [ ! -e "$out/$file" ] && [ ! -L "$out/$file" ] || {
        echo "release: $out/$file already exists" >&2
        exit 1
    }
done

index=$(docker buildx imagetools inspect --raw "$ref")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
made=""

for arch in amd64:x86_64:62 arm64:aarch64:183; do
    docker_arch=${arch%%:*}
    rest=${arch#*:}
    cpu=${rest%:*}
    machine=${rest#*:}
    child=$(printf '%s' "$index" | python3 -c '
import json, sys
arch = sys.argv[1]
found = [m["digest"] for m in json.load(sys.stdin).get("manifests", [])
         if m.get("platform", {}).get("os") == "linux"
         and m["platform"].get("architecture") == arch]
if len(found) != 1:
    sys.exit(f"release: {len(found)} linux/{arch} manifests in the index, expected 1")
print(found[0])
' "$docker_arch")

    name="clove-$version-$cpu-linux-musl"
    dir="$stage/$name"
    mkdir -p "$dir/bin" "$dir/man/man1" "$dir/man/man5" "$dir/man/man7" \
        "$dir/man/man8" "$dir/systemd"
    cid=$(docker create --platform "linux/$docker_arch" "$repo@$child")
    docker cp "$cid:/usr/bin/cloved" "$dir/bin/cloved"
    docker cp "$cid:/usr/bin/clove" "$dir/bin/clove"
    docker rm "$cid" >/dev/null

    for bin in cloved clove; do
        python3 -c '
import sys
path, want = sys.argv[1], int(sys.argv[2])
head = open(path, "rb").read(20)
if head[:5] != b"\x7fELF\x02":
    sys.exit(f"release: {path} is not a 64-bit ELF file")
got = int.from_bytes(head[18:20], "little")
if got != want:
    sys.exit(f"release: {path} is ELF machine {got}, expected {want}")
' "$dir/bin/$bin" "$machine"
    done

    cp "$root/man/clove.1" "$dir/man/man1/"
    cp "$root/man/clove.conf.5" "$dir/man/man5/"
    cp "$root/man/clove-api.7" "$dir/man/man7/"
    cp "$root/man/cloved.8" "$dir/man/man8/"
    sed -e 's|@BINDIR@|/usr/local/bin|g' -e 's|@SYSCONFDIR@|/etc|g' \
        "$root/contrib/systemd/system/clove.service" > "$dir/systemd/clove.service"
    cp "$root/contrib/systemd/system/clove.conf" "$dir/systemd/clove.conf"
    cp "$root/LICENSE" "$root/README.md" "$dir/"
    tar -czf "$out/$name.tar.gz" -C "$stage" "$name"
    made="$made $name.tar.gz"
    echo "release: $name.tar.gz from linux/$docker_arch $child"
done

(cd "$out" && sha256sum $made > SHA256SUMS)
cat "$out/SHA256SUMS"
