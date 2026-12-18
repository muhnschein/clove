#!/bin/sh
set -eu

extract() {
    scan_log="$1"
    root="${GITHUB_WORKSPACE:-$PWD}"
    grep -hoE "Cannot parse '[^']+'|Syntax error in [^ ]+ at " "$scan_log" 2>/dev/null \
        | sed -e "s|^Cannot parse '||" -e "s|'\$||" \
              -e 's|^Syntax error in ||' -e 's| at $||' \
              -e "s|^$root/||" \
              -e 's|:[0-9][0-9]*:[0-9][0-9]*$||' \
        | sort -u
    return $?
}

if [ "${1:-}" = "--self-test" ]; then
    tmp=$(mktemp -d) || exit 1
    trap 'rm -rf "$tmp"' EXIT
    GITHUB_WORKSPACE=/home/runner/work/clove/clove
    export GITHUB_WORKSPACE

    cat > "$tmp/fixture.log" <<'FIXTURE'
06:22:24.693 WARN  Cannot parse 'ci/fuzz-coverage.sh:226:19'
06:22:25.010 WARN  Cannot parse 'ci/fuzz.sh:234:32'
06:22:36.356 WARN  Syntax error in /home/runner/work/clove/clove/ci/fuzz.sh at 234:31
06:22:36.351 WARN  Syntax error in /home/runner/work/clove/clove/ci/aardvark.sh at 93:17
06:22:19.241 INFO  105 files indexed (done) | time=42ms
06:22:31.060 WARN  Duplication reported for 'crates/clove-core/tests/model.rs' will be ignored because it's a test file.
06:22:43.566 INFO  ANALYSIS SUCCESSFUL, you can find the results at: https://sonarcloud.io/dashboard
06:22:21.051 WARN  Your code is analyzed as compatible with all Python 3 versions by default.
FIXTURE

    cat > "$tmp/want" <<'WANT'
ci/aardvark.sh
ci/fuzz-coverage.sh
ci/fuzz.sh
WANT

    extract "$tmp/fixture.log" > "$tmp/got"
    if ! cmp -s "$tmp/got" "$tmp/want"; then
        echo "check-scan-coverage: --self-test FAILED" >&2
        echo "  the scan-log matcher has stopped matching. Expected:" >&2
        sed 's/^/    /' "$tmp/want" >&2
        echo "  got:" >&2
        sed 's/^/    /' "$tmp/got" >&2
        exit 1
    fi

    : > "$tmp/empty.log"
    if [ -n "$(extract "$tmp/empty.log")" ]; then
        echo "check-scan-coverage: --self-test FAILED: matched an empty log" >&2
        exit 1
    fi

    echo "check-scan-coverage: self-test ok"
    exit 0
fi

log="${1:-}"
if [ -z "$log" ]; then
    echo "usage: $0 <scan.log> | --self-test" >&2
    exit 1
fi
[ -f "$log" ] || { echo "check-scan-coverage: $log not found" >&2; exit 1; }

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

extract "$log" > "$tmp/got"
if [ -s "$tmp/got" ]; then
    echo "check-scan-coverage: the scanner could not parse:" >&2
    sed 's/^/  /' "$tmp/got" >&2
    exit 1
fi

echo "check-scan-coverage: ok"
