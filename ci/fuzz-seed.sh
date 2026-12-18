#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

TARGETS=${*:-}
if [ -z "$TARGETS" ]; then
    TARGETS=$(cargo +nightly fuzz list 2>/dev/null) || {
        echo "seed: cannot list targets (needs nightly + cargo-fuzz)" >&2
        exit 1
    }
fi

before_total=$(find fuzz/corpus -type f 2>/dev/null | wc -l | tr -d ' ')
before_size=0
if [ -f fuzz/seed-corpus.tar.gz ]; then
    before_size=$(wc -c < fuzz/seed-corpus.tar.gz | tr -d ' ')
fi

for t in $TARGETS; do
    printf 'cmin: %-12s' "$t"
    if [ ! -d "fuzz/corpus/$t" ] || [ -z "$(ls -A "fuzz/corpus/$t" 2>/dev/null)" ]; then
        printf 'no corpus\n'
        continue
    fi
    b=$(ls "fuzz/corpus/$t" | wc -l | tr -d ' ')
    if cargo +nightly fuzz cmin "$t" >/dev/null 2>&1; then
        printf '%6s -> %-6s\n' "$b" "$(ls "fuzz/corpus/$t" | wc -l | tr -d ' ')"
    else
        printf '%6s    skipped (cmin failed)\n' "$b"
    fi
done

if tar --help 2>&1 | grep -q -- '--sort'; then
    tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
        --mode='u+rwX,go=rX' \
        -cf - -C fuzz corpus | gzip -9n > fuzz/seed-corpus.tar.gz
else
    echo "seed: note: GNU tar not found, archive will not be reproducible" >&2
    tar czf fuzz/seed-corpus.tar.gz -C fuzz corpus
fi

echo "seed: replaying the packed seed (-runs=0); this is the coverage the next run starts from"
for t in $TARGETS; do
    printf 'cov:  %-12s' "$t"
    if [ ! -d "fuzz/corpus/$t" ]; then
        printf 'no corpus\n'
        continue
    fi
    log=$(mktemp)
    if cargo +nightly fuzz run "$t" -- -runs=0 >"$log" 2>&1; then
        printf '%s\n' "$(grep -oE 'INITED cov: [0-9]+' "$log" | head -1 |
            grep -oE '[0-9]+$' || echo '?')"
    else
        printf 'replay failed\n'
    fi
    rm -f "$log"
done

after_total=$(find fuzz/corpus -type f 2>/dev/null | wc -l | tr -d ' ')
after_size=$(wc -c < fuzz/seed-corpus.tar.gz | tr -d ' ')

echo "seed: $before_total -> $after_total file(s), \
$(( before_size / 1024 )) -> $(( after_size / 1024 )) KiB in fuzz/seed-corpus.tar.gz"
