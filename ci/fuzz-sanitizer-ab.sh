#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

TARGETS_ALL='bencode metainfo resume json http wire tracker extensions magnet dest'
SECS=120
SEEDS=3
WARM=no
TARGETS=''

usage() {
    cat <<'USAGE'
usage: ci/fuzz-sanitizer-ab.sh [options] [target...]

  --secs N     wall clock per arm per seed (default 120)
  --seeds N    how many RNG seeds per arm (default 3)
  --warm       start each run from the committed seed instead of from empty.
               Answers "does more budget find anything from where we are",
               which on a saturated corpus is reliably zero for both arms.
  --out PATH   where to write the report (default fuzz/sanitizer-ab-<stamp>.txt,
               `-` for stdout)
  -h, --help   this

With no targets named, every target is measured. Total runtime is
secs * seeds * 2 * targets, so the default over all ten targets is two hours.
USAGE
}

OUT=''
while [ $# -gt 0 ]; do
    case "$1" in
        --secs) SECS="${2:?--secs needs a number}"; shift 2 ;;
        --seeds) SEEDS="${2:?--seeds needs a number}"; shift 2 ;;
        --warm) WARM=yes; shift ;;
        --out) OUT="${2:?--out needs a path}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "ab: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) TARGETS="$TARGETS $1"; shift ;;
    esac
done
[ -n "$TARGETS" ] || TARGETS="$TARGETS_ALL"

if ! rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
    echo "ab: needs a nightly toolchain" >&2
    exit 1
fi
command -v cargo-fuzz >/dev/null 2>&1 || {
    echo "ab: needs cargo-fuzz: cargo install cargo-fuzz --locked" >&2
    exit 1
}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
[ -n "$OUT" ] || OUT="fuzz/sanitizer-ab-$stamp.txt"
if [ "$OUT" != "-" ]; then
    : > "$OUT"
fi

emit_stream() {
    if [ "$OUT" = "-" ]; then
        cat
    else
        tee -a "$OUT"
    fi
}

emit() { printf '%s\n' "$*" | emit_stream; }

emit "clove fuzz sanitizer A/B"
emit "when      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
emit "commit    $(git rev-parse HEAD 2>/dev/null || echo unknown)"
emit "dirty     $(if [ -n "$(git status --porcelain 2>/dev/null)" ]; then echo yes; else echo no; fi)"
emit "rustc     $(rustc +nightly --version 2>/dev/null || echo unknown)"
emit "arms      address, none — ${SECS}s x ${SEEDS} seed(s) each"
emit "start     $(if [ "$WARM" = yes ]; then echo 'committed seed (--warm)'; else echo 'empty corpus'; fi)"
emit ""
emit "Each arm is scored against its own ceiling — the edges that arm's build"
emit "counts for the whole committed seed — because ASan's inlined shadow checks"
emit "are instrumented too, so the raw figures are not measuring the same thing."
emit "The ratio is comparable where the counts are not. Execs are directly"
emit "comparable."
emit ""

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

for arm in address none; do
    printf 'ab: building --sanitizer %s\n' "$arm" >&2
    for t in $TARGETS; do
        cargo +nightly fuzz build --sanitizer "$arm" "$t" >/dev/null 2>&1 || {
            echo "ab: build failed for $t (--sanitizer $arm)" >&2
            exit 1
        }
    done
done

for t in $TARGETS; do
    dict=''
    [ -f "fuzz/dicts/$t.dict" ] && dict="-dict=$PWD/fuzz/dicts/$t.dict"
    maxlen=$(./ci/fuzz.sh --max-len "$t")

    rm -rf "$work/seed"
    mkdir -p "$work/seed"
    if [ -f fuzz/seed-corpus.tar.gz ]; then
        tar xzf fuzz/seed-corpus.tar.gz -C "$work/seed" "corpus/$t" 2>/dev/null || true
    fi

    emit "$t"
    for arm in address none; do
        ceiling=''
        ref="$work/$t-$arm-ceiling"
        rm -rf "$ref"; mkdir -p "$ref"
        [ -d "$work/seed/corpus/$t" ] &&
            cp "$work/seed/corpus/$t"/* "$ref/" 2>/dev/null || true
        cargo +nightly fuzz run --sanitizer "$arm" "$t" "$ref" -- $dict \
            -max_len="$maxlen" -runs=0 >"$work/$t.$arm.ceiling" 2>&1 || true
        ceiling=$(grep -oE 'INITED cov: [0-9]+' "$work/$t.$arm.ceiling" \
            2>/dev/null | head -1 | grep -oE '[0-9]+$' || true)

        reached=''
        execs=''
        total=0
        runs=0
        s=1
        while [ "$s" -le "$SEEDS" ]; do
            corpus="$work/$t-$arm-$s"
            rm -rf "$corpus"
            mkdir -p "$corpus"
            if [ "$WARM" = yes ] && [ -d "$work/seed/corpus/$t" ]; then
                cp "$work/seed/corpus/$t"/* "$corpus/" 2>/dev/null || true
            fi

            printf 'ab: %s --sanitizer %s seed %s\n' "$t" "$arm" "$s" >&2
            log="$work/$t.$arm.$s.log"
            cargo +nightly fuzz run --sanitizer "$arm" "$t" "$corpus" -- $dict \
                -max_total_time="$SECS" -max_len="$maxlen" -seed="$s" \
                -print_final_stats=1 >"$log" 2>&1 || true

            final=$(grep -oE 'cov: [0-9]+' "$log" 2>/dev/null |
                tail -1 | grep -oE '[0-9]+$' || true)
            n=$(grep -oE 'stat::number_of_executed_units: *[0-9]+' "$log" \
                2>/dev/null | tail -1 | grep -oE '[0-9]+$' || true)

            reached="$reached ${final:-?}"
            execs="$execs ${n:-?}"
            if [ -n "${final:-}" ]; then
                total=$((total + final))
                runs=$((runs + 1))
            fi
            s=$((s + 1))
        done

        pct='?'
        if [ "$runs" -gt 0 ] && [ -n "${ceiling:-}" ] && [ "${ceiling:-0}" -gt 0 ]
        then
            pct="$(( (total / runs) * 100 / ceiling ))%"
        fi
        emit "$(printf '  %-9s ceiling %-6s reached%-16s = %-5s of ceiling   execs%s' \
            "$arm" "${ceiling:-?}" "$reached" "$pct" "$execs")"
    done
    emit ""
done

emit "--- reading this ---"
emit ""
emit "ASan earns its throughput here if the address arm rediscovers a larger"
emit "share of its own ceiling per run. If the none arm reaches a comparable"
emit "share while executing several times as often, the sanitizer is being paid"
emit "for in coverage, and what it returns is memory-error detection that a"
emit "forbid(unsafe_code) workspace cannot produce on its own."
emit ""
emit "One caveat on the ratio: a ceiling includes any edge only reachable from a"
emit "seed the mutator cannot rebuild from cold. extensions is the case here —"
emit "its two hand-made 16 KiB inputs are not something a 120s cold run will"
emit "arrive at — so its percentage is deflated. Equally for both arms, so the"
emit "comparison holds, but do not read it as an absolute."
emit ""
emit "Two things this cannot price, and neither belongs in the table:"
emit ""
emit "  - Memory errors inside dependencies, which do contain unsafe code."
emit "    sha1, sha2 and rustix are what the parsers reach; none of them is"
emit "    doing pointer arithmetic on fuzzer input, but 'none' is not 'never'."
emit "  - Crash search. Coverage is a proxy for it and a poor one. More execs"
emit "    is more crash search, which argues the same way as the gain column,"
emit "    but neither column measures it."
emit ""
emit "If the numbers say drop it, the switch is ci/fuzz.sh --sanitizer, and the"
emit "honest arrangement is probably a default of none with a periodic address"
emit "sweep rather than dropping it outright."
[ "$OUT" = "-" ] || echo "ab: report written to $OUT" >&2
