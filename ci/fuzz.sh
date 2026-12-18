#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

TARGETS_ALL='bencode metainfo resume json http wire tracker extensions magnet dest text'
SCALE=1
QUICK=no
SANITIZER=address
SEED=no
TARGETS=''

usage() {
    cat <<'USAGE'
usage: ci/fuzz.sh [options] [target...]

  --scale N     multiply every budget by N (default 1)
  --quick       30s per target, for a smoke check rather than a hunt
  --sanitizer S address (default), none, leak, memory, thread. `none` is
                several times faster and, in a workspace that forbids unsafe
                code, gives up little; measure before switching the default
                with ci/fuzz-sanitizer-ab.sh
  --seed        after the run, minimise the corpus and repack the committed
                seed so the next run starts from what this one found
  --budget T    print target T's budget in seconds and exit; this is how CI
                gets it, so the table below is the only copy of it
  --max-len T   print target T's maximum input length in bytes and exit, for
                the same reason
  --out PATH    where to write the report (default fuzz/report-<stamp>.txt)
  -h, --help    this

With no targets named, every target runs.
USAGE
}

OUT=''
BUDGET_OF=''
MAXLEN_OF=''
while [ $# -gt 0 ]; do
    case "$1" in
        --scale) SCALE="${2:?--scale needs a number}"; shift 2 ;;
        --quick) QUICK=yes; shift ;;
        --sanitizer) SANITIZER="${2:?--sanitizer needs a name}"; shift 2 ;;
        --seed) SEED=yes; shift ;;
        --budget) BUDGET_OF="${2:?--budget needs a target}"; shift 2 ;;
        --max-len) MAXLEN_OF="${2:?--max-len needs a target}"; shift 2 ;;
        --out) OUT="${2:?--out needs a path}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "fuzz: unknown option $1" >&2; usage >&2; exit 2 ;;
        *) TARGETS="$TARGETS $1"; shift ;;
    esac
done
[ -n "$TARGETS" ] || TARGETS="$TARGETS_ALL"

budget_for() {
    case "$1" in
        wire|magnet|bencode|json|metainfo|http) echo 120 ;;
        text) echo 120 ;;
        dest) echo 120 ;;
        resume) echo 720 ;;
        tracker) echo 900 ;;
        extensions) echo 900 ;;
        *) echo 300 ;;
    esac
}

MAX_LEN_DEFAULT=4096
max_len_for() {
    case "$1" in
        extensions) echo 20480 ;;
        *) echo "$MAX_LEN_DEFAULT" ;;
    esac
}

RSS_LIMIT=$((2048 * SCALE))
[ "$RSS_LIMIT" -le 16384 ] || RSS_LIMIT=16384

if [ -n "$BUDGET_OF" ]; then
    case " $TARGETS_ALL " in
        *" $BUDGET_OF "*) budget_for "$BUDGET_OF"; exit 0 ;;
        *) echo "fuzz: no such target: $BUDGET_OF" >&2; exit 2 ;;
    esac
fi
if [ -n "$MAXLEN_OF" ]; then
    case " $TARGETS_ALL " in
        *" $MAXLEN_OF "*) max_len_for "$MAXLEN_OF"; exit 0 ;;
        *) echo "fuzz: no such target: $MAXLEN_OF" >&2; exit 2 ;;
    esac
fi

for tool in cargo rustc; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "fuzz: $tool is not installed" >&2
        exit 1
    }
done
if ! rustup toolchain list 2>/dev/null | grep -q '^nightly'; then
    echo "fuzz: needs a nightly toolchain: rustup toolchain install nightly" >&2
    exit 1
fi
if ! command -v cargo-fuzz >/dev/null 2>&1; then
    echo "fuzz: needs cargo-fuzz: cargo install cargo-fuzz --locked" >&2
    exit 1
fi

seed_corpus() {
    [ -f fuzz/seed-corpus.tar.gz ] || return 0
    mkdir -p fuzz/corpus
    tar xzf fuzz/seed-corpus.tar.gz -C fuzz -k 2>/dev/null || true
}

corpus_count() {
    corpus_target=$1
    ls "fuzz/corpus/$corpus_target" 2>/dev/null | wc -l | tr -d ' '
}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
[ -n "$OUT" ] || OUT="fuzz/report-$stamp.txt"
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

say() { printf '%s\n' "$*" | tee -a "$OUT"; }
note() { printf '%s\n' "$*" >> "$OUT"; }

: > "$OUT"
note "clove fuzz report"
note "when      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
note "commit    $(git rev-parse HEAD 2>/dev/null || echo unknown)"
note "tree      $(git rev-parse HEAD^{tree} 2>/dev/null || echo unknown)"
note "dirty     $(if [ -n "$(git status --porcelain 2>/dev/null)" ]; then echo yes; else echo no; fi)"
note "rustc     $(rustc +nightly --version 2>/dev/null || echo unknown)"
note "cargo-fuzz $(cargo-fuzz --version 2>/dev/null || echo unknown)"
note "host      $(uname -srm)"
note "dicts     $(ls fuzz/dicts/*.dict 2>/dev/null | wc -l | tr -d ' ') file(s) in fuzz/dicts"
note "scale     $SCALE (quick=$QUICK)"
note "rss limit $RSS_LIMIT MiB per target"
note "max input $MAX_LEN_DEFAULT B, except extensions at $(max_len_for extensions) B"
note "sanitizer $SANITIZER"
note ""

seed_corpus
note "seeded    $(find fuzz/corpus -type f 2>/dev/null | wc -l | tr -d ' ') corpus file(s) before the run"
note ""

say "fuzz: building targets"
if ! cargo +nightly fuzz build >"$logs/build.log" 2>&1; then
    say "fuzz: BUILD FAILED"
    note ""
    note "--- build output ---"
    tail -60 "$logs/build.log" >> "$OUT"
    say "fuzz: report written to $OUT"
    exit 1
fi

cores=$(nproc 2>/dev/null || echo 2)
jobs=$((cores - 1))
[ "$jobs" -ge 1 ] || jobs=1

say "fuzz: running on $jobs of $cores core(s)"

sched=$(for t in $TARGETS; do echo "$(budget_for "$t") $t"; done | sort -rn |
    while read -r _ name; do printf '%s ' "$name"; done)

unfinished() {
    n=0
    names=$1
    for name in $names; do [ -f "$logs/$name.status" ] || n=$((n + 1)); done
    echo "$n"
}

seconds_for() {
    timed_target=$1
    if [ "$QUICK" = yes ]; then
        echo 30
    else
        echo $(( $(budget_for "$timed_target") * SCALE ))
    fi
}

stat_of() {
    stat_name=$1
    grep -oE "stat::$stat_name: *[0-9]+" "$logs/$t.log" 2>/dev/null |
        tail -1 | grep -oE '[0-9]+$'
}

started=''
for t in $sched; do
    secs=$(seconds_for "$t")

    dict=''
    [ -f "fuzz/dicts/$t.dict" ] && dict="-dict=$PWD/fuzz/dicts/$t.dict"

    maxlen=$(max_len_for "$t")

    corpus_count "$t" > "$logs/$t.before"
    say "fuzz: $t (${secs}s)"
    (
        rc=0
        cargo +nightly fuzz run --sanitizer "$SANITIZER" "$t" -- $dict \
            -max_total_time="$secs" -max_len="$maxlen" \
            -rss_limit_mb="$RSS_LIMIT" -print_final_stats=1 \
            >"$logs/$t.log" 2>&1 || rc=$?
        echo "$rc" > "$logs/$t.status"
    ) &
    started="$started $t"
    while [ "$(unfinished "$started")" -ge "$jobs" ]; do sleep 1; done
done
wait

note "--- results ---"
note ""
fail=0
for t in $TARGETS; do
    status=$(cat "$logs/$t.status" 2>/dev/null || echo '?')
    secs=$(seconds_for "$t")
    execs=$(stat_of number_of_executed_units)
    per_sec=$(stat_of average_exec_per_sec)
    added=$(stat_of new_units_added)
    rss=$(stat_of peak_rss_mb)
    cov=$(grep -oE 'cov: [0-9]+' "$logs/$t.log" 2>/dev/null | tail -1 | grep -oE '[0-9]+$')
    inited=$(grep -oE 'INITED cov: [0-9]+' "$logs/$t.log" 2>/dev/null |
        head -1 | grep -oE '[0-9]+$')
    before=$(cat "$logs/$t.before" 2>/dev/null || echo 0)
    after=$(corpus_count "$t")

    gained=''
    gain_note=''
    if [ -n "${cov:-}" ] && [ -n "${inited:-}" ]; then
        gained=$((cov - inited))
        gain_note=" (+$gained this run)"
    fi

    if [ "$status" = 0 ]; then
        note "ok    $t"
    else
        note "FAIL  $t  (exit $status)"
        fail=1
    fi
    note "      execs ${execs:-?}  (${per_sec:-?}/s)  cov ${inited:-?} -> ${cov:-?}$gain_note"
    note "      corpus ${before:-0} -> ${after:-0} files  new-units ${added:-?}  peak-rss ${rss:-?} of $RSS_LIMIT MiB"

    plateau_pct=''
    plateau_secs=''
    if [ -n "${cov:-}" ] && [ -n "${execs:-}" ] && [ "$execs" -gt 0 ] 2>/dev/null; then
        at=$(awk -v final="$cov" '
            $1 ~ /^#[0-9]+$/ {
                for (i = 2; i < NF; i++)
                    if ($i == "cov:") {
                        if ($(i + 1) + 0 == final + 0) { print substr($1, 2); exit }
                        break
                    }
            }' "$logs/$t.log" 2>/dev/null)
        if [ -n "$at" ]; then
            plateau_pct=$(awk -v a="$at" -v e="$execs" 'BEGIN {
                p = int(a * 100 / e); print (p > 100 ? 100 : p) }')
            plateau_secs=$(awk -v a="$at" -v e="$execs" -v s="$secs" 'BEGIN {
                t = int(a * s / e); print (t > s ? s : t) }')
        fi
    fi

    base=$(budget_for "$t")
    scaled=''
    [ "$secs" != "$base" ] && scaled=" (1x budget: ${base}s)"

    if [ -n "$gained" ]; then
        edges=edges
        [ "$gained" -eq 1 ] && edges=edge
        if [ "$gained" -eq 0 ]; then
            note "      note: no new edges — this budget is more than it needs"
        elif [ -z "$plateau_secs" ]; then
            note "      note: +$gained $edges"
        elif [ "$plateau_pct" -le 50 ]; then
            note "      note: +$gained $edges, all of them by ~${plateau_secs}s of ${secs}s$scaled — the rest bought nothing"
        else
            note "      note: +$gained $edges, still gaining at ~${plateau_secs}s of ${secs}s$scaled — worth more time"
        fi
    fi
    note ""
done

note "--- crashes ---"
note ""
artifacts=$(find fuzz/artifacts -type f 2>/dev/null | sort || true)
if [ -z "$artifacts" ]; then
    note "none"
else
    for a in $artifacts; do
        t=$(basename "$(dirname "$a")")
        kind=$(basename "$a" | sed -n 's/^\([a-z]*\)-[0-9a-f]*$/\1/p')
        note "target    $t"
        note "artifact  $a"
        note "kind      ${kind:-unknown}"
        note "size      $(wc -c < "$a" | tr -d ' ') bytes"
        note "reproduce cargo +nightly fuzz run $t $a"
        note "minimise  cargo +nightly fuzz tmin $t $a"
        case "$kind" in
            oom)
                note ""
                note "          An OOM names the unit that was running when the process"
                note "          crossed the RSS ceiling, which need not be the unit that"
                note "          grew it. Check that it reproduces on its own before"
                note "          treating it as a parser bug: the command above on a fresh"
                note "          process either blows up or it does not. If it does not,"
                note "          the growth is the run's, not the input's — see the RSS"
                note "          note in fuzz/README.md before writing a regression test."
                ;;
            timeout)
                note ""
                note "          A timeout is a slow unit, not necessarily a hang. Compare"
                note "          it against the target's usual exec rate above before"
                note "          calling it a loop."
                ;;
            *) : ;;
        esac
        note ""
        note "input (base64, so the report is enough to reconstruct it):"
        base64 < "$a" >> "$OUT"
        note ""
        if [ "$kind" = crash ]; then note "panic:"; else note "output:"; fi
        if grep -q "panicked at" "$logs/$t.log" 2>/dev/null; then
            sed -n '/panicked at/,$p' "$logs/$t.log" | head -30 >> "$OUT"
        else
            tail -30 "$logs/$t.log" >> "$OUT" 2>/dev/null || true
        fi
        note ""
    done
fi

note "--- corpus ---"
note ""
if [ "$SEED" = yes ]; then
    say "fuzz: minimising corpus and repacking the seed"
    ./ci/fuzz-seed.sh $TARGETS >>"$OUT" 2>&1 || note "seed: FAILED"
else
    grew=0
    for t in $TARGETS; do
        b=$(cat "$logs/$t.before" 2>/dev/null || echo 0)
        a=$(corpus_count "$t")
        [ "$a" -gt "$b" ] 2>/dev/null && grew=$((grew + a - b))
    done
    if [ "$grew" -gt 0 ]; then
        note "This run added $grew file(s) to fuzz/corpus/, which is git-ignored."
        note "To keep them — minimised to the smallest set reaching the same"
        note "coverage — and make them the floor for every future run:"
        note ""
        note "    make fuzz-seed        # or re-run with ci/fuzz.sh --seed"
    else
        note "No new corpus files; the committed seed already covers this run."
    fi
fi
note ""

note "--- what to do with a crash ---"
note ""
note "Reproduce it first, on a fresh process, from the command in the section"
note "above. That step is not a formality: the first finding this fuzzer ever"
note "produced was an out-of-memory naming an input that does not reproduce."
note ""
note "Once it reproduces, minimise it, then put the minimised input in the"
note "module's own tests as a regression case. That is where it belongs"
note "permanently: the fuzzer finds a bug once, a unit test keeps it dead."

say ""
if [ "$fail" -eq 0 ] && [ -z "$artifacts" ]; then
    say "fuzz: ok — no crashes"
else
    say "fuzz: FAILURES — see $OUT"
fi
say "fuzz: report written to $OUT"
exit "$fail"
