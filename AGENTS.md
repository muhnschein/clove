# AGENTS.md

How to work on clove. What it is: `README.md`, `docs/SCOPE.md`. Read `SECURITY.md` before first change. User's words in chat beat this file.

## Ground rules

- Don't know how to proceed → say "I don't know", stop, ask. Mark guesses as guesses. Unknown beats confident wrong.
- Bugs: find root cause, state it. Symptom fix ≠ fix.
- Measure twice, cut once. YAGNI: fight scope creep; meet user's intent minimally, realistically. Good return on cost; no gold-plating, no unasked refactors.
- Rule here fights task → say so loudly, get user's sign-off before breaking it.
- Options → lay them out, recommend one with reasons. Implement nothing until user clearly picks.

## Done means

In this order; later step only once earlier ones hold:

1. Change implemented.
2. Tests added for it (regression test per bug).
3. Tests proven to bite: each fails with change reverted or mutated. Report how (e.g. "22/22 mutations caught"); name what headless tests can't prove.
4. Local checks below green.
5. PR CI green: ci (test, man, deny), Build (coverage, SonarQube, scan coverage), SonarCloud quality gate (new-code coverage, zero new issues or hotspots), CodeQL.
6. Device: run affected paths on Linux (see "Device tests"). Give user evidence.
7. Outline briefly what merging this PR risks and how you mitigated it.

PR opens as draft on first push. Mark ready for review only once steps 1–7 hold and their evidence is posted (visual: project thread; text: PR body).

No runtime test when change can't affect shipped behaviour (docs, tests only). Skip steps 6–7, say why in PR. Docs only → verify commands, links and claims in place of steps 2–3.

Feature reachable from several places (CLI, JSON, local API, daemon restart) → all of them.

## Device tests

- Linux 6.12+ target. Use disposable XDG directories, test identities and fixtures. Never touch user's daemon, keys or downloads.
- Before/after: same start state, same steps.
- Clean start → `make smoke` (real daemon and CLI). Storage change → also start from older state, restart, verify pieces. `make chaos` as unprivileged user for crash and failed-write cases.
- SAM → `make router` (fake bridge). Confinement → `make router-trace` (strace). Say which of Landlock, seccomp and systemd actually ran. Check both system and user units for packaging changes.
- Fake bridge proves no live interop. Live test only on user's go, test router and controlled peers. Record router version and findings in `docs/PROTOCOL.i2p-bt`.
- Build already passed same steps → cite that run, no rerun.
- Privacy: user stays muhnschein, nothing more. Scrub paths, identities, peer destinations, tokens, private keys and raw SAM replies from evidence. Suspected vulnerability → private reporting only (`SECURITY.md`), never public issue.

## Local checks

- Host deps: Rust pinned in `rust-toolchain.toml`, Python 3, make. Missing optional tool (`mandoc`, `strace`) → say which checks skipped.
- Iterating → run only what change touches: `cargo test -p clove-core <filter>`. Before push: `make fmt`, `make lint`, `cargo test --workspace --locked`, `make man-lint`, `make doc-lint`. No live router needed.
- Fuzz crate outside workspace: `cargo check --manifest-path fuzz/Cargo.toml`. New parser → hostile cases and fuzz target. Running it needs nightly and cargo-fuzz (`fuzz/README.md`).
- Local failure → rerun on untouched `main` before calling it environment.
- Gate red → fix code, never loosen gate. Pin actions by full SHA. Keep OIDC permission in SonarQube job only.
- I2P only. Only `i2pnet` opens IP sockets, only to loopback SAM. No DNS, clearnet fallback, outproxies or telemetry. Keep this true without sandbox. No unsafe Rust.
- Peer, tracker, SAM, torrent and resume data = hostile. Check lengths before allocation. Keep writes under download directory even with symlinks.
- New dependency must earn its keep: well maintained, widely used, builds with pinned Rust. Justify features and transitive cost in `DEPENDENCIES.md`. Targeted `cargo update -p <crate>`, review `Cargo.lock`, run `./ci/check-net-deps.sh`. Keep `rustix` net feature off.

## New tests

Every added or changed test, before push:

- Honest: fails when behaviour its name claims breaks; "Done means" step 3 proves it. No assert that cannot fail: tautology, check of own setup, assert in branch or loop that may not run, discarded result, timeout read as answer (`timeout(recv) → None` ≠ channel closed).
- Waits on signal or condition only. No sleep, `pump(N)`, wall-clock assert. Timeout = hang guard: seconds for work of milliseconds. Fixed wait only for "nothing happens", where no event exists; test name says so.
- Waits for event only step under test makes. Earlier request, stale file or duplicate notification mustn't satisfy it.
- Parallel-safe: own tempdir, no fixed port or path, shared HOME/XDG, env or cwd change shared with other tests, global state across tests.
- Runner stalls any thread any time for hundreds of ms: test still passes. Timing-sensitive → repeat under load or inject stall at race point. Say which.

## UI and words

- CLI exit codes and examples: `man/clove.1`. Change command → update help and completions. Errors short, actionable.
- Keep `/v1/` JSON stable, Unix socket owner-only, every request authenticated (`X-Clove-Token`). Update `man/clove-api.7`, `man/cloved.8`, `man/clove.conf.5` as affected.
- State is an API (`docs/STATE-FORMAT.md`). Read older state, refuse newer without writing. Preserve atomic writes and piece verification. Format change → bump format version, headline in release notes.

## Comments and docs

- Caveman-full = drop articles, filler, pleasantries, hedging. Fragments OK, short words. Identifiers, paths, code, errors exact. E.g. "`Cargo.lock` from stable cargo with fallback resolver: no crate newer than `rust-version` allows."
- No code comments. None: no why, no issue reference, no TODO, no doc comment, no commented-out code; in source, build and config files. Python docstrings included. Names and tests say what code does. `make lint` runs `make comment-lint` (`tools/no_comments.py`).
- No workarounds for this rule, no write-ups of code workarounds: no comment archive, no notes or doc file standing in for comments, no comment text hidden in strings or names. Only an absolutely critical fact (code breaks or regresses without it) gets written down: project memory, one short sentence each, nothing more.
- Kept, because a tool reads them: shebang, `#compdef clove` in Zsh completion.
- `docs/*.md`, this file: caveman-full. What is true now and why; keep constraints. No changelog, bug report, history, story (git's job). Existing prose: rewrite what you touch, not more.
- `README.md`, manuals, release notes, forum posts: plain prose for users, as short and to the point as possible. Update affected docs in same PR.
- No plans, research notes, scratch files in repo.

## Git and PRs

- One branch, one PR per task. Stacked PR only when asked.
- Unrelated finding → tell user; separate PR or issue, not this PR.
- Commit and PR titles: Conventional Commits, plain language, say outcome: `fix(resume): refuse newer state without rewriting it`. Types `feat` `fix` `perf` `refactor` `test` `docs` `ci` `build` `chore`; scope = subsystem (`sam`, `resume`, `cli`, `api`, …). Body says why, plain prose; brief, to the point.
- PR body: the problem in a sentence or two, then how you fixed it. End with the model and harness that did the work.
- PR body describes PR as it is now. Updating it → rewrite to current state: no history, no earlier rounds or variants, no earlier runs.
- Final diff: no debug logging, no leftovers.
- Evidence shown, not just described (visual: files in project thread; text: PR body):
  - CLI or API → before/after command and output, scrubbed.
  - Performance → before/after chart (image), numbers in table beside it.
  - Non-visual proof (tests, mutations, logs) → text.
- Evidence never on GitHub: no `evidence/` branches, no uploads to PR, no assets in `main` or PR branch.
- Flaky test → find and fix cause. Never add retries: pass on second try = defect. Never re-run CI until green and call it done. Never skip test or loosen assert. One re-run OK only for infra failure before any test ran (runner lost, apt mirror timeout); say so.
- Merge only on user's explicit go. Merge commit, not squash/rebase.
- Before asking for merge go: `main` moved since PR's last green run → merge `main` in, CI green again. Each PR green alone ≠ merge green.

## Releases

- Only on user's go. Latest `main` commit green first, Sonar included: check main, not just PR.
- Calendar versioning (`docs/SCOPE.md` §9). Bump `clove_core::VERSION` and workspace `Cargo.toml` together (e.g. `2026.08` and `2026.8.0`). Refresh manual examples. Tag corresponding merge commit (e.g. `v2026.08`).

## Subagents

- Delegate only with tight, written scope.
- Models: only ones on cost/intelligence Pareto frontier ([Artificial Analysis](https://artificialanalysis.ai/), [Slopalytics](https://slopalytics.com/)). Dominated model = don't use. Cheapest frontier model that does the job well. If user names model for task, use that.
- Cheap-model output gets strong-model review: cheap models dropped facts, inverted conditions.

## Reporting

- Replies to user: caveman-full (see Comments and docs).
- Lead with result. Say what was verified, what wasn't, what is guess.
- Non-green step → name it and why. Never hide.
- Bug report → search GitHub issues first, link match.
- New bug found, any task → file GitHub issue, label `bug`. Only if regular user is reasonably likely to hit it; absolute edge case → drop. Already filed → link it. Suspected vulnerability → private reporting (`SECURITY.md`), never issue.
- Issue title: user-visible symptom, plain words. Body, in order:
  - **Where**: permalinks at commit SHA, line ranges.
  - **Cause**: root cause, mechanism.
  - **Effect**: what user sees.
  - **Fix**: proposed fix, minimal.
  - **Reproduce**: failing test (file, commit, failure output) as code block; then real-tool steps. Say what wasn't tried.
- Issue scrubbed like evidence (see "Device tests" privacy).
