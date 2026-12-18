# AGENTS.md

How to work on clove. Read [README.md](README.md) and [docs/SCOPE.md](docs/SCOPE.md) before the first change. The user's instructions in chat take precedence over this file.

## Ground rules

- Find the root cause of a bug. State it and show how to reproduce it.
- Keep changes small. Leave unrelated refactors and findings for separate work.
- Check assumptions against the code, tests and [design decisions](docs/DECISIONS.md). Label guesses. If blocked by a real choice, explain the tradeoffs, recommend an option and ask before committing to it.
- Honour requests for design or investigation only. Flag conflicts with project rules before departing from them.

## Where the code stands

Linux 6.12+ target. Rust toolchain pinned in `rust-toolchain.toml`. I2P only. No clearnet fallback, DNS, outproxies or telemetry.

- `crates/i2pnet` owns IP sockets. Connect only to a loopback SAM bridge. Resolve names through SAM. Keep the mock network available to tests.
- `crates/clove-core` owns the BitTorrent engine. Keep peers as I2P destinations. Discard non-I2P trackers. Check [the protocol notes](docs/PROTOCOL.i2p-bt) before changing wire behaviour.
- `crates/cloved` owns daemon state, confinement and the local HTTP API. Keep the Unix socket owner-only and authenticate every request with `X-Clove-Token`.
- `crates/clove` is the control CLI. Check changes through each affected entry point, including scripts using `--json`.

Preserve three independent protections against leaks. Enforce the network boundary in code even without Landlock, seccomp or systemd. Test daemon confinement separately. Check both units in `contrib/systemd` when changing packaging. Only the system unit can enforce `IPAddressDeny=any`.

Treat peer, tracker, SAM, torrent and resume data as hostile. Cap lengths before allocating. Keep file operations confined beneath the download directory even with symlinks. Forbid unsafe Rust. Keep panics, `unwrap` and `expect` out of production paths.

## Done means

1. Implement the requested change. Add tests for changed behaviour and a regression test for each bug.
2. Prove each new test catches the fault. Revert the fix or break the relevant condition in an isolated checkout, observe the expected failure, then verify the fix passes.
3. Run local checks. Inspect the final diff for unrelated edits, debug output and secrets.
4. Push and open a draft PR. Verify CI, CodeQL, the SonarCloud quality gate, new-code coverage and scan coverage on the latest commit.
5. Exercise affected interfaces end to end. Record evidence, risks, mitigations and anything unverified in the PR. Mark ready once applicable checks pass.

For docs-only changes, check commands, links and claims against the repository. State why behavioural tests and runtime evidence do not apply.

## Local checks

Use focused tests while iterating. Before pushing code, run these from the repository root with the pinned toolchain and Python 3.

```sh
make fmt
make lint
cargo test --workspace --locked
cargo check --manifest-path fuzz/Cargo.toml
./ci/check-net-deps.sh
./ci/check-dicts.sh --self-test
./ci/check-dicts.sh
./ci/check-scan-coverage.sh --self-test
make man-lint
make doc-lint
```

- `make fmt` checks formatting. `make lint` runs the comment checker and Clippy. `make test` runs workspace tests without a live router. The fuzz crate has a separate manifest.
- Missing tool or skipped check → report it. Manual validation needs `mandoc`, tracing needs `strace`. Reproduce failures on untouched `main` before blaming the environment.
- Justify new dependencies, features and transitive cost in [DEPENDENCIES.md](DEPENDENCIES.md). Review `cargo tree -e features`. Keep `rustix`'s network feature off. Update only the intended crate with `cargo update -p <crate>`. Review `Cargo.lock` and check the CI deny job.
- Pin GitHub Actions by full commit SHA. Keep SonarCloud authentication via GitHub OIDC. Run tests in the read-only coverage job. Give only the scan job permission to request an ID token.

## End-to-end tests

Use temporary XDG directories, disposable data and test identities. Compare before and after from the same starting state. Never run tests against the user's daemon, keys or downloads.

| Change | Evidence |
| --- | --- |
| CLI, daemon, API or configuration | `make smoke` exercises both binaries. Check success, refusal, bad input and an unreachable daemon. |
| Storage, resume or restart | `make chaos` as an unprivileged user. Test old state, interrupted writes and recovery. |
| SAM or confinement | `make router` uses a fake bridge. Run `make router-trace` to check post-init syscalls. Report which sandbox layers actually ran. |
| Parser | Add hostile cases in `crates/clove-core/tests` and a fuzz target. Follow [fuzz/README.md](fuzz/README.md). Run e.g. `make fuzz TARGET=bencode SECS=60` with nightly and cargo-fuzz. |

The fake bridge cannot prove live interoperability. For an authorised live run, use a test router and controlled peers. Record router implementation, version and observed behaviour in [the protocol notes](docs/PROTOCOL.i2p-bt). Keep routine tests router-free.

## New tests

- Assert observable results. Avoid assertions on setup alone, unchecked results and assertions inside loops that might run zero times.
- Wait for a signal or condition specific to the action under test. A timeout guards against hangs. It cannot prove a channel closed. For races, inject a stall at the suspect point or repeat under load.
- Tests must pass alone and in parallel. Use private temp directories and dynamically assigned ports. Isolate changes to process-wide state.
- Fix flaky tests at the cause. Never weaken a gate, loosen assertions or retry to get green. A runner failure before tests start warrants one disclosed rerun.

## Interfaces and words

- Preserve CLI exit codes from [clove(1)](man/clove.1). Keep errors short and actionable. Update help, completions and examples with the command.
- Keep the [local API](man/clove-api.7) under `/v1/`. Check JSON consumers when changing fields. Update [cloved(8)](man/cloved.8) and [clove.conf(5)](man/clove.conf.5) for lifecycle and default changes.
- Follow [the state format](docs/STATE-FORMAT.md). Read older state. Refuse newer versions without writing. Preserve atomic replacement and piece verification. Bump the format version for a format change and call it out in release notes.

## Comments and docs

- No code comments, including Rust doc comments, Python docstrings, TODOs and commented-out code. Applies to source, scripts, build files and configuration. Keep shebangs and the Zsh completion directive. Run `make comment-lint`.
- Express behaviour through names and tests. No comment archives or explanations hidden in strings. Update relevant contracts and manuals in the same PR.
- Keep internal docs terse. Short words, fragments OK, exact paths and identifiers. Write plain prose for users. Keep plans, scratch files and raw evidence out of the repo.

## Git and PRs

- One branch and PR per task. Stack only on request. Use Conventional Commits for commit and PR titles, e.g. `fix(resume): refuse newer state without rewriting it`.
- Describe the problem and current fix briefly. Replace stale results. Include test counts, regression proof and relevant redacted output. For performance claims give before/after numbers under identical conditions. End with the model and harness used.
- Keep identities, peer destinations, API tokens, private keys and raw SAM replies out of evidence. Follow [SECURITY.md](SECURITY.md) for suspected vulnerabilities. Use private reporting only.
- Merge only on explicit user approval. If `main` moved since the last green run, merge it into the branch and recheck CI. Use a merge commit.

## Releases

Only on explicit user approval, from green `main` including SonarCloud. Follow calendar versioning in [SCOPE §9](docs/SCOPE.md). Keep `clove_core::VERSION` and the workspace version aligned, e.g. `2026.08` and `2026.8.0`. Refresh manual examples before tagging `v2026.08` for that release. State and API versions have separate compatibility rules.

## Subagents

Delegate only when authorised, with narrow written scope. Honour the user's model choice. Otherwise choose the least costly capable model. Review delegated work and verify claims against the diff and tests.

## Reporting

Lead with the result. Keep replies terse. State what passed, failed or was skipped and why. Distinguish measured results from assumptions. For ordinary bug reports, search existing GitHub issues first and link matches.
