# clove state format

clove's on-disk state is an **API**, not an implementation detail 
(`SCOPE.md` §3). This file specifies it. The rules:

- Every resume file carries an integer `version` (currently **6**).
- **Newer clove reads older state.** Older clove **refuses newer state
  cleanly** — a clear error, no write, no corruption (worst case: you downgrade
  and re-add the torrent).
- A format change bumps `version` and is a release-notes headline item.
- Files are written **atomically** (write to `<name>.tmp`, `fsync`, `rename`
  over the target). A crash mid-write never corrupts state; the worst outcome
  is re-verification.

## Directory layout

Under the data directory (`data_dir`, default `$XDG_DATA_HOME/clove`):

```
<data_dir>/
├── token                         API token (32 random bytes, hex, mode 0600)
├── destination.key               the client's I2P private key blob, mode 0600
├── lock                          instance lock (runtime only)
├── state/
│   ├── <info-hash>.torrent       the exact .torrent bytes, verbatim
│   ├── <info-hash>.resume        resume data (bencode, see below)
│   ├── <info-hash>.magnet        pending magnet: the URI as added
│   └── <info-hash>.magnet-options  pending magnet's add options (bencode)
└── downloads/
    └── <name>/…                  the torrent's files
```

Restore needs `state/` (all four kinds), `downloads/`, `token` and
`destination.key`. `lock` is runtime bookkeeping: empty, held with `flock(2)`
while a daemon runs so a second one on same `data_dir` refuses to start. Lock
released by kernel on exit; stale file harmless. Never back it up, never needs
deleting.

`destination.key` is the client's identity (Q4): SAM's own base64
`DESTINATION=` blob, which is the private crypto and signing keys with the
public destination on the front (`PROTOCOL.i2p-bt` §5.1c). It is written once,
after the router has accepted a session with it, and replayed on every later
`SESSION CREATE` so the destination survives restarts and session rebuilds.
Absent under `ephemeral yes`. **Treat it as a secret**: anyone holding it can
be you on the network. Deleting it costs your standing in every swarm and
nothing else — the next start simply comes back as a new peer.

Adding a `.torrent`: `.resume` written after the first scan of existing data,
then `.torrent` last. `.torrent` is the commit point: a pair only loads once
both exist, so an add that failed or crashed mid-scan never comes back on
restart. A magnet's promotion writes both at once (its `.magnet` is gone after).
A `.torrent` that did not load (newer or damaged `.resume`) blocks adding or
promoting the same hash, so a re-add never overwrites or deletes state an
upgrade could still read.

`<info-hash>` is the 40-character lowercase hex of the torrent's info-hash.
The `.torrent` is stored byte-for-byte so the info dictionary (and thus the
info-hash) is preserved exactly; clove never re-encodes it.

## Pending magnet (`<info-hash>.magnet`, `<info-hash>.magnet-options`)

Magnet added, info dictionary not yet fetched. `.magnet` holds the URI exactly
as added (UTF-8 text). Loaded on start; a `.magnet` beside a `.torrent` for the
same hash is a leftover from an interrupted promotion and is deleted. File's
modification time is the add time for list order (no separate field: older
clove wrote only the URI).

`.magnet-options` written before `.magnet` on add, so options exist whenever
the magnet does. Bencoded dictionary, unknown keys refused; a flag absent
reads as `0`:

| Key | Type | Meaning |
|---|---|---|
| `version` | int | `1`. Any other value refused. |
| `paused` | int | `1`: torrent starts paused once metadata arrives. |
| `sequential` | int | `1`: torrent picks pieces in file order once metadata arrives. |

Absent (magnet saved by older clove): both `0`. Unreadable or refused: magnet
skipped this run, both files left untouched.

Promotion: metadata arrives → `.torrent` and `.resume` written (carrying the
options and the add time) → `.magnet`, then `.magnet-options`, deleted.
Removing a pending magnet deletes both. Older clove ignores
`.magnet-options`: downgrade keeps pending magnets, loses their options.

## Resume file (`<info-hash>.resume`)

A single bencoded dictionary. Keys (all required unless noted); unknown keys are
**refused** on read, because resume files are machine-written and an unexpected
key means version discipline failed somewhere:

| Key | Type | Meaning |
|---|---|---|
| `version` | int | Format version. A version above the one this clove knows is refused. |
| `info_hash` | 20 bytes | The torrent identity; must match the sibling `.torrent`. |
| `num_pieces` | int ≥ 1 | Piece count, so the bitfields are unambiguous. |
| `have` | bytes | MSB-first piece bitfield (BEP 3); trailing spare bits must be 0. |
| `verified` | bytes | Pieces that passed SHA-1 verification (same shape as `have`). |
| `priorities` | bytes | One byte per file, on-wire order: 0 skip, 1 normal, 2 high. |
| `uploaded` | int | Lifetime bytes uploaded. |
| `downloaded` | int | Lifetime bytes downloaded. |
| `paused` | int (optional, v2+) | `1` if paused. Absent (a v1 file) reads as `0`. |
| `sequential` | int (optional, v3+) | `1` to pick pieces in file order instead of rarest-first. Absent (a v1 or v2 file) reads as `0`. |
| `pause_reason` | int (optional, v5+) | Why the torrent is paused, when it is: `0` the operator, `1` its seed ratio, `2` the seed idle limit. Meaningless unless `paused` is set. An unknown code reads as `0` — a paused torrent is paused whatever the label says, and refusing to load one over a label would be the wrong trade. |
| `seed_ratio_milli` | int (optional, v5+) | This torrent's own seeding ratio in **thousandths** (`1500` is 1.5), or `0` to follow the daemon's `seed_ratio`. Thousandths because bencode has integers and no floats, and a ratio round-tripped through a float can persist as 1.499 where the operator wrote 1.5. |
| `added` | int (optional, v4+) | When the torrent was added, in **milliseconds** since the Unix epoch. The order `clove list` is in. Absent (v1–v3) reads as `0`, sorting before anything added since — which is true of it. A negative value clamps to `0`: a clock that ran backwards costs an ordering, not a start. |

Version history: **v1** initial; **v2** added the optional `paused` flag; **v3**
added the optional `sequential` flag; **v4** added the optional `added`
timestamp; **v5** added the optional `pause_reason` and `seed_ratio_milli`;
**v6** removed `trackers`.

`trackers` held the announce tiers and was never read back — the URLs come from
the sibling `.torrent`. A v1–v5 file still carries it, so the key remains
*accepted and ignored* on read; it is not written, and re-saving a torrent
drops it.

`added` is milliseconds rather than seconds on purpose. Ordering is the only
thing it is for, and at one-second resolution every torrent of a bulk add — a
scripted loop, say — shares a timestamp, falls through to the info-hash
tie-break, and comes out in hash order: exactly
the shuffle the field exists to remove. Ties still break on info-hash, so the
order is total whatever the clock does.

`have` and `verified` are stored separately on purpose: a crash between writing
a piece and verifying it costs a re-verification, never false trust.

Concretely, and this is what a reader is allowed to rely on:

- `have` is what the engine believed in memory. A piece enters it when its
  bytes pass SHA-1, which says nothing about whether the write reached the
  disk.
- `verified` is the weaker, truer claim: those pieces were hashed *and* the
  files were `fsync`ed afterwards. It is a subset of `have` by construction,
  and a file where it is not is refused on read.
- `verified` advances on each persist tick (after the sync) and on a clean
  stop, so it lags `have` by at most one tick while a torrent runs and catches
  up when it stops. A scan sets both, because a scan hashes what it read back
  off the disk.

**On load, only `verified` is published.** Anything in `have` beyond it is
re-verified before the torrent starts, which is what makes a crash cost a scan
instead of a swarm being served pieces nobody checked. Writing `verified` as a
copy of `have` — which clove did until 2026-07 — makes the field a lie and
removes that protection entirely.

Load also checks each file reaches the last byte its `verified` pieces need
(`stat`, no hashing). File missing, short or not a regular file → whole torrent
re-verified before start, so data deleted or truncated while the daemon was
stopped is never served as held. Same-length altered bytes not caught here;
`clove verify` covers that.

The canonical encoder/decoder and its hostile-input tests live in
`clove-core::resume`; this document tracks what that module guarantees.

## Compatibility procedure for a version bump

1. Add the new field(s) with a sane default so a *missing* field (old file read
   by new clove) is well-defined.
2. Bump `VERSION`.
3. Confirm old clove rejects the new file with the `FutureVersion` error (it
   does so for any `version` greater than it knows).
4. Note the change in the release notes.
