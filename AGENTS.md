# Standing directives for work on this branch

These are decisions, not suggestions. Read them before planning any experiment
or code change on `syncing_performance_optimization`.

## 1. No more buffer-size / cache / WAL-cap tuning experiments

**Do not run, queue, or propose further experiments that tune
`-sqlcachesize`, `-dbcache`, `-sqlwalcap`, `-sqlwalflush`, `-sqlflushcachesize`
or any similar sizing knob.** That work is done and it is not where this branch's
value is.

Why, as decided on 2026-12-16:

- Those knobs trade one machine's RAM against another machine's I/O. What they
  measure is system-specific and does not generalise; a number tuned on this
  20 GB host says nothing about a node on a laptop or a 128 GB server.
- It is fiddly optimisation of a path that has already been optimised. The
  December work established the current settings (512 MB cap, `normal` sync,
  512 MB page cache) and further nudging is diminishing returns.
- The large wins left on this branch are **architectural**: code that is on the
  critical path but does not need to be there, and work that could run in
  parallel but is serialised by a lock or a single-writer constraint.

What to do instead: get work **off** the critical path (ConnectBlock under
`cs_main`, the payload insert, the web indexer), and **widen parallelism**
(where a component is embarrassingly parallel but starved — the web indexer runs
at ~12 heights/s during IBD and ~114 alone).

Recorded results that came out of the tuning track, for reference and so nobody
re-runs them:

| knob | finding | where |
|---|---|---|
| `-sqlwalcap=0` vs the 512 MB cap | cap regime is **1.51x** faster at matched height | `profile/4h-results.md` |
| `-sqlwalflush` (background flusher) | no throughput gain, ~430 GB extra I/O; stays default 0 | `profile/4h-results.md` |
| `-webpauseibd` | worth ~6% during IBD, not the source of the 2.2x | `profile/4h-results.md` |
| `-sqlcachesize` | **never A/B'd on mainnet**; ships at 100 MB, every measured row passed 512 | open, deliberately deprioritised |

If a future measurement genuinely requires changing one of these knobs to
isolate something else, say so explicitly in the run log and why.

## 2. Consensus neutrality is non-negotiable

No change may alter consensus or validation outcomes. Performance and
diagnostics work only. `web.*` is reporting-only and may be moved freely;
anything consensus-read may not be moved without proof. Every code change ships
with tests.

## 3. Measurement hygiene that has already been learned the hard way

- **Partial windows are not usable for cross-run comparison.** `tipcap0` looked
  within 5% of `tip` at +5,400 s and finished 25% down. Wait for the full
  window, or compare at matched height.
- **Afternoon runs are supply-bound** (28–31 blk/s) where evening runs reach
  76–122. Never quote a blk/s from a short leg as a throughput result.
- **`-debug=bench` costs ~9%**; it is for attribution, never for headline rates.
- Archive `debug.log` before any run that wipes the datadir — the harness has no
  archive step and `tipcap0`'s per-checkpoint timings were lost that way.
- Never compile while a node is syncing; `-j5` or lower otherwise.
