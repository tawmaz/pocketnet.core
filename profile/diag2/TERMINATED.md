# diag2: controlled re-sync — TERMINATED (contaminated by neighbor IO)

**Status: stopped by user 2026-12-17 ~03:40 UTC after ~2h55m of syncing.**

## Purpose

Separate two hypotheses for the aged datadir's 22–36 s WAL-cap TRUNCATEs
(at 9.6 GB DB, height ~1.39 M):

- **H1 (fundamental):** checkpoint duration scales with DB size (page scatter
  + RAID-Z read-modify-write on a DB far larger than the 512 MB cache).
- **H2 (artifact):** the aged datadir's state (6.1 GB WAL recovery left by the
  nockpt run, general wear) caused the degradation; a clean sync would stay
  fast at any size.

Design: fresh genesis datadir, bench off, minute-resolution monitor of
height / DB bytes / WAL bytes / last checkpoint duration
(`/root/diag2_monitor.sh` → `profile/diag2/monitor.log`), plus the
checkpoint log lines (`profile/diag2/checkpoint_history.log`, 607 entries).

## Why it was stopped

The user identified that **two other nodes were running against the same
SSD raidz**, adding IO pressure that corrupts any checkpoint-duration
measurement. The experiment cannot distinguish DB-size scaling from neighbor
IO contention on shared storage. User plans to re-run on dedicated hardware
(VM on a dedicated SSD, e.g. Optane, or an SLOG device on x11sdv which hosts
the zfs raidz).

## Partial results (directional only — contaminated)

Checkpoint duration vs DB size (from monitor.log, 170 samples):

| DB size  | n  | mean  | max     |
|----------|----|-------|---------|
| <0.5 GB  | 25 | 2.37 s | 3.77 s  |
| 0.5–1.5 GB | 76 | 3.48 s | 19.87 s |
| 1.5–2.5 GB | 45 | 4.56 s | 20.63 s |
| 2.5–4 GB   | 24 | 3.31 s | 13.92 s |

- Means trend upward (2.4 → 4.6 s) from 0.4 GB to 2.5 GB, but 20 s spikes
  already appear at 0.5–1.5 GB and the last bucket dips (n=24, noisy).
- Cadence also rose sharply (45–60 s → 10–25 s) as sync rate climbed, so
  TRUNCATE duty cycle reached ~20–33% of wall clock at only 2.5 GB.
- **Neither trend can be attributed to DB size vs neighbor IO on this
  hardware.** No verdict on H1/H2.

## Run facts

- Started 2026-12-17 00:46 UTC from genesis (height 0); first launch attempt
  failed because this fork refuses a nonexistent `-datadir`
  (`pocketcoind.cpp:76` — it will not create the directory; `mkdir -p` first).
- Stopped clean at height **848,474**, DB **3.14 GB**, after ~2h55m
  (rate varied 55–130 blk/s, supply-confounded).
- Prior archive (the user's real progress, untouched):
  `/root/.pocketcoin-test.pre-diag-20261216` (16 GB, height ~1.39 M).
- Experiment datadir preserved at:
  `/root/.pocketcoin-test.diag2-terminated-20261217` (can be wiped on request).
- Hourly automation and monitor both removed/stopped; nothing left running.

## To re-run later

1. Dedicated storage (or neighbor nodes paused), fresh datadir:
   `mkdir -p /root/.pocketcoin-test` then the standard
   `pocketcoind-step2a` launch command (see
   `profile/SHIP-NOTES-20261216.md`).
2. Restart `profile/diag2`-style monitor (script retained at
   `/root/diag2_monitor.sh`; point it at the new datadir).
3. The decision-relevant measurement is checkpoint duration vs `db_bytes`
   through the 9.6 GB region; keep the run under 24 h if possible to limit
   supply drift, and record neighbor-node activity in the notes.
