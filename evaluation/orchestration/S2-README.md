# S2 orchestration (source delivery, pre-registration S2 v0.3.1)

**Status: SOURCE ONLY. Nothing here has been executed on Linux, on DC or on SG.** No syntax check on Linux, no process launch, no connection, no pilot, no collection. The only checks performed are offline on Windows: `python3 s2_check.py` (parsing, regeneration of `plan.csv` and `pilots.csv`, pure run-construction functions, delivery hashes).

This directory is a local git repository (no remote). Its first commit is **code-v5 byte-for-byte** (the S1-locked orchestration from DC `/root/capstone-formal/code-v5`, `code-v5-copy.tgz` SHA-256 `3a1dbd63…`, `B-SHA256SUMS` `1a10038d…`, all 17 files verified). Every S2 change is a reviewable diff on top of it: `git diff 7ee82df -- .`

## What this copy runs

Only the S2 kinds `s2` (a row of the reviewed `plan.csv`) and `s2-pilot` (a row of the registered `pilots.csv`). The formal and S1 kinds are refused; they run only from code-v5. The A/B delivery manifests of code-v5 no longer verify this copy (its files changed); this copy verifies itself against `S2-SHA256SUMS` instead (`s2_support.verify_s2_delivery`).

## Files

| file | role |
|---|---|
| `s2_conditions.py` | the pre-registered condition table (K01–K12, B01–B02, G01–G07, X01–X34 without X07, T01–T02; X07 = K05 is reserved and not run), mode configs, flag sets, scenario leases (S2-D16), sizes, budget classes, fixture per row, seeds with a non-overlap assertion (formal, S1, formal pilots, `config/experiments/*`, the S2 DC 1 GiB smoke runs; pilots spaced by 10), label uniqueness, run order phase → fixture group (1 GiB last) → SHA256-sort, the registered pilot list; `validate_plan` re-derives the plan and checks its SHA-256 |
| `s2_plan.py` | writes `plan.csv` (425 rows) and `pilots.csv` (62 pilots, grouped by fixture) and prints their SHA-256 |
| `s2_support.py` | S2 run construction used by `dc_single.py`: fixture registry, agents per scenario (token bucket, injection flags, `-fault-log`), Coordinator and Receiver arguments, manifest expectations, budgets and HET rate from the lock appendix (pilots: per-class pilot budgets from the profile), disk gate, payload deletion after a matching SHA-256, S2 delivery and binary checks, netem/CP1-topology refusal in code |
| `s2_check.py` | offline review checks |
| `profile.s2.TBD.json` | S2 profile template, **intentionally unrunnable** (`approved_for` null, all S2 values null) |
| `S2-LOCKED-PARAMETERS.json` | lock appendix: HET rate and plan budgets, all null (`status: TBD`) until the pilots; pinned by `S2-SHA256SUMS`; plan rows refuse until `status: locked` |
| `plan.csv`, `pilots.csv` | generated; SHA-256 printed by `s2_plan.py` |
| `dc_single.py`, `dc_support.py`, `common.py`, `bound_exec.py`, `fixture64.py`, `sg_batch.py`, `sg_reconcile.py` | code-v5 files with S2 hooks (see below) |

## Changes to code-v5 files (all marked "S2" in the source)

* `dc_single.py`: S2 kinds only; S2 delivery check; S2 profile approvals (`s2_pilot_candidate`, `s2_frozen`); rows from `plan.csv`/`pilots.csv`; per-class budget from the lock appendix (pilots: per pilot class from the profile); fixture by file size (sample offsets relative to size); the 64 MiB v1 stale fixture for STC/STB (`--dc-stale-fixture`); S2 build pins from the profile (`s2_sut`) instead of the frozen 91402b2 pins; disk gate (≥ 4 GiB free) before the payload copy — below it the attempt is sealed INCOMPLETE with a batch STOP marker — and again in the executor; agents from `s2_support.agents` (count, token bucket, injection flags, per-agent `fault-<agent>.jsonl` in the run directory); `preparestale` (the STB stale-manifest prepare; renamed from `prepare_stale` after the pilot finding of 2026-11-07, because unit names may contain only letters and digits) is a short-lived role like `prepare`; cleanup stops every registered role in reverse launch order (a0–a7); STB prepares `manifest-v1.json` (previous version, `-file-version 0`, its own session, this run's temporary secret); Coordinator `-chunk-size`, `-timeout` = scenario lease, S2 flag set (`-checkpoint-min-interval 1s -dispatch-saturation-break -async-final-confirm`), `-round-robin-agents` (launch order); Receiver `-async-finalize` for the S2 flag set; fault window only for TEMP (S1 schedule, Coordinator at anchor + 5 s) and SH (formal schedule); `run.json` sizes and ground truth from the row; **after `run.json` is written and read back, `source.bin` and `received.bin` are deleted only when `run.json` on disk holds a non-empty SHA-256 that matches the file, and the JetStream store `nats-data` is deleted** (pre-registration §11); deletion errors never raise, they are recorded as `payloads_kept` next to `payloads_deleted_after_sha` in `orchestration.json`; `request.json` and `orchestration.json` record the HET rate passed to the slow Agent and the lock appendix SHA-256. `port_ready` (review 2026-11-09): a single listener line whose local address is exactly `127.0.0.1:<port>` but which has no `users:(…)` section means "not ready yet" and is polled again within the gate deadline (`ss -p` reads the process table before the socket dump, so a socket opened in between is listed without its process); several lines, a non-loopback address or another pid are still refused as `foreign/nonloopback listener`.
* `dc_support.py`: `validate_run_json` accepts the S2 sizes (64/256/1024 MiB, 64/256/1024/4096 KiB).
* `common.py`: `load_profile` accepts the S2 schema and approvals only.
* `bound_exec.py`: accepts the roles `preparestale` and `a4`–`a7`.
* `fixture64.py`: `--s2-fixture NAME` generates a registry fixture (size and IV), deletes the zero input, and refuses a SHA-256 that differs from the pre-registered value; receipt schema `public-fixture-s2-v1`.
* `sg_batch.py`: S2 delivery check, the S2 build's Sender (SHA from the profile), the batch's S2 fixture (any served registry fixture); `s2_support` is imported inside `start` only, so guard, stop and finalize never depend on it. **The ufw and BIRD logic is byte-for-byte unchanged** (no changed line mentions ufw or bird).
* `sg_reconcile.py`: only `s2` runs are analysis-eligible; S2 delivery check; `s2-pilot-budget-proposal --budget-class X --pilot-dir …` (three pilots per class; HET from `het` and `het-static` together, all at the lock appendix rate; the formal rule `ceil(max × 3 / 10) × 10`); `s2-het-rate-proposal --pilot-dir …` (all 18 calibration pilots, nine rates from 2 MiB/s to 256 KiB/s; a rate with a FAIL pilot is disqualified, not rerun; every completed result must carry `duration_ms` > 0; the pre-registered rule, falling back to the slowest eligible rate, or `het_executable: false` when no rate meets the lease constraints). `reconcile --sealed-unverifiable-approval TEXT` (review 2026-11-09, batch s2f-d2): for a sealed SG batch that stays `PENDING_SG_BATCH_VERIFICATION`, and only when the returned receipts are the original handoff and the sealed end receipt (end SHA, batch ID, start receipt of every run, fixture, profile, SG clock proof), every run of the batch is mapped to `SG_BATCH_UNVERIFIABLE_SEALED` with effective `INCOMPLETE` (never analysis-eligible; raw `run.json` unchanged), its provisional selection is cleared so it is retried like any INCOMPLETE run, the superseded batch map is archived byte for byte, an existing batch STOP marker is kept, and an entry is appended to `reconcile-ledger.jsonl`; a plain reconcile of a batch mapped this way is refused. Without the option nothing changes.

## Fixtures (pre-registered SHA-256, computed before the lock)

AES-256-CTR keystream over zeros, public key `00 01 … 1f`, no salt. The 64 MiB v2 value reproduces the formal fixture.

| name | size | IV | SHA-256 | used by |
|---|---|---|---|---|
| `64mib-v2` | 64 MiB | `00 01 … 0f` | `4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b` | every 64 MiB condition (= formal) |
| `64mib-v1` | 64 MiB | `01 02 … 10` | `d029168693c1c3feb2c48a36e0082ffb2ba0891d2459ffb1b40dea32ea1c52a1` | STC/STB stale data (DC only) |
| `256mib` | 256 MiB | `00 01 … 0f` | `e564bb9e36a24b6f2d44b817e5bade7ea603e62197fa0dfef5f8f0830d78477b` | G01 |
| `1gib` | 1 GiB | `00 01 … 0f` | `369d49c2faf9dcb2b9ae2d80fd87ac56c42cc37704b70cbf90522d3d99c972f1` | G02 |

## Before any run (none of this is done)

1. Reviewer approves this source, `plan.csv` (regenerated independently), `pilots.csv`, the pre-registration, the analysis commit and the benchmark.
2. The S2 build is produced from the locked `feature/s2-cp1-completion` commit; its commit, `build-info.txt` SHA-256 and binary SHA-256s are pinned in the S2 profile (`s2_sut`).
3. Profile values (resources, guard, timeouts, clock as in the formal profile; per-class pilot budgets) are reviewed; `approved_for = s2_pilot_candidate`. Pilot batches run one fixture at a time: `pilots.csv` lists the pilots grouped by fixture (64 MiB, 256 MiB, 1 GiB) and by index inside a group; the index is a pilot's identity (seed `26100000 + 10 x index`), not its run order.
4. HET calibration pilots run; `s2-het-rate-proposal` proposes the rate; after review it is written to `S2-LOCKED-PARAMETERS.json` (new `S2-SHA256SUMS`). If no rate is eligible, `het_executable` is false: HET conditions and HET budget pilots refuse to run, no candidate is added. Then the budget pilots and the STC/STB Linux checks run; `s2-pilot-budget-proposal` per class; after review the budgets are written and `status` becomes `locked`; `approved_for = s2_frozen`.
5. netem (X32–X34) and CP1 topology (T01–T02), including their pilots, are refused in code (`s2_support.UNIMPLEMENTED_CONDITIONS`): no tc/netem or topology implementation exists here. Lifting the refusal needs a reviewed change of the source; CP1 topology pilots are registered together with that change.

## Known limits of this delivery

* Linux behaviour is NOT_EXECUTED; the code-v5 B-README caveats apply unchanged (systemd slices, guards, resource limits).
* `check-A.ps1`/`check-B.ps1` and the A/B static reviews describe code-v5 and are kept unchanged for provenance; they do not describe this copy.
* The 1 GiB fixture needs about 1 GiB on SG and, per G02 run, the fixture plus one copy and the received file on DC (about 3 GiB), within the 4 GiB disk gate.
