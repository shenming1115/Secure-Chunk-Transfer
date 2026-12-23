# S2 descriptive supplement (CP1 commitments)

**Descriptive / exploratory, not pre-registered.** This directory adds two measurement families that the CP1 proposal promised but that are not hypotheses of the S2 pre-registration:
1. CPU and memory use per component;
2. isolation latency, reassignment success, and verification cost against assignments avoided.

There are no tests and no p-values, and nothing here enters the Holm family.

The definitions (`DESCRIPTIVE-METHODS.md`) and the code (`s2_descriptive.py`, tests in `tests/`) were written and tested on synthetic data **before any formal S2 result was looked at**; the commit time is the evidence for that.

Nothing frozen is changed. The existing analysis code, `hypotheses-s2.json` (only read, for `expected_runs`), `S2-PREREG-LOCK.md`, the existing tests, `plan.csv`, `pilots.csv` and the orchestration are untouched. The only import from the existing code is the event parser `trustan.events.load_events`, which is used read-only.

## 1. What the formal runs actually leave behind (read from the code)

Source: orchestration `s2-orchestration` (`common.py`, `dc_single.py`, `sg_batch.py`) and SUT `48e12c3` (`cmd/coordinator/main.go`, `internal/metrics/events.go`, `internal/scheduler/scheduler.go`, `internal/receiver/store.go`, `internal/agent` fault log).

### Counters per role
- `counters-start-<role>.json` is written at launch for **every** role (`dc_single.py:388–391`).
- `counters-end-<role>.json` is written at cleanup only for roles that are **not** short-lived (`dc_single.py:675–679`). It exists for `nats`, `receiver` and `a0`…`a7`.
- `prepare`, `preparestale`, `natsversion` and **`coordinator`** have no end counter (`SHORT_LIVED_ROLES`, `dc_single.py:28`).

Content (`common.snapshot`, `common.py:304–319`):

| Field | Content |
|---|---|
| `cpu_stat` | every key of the cgroup v2 `cpu.stat`: `usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`, and `nr_bursts`/`burst_usec` on newer kernels |
| `memory_events` | `low`, `high`, `max`, `oom`, `oom_kill` (and `oom_group_kill` where the kernel has it) |
| other | `host_oom_kill`, `mem_available_kib` (host), host PSI and cgroup PSI (cpu/memory/io, `avg10/60/300`, `total`), `utc`, `monotonic` |

There is no `CPUUsageNSec`, `MemoryPeak`, `MemoryCurrent` or IO field. CPU is `cpu_stat.usage_usec`, the same quantity systemd shows as `CPUUsageNSec`.

The slice also has `slice-counters-start.json` and `slice-throttle-delta.json` (`nr_throttled`/`throttled_usec` only).

### DC guard
`dc-guard.jsonl` holds one line per role per observation, `{"role": …, "sample": <snapshot>}`, every `guard.poll_seconds` of the run profile (`dc_single.py:443–475`). It also has `observe_race` lines when a short-lived role exits between reads.

### SG
Per batch, not per run (`sg_batch.py:278–353`):
- `sender-counters-start.json` and `sender-counters-end.json` (snapshots of the Sender cgroup) and `sender-throttle-delta.json`;
- `guard.jsonl`: `kind=healthy`, `utc`, `bird_row`, `mem_available_kib`, PSI `avg10`;
- `guard-metrics.jsonl`: `utc`, `monotonic`, `cpu_stat`, `memory_events`, `host_oom_kill`, every `guard.poll_seconds`.

### events.jsonl (Coordinator)
Go struct `internal/metrics/events.go:16–37`:
- fields: `timestamp, type, trace_id, file_id, file_version, assignment_id, receipt_id, ground_truth, session_id, chunk_index, attempt, agent_id, status, reason, duration_ms, bytes, metrics, previous_event_hash, event_hash, audit_mac`;
- **`chunk_index` and `attempt` are `omitempty`**, so chunk 0 has no `chunk_index` field;
- timestamp: `time.Now().UTC()` at emission (`events.go:82–84`), RFC 3339 with nanoseconds (the parser keeps microseconds). `agent_state_transition` events carry the scheduler's transition time.

| Type | Where | Relevant fields |
|---|---|---|
| `assignment` | `main.go:963` | `agent_id` (target), `chunk_index`, `attempt`, `reason`, `bytes`, `metrics.decision`, `metrics.causal_trace`, `metrics.scheduler_decision_us` |
| `result` | `main.go:595` | `status` = `completed`/`rejected`/`failed`, or `ignored` when `ApplyVerifiedResult` returned an error; `reason` = Receiver reason or the error text; `duration_ms` (agent-reported); `ground_truth` |
| `timeout` | `main.go:506`, `513–515` | `agent_id`, `chunk_index`, `attempt`, `status=requeued`, `reason=lease_timeout` |
| `agent_state_transition` | `main.go:598` | `status` = new state, `reason`, `metrics.from/to/evidence_id/security_trust/operational_reliability/...` |
| `quarantine` | `main.go:603` | emitted when an agent becomes quarantined **while a result is applied**; `reason`, `metrics.penalty`, `metrics.until` |
| `final` | `main.go:648` | `status=verified`; `metrics.receiver_chunk_hash_nanoseconds`, `receiver_chunk_auth_nanoseconds`, `receiver_final_hash_nanoseconds`, `receiver_crypto_timing_complete`, `receiver_crypto_timing_scope`, `retry_attempts`, `unique_chunks_retried`, … |

Other types (`session_lifecycle`, `checkpoint_saved`, `scheduler_wait`, `provenance_policy`, …) are not used here.

**Security evidence** comes from a Receiver-verified rejection (except `write_failed`) or a receipt that fails verification (`scheduler.go:805–888`, `1075–1097`). The latter is logged as `ignored` with the texts `invalid receiver receipt` / `missing receiver receipt` / `receipt does not match expected chunk` (`scheduler.go:197–199`).

**Fault log**: `fault-<agent>.jsonl`, one JSON line per actual injection: `ts, agent_id, kind, field, session_id, chunk, attempt`.

**Receiver crypto timing**: per session; it accumulates BLAKE3 time for every hashed upload of a known session, including rejected ones, and excludes I/O (`internal/receiver/store.go:746`, `829`, `1157–1160`). It reaches the analysis only through the `final` event.

## 2. Data gaps (reported, not filled)

| Requested | Status |
|---|---|
| Memory peak / current per component | **Not available.** Not recorded anywhere: no `memory.current`, `memory.peak` or `MemoryPeak` in counters, guard samples or identity records. Only the `memory_events` limit-event deltas (`high`, `max`, `oom`, `oom_kill`) are reported, labelled as limit events, not usage. |
| CPU of the Coordinator and the other short-lived roles | **Not available** as end − start (no end counter). For the Coordinator only, a separately labelled lower bound (last `dc-guard.jsonl` sample − start) is reported in `resource_run_notes.csv`. |
| IO per component | Not recorded. |
| Sender CPU per run | Not available: one Sender serves a whole SG batch, so it is reported per batch. |
| Isolation decided in the scheduler tick | Only in `coordinator.log` (`QUARANTINE … reason=scheduler_update`, second precision), with no event: counted as `isolated_without_event`, no latency. |
| Verification cost in FAIL runs | No `final` event, so missing (counted). |
| BLAKE3 per individual chunk | Only the session total is recorded; reported as total, and as total divided by the file's chunk count. |
| SG background (sing-box, wg0, wg-de2) | Only from the hand-written snapshot files, if their directory is given; otherwise reported as missing. |

## 3. Attempt selection

Only the selected attempt of every planned row in `attempt-map.json`, and only when it is analysis-eligible and its batch is export-permitted with this run `VERIFIED`. Pilots are never included.

The exclusion list covers every other attempt directory: the raw INCOMPLETE attempts of rows 198, 332 and 379 (`not_selected`), the 48 attempts of `fl2sg20261109T12265593927fc5` (`sg_batch_unverifiable_sealed`, including the 47 whose raw `run.json` says PASS), and the pilots. `included_per_condition.csv` compares the included n with `expected_runs`. FAIL runs are included.

## 4. Output files (in a new directory; the program refuses an existing one)

| File | Content |
|---|---|
| `README.txt`, `SUMMARY.json` | banner, counts, exclusion reasons, missing counts, gaps |
| `excluded_attempts.csv`, `included_per_condition.csv` | selection |
| `resource_per_run_role.csv`, `resource_summary.csv`, `resource_run_notes.csv` | part A on Server A |
| `sg_sender_per_batch.csv`, `sg_sender_batches_not_reported.csv` | Server B Sender, per batch |
| `sg_background_per_batch.csv` | Server B background, from the snapshot files, if given |
| `isolation_per_agent.csv`, `isolation_status_counts.csv`, `isolation_summary.csv` | isolation |
| `reassignment_per_run.csv`, `reassignment_summary.csv` | reassignment (denominator, numerator, rate, and the split by cause) |
| `verification_cost_per_run.csv`, `verification_cost_summary.csv` | trade-off (a) |
| `assignments_after_isolation_summary.csv` | trade-off (b) |

Outputs name servers only as Server A (DC) and Server B (SG). They contain run IDs, condition IDs and agent IDs, but no address, host name, key or absolute path.

## 5. Tests

```
cd analysis && python -m unittest discover -s descriptive/tests -t . -v
```
14 tests on synthetic directories in the real formats:
- selection and exclusion reasons (including a d2-like unverifiable attempt with raw PASS);
- a FAIL run included;
- CPU seconds, with missing counters, counter wrap and time reversal flagged and never negative;
- the Coordinator lower bound and the guard interval;
- isolation latency, including the first failure on chunk 0 without `chunk_index`, ≥ 2 security failures before quarantine, the auxiliary latency from injection, no isolation, isolation known only from the log, and a quarantined honest agent;
- reassignment: multiple reassignments, the same agent, never completed, write_failed, timeout;
- verification cost, including no `final` event;
- Sender per batch and the snapshot grammar (both forms, an unrecognised line, a decreasing counter);
- inputs never written;
- an existing output directory refused;
- no address in the outputs.

The existing analysis tests are unchanged.

## 6. Running it on Server A (DC), later

Only after (1) the user has committed this directory and (2) the pre-registered S2 analysis has been run. Read-only towards the evidence; the output goes to a new directory:
```
( cd /root/capstone-demo/s2/analysis/descriptive && python3 -B s2_descriptive.py --attempts /root/capstone-demo/s2/attempts --sg-return /root/capstone-demo/s2/sg-return --config /root/capstone-demo/s2/analysis/hypotheses-s2.json --out /root/capstone-demo/s2/analysis/descriptive-20261110T000000Z )
```
Replace the timestamp in `--out` with the current UTC time; the program refuses an existing directory.

To include the Server B background, first copy `/root/capstone-s2/lock/snap-*-start.txt` and `snap-*-end.txt` from Server B to a new directory on Server A, for example `/root/capstone-demo/s2/sg-snapshots-copy/`, and add `--sg-snapshot-dir /root/capstone-demo/s2/sg-snapshots-copy`.

Expected last line: `S2_DESCRIPTIVE_DONE <out> included 400 excluded <n>`. 400 is the number of runnable plan rows with a selected attempt; a different number must be explained before anything is read.

The DC copy of the analysis code (`/root/capstone-demo/s2/analysis/`) must first be updated to the commit that contains this directory, with the SHA-256 checked as in earlier deliveries.
