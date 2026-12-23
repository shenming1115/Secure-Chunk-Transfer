# S2 descriptive supplement: methods

**Descriptive / exploratory, not pre-registered.** None of the quantities below
is a hypothesis of the S2 pre-registration (`S2-PREREG-LOCK.md`). There are no
tests, no p-values and no entry in the Holm family. The definitions were written
and tested on synthetic data before any formal S2 result was looked at; the
commit time of this directory is the evidence for that.

The code is `s2_descriptive.py` in this directory. It only reads the attempt
directory, the SG return directory and, optionally, a directory of SG snapshot
files, and writes into a new output directory (it refuses one that exists).

## 0. Which attempts are used

For every planned S2 run (`attempt-map.json`, schema `formal-attempt-map-v1`;
pilot rows `S2-PILOT-*` are never included) the **selected attempt**
(`selected_attempt`) is used only when all of the following hold:

1. its directory exists and its `request.json` has `kind == "s2"` and the same `run_id`;
2. its outer `orchestration.json` has `analysis_eligible == true`;
3. the batch map of its SG batch (`batch-map-<sg_batch_id>.json`) has
   `export_permitted == true` and lists this run with `validation == "VERIFIED"`
   and `analysis_eligible == true`.

Attempts are never discovered by walking directory names. Every other attempt
directory found under the attempt root is listed in `excluded_attempts.csv`, with
one reason:
- `pilot`;
- `not_selected` (superseded by a retry; this covers the raw INCOMPLETE attempts of rows 198, 332 and 379);
- `not_analysis_eligible`;
- `batch_not_export_permitted`;
- `sg_batch_unverifiable_sealed` (batch `fl2sg20261109T12265593927fc5`, 48 attempts);
- `missing_files`.

`included_per_condition.csv` compares the included n with `expected_runs` of
`hypotheses-s2.json` (read only).

FAIL runs are valid data and are included (for example a performance-only
`FINAL_VERIFY_FAILED`). Metrics that need a `final` event are then counted as
missing for that run.

## 1. Resource use (part A)

**Source** (orchestration `common.snapshot`, `dc_single.py`):
- `counters-start-<role>.json` is written at launch for every role.
- `counters-end-<role>.json` is written at cleanup only for roles that are not short-lived.
- Each snapshot holds `cpu_stat` (every key of the cgroup `cpu.stat`, including
  `usage_usec`), `memory_events`, `host_oom_kill`, `mem_available_kib`, host and
  cgroup PSI, `utc` and `monotonic`.

**CPU seconds per run and role** =
(`end.cpu_stat.usage_usec` − `start.cpu_stat.usage_usec`) / 10⁶. This is the cgroup v2 counter (microseconds), the same quantity systemd reports as `CPUUsageNSec` (nanoseconds).

The value is not produced (the pair is flagged instead) when:
- a file or key is missing (`missing_counters`);
- `end.monotonic < start.monotonic` (`time_reversed`);
- the difference is negative (`counter_reset_or_wrap`).

Negative values are never reported.

**Roles with this measure**: `nats`, `receiver`, and every Agent `a0`…`a7`. Each Agent role is mapped to its agent id and ground truth by its launch position in `request.json` `s2.agents`, so attack and slow agents are reported separately.

**Coordinator, prepare, preparestale, natsversion** are short-lived roles and have **no end counter**. Their CPU use is **not available**. As a separately labelled lower bound, the Coordinator's `usage_usec` at its last `dc-guard.jsonl` sample minus its start value is reported as `coordinator_cpu_lower_bound_s`. It is never mixed into the CPU table. It misses at most one guard poll interval plus the exit.

**Memory peak is not available.** No snapshot, guard sample or identity record contains `memory.current`, `memory.peak` or systemd `MemoryPeak`/`MemoryCurrent`. The output reports instead, clearly labelled as *limit events, not usage*, the per-role deltas of `memory_events` `high`, `max`, `oom` and `oom_kill`. Nothing is substituted for memory use.

**DC guard sampling**: `dc-guard.jsonl`, one `snapshot` per role per observation, every `guard.poll_seconds` of the run profile. The median interval of the slice samples is reported per run.

**Summary**: by condition × fixture size (MiB) × role class: n, median, IQR (Q1, Q3), minimum, maximum, and the number of runs where the value is missing. The role classes are nats, receiver, agent:<ground truth>, and agent:<agent id> for the attack, slow and temporary agents.

**SG Sender** (Server B), per SG batch:
- the Sender serves every run of its batch, so its CPU cannot be attributed to a run;
- `sg-return/<name>/sender-counters-start.json` and `sender-counters-end.json` give the batch's Sender CPU seconds, by the same rule as above;
- the batch duration comes from `batch-start.json` `utc` to `batch-end.json` `ended_utc`;
- only batches with `export_permitted` are reported; the others are listed;
- Server B also runs unrelated services (sing-box, the WireGuard interface `wg0`, and from batch s2f-d2 on also `wg-de2`), so the Sender figure is the Sender's own cgroup only.

**SG background** (optional `--sg-snapshot-dir`): files `snap-<batch>-start.txt` and `snap-<batch>-end.txt` (copied from Server B). These are written by hand, so the parser accepts two forms, and nothing else:
- `key=value` tokens on a line;
- a two-token line `key value`.

A line may start with a scope word (`enp1s0`, `wg0`, `wg-de2`, `sing-box`); its keys are then prefixed with that scope. Recognised keys:
- `rx_bytes`/`rx`, `tx_bytes`/`tx` per interface;
- `CPUUsageNSec`, `MemoryCurrent`, `NRestarts` for sing-box;
- `time`/`utc`.

Differences (end − start) are reported per batch as **background load** in their own table. They are never subtracted from or added to the Sender figure. Unrecognised lines are listed. A missing file or directory is reported as missing.

## 2. Isolation and reassignment (part B)

**Event source**: the Coordinator `events.jsonl`, read with the existing parser `trustan.events.load_events`. Timestamps are the Coordinator's `time.Now().UTC()` at emission (RFC 3339 with nanoseconds, read to microseconds). `agent_state_transition` events carry the scheduler's transition time.

`chunk_index` and `attempt` are `omitempty` in the Go struct, so a missing field means 0.

**Security failure (confirmed)** of agent X: a `result` event of X with either
- `status == "rejected"` and `reason != "write_failed"` (a Receiver-verified rejection; `write_failed` is a Receiver storage failure and is not evidence about the agent: `scheduler.go:868–873`), or
- `status == "ignored"` and `reason` one of `invalid receiver receipt`, `missing receiver receipt`, `receipt does not match expected chunk`. A receipt that fails verification is logged as `ignored`, and the scheduler records it as security evidence (`scheduler.go:807–813`, `858–864`).

`failed` results and `timeout` events are transport failures, not security evidence.

**Isolation decision**: the first `quarantine` event of X (emitted when X becomes quarantined while a result is applied, `main.go:601–604`). Quarantines that arise in the scheduler tick are only written to `coordinator.log` (`QUARANTINE agent=X reason=scheduler_update`, second precision) and have **no event**. They are counted (`isolated_without_event`), but no latency is computed for them.

**Isolation latency** (per run and malicious agent; the ground truth is `persistently_malicious` or `on_off_malicious`, so it covers PM, STC, STB, MDT-*, RPL, FRG and the SH on-off agent):
- `t_quarantine − t_first_security_failure`, in seconds;
- also reported: `security_failures_before_quarantine` (count with time ≤ t_quarantine). Dual-Trust needs at least two pieces of security evidence before quarantining, so this count shows how many it took;
- if the quarantine precedes the first security failure, no value is reported and the pair is flagged.

**Auxiliary latency**: `t_quarantine − t_first_injection`, where `t_first_injection` is the earliest `ts` in `fault-<agent>.jsonl` (the agent's own record of an actual injection, same host clock as the Coordinator).

Agents without a quarantine are counted by class: no security failure; security failures but never quarantined; quarantined only through `scheduler_update`. Quarantines of honest agents are counted separately as context.

**Reassignment success rate** (per run and summed per condition):
- assignments and results are matched by `(chunk_index, attempt)`;
- an attempt **failed** when its result is a security failure, `failed`, or `rejected` with `write_failed`, or when a `timeout` event exists for that `(chunk, attempt)`;
- a chunk is **reassigned after a failure** when it has a failed attempt by agent X and a later assignment;
- the first failure is the earliest by event time;
- **numerator**: such chunks whose earliest accepted completion came from an agent other than every agent that failed on that chunk. An accepted completion is a `result` with `status == "completed"`; the Coordinator logs `completed` only when the scheduler accepted the result, and a result whose receipt fails verification is logged as `ignored` (`main.go:575–578`).

Reported: denominator, numerator and rate. These are split by the cause of the first failure (security / transport-or-timeout / receiver write_failed); the main rate excludes write_failed. Chunks completed again by the same agent and chunks never completed are counted separately.

**Trade-off**
- (a) **Verification cost**: the Receiver's own timing in the `final` event, `receiver_chunk_hash_nanoseconds` (BLAKE3 over chunk payloads; every hashed upload of the session, including rejected ones; I/O excluded; scope string `v2_chunk_payload_blake3_chunk_hmac_final_blake3_excludes_io`), plus `receiver_chunk_auth_nanoseconds` (chunk HMAC) and `receiver_final_hash_nanoseconds`.
  - Reported per run: seconds, and the hash time divided by the file's chunk count.
  - Only when `receiver_crypto_timing_complete` is true; otherwise, or without a `final` event (FAIL runs), it is missing.
  - The Receiver hashes up to 4 uploads concurrently, so this is CPU time spent on hashing, not time on the critical path.
- (b) **Assignments avoided after isolation**, per run and isolated agent, all observed:
  - assignments to X after its quarantine;
  - all assignments after the quarantine;
  - the number of agents;
  - X's security failures and the mean time from assignment to its failed result before the quarantine.
  
  The only derived number is the equal-share counterfactual `avoided ≈ assignments after quarantine / n_agents − assignments to X after quarantine`, labelled as resting on the assumption that without quarantine X would have received an equal share.

(a) and (b) are **not** combined into a net benefit: (a) is Receiver CPU time and (b) is a count of assignments under an assumption, and no measured quantity connects them.

**Per-condition summary**: n, median, IQR and maximum for each metric, and the count of runs or agents where it is missing or no isolation happened.

## 3. Statistics

Quartiles use Python `statistics.quantiles(method="inclusive")` (linear interpolation, the same as NumPy's default). With n = 1 only the median is given. Nothing is imputed.
