# S2 netem supplement analysis (X32–X34)

`s2_supplement_analysis.py` describes the netem supplement runs registered in lock record 13.21 and executed in 13.22: X32 delay50, X33 loss05 and X34 rate20, plan.csv rows 401–415, 5 runs each. It also lists the formal control B01 side by side.

It is **descriptive only**: there are no hypothesis tests and no p-values, it is not part of the Holm family, and its data is never merged with the formal analysis. It changes nothing in the pre-registered analysis or the 13.20 descriptive supplement:
- `analyze.py`, `trustan/`, `tests/`, `descriptive/` and `hypotheses-s2.json` are untouched;
- `hypotheses-s2.json` is only read.

## Standard library only

The script runs with `python3 -I -X utf8 -B`, because DC has no numpy. The section 7 metrics come from the frozen analysis code, called read-only:
- `trustan.runs.load_run`
- `trustan.metrics.run_metrics`, called with the `quarantine_penalty` and `penalties` of `hypotheses-s2.json`, like `trustan.hypotheses.compute_metrics`
- `trustan.s2.run_extras`
- `trustan.s2.condition_summary`

These modules import only the standard library. `trustan.hypotheses` imports `trustan.stats`, which imports numpy and scipy; the script never imports either module, and the tests check that numpy, scipy and matplotlib stay unloaded. For that reason, isolation F1 is counted directly from the frozen `AgentMetrics.quarantined` instead of calling `trustan.hypotheses._isolation_f1`.

CPU per role, the isolation status and counts, reassignment, and the Receiver BLAKE3 timing use the 13.20 definitions in `descriptive/s2_descriptive.py`, also read-only.

## Selection rule (any failure: exit 3, nothing written)

**Supplement runs** (`--supplement-attempts`; the directory must be named `attempts-supplement`):
1. `plan.csv` has the locked SHA-256 `4b2773e7…`. Its rows 401–415 are the 15 planned runs, 5 each of X32/X33/X34, all phase `5-netem`.
2. `attempt-map.json` is `formal-attempt-map-v1` and has no non-pilot row outside rows 401–415.
3. Every planned run has a `selected_attempt`.
4. `request.json` of that attempt has:
   - kind `s2-supplement`;
   - the same `run_id` and `planned_run_id`;
   - the locked plan SHA-256;
   - exactly the plan row, with integers as `dc_single` stores them.
5. `run.json` is PASS or FAIL. `orchestration.json` has:
   - the same `effective_outcome`;
   - `analysis_eligible` true;
   - `batch_validation` `VERIFIED`;
   - `raw_run_json_sha256` equal to the SHA-256 of `run.json`.
6. The batch map has `export_permitted` true and lists the run `VERIFIED`, eligible, with the same outcome and SHA-256.
7. `netem-summary.json`:
   - has `effective` true;
   - has every validity check true;
   - has a `profile` equal to the row's budget class.
8. The labels in `run.json` (scenario/mode/variant) equal the condition table of `hypotheses-s2.json`.
9. `budget_seconds` equals the locked budget of its class in `S2-SUPPLEMENT-PARAMETERS.json`, which must have status `locked`.
10. `trustan.runs.load_run` keeps the run valid, with the same outcome.

**Control B01** (`--formal-attempts`):
- The same rule applies, with these differences:
  - kind is `s2`;
  - the budget is the lock appendix `centre` budget of `hypotheses-s2.json`;
  - the run must not carry a `netem-summary.json`.
- B01 must equal the netem rows in every plan field except condition, phase, variant, budget class, repetition, seed and run_id: scenario, mode, flag set F, lease 10 s, 64 MiB, `64mib-v2`, 256 KiB, 4 agents, scheduler config and its SHA-256.

Pilots, including the n1 INCOMPLETE pilot 42 and its n1b retry, appear only in `excluded_attempts.csv`, as does every other attempt directory of the supplement root. The formal root is only read for the 5 B01 rows.

A frozen consistency check that fails stops the analysis with exit 4 and nothing written. These are `trustan.s2.S2AnalysisError` (for example the write_failed rule of section 7.1) and `EvidenceError`.

An existing output directory is refused with exit 2.

## Outputs (new directory)

| file | content |
|---|---|
| `included_runs.csv` | the 20 selected runs |
| `excluded_attempts.csv` | every other attempt of the supplement root, with its reason |
| `metrics_per_run.csv` | per run: completion time, verified throughput, retransmission ratio (confirmatory and total), timeouts, write_failed, requeue identity, detection, isolation, reassignment, Receiver BLAKE3 time and its share of the completion time |
| `metrics_by_condition.csv` | median, Q1, Q3 (`statistics.quantiles`, inclusive, as `trustan.s2._median_iqr`), min and max per condition |
| `cpu_per_run_role.csv`, `cpu_by_condition_role.csv` | CPU seconds per role; the Coordinator is a lower bound |
| `isolation_per_agent.csv` | the 13.20 isolation rows |
| `comparison_vs_B01.csv`, `COMPARISON.md` | side by side with B01, no tests; the header states that GRO and rx-gro-hw were off in the netem runs and on in B01 |
| `netem_evidence_per_run.csv`, `netem_evidence_by_condition.csv` | mean packet length, mirred bytes and packets, netem qdisc drops (the actual loss05 drops), connect time before and with netem, GRO and rx-gro-hw states, the host `TcpRetransSegs` delta |
| `memory_peak_per_run_role.csv`, `memory_peak_by_condition_role.csv` | memory peaks per role, median and max; supplement runs only |
| `SUMMARY.json` | counts, medians, the `trustan.s2.condition_summary` of each condition (both FPR definitions, quarantine rules, requeue identity, detection), the limitations, and the SHA-256 of the inputs and of the code |
| `README.md`, `SHA256SUMS` | — |

## Limitations (also in the output)

- **`nstat` can't show this loss.** DC's counters are host-wide and show only DC's own retransmissions. Loss happens SG→DC and the SG Sender retransmits, so loss05 is not visible there.
- **Receive offloads differ.** GRO and rx-gro-hw were off in the netem runs and on in B01.
- **Memory only for the supplement runs.** Memory peaks exist only for the supplement runs (13.20 gap).
- **Coordinator CPU is a lower bound**, and the Sender's CPU is per batch.
- **delay50 can reorder packets.** Its jitter is uniform, the netem default.
- **No bootstrap intervals.** n = 5. 13.21 asks for median and IQR, so no bootstrap intervals are given.

## Tests

```
cd analysis && python -m unittest discover -s supplement/tests -t . -v
```
50 tests in all (38 for the analysis, 12 for the diagnosis below). The analysis tests use synthetic attempt directories:
- 5 check a valid input set: all outputs and SHA256SUMS, exclusions, metric and evidence values, the comparison header, and that no third-party module is imported.
- 33 break exactly one rule each and check the refusal and that nothing is written.

## Diagnosis of the retransmission and reassignment metrics

`s2_supplement_diagnosis.py` is read-only and descriptive. It uses the same inputs, selection and refusal rule as the analysis. For each of the 20 runs it writes:

1. **`retransmission_per_assignment.csv` and `retransmission_causes_per_run.csv`.**
   - Every assignment with attempt ≥ 2, with the `events.jsonl` event that ended the previous attempt.
   - The cause categories:
     - `receiver_rejected_security`: `result`, status rejected;
     - `receiver_write_failed`;
     - `agent_reported_failure`: `result`, status failed. The error text is taken from `agent-<id>.log`, `error=`;
     - `coordinator_invalid_receipt`;
     - `lease_timeout`: `timeout` event;
     - `key_revocation_release`;
     - `unexplained`.
   - Also listed:
     - the probation assignments (`metrics.decision.state`);
     - the assignment reasons;
     - `scheduler_initiated_reassignment`, always 0, because the SUT at 48e12c3 has no such path.
2. **`malicious_timeline.csv`.** Every assignment of the malicious agent (with its state at assignment time), its results, transitions and quarantine events. It also shows the quarantine expiry, derived from `quarantine.metrics.until`, because the probation transition is not written to `events.jsonl`.
3. **`reassignment_chunks.csv`.** The chunks in the numerator and denominator of the "completed by another agent" rate, and who completed the others.
4. **`code_references.csv` and `DIAGNOSIS.md`.** The definitions with file and line in the frozen code (found at run time), the SUT lines read for the cause names, and the per-run and per-condition numbers behind each median.

Three internal cross-checks run against the frozen definitions:
- retry bytes against `trustan.s2.retransmission`;
- per-chunk classes against `descriptive.reassignment_rows`;
- assignments after isolation against `descriptive.isolation_rows`.

Any difference stops the script with exit 4 and nothing written. The tests (12) are in `tests/test_s2_supplement_diagnosis.py`.

## Running on DC

Every command is one line, run as root.

1. On the workstation, after the commit, build the code package: about 0.3 MB, with the frozen `trustan/`, `descriptive/` and `hypotheses-s2.json` of the same commit, plus `supplement/`. Note its SHA-256, then upload it to `/root/capstone-demo/upload/`:
   ```
   git archive --format=tar -o s2-analysis-supplement-code.tar HEAD analysis/trustan analysis/descriptive analysis/supplement analysis/hypotheses-s2.json
   ```
2. On DC, check the package and unpack it into a new directory:
   ```
   ( test ! -e /root/capstone-demo/s2/analysis-supplement-code && sha256sum /root/capstone-demo/upload/s2-analysis-supplement-code.tar && install -d -m 0700 /root/capstone-demo/s2/analysis-supplement-code && tar -xf /root/capstone-demo/upload/s2-analysis-supplement-code.tar -C /root/capstone-demo/s2/analysis-supplement-code && ls /root/capstone-demo/s2/analysis-supplement-code/analysis/supplement )
   ```
3. Check that the frozen code equals the copy used for 13.19/13.20:
   ```
   ( cd /root/capstone-demo/s2 && for f in trustan/__init__.py trustan/events.py trustan/metrics.py trustan/quality.py trustan/runs.py trustan/s2.py descriptive/s2_descriptive.py hypotheses-s2.json; do cmp analysis-prereg/analysis/$f analysis-supplement-code/analysis/$f && echo "SAME $f"; done )
   ```
4. Run the analysis. It only reads `attempts-supplement` and `attempts`:
   ```
   ( cd /root/capstone-demo/s2/analysis-supplement-code/analysis/supplement && python3 -I -X utf8 -B s2_supplement_analysis.py --supplement-attempts /root/capstone-demo/s2/attempts-supplement --formal-attempts /root/capstone-demo/s2/attempts --plan /root/capstone-demo/s2/orch/plan.csv --supplement-parameters /root/capstone-demo/s2/orch/S2-SUPPLEMENT-PARAMETERS.json --config /root/capstone-demo/s2/analysis-supplement-code/analysis/hypotheses-s2.json --out /root/capstone-demo/s2/analysis/supplement-20261110a; echo EXIT $? )
   ```
   Expected: `SUPPLEMENT_ANALYSIS_DONE … supplement 15 control 5 excluded 10 SHA256SUMS <sha>` and `EXIT 0`.
5. Verify the result and pack it for return:
   ```
   ( cd /root/capstone-demo/s2/analysis/supplement-20261110a && sha256sum -c --quiet SHA256SUMS && sha256sum SHA256SUMS && cd /root/capstone-demo/s2/analysis && test ! -e supplement-20261110a-return.tar && tar -cf supplement-20261110a-return.tar supplement-20261110a && sha256sum supplement-20261110a-return.tar )
   ```

### Diagnosis on DC (after the commit that adds `s2_supplement_diagnosis.py`)

A new package goes into a new directory, so the one used for `supplement-20261110a` stays as it was.

1. Build the package on the workstation, note its SHA-256, and upload it to `/root/capstone-demo/upload/`:
   ```
   git archive --format=tar -o s2-analysis-supplement-code-b.tar HEAD analysis/trustan analysis/descriptive analysis/supplement analysis/hypotheses-s2.json
   ```
2. On DC, check the package and unpack it:
   ```
   ( test ! -e /root/capstone-demo/s2/analysis-supplement-code-b && sha256sum /root/capstone-demo/upload/s2-analysis-supplement-code-b.tar && install -d -m 0700 /root/capstone-demo/s2/analysis-supplement-code-b && tar -xf /root/capstone-demo/upload/s2-analysis-supplement-code-b.tar -C /root/capstone-demo/s2/analysis-supplement-code-b && cmp /root/capstone-demo/s2/analysis-supplement-code/analysis/supplement/s2_supplement_analysis.py /root/capstone-demo/s2/analysis-supplement-code-b/analysis/supplement/s2_supplement_analysis.py && echo SAME_ANALYSIS_SCRIPT )
   ```
3. Run the diagnosis:
   ```
   ( cd /root/capstone-demo/s2/analysis-supplement-code-b/analysis/supplement && python3 -I -X utf8 -B s2_supplement_diagnosis.py --supplement-attempts /root/capstone-demo/s2/attempts-supplement --formal-attempts /root/capstone-demo/s2/attempts --plan /root/capstone-demo/s2/orch/plan.csv --supplement-parameters /root/capstone-demo/s2/orch/S2-SUPPLEMENT-PARAMETERS.json --config /root/capstone-demo/s2/analysis-supplement-code-b/analysis/hypotheses-s2.json --out /root/capstone-demo/s2/analysis/supplement-diagnosis-20261111a; echo EXIT $? )
   ```
   Expected: `DIAGNOSIS_DONE … runs 20 retry assignments <n> SHA256SUMS <sha>` and `EXIT 0`.
4. Verify the result and pack it for return:
   ```
   ( cd /root/capstone-demo/s2/analysis/supplement-diagnosis-20261111a && sha256sum -c --quiet SHA256SUMS && sha256sum SHA256SUMS && cd /root/capstone-demo/s2/analysis && test ! -e supplement-diagnosis-20261111a-return.tar && tar -cf supplement-diagnosis-20261111a-return.tar supplement-diagnosis-20261111a && sha256sum supplement-diagnosis-20261111a-return.tar )
   ```
