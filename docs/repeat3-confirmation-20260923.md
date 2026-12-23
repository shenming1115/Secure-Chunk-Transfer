# Versioned repeat-three candidate: local confirmation

This report is a **new** local Windows/JetStream confirmation. It does not
overwrite or pool the historical 240-run matrix, 160-run fault matrix, or
40-run shared-awareness ablation. The causal diagnosis is in
`docs/root-cause-onoff-20260923.md`; the candidate was declared before
implementation in `docs/decision-note-onoff-20260923.md`.

## Design and provenance

The candidate is `dual-trust-adaptive-repeat3`, policy version
`dual-trust-v3-authenticated-repeat3`. It retains v2's P/S/O weights, 0.58
adaptive gate, 12-observation/120-second window, timeout classification,
probation, and recovery. The only added quarantine path requires three
distinct chunk/attempt pairs with **receiver-verified, authenticated**
security evidence in the current window, each severity at least 2/3 and
cryptographic confidence 1. Verified successes do not erase these repeated
failures before the window expires. Duplicate observations, unverified
receipts, transport timeouts, latency, and correlated network failures cannot
activate the new gate. The v2 `dual-trust-adaptive` policy remains separately
selectable. This changes the false-positive trade-off: three genuinely
corrupted deliveries from a non-malicious but unsafe Agent can now cause
quarantine; the rule diagnoses unsafe deliveries, not human intent.

Three new randomized, paired-seed matrices contain 20 measured repetitions
per mode and scenario (400 runs total):

| Matrix ID | Scenarios | File | Runs | Launcher failures |
| --- | --- | ---: | ---: | ---: |
| `formal-20260923-174448-seed24018566` | shared-network-malicious-control | 64 MiB | 80 | 0 |
| `formal-20260923-181215-seed24018566` | normal, slow-honest, persistent-malicious | 4 MiB | 240 | 0 |
| `formal-20260923-184632-seed24018566` | temporary-timeout-recovery | 64 MiB | 80 | 0 |

All use four Agents, 256 KiB chunks, local JetStream, and seed base 24018566.
For each of 100 scenario/repetition groups, all four modes have identical
seed, source SHA-256, and fault-schedule digest. The complete schedule,
parameter plan, config-file SHA-256 values, executable SHA-256 values,
run-status records, and raw trace directories are in each matrix directory.
All 400 run-level audit validations passed; all 400 transfers completed.
The 80 shared-network runs were independently replayed in
`results/causal-diagnosis/repeat3-confirmation-20260923/`: 80/80 final
checkpoints matched, and all decision-point security values were verifiable.

The *loaded scheduler configuration* digests, as printed by Coordinator, are:

| Mode | Policy version | Loaded config digest SHA-256 |
| --- | --- | --- |
| verification-only | v2 | `c61cb29209b9625a1e5a79fbfae545d1207a4ebaf53a4646f1b385cde765efa7` |
| verification-driven-fixed | v2 | `d2d94432c810898ac97642ce582dbcb6950f9475feef02025dd64620ec40e89b` |
| dual-trust-adaptive | v2 | `c61cb29209b9625a1e5a79fbfae545d1207a4ebaf53a4646f1b385cde765efa7` |
| dual-trust-adaptive-repeat3 | v3 | `b44f5c85f04b6938b3c18718ace150e9e3d945b2835aaa6e25741c7d8d8e292b` |

The candidate configuration *file* SHA-256 is
`8a0916c9f6bc4d023ad3d5c84fe37e1eddb7b738d26597c39662f119ee452789`;
this differs from the loaded-config digest because unspecified fields are
filled from defaults. The complete file hashes for all modes are in each
`matrix-plan.json`.

## Outcomes

Detection below means an actual malicious-Agent quarantine transition, not
first rejection or deprioritization. In honest-only rows, `Q` is honest-Agent
quarantines. All medians are conditional on completed runs (here 20/20 per
row). Latency is measured from first invalid result to malicious quarantine,
only among detected runs; a blank is undefined, not zero.

| Scenario | Mode | Malicious Q/20 | Honest Q | Median detection ms | Median completion ms | Median verified Mbps |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Shared network + on-off attacker | verification-only | 20 | 0 | 312.5 | 17,856 | 30.065 |
| Shared network + on-off attacker | fixed | 20 | 0 | 323.5 | 18,256 | 29.410 |
| Shared network + on-off attacker | Dual-Trust v2 | 3 | 0 | 340 (3 detected only) | 19,230.5 | 27.915 |
| Shared network + on-off attacker | repeat3 v3 | 20 | 0 | 660 | 18,210.5 | 29.480 |
| Persistent malicious | verification-only | 19 | 0 | 21 | 6,001.5 | 5.595 |
| Persistent malicious | fixed | 19 | 0 | 26 | 5,770 | 5.820 |
| Persistent malicious | Dual-Trust v2 | 19 | 0 | 33 | 5,174.5 | 6.485 |
| Persistent malicious | repeat3 v3 | 20 | 0 | 22 | 5,882.5 | 5.705 |
| Normal | verification-only | N/A | 0 | N/A | 5,040 | 6.660 |
| Normal | fixed | N/A | 0 | N/A | 4,977 | 6.740 |
| Normal | Dual-Trust v2 | N/A | 0 | N/A | 5,900 | 5.690 |
| Normal | repeat3 v3 | N/A | 0 | N/A | 5,891 | 5.695 |
| Slow honest | verification-only | N/A | 0 | N/A | 7,058.5 | 4.755 |
| Slow honest | fixed | N/A | 0 | N/A | 7,659 | 4.380 |
| Slow honest | Dual-Trust v2 | N/A | 0 | N/A | 7,465.5 | 4.500 |
| Slow honest | repeat3 v3 | N/A | 0 | N/A | 7,136.5 | 4.705 |
| Temporary timeout/recovery | verification-only | N/A | 0 | N/A | 18,103 | 29.655 |
| Temporary timeout/recovery | fixed | N/A | 0 | N/A | 17,868.5 | 30.045 |
| Temporary timeout/recovery | Dual-Trust v2 | N/A | 0 | N/A | 19,340 | 27.760 |
| Temporary timeout/recovery | repeat3 v3 | N/A | 0 | N/A | 17,795.5 | 30.185 |

In shared-network malicious-control, v2 had median **90** further
assignments after its first rejected delivery and median **27** retries /
7,077,888 retransmitted bytes. Repeat3 reduced those to **8** assignments,
**7** retries / 1,835,008 bytes. Fixed and verification-only each had **4**
further assignments, **6** retries / 1,572,864 bytes. Repeat3 therefore
closes most of v2's missed-attacker gap, but still isolates later and retries
one more chunk than the simple security baselines. No honest Agent was
quarantined in this shared-network group.

Paired repetition 7 illustrates the mechanism without substituting for the
20-run distribution. V2's first rejection is raw event hash
`a81e1e4e97b98b730115198939614c72fe1b2afd6c2d56ce0636d39aba3adcb2`;
it received 90 further assignments and 23 rejected deliveries without
quarantine (maximum gate-eligible R=0.5667). Candidate repetition 7's first
rejection is
`2b413c9ef3158cc5c29878642656905e1ab9ba554b3a1697d40fa1dd794dc32b`;
it quarantined after its third authenticated rejection at transition hash
`054c5759b64faaac8225ef76e2860969affdc02ccb7bba2e36581a5fe5bf9c78`.
Its maximum gate-eligible R was also 0.5667, showing that the new gate—not
an altered weight or threshold—caused the different decision. The full
ordered records and checkpoints are in the new causal replay bundle.

For temporary timeout/recovery, all four modes had sufficient exposure in
20/20 repetitions, zero honest quarantines, and median two retries. Candidate
recovery latency was 866 ms versus v2 958.5 ms, fixed 824.5 ms, and
verification-only 811.5 ms. The affected Agent's median S change and S trough
were zero, while its median operational-reliability trough was -1/3. This
supports security/operational separation for this tested pattern, but does
not show a unique candidate advantage over simpler policies.

In the 4 MiB persistent-malicious group, two baseline misses had **zero**
malicious-Agent assignments, so there was no attack exposure. V2's one miss
had one assignment and one rejection, insufficient for its two-failure gate.
The candidate happened to expose and isolate the attacker in all 20 runs;
these 20/20 versus 19/20 counts are not proof of superior persistent-attack
detection conditional on equivalent exposure. The scenario is short and
assignment stochasticity matters.

## Interpretation and limits

The v2 claim of superior malicious quarantine recall is **contradicted** by
the shared-network on-off scenario. The v3 candidate is **supported** as a
targeted correction to that missed-attacker pattern; its 20/20 recall matches
the simpler baselines, not exceeds them. Honest-Agent false-positive
advantage over simpler verification remains **unsupported** here because all
tested methods had zero honest quarantines. Slow-honest and temporary-timeout
results support that the candidate does not turn the tested operational
failures into security quarantine; they do not demonstrate uniqueness.

These are descriptive local-emulation results, not VM/netem evidence or a
universal security guarantee. Separate file-size cohorts must not be pooled
for throughput comparisons. All detection-latency medians exclude misses and
must be read beside quarantine recall. A verified receiver rejection shows an
unsafe Agent delivery, not necessarily malicious intent. Three intermittent
genuinely corrupted chunks from an honest-but-faulty Agent could be a
candidate false positive. The legacy v2 path still gives security-trust
penalties to some unverified-receipt anomalies; the new repeat3 gate explicitly
excludes those from its three authenticated failures, but this experiment did
not retest every legacy anomaly path. No Coordinator compromise or audit-key
compromise is in scope. VM validation remains unperformed.

Two setup/aborted matrices are retained rather than hidden:
`formal-20260923-172713-seed24018566` has six completed status rows before
an incorrect v2 profile label was fixed; `formal-20260923-173315-seed24018566`
has 20 completed runs and 60 retained launcher failures because a test-file
edit made the binary stale under `-SkipBuild`. An earlier
`formal-20260923-172642-seed24018566` is setup-only. None is included in the
400-run confirmation or represented as successful repetition.

## Implementation and verification

Changed implementation files: `internal/scheduler/config.go` (versioned gate
configuration and validation), `internal/scheduler/scheduler.go` (named
candidate policy, selection parity, quarantine reason and evidence link),
`internal/scheduler/trust.go` (receiver-authentication provenance and distinct
evidence gate), `cmd/coordinator/main.go` (CLI policy mapping), and
`config/scheduler.repeat3-candidate.json`. Focused regression coverage is in
`internal/scheduler/repeat3_test.go`: diluted on-off attack, distinct-pair
deduplication, stale-window expiry, unverified-receipt exclusion, slow honest,
shared-network operational faults, clean Agent, and probation relapse.

Experiment/reporting changes are `scripts/run-formal-matrix.ps1` (selectable
modes and resume-safe config hashes), `scripts/run-stage5-live-windows.ps1`
(candidate mode and accurate profile policy version),
`scripts/analyze-fault-campaign.ps1` (UTC-safe event time parsing and
ground-truth malicious identity outside scheduled faults),
`cmd/diagnose-onoff/main.go` (read-only causal replay), and the decision,
root-cause, and confirmation reports under `docs/`.
`internal/receiver/store_test.go` now accepts a measured zero-nanosecond
crypto operation on Windows while explicitly rejecting a tampered signed
timing value; the receiver implementation was not changed.

Verified after implementation: `gofmt` found no unformatted changed Go file;
`go test -mod=readonly ./... -count=1`, `go test -race -mod=readonly ./...
-count=1`, `go vet -mod=readonly ./...`, and `go build -mod=readonly ./...`
passed. The receiver timing test passed 10 consecutive repetitions. Changed
PowerShell scripts parsed with zero syntax errors. The three matrix plans
record an identical Coordinator executable SHA-256:
`4be7e7b90b76490a20961ed6b7dd8774339a8514067561a0fd818e4c0e369f89`.
The analysis-derived run-level audit flag is valid in 400/400 confirmation
runs; a read-only scan of JSON, JSONL, and log evidence under `results/`
found no private-key marker, `dev-secret`, or `transfer-secret`. This scan
checks those marker patterns, not every possible secret form. `git diff
--check` passed; pre-existing LF/CRLF warnings are not diff errors.
