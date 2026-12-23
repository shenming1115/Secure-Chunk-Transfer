# Decision note: repeated authenticated failures candidate

This note fixes the policy decision **before** any candidate implementation or
confirmation run. It does not edit or reinterpret the published 240-, 160-, or
40-run results. Raw event hashes below are references, not key material.

## Established facts

Read-only replay covers all 120 shared-fault malicious-control runs from the
160-run matrix and 40-run ablation. Every non-performance decision-point S
value (27,074 points) matches the replay of the 12-observation/120-second
security window; all 120 final checkpoints match the reconstructed malicious
Agent assignment, valid/rejected result, observation, and failure counts.
The original four-mode matrix's Dual-Trust group has 2/20 quarantine, while
verification-only and fixed each have 20/20. The 18 non-quarantined
Dual-Trust runs still have 15–27 authenticated-attributed rejected deliveries
(median 23) and a median 90 further assignments after first rejection.

The adaptive gate requires at least two *current-window* security failures
and R ≥ 0.58. The first hash mismatch in non-quarantined run 15 produces
R = 0.6667 but has only one security failure, so it cannot quarantine
(event `a832c2c2af4a5d53458fc00629a9d918da350f24c86f504b1c367cbe66d5ad04`).
When enough evidence is present, intervening valid deliveries lower failure
density and reset the consecutive term. For run 15, a later rejected result
has D = 1/3, C = 1/2, V = 2/3, B = 1, hence R = 0.5667 < 0.58
(event `2c1828df53b051d050a59acedb9d078d1805e3bfb1cdcdab682ac4bbed9f4815`).
The maximum gate-eligible R in any non-quarantined main-matrix run is 0.5667.
Conversely, quarantined run 14 reaches D = 0.4 and R = 0.5867 at event
`828ff5a78475da0f17b001dec5f5a881fb964c26b9dc0e355cc856cd644f2fc5`.
Its subsequent quarantine transition is separately recorded in the raw trace.

This is algorithm-consistent evidence dilution, not a missing attribution or
event-ordering bug. The current policy protects honest Agents from isolated
corruption and operational failures, but repeated intermittent authenticated
failures can continue without quarantine. Lowering 0.58, enlarging the window,
or changing weights now would confound the previous matrix and could make
legitimate intermittent corruption trigger unnecessary quarantine.

## Declared candidate, not a replacement for v2

Name: `dual-trust-adaptive-repeat3` with policy version
`dual-trust-v3-authenticated-repeat3`. Keep the original
`dual-trust-adaptive` v2 path intact. Retain the same P/S/O score, window,
weights, 0.58 gate, timeout handling, and probation. Add one security-only
quarantine gate: **three distinct, authenticated, attributable security
failures in the existing 12-observation/120-second window, each with
cryptographic confidence 1 and severity at least 2/3**, regardless of
interleaved verified successes. Deduplicate by evidence ID and chunk/attempt.
No timeout, failed transport, latency, or shared-network degradation counts
toward this gate; one or two invalid chunks remain insufficient.

Expected benefit: detect the repeated on-off malicious Agent after its third
qualifying invalid delivery, reducing post-rejection assignments/retries.
Expected false-positive cost: an honest Agent that produces three genuinely
corrupted deliveries within the window would also be quarantined, even if a
transient hardware/software fault rather than malicious intent caused them.
The gate judges unsafe chunk sources, not human intent. Confirm against
temporary timeout, shared degradation, slow honest, clean, and persistent
malicious cases before claiming improvement.

The candidate must use a fresh experiment ID and binary/configuration digest.
It must never be pooled with the original 240/160/40 runs. If resources only
permit a smaller matrix, report it as exploratory rather than formal proof.
