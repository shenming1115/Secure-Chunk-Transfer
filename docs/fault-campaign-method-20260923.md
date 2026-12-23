# Bounded-fault local campaign protocol

This is a **local Windows/JetStream Agent-fault emulation**, not VM or `tc`
network evidence. It is a protocol snapshot of the frozen 160-run campaign
`formal-20260923-151159-seed24018566`, not a claim of preregistration. The
historical 240-run campaign remains a separate comparison set.

## Actual policies being compared

The four names remain `performance-only`, `verification-only`,
`verification-driven-fixed`, and `dual-trust-adaptive`. Fixed threshold loads
`config/ablation.fixed-threshold.json`, which changes quarantine mode and
adaptive-threshold enablement while retaining other default features,
including shared-network awareness. In `internal/scheduler/scheduler.go`,
transport timeout calls `recordTransportFailure`, which records operational
evidence and a legacy reliability penalty, but does **not** call
`quarantineIfRequired`. Authenticated security failure calls
`recordSecurityEvidence` and then the quarantine check. Therefore a false
honest-Agent security quarantine is a falsifiable defect, not an expected
fixed-mode outcome. The separate `no_shared_awareness` ablation changes only
`enable_shared_network_awareness` and is not renamed as the fixed baseline.

## Frozen local interventions

Both scenarios use a 64 MiB fixed-pattern file, 256 KiB chunks, four Agents,
JetStream, a 2-second lease, four original modes, and 20 measured repetitions
per mode/scenario. The matrix base seed is `24018566`; repetition `r` uses
`24018566 + 1000*r`. The seed-derived schedule has onset 1500 ms after the
run's captured fault anchor, duration `2500 + 200*(runSeed % 3)` ms, and 100%
task drop only for affected honest Agents inside that bounded window.
The generated file digest, effective config digest, schedule definition,
schedule digest, and actual UTC fault start are retained per run.

- `temporary-timeout-recovery`: honest `temporary-agent` drops tasks during
  the window and then returns valid content. The two named stable Agents and
  the runner-added `healthy-extra-3` are honest.
- `shared-network-malicious-control`: honest `network-agent-a` and
  `network-agent-b` share the same window; honest `normal-agent` and malicious
  `on-off-agent` are unaffected. The malicious control tampers with one of
  every four assigned tasks. This is a declared deterministic pattern, not
  post-result tuning.

The schedule oracle is written to an evaluation-only artifact and drives
the affected Agent fault flags; it is not passed to Coordinator or scheduler
input. The same repetition schedule digest is paired across modes, and run
order is reproducibly shuffled. Agent scheduling remains nondeterministic,
so equal schedule digest does not guarantee equal fault exposure. All runs
remain in the denominator; `INSUFFICIENT_EXPOSURE` and missing recovery are
retained explicitly.

## Outcome interpretation

Primary safety outcomes are honest security quarantine/FPR, malicious
quarantine recall and latency, completion probability, final digest, and
audit validity. Mechanism outcomes include S/O score samples in causal
assignment traces, affected-Agent allocations, timeouts, retries,
retransmitted bytes, correlated-degradation detections, and post-window
recovery latency. Conditional completion time excludes incomplete runs and
must be read beside completion probability. Undefined precision/recall/F1
are N/A with a denominator reason, not zero.

This protocol does not assume Dual-Trust wins. A fixed baseline that already
separates timeouts from security failure may match or beat it; the results
must be reported as observed. The local Agent-drop intervention does not
replicate queueing, packet loss, TLS reconnection, or shared physical links.
