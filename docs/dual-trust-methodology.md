# Dual-trust scheduling methodology

The `dual-trust-adaptive` policy separates security evidence from operational reliability so an authenticated integrity failure is never treated as ordinary network slowness.

## Scores and evidence

For each agent, the scheduler keeps a bounded, time-windowed evidence history.  Security trust is recomputed from four normalized signals: failed-verification density, consecutive security failures, failure severity, and a deterministic on/off pattern indicator.  Their configurable weights are normalized before aggregation:

`security_trust = 1 - weighted_security_risk`

Operational trust is updated only by transport failures, stale results, and successful work.  During a correlated network incident, operational penalties are scaled down using the recent network-failure rate and the number of affected agents.  This avoids incorrectly classifying a shared outage as malicious behaviour.

Performance remains separate from both trust scores and is derived from observed throughput and latency.  Candidate ranking records all components and the exclusion reason in a causal decision trace.

## State machine

An agent begins in `healthy`.  Low security trust first produces `deprioritized`; adaptive evidence then produces `quarantined`.  After the configured cooldown the agent enters `probation`, where assignments are limited and security failures cause immediate relapse to quarantine.  A configured number of verified successes transitions the agent to `recovered`, then normal scheduling resumes.

Policy flags can disable security trust, operational trust, adaptive thresholding, quarantine, probation, exploration, shared-network awareness, selective reassignment, evidence decay, or on/off-pattern detection.  The experiment scripts use these flags to create reproducible ablations rather than changing source code between runs.

## Reproducibility and metrics

Each run records the scheduler policy version and configuration digest, seed, file digest, agent ground-truth labels, platform information, and causal events.  The analyzer reports detection and recovery latency, verification/retransmission overhead, goodput, scheduler decision time, fairness, and ground-truth precision, recall, F1, false-positive rate, and false-negative rate.  Results must retain both passing and failed runs; the study report explicitly counts compatible and skipped result files.

The JSONL audit log is hash-chained: each event stores the previous event hash and its own SHA-256 hash. The coordinator also adds an HMAC using the transfer secret, so an attacker cannot rewrite the complete log without the audit key. Offline analysis reports both properties; `analyze -require-event-chain -require-audit-mac` can fail closed when an experiment requires authenticated event provenance.
