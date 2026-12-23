# Verified operational network feedback

`transfer-batch run --adaptive-network` enables a separate opt-in feedback mode.
It requires a finite, positive `--max-inflight`; it does not raise that maximum,
the immutable task limits, or an Agent's authenticated capacity. `--adaptive`
retains the existing success-count AIMD behavior. The two modes cannot be
combined. Outside network mode, concurrency `0` keeps its existing unlimited
meaning.

Network mode narrows the existing security scheduler's eligible candidates.
Trust, quarantine, revocation, cooldown, probation, diversity and task priority
remain independent eligibility constraints. Agent budgets need fresh authenticated
heartbeats; a disconnected or isolated Agent cannot earn recovery credit. Global
weighted byte service, urgent burst limits and waiting-task aging are retained.
An already published operation drains when a window is reduced.

Only a current, live, unmodified permit can complete and contribute verified
bytes. Duplicate results cannot release another permit or increase the window.
Completed receipts must have passed the existing verification path. Explicitly
classified storage, security, cancellation and unavailable outcomes are excluded
from operational loss and performance feedback. Transport loss is supplied by
the authenticated ingress or a locally observed current-assignment timeout;
unclassified failure labels alone do not identify a network fault.

The byte measure is **verified representation bytes**, derived from the
admitted manifest chunk size. Encryption tags and v4 encoded shards are included.
The controller does not count reconstructed or reused chunks as newly delivered
network bytes. This measure is not logical file goodput, and counts each delivered
representation once rather than summing both transfer legs or HTTP overhead.

Latency is locally timed publication-to-verified-result operation latency. It
includes transport, processing and storage work, and does not measure pure RTT.
The verified completion-byte rate uses a bounded rolling window covering at
least four feedback intervals and twice observed operation latency, bounded by
the idle interval. This prevents batched completion messages from appearing as
a sudden network throughput increase. The actual span is included in telemetry.
The scheduler's operational forecasts remain separate from these measurements.

Defaults are a 500 ms feedback interval, 1 s change cooldown, 30 s idle reset,
four fresh verified warmup samples, three consecutive healthy intervals before
an additive probe, and two degraded intervals before a multiplicative decrease.
EWMA alpha defaults to 0.3. Performance degradation requires both latency above
1.5 times the healthy reference and completion rate below 0.75 times that
reference; loss uses separate 0.20/0.02 high/low hysteresis. Growth also requires
waiting demand. Healthy references track startup performance slowly and are
held during degradation. Pause/resume, idle and Agent rejoin reset windows to
their minimum and require fresh warmup; they do not generate loss evidence.

The configured Sender rate is a target for budgeting and probe suppression.
`RunOptions.QoS.RateBytesPerSecond` does not enforce a remote Sender's payload
rate. Actual byte enforcement remains the existing Sender `Reader` token bucket.
Its snapshot records configured rate/burst, charged and refunded bytes, queue
waits, accumulated waiting time, cancellation and current waiters. Token charges
are not delivery proof; refunded reservations are reported separately. A status
viewer must identify unavailable actual Sender telemetry rather than substitute
the Coordinator's budget for it.

`qos-network.checkpoint.json` is a separate HMAC-authenticated feedback record,
bound to the plan digest, normalized configuration and original task budgets.
It preserves historical measurements, bounded decisions and fair byte service.
Restore rejects a changed limit/configuration, changed task budget, foreign plan,
or tampered record. Active permits and cached authenticated eligibility are never
restored: recovery starts at minimum with fresh verified warmup and capacity
authentication. Existing scheduler checkpoints and v2 compatibility are unchanged.

`qos.ReadCheckpointSnapshot(path, binding, key)` supports authenticated read-only
viewing; snapshot eligibility and inflight counts describe the saved instant.
Configuration is immutable for a run. This implementation does not expose
cosmetic online tuning controls.

Local tests cover bounded admission, hysteresis, cooldown, authenticated Agent
capacity, duplicate completion, pause/resume, idle/rejoin, exclusion classes,
checkpoint binding/tampering/configuration, encoded-vs-logical bytes, and actual
limiter waits. A loopback HTTP test injects shared bandwidth reduction, delay,
socket loss, storage rejection and recovery while urgent/background tasks share
the controller. It is functional evidence only. It neither replaces the original
128-chunk paced experiment nor establishes a performance advantage over fixed
or round-robin baselines. Formal controlled matrices and VM impairment remain
separate evaluation work.
