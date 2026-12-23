# Shared-network on-off malicious: causal diagnosis

This is a read-only diagnosis of the historical 160-run formal matrix and
40-run shared-awareness ablation. The 240-run, 160-run, and 40-run outputs
remain untouched. The independently generated replay is in
`results/causal-diagnosis/onoff-20260923-v2/`: `chronological-traces.jsonl`
contains every ordered event and decision for the labelled malicious Agent;
`run-diagnosis.jsonl` and `diagnosis.json` contain run summaries. Event hashes
and trace-directory paths link derived values back to raw `events.jsonl` and
final coordinator checkpoints. No MAC keys, capabilities, plaintext, or
tokens are copied into the replay.

## Definitions and evidence boundary

* **Invalid delivery recognised**: an authenticated, Agent-attributed rejected
  result with a security reason; this is not the same as isolation.
* **Detection in the formal confusion matrix**: an observed transition to
  `quarantined` for the labelled malicious Agent. This is the common endpoint
  used for all four modes, including verification-only and fixed-threshold.
* **Deprioritisation**: a transition to `deprioritized` or a lower scheduling
  score. It changes rank but does **not** remove assignment eligibility.
* **Quarantine**: an `agent_state_transition` to `quarantined`, which excludes
  the Agent from new assignment. Existing in-flight results remain possible.

The 120 shared-malicious runs each have a matching final checkpoint for
assignments, verified successes, attributed rejections, security observations,
and failures. All 27,074 non-performance decision-point security-trust values
match chronological replay. The 5,604 performance-only decision points are
marked `unverifiable` for security replay because that policy does not apply
the same security trust update; they are not silently treated as exact.
Reported D/C/V/B/R are exact only where the replayed S matches the raw
decision snapshot. Other values remain explicitly `unverifiable`.

| Historical group | Runs | Quarantined | Attributed invalid deliveries/run | Further assignments after first rejection/run |
| --- | ---: | ---: | ---: | ---: |
| Formal verification-only | 20 | 20 | 2 | 3–4 |
| Formal fixed-threshold | 20 | 20 | 2 | 3–4 |
| Formal Dual-Trust v2 | 20 | 2 | 2–27 | 3–103 |
| Formal performance-only | 20 | 0 | 20–27 | 77–104 |
| Ablation full Dual-Trust v2 | 20 | 2 | 2–26 | 3–99 |
| Ablation without shared awareness | 20 | 1 | 2–25 | 3–95 |

For the 18 formal Dual-Trust runs without quarantine, each malicious Agent
still delivered 15–27 authenticated-attributed invalid chunks (median 23),
and received a median 90 assignments after its first rejection. The formal
Dual-Trust 2/20 is not a missing event or an alternative definition of
`detected`.

## Why v2 misses this particular attacker

The v2 gate requires at least two security failures in its latest 12
observations / 120 seconds **and** suspicion R at least 0.58. Every verified
success enters the same bounded security-observation window. It lowers
failure density D and resets consecutive-failure C. The on-off pattern term
B contributes 0.1, but that often cannot offset dilution. Its first failure
can have R=0.6667 while the two-failure prerequisite is not met. In every
non-quarantined formal Dual-Trust run, the maximum R at a gate-eligible point
is 0.5667. A representative later result in run 15 has D=1/3, C=1/2,
V=2/3, B=1, so R=0.5667 and S=0.4333. The raw event hash is
`2c1828df53b051d050a59acedb9d078d1805e3bfb1cdcdab682ac4bbed9f4815`;
its first rejection is
`a832c2c2af4a5d53458fc00629a9d918da350f24c86f504b1c367cbe66d5ad04`.
Quarantined run 14 reaches R=0.5867 at hash
`828ff5a78475da0f17b001dec5f5a881fb964c26b9dc0e355cc856cd644f2fc5`.
These hashes appear in the corresponding chronological replay with the
preceding observations and subsequent assignment decisions.

The Agent's S falls and it becomes deprioritized after the first failure,
but deprioritization is a score penalty, not an eligibility ban. Its later
verified deliveries also allow performance and security recovery. It therefore
continues to receive work while healthy alternatives are busy or score lower.
Fixed-threshold and verification-only each apply the legacy security penalty
of four per mismatch and quarantine at six, generally after two independent
invalid deliveries. That stricter rule explains their 20/20 recall here,
but its honest-Agent false-positive cost must be assessed separately.

## Finding and limitations

The 0.10 versus 1.00 difference is an actual policy difference under this
local, deterministic fault schedule, not an attribution, ordering, window, or
confusion-matrix implementation bug. Attribution did work: the 120-run replay
records 1,803 invalid deliveries, all attributed to the labelled Agent.
This finding contradicts a claim that v2 has superior malicious quarantine
recall in this scenario. It does not establish that verification-only is
globally safer: the tested honest timeout and shared-network scenarios ask a
different question. The local Windows/JetStream emulation is not independent
VM or real `tc/netem` evidence. Any new candidate is a separate policy and
must be measured separately, with failures retained rather than retrofitted
into these historical outputs.
