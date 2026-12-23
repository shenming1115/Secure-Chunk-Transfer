# Formal dual-trust definition

For agent `i` at time `t`, the scheduler maintains three separate scores:

`S_i(t)` — security trust, based only on authenticated integrity/context evidence.

`O_i(t)` — operational reliability, based on transport, timeout, stale-result, and successful-work evidence.

`P_i(t)` — performance score, based on EWMA throughput and latency.

All scores are clipped to `[0,1]`. The separation is deliberate: a slow honest agent may have a low `P_i` while retaining high `S_i`; a temporary timeout may reduce `O_i` without creating a security failure.

## Security trust update

Within the bounded evidence window, define:

`D_i = security failures / security observations`

`C_i = min(consecutive security failures / minimum evidence, 1)`

`V_i = mean(severity × cryptographic confidence)` over security failures

`B_i = 1` when the configured on-off transition threshold is reached, otherwise `0`.

The security suspicion score is:

`R_i = (w_d D_i + w_c C_i + w_v V_i + w_b B_i) / (w_d + w_c + w_v + w_b)`

`S_i(t) = clip(1 - R_i, 0, 1)`

The default weights are `w_d=0.30`, `w_c=0.20`, `w_v=0.40`, and `w_b=0.10`. Severity and cryptographic confidence receive the largest weight because authenticated invalid content is stronger evidence than an isolated scheduling symptom. The pattern term is deliberately smaller so an on-off signal raises suspicion without independently proving compromise.

Verified success adds only the configured small security recovery step and never deletes historical evidence from the bounded window. Therefore one successful response cannot erase repeated severe failures.

## Operational reliability update

For an operational failure with normalized severity `q_i`:

`O_i(t+1) = clip(O_i(t) - q_i × g(t), 0, 1)`

`g(t)=1` for an isolated failure. When at least the configured number of agents fail within the network window and the affected-agent rate exceeds the shared-network threshold, `g(t)` is replaced by the smaller shared-network penalty scale. This prevents correlated network degradation from being interpreted as independent malicious behaviour.

Successful work increases `O_i` by the configured recovery step. Operational evidence never directly contributes to `S_i`.

## Performance, fairness, and eligibility

`P_i = 0.5 × throughput_score + 0.5 × latency_score`

`F_i = 1 / (1 + assigned_i)`

`I_i = 0` when the agent is quarantined, unavailable, over capacity, incompatible with the chunk, or excluded for a prior authenticated failure; otherwise `I_i = 1`.

The implementation uses a weighted geometric utility because it penalizes a very weak trust dimension without allowing a high performance score to compensate for a near-zero security score:

`Score_i = I_i × P_i^w_p × S_i^w_s × O_i^w_o × A_i × F_i^w_f × Q_i`

where `A_i` is availability/load and `Q_i` is the probation factor. Periodic exploration selects the least-assigned eligible candidate, which is the implementation of the exploration bonus `E_i` in the experiment model. The default performance/security/operational weights are `0.45/0.40/0.15`; fairness is an additional exponent controlling allocation balance.

## Quarantine and recovery

Fixed-threshold mode quarantines after the legacy accumulated penalty reaches the configured threshold. Adaptive mode requires both a minimum number of security observations and `R_i >= adaptive_quarantine_score`. Severe authenticated evidence is recorded immediately; quarantine is applied at the configured adaptive/fixed gate.

After cooldown, an agent enters probation when enabled. Probation limits concurrent assignments and requires the configured number of successful assignments. A new security failure during probation immediately returns the agent to quarantine. Recovery therefore reduces false positives without allowing a single success to erase suspicion memory.

## Research comparison

The four primary policies are:

1. `performance-only`: performance, load, and availability; no verification feedback.
2. `verification-only`: verification gates correctness but does not use the full dual-trust utility.
3. `verification-driven-fixed`: verification-driven scheduling with fixed penalty quarantine.
4. `dual-trust-adaptive`: separate `S_i`, `O_i`, adaptive evidence, shared-network scaling, probation, and causal traces.

The formal matrix keeps file digest, chunk size, agent count, scenario identity, seed, configuration digest, policy version, network condition, and audit-chain/MAC status in every run profile.
