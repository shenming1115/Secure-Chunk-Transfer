# CP2 reproducible local evaluation

The native console also offers [bounded secure short comparisons](native-short-comparisons.md)
with genuine fixed-concurrency, network-adaptive and round-robin modes. Its
separate schema retains every planned attempt and N/A denominator; it does not
rename the historical modes or replace this CP2 evidence framework.

See [the September research revision](research-revision-20260920.md) for the
current security-evidence-v2 metric definition and authentication levels.
Historical unversioned bundles are not eligible for new aggregation. Ordinary
operational deprioritization is no longer a positive security classification.
The four primary modes now include verification-driven-fixed; prediction is a
supplementary fifth mode. Bundle integrity validation alone does not reverify MACs.

This framework answers the CP2 question with repeatable **local controlled
experiments**. It does not claim VM-to-VM evidence. The process launcher uses
the real NATS/JetStream, Sender, Receiver, Coordinator and Agent executables;
only orchestration and offline measurement are added.

## Schemas and commands

Scenario files use `cp2-controlled-scenario/v1`; immutable per-run result
bundles use `cp2-controlled-result/v1`; aggregate reports use
`cp2-controlled-aggregate/v1`. JSON is used so malformed values can be rejected
without an extra YAML dependency.

```powershell
go run ./cmd/evaluate validate-scenario -scenario config/experiments/normal-comparison.json
go run ./cmd/evaluate plan -scenario config/experiments/normal-comparison.json -out runtime-plan.json
powershell -ExecutionPolicy Bypass -File scripts/run-controlled-experiment.ps1 -Scenario config/experiments/normal-comparison.json
go run ./cmd/evaluate validate-bundle -bundle results/controlled/<scenario>/<run>/result-bundle.json
go run ./cmd/evaluate aggregate -results results/controlled -out-prefix results/controlled/report -repetition-threshold 20
go run ./cmd/evaluate scan-evidence -results results -out results/evidence-scan-v1.json
```

Each attempt gets a unique directory with an unguessable suffix. Warm-up
bundles are retained but excluded from aggregation. Failed and invalid attempts
are retained and reported rather than filtered away.

## Fairness controls

The normalized configuration digest covers scenario family, deterministic
input profile, chunk size, ordered Agent/replica/failure-domain definitions,
fault plan, lease/timeout/retry/tick/concurrency values, network profile,
encryption, Merkle verification, capability mode, identity mode, storage
profile, erasure parameters and diversity parameters. It excludes mode,
repetition and seed because those are experimental variables.

Each comparison set runs the same bytes, chunking, replica set, Agent
concurrency, deterministic fault plan and runtime settings. The base
`dual-trust-adaptive` mode explicitly disables prediction.
`dual-trust-adaptive-prediction` uses the same Coordinator policy with
prediction enabled and is labelled supplementary. The other baselines are
`performance-only` and `verification-only`. Aggregation and cross-mode
comparison require matching scenario family and normalized digest.

## Fault-oracle boundary

The scenario carries offline `healthy`, `operational` and `security` labels.
The runtime plan intentionally has no `fault_oracle` or oracle label field. The
launcher consumes runtime fields to select deterministic Agent fault flags;
Coordinator and scheduler command lines never receive oracle labels. Labels are
read again only during offline bundle finalization. Slow-honest and temporarily
unavailable Agents are negatives, not malicious true positives.

Supported deterministic campaigns are healthy, slow honest, intermittent
timeout/lease expiry, corrupted payload/ciphertext, altered metadata,
stale-session/chunk, replay, repeated invalid delivery, withholding,
Coordinator restart/resume, mixed security/operational faults and two-Agent
failure-domain loss. Validation rejects rates/delays that do not match the
implemented deterministic template.

## Metric definitions

Every measured value links to audit lines/trace IDs (up to 32 compact
references) or records an explicit derivation. Missing evidence is
`not_applicable` with a reason; zero is never substituted for an unavailable
measurement.

| Metric | Exact definition |
|---|---|
| `transfer_completion_time` | Last audit-event timestamp minus first audit-event timestamp, milliseconds. |
| `verified_throughput` | Accepted verified bytes divided by audit-event run duration, Mbit/s. |
| `successful_final_reconstruction_rate` | 1 when the authenticated final event is verified; otherwise 0. |
| `cryptographic_verification_time` | N/A until a run-scoped Receiver crypto timer enters the Coordinator audit stream; never estimated from wall time. |
| `coordination_scheduling_time` | Sum of `scheduler_decision_us` on assignment events, milliseconds. |
| `retransmitted_or_reassigned_bytes` | Sum of assignment bytes where `attempt > 1`. |
| `duplicate_verified_downloads` | Completed results after the first verified completion of the same session/chunk. |
| `fault_to_deprioritisation_time` | Median from first attributable rejected security result to `deprioritized`, across attributable security Agents. |
| `fault_to_quarantine_time` | Median from first attributable rejected security result to quarantine. |
| `selective_reassignment_success_rate` | Distinct rejected chunks later completed by another Agent / distinct rejected chunks; N/A when none was rejected. |
| `assignments_to_quarantined_or_revoked_agents` | Assignments timestamped after that Agent's quarantine or trusted-key revocation; expected 0. |
| `suspicious_agent_precision` | TP/(TP+FP), where prediction is a deprioritized/quarantined transition and only `security` Agents are positives. |
| `suspicious_agent_recall` | TP/(TP+FN); N/A with no security-class Agent. |
| `suspicious_agent_false_positive_rate` | FP/(FP+TN); healthy and operational Agents are negatives. |
| `restart_resume_recovery_time` | First assignment after `session_resumed` minus that event timestamp. |
| `resume_bytes_avoided` | `session_resumed.verified_chunks × chunk_size_bytes`. |
| `erasure_reconstruction_success` | Final authenticated verification under an erasure-coded profile (1/0). |
| `erasure_reconstruction_failure` | One minus erasure reconstruction success. |
| `verified_erasure_shards_used` | Sum of Receiver erasure-group `verified_shards` in the final event. |
| `degraded_diversity_events` | Assignments with explicit degraded/relaxed diversity reasons; N/A when disabled. |

## Evidence validity and historical records

Finalization copies only events, analyzer output, old result/profile, ground
truth and checkpoint. Payloads, NATS state and key/secret files are excluded.
Every included artefact has SHA-256 and size metadata. Files are made read-only;
digest validation, not filesystem permissions, is the tamper-evidence boundary.

`validate-bundle` rejects missing metrics/derivations, invalid N/A encoding,
unsafe or duplicate paths, digest/size/configuration mismatches, inconsistent
prediction/mode fields, impossible timestamps and contradictory validity. A
bundle is aggregatable only when event chain, audit HMAC and final
reconstruction all validate.

The scanner preserves and lists every discovered record as:

- `valid_fully_verifiable`: new bundle and all checks pass;
- `legacy_incomplete_validity_metadata`: parseable old result without complete
  new validity/artifact metadata;
- `unreadable_unparseable`: unreadable or invalid JSON;
- `invalid_tampered`: a new bundle or referenced artefact fails validation.

Legacy/incomplete and unreadable records are never described as valid. Nothing
is rewritten, deleted or silently excluded.

## Aggregation and interpretation

Only compatible validated non-warm-up bundles are combined. JSON/CSV/Markdown
contain count, min, max, mean, median, sample SD, P25, P75 and P95. Comparisons
give absolute and percentage mean differences. Below the configured threshold
they are labelled descriptive only; meeting it still causes no inferential
significance claim. The command intentionally produces no p-values.

## Included scenarios

```powershell
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/normal-comparison.json
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/corruption-replay-campaign.json
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/slow-honest-vs-malicious.json
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/restart-resume.json
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/erasure-4plus2-domain-loss.json
scripts/run-controlled-experiment.ps1 -Scenario config/experiments/degraded-diversity.json
```

Examples retain 20 repetitions plus one warm-up per mode, so they can take a
long time. VM deployment and VM-to-VM testing remain explicitly deferred.
