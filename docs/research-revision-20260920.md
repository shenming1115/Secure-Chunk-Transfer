# Research and monitoring revision

The main research question is whether separating security evidence from
operational failures reduces honest-agent security false positives and wasted
reassignment while preserving verified completion at acceptable overhead.

## Implemented corrections

- New result bundles declare metric_definition_version=security-evidence-v2.
  Operational deprioritization is counted separately. Only security-evidence
  deprioritization or quarantine counts as suspicious detection. Missing reasons
  are not inferred from the fault oracle. Historical unversioned bundles are
  retained but excluded from new aggregation until separately re-finalized.
- All six controlled scenario profiles now include verification-driven-fixed.
  Prediction remains a supplementary fifth mode. Existing 16 MiB / 256 KiB
  normal settings provide 64 chunks, unlike the older four-chunk formal runs.
- Bundle scanning labels structural/hash-chain validation as integrity checked,
  authentication not reverified. `evaluate validate-bundle -audit-secret-file`
  checks every event MAC using an external trusted key. Event MACs do not sign
  derived metric values, and do not establish authenticity of the whole report.
- Monitor event retention is bounded during parsing. Full-log verification is
  still performed each refresh, so CPU/IO cost scales with log length. Refresh
  runs asynchronously and does not block keyboard handling.
- LIVE/REPLAY is explicit. Events-to-scheduler navigation retains the selected
  assignment trace. New version-5 checkpoints are MAC-authenticated when the
  trusted key is supplied; legacy snapshots are labeled unauthenticated.
- `scripts/monitor.ps1` uses absolute Go cache paths and restores the caller's
  environment when finished. `-Once` produces a text capture.

## Reproducible commands

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1 -Once
go run ./cmd/evaluate validate-scenario -scenario config/experiments/normal-comparison.json
go run ./cmd/evaluate validate-bundle -bundle <bundle-path> -audit-secret-file <trusted-key-file>
```

## Remaining evaluation work and claim limits

This revision does not turn old formal results into measurements of the new
metric definition. Re-finalize into a new output root, inspect missing reasons,
then rerun comparisons if historical events cannot support the new definition.
Do not combine old/new precision, recall, FPR or detection latency.

For new v2 streaming runs, the Receiver now publishes separate chunk BLAKE3,
chunk HMAC, and final BLAKE3 write timers through signed status v5. The
Coordinator records them in its authenticated final audit event. The metric
excludes disk/network IO and other cryptographic operations. Old runs,
Receiver restart runs, and v3/v4 runs remain N/A; they must not be assigned a
zero overhead. The original Receiver aggregate request timer remains unsuitable
as a pure crypto timer.

New Coordinator checkpoints use version 5 with a domain-separated HMAC. Resume
requires the MAC key and rejects unsigned legacy checkpoints. The monitor can
still display old checkpoints as explicitly unauthenticated local snapshots.
The later local 20-repeat, four-mode campaign is reported separately in
`local-final-evaluation-20260923.md`; VM deployment remains deferred.

Prediction is an EWMA-based heuristic with fixed weights, not a trained model.
Weight sensitivity and observation-window sufficiency must be evaluated before
claiming superiority. A chain/MAC without an externally trusted terminal anchor
also cannot detect deletion of a valid suffix.
