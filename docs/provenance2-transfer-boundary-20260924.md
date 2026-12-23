# Provenance v2 transfer boundary — 24 September 2026

## Outcome and limits

Implemented independent policy **`dual-trust-provenance-v2`**, configuration version **`dual-trust-v5-provenance2`**, build revision **`cp2-provenance2-20260924`**. It enforces source attribution for schema-valid v2/v3/v4 transfers, including authenticated ciphertext and erasure-shard representations. Actual HTTP component tests cover v2, encrypted v3 full-list/root-only, and encrypted v4 full-list/root-only. Do not infer coverage of every transport/deployment combination from these tests.

This is not a rename of a baseline or an extension silently applied to `dual-trust-provenance-v1`. That prior policy still rejects v3/v4. Historical modes retain their scoring semantics. CP1 and historical 240/160/40/400-run evidence, prior reports and prior smoke bundles were not edited. No VM deployment/testing took place.

The old default is retained for compatibility, **with an explicit legacy-attribution warning**. New secure experiments must select the new policy, its explicit configuration, and the required identity/protocol flags. All final full tests, race, vet and build passed. Five retained final HTTP smokes passed; development smoke failures are separately retained. No formal comparative matrix ran, and there is no comparative performance/detection superiority claim.

## Provenance map

| Boundary | Legacy v2 / v3 / v4 evidence | Provenance-v2 evidence and consequence |
|---|---|---|
| Assignment publication | Coordinator shared-key assignment MAC binds file/version/session/chunk/attempt/assigned Agent. Publication alone is not proof that the Agent accepted or fetched anything. | Same assignment lifecycle. New task requires evidence protocol 2 and a destination identity. Signed Agent result and content proof establish the signing identity's participation for an active targeted assignment; no invented acknowledgement/fetch receipt. |
| Fetch | Optional TLS/capability protections; no universal independent Agent proof-of-possession fetch receipt. An Agent delivery claim does not prove who fetched bytes. | No new fetch claim. Worker rejects a downloaded representation that fails its received metadata hash before signing/uploading it; this is operational evidence. Root-only witness metadata is independently authenticated against the manifest later. |
| Delivered representation | Legacy delivery-claim v1 signs expected metadata, not actual bytes. Prior provenance-v1 content claim v2 signs actual bytes but lacks destination binding and independent Receiver identity. | **Content claim v3** signs actual payload hash, Agent/key ID, session, manifest ID/digest, chunk/attempt, destination, group/shard/coding fields, and expected-chunk witness. For v3/v4 this commits to ciphertext/encrypted shard, not reconstructed plaintext. |
| Expected content | v2 full hash; v3 full-list or Merkle root; v4 shard topology and group commitments. | Full-list witness must match trusted manifest metadata (excluding the redundant Merkle path). Root-only witness must verify to the trusted root and match trusted topology/nonces/task HMAC. A claimant cannot choose a new expected hash to make honest bytes look corrupt. |
| Receiver observation | Receipt MAC identifies shared-key participation. It does not uniquely identify a Receiver or the Agent responsible for invalid bytes. Early stream hash failure historically precedes source authentication. | Receiver independently verifies claim v3 against observed bytes and its own destination ID. **Receipt v4** MAC-binds all provenance fields and is additionally Ed25519-signed by a separately trusted Receiver identity. It includes actual observed hash and source-authentication result. |
| Scheduler attribution | Legacy classifier can lower S based on invalid receipt/rejection reason. Strict result signature alone only proves who reported the rejection. | Independently verifies current Agent key, signed result, active targeted assignment, receipt binding/MAC, current Receiver key/signature, destination and actual-content proof/witness. Only proven actual-content divergence plus a corresponding Receiver hash rejection becomes attributable security evidence. |
| AEAD/Merkle/group/final-file/storage failure with correct committed bytes | Reason-based penalties can conflate system/key/configuration failure and Agent action. | Authenticated report is retained, but attribution remains unknown when the observed representation equals the authenticated expected representation or proof is insufficient. No invented Agent security evidence. |
| Replay and attempts | Shared-key receipts and payload IDs alone can be insufficient attribution. | After completion/requeue, an old receipt cannot match an active chunk/attempt/Agent. A late first-Agent result cannot penalize the second Agent's later attempt. No new malicious evidence for duplicates. Proof freshness: two minutes, +30 seconds future tolerance. |
| Identity lifecycle | Existing Agent keyring/replay mechanism; optional strict mode. | Effective keyring is checked at **verification time**, including revocation/expiry. A rotated key remains valid for the configured overlap lifetime; a new active key is accepted. Receiver keys are separate from Agent keys and X25519 envelope keys. Revoked Receiver receipts cannot create Agent evidence. |
| Recovery and administrative state | Checkpoint/Receiver-status reconciliation; trusted keyring revocation can directly disable an Agent. | Reconciled satisfied chunks do not award invented per-Agent integrity evidence. Receiver status/resume still uses the existing MAC/TLS trust boundary, not the new Ed25519 receipt format. Administrative revocation remains distinct from malicious-content evidence and does not lower S. |

The destination is a **logical authenticated Receiver identity**, not an assertion that a URL or VM address was verified. HTTP/NATS transport security remains a separate deployment concern. Possession of a signing key proves the configured cryptographic identity, not a physical machine or malicious intent. Coordinator, trusted keyrings, Receiver verification boundary and their private keys remain trusted.

## Exact enforcement points

- `internal/agent/worker.go:97`: explicit task/Worker evidence-protocol gating. `ProcessTask` validates downloaded representation before the evaluation tamper injector; `uploadChunk` signs actual upload bytes and expected witness. Evaluation tampering then demonstrates a genuinely signed bad representation.
- `internal/evidence/bound.go:19`, `VerifyBoundContent`: Agent signature, current key lifecycle, freshness, identity/attempt/destination/group/shard bindings, manifest witness and actual-hash checks. This is called independently by Receiver and scheduler.
- `internal/receiver/store.go:285` and `:418`: direct and streamed upload paths require claim v3 when provenance-v2 is configured. `internal/receiver/provenance.go:17` verifies actual-source attribution before early hash rejection. Unknown source is never promoted by a caller-supplied flag.
- `internal/receiver/store.go:1235`: receipt v4 construction, shared MAC and independent Receiver signature. `internal/crypto/receipt.go:95`: domain-separated Receiver signature including the receipt MAC and all receipt fields.
- `internal/scheduler/scheduler.go:697`, `ApplyVerifiedResult`, dispatches the two provenance policies through `internal/scheduler/provenance.go:24`. The v2 policy adds Receiver authentication and witness verification; prior v1 semantics remain separate.
- Security-score entry points: `scheduler.go:1011` (`recordFailure`), `trust.go:201` (`recordSecurityEvidence`), `trust.go:220` (`recordHealthyEvidence`). All require the private call-scoped authorization guard for **both** provenance policies. Reason strings, serialized provenance booleans and payload Agent IDs alone cannot activate it.
- `scheduler.go:1079`, `quarantineIfRequired`, retains existing adaptive and repeat3 rules. Quarantine may occur earlier than three **consecutive** severe failures under the adaptive rule. The three-unique-failure gate is especially relevant to diluted intermittent failures; it is not a promise to wait for exactly three in all cases.
- `scheduler.go:289`, `ReconcileVerifiedChunks`, completes Receiver-attested/recovered chunks without attributing Agent security success. `scheduler.go:531`, `RevokeAgent`, is an authenticated administrative keyring action, not a content-based security penalty.
- `internal/scheduler/evidence_policy.go:11`, startup/scenario validator; `:31`, safe effective metadata. `cmd/coordinator/main.go:295` warns on legacy scoring, `:800` sets the task protocol/destination, and `:1013` remains the transport-level result identity verifier. Scheduler independently rechecks identity at current time.

## Before/after behavior

| Input | Historical attribution path | Provenance-v2 outcome |
|---|---|---|
| Authenticated Agent signs and uploads invalid bytes/ciphertext/shard | Rejection-based penalty, without universal source proof | Proven Agent security evidence; S decreases; normal adaptive/repeat3 quarantine and selective reassignment remain |
| Forged/unsigned result claiming an honest Agent | May reach invalid-receipt security penalty when optional identity permits it | Reject, unknown attribution, victim S/O unchanged; valid lease is not cancelled by forgery |
| Honest signed content altered Agent → Receiver | Hash rejection could blame the claimed Agent | Actual observed hash fails Agent commitment; signed Receiver rejection remains unknown source; safe retry, no S penalty |
| Sender → Agent body corrupted in transit | Worker historically checks length but may forward corrupted data | Provenance-v2 Worker rejects before signing upload; operational-only result |
| Valid receipt replay / wrong session, manifest, attempt, chunk, group, shard or destination | Stale/identity/reason handling not universally provenance-aware | Reject or unknown-source retry; no new security observation or victim quarantine |
| Revoked Agent / Receiver key | Dependent on optional identity boundary | Reject against effective keyring; no penalty against an unrelated identity; trusted administrative disabling remains separate |
| Valid ciphertext but AEAD/group/storage/final verification fails | May be mapped to hash/security penalty | Authenticated system failure is not proof that the Agent corrupted bytes; unknown attribution, ordinary bounded recovery |
| Timeout / correlated failures | Existing O/network-awareness mechanism | Unchanged operational evidence; S unchanged |

Unknown attribution can mean **less quarantine**, correctly. It must not be scored as failure to detect a malicious Agent unless the scenario actually supplied sufficient attributable evidence. A rejected forged message is not successful detection of the honest Agent named in it.

## Configuration, compatibility and migration

New configuration: `config/scheduler.provenance-v2.json`. Required fields include `require_provenance: true`, policy version `dual-trust-v5-provenance2`, destination `receiver-cp2`, and the existing repeat3 gate settings. Resolved config digest:

`d99c9bb06ca9f5ae1456cd144f289c1ac3126c14bc5ee9c51acba33bf11a5c31`

Config-file SHA-256: `cf7af8f1471d52241288eee716e1f13c22a16ed6abc1563d365994a2ca5ec374`.

Add these arguments to the existing complete component commands (they are **not standalone commands**):

- Coordinator: `-scheduling-mode dual-trust-provenance-v2 -scheduler-config config/scheduler.provenance-v2.json -require-agent-signatures -agent-public-keyring <agents.json> -receiver-evidence-keyring <receiver-ed25519-public.json>`.
- Agent: `-evidence-provenance-v2 -agent-key-id <id> -agent-key-file <private-file>`. Do not also select `-evidence-provenance-v1`.
- Receiver: `-require-evidence-provenance-v2 -receiver-id receiver-cp2 -evidence-key-id <id> -evidence-key-file <ed25519-private-file> -require-agent-signatures -agent-public-keyring <agents.json>`.
- The evidence public keyring uses the existing versioned Ed25519 keyring schema with `agent_id` identifying the logical Receiver. This is **not** the X25519 `-receiver-private-keyring`. Public-key records may be distributed; private files remain private. No private material belongs in result bundles.
- New keys/flags must be configured on all participants. A legacy component cannot silently downgrade a required proof: Worker task gating, Receiver proof gating and scheduler receipt-version checks fail closed. A selected provenance-v2 mode with missing strict identity, Receiver keyring/destination, contradictory legacy mode or unsupported manifest version is rejected.
- No default scoring policy was changed. Old modes remain reproducible; the CLI prints a clear warning that legacy rejection does not establish source attribution. The prior v1 config/policy remains v2-manifest-only.
- Resume migration checks now run **after loading the checkpoint**, fixing their previous pre-load placement. A provenance checkpoint cannot change policy/config digest on resume; start a new session for migration. Existing reconciliation does not change Agent Security Trust and retains its prior Receiver-status trust boundary.
- Agent keyring reload remains available. The new Receiver evidence public/private keyring configuration is loaded at startup; operational rotation/revocation of that new receipt key requires coordinated restart/reload of the configured snapshot. Atomic in-memory keyring replacement and verification against changed snapshots are tested; automatic hot rotation of the new private receipt key is not claimed.
- Optional new JSON fields preserve serialization of legacy messages/checkpoints/configs when absent. Legacy receipt-v1/v2 and prior receipt-v3 MAC canonicalization remain unchanged. Old readers may parse unknown fields but cannot validate the new v4 MAC/signature; upgrade participants together rather than claiming wire-level backward acceptance.
- Effective configuration, startup logs, authenticated `provenance_policy`/Receiver policy events and new smoke result metadata carry evidence mode, scoring policy/config version, receipt/claim versions and destination. TUI overview shows the policy and proof versions without key/signature/token contents. Legacy metadata version zero means no enforced new protocol, not a new wire protocol.

## Tests and actual local runs

New tests live in `internal/agent/bound_provenance_test.go`:

- `TestBoundRealPaths:165`: real Receiver rejection followed by scheduler admission, unsigned victim, bad/missing Receiver signature, wrong session/manifest/chunk/attempt/group/shard/destination, protocol downgrade, replay and two-Agent successive attempts across all five paths. Mutated receipts are re-signed in some test cases to isolate binding enforcement; these are controlled test keys, not claims that attackers possess Receiver keys.
- `TestBoundTransitAndOperational:272`: actual HTTP body alteration in both directions, plus shared timeout failures; no unsupported S penalty.
- `TestBoundKeyLifecycleAndConcurrentReplay:314`: revoked Agent identity and eight concurrent uploads/replays per path; scheduler remains single-writer as in the coordinator. Race suite passes.
- `TestBoundRotationReceiverRevocationAndValidation:481`: new active rotated Agent key, revoked Receiver, unsupported version/missing keyring/non-strict configuration/contradictory policy rejection.
- `TestBoundNoBlameForVerifiedRepresentationWithSystemFailure:544`: valid content with signed AEAD/Merkle/erasure/final/storage rejection classifications. These cases exercise the scheduler with constructed authenticated receipts; do not confuse them with new real fault injections into those Receiver internals. Existing crypto/erasure regressions still cover their verification implementations.
- `TestBoundOracleAndMonitorCannotChangeSelection:458`: identical scheduler state with different evaluation labels plus repeated read-only rendering selects the same Agent/reason. `transferctl/transferctl_test.go:37` checks visible policy/protocol labels and immutable rendering. Monitoring has no scheduler command channel; evaluation ground truth is not a scoring input.

Retained evidence root: **`results/provenance2-validation-20260924-r01`**. Under `final-smokes`, each directory has `raw-results.jsonl`, authenticated `events.jsonl`, `results.json` and `schema-validation.json`. The `run_id` is qualified by this batch directory; it is not pooled with any previous batch.

| Run directory / run_id | Actual path | Outcome | Smoke elapsed ms | Audit events |
|---|---|---|---:|---:|
| `bound-smoke-v2` | v2 bytes | PASS | 502 | 37 |
| `bound-smoke-v3-full` | encrypted v3 full-list | PASS | 429 | 37 |
| `bound-smoke-v3-root` | encrypted v3 root-only | PASS | 324 | 37 |
| `bound-smoke-v4-full` | encrypted v4 erasure full-list | PASS | 396 | 37 |
| `bound-smoke-v4-root` | encrypted v4 erasure root-only | PASS | 391 | 37 |

Every final run used `dual-trust-provenance-v2`, `dual-trust-v5-provenance2`, receipt 4, content claim 3, destination `receiver-cp2`, and build `cp2-provenance2-20260924`. Every run checked three authenticated corruptions in a failure/success/failure/success/failure sequence, subsequent quarantine, one rejected victim impersonation with victim S still 1, recovery/reassignment and zero permitted new assignments to the quarantined Agent. v4 recovery completes groups using the existing erasure implementation. Final 256-byte fixture BLAKE3 in all five:

`5f9f015c3acdd6fb2b66f89267412177cd745ac95b9b6d463601850668794529`

Hash chain and keyed MAC were verified for all 37 events per run. Keys are ephemeral/test-only; the audit test key is intentionally defined in test source, not a production key-secrecy demonstration. Raw results contain public signatures and hash commitments, **not private keys, plaintext or bearer capabilities**.

Ed25519 attribution/witness verification occurs against the live fixture's trusted manifest and keyrings. Those ephemeral keyrings are intentionally not bundled. The retained raw traces are therefore not a self-contained archive for independent later revalidation of every Ed25519 signature; a formal campaign must retain trusted public verification anchors separately from result bundles, consistent with the no-keys-in-bundles constraint.

### Failures retained, not hidden

The first test suite's smoke cases failed with `assignment refused`: the harness incorrectly assumed an Agent would remain assignable through three consecutive severe failures. The existing adaptive threshold can quarantine it earlier. No threshold or formula was weakened. The fixture was changed to the intermittent sequence above to exercise the repeat3 gate legitimately.

The failure was reproduced with persistent capture: `development-attempt01/bound-smoke-{v2,v3-full,v3-root,v4-full,v4-root}` retains raw results/audit prefixes; `development-smoke-failure.log` retains all five failures. No successful result JSON was fabricated for these failed attempts. The original uncaptured suite used temporary test directories; its console output remains in the task transcript, not a retained raw bundle. Development failures and successful final smokes are listed separately in `validation-summary.json`; **5/5 final smokes passed does not mean every development execution passed**.

### Checks actually executed

- `gofmt -w` on 19 changed/new Go files, then `gofmt -l` on the same list: PASS, no unformatted files.
- `go test ./... -count=1`: PASS, exit 0 (`go-test.log`).
- `go test -race ./... -count=1`: PASS, exit 0 (`go-race.log`).
- `go vet -mod=readonly ./...`: PASS, exit 0 (`go-vet.log`, no diagnostics).
- `go build -mod=readonly ./...`: PASS, exit 0 (`go-build.log`, no diagnostics).
- Focused bound-provenance/TUI tests: PASS (`focused-tests.log`). Final retained smoke invocation: PASS (`smoke.log`).
- Receipt/schema/secret/session-key/keyed-audit/redaction selection: PASS in crypto, Receiver, metrics and TUI (`protocol-audit-secret-tests.log`). That selector matched no tests in `internal/protocol`; its full package tests ran and passed in `go test ./...`.
- Existing experiment schema validator executed separately for **all five** new result JSON files: PASS, one record each, zero errors. No historical directory was used as output.
- Targeted secret-marker scan over new raw/audit/log files: no private-key headers, known test-secret strings, bearer-capability fields or session/private-key fields. Tests also check actual fixture secret values against audit bytes. This is not a universal secret-detection guarantee.
- `git diff --check`: PASS, only existing LF/CRLF conversion warnings. Untracked Go files were separately gofmt-checked.
- PowerShell syntax validation: not applicable; no PowerShell script was edited.

All commands used absolute `.gocache`/`.gomodcache` paths; race used `.gocache-race`. Frozen Go/config source fingerprint: `57733b9961c0ea33afca172f0b016d85d85ddd78aa8a9e250e82e648cb99c201`. Algorithm: SHA-256 of LF-joined sorted `relative/path:sha256` entries for `rg --files cmd internal`, `go.mod`, `go.sum`, and `config/scheduler.provenance-v2.json`, slash-normalized paths and lowercase hex. The already-dirty repository was not committed or reset.

## Frozen prospective matrix and trade-offs

`config/experiments/provenance2-confirmation-plan.json` freezes a new **400-run planned comparison**, 2 root-only paths × 2 conditions × 5 scenarios × 20 repetitions. It fixes file/hash/chunk/shard profile, identities, workers, seed pairing, deadline/lease/attempt limits, faults and analysis. Scenarios are clean, slow-honest, temporary network fault, forged victim and authenticated intermittent-malicious. Failed, skipped, censored and non-exercised cases remain explicit; detection, attribution, quarantine, completion and overhead are separate outcomes.

**Executed formal runs: 0.** `scripts/run-formal-matrix.ps1` currently recognizes only historical modes and lacks the new signed Receiver setup and controlled forged-message injection barrier. Running it now would either reject the new mode or fail to exercise the intended treatment. A validated narrow adapter and freshly materialized `matrix-plan.json`/`randomized-schedule.csv` are required before execution. The plan is prospective, not a runnable or completed matrix. No old matrix ID was reused.

Current smokes are exploratory, in-process production components over localhost HTTP, with direct production scheduler ingress. They do not exercise a live NATS subscription or multi-process deployment. Their sub-second durations include test/audit work on a tiny fixture and are **not** throughput benchmarks. Expected costs are chunk buffering, an extra hash/signature, witness bytes (especially root-only paths), Receiver signatures and independent scheduler verification. No numerical overhead advantage or statistical detection advantage is claimed. The planned comparison changes protocol/identity treatment as well as evidence admission, so it is not a scoring-weight-only ablation.

## Changed files

Production edits: `cmd/agent/main.go`, `cmd/coordinator/main.go`, `cmd/receiver/main.go`; `internal/protocol/messages.go`; `internal/crypto/receipt.go`; `internal/agent/worker.go`; `internal/receiver/store.go`, `internal/receiver/provenance.go`; `internal/scheduler/config.go`, `scheduler.go`, `trust.go`, `provenance.go`; `internal/transferctl/model.go`, `source.go`, `render.go`.

New production files: `internal/evidence/bound.go`, `internal/scheduler/evidence_policy.go`, `config/scheduler.provenance-v2.json`. Tests: new `internal/agent/bound_provenance_test.go`, updated `internal/transferctl/transferctl_test.go`. New plan/report/evidence files are separate from all historical artifacts.

## Remaining limitations / VM-readiness blockers

- Independent VM-to-VM validation remains **pending**. No VMs, netem or mTLS deployment were performed here. Transport identity, certificate lifecycle, clocks, firewall/NATS ACLs and actual correlated network faults still need deployment evidence.
- Live NATS forged-message ingress and formal repeated comparison need the runner adapter described above; direct scheduler integration is not equivalent to proving that deployment.
- New proof support must be explicitly enabled on all participants. Old policies and provenance-v1 do not acquire these guarantees retroactively. Claims lacking the new proof remain unknown, and proof withholding is not automatically malicious-content detection.
- New Receiver evidence key rotation currently uses configured snapshots/restart; automatic private receipt-key hot reload is not implemented. Existing Agent keyring reload remains separate.
- Assignment publication is not a cryptographic fetch/acceptance acknowledgement. Fetch origin remains subject to existing transport/capability assumptions. Resume status retains shared-MAC/TLS trust and does not confer Agent security evidence.
- Group-level/AEAD/storage failures with valid committed bytes remain unattributable without further causal evidence. Conservative treatment may reduce quarantine frequency. Delayed evidence beyond freshness/current-assignment bounds is rejected, not invented as new misconduct.
- Audit is tamper-evident only with an uncompromised key and trusted verification boundary; trusted terminal anchors are needed for whole-tail deletion detection. It is not immutable. JetStream remains at-least-once, not end-to-end exactly-once. Resource limits and audit retention/rate limiting remain deployment responsibilities.
