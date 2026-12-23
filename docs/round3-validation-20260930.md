# Round-three local validation — 2026-09-30

The five extensions are implemented in the existing Go/NATS application. Feature code was authored by GPT-6.1 Sol with ultra effort. The recoverable working copy is `C:\Users\you\Documents\Codex\2026-09-30\task-2\round3\implementation`; evidence is retained in its sibling `validation` directory. Historical CP1, campaigns and earlier failure evidence were not rewritten.

## Delivered interfaces

- Actual scheduling-decision history in the existing local `transferctl console`: selected/excluded candidates, trust, scores, reported operation measurements and local feedback are distinguished. Published observations are correlated with captured NATS assignments.
- Native reproducible comparisons through the console or `evaluate comparison-run` / `comparison-export`: genuine fixed concurrency, safe network adaptation and eligible-Agent round robin; JSON/CSV/Markdown retain all planned outcomes, failures, timeouts, cancellation and exposure denominators.
- Opt-in Receiver history through `serve-receiver --history-directory ... --history-key-file ...`, plus `versions` / `rollback` and console management. Independent authentication binds the current batch, task and file identity. Durable nonce checks, actual content verification, generation/hash CAS, writer exclusion and bounded retention protect publication.
- `transfer-batch preflight` and optional `run --require-preflight`: current protocol/identity policy, real source content and destination access, shared-volume free-space budgets, fresh Agent availability, and nonce-authenticated proof through the actual NATS task/result/control routes. Required unknowns cannot become ready.
- `run --adaptive-network --max-inflight N` with stable bounded feedback and authenticated Agent capacity. Actual Sender global/per-task limiter counters are available separately. Verified representation bytes include encryption tags and encoded shards; they are not plaintext goodput or pure network RTT.

Usage and exact trusted arguments are in `native-console-round3.md`, `native-short-comparisons.md`, `preflight-and-history-cli.md` and `network-concurrency-feedback.md`. Default legacy operation retains its behavior; unsupported security/profile combinations fail explicitly. Network configuration is immutable within a run.

## Verification actually executed

| Check | Result and evidence under `round3/validation` |
|---|---|
| Full ordinary tests | PASS: 28 tested packages, 768 cases including subtests; `full-normal-result.json` / `full-normal.jsonl` |
| Full race tests | PASS: the same 28 packages / 768 cases; `full-race-result.json` / `full-race.jsonl` |
| Post-integration-fix complete affected packages | PASS normal and race for `internal/batch`, `cmd/transferctl`, `internal/transferctl`, `internal/lifecycleintegration`; `post-integration-fixes-{normal,race}.log` |
| Latest full vet | PASS, no source changes during check; `full-vet-result.json` |
| Latest Windows/Linux amd64 builds | PASS: all 15 commands on each platform; `verified-bin/checks.json` includes binary SHA256 values |
| Latest formatting/syntax | PASS: 268 Go files, 49 PowerShell scripts, three JavaScript files; `verified-bin/checks.json` |
| Core adaptive feedback | PASS: 19 ordinary and 19 race tests; three actual HTTP impairment repetitions observed window 4→1→4; `qos-network-*` logs |
| Preflight and actual limiter telemetry | PASS: 17 directed tests, normal/race/vet; genuine NATS allowed, publish denied, subscribe denied and missing DONE-route cases; `preflight-telemetry-*` |
| History/storage/Receiver | PASS normal/race/vet and corrected batch targets; actual process interruption after publication, v2/v3/v4 live rollback/superseded-session protection, quota, pending cancellation/retry, CAS, replay and cross-batch same-path rejection; `history-*-target.log` |
| Earlier-round process regressions | PASS, package 42.456s: secure v3/v4, incremental target repair/no deletion, both control crash windows, dual endpoint restart, batch priority/receipt, resume and byte pacing; `legacy-regression/smoke-*.log` |
| Legacy authenticated network integration | PASS, process 2.78s: v2, independent heartbeat HMAC, no console control or Agent result signature, four verified receipts and 2,048 bytes; `legacy-network-feedback/round3-legacy-authenticated-network-2180954785/result.json` |
| Native browser/process integration | PASS, process 54.23s; `native-browser-fixed/round3-native-console-1676845700/result.json` and `browser/round3-browser-result.json` |

The full test runs preceded the final capability-verifier and successful-feedback integration fixes. All four affected packages were then tested completely with normal/race, and full vet, both platform builds and static checks were repeated on the corrected source. The browser and legacy feedback fixtures used these latest `verified-bin/windows` binaries.

The browser executed real pause/drain/resume, two independently attested encrypted v3 transfers, assignment/decision correlation, preflight readiness, genuine broker ACL denial, stopped-Agent unknown status, three secure comparison modes, actual downloads, comparison cancellation/terminal idempotence, live version rollback and stale-CAS rejection. It verified restored disk bytes. The final network checkpoint recorded 16 verified samples and 262,400 representation bytes. Comparison job `ba685c67fbbb626e56dbf7d20615f9d4` completed all three modes with 32/32 verified chunks, final hash, independent Receiver attestation and authenticated audit evidence; all three report formats were downloaded. Seven screenshots are retained in its public `browser` directory.

Full normal/race each recorded 19 skipped cases. These include opt-in process/browser/formal-live tests and Windows symlink/special-file creation cases requiring unavailable platform privileges. Necessary process cases listed above were explicitly run separately; skipped cases are not treated as passes. Linux was compiled, not executed.

## Failures and corrections retained

- `comparison-race.log` caught a shared attempt-slice race in the Start DTO. A deep copy under the lock fixed it; `comparison-race-fixed.log` and the later full race run passed.
- `history-race-target.log` retains the initial batch compatibility failures. Superseded sessions now preserve HTTP 409 semantics. The limiter assertion now accepts actual waiting in either the global or per-task bucket; corrected target logs remain separate.
- First browser run `native-browser/round3-native-console-124100979` failed because the console configured an issuer but omitted the required capability verifier. It correctly reported blocked. The verifier now uses the configured trusted keyrings; wrong signers/missing trust remain rejected.
- Inspection of that run showed all 16 successful feedback samples were excluded. The completion classifier and separate heartbeat-capacity authentication were fixed; the final browser and independent v2 process tests prove positive feedback, while duplicates, unverified completions and unsigned failures receive no inappropriate credit.
- `source-diff-check-first.log` records CRLF assets interpreted as trailing whitespace. Only the changed JS/CSS assets were normalized to LF; subsequent source diff checking was clean. Initial test-authoring signature/fixture compile errors were corrected before acceptance; they were not counted as successful runs.

## Original 128-block observation remains unresolved

The preserved 4 MiB / 128-block run used one in-flight task, Sender stream cap 262,144 bytes/s and a 4,096-byte burst. Its browser final wait was 65 seconds; 91/128 blocks had completed and authenticated attempts were still progressing. The event chain and audit MAC were independently validated locally with zero errors. `original-128-block-timing.json` records 91 matched completions over an 83.001-second first-publication-to-last-result span, including pause/restart actions: mean publication-to-result 393.943 ms, mean result-to-next-publication 523.909 ms.

The Coordinator rate is lease budgeting; the Sender enforces the actual stream bucket. Those timings cannot isolate filesystem, checkpoint and transport costs. The legacy analyzer's zero batch-byte reading was an event-mapping omission, not zero transmission. The preserved event SHA256 is `0B9F36F242E7CB7DA4A47741B563FD0A1B0148C581855E6B85D05709819C24E9`. Short successful fixtures establish functionality, not an original-scale performance improvement or statistical superiority.

## Remaining limits and tomorrow's checks

- Independent VM-to-VM, Linux runtime, physical full-disk and abrupt power-loss validation, and long formal matrices were not run. No VM, deployment, push or external contact occurred.
- Preflight is a point-in-time check, not a disk reservation or future-availability guarantee. Default endpoints/broker proof are loopback. Explicit remote HTTPS role checks require verified mTLS; unsupported remote-broker proof stays unknown, never ready.
- History is opt-in, uses a stable independent Receiver management key, stores private plaintext, and exposes only paths in the current authenticated batch. Total quotas conservatively include metadata/pending/unrecognized files. Locks coordinate participating writers; an unrestricted same-privilege OS writer is not claimed to be prevented.
- Directory synchronization still never authorizes deletion of Receiver files because a source file was deleted.
- For tomorrow, validate actual VM identities/TLS/NATS ACL routes; both-end crash/restart with same sessions and no repeated verified chunks; v3/v4/incremental/no-deletion and pause/resume/cancel; quota/real ENOSPC with old target preserved; rename/power-loss/journal recovery; and pre-registered fixed/RR/adaptive comparisons with equal security/input/impairment, all timeouts and denominators retained. Revisit the original 128-block configuration explicitly instead of replacing it with this small browser sample.

Safe original-project synchronization is recorded separately by `sync-plan.json`, `sync-result.json` and `original-postsync-checks.json`. Source SHA256 checks and immediate destination comparisons protect the pre-existing dirty work; no reset, clean or evidence deletion is used.
