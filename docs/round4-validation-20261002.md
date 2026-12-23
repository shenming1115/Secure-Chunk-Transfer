# October 2 local stability and replay delivery

This increment implements the subsequently authorized stability optimization
and experiment replay. The earlier five enhancements remain in the original
project; the separate one-click VM experiment request is deferred. All Go,
protocol, storage and UI implementation and independent review in this increment
used GPT-6.1 Sol with ultra effort. No VM, deployment, push, account credential
rotation, OS security change or historical evidence cleanup was performed.

## Result and operating entry

The existing native `transferctl console` now accepts
`--replay-root <trusted-state-or-parent-directory>`. It verifies the stored signed
plan, manifests and complete available audit chain before displaying actual
allocation, retry, rejection, recovery and scheduling observations. The existing
console login, loopback binding, Host/Origin checks and CSRF remain active. Replay
is read-only. See [complete command and limits](native-console-replay.md).

Use the current source (`go run ./cmd/transferctl console ...`) or rebuild its
binary. Previously installed `dist` executables were not silently replaced.
The validated Windows/Linux binaries are retained outside the source project
under `round4/validation/verified-bin`; that directory is evidence, not deployment.

The batch runner avoids identical authenticated control/progress rewrites,
coalesces idle control heartbeats to one second while retaining five-second
owner freshness, and reuses the snapshot committed by task reservation. It
still checks the latest authenticated commands on every scheduler loop and
retains publication-before-send durable intent, global-before-file security
checkpoint order, matching DoneAck drain, generation and replay protection.
Operational timing fields measure whole functions, including encoding, CPU,
locks and I/O; they are not pure disk latency.

The Receiver commits each newly accepted payload to its ledger once. A private,
lock-scoped path can reuse an immediately preceding successful payload sync;
retry/status/close and uncertain paths retain their conservative sync. Final
truncate, full hash verification, atomic publication and directory sync remain.
Malformed rejection bookkeeping uses the existing store lock. Fault tests
verify that payload-sync or ledger failures cannot acknowledge completion or
consume nonce state, and that retry can recover durably.

## Same-scale 128-chunk acceptance

Both sequential runs used the original two 2-MiB payloads, encrypted v3,
32-KiB chunks, 128 unique chunks, one in flight, a 262,144-byte/s Sender limit,
4,096-byte burst and unchanged 65-second final browser completion wait. The
Coordinator rate remains a lease-budget input. Each run independently verified
all 128 chunk results, final Receiver attestation, exact destination bytes,
event chain and audit MAC. The browser performed pause/drain, duplicate control,
owner crash and paused restart, per-file controls, cancel/drain, resume and
Receiver-offline truth checks.

| Run | Full fixture elapsed | Final browser wait | Independently verified |
| --- | ---: | ---: | ---: |
| Current baseline | 59.006196 s | 39.770 s | 128/128 |
| Modified | 41.8713095 s | 32.294 s | 128/128 |

The modified elapsed time is approximately 29% lower in this **single local
pair**. Both runs meet the original final wait. The old 91/128 timeout was not
reproduced by the current baseline, so this does not prove its root cause has
been eliminated, statistical superiority or VM performance. Raw observation
counts include 256 assignment/result messages per run; those are 128 unique
chunks, not 256 completed chunks. Missing baseline storage timing fields mean
unmeasured, not zero. Details and exact reproduction environment are in
[same-scale acceptance](round4-same-scale-128-validation.md).

Evidence roots, relative to
`C:\Users\you\Documents\Codex\2026-09-30\task-2`:

- `round4/validation/128-baseline-valid/round4-128-browser-265933084`
- `round4/validation/128-modified-valid-attempt2/round4-128-browser-680005762`
- `round4/validation/128-comparison.json`

The archived test identities had expired after their original one-hour lifetime.
The first baseline attempt was rejected during prepare and started no transfer
processes. It is retained as a security rejection, not a performance sample.
Following authorization, the existing integration helper created one temporary
isolated identity fixture shared by both runs and the small recovery test.
Archived credentials, account/deployed-service configuration, validity intervals
and the system clock were not edited. The initial fixture-creation path denial
and initial modified-test compile failure are also retained separately.

## Actual rejection/recovery and browser replay

A separate real four-chunk encrypted transfer used the existing Agent metadata
fault controls. Its first phase produced four independently authenticated
Receiver rejections out of four attempts. The same Agent identity then restarted
honestly; one real `--resume` produced four retry publications and four verified
transitions, exact output bytes and an independent final attestation. Unknown
upload provenance produced no Agent security penalty: zero security failures,
trust one and no security evidence in the authenticated checkpoint.

This is a functional failure/recovery check, not a substitute for the 128-chunk
timing run. Its evidence is
`round4/validation/live-replay/round4-live-replay-3341117718`.

Four final real Chromium replay checks passed: a recorded scheduling decision,
another archived 128-chunk run, the original timeout snapshot, and that new real
failure/recovery chain. Checks include login/Host/Origin/CSRF, opaque IDs and
query rejection, task/type filters, actual API-to-DOM sequence agreement,
seek/play/pause/end, pagination where records require it, redaction, no script
errors, and HTTP 409 plus UI stop after the disposable audit copy changes.
The first recovery-browser attempt had a validation assertion that excluded
legitimate task-scoped reconciliation. Its failure is retained; the corrected
assertion compares the real API and DOM sequences and passed.

Exact archive identities, result directories, hashes and browser checks are in
`round4/validation/replay-delivery-evidence.json`. The original timeout archive
still has **184** records and SHA-256
`0b9f36f242e7cb7da4a47741b563fd0a1b0148c581855e6b85d05709819c24e9`.
The 259-record `candidate-3-browser-crash` archive is a different batch, not an
append to that timeout archive. Neither historical source was modified.

Replay authenticates an available prefix. Without an independent trusted tail
commitment, removal of complete trailing records cannot be detected. The original
timeout therefore remains `verified_prefix_terminal_unknown`; a recorded terminal
event is only `terminal_event_observed`, not independent whole-file proof. Old
events missing `verified_transition` remain unknown and increment neither
success nor failure counters. A reporting identity does not establish upload
source; unknown provenance omits Agent attribution. Plan/manifest/event binding,
strict schema/duplicate-key parsing, current revocation, bounded files/records,
digest-bound paging and concurrent shutdown are covered by tests and review.

## Final checks and preservation

The final frozen-source ordinary suite and race suite each passed 29 packages
and 850 cases including subtests, with 24 explicit skips and zero source changes.
The opt-in 128 and live recovery tests were executed separately as above. Other
opt-in integrations and Windows-unavailable filesystem tests in the skipped
list are not claimed as newly executed. Exact lists and per-package results are
in `round4/validation/final-frozen-suite/*-result.json` and their JSONL logs.

Final `go vet ./...`, gofmt, PowerShell parsing, JavaScript syntax and diff
whitespace checks are recorded separately. All 15 commands were built for
Windows/amd64 and Linux/amd64. The affected console command was rebuilt after
its final parser/query/shutdown changes; current executable hashes are retained
in the final binary inventory. Linux binaries were cross-built, not executed.

The initial ordinary/race logs remain. An earlier race run had Go exit zero but
two replay source files changed during that run; its harness correctly marked
the run unsuccessful. It is not used as frozen acceptance. The later whole
suite above ran the final frozen source. Targeted Receiver durability/race and
batch control/evidence logs also remain in the validation directory.

The delivery procedure checks every one of the 415 original snapshot files,
rejects changed destination collisions and reparse paths, stages only source
delta files, rechecks each original hash immediately before replacement and
verifies all installed source hashes. No reset, clean, history deletion,
CP1/evidence edits or binary/runtime cleanup is part of delivery. Actual sync
completion, exact changed files and original-project postchecks are in
`round4/validation/sync-result.json` and `round4/validation/completion.json`;
only those confirmed records establish that original-project delivery occurred.

## Remaining scope

No independent VM-to-VM, physical full-disk, formal long matrix or repeated-run
performance study was run. At the next authorized VM session, use valid isolated
test identities and original parameters; verify cross-host NATS permissions and
encrypted attribution; repeat the 128-chunk controls/crash test with all failure
denominators; verify durable receiver restart and real space exhaustion; then
compare repeated baseline/modified measurements and replay their preserved
audits. The separate one-click VM experiment feature remains deferred until
explicitly resumed.
