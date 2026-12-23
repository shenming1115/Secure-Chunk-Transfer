# Evidence-based stall diagnosis

The native `transferctl console --replay-root <trusted-state>` now displays a
diagnosis for the entire available authenticated audit and the signals captured
in each selected event. Its four categories are Agent scheduling/publication,
persistence operations, transport reports/retry publications and Receiver
confirmation. `root_cause` remains `unknown`: none of these observations alone
establishes causation or the current location of a blocked process.

Every signal identifies `events.jsonl`, its one-based audit sequence, event
SHA-256, timestamp, known task/chunk/attempt when applicable, exact allowlisted
metric fields and a fixed source-code reference. The diagnosis binds the opaque
run ID, complete available audit digest, last observed sequence and prefix
completeness. The full available chain, MACs, plan anchor and task identities are
verified before any diagnostic result is returned. Task/type filters and paging
do not change the full-audit summary. A changed digest stops the view and clears
its previous diagnosis until explicit reload.

| Category | Captured evidence | Evidence limit and useful check |
| --- | --- | --- |
| `waiting_agent` | Selection-time Agent exclusions; assignment publication; lease expiration | A publication does not prove Agent receipt. A timeout cannot distinguish Agent work, transport, storage or Receiver waits. Inspect authenticated heartbeat freshness, candidate exclusions and slots. |
| `persistence` | `storage_timing_us` allowlisted function measurements; authenticated Receiver write-rejection verdict | Function timings include CPU, encoding, locks and I/O. They do not isolate disk latency. A write rejection does not identify capacity, permissions or a physical disk cause. Compare repeated runs with OS measurements while retaining durability checks. |
| `network_retry` | Retry attempt publication; an authenticated failed Agent result classified as `transport` by the existing operational classifier | A retry alone is not a network failure. The classifier summarizes an authenticated report, not independently measured network loss. Join task/chunk/attempt and check broker, Sender and Receiver reachability. |
| `receiver_confirmation` | Verified chunk transition; actual fresh final-status or completion-verification operation start/outcome | A chunk transition is not independent whole-file confirmation. Check fresh authenticated Receiver status and final attestation. An unconfirmed outcome keeps the underlying cause unknown. |

New runs append `receiver_confirmation` before and after the existing final
status and completion verification calls. The signed `confirmation_stage` is
`file_final_status` or `completion_verification`. Secure plans also record
`batch_attestation` directly around the actual attestation fetch and comparison,
after every file's status validation succeeds. Legacy plans have no batch
attestation operation; an earlier file-status failure creates no attestation
observation.
Terminal observations explicitly capture `confirmation_duration_ms`, including
a real sub-millisecond zero; missing duration remains unmeasured. Durations are
whole-operation measurements, not pure network latency. These records do not
bypass validation, durable publication, generation checks, authenticated DoneAck
drain or signature/MAC verification.

The existing publication timing intervals remain intervals since the previous
publication. `batch_completed` now retains the remaining timing interval so the
last result's checkpoint work is not lost merely because no new publication
follows it. They are partial instrumentation of the named operations, not a
complete accounting of every storage operation. Existing authenticated result
events now capture the already-computed `operational_failure_kind` only for a
current assignment transition. Raw Agent errors, endpoints, credentials and
private paths remain outside the browser and CLI DTOs.

## Read-only entry points

Authenticated HTTP:

- `GET /api/replays/<opaque-id>` includes `diagnosis` and each selected event's
  `diagnostic_signals`.
- `GET /api/replays/<opaque-id>/diagnosis` returns the full-audit diagnosis.
  Its only optional query is `digest`; browser paths and task/type/cursor
  reinterpretation are rejected.

The existing loopback/Host/Origin/session checks apply. Replay remains read-only
and does not execute an experiment or discover credentials.

CLI (replace the existing trusted files below):

```powershell
go run ./cmd/transferctl diagnose `
  --state 'C:\trusted-evidence\run-001\state' `
  --secret-file 'C:\trusted-evidence\run-001\private\transfer.key' `
  --coordinator-keyring 'C:\trusted-evidence\run-001\coordinator-public.json' `
  --agent-public-keyring 'C:\trusted-evidence\run-001\agent-public.json' `
  --receiver-evidence-public-keyring 'C:\trusted-evidence\run-001\receiver-evidence-public.json'
```

`diagnose` accepts one saved batch, reads the same ReplayCatalog as the API and
prints its public JSON. It needs no live Receiver URL or private signing key.
The existing transfer secret may instead come from `TRANSFER_SECRET`.

## Original 91/128 timeout remains unknown

The original archived timeout remains the 184-record state at
`round2/validation/browser-generation-recheck/console-browser-285454233/state`,
relative to the original validation root documented in
[round-four validation](round4-validation-20261002.md). Its audit SHA-256 is
`0b9f36f242e7cb7da4a47741b563fd0a1b0148c581855e6b85d05709819c24e9`.
It has an authenticated prefix with terminal state unknown. Missing historical
verification, persistence or operational failure fields remain unknown or
unmeasured. The current baseline did not reproduce the old timeout, so neither
those elapsed times nor these new diagnostics establish its root cause.
The different 259-record archive remains a separate batch, not an appended
version of that timeout. Original archives are not rewritten or re-signed.

Unit and CLI tests cover legacy absence, explicit measured zero, unsupported
numeric values, unknown timeout causes, authenticated transport classification,
write-rejection provenance, Receiver operation identities, complete-audit
filter consistency, tampered chains, bounded redaction and HTTP query/session
boundaries. The existing real Chromium replay script additionally compares
diagnosis API/DOM counts and selected source hashes, checks unknown root cause
and function-timing caveats, and ensures digest conflicts clear old diagnosis.
`TRANSFER_REPLAY_REQUIRE_DIAGNOSTIC_CATEGORIES` may specify comma-separated
categories whose observations must exist in the actual archive; it creates no
events. Actual execution results belong to the round-five validation artifacts.
