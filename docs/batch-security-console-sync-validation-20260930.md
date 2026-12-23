# Secure batch and console validation - 2026-09-30

This report concerns the second extension. The first-extension reports and
historical campaigns remain unchanged.

Evidence base:
`C:\Users\you\Documents\Codex\2026-09-30\task-2\round2`.
All `validation/...` paths below are relative to that directory, not the source
repository. Runtime credentials remain in fixture `private` directories and
are excluded from source copying and public deliverables.

## Verified scope

The preserved transport observations come from
`validation/final-process-smoke-2/smoke-20260930T0857458092411Z.log`.
That combined invocation exited unsuccessfully on control recovery; its
individual security, incremental and legacy cases passed. The final control
acceptance is a separate targeted invocation described below. Since the
preserved transport run, the production difference is limited to control
timestamp accounting across mutation-lock waits and heartbeat sampling; the
freshness thresholds remain five seconds and one second into the future.
The latest targeted run does not imply the failed combined invocation passed.

| Check | Result | Evidence / measured scope |
| --- | --- | --- |
| Baseline `go test ./...` | Passed | `validation/baseline-go-test.log` |
| Default opt-in process gate | Passed; processes skipped | `validation/round2-default-skip.log`; ordinary unit runs require no local servers or browser |
| Encrypted v3 batch | Passed | `validation/final-process-smoke-2/secure-v3-2601362698/result.json`; 2 files, 8 observed assignments and signed provenance results |
| Encrypted v4 batch | Passed | `validation/final-process-smoke-2/secure-v4-2772364200/result.json`; 2 files, 10 observed assignments and signed provenance results |
| Receiver signature / coverage / replay / version negatives | Passed | Same secure fixtures; altered receipt outer MAC recomputed with the known transfer secret; independent Ed25519, omitted file, genuine cross-batch signed replay and unsupported version rejected |
| Incremental synchronization | Passed | `validation/final-process-smoke-2/incremental-279239294`; phase table below |
| Browser controls and owner restart | Passed | Real headless Chromium; final targeted evidence below |
| Accepted intent before publication / owner-offline result | Passed | API-persisted unpublished reservation and actual owner-kill/result-offline windows; each payload chunk fetched once |
| Dual endpoint restart | Passed | `validation/final-process-smoke-2/dual-restart-1144466422/result.json`; identities preserved, valid chunk not resent, deliberately corrupted staging chunk retransferred with a higher attempt |
| Batch priority and receipt | Passed | `validation/final-process-smoke-2/batch-qos-1940777419/result.json`; 24 assignments, urgent first, background admitted after 4 urgent assignments, all 3 file hashes and receipt verified |
| Batch interruption / idempotent completed resume | Passed | `validation/final-process-smoke-2/batch-resume-384748242/result.json`; 14 resumed assignments, zero verified-chunk, completed-file or completed-resume assignments |
| Sender shared payload pacing | Passed | `validation/final-process-smoke-2/sender-rate-3044511500/result.json`; 2 concurrent requests, 131072 bytes, cap 262144 bytes/s, burst 4096, observed 521 ms |
| Final full normal / race / vet | Passed | Parent-run logs; final paths below |
| Windows / Linux command builds | Passed | `validation/final-bin/control-fixed-build-results.json`; 15 Windows commands and 15 Linux amd64 cross-builds |
| Format / script parsing | Passed | `validation/final-control-fixed-static.json`; 209 Go files, 48 PowerShell scripts, 2 JavaScript syntax checks; Go formatting, PowerShell parsing, UI and browser JavaScript syntax |
| VM, physical full disk, power loss, formal campaign | Not run | Deployment checklist in the usage guide |

These process fixtures use full-list verification and v4 2+1 erasure groups.
Capability and Merkle configuration checks belong to the package tests; no
separate cross-VM capability/Merkle process campaign is claimed.

## Incremental observations

Every phase prepares a new authenticated snapshot and verifies its complete
independent Receiver receipt and destination hashes.

| Snapshot | Chunk assignments | Receipt files | Verified effect |
| --- | ---: | ---: | --- |
| Initial | 12 | 3 | All selected files transferred |
| Unchanged | 0 | 3 | Current content reused |
| One source changed with size/mtime restored | 4 | 3 | Only that file transferred |
| Target missing / another target corrupted | 8 | 3 | Only the two affected targets repaired |
| One source removed | 0 | 2 | Its destination retained unchanged |
| Empty source | 0 | 0 | Fresh authenticated empty receipt; all existing destinations retained |

## Final control evidence

The final invocation ran only `TestRoundTwoBrowserControls` and
`TestRoundTwoControlCrashWindows` after the minimum control fix, in accordance
with the narrowed acceptance scope. It exited successfully:
`validation/final-control-smoke/smoke-20260930T0912415514203Z.log`.
Browser controls passed in 42.06 seconds; the two crash windows passed in
1.69 and 4.43 seconds, and the package completed in 50.208 seconds.

The final browser fixture is
`validation/final-control-smoke/console-browser-3268511419`.
Its `result.json`, `browser/browser-result.json`,
`browser/browser-controls.json` and `browser/browser-public-snapshots.json`
record invalid/valid login, CSRF rejection, one request from duplicate Pause
clicks, actual pause/cancel drain, per-file controls, concurrent generation
results 200/409, explicit Resume, completed-terminal rejection, and current
verification withheld after Receiver disconnection. The paused owner restart
admitted zero new tasks; a duplicate owner and omission of the saved control
token were both rejected. The destination and independent receipt were verified.
There were zero browser page errors. The fixture contains 64 unique chunk
attempts and 128 observed task messages, two copies per attempt.

The two crash fixtures are
`validation/final-control-smoke/control-crash-before-publication-4211858166`
and
`validation/final-control-smoke/control-crash-offline-result-1456097752`.
Each `result.json` and `sender-request-counts.json` confirms one fetch of the
first and remaining payload chunks, no new admission while paused, and a fully
verified final receipt after explicit Resume. The offline fixture additionally
retains `recovery-observations.json` with original and fresh acknowledgements.

Seven actual UI screenshots are under the final browser fixture's
`browser` directory:

| Screenshot | Observed state |
| --- | --- |
| `01-login.png` | Neutral first-login screen |
| `02-running.png` | Authenticated live transfer |
| `03-paused.png` | Actual drained pause |
| `04-cancelled.png` | Drained cancellation with explicit recovery |
| `05-completed.png` | Fully verified destination |
| `06-mobile-completed.png` | Narrow-screen layout |
| `07-completed-receiver-offline.png` | Historical completed record; current percentage pending verification, controls disabled |

Earlier matching UI screenshots were independently viewed by the parent and UI
implementation owner. The final screenshots are retained for review. No browser
download, Windows desktop control, trace or HAR was used. Existing Node 22.11.0,
Playwright 1.62.0 and the installed headless Chromium cache were used with both
Node preserve-symlinks flags. All fixture-owned command subprocesses were stopped
and waited for; the browser closed through the fixture shutdown handshake.

The before-publication case constructs an accepted reservation through the
public control API and detaches before publishing it. It establishes recovery
of durable intent, rather than claiming an actual process was killed inside
that publication instruction. The offline-result case kills a real owner before
the Agent finishes, observes its original result while the owner is offline,
then requires a fresh independently signed done acknowledgement. Cached duplicate
results must preserve the entire original result digest; counted Sender GETs
prove that the duplicate did not execute the payload transfer again.

## Preserved failures and corrections

Early attempts remain under `validation/early-process-smoke`,
`validation/finalcandidate-smoke`, `validation/candidate-2`,
`validation/final-process-smoke`, `validation/browser-generation-recheck`
and `validation/final-process-smoke-2`.

The early secure runner selected a contradictory legacy policy and was corrected
without relaxing provenance validation. A fixture initially used legacy
`skip-verified` for unequal targets; the explicit `incremental` mode is now
used, while legacy matching-only refusal is preserved.

Real console reads exposed Windows replacement sharing failures. Shared-delete
reads and atomic replacement were added; read-only control snapshots also
stopped taking the mutation lock. Done acknowledgements moved from the task
wildcard namespace to `transfer.control.done`, and task observers now validate
typed identities. The offline-result fixture was corrected to permit unchanged
cached result republication, while requiring a fresh acknowledgement and one
real payload fetch.

One combined attempt observed concurrent command rejection `400/400` without
captured error bodies. Its cause was not uniquely established. The browser now
requires authenticated, connected, controllable status before the race and
records safe errors and deadline snapshots. Later concrete false-offline
rejections exposed timestamp checks made before waiting for the mutation lock.
The control fix accounts for actual wait time before freshness checks and
heartbeat writes, and prevents older samples from moving a heartbeat backwards.
Neither time threshold was widened.

The original browser fixture was 128 x 32 KiB = 4 MiB at 262144 bytes/s;
the bounded fixture is 64 chunks = 2 MiB at 131072 bytes/s. Both use a 4096-byte
burst and approximately 16 seconds of minimum payload time. This is not a
completion-time promise. Pause/restart interactions, Sender pacing, runner
concurrency one, hashes and durable ledger/checkpoint writes add work; their
individual costs were not measured. The original fixture was still making
successful progress at 91/128 chunks when the 65-second completion deadline
expired, so its final elapsed time was not measured. The bounded browser's
earlier 43.63-second passing run was an interactive functional-test duration,
not a throughput benchmark.

## Final checks and source-copy records

The parent confirmed successful final checks after the control timestamp fix:

- `validation/final-control-fixed-go-test.log`: all 26 tested packages passed.
- `validation/final-control-fixed-go-race.log`: all 26 tested packages passed,
  with no race report.
- `validation/final-control-fixed-vet.log`: successful exit.
- `validation/final-bin/control-fixed-build-results.json`: all 15 Windows and
  15 Linux amd64 command builds exited successfully.
- `validation/final-control-fixed-static.json`: 209 Go files formatted,
  48 PowerShell scripts parsed, both JavaScript syntax checks passed; source
  difference checking produced no whitespace errors.
- `validation/final-control-smoke/binary-hashes.json`: hashes of the six
  Windows binaries used by the final control acceptance.

The previous all-package checks also passed and are preserved under
`validation/final-go-test.log`, `validation/final-go-race.log` and
`validation/final-go-vet.log`. They are earlier evidence, not substituted for
the final post-fix results.

Original-project copying is handled separately by the parent agent. When
present, `validation/source-sync-result.json` and
`validation/post-sync-verification.json` record the actual copy and verification
outcomes. This process report does not itself assert that copying has succeeded.
Runtime private keys, logs and historical evidence are excluded from source
copying.

The Linux result is cross-compilation only. Windows process restart is not
physical power-loss validation, and injected storage failures are not a real
filled volume. The next isolated VM checks are listed in
[the usage guide](batch-security-console-sync.md#next-vm-validation).
