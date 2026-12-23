# Same-scale 128-chunk local acceptance

`TestRoundFour128BrowserControls` and
`scripts/test-round4-128-browser.cjs` provide one opt-in local process/browser
acceptance run. The baseline and fixed binaries must run sequentially with the
same test, browser script, original payload, existing identity root, and
parameters. VM execution is deferred.

The acceptance fixture reads one selected identity set and existing transfer,
heartbeat and console test credentials through the normal internal loaders.
`LoadControlToken` uses `create=false`. Following explicit authorization, a
separate gated creation test can use the existing integration-test identity
helper to create temporary Ed25519 and X25519 identities for one shared test
fixture. It does not configure account or deployed-service credentials. A fresh
signed plan uses normal ephemeral session IDs, nonces and encryption data keys.
No archived plan, credential, validity interval or clock is changed.

## Fixed workload and acceptance conditions

| Setting | Value |
|---|---:|
| Original files | `foreground.bin`, `background.bin`, 2 MiB each |
| Logical payload | 4 MiB |
| Manifest chunk size | 32,768 bytes |
| Expected unique chunks | 128 |
| Maximum in flight | 1 |
| Sender shared rate | 262,144 bytes/s |
| Sender burst | 4,096 bytes |
| Coordinator rate | 262,144 bytes/s, lease budgeting only |
| Scheduler tick / chunk timeout | 25 ms / 5 s |
| Owner run timeout | 100 s per owner |
| Final browser completion wait | 65,000 ms |
| Manifest/security | encrypted v3, Receiver-bound key envelope, Agent signatures, independently signed provenance v2 |

The browser performs invalid/valid login, CSRF rejection, batch pause and drain,
double-click suppression, a real owner crash/restart while paused, per-file
pause/resume, conflicting same-generation commands, cancel/drain, explicit
resume, authenticated completion, and Receiver-offline truth checking. The Go
fixture rejects a duplicate owner and token omission, verifies no assignments
during paused restart, verifies all 128 observed successful chunk results using
the independent Agent and Receiver public identities, and independently checks
the final Receiver attestation and exact destination bytes.

The 16-second quotient `4 MiB / 256 KiB/s` is a nominal Sender bandwidth lower
bound. It is not a prediction for durable transfer completion. Encrypted
representation overhead, serial scheduling, lock waits, filesystem durability,
authenticated status, control actions and restart time contribute separately.
The final 65-second wait begins immediately after the browser observes the
last cancel-to-resume transition, as in the original flow.

## Archived fixture expiry and preserved rejection

At real UTC time October 2, 2026, no currently authorized complete identity set
was found in the inspected existing locations. The original archived failure
root is:

`round2/validation/browser-generation-recheck/console-browser-285454233`

Its Coordinator, Receiver evidence, Agent and Receiver envelope identities
expired September 30, 2026, at approximately 09:48:54–09:48:55 UTC. The complete
round-three native browser identity set expired at 13:01:35 UTC the same day.
The five complete round-three legacy regression identity sets expired between
12:41:45 and 12:42:01 UTC. Original `.private-live` contains 473 older provenance
fixtures with checkpoint, manifest and received-ledger JSON; it contains no
complete v3/control identity set matching these fixture roles.

The baseline attempt at `2026-10-02T01:41:54Z` actually executed fresh secure
prepare and failed with `transfer-batch: Agent key has expired`. Its evidence is
`round4/validation/128-baseline/round4-128-browser-263946528`, with the invocation
and nonzero Go test log alongside that directory. `result.json` records
`passed: false`, `blocked_before_transfer: true`, 128 expected chunks and the
unchanged 65-second final deadline. No NATS, Agent, Sender, Receiver or browser
process was started. This 0.8875734-second rejection is not a transfer runtime.

The copied original payload hashes are:

| File | SHA-256 |
|---|---|
| `background.bin` | `dd499f7aeb20240032c8dec2fc83c6f210df27e469121a21e25eeeb92b76b37f` |
| `foreground.bin` | `f49ff9938bb74e90a0ef332863d2d5e46edf7794f86e1e7cd51de9cb0691c51f` |

Secure prepare validates identities at the real current time. A run with these
archives therefore ends before transport with a nonzero test exit and
`result.json` containing `passed: false` and `blocked_before_transfer: true`.
`identity-validity.json` records the role, identity ID, key ID, actual validity
timestamps, check timestamp and authorization rejection. `prepare.log`
preserves the executable's security rejection. This is blocked live validation,
not a completed 128-chunk run. The expiry belongs to one-hour integration-test
fixtures; it does not indicate an account problem. Expired identity metadata
must not be rewritten, and a historical replay cannot establish current live
throughput.

## Explicitly authorized isolated test identities

`TestRoundFourCreateIsolatedIdentityFixture` requires both
`TRANSFER_ROUND4_CREATE_ISOLATED_FIXTURE=1` and
`TRANSFER_LIFECYCLE_SMOKE=1`. It restricts its output to this checkout's sibling
`round4/validation` directory and rejects symlink/junction output components.
It calls the existing `fixture.roundTwoKeys` helper once, with its existing
one-hour lifetime and fixed role/key IDs. It then reuses the original transfer,
heartbeat and Sender-wrap values in the owned temporary fixture. The original
console credential stays read-only and is selected explicitly; its protected
Windows ACL is retained. No broker users, certificates, OS security settings,
account credentials or persistent service configuration are changed.

One actual creation passed on October 2, 2026. Its shared identity root is:

`round4/validation/isolated-identities/round4-isolated-identity-167275197`

All four temporary roles were authorized at creation. Their expiry timestamps
range from `2026-10-02T02:52:14.9389155Z` to
`2026-10-02T02:52:14.9902195Z`. `isolated-fixture.json` labels the temporary scope,
shared identity selection and original read-only console path;
`identity-validity.json` records exact role metadata. The creation log is
`round4/validation/isolated-identity-creation-attempt2.log`.

The first creator invocation failed before generating any identity because
Windows sandbox ancestor traversal denied `filepath.EvalSymlinks`; its failure
log is retained at `round4/validation/isolated-identity-creation.log`. The working
check inspects directory components within the known writable validation root.
No permission or security setting was changed to recover.

Baseline and fixed runs must select this same temporary identity root and the
same original control credential. Leave the creation gate unset for acceptance
runs. Their identities differ from the expired original fixture, while identity
roles, signature/envelope requirements, workload, rate, concurrency and deadline
remain identical. Actual acceptance outcomes belong to the subsequent separate
run evidence; successful identity creation is not a throughput pass.

## Actual baseline and fixed acceptance pair

Both sequential runs passed with the shared temporary identity set, original
payload, 128 unique independently verified chunks, unchanged security policy,
256-KiB/s Sender rate, 4-KiB burst, one in flight, and the original 65-second
final browser completion deadline. Each run verified its complete Coordinator
event hash chain and audit MAC, independent final Receiver attestation and exact
destination bytes.

| Evidence directory under `round4/validation` | Full fixture elapsed | Final browser completion wait | Verified chunks |
|---|---:|---:|---:|
| `128-baseline-valid/round4-128-browser-265933084` | 59.006196 s | 39.770 s | 128/128 |
| `128-modified-valid-attempt2/round4-128-browser-680005762` | 41.8713095 s | 32.294 s | 128/128 |

The fixed fixture elapsed time was about 29% lower in this single local pair.
Both final browser waits met 65 seconds. The historical original deadline
failure was not reproduced by this current baseline run. These observations do
not establish a repeat-run statistical guarantee, a bandwidth-only completion
prediction or VM performance. The initial expired-archive rejection is retained
separately. A fixed-attempt compile failure caused by an unused import in the
new small Replay test was also retained; it launched no transfer children and
is not a performance sample.

## Running an explicitly selected binary set

Use an existing valid credential archive if one becomes available. Both runs
must use the same selected archive. The archive contains a `private` directory
and the four named public keyrings used by the original round-two fixture. If
the archive's existing console token has a different filename, set
`TRANSFER_ROUND4_CONTROL_TOKEN_FILE` to that existing file explicitly.

```powershell
$env:TRANSFER_LIFECYCLE_SMOKE = '1'
$env:TRANSFER_SMOKE_BIN = '<baseline-or-fixed-bin-directory>'
$env:TRANSFER_SMOKE_OUTPUT = '<new-round4-validation-directory>'
$env:TRANSFER_SMOKE_NATS = 'C:\Users\you\go\bin\nats-server.exe'
$env:TRANSFER_ROUND4_SOURCE_LABEL = 'baseline' # then fixed, sequentially
$env:TRANSFER_ROUND4_IDENTITY_ARCHIVE = '<shared-existing-or-authorized-temporary-identity-root>'
$env:TRANSFER_ROUND4_CONTROL_TOKEN_FILE = '<original-archive-root>\private\console-control.key'
$env:TRANSFER_ROUND4_PAYLOAD_ARCHIVE = '<original-128-chunk-archive-root>'
$env:TRANSFER_ROUND4_128_BROWSER_SCRIPT = '<implementation-root>\scripts\test-round4-128-browser.cjs'
$env:TRANSFER_PLAYWRIGHT_PACKAGE = '<existing-Playwright-package>'
go test ./internal/lifecycleintegration -run '^TestRoundFour128BrowserControls$' -count=1 -v
```

Use the established offline Go module cache, `GOPROXY=off`,
`GOFLAGS=-mod=readonly`, and a round-four temporary directory. Go retains all
owned child handles and stops those children during cleanup. NATS and all HTTP
listeners bind loopback. Node uses `--preserve-symlinks` and
`--preserve-symlinks-main`; the fixture uses installed Chromium without a
download or desktop automation.

Each attempt receives a new evidence directory. Preserve every failed attempt.
Smoke-disabled `go test` checks compilation and skips the opt-in test; it is
not acceptance evidence. Do not turn the expired-identity rejection into a
skip/pass, reduce the payload, extend the final deadline, or reuse the expired
archived plan.

## Evidence and timing

All attempts retain process logs, `payload-sha256.json`, identity metadata and
`result.json`. An actual transport attempt additionally retains the signed plan,
control state, progress/checkpoints, Coordinator events and independent wire
observations. Successful browser evidence includes screenshots, public
snapshots, all status samples, control responses and `browser-stage-timings.json`.
Private console CSRF values and credential contents are omitted from exported
browser evidence.

After owned processes close, the fixture independently validates the entire
Coordinator JSONL hash chain and transfer-secret-rooted audit MAC using
`metrics.AnalyzeJSONLWithAuditKey`. Only a valid authenticated stream produces
`authenticated-stage-timings.json`. It preserves event-type counts, actual
timestamp span, assignment/result counts, the unique-chunk denominator, and
accepted Agent duration statistics. If present, `storage_timing_us` values are
aggregated with a sample count per stage. Those values measure whole function
elapsed time including CPU, lock waits and durable I/O; accumulated publication
windows cannot be described as individual chunk disk latency.

The fixed implementation can emit storage timing stages while the unchanged
baseline lacks those fields. Absence means unmeasured, not zero latency. Compare
common browser stages, authenticated event timestamps and observed result
durations across both runs. A single run supports a local acceptance observation,
not a statistical performance claim or VM deployment conclusion.

## Separate real Replay rejection and recovery fixture

`TestRoundFourLiveReplayRejectionRecovery` is a separate opt-in four-chunk
acceptance check, enabled by `TRANSFER_ROUND4_LIVE_REPLAY=1` together with the
lifecycle gate. It does not replace the 128-chunk timing run. It transfers the
first 64 KiB of the original foreground payload in four 16-KiB encrypted v3
chunks using the same selected temporary identities and existing test secrets.

The first actual Agent process uses the existing metadata-tamper CLI fault and
a deterministic on/off profile that also tampers the first upload's payload.
The first Coordinator run has one attempt per chunk. Its four real Receiver
rejections are independently signed and retain `invalid_agent_identity`; the
invalid expected-content binding leaves their source unknown. After the failed
run exits, the fixture stops the owned faulty Agent, starts the same identity
honestly, and invokes normal `--resume` with a fresh bounded retry budget.
It does not clear avoidance lists, change the policy or invent audit events.

The actual run passed in 1.09 seconds and is retained at
`round4/validation/live-replay/round4-live-replay-3341117718`. Its evidence records
four authenticated rejections out of four initial attempts, four retry
publications, one resume observation and four verified transitions. Actual
Agent results, content-claim signatures, independent Receiver signatures and
receipt MACs were checked. An authenticated Coordinator checkpoint confirmed
zero Agent security failures, security trust 1 and no security evidence for the
unknown-source rejections. Final Receiver attestation, exact 64-KiB destination
bytes, complete event chain and audit MAC all passed independently.

`actual-results.json` and `actual-assignments.json` contain observed protocol
evidence; `browser-fixture.json` selects the resulting real saved state and
existing credential paths for the separate native Replay browser acceptance.
Identity creation, fault/recovery execution and browser acceptance are distinct
evidence stages.
