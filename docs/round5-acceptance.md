# Round 5 local acceptance report

`scripts/run-round5-acceptance.ps1` runs the complete normal and race Go suites,
vet, all command builds, PowerShell syntax checks, repeated same-scale real
Chromium/browser transfers and isolated real fault drills. It writes
`acceptance-report.json` for CP2 analysis and `acceptance-report.md` for review.
This is local acceptance; VM execution remains deferred.

Run with PowerShell 7 from the source checkout. The output must be a new
directory under the checkout's sibling `validation` directory or the OS
temporary directory because the isolated fixture enforces that boundary. The
default creates a unique sibling-validation directory. Existing output paths,
including empty directories, are rejected. Archives are never cleared or reused.

```powershell
.\scripts\run-round5-acceptance.ps1 `
  -OfflineCacheRoot 'C:\Users\you\Desktop\Capstone_Implementation\Go_Nats' `
  -GoCache 'C:\Users\you\Documents\Codex\2026-10-02\task\gocache' `
  -PayloadArchive 'C:\Users\you\Documents\Codex\2026-09-30\task-2\round2\validation\browser-generation-recheck\console-browser-285454233' `
  -PlaywrightPackage 'C:\Users\you\venv\Lib\site-packages\playwright\driver\package' `
  -BrowserCache 'C:\Users\you\AppData\Local\ms-playwright' `
  -NatsServer 'C:\Users\you\go\bin\nats-server.exe' `
  -PerformanceRepeat 3 `
  -IncludeLinuxBuild `
  -AdditionalEvidenceRoots @('C:\Users\you\Documents\Codex\2026-09-30\task-2\round4\validation')
```

`OfflineCacheRoot` selects its existing `.gomodcache` and `.gopath`. The runner
sets `GOPROXY=off`, `GOTOOLCHAIN=local` and `GOFLAGS=-mod=readonly`; it does not
install dependencies or browsers. It restores process environment changes on
completion and clears every inherited `TRANSFER_*` integration gate before the
whole suite. The effective Go environment, executable versions, actual command
arguments and selected browser/workload settings are recorded in
`effective-configuration.json`. If Git metadata is unavailable, its commit and
dirty state remain unknown; source content hashes identify the checkout.
The runner also launches the selected Chromium once to measure its actual
version, hashes its executable and records the installed Playwright version.
The compiled `transfer-batch serve-receiver --help` supplies actual Receiver
resource defaults; absent or unrecognized values remain unknown and fail that
configuration check rather than becoming assumed source constants.

Temporary isolated test identities are created by the existing integration
identity helper through the round5 fixture gate. Their one-hour validity and
private scope are retained. `PayloadArchive` supplies the original two 2-MiB
files and existing nonidentity test values through read-only loaders. To reuse
an explicitly selected valid fixture, pass `-BrowserFixtureRoot`; to select an
existing protected console credential, pass `-ControlTokenFile`. Expired keys
are rejected normally and count as failed attempts. No account credentials,
broker users, certificates, system clock, security configuration or deployed
service settings are changed.

The browser reuses `TestRoundFour128BrowserControls` and its existing JavaScript
driver. Every repeat keeps the original 128 unique 32-KiB chunks, one chunk in
flight, 262,144-byte/s Sender rate, 4,096-byte burst, encrypted v3 security and
65-second final completion wait. The Go fixture verifies Agent/Receiver
signatures, provenance, the audit chain/MAC, final Receiver attestation and exact
destination bytes. The runner independently checks result fields and compares
destination SHA-256 hashes with the selected original payload. Browser controls
include pause/drain, owner crash/restart, per-file control, cancel/resume,
duplicate ownership/token rejection and Receiver-offline truth checking.

`-BaselineBinaryDirectory` optionally adds baseline repeats using the same
identity, payload, fixture and workload. Baseline/current runs alternate by
repeat. Both selected baseline binaries and freshly built current binaries are
hashed before and after acceptance. Baseline source provenance remains unknown
unless supplied evidence establishes it; a binary directory alone does not
establish a source commit. With no baseline, the report provides current repeat
statistics and makes no comparative speed claim.

Each planned check is written to `attempts.json` before execution. A failure does
not erase later plans, earlier logs or failed fixture directories. Normal/race
JSON logs preserve package outcomes, all case/subtest counts and explicit skipped
tests with their reasons. Opt-in integrations skipped in a whole suite are not
claimed as executed by that suite. Browser repeats retain failed, skipped and
not-executed attempts in the denominator. Statistics include measured failed-run
wall time only in a labeled all-observed group and completed-run time in a
separate passed subset. Missing timing stays null. Median, lower-order quartile
IQR, mean, sample SD and approximate normal mean intervals follow the existing
statistical conventions; small samples do not establish general superiority.

The fault runner executes actual delay, dropped-chunk, tamper and process-restart
scenarios in separate loopback processes and retains all scenario records in
its summary. The acceptance report embeds that evidence. Receiver quota checks
in the Go suite use bounded budgets or injected capacity; physical disk
exhaustion is not claimed. Authenticated replay demonstrates the available
prefix and recorded events; it cannot prove missing-tail completeness without
an independent trusted tail commitment.
Four separately planned real browser checks replay the fresh delay, drop,
tamper and restart saved chains. They validate archive preservation and the
diagnosis API/DOM assertions, including source references and the stated limits
of timing observations. If a failed case lacks replay metadata, its replay is
explicitly skipped; no historical successful chain substitutes for that case.
The human report shows per-scenario recovery-duration definitions, retry
publications/bytes, honest Agent counters and the tamper drill's expected first
phase process failure alongside the final recovery outcome.

`-ExperimentResultsJson @('<results-1.json>','<results-2.json>')` invokes the
existing `validate-experiment-schema.ps1` against fresh redacted evidence copies
of every explicitly selected input and confirms that original input hashes stay
unchanged. It never selects the newest successful result. Without inputs, the
report labels standalone experiment-result-v2 schema validation as unexecuted.

`-AdditionalEvidenceRoots` inventories all supplied historical artifacts and
preserves known invocation/result/summary outcomes, malformed records and failure
logs without machine outcomes. Record-family denominators are displayed
separately because several artifacts can describe the same attempt. They are
never added together as a unique experiment count or to current-source passes.
Historical failures remain visible and are not converted into current failures
or performance measurements. Missing/unknown records remain explicit.

Source, binary and original-payload before/after inventories detect mutation.
A source change during any check invalidates frozen-source acceptance. Output
collisions and reparse path components are rejected. Public reports/logs redact
known credential values, credential-bearing URLs and authorization text. Private
test keys, payloads and raw capability-bearing records remain private artifacts;
do not publish the entire evidence directory. Use the report and public artifact
inventory when selecting CP2 deliverables.

Exit codes: `0` means every required planned check passed with stable source and
binaries; `1` means a failure or invalid source/binary/payload freeze; `2` means
required execution was incomplete. `-SkipBrowser` and `-SkipFaultDrills` preserve
explicit skipped records and produce incomplete acceptance. Missing Go/compiler,
browser, NATS or fixture prerequisites are reported as missing execution rather
than an implied pass. Reusing an existing fixture is an informational creation
skip and does not make otherwise complete acceptance incomplete.

Targeted reporter verification:

```powershell
.\scripts\test-round5-report.ps1
```

This checks all-attempt denominators, missing timings, redaction, actual Go skip
reasons, archived failures, mutation detection, a real unavailable-prerequisite
runner invocation and collision rejection. It is reporter verification, not a
substitute for the live acceptance run.
