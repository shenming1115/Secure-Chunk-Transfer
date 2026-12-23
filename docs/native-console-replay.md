# Authenticated experiment replay

The evidence-based diagnosis and read-only `transferctl diagnose` command are
documented in [stall diagnosis](round5-stall-diagnostics.md). They retain an
explicit unknown root cause and reference captured audit sequences and hashes.

The existing `transferctl console` now has a read-only experiment replay section.
Add `--replay-root <saved-batch-state-or-parent-directory>` to its existing trusted
CLI configuration. A state has `batch.json`, `events.jsonl`, and the original
`files/<task-id>/manifest.json` files. A parent may contain up to 32 such direct
children. Discovery is fixed at console startup; restart to discover new states.
The browser supplies only opaque experiment IDs, a sequence cursor and optional
known task/type filters. It cannot supply paths, secrets or executable commands.

Run the console from this updated source checkout. Existing `dist` executables
from earlier rounds do not contain the replay feature. The following PowerShell
example uses an existing trusted batch state and its existing authentication
files; replace the paths with those belonging to that experiment:

```powershell
$state = 'C:\trusted-evidence\run-001\state'
$secretFile = 'C:\trusted-evidence\run-001\private\transfer.key'
$controlTokenFile = 'C:\trusted-evidence\run-001\private\console-control.key'
$coordinatorKeyring = 'C:\trusted-evidence\run-001\coordinator-public.json'
$agentKeyring = 'C:\trusted-evidence\run-001\agent-public.json'
$receiverKeyring = 'C:\trusted-evidence\run-001\receiver-evidence-public.json'

go run ./cmd/transferctl console `
  --state "$state" --replay-root "$state" `
  --secret-file "$secretFile" --control-token-file "$controlTokenFile" `
  --coordinator-keyring "$coordinatorKeyring" `
  --agent-public-keyring "$agentKeyring" `
  --receiver-evidence-public-keyring "$receiverKeyring" `
  --receiver= --listen 127.0.0.1:8787
```

Open `http://127.0.0.1:8787`, log in with the existing console control token, then
select **实验回放**. The empty Receiver URL selects local evidence without live
Receiver polling. No private signing key is needed for historical replay.
To browse several saved states, point `--replay-root` at their trusted parent
directory. Keep the secret/token files private and outside exported browser
results. This command does not launch the saved experiment.

Every displayed observation is projected from the actual Coordinator audit log.
The full log is verified before filtering: its chain starts at the empty
predecessor, every hash and audit MAC must match, and `batch_started` must bind
the authenticated plan digest and batch identity. Task-scoped observations must
bind the known task, session and file. Manifests are authenticated against the
plan. Unknown top-level event fields, case aliases, duplicate JSON keys at any
depth, partial records, interior omissions and duplicated records fail closed.
There is no unauthenticated fallback, checkpoint-derived historical timeline or
synthetic allocation/rejection/recovery event.

Secure plans use the console's configured Coordinator, Agent and Receiver public
keyrings. Historical Coordinator and Receiver key validity is checked at the
signed plan creation time; current revocation tombstones still reject replay.
An expired validity interval does not itself erase a historically valid plan.
Explicit terminal `expired` key status remains rejected by the existing trust
provider. Plan and event timestamps must be nonzero and cannot exceed the current
clock by more than 30 seconds. Backward and repeated recorded timestamps remain
visible; audit sequence, rather than wall-clock order, determines the timeline.
Replay never grants authority to start another transfer with expired identities.

The page supports task/event filters, bounded next/back pages, event selection,
a seek slider and play/pause within a page. Each selected event shows cumulative
recorded allocation/retry/verified-transition/rejection/resume facts up to that
sequence. Captured scheduling decisions reuse the existing public decision DTO:
selected/excluded candidates, criterion, ranks, trust and unknown measurements.
Predictions remain separate from measurements. A file digest binds subsequent
pages and filter changes; changing the archive stops the view until explicitly
reloaded.

Important evidence limits are displayed on the page:

- A valid chain authenticates a prefix. Without an independently trusted tail
  commitment it cannot detect removal of complete trailing records. Absence of
  `batch_completed` is `verified_prefix_terminal_unknown`. Its presence is only
  `terminal_event_observed`, not independent proof of whole-file completion.
- Historical `batch_result` logs may omit the true receiver rejection reason.
  A post-result `completed` state without `verified_transition=true` does not
  create a verified completion. A pending result with the legacy generic receipt
  reason remains unsuccessful with an unknown cause.
  When that transition field is absent entirely, verification is unknown and
  neither the success nor the unsuccessful-transition counter is incremented.
- New authenticated rejection verdicts expose only bounded reason codes.
  Reporting identity does not establish the rejected upload's source. The Agent
  is omitted unless the captured provenance binds authenticated content, result
  and assignment to that same identity. These remain Coordinator-authenticated
  observations; replay does not independently reverify an absent raw receipt.
- Resume observations without explicit chunk identities cannot establish which
  chunks were restored or how many bytes were avoided. Initial reconciliation
  is not counted as resume. Old logs with no captured decision stay unknown.

The first version reads at most 128 file manifests totalling 32 MiB, a 1 MiB plan,
32 MiB / 20,000 audit records, 8 MiB per record, and 100 events per page. Candidate
projection retains the existing 256-candidate bound. Symlinks, Windows reparse
points and non-regular files are rejected through the batch safe-path checks.
Protect the trusted artifact directories from same-privilege concurrent writers;
the path checks do not claim to pin OS directory handles against such a writer.

## Existing-evidence browser validation

`scripts/test-console-replay-browser.ps1` requires an explicit existing state,
existing secret and console token, the three public keyrings, an output directory
and installed Playwright/browser paths. It invokes only
`TestConsoleReplayHistoricalBrowser`. Its Go fixture hosts the actual console
handler and embedded UI with no live runner, broker or newly created identities.
It copies the original plan, manifests and audit into a new private directory;
the copied audit is deliberately shortened to check HTTP 409 and UI stop/reload.
The original experiment is preserved. No events are invented or re-signed.

The real Chromium checks cover login/Host/Origin/CSRF, opaque IDs and rejected
path queries, actual historical allocations and captured-or-unknown decisions,
task/type filtering, seek/play/pause/end, next/back when the real archive has more
than one page, private DTO/DOM redaction, and authenticated-prefix labeling after
shortening the disposable copy. Public results and screenshots are saved in each
new run's `browser` directory. The sibling `private` directory must stay private.
Unit tests separately cover malformed/ambiguous JSON, whole-chain verification
after filtering, cross-identity substitution, duplicates, historical validity,
current revocation, prefix limits, cancellation and concurrent closure.

### Round-four evidence actually browsed

All four final Chromium runs passed. Paths below are relative to
`C:\Users\you\Documents\Codex\2026-09-30\task-2`; each output contains
`result.json`, `browser/replay-browser-result.json` and screenshots.

| Actual source state | Audit records | Final browser output | Observed scope |
| --- | ---: | --- | --- |
| `round3/validation/native-browser-fixed/round3-native-console-1676845700/state-second` | 47 | `round4/validation/replay-short-final/replay-browser-492124458` | Recorded selection and scheduling reasons |
| `round2/validation/candidate-3-browser-crash/console-browser-2731488698/state` | 259 | `round4/validation/replay-128-final/replay-browser-631621698` | Another archived 128-chunk run; pagination and explicit unknown historical verification |
| `round2/validation/browser-generation-recheck/console-browser-285454233/state` | 184 | `round4/validation/replay-original-timeout/replay-browser-2227383324` | Original timeout snapshot; authenticated prefix with terminal state unknown |
| `round4/validation/live-replay/round4-live-replay-3341117718/state` | 25 | `round4/validation/replay-real-failure-chain-final/replay-browser-3977178884` | Actual rejection, retry and recovery observations |

The original 184-record timeout audit remains unchanged, SHA-256
`0b9f36f242e7cb7da4a47741b563fd0a1b0148c581855e6b85d05709819c24e9`.
The 259-record archive is a different batch, created at
`2026-09-30T08:42:12.2325745Z`, SHA-256
`754b307bd572ba9c30cdfdb460322255dab74a67858050828dd54059b0b80216`.
It is not a later append to the timeout snapshot. Earlier conversational
identification of those two archives was corrected; no source evidence was
overwritten.

The small live recovery fixture used actual Coordinator, Agent and Receiver
processes with encrypted 4 x 16 KiB chunks. A real faulty Agent produced four
authenticated Receiver rejections, then the same Agent identity was restarted
honestly and one Coordinator `--resume` completed the four chunks. The live test
independently verified the captured raw signatures/MACs, final Receiver
attestation and exact output hash. The separate browser run checked four
`invalid_agent_identity` rejections, four retry publications, four verified
transitions and the terminal event. Upload provenance was
`unknown_rejection_source`; replay omitted Agent attribution, and the live test
confirmed no Agent security penalty. Its two resume observations are the
startup and reconciliation records for that one actual resume, not two restarts.
The live audit SHA-256 is
`fb584daa1526130ac9dbf4a70b22637ae270d31f5b9faf3ea313869e332e682c`.

To require that real failure chain during browser validation, set
`$env:TRANSFER_REPLAY_REQUIRE_FAILURE_CHAIN = '1'` before invoking the validation
script with its saved state and existing key files. This strengthens assertions;
it does not generate events. The first failure-chain browser attempt in
`round4/validation/replay-real-failure-chain/replay-browser-2725688206` is retained:
its test incorrectly excluded legitimate task-scoped reconciliation from a task
filter. The corrected assertion compares the actual API sequence list to the
rendered list, and the final run above passed. Browser fixtures and processes
were closed after each run; the live fixture reported no remaining children.

This validation establishes browsing of actual archived evidence. It does not
establish VM deployment, an independent runtime rejection for an archive without
that evidence, statistical superiority, or resolution of the 128-block timing
observation.
