# Local lifecycle validation — 2026-09-30

Environment: Windows amd64, Go 1.26.4, NATS Server 2.14.2. All subprocess
transfers use random loopback ports and newly created evidence directories under
the task workspace. Broker, Sender, Receiver, Coordinator, and Agent processes
are independently launched and stopped by the test fixture. Private runtime
credentials are kept in each run's `private` directory and excluded from public
evidence summaries.

Evidence base directory:
`C:\Users\you\Documents\Codex\2026-09-30\task-2`.
Every `validation/...` path in this report is relative to that directory, not to
the source repository. Built programs are in `validation/final-bin`; public
logs and summaries are in `validation`; subprocess runtime data and private
credentials are in their separate smoke-run directories. Code and documentation
are the source deliverables. Logs, runtime keys, and historical generated data
are excluded from the source changes.

## Checks

| Check | Status | Evidence / coverage |
| --- | --- | --- |
| Original baseline `go test ./...` | Passed | `validation/baseline-go-test.log` |
| New subprocess test package without opt-in | Passed, subprocesses skipped | `validation/lifecycle-default-skip.log` |
| Three-file batch, mixed priorities, authenticated heartbeats | Passed | 24 observed assignments; urgent dispatched first; background first progressed after 4 urgent assignments; every output matched and completion receipt verified |
| Partial batch with Sender/Receiver/runner restart | Passed | 14 missing-work assignments; no verified chunk or completed-file reassignment; repeated completed resume published zero tasks |
| Shared Sender payload rate over two HTTP requests | Passed | 128 KiB at 256 KiB/s with a 4 KiB burst took 497 ms; both payloads matched |
| Encrypted Sender/Receiver/Coordinator restart | Passed | Two chunks verified before fixture corruption; one valid chunk retained without reassignment; corrupted chunk retransmitted once with a newer attempt; 8 resumed assignments; identity and final hash preserved; changed source rejected |
| Final unit/integration suite | Passed | `validation/final-round2-go-test.log` |
| Final full race suite | Passed | `validation/final-round2-go-race.log`; no race report |
| Final vet | Passed | `validation/final-round2-go-vet.log` |
| Windows command build | Passed | All 15 commands; `validation/final-round2-windows-build.log` |
| Linux amd64 cross-build | Passed | All 15 commands; `validation/final-round2-linux-build.log` |
| Go formatting / PowerShell parse / configuration JSON | Passed | 175 Go files and 47 scripts; `validation/final-round2-format-powershell.log` |
| VM / physically full disk / formal statistical matrix | Not run | Deferred deployment checklist in the lifecycle guide |

The final four-case process run used `validation/final-bin` and passed in
23.916 seconds. Its unified log is
`validation/final-process-smoke/smoke-20260930T0635339359549Z.log`.
Public per-case summaries are:

- `validation/final-process-smoke/dual-restart-1236329498/result.json` (6.61 s)
- `validation/final-process-smoke/batch-qos-4010546394/result.json` (8.35 s)
- `validation/final-process-smoke/batch-resume-1104970745/result.json` (6.64 s)
- `validation/final-process-smoke/sender-rate-2993386206/result.json` (0.61 s)

## Recovery defects found by real processes

The restart checks exposed two defects that component-only tests had not caught.
First, v3 manifests omit the replicated storage-profile field, and Sender
recovery compared that empty representation directly with the CLI default.
Recovery now treats the empty stored profile as replicated without modifying
the signed manifest. Second, Coordinator recovery returned interrupted chunks
to pending while retaining their Agent activity counters, so a capacity-one
Agent remained blocked despite fresh authenticated ready heartbeats. Recovery
now discards those live lease counters while preserving security and trust
history. Receiver recovery also treats its current authenticated bitmap as
authoritative over old checkpoint completions. The single-file fixture changes
one staged byte after both endpoints stop, then verifies retransmission of the
now-invalid range with a newer attempt ID and preservation of other valid
chunks. Failed/exhausted resume work receives a bounded new retry budget while
attempt IDs remain monotonic. Final process checks passed for these behaviors,
manifest/session identity, authenticated Receiver progress, final content, and
no reassignment of chunks that remain verified after restart. Failed debug runs
remain in separate evidence directories.

The first full unit and race runs failed only on prior Receiver-write-failure
classification assertions. The new behavior reports `receiver_storage_failure`
without penalizing the Agent; those expectations were updated and strengthened.
No data-race report was produced. Final suite results are listed above after
rerunning against the completed fix.

## Scope and remaining deployment checks

This is local implementation evidence. Disk-error unit tests inject allocation,
write, sync, and publication failures; no deployment volume was physically filled.
Batch partial-resume disk preflight uses conservative full-file estimates. A
publication rename followed by directory-sync failure can require additional
copy-on-resume space after an immediate restart.

The initial batch format transfers regular files using v2 replicated manifests.
Empty directories and the single-file v3/v4 encryption/envelope/provenance modes
are outside that batch format. Source, destination, and state roots must be
trusted local directories without concurrent hostile path replacement. Review
the VM checklist before claiming cross-machine network or storage behavior.

The Windows host did not permit creating a symbolic link for one Receiver unit
fixture, so that construction-dependent case was skipped. Batch junction/reparse
checks passed. VM, real-volume exhaustion, and formal campaign runs were not
requested or executed.
