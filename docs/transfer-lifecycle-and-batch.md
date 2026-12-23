# Durable transfer lifecycle and batch operation

This extension adds persistent Sender recovery, staged Receiver publication,
folder batches, and task-level quality of service (QoS). Existing single-file
commands, manifest authentication, and Receiver receipt verification remain the
transfer verification boundary. Local smoke evidence and the checks below apply
to the implementation in this change; historical CP1/CP2 reports are unchanged.

## Single-file restart

Receiver-bound encrypted Sender mode can persist its session with
`-resume-state <state.json>` and `-resume-wrap-key-file <key-file>`. The wrapping
key is a 32-byte value encoded with unpadded base64. Keep that file separate from
logs and distributable evidence. Recovery uses the saved manifest, Session ID,
envelope, and encrypted session key. Source-content verification, current
Receiver key lifecycle checks, and envelope expiry are applied before serving.

Restart the Sender with the same source, resume-state path, wrapping key, and
Receiver public keyring. Restart the Receiver with the same manifest, output,
ledger, and private keyring. Restart the Coordinator with the same manifest and
authenticated checkpoint plus `-resume`. The Coordinator authenticates Receiver
status and reconciles its verified chunks before publishing remaining work.
State for a different manifest/session, changed source content, invalid wrapping
key, or revoked/expired Receiver keys cannot silently become a new session.

With the private wrapping-key file and Receiver keyrings already provisioned,
start the endpoints in separate terminals:

```powershell
sender -file ./source.bin -listen 127.0.0.1:19000 -secret-file ./private/transfer.key -receiver-public-keyring ./receiver-public.json -receiver-id receiver-a -receiver-key-id receiver-key-a -manifest-out ./manifest.json -resume-state ./private/sender-state.json -resume-wrap-key-file ./private/resume-wrap.key
receiver -out ./received.bin -listen 127.0.0.1:19001 -manifest ./manifest.json -secret-file ./private/transfer.key -receiver-id receiver-a -receiver-private-keyring ./private/receiver-keys.json -require-key-envelope
coordinator -manifest ./manifest.json -sender http://127.0.0.1:19000 -receiver http://127.0.0.1:19001 -nats nats://127.0.0.1:14222 -secret-file ./private/transfer.key -checkpoint ./coordinator-state.json
```

Run a matching Agent and broker as usual. After interruption, repeat the two
endpoint commands, then repeat the Coordinator command with `-resume`. Preserve
the manifest, Sender resume-state, Receiver ledger/staging data, and Coordinator
checkpoint for that transfer.

Existing `-manifest` / development `-data-key-file` delivery remains available.
Persisted envelope recovery is opt-in; an envelope Sender without resume-state
does not acquire persistent key recovery automatically.

## Receiver publication

The Receiver writes a sibling `<out>.partial` staging file, or a same-directory
path explicitly selected with `-staging-file`. The requested final
path becomes visible only after all required data is reconstructed and its final
content hash is verified, followed by an atomic filesystem replacement. A prior
final file is preserved while a replacement is incomplete. The ledger records
verified chunks and publication state for restart recovery.

On restart, persisted chunk claims are checked against the signed manifest and
data on disk. Missing or
corrupt chunk ranges become pending and their replay entries are released for
retransmission. Manifest identity, ledger structure/content validation, and
expiry remain mandatory. The Coordinator treats the Receiver's authenticated
current bitmap as authoritative: old checkpoint completions absent from it
become pending again. Resume adds a retry budget while keeping attempt IDs
monotonic, so stale pre-restart results cannot reuse the new attempt identity.
Previously failed or exhausted chunks receive that new bounded per-run budget.
The existing additive reconciliation API remains available for compatibility;
the Coordinator resume path uses the authoritative snapshot operation.
Free-space checks happen before accepting storage work; allocation, write,
sync, and publication errors do not produce successful completion receipts.
Free-space checks are advisory because other processes can consume space after
the check.

The staged ledger format is v3. Before migrating a valid v1/v2 ledger, recovery
preserves a read-only `.pre-staging-v1.json` or `.pre-staging-v2.json` backup,
matching its original version (with a unique suffix if that
backup name already exists). Older Receiver binaries require that legacy backup
to roll back; they do not understand a v3 staged ledger. An existing staging file
without a matching manifest-bound ledger is rejected. The ledger itself is not
MAC-signed; persisted chunks are reverified against the signed manifest and
disk data. A completed file with a
valid ledger is rehashed and reopened without copying the full file or reserving
space for another complete copy.

If publication succeeds but syncing its parent directory fails, the Receiver
does not issue a successful final receipt. A retry in the same process retries
that storage barrier safely. An immediate restart while the ledger still marks
publication incomplete can enter copy-on-resume and require another full-file
space estimate. Disk-failure tests inject filesystem errors; they are not
evidence from physically filling a deployment volume.

When all required chunks are verified but publication remains pending, Receiver
status checks can retry the final commit after rechecking the complete content.
Successful status still requires durable publication and ledger persistence;
failed retries report an unverified final file. Coordinator resume can therefore
finish pending publication without retransmitting already verified chunks or
penalizing an Agent for Receiver storage failure.
A monitor only requests status; the Receiver can write, rename, and sync its
already received staging data while handling that request's pending commit.

## Folder batches

`transfer-batch` provides `prepare`, `serve-sender`, `serve-receiver`, `run`,
`status`, and `verify`. Every command loads a nonempty authentication secret
through `--secret-file` or `TRANSFER_SECRET`. Preparation
creates an authenticated batch plan and one signed manifest per file in a new
state directory. Each task retains independent checkpoint, ledger, session,
attempt, and destination identity.

Example using local test ports and directories:

```powershell
transfer-batch prepare --source-root ./source --state ./batch-state --secret-file ./private/transfer.key --chunk-size 65536 .
transfer-batch serve-sender --source-root ./source --state ./batch-state --secret-file ./private/transfer.key --listen 127.0.0.1:19000
transfer-batch serve-receiver --dest-root ./destination --state ./batch-state --secret-file ./private/transfer.key --listen 127.0.0.1:19001 --conflict fail
transfer-batch run --state ./batch-state --secret-file ./private/transfer.key --sender http://127.0.0.1:19000 --receiver http://127.0.0.1:19001 --nats nats://127.0.0.1:14222 --max-inflight 2
transfer-batch status --state ./batch-state --secret-file ./private/transfer.key
transfer-batch verify --state ./batch-state --dest-root ./destination --secret-file ./private/transfer.key
```

The source and destination roots are explicit. File selections are relative
paths under the source root. Absolute paths, traversal, backslashes, alternate
data streams, reserved names, control characters, trailing spaces/dots,
case-colliding names, and symbolic links/reparse points are rejected. Batch
Receiver staging uses per-task private `.batch-stage.<task-id>.partial` names
in each destination directory, so a selected `foo` and `foo.partial` pair can
both be transferred. Destination conflicts use an explicit `fail`, `replace`,
or `skip-verified` policy. A batch completion receipt requires every file to be
hash-verified and committed.

Preparation selects regular files recursively; empty directories are not
preserved. Source, destination, and state roots must be trusted local
directories without hostile concurrent path replacement. Path validation is
repeated at access points, but does not provide a sandbox against a local actor
who can replace directory entries during an operation.

Use `prepare --task-config <file.json>` to sign different file budgets into the
plan. Keys are selected canonical relative paths, for example:

```json
{
  "large.bin": {"priority": "background", "weight": 1, "max_inflight": 1, "rate_bytes_per_second": 65536},
  "nested/urgent.txt": {"priority": "urgent", "weight": 2, "max_inflight": 1, "rate_bytes_per_second": 0}
}
```

Unspecified files use `--priority`, `--weight`, `--task-inflight`, and
`--task-rate` preparation defaults. Configuration entries for unselected files
are rejected. `status` authenticates local progress; use `verify` to require an
authenticated all-files receipt and matching destination content.

This initial batch format accepts v2 replicated manifests. v3/v4 encryption,
Receiver envelopes, and provenance modes remain single-file features; batch
loading rejects unsupported manifest modes instead of dropping their controls.
The existing Agent uses per-task file endpoints without a new upload protocol.
HTTP TLS/mTLS and NATS authentication/TLS options remain configurable at the
batch endpoints and runner. Loopback HTTP in the example is a local smoke setup.
For authenticated Agent capacity, pass `run --heartbeat-keyring <file.json>
--require-authenticated-heartbeats` and the matching Agent
`-heartbeat-key-file`. The keyring maps each Agent ID to its private key-file
path. Unsigned, unknown, and replayed capacity reports are rejected in that mode.

## QoS

Task priority, weight, byte rate, and in-flight limits are scheduling controls.
They do not change content verification, Agent eligibility, quarantine, or
receipt authentication. The global in-flight limit bounds all tasks together;
per-task limits bound an individual file. Aging gives continuously waiting
background work opportunities to run. A high priority does not preempt a chunk
already being transferred.

The default urgent burst is four dispatches before a waiting lower priority
task receives an opportunity. Waiting work ages after one second. Normal and
background service use weighted fairness, with a default priority ratio of 2:1.
These bounds concern eligible waiting work: an unavailable or quarantined Agent
is not made eligible by task priority.

Batch `run --adaptive` enables an operational concurrency window bounded by
`--max-inflight`. Successful transfers cautiously increase the window; transport
congestion reduces it.
Receiver write failures and rejected content are excluded from congestion
samples. This feedback does not loosen authenticated Agent eligibility or
verification.

Sender byte pacing uses `-rate-bytes-per-second` and `-rate-burst-bytes` for
single-file commands. Batch sender pacing uses `--rate` and `--burst`.
Rate limits apply to the configured process and have an initial burst; observed
short-window throughput can exceed the nominal rate by that burst. Run settings
and per-task settings must be held constant when comparing scheduling evidence.
Batch `run --rate` sets the expected global Sender rate for lease budgeting;
use the same value on `serve-sender --rate` to enforce the actual payload cap.
Batch disk preflight conservatively reserves a full plaintext-file estimate
plus per-file stream overhead when resuming partial files. It can reject a
resume even if reuse of already allocated ranges would fit. Already verified
files selected with `skip-verified` require no new full-file reservation.

The Coordinator exposes `-max-in-flight` and `-max-in-flight-per-agent`.
`-sender-rate-bytes-per-second` adjusts lease budgets and requires a bounded
global concurrency value; configure the actual byte cap on the Sender too.
The Agent's `-http-timeout` must cover the paced request duration. Its default
is 30 seconds; an explicit `0` disables that client timeout. Slow pacing must
not turn deliberate local queue/rate waiting into malicious-Agent evidence.

## Verification and reproducibility

The ordinary checks remain:

```powershell
go test ./... -count=1
go vet ./...
go build ./cmd/...
```

The opt-in short lifecycle smoke test uses new runtime/evidence directories,
random loopback ports, and already built command binaries. It does not invoke
formal campaign runners or write historical result summaries. Its process
restart case checks preserved manifest/session identity, Receiver recovery,
final hashes, and no reassignment of chunks which remain verified after restart.
The single-file case injects one corrupt byte into its own staging fixture after
stopping both endpoints, then checks that the Receiver drops that claim and the
Coordinator retransmits that range with a newer attempt ID while preserving
the other valid chunks.
Its batch case checks multiple relative files, destination hashes, completion
verification, and unsafe path rejection.

With reviewed Windows binaries already built, run:

```powershell
./scripts/test-lifecycle-smoke.ps1 -BinaryDirectory <bin-directory> -OutputRoot <new-evidence-directory> -NatsServer <existing-nats-server.exe>
```

The test package skips these subprocess checks unless
`TRANSFER_LIFECYCLE_SMOKE=1` is set. The script enables it for that command,
disables module downloads, and restores its environment afterwards. It also
checks a partial batch restart, preserves a completed file, observes only
missing work after restart, and repeats completed `--resume` without new tasks.
An additional socket check fetches two chunks concurrently and verifies the
Sender's shared byte cap and exact payloads.

Test status and evidence for this change are recorded in
[`transfer-lifecycle-validation-20260930.md`](transfer-lifecycle-validation-20260930.md).
VM and formal statistical matrices are not run as part of this change.

## VM checklist (not executed)

1. Build the reviewed source revision for each VM architecture and record binary
   hashes in a new campaign directory.
2. Provision unique private credentials and Receiver keys; configure HTTPS/mTLS
   and NATS per-role subject ACLs for the deployment.
3. Create explicit source, destination, and state roots on the intended local
   filesystems. Confirm free space and atomic replacement behavior there.
4. Run one small transfer and one small batch; verify signed status/receipts and
   destination hashes before scaling up.
5. Stop and restart Sender, Receiver, and Coordinator independently, then
   together. Preserve their state files and confirm remaining-work scheduling.
6. Exercise disk exhaustion, destination conflicts, a changed source, invalid
   resume credentials, and revoked/expired Receiver keys in an isolated test
   volume and campaign directory.
7. Measure priority progress, aggregate/per-task concurrency, configured byte
   pacing, and background progress with multiple tasks. Record both configured
   limits and observed values.
8. Record network impairment parameters and VM identities separately from local
   smoke results. Do not overwrite earlier campaign summaries.
