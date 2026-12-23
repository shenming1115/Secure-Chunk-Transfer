# Secure batches, local console, and incremental synchronization

This second extension adds secure v3/v4 file batches, a local browser console,
and content-verified incremental reuse. The first extension's recovery guide and
2026-09-30 evidence remain historical records; this guide describes the additional
interfaces. Completion still requires verified destination content and durable
Receiver publication.

## Secure batch identities

Legacy batch plan/receipt version 1 remains available for v2 replicated file
transfers. Secure batch plan/receipt version 2 authenticates an ordered file set
with a Coordinator Ed25519 signature and explicitly signed security policy.
The file-manifest version is a separate number: v3 supports replicated encrypted
chunks, and v4 supports encrypted erasure-coded groups. Unsupported versions or
contradictory mode requirements fail explicitly.

Secure batches require trusted Agent signatures and destination-bound
provenance-v2. Encryption uses a separate ephemeral data key and Receiver-bound
X25519 envelope for each file. The Sender persists recovery material encrypted
with its private wrapping key. Preserve each file's manifest/session and recovery
bundle for `run --resume`; changed source bytes are rejected.

The final Receiver attestation uses an independent Ed25519 evidence identity.
It binds the batch ID, signed plan digest, ordered complete file list, committed
hashes/statuses, disposition, and a fresh verification challenge. The requester
does not supply file-completion claims for the Receiver to sign. `verify` checks
trusted Coordinator/Receiver keyrings and rehashes local destination files. A
shared transfer secret cannot replace the independent Receiver signature.

Key roles are separate:

| Key | Owner and purpose |
| --- | --- |
| Transfer secret | Manifest, status, assignment, and local state authentication |
| Coordinator Ed25519 private key | Signed plan and optional scoped capabilities |
| Agent Ed25519 private key | Heartbeat, result, and actual-content provenance |
| Receiver Ed25519 private key | Content receipt and independent batch attestation |
| Receiver X25519 private key | Receiver-bound file data-key envelope |
| Sender wrapping key | Encrypted persistent Sender recovery material |
| Console control token | Browser login and authenticated local control state |

Trust public keyrings are provisioned independently. Do not copy runtime private
keys or capabilities into logs, screenshots, source commits, or public evidence.
The console token does not fall back to the transfer secret.

## Secure CLI setup

With keys already provisioned, secure preparation uses these flags in addition
to the existing source/state/secret arguments:

```powershell
transfer-batch prepare --source-root ./source --state ./batch-state --secret-file ./private/transfer.key --manifest-version 3 --encrypt-chunks --require-key-envelope --require-agent-signatures --require-evidence-provenance-v2 --coordinator-id coordinator-a --coordinator-key-id coordinator-key-a --coordinator-signing-key-file ./private/coordinator.key --coordinator-public-keyring ./coordinator-public.json --agent-public-keyring ./agent-public.json --receiver-id receiver-a --receiver-evidence-key-id receiver-evidence-a --receiver-evidence-public-keyring ./receiver-evidence-public.json --receiver-envelope-key-id receiver-envelope-a --receiver-public-keyring ./receiver-public.json --sender-wrap-key-file ./private/sender-wrap.key .
```

For v4 add `--storage-profile erasure-coded --data-shards 2 --parity-shards 1`
and change the file-manifest version to `4`. The shard counts are part of the
signed policy; conflicting explicit runtime values are rejected.
`--verification-mode` accepts
`full-list` or `merkle-root`. `--require-capabilities` signs an additional strict
Agent-bound capability requirement into the plan; all corresponding runtime
issuers/verifiers must be configured.
`--capability-ttl` defaults to one minute and has a five-minute maximum. It must
cover the complete rate-aware lease budget; configure Agent HTTP timeouts to
cover that budget as well.
For paced transfers, Sender `--rate` enforces the payload cap. Use the same
`run --rate` value for lease budgeting; that runner flag is not a second payload
token bucket.

Secure `serve-sender`, `serve-receiver`, and `run` load the Coordinator,
Agent, and Receiver-evidence public keyrings. The Sender additionally loads
`--sender-wrap-key-file`; the Receiver loads `--receiver-private-keyring` and
`--receiver-evidence-private-key-file`. `verify` loads the independent trust
keyrings and explicit destination root. Key identities come from the signed
plan and cannot be silently replaced at restart.

## Incremental synchronization

Sign `prepare --allow-incremental-reuse` and use
`serve-receiver --conflict incremental` to authorize current-content reuse and
atomic replacement of different targets. Legacy `skip-verified` retains its
matching-only behavior and rejects different existing content.
Prepare a new state directory for each new synchronization snapshot. A new
snapshot has new batch/task/session identities; `run --resume` continues the
same snapshot.

Existing targets are hashed against the newly selected source manifest. Equal
size or timestamps and old receipts are insufficient. Current safe-file identity
and metadata are checked around two complete BLAKE3 reads; status and final
attestation revalidate content. Missing or different targets require transfer.
Target changes after a reuse observation cause verification to fail; restart
the Receiver to re-evaluate and repair the target.

A zero-change snapshot publishes zero chunk tasks and still produces a complete
fresh signed receipt covering all selected files. Reused content has the explicit
`existing-reuse` disposition; it does not invent Agent-delivery provenance.
Changed or repaired files use `transferred`. Files removed from the source are
absent from the new snapshot. Synchronization does not delete corresponding
destination files.

Source, destination, and state directories remain trusted local roots. The safe
path checks do not provide isolation against a hostile concurrent directory
replacement. Empty directories are not replicated. Transfer space checks remain
advisory snapshots and conservatively estimate partial-file recovery needs.

On Windows, shared-delete readers and atomic replacement let readers finish the
old file generation while new opens observe the replacement. The source data
is synced before publication. Windows has no portable directory-fsync operation
in this implementation; process-restart tests do not establish rename metadata
durability after physical power loss.

## Browser control

The runner is the scheduler owner. Add its independent
`--control-token-file ./private/control.key`; controlled runs require trusted
signed Agent identities so drain completion can be authenticated. Start the
local console separately:

```powershell
transferctl console --state ./batch-state --receiver http://127.0.0.1:19001 --secret-file ./private/transfer.key --control-token-file ./private/control.key --coordinator-keyring ./coordinator-public.json --listen 127.0.0.1:8787
```

Open the printed loopback URL and enter the console token. The browser receives
an HttpOnly session cookie and a CSRF token. Controls require same-origin
requests and the current generation; the dashboard exposes approved status
fields rather than raw credentials or scheduler evidence.

Pause stops new admissions and drains already admitted work. The UI reports
`draining` until authenticated completion establishes zero in-flight work, then
reports `paused`. Cancel similarly drains admitted work and retains transfer
state; recovery requires an explicit Resume action. Per-file controls operate
on opaque task IDs, with the same admission rules. Duplicate commands are
idempotent, conflicting stale-generation actions are rejected, and completed
transfers cannot be restarted with a control button.

A saved completed state is historical. If the Receiver cannot provide fresh
authenticated verification, the console displays a completion record awaiting
verification and leaves the current percentage unconfirmed, rather than
claiming current 100% verified success. Controls remain disabled for that
terminal record.

Restarting a paused scheduler owner preserves the paused desired state. Only
one runner can own a batch. `run --resume` reconciles authenticated Receiver
state and retained reservations before admitting new work. The local console
does not become a second scheduler owner.

Accepted reservations persist the complete authenticated task before publication.
After a crash, the runner may replay that exact accepted task while draining.
The Agent deduplicates exact tasks and can return a fresh independently signed
done acknowledgement of its original result. This acknowledgement confirms
execution has stopped; it is not a new Receiver completion claim or a new
provenance result. Resume still reconciles Receiver content before scheduling
missing work.
Duplicate delivery may republish the unchanged original result, including its
original timestamps and signatures. A fresh done acknowledgement has a new
nonce and confirmation time; it does not refresh old transfer evidence.

The Agent's exact-task cache is process-local, bounded to 4096 terminal entries
and 15 minutes; active entries are retained. Local instance locks prevent two
processes from claiming one Agent ID when they share the lock directory. This
does not provide a distributed identity lock across machines or separate lock
directories. Restarting the Agent loses its cache and requires real execution
to establish a new done acknowledgement rather than inventing an old success.

Deployments with strict NATS subject ACLs must authorize the exact
`transfer.control.done` subject for Agent publication and Coordinator
subscription. The secure example configuration includes it; an already deployed
ACL must be updated before enabling console control. Ordinary uncontrolled
transfers retain their prior subject requirements.

## Reproducibility and deployment scope

The new short suite uses random localhost ports, actual command subprocesses,
and installed Playwright/Chromium in headless mode. No browser download or
Windows desktop automation is required:

```powershell
./scripts/test-batch-security-console-smoke.ps1 -BinaryDirectory <built-command-directory> -OutputRoot <new-evidence-directory> -NatsServer <existing-nats-server.exe> -PlaywrightPackage <existing-playwright-package> -BrowserCache <existing-browser-cache>
```

It includes the previous four short lifecycle regressions. Tests skip without
`TRANSFER_LIFECYCLE_SMOKE=1`; the helper enables the gate, uses offline readonly
Go modules, restores its environment, and leaves runtime credentials separate
from public result summaries. Node runs with `--preserve-symlinks` and
`--preserve-symlinks-main`. Screenshots are produced from the real served UI.

Final measured results, failed debug attempts, and deployment checks not run are
recorded in [the second-extension validation report](batch-security-console-sync-validation-20260930.md).
The prior VM checklist still applies to isolated-volume exhaustion, cross-machine
network behavior, and formal statistical campaigns; this short suite does not
claim those results.

### Next VM validation

Use new isolated evidence directories and independently provisioned identities.
The following deployment checks are still pending:

- Transfer encrypted v3 and v4 batches across VMs; verify full destination hashes
  and fresh Receiver Ed25519 attestations with independent trust keyrings.
- Kill both transfer endpoints and the scheduler owner in separate windows;
  repeat pause/cancel with a slow Agent, checking authenticated drain and exact
  retained-task recovery without new admission while paused.
- Start a zero-change incremental snapshot, then corrupt or remove a target;
  verify only affected files transfer and source deletion leaves targets intact.
- Use an isolated small volume and explicit permission failures to test real
  exhaustion and atomic replacement, preserving previously published content.
- Enable strict NATS ACLs for the exact `transfer.control.done` subject and test
  independent Agent identities, rejected stale/replayed acknowledgements, and
  mismatched Coordinator/Receiver/Agent keyrings.

Linux commands were cross-built locally; Linux process behavior and physical
power-loss durability have not been established by the Windows short suite.
