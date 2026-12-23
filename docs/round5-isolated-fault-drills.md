# Round 5 isolated fault drills

`scripts/run-round5-fault-drills.ps1` runs four small actual-process cases in a
fresh evidence directory. Each case owns a separate core NATS broker bound to
`127.0.0.1` on a random port, Sender, Receiver, Agent and Coordinator. It uses
the existing Agent fault flags and existing integration-test identity helpers.
It changes only its temporary payload/state and terminates only its own child
processes. It does not change host network/security settings, fill a disk, run
a VM, deploy, or delete existing evidence.

The payload is deterministic and local: eight 16-KiB chunks for delay, drop and
tamper, and sixteen for restart. This is a bounded recovery check, separate
from the same-scale 128-chunk browser/performance acceptance fixture.

| Scenario | Real bounded mechanism | Required observation |
| --- | --- | --- |
| delay | Agent `-slow 150ms`, one-second lease | Signed processing durations include delay, zero retry publications, exact final bytes |
| dropped-chunk | Agent `-drop-first 1`; distinct authorized honest alternate Agent starts after observed timeout | Authenticated lease-timeout event and a higher-attempt publication to the alternate worker, exact final bytes |
| tamper | Agent `-on-off-period 1000 -on-off-malicious 1` | One actual signed bad representation rejected; budget-one fault phase fails; distinct signed honest recovery Agent completes resumed state |
| process-restart | Kill fixture-owned Coordinator, Agent, Sender and Receiver after at least two verified chunks | Authenticated partial Receiver snapshot survives; restarted processes resume saved state and independently verify final bytes |

Every captured result is checked against its Agent signature, receipt MAC,
independent Receiver signature and signed content claim. Final completion needs
the independent Receiver batch attestation and exact comparison with the
payload oracle. The complete saved event stream must pass its hash-chain and
audit-MAC verification before the normal console `ReplayCatalog` reads it.
Replay pages are retained and their retry/rejection/resume facts are checked
against actual observations. If a Receiver commit races the Coordinator crash,
Replay may lack that result transition; the fixture reports the missing
transition count and does not manufacture an earlier verified event.

Use existing prebuilt binaries from the source being validated:

```powershell
./scripts/run-round5-fault-drills.ps1 `
  -EvidenceDir <checkout-parent>/validation/<fresh-run> `
  -BinaryPath <prebuilt-binary-directory> `
  -NatsServer <existing-nats-server.exe> `
  -PayloadArchive <original-unchanged-archive> `
  -ControlTokenFile <existing-private-console-token> `
  -Rounds 3
```

`-SourceRoot` defaults to the script's checkout. If `-BinaryPath` is omitted,
the script builds only `transfer-batch` and `agent` offline into its own run.
`-FixtureOnly` creates the one-hour temporary identity fixture without building
commands or starting a broker. `summary.shared_identity_root` and
`summary.shared_control_token_file` provide path-only inputs for later browser,
performance and drill invocations. Reuse them with `-IdentityRoot` and
`-ControlTokenFile`. Expired identities fail explicitly; the fixture never
extends their validity or rewrites their keyrings.

When `-PayloadArchive` is supplied, its existing transfer, heartbeat and wrap
credential bytes are reused without changing the archive. An existing control
token retains its original protected ACL. Without those inputs, the existing
test helpers and normal `batch.LoadControlToken(create=true)` create temporary
local fixture credentials. All signing/envelope identities use the existing
one-hour integration helper. These are fixture files, not persistent accounts
or deployed credentials.

`summary.json` retains every requested scenario for every round. Executed
failures remain failures and make the script return nonzero. Missing
prerequisites yield explicit skips. A runner/build/identity failure preserves
the remaining denominator as `status: skipped`, `executed: false`, with the
blocking reason. The tamper phase's expected budget failure remains in its
result and `owner-before.log`; successful subsequent recovery does not remove
it. New evidence directories are mandatory; old runs are never overwritten.

Timing and byte labels are deliberately specific:

- Recovery times are actual wall-clock durations through independent final
  byte verification, including verification/startup overhead. Restart and
  tamper start at recovery-process initiation; drop starts at the authenticated
  lease-timeout event. Delay's value is elapsed workload completion from first
  assignment, not an outage-recovery measurement. Each result records its
  definition and start/end timestamps.
- `retry_publications` counts published assignments with attempt greater than
  one; `retransmitted_chunks` counts distinct such chunks. Logical/plaintext
  bytes and encoded assignment bytes are reported separately. A dropped task
  produces no upload, so these are scheduling/republication measurements and
  are not claimed to be network-interface traffic.
- Honest false security penalties, security trust and quarantine are checked
  from the authenticated global checkpoint. Operational failures, timeouts and
  reliability penalties are reported separately. Tamper's authenticated
  security failure belongs to its faulting Agent; a distinct honest recovery
  identity must have zero false security failures.

Drop recovery requires a second authorized worker. The source Agent's
`AvoidAgents` check prevents it from processing a retry that names it in that
list, including a single-Agent scheduler fallback. The development single-Agent
run exposed a deadline failure, which remains retained as limitation evidence.
The passing alternate-worker case must not be described as automatic
single-Agent recovery. Both the original and alternate honest identities'
security, operational, timeout and reliability counters are retained.

Publish only sanitized `result.json`, `summary.json`, assignment observations,
event analyses and saved Replay pages. Exclude every `private` directory:
private signing/HMAC/envelope credentials and raw result records with transient
capability credentials stay there. Path-only fixture metadata is safe to share;
credential contents are never printed.
