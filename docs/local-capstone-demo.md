# Local Capstone demo (Windows)

From the Go_Nats repository, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run-capstone-demo.ps1
```

The wrapper sets absolute `GOCACHE` and `GOMODCACHE` paths for its child process,
checks that loopback ports 4222, 8222, 9000, and 9001 are free, builds current
binaries, and runs four policies across normal, persistent-malicious, and
slow-honest scenarios. Each run uses a deterministic 4 MiB input, 256 KiB
chunks, two Agents, JetStream, and the public development key `dev-secret`.
It writes a new `results/demo/demo-.../demo-summary.json` and retains the raw
run directories in `results/stage5-live/`. The script never deletes failed
runs. The public key and loopback deployment are suitable only for this demo.

To independently check all audit chains/MACs, final events, Agent trust, and
assignments after quarantine or revocation, use the summary path printed by
the first command:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-capstone-demo.ps1 -Summary '.\results\demo\demo-YYYYMMDDTHHMMSSfffffffZ\demo-summary.json'
```

The performance-only policy still uses the Receiver's chunk verification.
Consequently a malicious run can finish with the correct file after many
retries, or exhaust attempts. The demo records either outcome and requires
authenticated corruption evidence. All other runs are expected to finish with
matching file hashes and authenticated final events.

Open the five CLI views for one run directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1 -Once -DemoKey -View 1 -RunDirectory '.\results\stage5-live\YOUR-RUN-DIRECTORY'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1 -Once -DemoKey -View 2 -RunDirectory '.\results\stage5-live\YOUR-RUN-DIRECTORY'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1 -Once -DemoKey -View 4 -RunDirectory '.\results\stage5-live\YOUR-RUN-DIRECTORY'
```

Omit `-Once` for the interactive screen; press `1`–`5` to switch views and
`q` to quit. Use `-SecretFile` instead of `-DemoKey` for experiments with a
private audit key. Audit events and the Receiver final event are authenticated;
checkpoint Agent scores in this earlier campaign are diagnostic snapshots
without a MAC; new version 5 checkpoints are MAC-authenticated. The CLI's
audit rate uses event timestamps; launcher `duration_ms` includes setup and
teardown. The Evidence view authenticates Stage 5 audit events when the key is
supplied, while labelling the accompanying `result.json` fields as unsealed.
It remains distinct from a CP2 controlled-evaluation bundle.

## Observed 2026-09-23 run

The local campaign `demo-20260923T0334212023925Z` produced 12/12 completed
transfers with matching final hashes and valid audit chains/MACs. Independent
verification found zero assignments after quarantine/revocation. In the
adaptive persistent-malicious run, the evil Agent ended quarantined at Security
Trust 0.233; the honest Agent remained at 1.000. The adaptive slow-honest run
completed with two timeouts/requeues while honest Security Trust stayed 1.000.
The performance-only malicious run completed but used 18 requeues.

The earlier 16 MiB diagnostic campaign is retained at
`results/demo/demo-20260919T1656402691492Z`: 9/12 transfers completed. Two
slow-honest runs hit the 90-second harness deadline, and the performance-only
malicious run exhausted attempts on one chunk. These are failures, not
discarded outliers.

This is a single-run, local engineering demo. It does not establish statistical
superiority, cross-VM behavior, or production-key security. Use the formal
matrix with repeated seeds and the controlled-evaluation pipeline for research
claims.
