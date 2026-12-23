# VM-to-VM Deployment Runbook

This runbook describes how to run the prototype across separate Windows machines
or VMs. It is deployment-readiness guidance for the current prototype, not a
claim of final VM performance validation.

## Roles

- VM 1: NATS server, sender, receiver, coordinator
- VM 2: replica agent
- Optional VM 3: additional replica agent

## Prerequisites

- Built binaries under `dist/windows/`
- `nats-server` installed and available on PATH on VM 1
- Network connectivity between VMs
- VM firewall allows NATS port `4222`
- VM firewall allows receiver HTTP port `9001`
- VM firewall allows sender HTTP port `9000` if agents fetch from VM 1
- Same prototype shared secret on coordinator, receiver, and manifest generation
- A lab CA plus distinct server and per-agent client certificates when strict
  identity mode is used

Use a protected secret file and NATS TLS credentials for VM experiments. Do not
commit real secrets. `dev-secret` is suitable only for isolated local smoke tests.

## Example Topology

```text
VM1 = 192.168.56.10
VM2 = 192.168.56.11
VM3 = 192.168.56.12 optional
```

VM1 runs NATS, sender, receiver, and coordinator. VM2 and VM3 run agents.

## Build

From the project root on the machine where you build:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

Copy the `dist/windows/` binaries and any required scripts/config to each VM.

Generate lab-only HTTP mTLS material on VM1, then distribute only the minimum
certificate/key pair required by each role:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\generate-lab-certs.ps1 -OutDir .\certs -ServerName transfer.local -AgentIds agent-vm2,agent-vm3,coordinator
```

## Preflight

On each Windows VM from the project root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\preflight-windows.ps1
```

Warnings about local ports can be acceptable on agent-only VMs, because agents do
not need to listen on sender or receiver ports.

## Start Order

1. Start NATS on VM1.
2. Prepare the manifest on VM1.
3. Start sender on VM1.
4. Start receiver on VM1.
5. Start agents on VM2 and optional VM3.
6. Start coordinator on VM1.

## Example Commands

On VM1, start NATS:

```powershell
nats-server -c .\config\nats-server-secure.conf
```

On VM1, create a deterministic sample file using the live runner for local tests,
or create one manually:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal -Mode adaptive-targeted -FileSizeMB 16 -ChunkSizeKB 256 -SkipBuild -TimeoutSeconds 180
```

For a manual VM-to-VM run, prepare a manifest:

```powershell
.\dist\windows\coordinator.exe -file sample.bin -secret dev-secret -chunk-size 262144 -manifest-out transfer-manifest.json -prepare-only
```

On VM1, start sender:

```powershell
.\dist\windows\sender.exe -file sample.bin -listen :9000
```

On VM1, start receiver:

```powershell
.\dist\windows\receiver.exe -out received.bin -listen :9001 -secret dev-secret -manifest transfer-manifest.json
```

For strict receiver identity and durable restart state, add:

```text
-ledger received.ledger.json -tls-cert certs/server.crt -tls-key certs/server.key -client-ca certs/ca.crt -require-client-cert
```

On VM2, start an agent connected to VM1 NATS:

```powershell
.\dist\windows\agent.exe -id agent-vm2 -nats nats://192.168.56.10:4222 -http-ca certs/ca.crt -http-cert certs/agent-vm2.crt -http-key certs/agent-vm2.key -http-server-name receiver
```

On VM3, optionally start another agent:

```powershell
.\dist\windows\agent.exe -id agent-vm3 -nats nats://192.168.56.10:4222
```

On VM1, start the coordinator:

```powershell
.\dist\windows\coordinator.exe -file sample.bin -manifest transfer-manifest.json -sender https://192.168.56.10:9000 -receiver https://192.168.56.10:9001 -nats nats://192.168.56.10:4222 -secret dev-secret -timeout 10s -max-attempts 8 -tick 250ms -mode adaptive-targeted -strict-targeting -http-ca certs/ca.crt -http-cert certs/coordinator.crt -http-key certs/coordinator.key -http-server-name transfer.local
```

For baseline comparison:

```powershell
.\dist\windows\coordinator.exe -file sample.bin -manifest transfer-manifest.json -sender http://192.168.56.10:9000 -receiver http://192.168.56.10:9001 -nats nats://192.168.56.10:4222 -secret dev-secret -timeout 5s -max-attempts 8 -tick 250ms -mode baseline-shared
```

## Verification

- Coordinator logs show `HEARTBEAT agent=...` lines.
- Adaptive mode coordinator logs show targeted `ASSIGN ... subject=transfer.task.<agent>` lines.
- Fault runs show rejection/requeue evidence where expected.
- `summary.txt` and `result.json` are written by the live runner.
- `experiment-profile.json` is written in each result folder and redacts the secret.
- Final SHA256 hashes match for passing runs.

Manual hash check:

```powershell
Get-FileHash sample.bin -Algorithm SHA256
Get-FileHash received.bin -Algorithm SHA256
```

## Deployment Config

Use `config/deployment.example.json` as a starting profile for runner-based local
tests:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Config .\config\deployment.example.json -Scenario normal -FileSizeMB 16 -SkipBuild
```

CLI parameters override values from the config file.

## Security and evidence boundaries

- Secure NATS options and an ACL template are implemented, but certificates,
  passwords, OS permissions, and firewall rules must be provisioned by the VM
  operator.
- Targeted-subject isolation depends on those ACLs being enabled and correctly
  customized for every agent ID.
- `dev-secret` is for prototype testing only.
- Use `config/nats-operator-mode.example.conf` when credentials are issued by a
  NATS operator/JWT deployment; keep the static ACL example for isolated labs.
- Local Windows live runs are not final VM-to-VM performance validation.
- Use `docs/linux-vm-experiment-runbook.md` and preserve raw JSONL events for final
  VM-to-VM controlled-network experiments.
