# Linux VM Controlled-Network Experiment

> Legacy exploratory notes only. For the CP2 independent-VM campaign use
> `docs/vm-campaign-readiness-20260923.md`, `config/vm-campaign.example.json`,
> `scripts/vm-preflight.ps1`, and `scripts/linux/netem-data-window.sh`.
> The older topology below is **not** independent VM-to-VM evidence for the
> four-Agent shared-fault scenario. Do not apply `tc` to `eth0` or any default
> route/SSH control interface, and do not use a password-bearing Agent command
> line. `run-vm-experiment.sh` now requires a per-Agent NATS credentials file.

Use at least three VMs: coordinator/sender/receiver/NATS, one healthy agent, and
one fault-injection agent. Keep CPU/RAM allocation and software versions fixed.

## Network controls

On each agent VM, identify the experiment interface with `ip route`, then apply
a documented profile:

```bash
bash scripts/linux/apply-netem.sh eth0 50 5 1 100
```

The arguments are interface, delay ms, jitter ms, packet-loss percent, and rate
Mbit/s. Always clear the profile after a run:

```bash
bash scripts/linux/clear-netem.sh eth0
```

Record `tc qdisc show`, VM specifications, UTC timestamps, Git commit, file and
chunk sizes, agent count, scheduling mode, and random/fault settings with every
result set.

## Secure NATS

Copy and edit `config/nats-server-secure.example.conf`, create a private CA and
per-node certificates, replace passwords, and restrict file permissions. Start
NATS with `nats-server -c ./config/nats-server.conf`. Each agent can be launched
using environment variables and `scripts/linux/run-vm-experiment.sh`.

The coordinator should use `-jetstream`, `-checkpoint`, `-event-log`, NATS TLS
flags, and a secret file. Resume after an intentional restart with `-resume`.

## Recommended matrix

- modes: verification-driven, performance-only, verification-only;
- files: 64 MiB, 256 MiB, 1 GiB;
- chunks: 64 KiB, 256 KiB, 1 MiB, 4 MiB;
- agents: 1, 2, 4, 8;
- conditions: normal, delay, jitter, loss, bandwidth limit, tamper, drop, replay,
  forged completion, and stale completion;
- at least three repetitions per cell, preferably five for final reporting.

Report median, IQR, mean and standard deviation for throughput and completion
time, plus rejection rate, retry count, detection latency, recovery latency,
false-positive quarantine rate, and final BLAKE3 success rate.
