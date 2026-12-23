# Independent VM campaign readiness

This is a deployment plan and preflight contract, **not VM evidence**. The
current machine has SSH but no supplied independent VM addresses, SSH access,
certificates, role credentials, or approved data interface. Do not reuse the
localhost Stage 5 runner, `dev-secret`, or plaintext runbook examples and call
that a VM experiment.

## Minimum topology and trust

Use separate Linux VMs for Sender/Coordinator, Receiver, and at least three
Agents. NATS/JetStream is a separate service; the preferred configuration puts
it on its own VM. Four Agents are needed for the shared-network-malicious
scenario: A/B affected honest, C unaffected on-off malicious, D unaffected
honest. Every Agent has its own SSH/data host, Agent ID, NATS role credential,
and HTTP client certificate. Sender and Receiver have server certificates with
SANs matching the configured `https://` data hosts. NATS uses `tls://` with
role ACLs and per-Agent NATS credential files; `scripts/linux/run-vm-experiment.sh`
requires `NATS_CREDS_FILE` and never places a NATS password on the process
command line. Private keys and the transfer/audit secret remain on the appropriate
VMs, not in campaign JSON, command output, or evidence bundles.

Start from `config/vm-campaign.example.json`, replacing all example domains.
`scripts/vm-preflight.ps1` fails closed on loopback/example hosts, duplicated
VM identities, insecure endpoint schemes, or mismatched SSH/data hosts. With
`-Probe` and an expected Linux-binary SHA-256 manifest, it checks SSH,
readable CA material, binary hashes, NTP synchronization, distinct Linux
machine IDs, round-trip time, and a clock-offset estimate per VM. It does not yet prove mTLS handshakes or
NATS subject ACLs: perform positive and negative checks before a live run.

## Execution sequence

1. Cross-build one pinned Git commit with `scripts/build-linux.ps1` and deploy
   role binaries to the independent VMs. Capture SHA-256 hashes on the build
   host and compare with every remote node. Deploy Sender, Receiver,
   Coordinator, and NATS lifecycles; the current Ansible sample primarily
   provisions Agent services and is not a complete campaign orchestrator.
2. Provision lab CA, unique Agent certs, NATS role credentials/ACL, HTTPS
   server certs, and protected transfer/audit key files. Test a valid Agent
   path, then reject a wrong client certificate, wrong Agent ID, and a
   disallowed NATS role. Preserve only outcomes, never private material.
3. Fix source digest, chunk size, agent inventory, lease/retry policy, seeds,
   and the fault schedule before running. Use the existing four modes and
   randomized formal-matrix schedule with a **fresh VM matrix ID/root**.
   Record all node logs, exit states, actual dialled/advertised addresses,
   binary/config hashes, clock estimates, audit MAC verification, and final
   Receiver digest, including failed attempts.
4. On a dedicated data interface, use `scripts/linux/netem-data-window.sh`
   for a bounded fault. It refuses the default-route/control interface and
   existing custom qdiscs, captures before/applied/after qdisc state, and
   removes only its own qdisc on exit. A/B receive the same start/duration;
   C/D do not. The Windows Agent-drop campaign is local fault emulation,
   not a substitute for this VM network fault.
5. Run a small normal end-to-end smoke, one Coordinator/Receiver restart,
   and one quarantine/reassignment check. A service launch is not a pass:
   require authenticated event chain/MAC, correct final digest, and zero new
   assignments to a quarantined or revoked Agent. Preserve failed attempts.

## Explicit remaining external blocker

No independent VM inventory, reachable SSH targets, node-specific certificates
or NATS credentials, expected remote binary hashes, or dedicated approved
network interface were supplied in this workspace. Therefore no independent
VM smoke or repeated VM matrix has been run. Once those are available, complete
the remote lifecycle backend and preflight/negative checks above before making
any VM performance or security claim. The local matrix and VM matrix must never
be pooled as if they shared the same network condition.
