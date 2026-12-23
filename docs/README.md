# Documentation

The [main README](../README.md) covers the design, results and quick start. The files below go deeper. Some working notes are in Chinese.

## Start here

- [Feature overview and the PowerShell experiment runners](engineering-overview.md)
- [Local Capstone demo (Windows)](local-capstone-demo.md)
- [Security boundary and claims](security-boundaries.md)
- [One-to-many transfer: lanes, key envelopes and failure isolation](multi-receiver/DESIGN.md)

## Trust model and method

- [Formal dual-trust definition](dual-trust-mathematical-definition.md)
- [Dual-trust scheduling methodology](dual-trust-methodology.md)
- [CP2 reproducible local evaluation](cp2-controlled-evaluation.md)
- [Threat-to-Control-to-Test Mapping](threat-control-test-mapping.md)
- [Verified operational network feedback](network-concurrency-feedback.md)

## Security and storage

- [Stage 12 Reliability, Security, and Evaluation Hardening](stage12-hardening.md)
- [CP2 security, resumability, capacity, and Merkle enhancements](cp2-security-storage-enhancements.md)
- [Predictive scheduling, Agent identity, and erasure recovery](cp2-predictive-identity-erasure.md)
- [CP2 production authorization and placement hardening](cp2-production-authorization-and-placement.md)

## Deployment and tools

- [VM-to-VM Deployment Runbook](vm-deployment-runbook.md)
- [Linux VM Controlled-Network Experiment](linux-vm-experiment-runbook.md)
- [Read-only `transferctl` monitor](transferctl-monitor.md)
- [多接收端会话观测面板](transferctl-session.md)
- [纯静态会话回放站](transferctl-static-replay.md)
- [发布真实运行的静态回放](transferctl-static-publish.md)
- [Preflight and Receiver history CLI](preflight-and-history-cli.md)
- [Durable transfer lifecycle and batch operation](transfer-lifecycle-and-batch.md)

## Development records

Dated notes from building and validating the system. They describe the state at the time they were written.

<details>
<summary>Show 29 records</summary>

- [Secure batch and console validation - 2026-09-30](batch-security-console-sync-validation-20260930.md)
- [Secure batches, local console, and incremental synchronization](batch-security-console-sync.md)
- [CP1 Proposal to Implementation: 10 Enhancements](cp1-to-implementation-enhancements.md)
- [CP2 Evaluation Results](cp2-evaluation-results.md)
- [Decision note: repeated authenticated failures candidate](decision-note-onoff-20260923.md)
- [Evidence provenance correction — 24 September 2026](evidence-provenance-audit-20260924.md)
- [Bounded-fault local campaign protocol](fault-campaign-method-20260923.md)
- [CP2 bounded-fault campaign: measured results](fault-campaign-results-20260923.md)
- [Local CP2 evaluation, 23 September 2026](local-final-evaluation-20260923.md)
- [一对多分发（Multi-Receiver）实现报告](multi-receiver/REPORT.md)
- [Authenticated experiment replay](native-console-replay.md)
- [Native console extensions](native-console-round3.md)
- [Native console short comparisons](native-short-comparisons.md)
- [Provenance-v2 live NATS confirmation — 2026-09-24](provenance2-live-confirmation-20260924.md)
- [Provenance v2 transfer boundary — 24 September 2026](provenance2-transfer-boundary-20260924.md)
- [Versioned repeat-three candidate: local confirmation](repeat3-confirmation-20260923.md)
- [Research and monitoring revision](research-revision-20260920.md)
- [Shared-network on-off malicious: causal diagnosis](root-cause-onoff-20260923.md)
- [Round-three local validation — 2026-09-30](round3-validation-20260930.md)
- [Same-scale 128-chunk local acceptance](round4-same-scale-128-validation.md)
- [October 2 local stability and replay delivery](round4-validation-20261002.md)
- [Round 5 local acceptance report](round5-acceptance.md)
- [Round 5 isolated fault drills](round5-isolated-fault-drills.md)
- [Round 5 receiver resource limits](round5-receiver-quotas.md)
- [Evidence-based stall diagnosis](round5-stall-diagnostics.md)
- [Local lifecycle validation — 2026-09-30](transfer-lifecycle-validation-20260930.md)
- [transferctl session design system](transferctl-session-design.md)
- [第五轮 c：空 reason 拼接审查与事件形态](transferctl-session-round5c-audit.md)
- [Independent VM campaign readiness](vm-campaign-readiness-20260923.md)

</details>
