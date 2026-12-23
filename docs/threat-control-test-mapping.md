# Threat-to-Control-to-Test Mapping

This mapping is executable evidence for the research prototype. It does not
claim protection from compromise of the trusted origin, coordinator, receiver,
or cryptographic keys.

| Threat or failure | Control | Automated evidence |
|---|---|---|
| Tampered chunk | Manifest-bound BLAKE3 and authenticated receiver receipt | receiver hash-mismatch tests; `tampered-chunk` live scenario |
| Modified metadata or stale file version | Chunk HMAC binds file/version/session/index/offset/size/hash/nonce | receiver metadata tests; `modified-metadata` and `stale-chunk` scenarios |
| Receipt replay or duplicate JetStream result | Attempt/session binding plus persisted processed-result keys | scheduler duplicate-result test; receiver nonce/idempotency tests |
| Forged completion | Completion requires a valid receiver receipt | forged-completion scheduler and live tests |
| Agent impersonation | Assignment target binding and optional certificate CN/SAN match | assignment, TLS peer identity, and `agent-impersonation` tests |
| On-off malicious behaviour | Sliding evidence window, density, transition pattern and slow security recovery | dual-trust on-off tests and `on-off-malicious` scenario |
| Slow or temporarily unavailable honest Agent | Separate operational reliability; timeout never changes security trust | dual-trust timeout/shared-network tests |
| Shared network degradation | Multi-Agent operational-failure window and reduced operational penalty | shared-network classification test and scenario |
| Malicious Agent during probation | Immediate transition back to quarantine | probation relapse tests |
| Manifest downgrade/topology abuse | Exact v2/algorithm checks, bounded parse, digest, nonce and contiguous topology validation | manifest malformed/downgrade table tests |
| Unknown, revoked, or incorrect signing key | Fail-closed receiver keyring lookup and whole-manifest HMAC | receiver keyring rotation tests |
| Coordinator crash | Atomic checkpoint with in-flight tasks restored to pending | scheduler checkpoint tests |
| Receiver crash or ledger tampering | Atomic ledger and restart-time rehash of committed bytes | receiver ledger recovery/tamper tests |
| Insecure fallback | Strict targeted mode waits when no authenticated eligible Agent exists | coordinator strict-targeting tests |

The authoritative scenario inventory is `config/fault-matrix.json`; the
component and optional live suite is `scripts/run-research-validation.ps1`.
