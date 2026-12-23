# Security boundary and claims

September clarification: detecting deletion of a valid terminal suffix requires
an independently trusted terminal digest or expected event count. A chain and
per-event MAC alone cannot establish that the final events are present. Bundle
hash checking is not keyed authentication; use the separate audit-key validation
option for event MAC reverification. Derived report metrics are not signed by
the event MACs.

The implementation provides tamper-evident, authenticated experiment evidence under an explicit trust assumption. The precise claim is:

> The mechanism detects unauthorized event modification, deletion, insertion, and reordering, provided that the audit MAC key and trusted verification boundary remain uncompromised.

The SHA-256 event chain alone is not immutable: an attacker who can rewrite the complete log can recompute the chain. The per-event HMAC prevents that rewrite when the audit key is unavailable to the attacker. The coordinator, receiver, and audit key are therefore inside the trusted boundary for this claim.

The project does not handle coordinator compromise, audit-key compromise, or a trusted-origin compromise. It does not claim that a local file is physically immutable. The event log is tamper-evident, not absolutely immutable.

JetStream delivery is at-least-once. Message IDs, duplicate windows, explicit acknowledgements, result idempotency, and the receiver ledger reduce duplicate effects, but they do not turn JetStream into an end-to-end exactly-once transport.

TLS/mTLS authenticates transport peers when configured with a trusted CA and per-agent identity. It does not by itself prove that an authenticated agent returns correct chunk content; BLAKE3, authenticated metadata, nonce checks, receipts, and scheduler evidence provide that application-level verification.

Local Windows smoke tests demonstrate implementation feasibility and recovery behaviour. They are not cross-VM network evidence. The VM-to-VM claim remains a separately scoped deployment task requiring independent machines and controlled `tc/netem` conditions.
