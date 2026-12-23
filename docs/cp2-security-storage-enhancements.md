# CP2 security, resumability, capacity, and Merkle enhancements

This implementation adds manifest format version 3 while retaining read and
execution compatibility with format version 2. Version 2 signatures and chunk
authentication canonicalization are unchanged.

## Encryption and verification model

Encrypted sessions use a fresh 32-byte data key and XChaCha20-Poly1305. Each
chunk has a unique 24-byte nonce. AEAD associated data binds the manifest ID,
session ID, file ID/version, chunk index, plaintext offset, and plaintext size.
The Sender encrypts and the Receiver decrypts; an Agent receives only the
ciphertext and public authenticated metadata. BLAKE3 retains separate roles:
the payload hash detects transfer corruption, the plaintext hash validates the
decrypted content, and the final plaintext file hash proves reconstruction.

The data key is deliberately not embedded in a manifest, task, heartbeat,
event, receipt, log, checkpoint, ledger, or evidence bundle. For this prototype
it is injected through a protected file. The same per-session key file is
available only to Sender and Receiver. Production key distribution, hardware
key storage, key wrapping, and key revocation are outside the current trusted
boundary.

Full-list mode stores both per-chunk hashes in the signed manifest. Root-only
mode stores neither hash list: the Sender supplies a proof with each payload,
and the Receiver verifies it against the signed root. The v3 tree uses
domain-separated leaf/internal-node hashes, length-delimited identity fields,
ordered siblings, and duplicate-last handling for odd levels. Merkle mode
rejects empty files explicitly; full-list mode retains the empty-file policy.

## Durable validated progress

Receiver ledger version 2 stores only Receiver-verified chunks, a manifest
identity digest, lifecycle (`created`, `active`, `completed`, or `expired`), and
timestamps/expiry. Chunk bytes are synced before progress is atomically
published. During restore, every recorded chunk is re-read from the output and
checked against its authenticated plaintext hash (and proof in root-only mode).
Manifest substitution, corrupt output, corrupt ledger JSON, and expired state
fail closed or remain expired.

Coordinator checkpoint version 3 also binds the manifest digest and expiry.
On `-resume`, the Coordinator verifies the Receiver's HMAC-signed status,
manifest digest, lifecycle, expiry, and verified-chunk bitmap before reconciling
work. In-flight coordinator work returns to pending; Receiver-verified work is
not downloaded again. Versions 1 and 2 remain readable through the legacy API,
but strict v3 resume requires a matching manifest digest.

Query authenticated progress with:

```powershell
go run ./cmd/transfer-status -receiver http://localhost:9001 -manifest transfer-manifest.json -secret-file .\transfer.secret
```

## Capacity reports

Heartbeat protocol version 2 carries max concurrency, available slots, queue
depth, bounded CPU/memory/disk pressure, maximum chunk size, and optional replica
inventory. A per-Agent HMAC key can authenticate the complete report. The
Coordinator clamps malformed or exaggerated values to its configured maximum;
pressure and capacity affect availability/performance scoring only. They never
increase Security Trust, cancel security evidence, or bypass quarantine.

Use `-heartbeat-key-file` on each Agent and a keyring JSON on the Coordinator.
Set `-require-authenticated-heartbeats` to fail closed. The keyring maps Agent ID
to a local key-file path, using the same protected-file convention as the
existing manifest keyring.

## Local encrypted demo

```powershell
go run ./cmd/coordinator -file sample.bin -file-version v1 -secret-file .\transfer.secret -manifest-version 3 -verification-mode merkle-root -encrypt-chunks -data-key-file .\session.key -generate-data-key -manifest-out transfer-manifest.json -prepare-only
go run ./cmd/sender -file sample.bin -manifest transfer-manifest.json -data-key-file .\session.key -listen :9000
go run ./cmd/receiver -out received.bin -manifest transfer-manifest.json -secret-file .\transfer.secret -data-key-file .\session.key -ledger .\received.ledger.json -session-retention 24h -listen :9001
go run ./cmd/agent -id agent-a
go run ./cmd/coordinator -manifest transfer-manifest.json -secret-file .\transfer.secret -checkpoint .\coordinator.checkpoint.json -sender http://localhost:9000 -receiver http://localhost:9001
```

To resume, leave/restart the Receiver with the same output, ledger, manifest,
secret, and data key, then rerun the final Coordinator command with `-resume`.

## Security boundaries

Encryption protects chunk confidentiality from Agents and network observers
when transport endpoints and keys are uncompromised. It does not protect data
from the trusted Sender or Receiver. A compromised Sender/Receiver, Coordinator,
manifest HMAC key, data key, Agent heartbeat key, or audit boundary is outside
the corresponding claim. The audit chain remains tamper-evident rather than
immutable, and JetStream remains at-least-once rather than end-to-end
exactly-once.
