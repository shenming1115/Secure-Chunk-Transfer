# Round 5 receiver resource limits

Both `receiver` and `transfer-batch serve-receiver` refuse transfers that exceed
explicit resource limits. Batch files share one admission and temporary budget.

| Flag | Default | Meaning |
| --- | ---: | --- |
| `--max-transfer-bytes` | 1,073,741,824 | Maximum plaintext bytes per file/manifest |
| `--max-temporary-bytes` | 2,147,483,648 | Shared staging, retained shards, recovery/metadata and active upload bytes |
| `--max-concurrent-writes` | 4 | Shared maximum admitted uploads, including streamed-body processing |
| `--min-free-disk-bytes` | 67,108,864 | Caller-available bytes beyond conservative outstanding allocation checks |
| `--max-chunk-bytes` | 134,217,728 | Maximum encoded payload bytes per chunk, direct and streamed |

Zero chooses the bounded default; negative and arithmetic-unsafe limits are
rejected. Existing TLS, identity, capability and receipt authentication policies
remain configured through their existing flags.

For two 2-MiB files in a local demonstration, append these Receiver flags to the
existing `transfer-batch serve-receiver` command and its security configuration:

```powershell
--max-transfer-bytes 4194304 --max-temporary-bytes 33554432 --max-concurrent-writes 2 --min-free-disk-bytes 67108864
```

## Admission and accounting

The budget conservatively reserves each file's complete plaintext staging
extent. Erasure transfers also reserve every retained plaintext shard and one
largest atomic shard replacement. Each active stream adds its encoded payload
size plus one oversize-probe byte. Slots and bytes are reserved together before
temporary-file creation/body processing. Multipart parsing can prefetch a small
buffer while reading headers; rejected chunk parts are not explicitly drained.
HTTP/1 refusals close the connection and expire its read deadline so Go's
automatic pre-response/body-close drain cannot wait for a stalled payload.
HTTP/2 retains its independent-stream behavior.

Ledger storage is bounded from the manifest encoding with per-session metadata
and error headroom. Three forecast copies are reserved for the previous ledger,
its atomic replacement, and an initial legacy migration backup. Target-specific
upload/migration/ledger crash leftovers and existing legacy backups consume
additional budget. Oversized partials, recovery sources and known shard files
fail before bulk copying/reading/writing, preserving those files for diagnosis.

Publication releases staging capacity while shards and metadata remain charged.
Close/failed setup replaces planned capacity with actual retained bytes. Reopen
replaces the old target reservation; a late closed upload cannot change it.
Batch aggregate plan checks run before output creation. Opening each Store also
checks retained files, so later filesystem changes can still stop setup safely.

## Disk refusal and recovery

The existing platform `storageutil.CheckSpace` queries bytes available to the
calling user. Checks include the free-space floor, outstanding payload
allocations across attached files, active upload bytes and metadata headroom.
They run before initial staging/migration, stream intake, verified writes,
status/restart erasure reconstruction, final truncate/publication and ledger
replacement. Actual serialized-ledger checks target the ledger directory's
filesystem; a forecast check also runs before publishing the destination.

Capacity/concurrency refusals retain the authenticated operational `write_failed`
rejection; chunk-size refusals use `wrong_size`. Refused intake does not consume
nonce/completion evidence. Durable shards remain available for reconstruction
retries. Restore capacity and use the existing retry/resume workflow; this does
not create a persistent scheduler pause state.

Existing diagnostic exporters can expose `receiver_resource_refusals_total`,
`receiver_concurrent_write_refusals_total`,
`receiver_temporary_budget_refusals_total`,
`receiver_disk_space_refusals_total`, and
`receiver_resource_check_failures_total` when enabled.

These are in-process logical byte reservations, not OS filesystem quotas or hard
memory limits. Filesystem blocks/metadata can require extra physical space.
Free-space checks are snapshots: unrelated processes, separate Receiver
processes and later write errors can change capacity. Old unattributable generic
crash files and unrelated files affect actual free space but are not claimed as
this Receiver's temporary files. History retains its independent existing
retention limits and archive checks. No host disk is intentionally exhausted.

## Bounded validation

`internal/receiver/resources_test.go` uses tiny fixtures, gated readers and
injected capacity responses. It covers file/chunk/overflow/sparse limits,
immutable manifest bounds, exact erasure-budget equality and one byte below,
shared multi-store slots/bytes, admission before direct body reads and HTTP part
draining, real socket refusals/cleanup with stalled Content-Length and chunked
bodies, invalid-body cleanup, close/reopen races, payload/state-volume shortage
and recovery, oversized retained files and status-only erasure recovery. Batch
tests verify quota refusal before destination creation.

```powershell
go test ./internal/receiver ./cmd/receiver ./internal/batch ./cmd/transfer-batch
go test -race ./internal/receiver ./cmd/receiver ./internal/batch ./cmd/transfer-batch
```

These bounded tests do not fill a real disk or claim that snapshots guarantee
capacity against external writes. Existing durability/security tests also run.
