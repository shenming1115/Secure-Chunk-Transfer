# B source and parser crosswalk

Frozen source paths below are relative to stage0-linux-build-lf/source, exported from 91402b2fd4d28f0fe480865b88e45e5e48c1c963. The original Go_Nats repository and security-remediation worktree were not modified. Analysis paths refer to shenming1115/capstone-transfer@fee5de2dca522346d4492f210ff82720889b1fc8. Line numbers describe these pinned sources, not later working-tree changes.

## Frozen CLI and behavior

| B input/parse | Source evidence and meaning |
|---|---|
| Sender endpoint | cmd/sender/main.go:28-29 file/listen;188-198 legacy server. internal/sender/server.go:151-152 GET health/chunk;164-166 health200 body ok+LF;169-195,250-262 query offset/size, bounds, Content-Length=size. No SHA endpoint or Range header assumed. |
| Receiver CLI/API | cmd/receiver/main.go flags out/manifest/secret-file/listen/ledger; internal/receiver/store.go:486-488 health/upload/status;1431-1433 health200 ok+LF. Bound loopback9001, ledger name received.bin.ledger.json. |
| Coordinator preparation | cmd/coordinator/main.go:48 file,55 secret-file,65 scheduler-config,78 chunk-size,99 mode,100-103 manifest/manifest-out/prepare-only/version;195-204 preparation exits before NATS connect212. Manifest v2 is prepared once per fresh attempt. |
| Coordinator live flags | coordinator main.go:51-53 URLs/NATS,63 JetStream,64 strict-targeted defaulttrue,69 checkpoint,72 event-log,79 timeout,80 max-attempts,84 tick,86 initial-agent-wait. Frozen CLI defaults timeout5s/max-attempts3/tick500ms are overridden only by the verified scenario arguments10/2s,8,250ms. |
| Effective attempts/tick/lease | scripts/run-stage5-live-windows.ps1:65 RetryLimit8,67 TickMilliseconds250;1271 lease2s for temporary/shared or10s otherwise;1279-1281 pass RunRetryLimit/tick;1590 supplies RetryLimit. run-formal-matrix.ps1:172 does not override RetryLimit. Do not infer3 from the Go CLI default. |
| Agent flags/readiness | cmd/agent/main.go:37-38 id/NATS;46-49 JS/maxDeliver8/workers2/maxChunk default;54 HTTPtimeout30s;56 slow default0;57 tamper;60-62 absolute fault window;69-70 on/off task sequence;72 truth;73 seed;78 instance-lock-dir;375-387 consumers+Flush then targeted listening log. Identity/exe plus log required, not log alone. |
| Four Agents/truth | stage5:938-942 evil/normal;1221-1222 healthy-extra-2/3.1000-1006 temporary/normal/second-honest/extra.1007-1012 network-a/network-b/on-off/normal. Ground truth metadata uses underscores; CLI truth uses hyphens. On-off4/1 is task-cycle, not seconds. |
| Seeds/fault | stage5:1218 run_seed=BaseSeed+RunIndex*1000;1262 agent_seed=run_seed+index+1. cmd/agent/main.go:102-110 RFC3339Nano parse; internal/agent/fault.go:143-149 absolute [start,end);87-94 on/off task modulo. D1 shared duration is the explicitly reviewed design extension. |
| Manifest | internal/manifest/manifest.go:27-46 format_version,total_file_size,chunk_size,total_chunks,file_id/session_id/final_file_hash. B checks v2/67108864/262144/256. |
| Secret input | internal/configutil/secret.go:9-24 reads trimmed nonempty bytes. New temporary per-run file0600, never a real key or value in argv. Existing frozen limitations remain visible. |
| Data flow | internal/agent/worker.go:189-198 GET Sender /chunk;258 POST Receiver /upload-chunk. Sender does not connect to NATS; Agent/Coordinator connect locally. |
| Coordinator gate/events | main.go:466 Flush,469-470 initial heartbeat wait;1015-1024 success/negative startup log.487 lease_timeout;553-554 STALE/FAILED ignored;572 result;615 FINAL_VERIFY_OK;624 final verified. B treats initial no-heartbeat as harness failure. |
| Assignment event | coordinator:920-933 targeted PublishWithID/Flush then assignment event. No observer subscriptions on transfer.task subjects; stream API inbox only, closed before Agent launch. |
| repeat3 | coordinator:826-829,847-848 distinct candidate; internal/scheduler/scheduler.go:253-254 gate version. C10 stays dual-trust-adaptive-repeat3 with its own raw config. |

## Frozen CREATE and complete effective configuration

The authority is the unchanged stage2-manual-review/SHA256SUMS entry for jetstream-create-wire.json: f4ab6c609c4d9dbfe2d50f2e99d998fc27709f2590ecc76228d6e80ebd932605. B copies all484 bytes and pins this SHA before parsing/sending the raw bytes. The old jetstream-stdlib.py:20 WIRE and:21 EFFECTIVE are the comparison source; its validate():137-146 supplies the complete field/feature/relationship lists. The frozen nats.go v1.52.0 serialization references remain in JETSTREAM-FROZEN-CHECKLIST.md:25-69. No hand-written replacement CREATE config is used.

| Field | Frozen CREATE wire | Legacy EFFECTIVE / required response | B static check |
|---|---|---|---|
| name | SECURE_TRANSFER | SECURE_TRANSFER | stream-effective-name |
| subjects | [transfer.task, transfer.task.*, transfer.result, transfer.dlq] | same ordered list | stream-effective-subjects |
| retention | limits | limits | stream-effective-retention |
| max_consumers | 0 | -1 | stream-effective-max_consumers |
| max_msgs | 0 | -1 | stream-effective-max_msgs |
| max_bytes | 0 | -1 | stream-effective-max_bytes |
| discard | old | old | stream-effective-discard |
| max_age | 86400000000000 | 86400000000000 nanoseconds | stream-effective-max_age |
| max_msgs_per_subject | 0 | -1 | stream-effective-max_msgs_per_subject |
| storage | file | file | stream-effective-storage |
| num_replicas | 0 | 1 | stream-effective-num_replicas |
| duplicate_window | 600000000000 | 600000000000 nanoseconds | stream-effective-duplicate_window |
| compression | none | none | stream-effective-compression |
| allow_direct | false | false | stream-effective-allow_direct |
| mirror_direct | false | false | stream-effective-mirror_direct |
| consumer_limits | {} | {} | stream-effective-consumer_limits |
| allow_msg_ttl | false | false | stream-effective-allow_msg_ttl |
| max_msg_size | omitted by frozen client | -1 | stream-effective-max_msg_size |

Both CREATE response and subsequent STREAM.INFO config are checked with the complete EFFECTIVE transformation, including value types. No expected field may be absent. The following lists exactly match the legacy validator; false/absent features and empty/absent relationships are permitted by that validator.

| Forbidden feature | Legacy validation | B static check |
|---|---|---|
| no_ack | reject enabled/truthy | stream-forbidden-no_ack |
| sealed | reject enabled/truthy | stream-forbidden-sealed |
| deny_delete | reject enabled/truthy | stream-forbidden-deny_delete |
| deny_purge | reject enabled/truthy | stream-forbidden-deny_purge |
| allow_rollup_hdrs | reject enabled/truthy | stream-forbidden-allow_rollup_hdrs |
| discard_new_per_subject | reject enabled/truthy | stream-forbidden-discard_new_per_subject |
| allow_atomic | reject enabled/truthy | stream-forbidden-allow_atomic |
| allow_batched | reject enabled/truthy | stream-forbidden-allow_batched |
| allow_msg_counter | reject enabled/truthy | stream-forbidden-allow_msg_counter |
| allow_msg_schedules | reject enabled/truthy | stream-forbidden-allow_msg_schedules |

| Forbidden relationship | Legacy validation | B static check |
|---|---|---|
| mirror | reject nonempty/truthy | stream-relationship-mirror |
| sources | reject nonempty/truthy | stream-relationship-sources |
| placement | reject nonempty/truthy | stream-relationship-placement |
| republish | reject nonempty/truthy | stream-relationship-republish |
| subject_transform | reject nonempty/truthy | stream-relationship-subject_transform |

Description, first_seq, metadata, template_owner, subject_delete_marker_ttl, consumer_limits child defaults and unknown server extensions are omitted in the unchanged wire as documented by the frozen checklist. They are retained in full responses; this revision does not invent new effective defaults or claim that UpdateStream has no internal effects. The complete old EFFECTIVE/forbidden/relationship validator is the acceptance contract above.

INFO gate before each CONNECT corresponds to old jetstream-stdlib.py:38-45: parse INFO JSON, require version2.14.2 and JetStream enabled, reject auth_required/tls_required. The separate frozen binary/version gate also remains in place. The CREATE payload is sent without JSON reserialization after its hash check; only API reply inbox interest is added.

## Native files and analysis contract

| File/field | Source/consumer evidence and B handling |
|---|---|
| run.json | analysis/tools/make_stage0_runs.sh:218-219 exact23 fields: run_id,outcome,incomplete_reason,failure_reason,source_sha256,received_sha256,received_matches_source,mode,scenario,variant,repetition,seed,budget_seconds,scheduler_config,transport,startup,gate_passed_utc,coordinator_started_utc,coordinator_exit_code,file_size_mb,chunk_size_kb,ground_truth,fault. No aliases or outer fields added. |
| Field types | repetition/seed/budget_seconds/coordinator_exit_code/file_size_mb/chunk_size_kb integers; received_matches_source bool/null; ground_truth object; fault object/null; other fields strings. scheduler_config is a path string, never a hash/object. Outer request stores raw config SHA. |
| fault | producer:175-176 object with affected_agents,anchor_utc,anchor,onset_ms,duration_ms,duration_rule,start_utc,end_utc; PM null. Anchor before_first_agent_launch, not gate pass. Unknown startup/fault remains INCOMPLETE, not fabricated. |
| events.jsonl | internal/metrics/events.go:16-37 timestamp,type,trace_id,file_id,file_version,assignment_id,receipt_id,ground_truth,session_id,chunk_index,attempt,agent_id,status,reason,duration_ms,bytes,metrics,previous_event_hash,event_hash,audit_mac. omitempty can omit chunk0; analysis/trustan/quality.py:38-43 uses default0. Raw Go events retained. |
| First-task loss | quality.py:82-114 links assignment(chunk,attempt) to agent-ID.log processing and fault-drop; fallback timeout/result when available. Agent main.go:251 processing before263-268 injected drop/Nak1s. Loss/causal ambiguity remains evidence quality/UNKNOWN; no passive observer added to improve labels. |
| Causal trace | internal/scheduler/trust.go:90-102 metrics.causal_trace.shared_network_degraded;65-72 candidate agent_id/state/security_trust/operational_reliability. quality.py:144-171 reads traces/checkpoint. Missing trace must not become false/zero. |
| checkpoint.json | internal/scheduler/checkpoint.go:18-27 envelope state; scheduler.go:157-194 State uses PascalCase Chunks/MaxAttemptFailures/CorrelatedDegradationDetections; ChunkRecord.State:49-53 value failed. B reads state.Chunks[*].State, not invented lowercase keys. |
| ledger | internal/receiver/ledger.go:27-48 sessions/completed/final_verified. B name satisfies analysis classifier glob *.ledger.json. accepted chunk keys are under sessions[*].completed. |
| Failure classification | analysis/tools/classify_failure.py:61-71:124 budget_exceeded, runtime invariant+late intersection coordinator_invariant_late_redelivery, other invariant coordinator_invariant_other, code0 mismatch output_mismatch, other coordinator_exit_N.27-58 late intersection is failed checkpoint AND accepted ledger AND STALE/FAILED ignored log chunks. Missing/invalid required evidence is INCOMPLETE. |
| Retry/loading | analysis/trustan/runs.py:253-262 recursively loads evidence, without attempt dedup. Outer attempt-map selects at most one provisional valid attempt per planned ID. Reconciliation invalidation clears it. No B exporter implemented; raw attempt tree is not analysis input. |
| Hypotheses | analysis/hypotheses.json remains pinned. B does not edit hypotheses or thresholds; D1/D3 are recorded design deviations. H1-H3 user/protocol criteria are never replaced by invented claims. |

## Outer Linux evidence (not Go schemas)

| Parser/input | Exact contract and failure policy |
|---|---|
| systemctl show | key=value, required Id/LoadState/ActiveState/Description/InvocationID/MainPID/ExecMainPID/ExecMainStartTimestampMonotonic/ControlGroup/ExecMainCode/ExecMainStatus/Result. Slice has a separate key subset. Missing/foreign identity pauses target; not PID/name-only stop. |
| busctl | typed uint64 output t VALUE for effective caps; CPUQuotaPerSecUSec=percent*10000, CPUWeight/MemoryHigh/MemoryMax/MemorySwapMax/TasksMax. B StartTransientUnit slice uses ssa(sv)a(sa(sv)) and10 explicitly typed properties. Linux compatibility is untested. |
| resource barrier | bound_exec.py verifies release pid+proc_start_ticks+payload SHA, rechecks binary SHA, records actual exec UTC and same PID, then execve. Existing resource owner/cgroup is verified before release. No shell evaluation. |
| /proc/PID/stat,cgroup | stat field22 starttime after last right-parenthesis; cgroup v2 line0::/path; exact exe path after exec. PID reuse does not confer ownership. |
| cpu.stat | integer nr_throttled/throttled_usec start/end/delta/span for each live Agent/NATS/Receiver and separate owned slice. Own quota throttling excludes ancestor quota; slice counters are separately retained. Missing/reset counter is UNKNOWN/INCOMPLETE. |
| memory/PSI | memory.events oom/oom_kill; /proc/vmstat host oom_kill; MemAvailable KiB; host/cgroup PSI some/full avg10/60/300/total. Existing A pressure guard is reused; no zeros invented. |
| ip route | ip -4 -json route get SG; one JSON row with prefsrc DC192.0.2.10. Missing/ambiguous source fails. No route or sysctl mutation. |
| ss | ss -H -lntp filtered sport4222/9001, exactly one127.0.0.1 listener owned by saved pid and frozen exe; no preexisting listener and none after cleanup. No foreign listener stop. |
| NATS protocol/version | TCP loopback4222, INFO/CONNECT, own _INBOX subscription, stream CREATE/INFO API replies; exact subject/SID/size/CRLF/json and config. NATS -v raw output retained, regex parses nats-server: vX.Y.Z, requiresv2.14.2. SHA checked before any NATS invocation and again before service launch. |
| Required role exit | observe() retains the original required-role infrastructure exception and INCOMPLETE classification. For a0/a1/a2/a3, receiver or nats, orchestration.json sets possible_dut_crash=true and manual_review_required=true before extraction. role_exit_evidence preserves identity, systemd Result/full show and raw role-exit-ROLE-last50.log; deque maxlen50 keeps all available lines when fewer. CAPTURED requires write/readback/SHA for the tail; EXTRACTION_FAILED retains UTC/type/message/traceback/exit20 and emits the existing four-field failure receipt. No field is added to run.json. |
| Profile dependency/advisory | profile.TBD.json is an A member and remains byte-identical, guard.poll_seconds=null. B-README.md recommends 2 seconds, identical for all conditions and immutable after freezing; this is an advisory only, with no approval/default inserted. A manifest/report pins and all A running code remain unchanged; B adds the reviewed wire as its10th manifest member. |
| SG imported receipts | A sg-batch-start/end-v1, immutable original start SHA and manual end SHA; profile/fixture match; guard.jsonl/guard-metrics.jsonl/guard-service.log/sender.log/throttle delta must match end hashes. BIRD Established whole row includes session-since; no reconnect hidden. |
| SG timeline | healthy UTC+monotonic metrics pairing; nonnegative CPU/OOM integer counters, no reset, bounded gaps and start/end coverage; guard-stop last verified healthy anchor. Missing/early-death/clock-step remains PENDING. |
| clock-bound-v1 | Manual outer artifact host or hosts, finite uncertainty_seconds, UTC validity covering batch/run; full SHA equals profile clock evidence. Missing proof quarantines analysis; not a measured result from this tool. |
| Mapping | Inclusive anomaly overlap expanded by SGbound+DCbound+maxgap. Native run.json unchanged; outer effective INCOMPLETE, selection cleared, analysis eligibility false, export blocked, batch STOP marker. No restore of DC finalizer failure. |
| Exceptions | UTC/location/redacted operation/exit code from common.failure, plus reason and STOP. Both source static review and runtime limitations remain explicit. |

Primary format references: [systemd unit v256](https://github.com/systemd/systemd/blob/v256/man/systemd.unit.xml) supports BindsTo+After ownership lifetime; [systemd service v256](https://github.com/systemd/systemd/blob/v256/man/systemd.service.xml) supports RuntimeMaxSec/ExecStopPost; [kernel cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) defines counters, membership and quota scope; [kernel PSI](https://docs.kernel.org/accounting/psi.html) defines pressure fields; [proc stat](https://www.man7.org/linux/man-pages/man5/proc_pid_stat.5.html) defines starttime; [ip route](https://manpages.debian.org/bookworm/iproute2/ip-route.8.en.html) and [ss](https://manpages.debian.org/bookworm/iproute2/ss.8.en.html) document probes; [BIRD remote control](https://bird.network.cz/doc/bird-4.html) defines protocol show; [Debian UFW](https://manpages.debian.org/bookworm/ufw/ufw.8.en.html) defines A's scoped rule/delete interface. These document formats, not validation of actual VMs.

B/check-B.ps1 performs source contract/hash checks only. It never calls Python/Bash/systemd, compiles the DUT, measures a VM, or proves runtime parsing.
