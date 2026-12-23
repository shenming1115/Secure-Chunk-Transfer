# Native console extensions

The existing `transferctl console` hosts these controls and views. Its session,
Host, Origin and CSRF checks also cover every new endpoint. HTTP request bodies
cannot set paths, executables, credentials, policy configuration or private keys.

Scheduling history comes from authenticated `task_published` and
`scheduler_suppressed` events captured at the selection boundary. The view keeps
200 observations and 256 candidates per observation. Ranking reflects the actual
healthy/fallback pool, cooldown, capacity, diversity, adaptive admission and
selection strategy. Historical checkpoint snapshots cannot create decisions.
Missing measured throughput or latency is shown as unknown. Predictions and
reported operation EWMAs have separate columns. An operation duration includes
HTTP, crypto, storage and orchestration; it is not network RTT.
The scheduler's legacy verified aggregate throughput divides verified representation
bytes by Agent-reported total operation duration, including failed operations.
That reported denominator is captured explicitly; local verified feedback rates
are separate. Neither this value nor a signed Agent identity proves pure network
latency or independently measured goodput.

The network view reads the MAC- and plan-bound feedback checkpoint. Its measured
byte denominator is verified manifest representation bytes: AEAD tags and v4
shards count, while reconstructed/satisfied shards do not create transferred
bytes. The signed Sender statistics endpoint separately measures reader limiter
wait and charge/refund counters. A charge does not prove delivery. Missing Sender
statistics stay unknown. Feedback parameters are immutable CLI configuration;
the page provides no unsupported live tuning controls.
Global and per-task reader limiter counters are both displayed: one limiter can
pace reads while the other's wait counter remains zero.

Enable bounded genuine local comparison jobs with trusted CLI settings:

```text
--comparison-work-root <new-private-job-directory>
--comparison-assets <prebuilt-binary-directory>
--comparison-project-root <project-source-directory>
--comparison-nats-server <installed-nats-server-executable>
```

Each job uses its own secure process fixture and runs fixed concurrency, safe
network adaptive concurrency and actual round robin under the same security
eligibility checks. The browser accepts only scenario, safe integer seed and
one to three repetitions. Reports retain all planned attempts and unavailable
metric denominators; malicious-agent exposure is separate from data completion.
The JSON, CSV and Markdown downloads contain the public report DTO. Cancellation
stops owned processes, preserves unavailable/not-started rows and is idempotent
after termination. These short jobs make no superiority, scale or VM claim. The
earlier 128-block deadline observation remains unresolved.

Configure active preflight with `--sender`, `--receiver`, `--nats`, the existing
`--coordinator-keyring`, plus `--agent-public-keyring`,
`--receiver-evidence-public-keyring` and, when required by the signed plan,
`--coordinator-signing-key-file`. `--source-root` and `--destination-root` are
optional local diagnostics; they must not represent remote filesystem paths.
The Sender and Receiver services expose authenticated, nonce- and plan-bound
preflight checks. Agents must run with
`--preflight-coordinator-public-keyring` to prove their actual targeted task,
result and control routes. A successful Coordinator connection does not prove
Agent ACLs. Missing compatible fresh authenticated Agents or undeployed probes
are explicitly unknown. Temporary filesystem probes touch only their own files.

Enable Receiver history on `serve-receiver` with a new
`--history-directory` and independent `--history-key-file`. Supply that management
credential to the console using `--history-management-key-file`; a credential
equal to the transfer secret is rejected. Secure plans bind the Receiver identity;
legacy plans additionally require `--history-receiver-id`. Browser requests use
known plan task IDs and opaque version IDs. Rollback checks the exact fresh
generation and current hash, archives the current version and publishes a new
generation atomically. Active writers are busy; stale or duplicate CAS requests
cannot overwrite a newer generation. Versions displayed by the browser exclude
private paths, repository identifiers and authentication MACs.

For a prepared secure batch and its running Sender, Receiver and Agents, a full
local console invocation has the following arguments (replace placeholders and
quote local paths when invoking it):

```text
transferctl console
  --state <current-batch-state>
  --secret-file <transfer-secret-file>
  --control-token-file <independent-control-token-file>
  --coordinator-keyring <Coordinator-public-keyring>
  --agent-public-keyring <Agent-public-keyring>
  --receiver-evidence-public-keyring <Receiver-evidence-public-keyring>
  --coordinator-signing-key-file <Coordinator-private-signing-key-file>
  --sender http://127.0.0.1:9000
  --receiver http://127.0.0.1:9001
  --source-root <local-source-root>
  --destination-root <local-destination-root>
  --nats nats://127.0.0.1:4222
  --history-management-key-file <independent-Receiver-management-key-file>
  --comparison-work-root <new-private-comparison-directory>
  --comparison-assets <prebuilt-binary-directory>
  --comparison-project-root <project-source-directory>
  --comparison-nats-server <installed-nats-server-executable>
  --listen 127.0.0.1:8787
```

Use the same control-token file with the active `transfer-batch run`. The Receiver
history key is separate from both control and transfer credentials. The console
does not receive Receiver private evidence or envelope keys. Feature sections
without their trusted CLI setup show disabled controls or explicit unknown/N/A;
the page never fabricates preflight, history, comparison or tuning results.

## Opt-in browser evidence

Run `scripts/test-round3-native-console.ps1` with explicit existing binaries,
NATS, Playwright package and browser cache. The runner invokes only
`TestRoundThreeNativeConsole`; it creates fresh evidence and owns all localhost
children. It transfers two signed encrypted v3 versions, verifies independent
Receiver attestations, exercises real pause/resume and preflight readiness,
demonstrates a real broker ACL denial and an absent Agent, downloads all three
comparison report formats, cancels another job, performs a live rollback and
rejects its repeated stale CAS. It verifies the restored disk bytes and correlates
browser decisions against observed NATS assignments.

Public evidence is in each new run's `browser` directory, with screenshots and
`round3-browser-result.json`, plus `actual-assignments.json` and `result.json`.
Do not share runtime private directories or their credentials. Functional browser
success does not settle the earlier performance observation.
