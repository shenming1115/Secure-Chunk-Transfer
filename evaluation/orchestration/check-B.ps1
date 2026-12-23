param()
$ErrorActionPreference='Stop'
$base=$PSScriptRoot
$workspace=Split-Path -Parent $base
$lf=[char]10
$members=@('dc_support.py','bound_exec.py','dc_single.py','sg_reconcile.py','B-README.md','B-CROSSWALK.md','check-B.ps1','jetstream-create-wire.json','A-SHA256SUMS','A-static-review.json')
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$name,[bool]$ok,[string]$evidence){
    $checks.Add([pscustomobject]@{name=$name;status=$(if($ok){'PASS_STATIC_ONLY'}else{'FAIL'});evidence=$evidence})
    if(-not $ok){throw ('Static B review failed: '+$name)}
}
function ReadText([string]$path){[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)}
function ReadMember([string]$name){ReadText (Join-Path $base $name)}
function Has([string]$text,[string]$part){$text.Contains($part)}
function Digest([string]$path){(Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()}
function AllHas([string]$text,[string[]]$parts){
    foreach($part in $parts){if(-not (Has $text $part)){return $false}}
    return $true
}
function BalancedPythonDelimiters([string]$s){
    # Lexical delimiters only. This is not a Python parser/compiler.
    $stack=[Collections.Generic.Stack[char]]::new()
    $quote=[char]0;$triple=$false;$comment=$false
    for($i=0;$i -lt $s.Length;$i++){
        $c=$s[$i]
        if($comment){if($c -eq [char]10){$comment=$false};continue}
        if($quote -ne [char]0){
            if($c -eq [char]92){$i++;continue}
            if($c -eq $quote){
                if($triple){
                    if($i+2 -lt $s.Length -and $s[$i+1] -eq $quote -and $s[$i+2] -eq $quote){$quote=[char]0;$triple=$false;$i+=2}
                }else{$quote=[char]0}
            }
            continue
        }
        if($c -eq '#'){$comment=$true;continue}
        if($c -eq [char]34 -or $c -eq [char]39){
            $quote=$c
            $triple=($i+2 -lt $s.Length -and $s[$i+1] -eq $c -and $s[$i+2] -eq $c)
            if($triple){$i+=2};continue
        }
        if('([{'.Contains($c)){$stack.Push($c);continue}
        if(')]}'.Contains($c)){
            if($stack.Count -eq 0){return $false}
            $a=$stack.Pop()
            if(($a -eq '(' -and $c -ne ')') -or ($a -eq '[' -and $c -ne ']') -or ($a -eq '{' -and $c -ne '}')){return $false}
        }
    }
    return $stack.Count -eq 0 -and $quote -eq [char]0
}
foreach($name in $members){
    $path=Join-Path $base $name
    Check ('member-'+$name) (Test-Path -LiteralPath $path -PathType Leaf) 'Exact reviewed B/dependency member exists.'
    $bytes=[IO.File]::ReadAllBytes($path);$text=ReadText $path
    Check ('encoding-'+$name) ($bytes.Length -gt 0 -and $bytes[0] -ne 239 -and ($name -eq 'A-static-review.json' -or -not $text.Contains([char]13)) -and -not $text.Contains([char]0)) 'New sources UTF8/no BOM/LF/no NUL; pinned A report line endings preserved.'
    if($name.EndsWith('.py')){
        Check ('lexical-delimiters-'+$name) (BalancedPythonDelimiters $text) 'PowerShell lexical quote/delimiter scan only; Python syntax NOT_EXECUTED.'
        Check ('no-tab-indent-'+$name) (-not $text.Contains([char]9)) 'Space indentation; not a grammar check.'
    }
}
$support=ReadMember 'dc_support.py';$dc=ReadMember 'dc_single.py';$bound=ReadMember 'bound_exec.py'
$sg=ReadMember 'sg_reconcile.py';$readme=ReadMember 'B-README.md';$cross=ReadMember 'B-CROSSWALK.md'
$wireText=ReadMember 'jetstream-create-wire.json';$wireConfig=$wireText | ConvertFrom-Json
$aManifestExpected='811cb245e49adfea629ddb4f3436f2c1a0d45531bf4115135a7759f4a67fe601'
$aReportExpected='0129d09401f2466b615a4ede4a8cb15339c5ab9d28f367aa6531531beb650be1'
Check 'exact-A-manifest' ((Digest (Join-Path $base 'A-SHA256SUMS')) -eq $aManifestExpected) 'Authorized fix2 A dependency manifest; same seven-member set.'
Check 'exact-A-report' ((Digest (Join-Path $base 'A-static-review.json')) -eq $aReportExpected) 'Historical pre-fix 57-check report retained; current A57 source receipt is separate.'
$aNames=[Collections.Generic.List[string]]::new()
foreach($line in (ReadMember 'A-SHA256SUMS').Split([char]10)){
    if(-not $line){continue}
    Check ('A-manifest-format-'+$aNames.Count) ([regex]::IsMatch($line,'^[a-f0-9]{64}  [A-Za-z0-9_.-]+$')) 'Canonical SHA/member, no path traversal.'
    $digest,$name=$line -split '  ',2
    Check ('A-member-hash-'+$name) ((Digest (Join-Path $base $name)) -eq $digest) 'Read-only dependency hash verification.'
    $aNames.Add($name)
}
Check 'A-manifest-seven' ($aNames.Count -eq 7 -and @($aNames | Select-Object -Unique).Count -eq 7) 'A member set intact.'
foreach($item in @{
    'common.py'='d41edd93e8fce7139fc2f58ec9e162b84dd3568bfa8b9b05b09508304bdfffc7'
    'fixture64.py'='1549d5da9e137f44a5017ed3f4b9949246ddb88fcfe62e4b560c34f3dab735f8'
    'profile.TBD.json'='eab8fa352a2d78a83a1c784e52b8fe7ef5638ec5047b631ec1b9deebd59db9ab'
}.GetEnumerator()){
    Check ('protected-A-core-'+$item.Key) ((Digest (Join-Path $base $item.Key)) -eq $item.Value) 'Fixed identity: fixture/profile unchanged; common only authorized fix2 timeout/readonly-runner changes.'
}
Check 'prior-smoke-manifest-unchanged' ((Digest (Join-Path $workspace 'stage2-manual-review/SHA256SUMS')) -eq '0a23690b385dde793ddc7b6ea414fa60e6f15f17246fdd0dd02883c10a23c1a2') 'Prior smoke delivery untouched.'
Check 'prior-smoke-checker-unchanged' ((Digest (Join-Path $workspace 'stage2-evidence/finalize-stage2-static-review.ps1')) -eq '38eb3f3ff6e78d445eca258a6f1b3d97c140abc35b6275d579fab7b4d411facf') 'Not executed/revised.'
Check 'prior-smoke-report-unchanged' ((Digest (Join-Path $workspace 'stage2-manual-review/delivery-static-review.json')) -eq 'a6a46ed5d819bafef300774b52280318522fdeab4e5a1ac392e9a8bfcc1da9db') 'Existing evidence preserved.'
$design='759ae766d84bf14d2eaa528a2e5d4f4755e909d205a6b7977c6b4f3a974cd01e'
Check 'design-source-SHA' ((Digest (Join-Path $workspace 'formal-linux-stage1-design.md')) -eq $design -and (Has $dc $design) -and (Has $readme $design)) 'Actual revised stage1 source, supersedes d231.'
Check 'review-status-labels' (AllHas $readme @('USER_VERIFIED','REVIEWER_REPORTED_LINUX_TEST','NOT_EXECUTED','purpose=SMOKE_ONLY')) 'Reported actual DC/reviewer tests distinguished from local static checks.'
Check 'runtime-manifest-pinning' (AllHas $support @($aManifestExpected,$aReportExpected,'seen == expected','unexpected/duplicate B manifest member')) 'A revision and exact B member set required before future operation.'
$keyPart=[regex]::Match($support,'(?s)RUN_KEYS = \[(.*?)\]').Groups[1].Value
$keys=@([regex]::Matches($keyPart,'"([^"]+)"') | ForEach-Object {$_.Groups[1].Value})
$expected=@('run_id','outcome','incomplete_reason','failure_reason','source_sha256','received_sha256','received_matches_source','mode','scenario','variant','repetition','seed','budget_seconds','scheduler_config','transport','startup','gate_passed_utc','coordinator_started_utc','coordinator_exit_code','file_size_mb','chunk_size_kb','ground_truth','fault')
Check 'exact-23-keys' ($keys.Count -eq 23 -and ($keys -join '|') -ceq ($expected -join '|')) 'Pinned make_stage0_runs.sh:218-219; exact producer key order/set.'
Check 'metadata-types' (AllHas $support @('type(data[k]) is int','type(data["received_matches_source"]) is bool','set(data) == set(RUN_KEYS)','data["startup"] == "gate"','data["transport"] == "jetstream"','data["file_size_mb"] == 64','data["chunk_size_kb"] == 256')) 'Integer/bool/null/object/path-string contract.'
Check 'no-extra-metadata-fields' (AllHas $dc @('self.data = {k: "" for k in RUN_KEYS}','"config_raw_sha256"','"planned_run_id"','"analysis_eligible": False')) 'Extra provenance lives outside run.json.'
Check 'formal-plan-validator' (AllHas $support @('len(rows) == 200','1 <= rep <= 20','24018566 + rep * 1000','counts.get(c[0]) == 20','CONFIG_SHA.get','selected single plan ID missing')) '10x20, paired seed, raw config SHA, one selected row.'
$conditionPart=[regex]::Match($support,'(?s)CONDITIONS = \[(.*?)\]\s*RUN_KEYS').Groups[1].Value
Check 'condition-matrix' ([regex]::Matches($conditionPart,'\("C\d{2}",').Count -eq 10 -and (AllHas $conditionPart @('"C01"','"C10"','"verification-only"','"performance-only"','"dual-trust-adaptive-repeat3"','"no-shared-network-awareness"'))) 'Only ten reviewed condition tuples.'
Check 'plan-order' (AllHas $support @('hashlib.sha256(','("24018566\n" + r["run_id"]).encode("utf-8")).digest()','r["run_id"].encode("utf-8")','SHA256-sort-v1')) 'Full digest sort plus canonical UTF8 tie-break; no generator.'
Check 'pilot-external-six' (AllHas $support @('condition_id in ("C03", "C08")','1 <= repetition <= 3','99000000 + repetition + (3 if condition_id == "C08" else 0)','"PILOT-"')) 'C03/C08 seeds99000001..6, never formal plan.'
Check 'four-agent-truth' (AllHas $support @('"evil-agent", "persistently_malicious"','"healthy-extra-2"','"healthy-extra-3"','"temporary-agent", "intermittently_unavailable"','"second-honest-agent"','"network-agent-a"','"network-agent-b"','"-on-off-period", "4", "-on-off-malicious", "1"')) 'Frozen scenario populations and truth.'
Check 'fault-D1-anchor' ($dc.IndexOf('anchor = datetime.datetime.now') -lt $dc.IndexOf('for index, (agent_id, truth, extras)') -and (AllHas $support @('onset = 1500','6000 if scenario == SHARED else 2500','200 * (seed % 3)','"before_first_agent_launch"'))) 'Absolute fault window before first Agent process/unit launch.'
Check 'agent-seed-workers-no-slow' (AllHas $dc @('"-workers", "2"','self.req["row"]["seed"] + index + 1','truth.replace("_", "-")') -and -not (Has $dc '"-slow"')) 'Unmodified slow default; task-cycle on/off.'
Check 'live-coordinator-overrides' (AllHas $dc @('"-timeout", "10s" if row["scenario"] == PM else "2s"','"-max-attempts", "8", "-tick", "250ms"','"-initial-agent-wait", "30s"','"-manifest-version", "2"','"-chunk-size", "262144"')) 'Actual frozen experiment settings, not CLI defaults.'
$src=Join-Path $workspace 'stage0-linux-build-lf/source'
$stage5=ReadText (Join-Path $src 'scripts/run-stage5-live-windows.ps1')
$coor=ReadText (Join-Path $src 'cmd/coordinator/main.go')
$agent=ReadText (Join-Path $src 'cmd/agent/main.go')
$receiver=ReadText (Join-Path $src 'internal/receiver/store.go')
Check 'frozen-effective-attempts' (AllHas $stage5 @('[int]$RetryLimit = 8','"-max-attempts", "$RunRetryLimit"','-RunRetryLimit $RetryLimit')) 'Stage5:65,1280,1590; Go default3 is not formal setting.'
Check 'frozen-prepare-before-NATS' ($coor.IndexOf('if *prepareOnly') -ge 0 -and $coor.IndexOf('if *prepareOnly') -lt $coor.IndexOf('natsutil.Connect(') -and (Has $coor 'flag.Int("max-attempts", 3')) 'Source ordering and explicit override evidence.'
Check 'frozen-agent-readiness' (AllHas $agent @('listening on targeted=','processing chunk=%d attempt=%d','fault-window-start')) 'Native log names/CLI verified from frozen export.'
Check 'frozen-receiver-health' (AllHas $receiver @('mux.HandleFunc("GET /health", handleHealth)','w.Write([]byte("ok\n"))')) 'store.go:486,1431-1433.'
$events=ReadText (Join-Path $src 'internal/metrics/events.go')
foreach($tag in @('timestamp','type','assignment_id','ground_truth','chunk_index','attempt','agent_id','status','reason','metrics')){
    Check ('native-event-tag-'+$tag) ([regex]::IsMatch($events,('json:"'+[regex]::Escape($tag)+'(?:,omitempty)?"'))) 'Native Go tag used by pinned consumer/crosswalk.'
}
foreach($entry in @{
    'config/ablation.fixed-threshold.json'='c34015ef7829ebb305e4ecaaab62aa958a5d2285f6d7e4565b0534ce828eadc3'
    'config/scheduler.example.json'='c03d0a89824db348a4decfc3c7308be8a4596def2d0e9c62670cd8634efb40b2'
    'config/ablation.no-shared-network-awareness.json'='74de21b2445cb6c14aa3a5aedb887ebd7d97df13ad7c2274f67f91a200a70dec'
    'config/scheduler.repeat3-candidate.json'='8a0916c9f6bc4d023ad3d5c84fe37e1eddb7b738d26597c39662f119ee452789'
}.GetEnumerator()){
    Check ('frozen-config-'+$entry.Key) ((Digest (Join-Path $src $entry.Key)) -eq $entry.Value -and (Has $support $entry.Value)) 'Raw frozen bytes unchanged; not runtime config digest.'
}
Check 'fixture-expectation' (AllHas $dc @('fixture["source_sha256"] == REVIEWER_FIXTURE_SHA','(0, CHUNK_BYTES), (33554432, CHUNK_BYTES), (66846720, CHUNK_BYTES)','DC fixture sample receipt mismatch')) 'Expected reviewer-reported SHA plus byte/sample receipts; not claimed local fixture execution.'
Check 'four-Go-SHAs' (Has $dc 'for k in ("sender", "agent", "coordinator", "receiver")') 'Future launcher rechecks all4 user-verified bundle images.'
Check 'NATS-SHA-build-info' (AllHas $support @('10349df47db4dd28d998870f3f7b2b88b01bf11adfdffac56ec9a475cf5ec5ac','fe60439163fcdb7df0efb5a00b3d8452a0789549b1fa0f2c6a68483f4a196a45') -and (AllHas $dc @('sha(package / "build-info.txt") == BUILD_INFO_SHA','sha(nats) == NATS_SHA','args.nats_sha256 == NATS_SHA'))) 'Exact approved NATS/build metadata; failclosed, no bundle mutation.'
Check 'NATS-version-before-launch' ($dc.IndexOf('self.gate("nats_version", version_ready)') -lt $dc.IndexOf('self.launch("nats",') -and (AllHas $dc @('match.group(1) == "v2.14.2"','"raw": raw, "parsed_version": match.group(1)','NATS binary changed before server launch'))) 'Raw preserved; parsed version exactv2.14.2; SHA recheck.'
Check 'loopback-services' (AllHas $dc @('"-a", "127.0.0.1", "-p", "4222"','"-listen", "127.0.0.1:9001"','"nats://127.0.0.1:4222"')) 'No public NATS/Receiver.'
Check 'stream-no-task-observer' ((AllHas $support @('"SUB " + inbox + " 1\r\n"','"_INBOX.fl2."','"api_client_closed": True')) -and $wireConfig.retention -ceq 'limits' -and $wireConfig.max_age -eq 86400000000000 -and $wireConfig.duplicate_window -eq 600000000000 -and -not (Has $support '"SUB transfer.task')) 'API-only private reply interest; frozen fields now come from the pinned wire, not a replacement config.'
Check 'route-source-health-probe' (AllHas $dc @('["ip", "-4", "-json", "route", "get", SG]','routes[0].get("prefsrc") == DC') -and (AllHas $support @('"/health", 3, deadline, DC','"/chunk?offset="','SG public fixture sample SHA mismatch'))) 'Route source and public HTTP probes; no network mutation.'
Check 'resource-before-exec' ($dc.IndexOf('verify_resources(self.root, saved') -lt $dc.IndexOf('write_json(self.root / ("release-"') -and (AllHas $bound @('token["pid"] == os.getpid()','token["proc_start_ticks"] == process_start(os.getpid())','os.execve(','"exec-"'))) 'Bounded verified resource barrier; exact same process.'
Check 'owned-slice-bounds' (AllHas $dc @('StartTransientUnit','"ssa(sv)a(sa(sv))"','CPUQuotaPerSecUSec','"BindsTo=" + self.req["executor"]','"RuntimeMaxSec="','"RemainAfterExit=no"','ExecStopPost=/usr/bin/python3')) 'Independent maximum lifetime and unit/slice caps.'
Check 'gate-not-fixed-wait' (AllHas $dc @('startup timeout:','four_agent_listening_identity','need(all_agents(time.monotonic() + 30)','listener process executable mismatch')) 'Readiness/identity predicates plus deadlines.'
Check 'CPU-OOM-clock-evidence' (AllHas $dc @('dc-guard.jsonl','pressure_fault(','DC clock step','DC guard observation gap','counters-end-','slice-throttle-delta.json')) 'Live observation and separate own/slice deltas.'
Check 'DUT-fail-preserved' (AllHas $dc @('self.data["outcome"], self.data["incomplete_reason"] = "FAIL", ""','self.data["coordinator_exit_code"] = 124','self.data["received_matches_source"] is True') -and (AllHas $support @('return "budget_exceeded"','coordinator_invariant_late_redelivery','coordinator_invariant_other','output_mismatch','coordinator_exit_'))) 'Natural DUT FAIL is not discarded; only verified live budget normalized124.'
Check 'late-redelivery-native-fields' (AllHas $support @('.get("state", {})','state.get("Chunks", {})','c.get("State") == "failed"','ledger.get("sessions", {})','s.get("completed", {})','failed & accepted & stale')) 'Pinned classifier intersection; no invented fields.'
Check 'counter-failure-still-stop' (AllHas $dc @('"owned role end counter"','"exact owned role stop"','stop_owned(self.root, saved') -and $dc.IndexOf('"owned role end counter"') -lt $dc.IndexOf('"exact owned role stop"')) 'Separate counter and stop try blocks.'
Check 'finalizer-identity-pause' (AllHas $dc @('executor-identity.json','identity_ok = False','if identity_ok:','unregistered unit exact target paused:','finalizer_failure:','invalidate_mapping(root, req, reason)')) 'No guessed/unregistered cleanup; raw sealed outcome can be outer-invalidated.'
Check 'batch-stop-gate' (AllHas $dc @('batch STOP marker present','STOP_DC_BATCH_MANUAL_REVIEW','if executor.data["outcome"] == "INCOMPLETE":','outer["effective_outcome"] in ("PASS", "FAIL")')) 'Any INCOMPLETE stops further rows in same SG batch.'
Check 'retry-new-id-provisional' (AllHas $dc @('SKIP_EXISTING_PASS_OR_FAIL','INCOMPLETE retry needs explicit manual approval input','"-retry" + str(attempt)','new_dir(parent / run_id)','Provisional until batch validation.')) 'New evidence, same row seed/config; no valid duplicate.'
Check 'raw-evidence-immutable' (AllHas $dc @('write_json(self.root / "run.json", self.data)','Do not fabricate/repair native Go events.') -and -not ([regex]::IsMatch($sg,'write_json\([^\n]*"run\.json"'))) 'Reconciler never writes native/raw run metadata.'
Check 'SG-complete-integrity' (AllHas $sg @('manual SG end receipt SHA mismatch','SG start receipt not original handoff','guard_metrics_sha256','throttle_delta_sha256','BIRD healthy row/session-since mismatch','guard missing/late metric segment','CPU counters reset','guard early death/end health unknown')) 'No absence-to-healthy inference.'
Check 'SG-clock-quarantine' (AllHas $sg @('math.isfinite(v)','clock-bound-v1','valid_from_utc','valid_to_utc','clock fault makes absolute interval mapping untrusted','PENDING_SG_BATCH_VERIFICATION')) 'Manual SHA-bound covered uncertainty; unknown/clock fault stays pending.'
Check 'inclusive-conservative-interval' (AllHas $sg @('interval = (last, t1)','proof["bound"] + dc_bound + proof["max_gap"]','affected = a <= hi and b >= lo','SG_GUARD_ANOMALY_CONSERVATIVE_INTERVAL_OVERLAP')) 'Last healthy through teardown; inclusive expanded overlap.'
Check 'outer-invalidation-export-stop' (AllHas $sg @('effective_outcome=effective','analysis_eligible=eligible','result["export_permitted"] = False','item["selected_attempt"] = None','STOP_DC_BATCH_MANUAL_REVIEW','DC cleanup/finalizer failed; never restore eligibility')) 'Raw PASS/FAIL cannot bypass outer invalidation; batch blocked.'
Check 'formal-eligibility-pilot-exclusion' (Has $sg 'req["kind"] == "formal"') 'Pilot never eligible for formal analysis.'
Check 'pilot-budget-proposal-only' (AllHas $sg @('len(paths) == 6','req["row"] == pilot_row(condition, rep)','raw["outcome"] == "PASS"','math.ceil(max(observed)*3/10)*10','"approved": False','"formal_profile_modified": False')) 'Six mapped verified PASS pilots; proposal only, no profile write.'
Check 'no-execution-loop-or-host-config' (-not ([regex]::IsMatch($dc+$support+$bound+$sg,'(?m)^\s*(?:import|from)\s+(?:paramiko|fabric)\b')) -and -not (AllHas $dc @('for row in rows:','self.run()')) -and -not ([regex]::IsMatch($dc+$support+$bound+$sg,'\["(?:ssh|scp|sudo|ufw|iptables|nft|tc|sysctl|apt|go|bash)"'))) 'Source-only B has no SSH/compilation/firewall/netem/multi-row execution commands.'
Check 'native-crosswalk-completeness' (AllHas $cross @('23 fields','classify_failure.py','quality.py:82-114','state.Chunks','sessions[*].completed','cpu.stat','clock-bound-v1','BIRD','StartTransientUnit')) 'Native and outer format references and limits explicit.'
$profile=ReadMember 'profile.TBD.json' | ConvertFrom-Json
Check 'profile-still-unrunnable' ($null -eq $profile.approved_for -and $null -eq $profile.pilot_budget_seconds -and $null -eq $profile.formal_budget_seconds -and $null -eq $profile.clock.uncertainty_seconds) 'All runtime decision inputs remainTBD.'

# Ground the expanded checks in the exact old reviewed delivery, without running it.
$legacyRoot=Join-Path $workspace 'stage2-manual-review'
$wireExpected='f4ab6c609c4d9dbfe2d50f2e99d998fc27709f2590ecc76228d6e80ebd932605'
$legacyManifest=ReadText (Join-Path $legacyRoot 'SHA256SUMS')
$wireEntry=@($legacyManifest.Split([char]10) | Where-Object {$_ -cmatch '^[a-f0-9]{64}  jetstream-create-wire\.json$'})
Check 'reviewed-wire-manifest-entry' ($wireEntry.Count -eq 1 -and $wireEntry[0] -ceq ($wireExpected+'  jetstream-create-wire.json')) 'Full SHA taken from old reviewed SHA256SUMS; no abbreviated/guessed hash.'
Check 'reviewed-wire-source-SHA' ((Digest (Join-Path $legacyRoot 'jetstream-create-wire.json')) -ceq $wireExpected) 'Old reference wire unchanged.'
Check 'B-wire-SHA' ((Digest (Join-Path $base 'jetstream-create-wire.json')) -ceq $wireExpected -and (Has $support $wireExpected)) 'B raw wire and runtime pin have the exact reviewed identity.'
$sourceBytes=[IO.File]::ReadAllBytes((Join-Path $legacyRoot 'jetstream-create-wire.json'))
$copiedBytes=[IO.File]::ReadAllBytes((Join-Path $base 'jetstream-create-wire.json'))
Check 'B-wire-byte-identity' ([Convert]::ToBase64String($sourceBytes) -ceq [Convert]::ToBase64String($copiedBytes)) 'Copied by bytes; no pretty-printing, newline conversion or reserialization.'
Check 'reviewed-JS-validator-SHA' ((Digest (Join-Path $legacyRoot 'jetstream-stdlib.py')) -ceq '39c5882981e0410157d0aac85cb977548ddf9b59985b4a1d8f5fe1f6fd12fa2f') 'Legacy WIRE/EFFECTIVE/validate/INFO contract is pinned and never executed.'
Check 'reviewed-JS-checklist-SHA' ((Digest (Join-Path $legacyRoot 'JETSTREAM-FROZEN-CHECKLIST.md')) -ceq 'b182870d540489eac89a956aa54484857740d96fe7b34159229ce0f142358df8') 'Frozen nats.go v1.52.0 serialization crosswalk unchanged.'
$legacyJs=ReadText (Join-Path $legacyRoot 'jetstream-stdlib.py')
$legacyWireLiteral=[regex]::Match($legacyJs,'(?m)^WIRE = (\{[^\r\n]*\})\r?$').Groups[1].Value
$legacyWire=($legacyWireLiteral.Replace(': STREAM',': "SECURE_TRANSFER"').Replace('False','false')) | ConvertFrom-Json
$wireNames=@($wireConfig.PSObject.Properties.Name)
$legacyWireNames=@($legacyWire.PSObject.Properties.Name)
Check 'frozen-wire-complete-key-set' ($wireNames.Count -eq 17 -and ($wireNames -join '|') -ceq ($legacyWireNames -join '|')) 'All17 frozen CREATE fields, ordered as the reviewed wire; no inserted/omitted fields.'
foreach($property in $legacyWire.PSObject.Properties){
    $actualValue=ConvertTo-Json -InputObject $wireConfig.($property.Name) -Depth 8 -Compress
    $expectedValue=ConvertTo-Json -InputObject $property.Value -Depth 8 -Compress
    Check ('stream-wire-'+$property.Name) ($actualValue -ceq $expectedValue) ('Legacy WIRE '+$property.Name+'='+$expectedValue+'; exact frozen JSON value/type/order.')
}
$legacyEffectiveExpr=[regex]::Match($legacyJs,'(?m)^EFFECTIVE = (dict\(WIRE, [^\r\n]+\))\r?$').Groups[1].Value
$newEffectiveExpr=[regex]::Match($support,'(?s)\n    effective = (dict\(wire,.*?\))').Groups[1].Value
$sameTransform=($legacyEffectiveExpr.Length -gt 0 -and ($newEffectiveExpr -replace '\s','') -ceq ($legacyEffectiveExpr.Replace('WIRE','wire') -replace '\s',''))
Check 'legacy-EFFECTIVE-transform-complete' $sameTransform 'Identical complete legacy normalization: four -1 limits, replicas1 and max_msg_size-1; all other wire fields inherited.'
$effectiveFields=[ordered]@{}
foreach($property in $legacyWire.PSObject.Properties){$effectiveFields[$property.Name]=$property.Value}
foreach($override in [regex]::Matches($legacyEffectiveExpr,'([a-z_]+)=(-?\d+)')){
    $effectiveFields[$override.Groups[1].Value]=[long]::Parse($override.Groups[2].Value)
}
$effectiveLoop=AllHas $support @('for k, v in effective.items():','type(config.get(k)) is type(v)','config.get(k) == v')
Check 'legacy-EFFECTIVE-full-loop' ($effectiveFields.Count -eq 18 -and $effectiveLoop) 'Every legacy EFFECTIVE field and its value type is checked; no subset loop.'
foreach($key in $effectiveFields.Keys){
    $value=ConvertTo-Json -InputObject $effectiveFields[$key] -Depth 8 -Compress
    Check ('stream-effective-'+$key) ($sameTransform -and $effectiveLoop -and (Has $cross ('| '+$key+' |')) -and (Has $cross ('stream-effective-'+$key))) ('jetstream-stdlib.py:21,137-140 EFFECTIVE '+$key+'='+$value+'; CREATE and INFO use the same full validator; crosswalk row present.')
}
$legacyFeatureTuple=[regex]::Match($legacyJs,'(?m)^    for key in \(("no_ack"[^\r\n]+)\):\r?$').Groups[1].Value
$legacyRelationshipTuple=[regex]::Match($legacyJs,'(?m)^    for key in \(("mirror"[^\r\n]+)\):\r?$').Groups[1].Value
$newFeatureTuple=[regex]::Match($support,'(?ms)^FORBIDDEN_STREAM_FEATURES = \((.*?)\)').Groups[1].Value
$newRelationshipTuple=[regex]::Match($support,'(?ms)^STREAM_RELATIONSHIPS = \((.*?)\)').Groups[1].Value
$oldFeatures=@([regex]::Matches($legacyFeatureTuple,'"([a-z_]+)"') | ForEach-Object {$_.Groups[1].Value})
$oldRelationships=@([regex]::Matches($legacyRelationshipTuple,'"([a-z_]+)"') | ForEach-Object {$_.Groups[1].Value})
$newFeatures=@([regex]::Matches($newFeatureTuple,'"([a-z_]+)"') | ForEach-Object {$_.Groups[1].Value})
$newRelationships=@([regex]::Matches($newRelationshipTuple,'"([a-z_]+)"') | ForEach-Object {$_.Groups[1].Value})
$sameFeatures=($oldFeatures.Count -eq 10 -and ($newFeatures -join '|') -ceq ($oldFeatures -join '|'))
$sameRelationships=($oldRelationships.Count -eq 5 -and ($newRelationships -join '|') -ceq ($oldRelationships -join '|'))
Check 'legacy-forbidden-list-complete' $sameFeatures 'Exact10 old validate():141-143 feature keys; no removal/substitution.'
Check 'legacy-relationship-list-complete' $sameRelationships 'Exact5 old validate():144-146 relationship keys; no removal/substitution.'
foreach($key in $oldFeatures){
    Check ('stream-forbidden-'+$key) ($sameFeatures -and (AllHas $support @('for k in FORBIDDEN_STREAM_FEATURES:','need(not config.get(k, False),')) -and (Has $cross ('stream-forbidden-'+$key))) ('Legacy forbidden feature '+$key+': absent/false permitted; enabled/truthy rejected in both configs.')
}
foreach($key in $oldRelationships){
    Check ('stream-relationship-'+$key) ($sameRelationships -and (AllHas $support @('for k in STREAM_RELATIONSHIPS:','need(not config.get(k),')) -and (Has $cross ('stream-relationship-'+$key))) ('Legacy forbidden relationship '+$key+': empty/absent permitted; nonempty/truthy rejected in both configs.')
}
$precreate=[regex]::Match($support,'(?s)def precreate\(root, deadline\):(.*?)\ndef classify\(').Groups[1].Value
Check 'frozen-CREATE-raw-payload' ((AllHas $precreate @('trusted_file(Path(__file__).parent / "jetstream-create-wire.json")','payload = wire_path.read_bytes()','hashlib.sha256(payload).hexdigest() == CREATE_WIRE_SHA','wire = json.loads(payload)','js_api("$JS.API.STREAM.CREATE.SECURE_TRANSFER", payload, deadline)')) -and $precreate.IndexOf('hashlib.sha256(payload)') -lt $precreate.IndexOf('wire = json.loads(payload)') -and $precreate.IndexOf('wire = json.loads(payload)') -lt $precreate.IndexOf('created = js_api(') -and (Has $support 'body = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode()') -and -not (Has $support 'STREAM_CONFIG')) 'SHA before parse/CREATE; exact frozen raw bytes sent; no hand-written STREAM_CONFIG.'
Check 'CREATE-and-INFO-complete-validation' (AllHas $precreate @('validate_effective_stream(created["config"], effective)','validate_effective_stream(info["config"], effective)','"create_wire_sha256": CREATE_WIRE_SHA','"create": created, "info": info')) 'Full18+10+5 validator runs on both returned configs; full response and wire identity retained.'
$api=[regex]::Match($support,'(?s)def js_api\(subject, data, deadline\):(.*?)\ndef validate_effective_stream\(').Groups[1].Value
Check 'INFO-version-JetStream-before-CONNECT' ((AllHas $api @('info_line.startswith(b"INFO ")','server_info = json.loads(info_line[5:])','isinstance(server_info, dict)','server_info.get("version") == "2.14.2"','server_info.get("jetstream") is True')) -and $api.IndexOf('server_info.get("version")') -ge 0 -and $api.IndexOf('server_info.get("jetstream")') -lt $api.IndexOf('CONNECT')) 'Legacy INFO gate: exact2.14.2 and enabled JetStream before every CONNECT.'
Check 'INFO-reviewed-auth-TLS-gate' ((Has $api 'need(not server_info.get("auth_required") and not server_info.get("tls_required"),') -and $api.IndexOf('server_info.get("tls_required")') -lt $api.IndexOf('CONNECT')) 'Same old local public-demo auth/TLS restriction before CONNECT.'
$runtimeMembersPart=[regex]::Match($support,'(?s)    expected = \{(.*?)\}\n    seen = set\(').Groups[1].Value
$runtimeMembers=@([regex]::Matches($runtimeMembersPart,'"([A-Za-z0-9_.-]+)"') | ForEach-Object {$_.Groups[1].Value})
Check 'B-runtime-exact-member-set' ($members.Count -eq 10 -and $runtimeMembers.Count -eq 10 -and @($runtimeMembers | Select-Object -Unique).Count -eq 10 -and (($runtimeMembers | Sort-Object) -join '|') -ceq (($members | Sort-Object) -join '|')) 'Static and runtime exact10-member B set includes the copied wire and unchanged A pins.'

$exitHelper=[regex]::Match($dc,'(?s)    def record_role_exit\(self, role, saved, state\):(.*?)\n    def observe\(').Groups[1].Value
$observe=[regex]::Match($dc,'(?s)    def observe\(self\):(.*?)\n    def gate\(').Groups[1].Value
Check 'role-exit-classification-preserved' ((AllHas $observe @('if s["MainPID"] == "0":','if role in ("prepare", "natsversion", "coordinator"):','self.record_role_exit(role, saved, s)','raise EvidenceError("infrastructure: required role exited: " + role + ":" + s["Result"])')) -and -not (Has $exitHelper 'self.data')) 'Existing required-role infrastructure exception and worker INCOMPLETE/run.json classifier unchanged; helper only writes outer evidence.'
Check 'role-exit-flag-before-extraction' ((AllHas $exitHelper @('self.outer["possible_dut_crash"] = True','self.outer["manual_review_required"] = True','self.outer.setdefault("role_exit_evidence", []).append(record)','"status": "PENDING"')) -and $exitHelper.IndexOf('write_json(self.root / "orchestration.json"') -lt $exitHelper.IndexOf('        try:')) 'Persist possible crash/manual review before extraction; pending is not success.'
Check 'role-exit-owned-log-mapping' (AllHas $dc @('self.role_logs = {}','self.role_logs[role] = logname','source = self.root / self.role_logs[role]','"dc_nats", "nats.log"','"dc_receiver", "receiver.log"','"agent-" + agent_id + ".log"')) 'Launch registers the exact saved role log for NATS, Receiver and all4 Agents.'
Check 'role-exit-last50-raw-bytes' ((AllHas $exitHelper @('trusted_file(source).open("rb")','list(deque(handle, maxlen=50))','tail = b"".join(lines)','tail_path.open("xb")','os.chmod(tail_path, 0o600)','os.fsync(handle.fileno())','tail_path.read_bytes() == tail','"captured_lines": len(lines), "sha256": sha(tail_path)')) -and -not (Has $exitHelper 'errors="replace"')) 'Bounded last50 raw lines, shorter/empty logs retained as-is; exclusive private write, fsync/readback/SHA before CAPTURED.'
Check 'role-exit-systemd-Result' (AllHas $exitHelper @('result = state["Result"]','isinstance(result, str) and bool(result)','"status": "CAPTURED", "Result": result, "show": state','"identity": saved')) 'Verified owned state Result and full systemctl show snapshot retained with role identity.'
Check 'role-exit-extraction-errors-explicit' ((AllHas $exitHelper @('"operation": "systemd Result extraction"','"operation": "role last 50 log lines extraction"','"exception_type": type(e).__name__, "exception": str(e)','"traceback": traceback.format_exc()','"status": "EXTRACTION_FAILED"','record["errors"].append(detail)','"evidence_status"] = "EXTRACTION_FAILED" if record["errors"] else "CAPTURED"','failure(self.root, "dc.observe." + role')) -and [regex]::Matches($exitHelper,'except Exception as e:').Count -eq 2 -and [regex]::Matches($exitHelper,'traceback\.format_exc\(\)').Count -eq 2) 'Both extraction failures retain UTC/type/message/full traceback/exit20 and four-field failure receipt; never swallowed or marked CAPTURED.'
Check 'role-exit-evidence-persists' ([regex]::Matches($exitHelper,'write_json\(self\.root / "orchestration\.json", self\.outer, replace=True\)').Count -eq 2 -and (AllHas $cross @('possible_dut_crash=true','systemd Result/full show','EXTRACTION_FAILED'))) 'Initial pending and final extraction results are saved in orchestration; sealing retains outer fields; human review required.'
Check 'profile-poll-remains-TBD' ($null -eq $profile.guard.poll_seconds -and $null -eq $profile.review_receipt) 'A profile bytes still pinned; no approval or runnable poll default inserted.'
Check 'profile-poll-advisory-only' (AllHas $readme @('guard.poll_seconds is recommended to be 2 seconds','identical for all conditions','must not change after the profile is frozen','guard.poll_seconds stays null in profile.TBD.json','invalidate A and B''s pinned A dependency')) 'Recommendation is B documentation only; dependency impact reported and all A identities preserved.'
Check 'reviewer-tests-attributed' (AllHas $readme @('REVIEWER_REPORTED_LINUX_TEST','seven Python files compiled successfully before this revision','rule_tokens matched actual ufw format','fault_at(SHARED,24019566)','duration6000ms','anchor+1.5 seconds','/health and /chunk','Current revised Python syntax and Linux behavior remain NOT_EXECUTED here')) 'User-supplied reviewer Linux results are explicitly prior reported evidence, never this worker execution.'
$psTokens=$null;$psErrors=$null
[void][Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$psTokens,[ref]$psErrors)
Check 'PS-checker-syntax' ($psErrors.Count -eq 0) 'PowerShell parser only; no Python/Bash call.'
$manifest=@($members|ForEach-Object{(Digest (Join-Path $base $_))+'  '+$_})
[IO.File]::WriteAllText((Join-Path $base 'B-SHA256SUMS'),($manifest -join $lf)+$lf,[Text.UTF8Encoding]::new($false))
$report=[pscustomobject]@{
    overall='STATIC_SOURCE_CHECKS_PASS_RUNTIME_UNEXECUTED';utc=[DateTime]::UtcNow.ToString('o')
    scope='B_SINGLE_ROW_AND_OFFLINE_SG_MAPPING';check_count=$checks.Count;member_count=$members.Count;checks=$checks.ToArray()
    design_sha256=$design;a_manifest_sha256=$aManifestExpected;a_static_report_sha256=$aReportExpected
    frozen_commit='91402b2fd4d28f0fe480865b88e45e5e48c1c963';analysis_commit='fee5de2dca522346d4492f210ff82720889b1fc8'
    dc_binary_status='USER_VERIFIED_ALL4_REPORTED';prior_A_compile_fixture='REVIEWER_REPORTED_LINUX_TEST'
    reviewer_reported_linux_tests=[pscustomobject]@{status='REVIEWER_REPORTED_LINUX_TEST';revision='PRE_CURRENT_B_REVISION';python_file_count=7;ufw_rule_tokens='REPORTED_MATCH';shared_seed=24019566;shared_duration_ms=6000;fault_onset_seconds=1.5;frozen_runner_arguments='REPORTED_MATCH';health_chunk='REPORTED_VERIFIED';executed_here=$false}
    create_wire_sha256=$wireExpected;effective_fields=@($effectiveFields.Keys);forbidden_features=$oldFeatures;forbidden_relationships=$oldRelationships
    dependency_changes=[pscustomobject]@{previous_B_member_count=9;new_B_member_count=$members.Count;added_members=@('jetstream-create-wire.json');A_members_manifest_report='BYTE_IDENTICAL';profile_poll_value='TBD_NULL';profile_advisory='2_SECONDS_SAME_ALL_CONDITIONS_IMMUTABLE_AFTER_FREEZE_DOCUMENTATION_ONLY'}
    required_role_exit_evidence='POSSIBLE_DUT_CRASH_MANUAL_REVIEW_RAW_LAST50_AND_SYSTEMD_RESULT_WITH_EXPLICIT_EXTRACTION_STATUS'
    python_syntax='NOT_EXECUTED';bash_python_systemd_vm='NOT_EXECUTED';runtime_authorized=$false
    formal_budget='TBD';resource_profile='TBD';clock_coverage='TBD';analysis_exporter='NOT_IMPLEMENTED'
    manifest_sha256=(Digest (Join-Path $base 'B-SHA256SUMS'))
}
[IO.File]::WriteAllText((Join-Path $base 'B-static-review.json'),($report|ConvertTo-Json -Depth 12)+$lf,[Text.UTF8Encoding]::new($false))
Write-Output ('B_STATIC_ONLY_PASS checks='+$checks.Count+' members='+$members.Count)
